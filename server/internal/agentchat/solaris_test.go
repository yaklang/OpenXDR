package agentchat

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	solarisagent "github.com/LordCasser/solaris-agent/go/v2"
	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/piruntime"
	"openxdr/server/internal/sandboxexec"
)

type testSSECall struct {
	ID   string
	Name string
	Args string
}

func writeChatSSE(w http.ResponseWriter, textDelta string, calls []testSSECall, finishReason string, promptTok, compTok, cacheReadTok, reasoningTok int) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)

	send := func(v any) {
		b, _ := json.Marshal(v)
		_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}

	if textDelta != "" {
		send(map[string]any{
			"id":     "chatcmpl-1",
			"object": "chat.completion.chunk",
			"choices": []map[string]any{{
				"index": 0,
				"delta": map[string]any{
					"role":    "assistant",
					"content": textDelta,
				},
			}},
		})
	}

	if len(calls) > 0 {
		tc := make([]map[string]any, len(calls))
		for i, c := range calls {
			tc[i] = map[string]any{
				"index": i,
				"id":    c.ID,
				"type":  "function",
				"function": map[string]any{
					"name":      c.Name,
					"arguments": c.Args,
				},
			}
		}
		send(map[string]any{
			"id":     "chatcmpl-1",
			"object": "chat.completion.chunk",
			"choices": []map[string]any{{
				"index": 0,
				"delta": map[string]any{
					"role":       "assistant",
					"tool_calls": tc,
				},
			}},
		})
	}

	send(map[string]any{
		"id":     "chatcmpl-1",
		"object": "chat.completion.chunk",
		"choices": []map[string]any{{
			"index":         0,
			"delta":         map[string]any{},
			"finish_reason": finishReason,
		}},
		"usage": map[string]any{
			"prompt_tokens":     promptTok,
			"completion_tokens": compTok,
			"prompt_tokens_details": map[string]any{
				"cached_tokens": cacheReadTok,
			},
			"completion_tokens_details": map[string]any{
				"reasoning_tokens": reasoningTok,
			},
		},
	})
	_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
}

func newTestChatRuntime(t *testing.T, nodeID string, cfg airuntime.Config, onUsage airuntime.UsageSink) *airuntime.Runtime {
	t.Helper()
	rt, err := airuntime.New(airuntime.Options{
		DataDir: t.TempDir(),
		NodeID:  nodeID,
		Config:  func(context.Context) airuntime.Config { return cfg },
		OnUsage: onUsage,
	})
	if err != nil {
		t.Fatalf("airuntime.New: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = rt.Close(ctx)
	})
	return rt
}

// TestSolarisChatStreamingToolExecutionAndPiMessageProjection 验证：
// 1. 进程内 Solaris 对话实时推送 delta / tool 事件；
// 2. 自动将 user / assistant(toolCall) / toolResult / assistant(text + 5维 usage) 投影为标准 PiMessage；
// 3. 五维 Token 用量上报给全局 UsageSink。
func TestSolarisChatStreamingToolExecutionAndPiMessageProjection(t *testing.T) {
	var step atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch step.Add(1) {
		case 1:
			writeChatSSE(w, "正在查询主机告警…", []testSSECall{{
				ID:   "call_q1",
				Name: "query",
				Args: `{"sql":"SELECT count(*) FROM alerts"}`,
			}}, "tool_calls", 200, 35, 60, 10)
		default:
			writeChatSSE(w, "查询完成，当前共 0 条高危告警。", nil, "stop", 260, 28, 190, 8)
		}
	}))
	defer srv.Close()

	var usageCount atomic.Int32
	rt := newTestChatRuntime(t, "node-a", airuntime.Config{
		BaseURL:  srv.URL,
		PiModel:  "chat-m1",
		APIKey:   "sk-chat",
		Protocol: airuntime.ProtocolChatCompletions,
	}, func(ev airuntime.UsageEvent) {
		if ev.Feature == "chat" {
			usageCount.Add(1)
		}
	})

	svc := &Service{AIRuntime: rt}
	sessRow := &ent.AgentSession{
		ID:        uuid.New(),
		Kind:      "chat",
		GroupID:   uuid.New(),
		Initiator: "alice",
		Model:     "chat-m1",
		Status:    "running",
	}

	var mu sync.Mutex
	var recorded []map[string]any
	record := func(_ context.Context, ev piruntime.Event) error {
		if ev.Type != "event" {
			return nil
		}
		var env struct {
			Type    string         `json:"type"`
			Message map[string]any `json:"message"`
		}
		if json.Unmarshal(ev.Event, &env) == nil && env.Type == "message_end" {
			mu.Lock()
			recorded = append(recorded, env.Message)
			mu.Unlock()
		}
		return nil
	}

	var gotDelta atomic.Bool
	var gotTool atomic.Bool
	toolStarted := make(chan struct{})
	toolRelease := make(chan struct{})

	var seq int
	done := make(chan *piruntime.Result, 1)
	errCh := make(chan error, 1)
	go func() {
		res, err := svc.runWithSolaris(t.Context(), sessRow, piruntime.Request{
			Model:        "chat-m1",
			SystemPrompt: "你是 OpenXDR 安全助手。",
			Prompt:       "帮我查一下最近的告警",
			Tools:        []piruntime.Tool{{Name: "query"}},
		}, func(_ context.Context, name string, _ json.RawMessage) (string, error) {
			if name != "query" {
				return "", fmt.Errorf("未预期工具: %s", name)
			}
			close(toolStarted)
			<-toolRelease
			return `{"rows":[{"count":0}]}`, nil
		}, record, &seq)
		if err != nil {
			errCh <- err
			return
		}
		done <- res
	}()

	// 等到会话已挂载到 liveSessions 且工具开始执行，订阅实时 SSE 事件流
	select {
	case <-toolStarted:
	case err := <-errCh:
		t.Fatalf("runWithSolaris 在工具启动前失败: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("等待工具启动超时")
	}
	snap, ch, unsub, active := svc.SubscribeEvents(t.Context(), sessRow)
	defer unsub()
	if !active || snap.Type != "snapshot" {
		t.Fatalf("期望运行中会话返回活跃 snapshot，实际 active=%v type=%q", active, snap.Type)
	}
	close(toolRelease)

	var wg sync.WaitGroup
	wg.Go(func() {
		for ev := range ch {
			if ev.Type == "delta" {
				gotDelta.Store(true)
			}
			if ev.Type == "tool" {
				gotTool.Store(true)
			}
		}
	})

	select {
	case err := <-errCh:
		t.Fatalf("runWithSolaris 失败: %v", err)
	case res := <-done:
		if res.StopReason != "stop" || !strings.Contains(res.Response, "0 条高危告警") {
			t.Fatalf("结果不符: %+v", res)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("等待 Solaris 对话完成超时")
	}
	wg.Wait()

	if !gotDelta.Load() || !gotTool.Load() {
		t.Fatalf("SSE 实时流缺失关键事件: delta=%v tool=%v", gotDelta.Load(), gotTool.Load())
	}
	if usageCount.Load() != 2 {
		t.Fatalf("期望上报 2 次 chat 五维用量，实际 %d", usageCount.Load())
	}

	mu.Lock()
	defer mu.Unlock()
	roles := make([]string, len(recorded))
	var sawCacheRead bool
	for i, m := range recorded {
		roles[i], _ = m["role"].(string)
		if u, ok := m["usage"].(map[string]any); ok {
			if cr, _ := u["cacheRead"].(float64); cr > 0 {
				sawCacheRead = true
			}
		}
	}
	if len(roles) < 4 || roles[0] != "user" || roles[1] != "assistant" || roles[2] != "toolResult" || roles[3] != "assistant" {
		t.Fatalf("PiMessage 投影序列不符: %v", roles)
	}
	if !sawCacheRead {
		t.Fatalf("投影的 assistant 消息缺少五维 usage.cacheRead: %+v", recorded)
	}
}

// TestSolarisChatAskUserAndTaskBoardLive 验证 Solaris 原生 task_board 与 ask_user 人机交互闭环。
func TestSolarisChatAskUserAndTaskBoardLive(t *testing.T) {
	var step atomic.Int32
	var sawAnswer atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		raw, _ := json.Marshal(body)
		if strings.Contains(string(raw), "confirm_restart") {
			sawAnswer.Store(true)
		}

		switch step.Add(1) {
		case 1:
			writeChatSSE(w, "", []testSSECall{
				{ID: "tb_1", Name: "task_board", Args: `{"action":"update","items":[{"id":"1","title":"确认服务变更","status":"in_progress"}]}`},
				{ID: "ask_1", Name: "ask_user", Args: `{"question":"是否确认重启 nginx？","options":[{"id":"confirm_restart","label":"确认重启"},{"id":"skip","label":"暂不重启"}]}`},
			}, "tool_calls", 180, 45, 0, 0)
		default:
			writeChatSSE(w, "已收到您的确认，继续执行后续步骤。", nil, "stop", 220, 20, 120, 0)
		}
	}))
	defer srv.Close()

	rt := newTestChatRuntime(t, "node-a", airuntime.Config{
		BaseURL:  srv.URL,
		PiModel:  "chat-hitl",
		APIKey:   "sk-hitl",
		Protocol: airuntime.ProtocolChatCompletions,
	}, nil)

	svc := &Service{AIRuntime: rt}
	sessRow := &ent.AgentSession{
		ID:        uuid.New(),
		Kind:      "chat",
		GroupID:   uuid.New(),
		Initiator: "alice",
		Model:     "chat-hitl",
		Status:    "running",
	}

	var seq int
	done := make(chan error, 1)
	go func() {
		_, err := svc.runWithSolaris(t.Context(), sessRow, piruntime.Request{
			Model:        "chat-hitl",
			SystemPrompt: "你是 OpenXDR 助手。",
			Prompt:       "帮我处理 nginx 异常",
			Tools:        []piruntime.Tool{{Name: "query"}},
		}, func(_ context.Context, _ string, _ json.RawMessage) (string, error) {
			return "{}", nil
		}, func(_ context.Context, _ piruntime.Event) error {
			return nil
		}, &seq)
		done <- err
	}()

	// 轮询等待 liveChatSession 挂起并捕获 pending ask_user 交互与 TaskBoard
	var resolved bool
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if raw, ok := svc.liveSessions.Load(sessRow.ID); ok {
			live := raw.(*liveChatSession)
			live.mu.Lock()
			var pendingID string
			for id := range live.pendingInteractions {
				pendingID = id
				break
			}
			sess := live.sess
			live.mu.Unlock()
			if pendingID != "" && sess != nil {
				if _, err := sess.Interactions().Resolve(t.Context(), pendingID, solarisagent.InteractionResolution{
					"selectedOptionIds": []string{"confirm_restart"},
					"answer":            "确认重启",
				}); err != nil {
					t.Fatalf("Resolve interaction 失败: %v", err)
				}
				resolved = true
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !resolved {
		t.Fatal("未观察到待答 ask_user 交互记录")
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ask_user 对话失败: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("等待 ask_user 恢复完成超时")
	}

	if !sawAnswer.Load() {
		t.Fatal("模型第二轮未收到用户回答 confirm_restart")
	}
	tb, err := svc.ReadTaskBoard(t.Context(), sessRow.ID)
	if err != nil || tb == nil || len(tb.Items) != 1 || tb.Items[0].Title != "确认服务变更" {
		t.Fatalf("ReadTaskBoard 未返回已更新的任务看板: tb=%+v err=%v", tb, err)
	}
}

// TestSolarisChatMidTurnSteer 验证运行中通过 Solaris SteerMessage 注入中途引导且不中断轮次。
func TestSolarisChatMidTurnSteer(t *testing.T) {
	var step atomic.Int32
	var sawSteer atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		raw, _ := json.Marshal(body)
		if strings.Contains(string(raw), "改查 host-b") {
			sawSteer.Store(true)
		}
		switch step.Add(1) {
		case 1:
			writeChatSSE(w, "", []testSSECall{{ID: "c1", Name: "query", Args: `{"sql":"SELECT 1"}`}}, "tool_calls", 100, 20, 0, 0)
		default:
			writeChatSSE(w, "好的，已转向排查 host-b。", nil, "stop", 150, 20, 80, 0)
		}
	}))
	defer srv.Close()

	rt := newTestChatRuntime(t, "node-a", airuntime.Config{
		BaseURL:  srv.URL,
		PiModel:  "chat-steer",
		APIKey:   "sk-steer",
		Protocol: airuntime.ProtocolChatCompletions,
	}, nil)

	svc := &Service{AIRuntime: rt}
	sessRow := &ent.AgentSession{ID: uuid.New(), Kind: "chat", GroupID: uuid.New(), Initiator: "alice", Model: "chat-steer", Status: "running"}

	inTool := make(chan struct{})
	release := make(chan struct{})
	var seq int
	done := make(chan error, 1)
	go func() {
		_, err := svc.runWithSolaris(t.Context(), sessRow, piruntime.Request{
			Model:        "chat-steer",
			SystemPrompt: "你是 OpenXDR 助手。",
			Prompt:       "先查 host-a",
			Tools:        []piruntime.Tool{{Name: "query"}},
		}, func(_ context.Context, _ string, _ json.RawMessage) (string, error) {
			close(inTool)
			<-release
			return `{"ok":true}`, nil
		}, func(_ context.Context, _ piruntime.Event) error { return nil }, &seq)
		done <- err
	}()

	select {
	case <-inTool:
	case err := <-done:
		t.Fatalf("runWithSolaris 在工具进入前提前退出: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("等待 Steer 工具进入超时")
	}
	raw, ok := svc.liveSessions.Load(sessRow.ID)
	if !ok {
		t.Fatal("运行中会话未登记到 liveSessions")
	}
	live := raw.(*liveChatSession)
	// 走与 Service.Steer 相同的受 steerMu/turnActive 保护的路径
	if err := live.steer(t.Context(), "改查 host-b，不要再查 host-a"); err != nil {
		t.Fatalf("中途纠偏失败: %v", err)
	}
	close(release)

	if err := <-done; err != nil {
		t.Fatalf("Steer 后对话失败: %v", err)
	}
	if !sawSteer.Load() {
		t.Fatal("下一步模型请求未收到中途 Steer 引导消息")
	}
}

// TestSolarisChatModelFailoverAndNodeOwnership 验证持久会话原地故障切换模型、延迟沙箱工具与节点归属保护。
func TestSolarisChatModelFailoverAndNodeOwnership(t *testing.T) {
	var primaryHits, backupHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Model string `json:"model"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Model == "pi-bad" {
			primaryHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusPaymentRequired)
			_, _ = w.Write([]byte(`{"error":{"message":"quota exceeded"}}`))
			return
		}
		backupHits.Add(1)
		writeChatSSE(w, "备用模型已接管并完成回复。", nil, "stop", 90, 20, 0, 0)
	}))
	defer srv.Close()

	// 同时验证反转后的离线沙箱客户端（sandbox_exec）
	sbxSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(sandboxexec.Result{ExitCode: 0, Stdout: "decoded-ok\n", DurationMS: 12})
	}))
	defer sbxSrv.Close()
	sbxClient, err := sandboxexec.New(sbxSrv.URL, strings.Repeat("a", 32), "")
	if err != nil {
		t.Fatalf("sandboxexec.New: %v", err)
	}

	rt := newTestChatRuntime(t, "node-a", airuntime.Config{
		BaseURL:        srv.URL,
		PiModel:        "pi-bad",
		APIKey:         "sk-fo",
		Protocol:       airuntime.ProtocolChatCompletions,
		FallbackModels: "pi-good",
	}, nil)

	svc := &Service{AIRuntime: rt, SandboxExec: sbxClient}

	// 1. 验证 sandbox_exec 工具直接调用
	out, err := svc.sandboxExec(t.Context(), json.RawMessage(`{"cmd":"echo ok"}`))
	if err != nil || !strings.Contains(out, "decoded-ok") {
		t.Fatalf("sandboxExec 失败: out=%q err=%v", out, err)
	}

	// 2. 验证 Fail-Closed 节点归属保护
	otherNode := "node-b"
	if err := svc.checkNodeOwnership(&ent.AgentSession{OwnerNodeID: &otherNode}); !IsWrongNodeError(err) {
		t.Fatalf("跨节点会话应触发 ErrWrongNode，实际 err=%v", err)
	}
	sameNode := "node-a"
	if err := svc.checkNodeOwnership(&ent.AgentSession{OwnerNodeID: &sameNode}); err != nil {
		t.Fatalf("本节点会话不应被拒绝: %v", err)
	}

	// 3. 验证 402 原地切换备模
	sessRow := &ent.AgentSession{ID: uuid.New(), Kind: "chat", GroupID: uuid.New(), Initiator: "alice", Model: "pi-bad", Status: "running"}
	var seq int
	res, err := svc.runWithSolaris(t.Context(), sessRow, piruntime.Request{
		Model:        "pi-bad",
		SystemPrompt: "你是助手。",
		Prompt:       "你好",
		Tools:        []piruntime.Tool{{Name: "query"}},
	}, func(_ context.Context, _ string, _ json.RawMessage) (string, error) { return "{}", nil },
		func(_ context.Context, _ piruntime.Event) error { return nil }, &seq)
	if err != nil {
		t.Fatalf("原地模型故障切换失败: %v", err)
	}
	if res.StopReason != "stop" || primaryHits.Load() == 0 || backupHits.Load() == 0 {
		t.Fatalf("备模切换状态不符: res=%+v primary=%d backup=%d", res, primaryHits.Load(), backupHits.Load())
	}
}

// TestSolarisLargeTaskDelegationAndReadOnlyWorkerGuard 验证 Phase 4 大组定时任务并行委派：
// 1. 活跃主机数 ≥ 阈值时自动选用 xdr-task-runner-large 并注入分片巡检指引；
// 2. 主协调者通过 conversation_spawn / conversation_observe 委派 xdr-task-worker；
// 3. 子巡检员尝试写命令（exec rm -rf）被服务端深度纵深防御拦截，只读命令（df -h）放行；
// 4. 子巡检员五维用量照常计入全局 UsageSink，SSE 广播 delegation 状态事件，最终由主协调者调用 report。
func TestSolarisLargeTaskDelegationAndReadOnlyWorkerGuard(t *testing.T) {
	var rootStep atomic.Int32
	var childStep atomic.Int32
	var spawnedCID atomic.Value
	var sawLargeHint atomic.Bool
	var sawReadOnlyRejection atomic.Bool

	hostID := uuid.New()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []map[string]any `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		sysMsg, _ := req.Messages[0]["content"].(string)
		isWorker := strings.Contains(sysMsg, "只读分片子巡检员（xdr-task-worker）")

		if isWorker {
			for _, m := range req.Messages {
				if m["role"] == "tool" {
					content, _ := m["content"].(string)
					if strings.Contains(content, "仅允许执行只读检查命令") {
						sawReadOnlyRejection.Store(true)
					}
				}
			}
			switch childStep.Add(1) {
			case 1:
				mutArgs, _ := json.Marshal(map[string]any{"host": hostID.String(), "cmd": "rm -rf /tmp/bad"})
				roArgs, _ := json.Marshal(map[string]any{"host": hostID.String(), "cmd": "df -h"})
				writeChatSSE(w, "", []testSSECall{
					{ID: "w_mut", Name: "exec", Args: string(mutArgs)},
					{ID: "w_ro", Name: "exec", Args: string(roArgs)},
				}, "tool_calls", 160, 40, 0, 5)
			default:
				writeChatSSE(w, "", []testSSECall{{
					ID:   "w_done",
					Name: "submit_turn_output",
					Args: `{"shard":"web-cluster","status":"attention","host_summaries":[{"host":"web-01","status":"attention","note":"/var 磁盘使用率 91%"}],"anomalies":["web-01 /var 达到 91%"],"gaps":""}`,
				}}, "tool_calls", 210, 50, 120, 6)
			}
			return
		}

		if strings.Contains(sysMsg, "大组并行分片巡检指引（本组当前共 12 台活跃纳管主机）") {
			sawLargeHint.Store(true)
		}
		for _, m := range req.Messages {
			if m["role"] == "tool" {
				content, _ := m["content"].(string)
				var res map[string]any
				if json.Unmarshal([]byte(content), &res) == nil {
					if cid, ok := res["conversationId"].(string); ok && cid != "" {
						spawnedCID.Store(cid)
					}
				}
			}
		}

		switch rootStep.Add(1) {
		case 1:
			writeChatSSE(w, "", []testSSECall{{
				ID:   "r_spawn",
				Name: "conversation_spawn",
				Args: `{"profileId":"xdr-task-worker","prompt":"检查 web-cluster 分片各主机磁盘使用率"}`,
			}}, "tool_calls", 280, 35, 0, 8)
		case 2:
			cid, _ := spawnedCID.Load().(string)
			args, _ := json.Marshal(map[string]any{"conversationIds": []string{cid}, "wait": true})
			writeChatSSE(w, "", []testSSECall{{
				ID:   "r_obs",
				Name: "conversation_observe",
				Args: string(args),
			}}, "tool_calls", 320, 30, 200, 5)
		case 3:
			writeChatSSE(w, "", []testSSECall{{
				ID:   "r_rep",
				Name: "report",
				Args: `{"title":"大组日常巡检","summary":"12 台主机中 1 台磁盘偏高","markdown":"## 结论\nweb-01 /var 91%\n## 需要人处理\n清理 web-01 日志\n## 未验证\n无","level":"attention"}`,
			}}, "tool_calls", 390, 55, 290, 10)
		default:
			writeChatSSE(w, "大组并行巡检已完成并提交报告。", nil, "stop", 420, 20, 340, 4)
		}
	}))
	defer srv.Close()

	var taskUsageCount atomic.Int32
	rt := newTestChatRuntime(t, "node-a", airuntime.Config{
		BaseURL:  srv.URL,
		PiModel:  "task-large",
		APIKey:   "sk-large",
		Protocol: airuntime.ProtocolChatCompletions,
	}, func(ev airuntime.UsageEvent) {
		if ev.Feature == "task" {
			taskUsageCount.Add(1)
		}
	})

	svc := &Service{
		AIRuntime:               rt,
		TaskDelegationMinAssets: fixed(10),
		activeAssetCountOverride: func(uuid.UUID) int {
			return 12
		},
		assetOSOverride: func(uuid.UUID) string {
			return "linux"
		},
	}
	sessRow := &ent.AgentSession{
		ID:        uuid.New(),
		Kind:      "task",
		GroupID:   uuid.New(),
		Initiator: "system",
		Model:     "task-large",
		Status:    "running",
	}

	var mutatingReachedHandler atomic.Bool
	var readOnlyReachedHandler atomic.Bool
	var reportReachedHandler atomic.Bool
	var workerSawLeaseOwner atomic.Bool
	var rootSawLeaseOwner atomic.Bool
	expectedOwner := uuid.New()
	workerExecEntered := make(chan struct{})
	workerExecRelease := make(chan struct{})
	var releaseOnce sync.Once

	var seq int
	done := make(chan *piruntime.Result, 1)
	errCh := make(chan error, 1)
	go func() {
		leaseCtx := context.WithValue(t.Context(), taskOwnerKey{}, expectedOwner)
		res, err := svc.runWithSolaris(leaseCtx, sessRow, piruntime.Request{
			Model:        "task-large",
			SystemPrompt: "你是 OpenXDR 定时巡检协调者。",
			Prompt:       "执行全组每日巡检并提交报告。",
			Tools: []piruntime.Tool{
				{Name: "query"},
				{Name: "exec"},
				{Name: "report"},
			},
		}, func(toolExecCtx context.Context, name string, args json.RawMessage) (string, error) {
			owner, _ := toolExecCtx.Value(taskOwnerKey{}).(uuid.UUID)
			switch name {
			case "exec":
				if strings.Contains(string(args), "rm -rf") {
					mutatingReachedHandler.Store(true)
					return "", fmt.Errorf("写命令不应穿透子巡检员只读防线")
				}
				if owner == expectedOwner {
					workerSawLeaseOwner.Store(true)
				}
				readOnlyReachedHandler.Store(true)
				releaseOnce.Do(func() { close(workerExecEntered) })
				<-workerExecRelease
				return `{"exit_code":0,"stdout":"/dev/sda1 91% /var"}`, nil
			case "report":
				if owner == expectedOwner {
					rootSawLeaseOwner.Store(true)
				}
				reportReachedHandler.Store(true)
				return `{"status":"saved"}`, nil
			default:
				return `{}`, nil
			}
		}, func(_ context.Context, _ piruntime.Event) error { return nil }, &seq)
		if err != nil {
			errCh <- err
			return
		}
		done <- res
	}()

	select {
	case <-workerExecEntered:
	case err := <-errCh:
		t.Fatalf("大组任务在子巡检员运行前失败: %v", err)
	case <-time.After(8 * time.Second):
		t.Fatal("等待子巡检员进入只读 exec 超时")
	}

	snap, ch, unsub, active := svc.SubscribeEvents(t.Context(), sessRow)
	defer unsub()
	if !active {
		t.Fatal("大组任务运行中应返回活跃 SSE 订阅")
	}
	var gotDelegation atomic.Bool
	if aw, _ := snap.Data["active_workers"].(int); aw > 0 {
		gotDelegation.Store(true)
	}
	close(workerExecRelease)

	var wg sync.WaitGroup
	wg.Go(func() {
		for ev := range ch {
			if ev.Type == "delegation" {
				gotDelegation.Store(true)
			}
		}
	})

	select {
	case err := <-errCh:
		t.Fatalf("大组委派任务失败: %v", err)
	case res := <-done:
		if res.StopReason != "stop" {
			t.Fatalf("大组委派结果不符: %+v", res)
		}
	case <-time.After(12 * time.Second):
		t.Fatal("等待大组委派任务完成超时")
	}
	wg.Wait()

	if !sawLargeHint.Load() {
		t.Fatal("主协调者未收到大组并行分片巡检指引")
	}
	if !sawReadOnlyRejection.Load() || mutatingReachedHandler.Load() {
		t.Fatalf("子巡检员只读写命令拦截未生效: rejected=%v leaked=%v", sawReadOnlyRejection.Load(), mutatingReachedHandler.Load())
	}
	if !readOnlyReachedHandler.Load() || !reportReachedHandler.Load() {
		t.Fatalf("子巡检员只读 exec 或主协调者 report 未执行: ro=%v report=%v", readOnlyReachedHandler.Load(), reportReachedHandler.Load())
	}
	if !workerSawLeaseOwner.Load() || !rootSawLeaseOwner.Load() {
		t.Fatalf("任务租约 taskOwnerKey 未透传至工具回调: worker=%v root=%v", workerSawLeaseOwner.Load(), rootSawLeaseOwner.Load())
	}
	if taskUsageCount.Load() < 6 {
		t.Fatalf("期望主协调者+子巡检员共上报至少 6 次 task 用量，实际 %d", taskUsageCount.Load())
	}
	if !gotDelegation.Load() {
		t.Fatal("SSE 未观察到 active_workers 或 delegation 状态事件")
	}
}

// TestSolarisGracefulSteerWrapUp 验证时间预算临近时通过 Solaris 原生 Steer + BehaviorTools
// 原地优雅收尾（chat 清空全部业务工具含 report），以及持久聊天会话在后续新轮次中自动恢复完整工具集。
func TestSolarisGracefulSteerWrapUp(t *testing.T) {
	var step atomic.Int32
	var sawWrapUpSteerMsg atomic.Bool
	var sawNoDomainTools atomic.Bool
	var sawRestoredToolsOnNextTurn atomic.Bool
	var step2Tools atomic.Value

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []map[string]any `json:"messages"`
			Tools    []struct {
				Function struct {
					Name string `json:"name"`
				} `json:"function"`
			} `json:"tools"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		toolNames := make([]string, 0, len(req.Tools))
		for _, tl := range req.Tools {
			toolNames = append(toolNames, tl.Function.Name)
		}
		rawMsgs, _ := json.Marshal(req.Messages)

		switch step.Add(1) {
		case 1:
			writeChatSSE(w, "", []testSSECall{{
				ID:   "call_slow",
				Name: "query",
				Args: `{"sql":"SELECT 1"}`,
			}}, "tool_calls", 140, 25, 0, 0)
		case 2:
			step2Tools.Store(toolNames)
			if strings.Contains(string(rawMsgs), "本轮运行时间已用完") {
				sawWrapUpSteerMsg.Store(true)
			}
			if !slices.Contains(toolNames, "report") &&
				!slices.Contains(toolNames, "query") &&
				!slices.Contains(toolNames, "exec") &&
				!slices.Contains(toolNames, "ask_user") &&
				!slices.Contains(toolNames, "search_tools") {
				sawNoDomainTools.Store(true)
			}
			writeChatSSE(w, "时间将尽，已基于已有证据直接给出最终总结。", nil, "stop", 220, 30, 110, 0)
		default:
			// 第二轮新对话应恢复完整工具集（包含 query 与 report，而非永久卡在收尾状态）
			if slices.Contains(toolNames, "query") && slices.Contains(toolNames, "report") {
				sawRestoredToolsOnNextTurn.Store(true)
			}
			writeChatSSE(w, "后续轮次工具集已恢复正常。", nil, "stop", 260, 20, 180, 0)
		}
	}))
	defer srv.Close()

	rt := newTestChatRuntime(t, "node-a", airuntime.Config{
		BaseURL:  srv.URL,
		PiModel:  "chat-wrap",
		APIKey:   "sk-wrap",
		Protocol: airuntime.ProtocolChatCompletions,
	}, nil)

	svc := &Service{AIRuntime: rt}
	sessRow := &ent.AgentSession{
		ID:        uuid.New(),
		Kind:      "chat",
		GroupID:   uuid.New(),
		Initiator: "alice",
		Model:     "chat-wrap",
		Status:    "running",
	}

	inTool := make(chan struct{})
	releaseTool := make(chan struct{})
	var seq int
	done := make(chan *piruntime.Result, 1)
	errCh := make(chan error, 1)

	now := time.Now()
	go func() {
		res, err := svc.runWithSolaris(t.Context(), sessRow, piruntime.Request{
			Model:        "chat-wrap",
			SystemPrompt: "你是 OpenXDR 助手。",
			Prompt:       "帮我深度排查主机异常",
			Tools: []piruntime.Tool{
				{Name: "query"},
				{Name: "report"},
			},
		}, func(_ context.Context, _ string, _ json.RawMessage) (string, error) {
			close(inTool)
			<-releaseTool
			return `{"rows":[]}`, nil
		}, func(_ context.Context, _ piruntime.Event) error { return nil }, &seq, solarisRunOptions{
			pace:     newPace(now),
			deadline: now.Add(350 * time.Millisecond),
			budget:   400 * time.Millisecond,
		})
		if err != nil {
			errCh <- err
			return
		}
		done <- res
	}()

	select {
	case <-inTool:
	case err := <-errCh:
		t.Fatalf("优雅收尾测试在工具进入前失败: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("等待首轮工具进入超时")
	}

	snap, ch, unsub, active := svc.SubscribeEvents(t.Context(), sessRow)
	defer unsub()
	if !active {
		t.Fatal("会话运行中应返回活跃 SSE")
	}
	wrapFired := make(chan struct{})
	var wrapOnce sync.Once
	if wu, _ := snap.Data["wrapping_up"].(bool); wu {
		wrapOnce.Do(func() { close(wrapFired) })
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for ev := range ch {
			if ev.Type == "wrap_up" {
				wrapOnce.Do(func() { close(wrapFired) })
			}
		}
	})

	select {
	case <-wrapFired:
	case <-time.After(5 * time.Second):
		t.Fatal("等待 pace.watch 触发 wrap_up SSE 超时")
	}
	// 等极短时间让 Steer RPC 完成入队后放行工具
	time.Sleep(40 * time.Millisecond)
	close(releaseTool)

	select {
	case err := <-errCh:
		t.Fatalf("优雅收尾轮次失败: %v", err)
	case res := <-done:
		if res.StopReason != "stop" {
			t.Fatalf("优雅收尾应原地以 stop 正常结束，实际 %+v", res)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("等待优雅收尾完成超时")
	}
	wg.Wait()

	if !sawWrapUpSteerMsg.Load() {
		t.Fatal("第二拍模型请求未收到 Steer 注入的收尾提示")
	}
	if !sawNoDomainTools.Load() {
		t.Fatalf("chat 收尾第二拍模型请求未清空业务工具（含 report 与 ask_user），实际 tools=%v", step2Tools.Load())
	}

	// 验证持久聊天会话在下一轮用户追问时自动恢复完整工具集（含 query）
	res2, err := svc.runWithSolaris(t.Context(), sessRow, piruntime.Request{
		Model:        "chat-wrap",
		SystemPrompt: "你是 OpenXDR 助手。",
		Prompt:       "现在再帮我查一下今天的告警",
		Tools: []piruntime.Tool{
			{Name: "query"},
			{Name: "report"},
		},
	}, func(_ context.Context, _ string, _ json.RawMessage) (string, error) {
		return `{}`, nil
	}, func(_ context.Context, _ piruntime.Event) error { return nil }, &seq)
	if err != nil {
		t.Fatalf("后续轮次恢复执行失败: %v", err)
	}
	if res2.StopReason != "stop" || !sawRestoredToolsOnNextTurn.Load() {
		t.Fatalf("持久会话后续轮次未恢复完整工具集: res=%+v restored=%v", res2, sawRestoredToolsOnNextTurn.Load())
	}
}

func TestSolarisTaskExcludesDeltas(t *testing.T) {
	// 定时任务不消费逐字 delta：即使模型连续推送 200 个文本分片且 Watch 队列压低至 16 条（关闭合并），
	// 仍应零溢出完成且 SSE 订阅者不会收到 delta 帧。
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chat/completions" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		send := func(v any) {
			b, _ := json.Marshal(v)
			_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
		}
		for i := range 200 {
			send(map[string]any{
				"id":     "chatcmpl-task-burst",
				"object": "chat.completion.chunk",
				"choices": []map[string]any{{
					"index": 0,
					"delta": map[string]any{
						"role":    "assistant",
						"content": fmt.Sprintf("chunk-%03d ", i),
					},
				}},
			})
		}
		send(map[string]any{
			"id":     "chatcmpl-task-burst",
			"object": "chat.completion.chunk",
			"choices": []map[string]any{{
				"index":         0,
				"delta":         map[string]any{},
				"finish_reason": "stop",
			}},
			"usage": map[string]any{
				"prompt_tokens":     64,
				"completion_tokens": 200,
			},
		})
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer srv.Close()

	rt, err := airuntime.New(airuntime.Options{
		DataDir: t.TempDir(),
		NodeID:  "node-task-nodelta",
		Config: func(context.Context) airuntime.Config {
			return airuntime.Config{
				BaseURL: srv.URL,
				APIKey:  "sk-task",
				PiModel: "task-fast",
			}
		},
		Watch: &solarisagent.WatchServerOptions{
			MaxQueueItems:  new(16),
			CoalesceDeltas: new(false),
		},
	})
	if err != nil {
		t.Fatalf("airuntime.New: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = rt.Close(ctx)
	})

	svc := &Service{AIRuntime: rt}
	sessRow := &ent.AgentSession{
		ID:      uuid.New(),
		GroupID: uuid.New(),
		Kind:    "task",
		Title:   new("降噪复盘"),
	}

	var seq int
	res, err := svc.runWithSolaris(t.Context(), sessRow, piruntime.Request{
		Model:        "task-fast",
		SystemPrompt: "你是定时巡检任务。",
		Prompt:       "输出本次复盘摘要。",
		Tools:        []piruntime.Tool{{Name: "report"}},
	}, func(_ context.Context, _ string, _ json.RawMessage) (string, error) {
		return `{"status":"ok"}`, nil
	}, func(_ context.Context, _ piruntime.Event) error { return nil }, &seq)
	if err != nil {
		t.Fatalf("定时任务排除 delta 后应成功完成，实际失败: %v", err)
	}
	if res.StopReason != "stop" || !strings.Contains(res.Response, "chunk-199") {
		t.Fatalf("定时任务结果不符: %+v", res)
	}
}

func TestSolarisChatRecoversFromSlowObserver(t *testing.T) {
	// 极小 Watch 队列（MaxQueueItems=1, CoalesceDeltas=false）+ 120 个逐字分片 + 工具调用，
	// 强制触发真实 503 slow-observer；验证 runWithSolaris 不取消轮次、增量同步全部消息并返回完整回答。
	var step atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chat/completions" {
			http.NotFound(w, r)
			return
		}
		n := step.Add(1)
		if n == 1 {
			writeChatSSE(w, "", []testSSECall{{ID: "call_so_1", Name: "query", Args: `{"sql":"select 1"}`}}, "tool_calls", 50, 10, 0, 0)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		send := func(v any) {
			b, _ := json.Marshal(v)
			_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
		}
		for i := range 60 {
			send(map[string]any{
				"id":     "chatcmpl-chat-so",
				"object": "chat.completion.chunk",
				"choices": []map[string]any{{
					"index": 0,
					"delta": map[string]any{
						"role":    "assistant",
						"content": fmt.Sprintf("片段%d ", i),
					},
				}},
			})
		}
		send(map[string]any{
			"id":     "chatcmpl-chat-so",
			"object": "chat.completion.chunk",
			"choices": []map[string]any{{
				"index":         0,
				"delta":         map[string]any{},
				"finish_reason": "stop",
			}},
			"usage": map[string]any{
				"prompt_tokens":     80,
				"completion_tokens": 60,
			},
		})
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer srv.Close()

	rt, err := airuntime.New(airuntime.Options{
		DataDir: t.TempDir(),
		NodeID:  "node-chat-so",
		Config: func(context.Context) airuntime.Config {
			return airuntime.Config{
				BaseURL: srv.URL,
				APIKey:  "sk-chat",
				PiModel: "chat-so",
			}
		},
		Watch: &solarisagent.WatchServerOptions{
			MaxQueueItems:  new(1),
			CoalesceDeltas: new(false),
		},
	})
	if err != nil {
		t.Fatalf("airuntime.New: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = rt.Close(ctx)
	})

	svc := &Service{AIRuntime: rt}
	sessRow := &ent.AgentSession{
		ID:      uuid.New(),
		GroupID: uuid.New(),
		Kind:    "chat",
		Title:   new("slow-observer 恢复验证"),
	}

	var recorded atomic.Int32
	var seq int
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	res, err := svc.runWithSolaris(ctx, sessRow, piruntime.Request{
		Model:        "chat-so",
		SystemPrompt: "你是 OpenXDR 助手。",
		Prompt:       "帮我查询并汇报结果。",
		Tools:        []piruntime.Tool{{Name: "query"}},
	}, func(_ context.Context, _ string, _ json.RawMessage) (string, error) {
		return `{"rows":[{"ok":1}]}`, nil
	}, func(_ context.Context, _ piruntime.Event) error {
		// 模拟落库略有延迟，增大 slow-observer 触发概率。
		time.Sleep(10 * time.Millisecond)
		recorded.Add(1)
		seq++
		return nil
	}, &seq)
	if err != nil {
		t.Fatalf("对话遇到 slow-observer 应重建订阅并恢复完成，实际失败: %v", err)
	}
	if res.StopReason != "stop" || !strings.Contains(res.Response, "片段59") {
		t.Fatalf("对话恢复后的结果不符: %+v", res)
	}
	if recorded.Load() == 0 {
		t.Fatal("恢复后应已将增量消息投影到 session_messages")
	}
	if got := step.Load(); got != 2 {
		t.Fatalf("slow-observer 恢复不应取消或重跑模型步骤，实际模型请求数=%d", got)
	}
}

func TestSolarisCancelledStreamingPreservesPartialOutputWithoutPollutingContext(t *testing.T) {
	const partialDraft = "半截排查结论：主机 A 存在异常外联"
	var (
		reqCount          atomic.Int32
		secondTurnPayload atomic.Value
		chunkSent         = make(chan struct{})
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chat/completions" {
			http.NotFound(w, r)
			return
		}
		var reqBody map[string]any
		_ = json.NewDecoder(r.Body).Decode(&reqBody)
		if reqCount.Add(1) == 1 {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			w.WriteHeader(http.StatusOK)
			chunk, _ := json.Marshal(map[string]any{
				"id":     "chatcmpl-cancel-1",
				"object": "chat.completion.chunk",
				"choices": []map[string]any{{
					"index": 0,
					"delta": map[string]any{
						"role":    "assistant",
						"content": partialDraft,
					},
				}},
			})
			_, _ = fmt.Fprintf(w, "data: %s\n\n", chunk)
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			close(chunkSent)
			// 保持流打开等待客户端取消本轮。
			<-r.Context().Done()
			return
		}
		raw, _ := json.Marshal(reqBody)
		secondTurnPayload.Store(string(raw))
		writeChatSSE(w, "第二轮正常回复。", nil, "stop", 90, 20, 0, 0)
	}))
	defer srv.Close()

	rt := newTestChatRuntime(t, "node-a", airuntime.Config{
		BaseURL:  srv.URL,
		PiModel:  "chat-cancel",
		APIKey:   "sk-cancel",
		Protocol: airuntime.ProtocolChatCompletions,
	}, nil)
	svc := &Service{AIRuntime: rt}
	sessRow := &ent.AgentSession{
		ID:        uuid.New(),
		Kind:      "chat",
		GroupID:   uuid.New(),
		Initiator: "alice",
		Model:     "chat-cancel",
		Status:    "running",
	}

	var (
		recMu    sync.Mutex
		recorded []map[string]any
		seq      int
	)
	recordFn := func(_ context.Context, ev piruntime.Event) error {
		var envelope struct {
			Type    string         `json:"type"`
			Message map[string]any `json:"message"`
		}
		if json.Unmarshal(ev.Event, &envelope) == nil && envelope.Type == "message_end" && envelope.Message != nil {
			recMu.Lock()
			seq++
			recorded = append(recorded, envelope.Message)
			recMu.Unlock()
		}
		return nil
	}

	runCtx, cancelRun := context.WithCancel(t.Context())
	go func() {
		<-chunkSent
		// 留出极短时间让 Solaris 流读取器消费完首段 delta 并写入 PartialOutputBuffer。
		time.Sleep(40 * time.Millisecond)
		cancelRun()
	}()

	_, err := svc.runWithSolaris(runCtx, sessRow, piruntime.Request{
		Model:        "chat-cancel",
		SystemPrompt: "你是 OpenXDR 助手。",
		Prompt:       "帮我排查主机 A",
		Tools:        []piruntime.Tool{{Name: "query"}},
	}, func(_ context.Context, _ string, _ json.RawMessage) (string, error) {
		return `{}`, nil
	}, recordFn, &seq)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("取消轮次应返回 context.Canceled，实际 %v", err)
	}

	recMu.Lock()
	var foundPartial bool
	var rawMsgs []json.RawMessage
	for _, m := range recorded {
		b, _ := json.Marshal(m)
		rawMsgs = append(rawMsgs, b)
		if m["role"] == "assistant" && m["stopReason"] == "aborted" && m["partial"] == true {
			if parts, ok := m["content"].([]any); ok && len(parts) == 1 {
				if p0, ok := parts[0].(map[string]any); ok && p0["text"] == partialDraft {
					foundPartial = true
				}
			}
		}
	}
	recMu.Unlock()
	if !foundPartial {
		t.Fatalf("取消流式轮次应把 partialOutput 投影到展示消息（stopReason=aborted, partial=true），实际记录=%+v", recorded)
	}

	// 验证 legacyHistoryDigest 严守隔离语义，绝不把 partial/aborted 展示残稿拼入重建上下文。
	if digest := legacyHistoryDigest(rawMsgs); strings.Contains(digest, partialDraft) {
		t.Fatalf("legacyHistoryDigest 不得包含已取消轮次的展示级 partialOutput，实际=%q", digest)
	}

	// 验证同一会话发起第二轮正常提问时，发给上游 LLM 的历史消息中完全不含被取消的 partialDraft。
	res2, err := svc.runWithSolaris(t.Context(), sessRow, piruntime.Request{
		Model:        "chat-cancel",
		SystemPrompt: "你是 OpenXDR 助手。",
		Prompt:       "继续下一轮提问",
		Tools:        []piruntime.Tool{{Name: "query"}},
	}, func(_ context.Context, _ string, _ json.RawMessage) (string, error) {
		return `{}`, nil
	}, recordFn, &seq)
	if err != nil {
		t.Fatalf("取消后继续第二轮失败: %v", err)
	}
	if res2.StopReason != "stop" || !strings.Contains(res2.Response, "第二轮正常回复") {
		t.Fatalf("第二轮回复异常: %+v", res2)
	}
	payload2, _ := secondTurnPayload.Load().(string)
	if strings.Contains(payload2, partialDraft) {
		t.Fatalf("第二轮发往上游 LLM 的请求不应包含上轮取消的 partialOutput，payload=%s", payload2)
	}
}

func failedTask(t *testing.T, status int, body string) (int32, error) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	rt := newTestChatRuntime(t, "node", airuntime.Config{BaseURL: srv.URL, PiModel: "a", FallbackModels: "b", APIKey: "test", Protocol: airuntime.ProtocolChatCompletions}, nil)
	svc := &Service{AIRuntime: rt}
	task := &ent.AgentSession{ID: uuid.New(), Kind: "task", GroupID: uuid.New(), Initiator: "system", Model: "a", Status: "running"}
	_, err := svc.runWithSolaris(t.Context(), task, piruntime.Request{Model: "a", Prompt: "巡检", Tools: []piruntime.Tool{{Name: "query"}}}, func(context.Context, string, json.RawMessage) (string, error) { return "{}", nil }, func(context.Context, piruntime.Event) error { return nil }, new(int))
	return hits.Load(), err
}

func TestTaskModelOutage(t *testing.T) {
	hits, err := failedTask(t, 402, `{"error":{"message":"PRIVATE","type":"insufficient_balance_error"}}`)
	if !errors.Is(err, airuntime.QuotaExhausted) || strings.Contains(err.Error(), "PRIVATE") || hits != 2 {
		t.Fatalf("主备均欠费时应返回固定原因：%v 调用 %d 次", err, hits)
	}
}

func TestTaskOrdinaryModelError(t *testing.T) {
	_, err := failedTask(t, 400, `{"error":{"message":"unsupported parameter","type":"invalid_request_error"}}`)
	if err == nil || !strings.Contains(err.Error(), "unsupported parameter") {
		t.Fatalf("普通任务错误应保留排障信息：%v", err)
	}
}
