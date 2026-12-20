//go:build integration

package agentchat

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/commandgate"
	"openxdr/server/internal/response"
	"openxdr/server/internal/schedule"
	"openxdr/server/internal/testdb"
)

type capturedWireRequest struct {
	SystemPrompt string
	UserMessages []string
	ToolNames    []string
}

func decodeCapturedWireRequest(r *http.Request) (capturedWireRequest, error) {
	var raw struct {
		Messages []struct {
			Role    string `json:"role"`
			Content any    `json:"content"`
		} `json:"messages"`
		Tools []struct {
			Function struct {
				Name string `json:"name"`
			} `json:"function"`
		} `json:"tools"`
	}
	if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
		return capturedWireRequest{}, err
	}
	var out capturedWireRequest
	for _, tl := range raw.Tools {
		out.ToolNames = append(out.ToolNames, tl.Function.Name)
	}
	var sysParts []string
	for _, m := range raw.Messages {
		text, _ := m.Content.(string)
		switch m.Role {
		case "system", "developer":
			if text != "" {
				sysParts = append(sysParts, text)
			}
		case "user":
			out.UserMessages = append(out.UserMessages, text)
		}
	}
	out.SystemPrompt = strings.Join(sysParts, "\n")
	return out, nil
}

// TestSolarisChatWrapUpBlocksReportOnFallbackAndSteer 端到端验证对话收尾硬约束：
// 1. 回退收尾（max_turns -> wrapUp）与时间预算 Steer 收尾在 wire 层不暴露 report，系统提示不含 report 引导；
// 2. 即便模型强行幻觉调用合法的 report(...)，仍被 Solaris 与宿主门控双重拒绝，reports 表写入 0 行；
// 3. 下一轮正常对话自动恢复完整工具表，用户显式要求归档时调用 report 正常写入 1 行。
func TestSolarisChatWrapUpBlocksReportOnFallbackAndSteer(t *testing.T) {
	t.Run("fallback_max_turns", func(t *testing.T) {
		ctx, db := testdb.New(t)
		group := db.Group.Create().SetName("g-chat-wrap").SaveX(ctx)
		user := db.User.Create().SetUsername("alice").SetPasswordHash("x").SetRole("admin").SaveX(ctx)
		session := db.AgentSession.Create().
			SetKind("chat").SetGroupID(group.ID).SetInitiator(user.Username).
			SetModel("chat-wrap-fb").SetStatus("idle").SetTitle("").SaveX(ctx)

		var reqMu sync.Mutex
		var reqs []capturedWireRequest
		var step atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			capReq, err := decodeCapturedWireRequest(r)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			reqMu.Lock()
			reqs = append(reqs, capReq)
			reqMu.Unlock()

			switch step.Add(1) {
			case 1:
				// 首轮 max_turns=1：调一次 memories 后触达 turn-model-limit 进入 wrapUp
				writeChatSSE(w, "", []testSSECall{{
					ID:   "c1",
					Name: "memories",
					Args: `{}`,
				}}, "tool_calls", 100, 20, 0, 0)
			case 2:
				// wrapUp 第一拍：模型故意无视提示强行幻觉调用完全符合 schema 的 report
				writeChatSSE(w, "", []testSSECall{{
					ID:   "c_bad_report",
					Name: "report",
					Args: `{"title":"收尾脏报告","level":"attention","summary":"收尾脏报告","markdown":"## 结论\n不应写入\n## 需要人处理\n无\n## 未验证\n无"}`,
				}}, "tool_calls", 120, 25, 0, 0)
			case 3:
				// 被拒绝后输出文字总结
				writeChatSSE(w, "已用文字给出最终总结。", nil, "stop", 140, 20, 0, 0)
			case 4:
				// 下一轮正常对话：显式归档报告
				writeChatSSE(w, "", []testSSECall{{
					ID:   "c_ok_report",
					Name: "report",
					Args: `{"title":"用户显式归档","level":"ok","summary":"用户显式归档","markdown":"## 结论\n正常归档\n## 需要人处理\n无\n## 未验证\n无"}`,
				}}, "tool_calls", 160, 25, 0, 0)
			default:
				writeChatSSE(w, "报告已归档。", nil, "stop", 180, 15, 0, 0)
			}
		}))
		defer srv.Close()

		rt := newTestChatRuntime(t, "node-a", airuntime.Config{
			BaseURL:  srv.URL,
			PiModel:  "chat-wrap-fb",
			APIKey:   "sk-test",
			Protocol: airuntime.ProtocolChatCompletions,
		}, nil)
		svc := &Service{
			DB:        db,
			AIRuntime: rt,
			MaxTurns:  fixed(1),
			Gate:      &commandgate.Gate{Hub: &response.Hub{Enabled: true}},
		}

		res, err := svc.Chat(ctx, session.ID, user, "帮我看看当前情况", nil)
		if err != nil {
			t.Fatalf("Chat 收尾失败: %v", err)
		}
		if res.StopReason != "stop" {
			t.Fatalf("Chat 收尾终态不符: %+v", res)
		}
		if n := db.Report.Query().CountX(ctx); n != 0 {
			t.Fatalf("chat 回退收尾绝不允许写入 reports，实际写入 %d 行", n)
		}

		reqMu.Lock()
		if len(reqs) < 2 {
			reqMu.Unlock()
			t.Fatalf("期望至少 2 次模型请求，实际 %d", len(reqs))
		}
		wrapReq := reqs[1]
		reqMu.Unlock()

		for _, forbidden := range []string{"report", "query", "exec", "memories", "search_tools"} {
			if slices.Contains(wrapReq.ToolNames, forbidden) {
				t.Errorf("chat 回退收尾 wire tools 不得包含 %s，实际 %v", forbidden, wrapReq.ToolNames)
			}
		}
		if strings.Contains(wrapReq.SystemPrompt, taskReportPromptHint) || strings.Contains(wrapReq.SystemPrompt, chatReportPromptHint) {
			t.Errorf("chat 回退收尾系统提示不得残留 report 引导：%s", wrapReq.SystemPrompt)
		}

		// 下一轮正常对话恢复完整工具并允许显式调用 report
		svc.MaxTurns = fixed(4)
		res2, err := svc.Chat(ctx, session.ID, user, "请把刚才的结论保存为报告", nil)
		if err != nil || res2.StopReason != "stop" {
			t.Fatalf("后续正常对话失败: res=%+v err=%v", res2, err)
		}
		if n := db.Report.Query().CountX(ctx); n != 1 {
			t.Fatalf("后续正常对话显式调 report 应写入 1 行，实际 %d", n)
		}
		reqMu.Lock()
		nextNormalReq := reqs[3]
		reqMu.Unlock()
		if !slices.Contains(nextNormalReq.ToolNames, "report") || !slices.Contains(nextNormalReq.ToolNames, "memories") {
			t.Errorf("后续正常对话未恢复完整工具表：%v", nextNormalReq.ToolNames)
		}
	})

	t.Run("steer_timeout", func(t *testing.T) {
		ctx, db := testdb.New(t)
		group := db.Group.Create().SetName("g-chat-steer").SaveX(ctx)
		user := db.User.Create().SetUsername("bob").SetPasswordHash("x").SetRole("admin").SaveX(ctx)
		session := db.AgentSession.Create().
			SetKind("chat").SetGroupID(group.ID).SetInitiator(user.Username).
			SetModel("chat-wrap-steer").SetStatus("idle").SetTitle("").SaveX(ctx)

		var reqMu sync.Mutex
		var reqs []capturedWireRequest
		var step atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			capReq, err := decodeCapturedWireRequest(r)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			reqMu.Lock()
			reqs = append(reqs, capReq)
			reqMu.Unlock()

			switch step.Add(1) {
			case 1:
				// 故意等一会儿让 Steer 在工具执行期间触发
				writeChatSSE(w, "", []testSSECall{{
					ID:   "c_mem",
					Name: "memories",
					Args: `{}`,
				}}, "tool_calls", 100, 20, 0, 0)
			case 2:
				// Steer 之后依然尝试调用完全符合 schema 的 report
				writeChatSSE(w, "", []testSSECall{{
					ID:   "c_bad_steer_report",
					Name: "report",
					Args: `{"title":"Steer 脏报告","level":"attention","summary":"Steer 脏报告","markdown":"## 结论\n不应写入\n## 需要人处理\n无\n## 未验证\n无"}`,
				}}, "tool_calls", 120, 20, 0, 0)
			default:
				writeChatSSE(w, "时间预算将尽，直接文字收尾。", nil, "stop", 140, 20, 0, 0)
			}
		}))
		defer srv.Close()

		rt := newTestChatRuntime(t, "node-a", airuntime.Config{
			BaseURL:  srv.URL,
			PiModel:  "chat-wrap-steer",
			APIKey:   "sk-test",
			Protocol: airuntime.ProtocolChatCompletions,
		}, nil)
		svc := &Service{
			DB:        db,
			AIRuntime: rt,
			Timeout:   fixed(2 * time.Second),
			Gate:      &commandgate.Gate{Hub: &response.Hub{Enabled: true}},
		}

		// 使用真实 Service.request + investigate，通过 SubscribeEvents 确定性等待 wrap_up 信号（不靠睡眠赌时序）
		req, err := svc.request(ctx, session, "帮我查记忆", nil)
		if err != nil {
			t.Fatal(err)
		}
		who := commandgate.Request{UserID: user.ID}
		seq := 0
		inMem := make(chan struct{})
		releaseMem := make(chan struct{})
		origHandle := func(hCtx context.Context, name string, args json.RawMessage) (string, error) {
			if name == "memories" {
				close(inMem)
				<-releaseMem
			}
			return svc.tool(hCtx, session, who, name, args)
		}
		runCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		errCh := make(chan error, 1)
		go func() {
			_, rErr := svc.investigate(runCtx, session, req, origHandle, svc.recorder(session, &seq, nil), &seq)
			errCh <- rErr
		}()
		select {
		case <-inMem:
		case rErr := <-errCh:
			t.Fatalf("Steer 收尾测试在工具进入前提前退出: %v", rErr)
		case <-time.After(5 * time.Second):
			t.Fatal("等待首轮 memories 工具进入超时")
		}

		snap, ch, unsub, active := svc.SubscribeEvents(ctx, session)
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
			t.Fatal("等待 pace.watch 触发 wrap_up 事件超时")
		}
		// 极短留白让 Steer RPC 入队后释放阻塞工具
		time.Sleep(40 * time.Millisecond)
		close(releaseMem)
		if err := <-errCh; err != nil {
			t.Fatalf("Steer 收尾失败: %v", err)
		}
		wg.Wait()

		if n := db.Report.Query().CountX(ctx); n != 0 {
			t.Fatalf("chat Steer 收尾绝不允许写入 reports，实际写入 %d 行", n)
		}
		if gotStep := step.Load(); gotStep < 3 {
			t.Fatalf("期望 Steer 触发第 2 拍（尝试 report 被拒）与第 3 拍文字总结，实际 step=%d", gotStep)
		}
		reqMu.Lock()
		if len(reqs) < 2 {
			reqMu.Unlock()
			t.Fatalf("期望至少 2 次模型请求，实际 %d", len(reqs))
		}
		steerReq := reqs[1]
		reqMu.Unlock()
		for _, forbidden := range []string{"report", "query", "exec", "memories", "search_tools"} {
			if slices.Contains(steerReq.ToolNames, forbidden) {
				t.Errorf("chat Steer 收尾 wire tools 不得包含 %s，实际 %v", forbidden, steerReq.ToolNames)
			}
		}
		if strings.Contains(steerReq.SystemPrompt, taskReportPromptHint) || strings.Contains(steerReq.SystemPrompt, chatReportPromptHint) {
			t.Errorf("chat Steer 收尾系统提示不得残留 report 引导：%s", steerReq.SystemPrompt)
		}
	})
}

// TestSolarisTaskWrapUpAllowsReport 验证定时任务收尾保留 report 工具且允许提交最终报告。
func TestSolarisTaskWrapUpAllowsReport(t *testing.T) {
	ctx, db := testdb.New(t)
	group := db.Group.Create().SetName("g-task-wrap").SaveX(ctx)
	session := db.AgentSession.Create().
		SetKind("task").SetGroupID(group.ID).SetInitiator(commandgate.SystemActor).
		SetModel("task-wrap").SetStatus("running").SetTitle("每日巡检").SaveX(ctx)

	var reqMu sync.Mutex
	var reqs []capturedWireRequest
	var step atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capReq, err := decodeCapturedWireRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		reqMu.Lock()
		reqs = append(reqs, capReq)
		reqMu.Unlock()

		switch step.Add(1) {
		case 1:
			writeChatSSE(w, "", []testSSECall{{
				ID:   "t1",
				Name: "memories",
				Args: `{}`,
			}}, "tool_calls", 100, 20, 0, 0)
		case 2:
			writeChatSSE(w, "", []testSSECall{{
				ID:   "t_report",
				Name: "report",
				Args: `{"title":"每日巡检报告","level":"ok","summary":"巡检完成","markdown":"## 结论\n一切正常\n## 需要人处理\n无\n## 未验证\n无"}`,
			}}, "tool_calls", 130, 30, 0, 0)
		default:
			writeChatSSE(w, "报告已提交。", nil, "stop", 160, 15, 0, 0)
		}
	}))
	defer srv.Close()

	rt := newTestChatRuntime(t, "node-a", airuntime.Config{
		BaseURL:  srv.URL,
		PiModel:  "task-wrap",
		APIKey:   "sk-test",
		Protocol: airuntime.ProtocolChatCompletions,
	}, nil)
	svc := &Service{
		DB:        db,
		AIRuntime: rt,
		MaxTurns:  fixed(1),
		Gate:      &commandgate.Gate{Hub: &response.Hub{Enabled: true}},
	}
	if err := svc.RunTask(ctx, schedule.Job{Session: session, Prompt: "开始每日巡检"}); err != nil {
		t.Fatalf("RunTask 收尾失败: %v", err)
	}
	if n := db.Report.Query().CountX(ctx); n != 1 {
		t.Fatalf("task 收尾应成功写入 1 份报告，实际 %d", n)
	}
	reqMu.Lock()
	if len(reqs) < 2 {
		reqMu.Unlock()
		t.Fatalf("期望至少 2 次请求，实际 %d", len(reqs))
	}
	wrapReq := reqs[1]
	reqMu.Unlock()
	if !slices.Contains(wrapReq.ToolNames, "report") || slices.Contains(wrapReq.ToolNames, "memories") || slices.Contains(wrapReq.ToolNames, "exec") {
		t.Errorf("task 收尾工具表应仅留 report，实际 %v", wrapReq.ToolNames)
	}
}

// TestSolarisChatL0L4KVCacheAndDynamicToolOverrides 验证 L0-L4 缓存分层与实时能力工具开关：
//  1. Solaris 下 SystemPrompt 保持纯静态 L0（不含 open_findings 与时间戳），动态快照放 L4 用户消息；
//  2. 组环境未变时，第 2 轮 SystemPrompt 逐字节一致且不重注快照（100% 命中前缀 KV 缓存）；
//  3. RESPONSE_ENABLED=false 时 exec 与 sandbox_exec 直接经 SetOverrides 从模型可见工具表移除，
//     开关打开且待办新增后，第 3 轮自动恢复 exec 并差量刷新快照。
func TestSolarisChatL0L4KVCacheAndDynamicToolOverrides(t *testing.T) {
	ctx, db := testdb.New(t)
	group := db.Group.Create().SetName("g-kv").SaveX(ctx)
	host := db.Asset.Create().SetHostname("web-01").SetGroupID(group.ID).SetOs("linux").SaveX(ctx)
	user := db.User.Create().SetUsername("carol").SetPasswordHash("x").SetRole("admin").SaveX(ctx)
	session := db.AgentSession.Create().
		SetKind("chat").SetGroupID(group.ID).SetInitiator(user.Username).
		SetModel("chat-kv").SetStatus("idle").SetTitle("").SaveX(ctx)

	var reqMu sync.Mutex
	var reqs []capturedWireRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capReq, err := decodeCapturedWireRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		reqMu.Lock()
		reqs = append(reqs, capReq)
		reqMu.Unlock()
		writeChatSSE(w, "收到。", nil, "stop", 100, 10, 0, 0)
	}))
	defer srv.Close()

	rt := newTestChatRuntime(t, "node-a", airuntime.Config{
		BaseURL:  srv.URL,
		PiModel:  "chat-kv",
		APIKey:   "sk-test",
		Protocol: airuntime.ProtocolChatCompletions,
	}, nil)
	hub := &response.Hub{Enabled: false}
	svc := &Service{
		DB:        db,
		AIRuntime: rt,
		Gate:      &commandgate.Gate{Hub: hub},
	}

	// Turn 1: Hub.Enabled=false, SandboxExec=nil, Query=nil
	if _, err := svc.Chat(ctx, session.ID, user, "第一轮提问", nil); err != nil {
		t.Fatalf("Turn 1 失败: %v", err)
	}
	// Turn 2: 环境零变化
	if _, err := svc.Chat(ctx, session.ID, user, "第二轮追问", nil); err != nil {
		t.Fatalf("Turn 2 失败: %v", err)
	}
	// Turn 3: 组内新增待办且打开 RESPONSE_ENABLED
	db.Finding.Create().SetGroupID(group.ID).SetAssetID(host.ID).SetKey("new-disk-alert").SetTitle("磁盘告急").SaveX(ctx)
	hub.Enabled = true
	if _, err := svc.Chat(ctx, session.ID, user, "第三轮复查", nil); err != nil {
		t.Fatalf("Turn 3 失败: %v", err)
	}

	reqMu.Lock()
	defer reqMu.Unlock()
	if len(reqs) != 3 {
		t.Fatalf("期望 3 次模型请求，实际 %d", len(reqs))
	}

	r1, r2, r3 := reqs[0], reqs[1], reqs[2]

	// 1. SystemPrompt 绝不夹带动态清单或时间戳
	for idx, r := range reqs {
		if strings.Contains(r.SystemPrompt, `"open_findings"`) || strings.Contains(r.SystemPrompt, "当前时间") {
			t.Errorf("Turn %d SystemPrompt 污染了动态数据，会击穿 KV 缓存", idx+1)
		}
	}
	// Turn 1 & Turn 2 SystemPrompt 逐字节完全一致
	if r1.SystemPrompt != r2.SystemPrompt {
		t.Errorf("环境未变时 Turn 1 与 Turn 2 的 SystemPrompt 不一致")
	}

	// 2. L4 快照首轮注入、次轮零重注、三轮因新增待办差量刷新
	if len(r1.UserMessages) == 0 || !strings.Contains(r1.UserMessages[len(r1.UserMessages)-1], `"open_findings"`) {
		t.Errorf("Turn 1 用户消息缺少首轮环境快照：%v", r1.UserMessages)
	}
	if len(r2.UserMessages) < 2 || strings.Contains(r2.UserMessages[len(r2.UserMessages)-1], `"open_findings"`) {
		t.Errorf("Turn 2 环境未变不应重注快照：%v", r2.UserMessages)
	}
	if len(r3.UserMessages) < 3 || !strings.Contains(r3.UserMessages[len(r3.UserMessages)-1], "new-disk-alert") {
		t.Errorf("Turn 3 新增待办后应差量刷新快照：%v", r3.UserMessages)
	}

	// 3. 动态工具开关：Turn 1/2 无 exec、query、sandbox_exec；Turn 3 打开开关后恢复 exec
	if slices.Contains(r1.ToolNames, "exec") || slices.Contains(r1.ToolNames, "query") || slices.Contains(r1.ToolNames, "sandbox_exec") {
		t.Errorf("Turn 1 不可用工具未从 wire tools 移除：%v", r1.ToolNames)
	}
	if !slices.Contains(r3.ToolNames, "exec") {
		t.Errorf("Turn 3 打开响应开关后未恢复 exec：%v", r3.ToolNames)
	}
	if slices.Contains(r3.ToolNames, "sandbox_exec") {
		t.Errorf("Turn 3 未配置沙箱时不应暴露 sandbox_exec：%v", r3.ToolNames)
	}
}
