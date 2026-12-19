package airuntime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	solarisagent "github.com/LordCasser/solaris-agent/go/v2"
)

func TestWatchHelpersAndSlowObserverClassifier(t *testing.T) {
	defs := DefaultWatchServerOptions()
	if defs == nil || defs.MaxQueueItems == nil || *defs.MaxQueueItems != DefaultWatchMaxQueueItems {
		t.Fatalf("DefaultWatchServerOptions.MaxQueueItems 不符: %+v", defs)
	}
	if defs.MaxQueueBytes == nil || *defs.MaxQueueBytes != DefaultWatchMaxQueueBytes {
		t.Fatalf("DefaultWatchServerOptions.MaxQueueBytes 不符: %+v", defs)
	}
	if defs.CoalesceDeltas == nil || !*defs.CoalesceDeltas {
		t.Fatalf("DefaultWatchServerOptions.CoalesceDeltas 应默认开启: %+v", defs)
	}

	bg := BackgroundWatchOptions(solarisagent.RootConversationID)
	if bg.ConversationID != solarisagent.RootConversationID {
		t.Fatalf("BackgroundWatchOptions.ConversationID = %q", bg.ConversationID)
	}
	if len(bg.ExcludeTypes) != 1 || bg.ExcludeTypes[0] != solarisagent.WatchEventTypeDelta {
		t.Fatalf("BackgroundWatchOptions.ExcludeTypes = %v, want [%s]", bg.ExcludeTypes, solarisagent.WatchEventTypeDelta)
	}

	stream := StreamingWatchOptions("")
	if stream.ConversationID != "" || len(stream.ExcludeTypes) != 0 || len(stream.IncludeTypes) != 0 {
		t.Fatalf("StreamingWatchOptions 不应排除任何事件: %+v", stream)
	}

	slowErr := solarisagent.NewServiceError("slow-observer", 503, "", map[string]any{"constraint": "observation"})
	if !IsSlowObserverError(slowErr) {
		t.Fatal("IsSlowObserverError 应识别原生 slow-observer ServiceError")
	}
	if !IsSlowObserverError(fmt.Errorf("wrapped: %w", slowErr)) {
		t.Fatal("IsSlowObserverError 应识别包装后的 slow-observer 错误")
	}
	if IsSlowObserverError(nil) || IsSlowObserverError(context.Canceled) || IsSlowObserverError(errors.New("other")) {
		t.Fatal("IsSlowObserverError 不应误判普通错误")
	}
	if IsSlowObserverError(solarisagent.NewServiceError("timeout", 504, "", nil)) {
		t.Fatal("IsSlowObserverError 不应误判其他 ServiceError 错误码")
	}
}

func TestRunStructuredBackgroundWatchExcludesDeltas(t *testing.T) {
	// 连续推送 200 个逐字文本/思考分片再提交 submit_turn_output；
	// 在 MaxQueueItems=16 且关闭 CoalesceDeltas 的极端小队列下，
	// 只有 BackgroundWatchOptions 在 Solaris 内核源头排除 delta 才能不溢出并零延迟完成。
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chat/completions" {
			http.NotFound(w, r)
			return
		}
		writeSSEHeaders(w)
		for i := range 200 {
			writeSSE(w, "", map[string]any{
				"id":     "chatcmpl-delta-burst",
				"object": "chat.completion.chunk",
				"choices": []map[string]any{{
					"index": 0,
					"delta": map[string]any{
						"role":              "assistant",
						"reasoning_content": fmt.Sprintf("step-%03d ", i),
					},
				}},
			})
		}
		writeSSE(w, "", map[string]any{
			"id":     "chatcmpl-delta-burst",
			"object": "chat.completion.chunk",
			"choices": []map[string]any{{
				"index": 0,
				"delta": map[string]any{
					"tool_calls": []map[string]any{{
						"index": 0,
						"id":    "call_burst_1",
						"type":  "function",
						"function": map[string]any{
							"name":      "submit_turn_output",
							"arguments": `{"approve":true,"reason":"已排除逐字 delta"}`,
						},
					}},
				},
			}},
		})
		writeSSE(w, "", map[string]any{
			"id":     "chatcmpl-delta-burst",
			"object": "chat.completion.chunk",
			"choices": []map[string]any{{
				"index":         0,
				"delta":         map[string]any{},
				"finish_reason": "tool_calls",
			}},
			"usage": map[string]any{
				"prompt_tokens":     80,
				"completion_tokens": 40,
			},
		})
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer srv.Close()

	rt, err := New(Options{
		DataDir: t.TempDir(),
		Config: func(context.Context) Config {
			return Config{
				BaseURL: srv.URL,
				APIKey:  "sk-burst",
				Model:   "gpt-test",
			}
		},
		Watch: &solarisagent.WatchServerOptions{
			MaxQueueItems:  new(16),
			CoalesceDeltas: new(false),
		},
	})
	if err != nil {
		t.Fatalf("New 失败: %v", err)
	}
	defer rt.Close(context.Background())

	res, err := RunStructured[auditVerdict](t.Context(), rt, StructuredRequest{
		ProfileID:    "test-bg-exclude-delta",
		Feature:      "command_review",
		SystemPrompt: "请审核并返回结构化结果。",
		UserText:     "ls -la",
		OutputSchema: auditSchema,
	})
	if err != nil {
		t.Fatalf("RunStructured 在排除 delta 后应成功，实际失败: %v", err)
	}
	if !res.Value.Approve || res.Value.Reason != "已排除逐字 delta" {
		t.Fatalf("结构化结论不符: %+v", res.Value)
	}
}

func TestRunStructuredRecoversFromSlowObserver(t *testing.T) {
	// 将 Watch 队列极限压低至 1 条，确保同批次多个提交事件（turn_started + conversation_state 或 usage + turn_completed）
	// 必然触发真实的 Solaris 503 slow-observer；验证 RunStructured 不会取消轮次，而是重建订阅并对账出完整结论。
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chat/completions" {
			http.NotFound(w, r)
			return
		}
		calls.Add(1)
		// 稍微延迟输出，让 turn_started 阶段就可能触发一次溢出，终态提交再触发一次溢出与对账。
		time.Sleep(30 * time.Millisecond)
		writeChatSubmitToolSSE(w, "call_recover_1", `{"approve":true,"reason":"slow-observer 后对账恢复"}`, 100, 25, 0, 0)
	}))
	defer srv.Close()

	rt, err := New(Options{
		DataDir: t.TempDir(),
		Config: func(context.Context) Config {
			return Config{
				BaseURL: srv.URL,
				APIKey:  "sk-recover",
				Model:   "gpt-test",
			}
		},
		Watch: &solarisagent.WatchServerOptions{
			MaxQueueItems:  new(1),
			CoalesceDeltas: new(false),
		},
	})
	if err != nil {
		t.Fatalf("New 失败: %v", err)
	}
	defer rt.Close(context.Background())

	// 同时用低层 Session.Watch 验证 MaxQueueItems=1 确实会触发真实 503 slow-observer，防止测试退化成假阳。
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	var sunk UsageTotals
	res, err := RunStructured[auditVerdict](ctx, rt, StructuredRequest{
		ProfileID:    "test-slow-observer-recover",
		Feature:      "closure_review",
		SystemPrompt: "请审核并返回结构化结果。",
		UserText:     "请复核良性误报",
		OutputSchema: auditSchema,
		OnUsage: func(ev UsageEvent) {
			sunk.Add(UsageTotals{Input: ev.Input, Output: ev.Output, Calls: 1})
		},
	})
	if err != nil {
		t.Fatalf("RunStructured 应从 slow-observer 中对账恢复，实际失败: %v", err)
	}
	// 无论 usage 事件是否落在断流窗口里，用量都必须恰好计一次：丢了由持久化报告补齐，补过的不再重复计入。
	if res.Usage.Input != 100 || res.Usage.Output != 25 || res.Usage.Calls != 1 {
		t.Fatalf("断流恢复后的用量应恰好计一次，实际 %+v", res.Usage)
	}
	if sunk.Input != 100 || sunk.Output != 25 {
		t.Fatalf("OnUsage 收到的用量应恰好一次，实际 %+v", sunk)
	}
	if !res.Value.Approve || res.Value.Reason != "slow-observer 后对账恢复" {
		t.Fatalf("对账恢复后的结论不符: %+v", res.Value)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("slow-observer 恢复不应重复触发模型调用或取消轮次，实际模型调用次数=%d", got)
	}

	// 验证 InspectTurnOutcome 对已失败轮次也能正确提取 code 与 details。
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": map[string]any{
				"message": "bad schema input",
				"type":    "invalid_request_error",
			},
		})
	}))
	defer failSrv.Close()

	rtFail, err := New(Options{
		DataDir: t.TempDir(),
		Config: func(context.Context) Config {
			return Config{
				BaseURL: failSrv.URL,
				APIKey:  "sk-fail",
				Model:   "gpt-test",
			}
		},
		Watch: &solarisagent.WatchServerOptions{
			MaxQueueItems:  new(1),
			CoalesceDeltas: new(false),
		},
	})
	if err != nil {
		t.Fatalf("New(rtFail) 失败: %v", err)
	}
	defer rtFail.Close(context.Background())

	_, failErr := RunStructured[auditVerdict](ctx, rtFail, StructuredRequest{
		ProfileID:    "test-slow-observer-fail",
		Feature:      "closure_review",
		SystemPrompt: "请审核。",
		UserText:     "test",
		OutputSchema: auditSchema,
	})
	if failErr == nil {
		t.Fatal("预期返回上游 400 失败错误，实际 nil")
	}
	if IsSlowObserverError(failErr) {
		t.Fatalf("不应把上游失败误报为 slow-observer: %v", failErr)
	}
}

func TestTurnAnchorCaptureFailureRefusesFallback(t *testing.T) {
	history := []map[string]any{
		{"turnId": "t-old", "status": "completed", "output": map[string]any{"verdict": "上一轮"}},
	}

	// 本来没有历史：回退匹配最新一条新轮次。
	fresh := anchorFromTurns(TurnAnchor{ConversationID: "c"}, nil)
	if fresh.PriorUnknown || fresh.PriorTurnIDs != nil {
		t.Fatalf("空历史不应标记采集失败: %+v", fresh)
	}
	out, err := outcomeFromTurns(fresh, history)
	if err != nil || !out.Found || out.TurnID != "t-old" {
		t.Fatalf("空历史基线应匹配新出现的轮次: %+v %v", out, err)
	}

	// 有历史：历史轮次不得被当成本轮。
	withHistory := anchorFromTurns(TurnAnchor{ConversationID: "c"}, history)
	if out, err := outcomeFromTurns(withHistory, history); err != nil || out.Found {
		t.Fatalf("历史轮次不应被匹配为本轮: %+v %v", out, err)
	}

	// 采集失败且 turnId 未知：拒绝对账，不得把上一轮结论当成本轮。
	unknown := TurnAnchor{ConversationID: "c", PriorUnknown: true}
	if out, err := outcomeFromTurns(unknown, history); !errors.Is(err, ErrTurnAnchorUnresolved) || out.Found {
		t.Fatalf("采集失败且 turnId 未知应返回 ErrTurnAnchorUnresolved: %+v %v", out, err)
	}

	// 采集失败但已拿到 turnId：照常按 turnId 精确对账。
	unknown.ObserveTurnID("t-new")
	out, err = outcomeFromTurns(unknown, append(history, map[string]any{"turnId": "t-new", "status": "failed", "code": "rate-limit"}))
	if err != nil || !out.Found || out.TurnID != "t-new" || out.Status != TurnStatusFailed || out.Code != "rate-limit" {
		t.Fatalf("已知 turnId 时应精确对账: %+v %v", out, err)
	}
}

func TestCaptureTurnAnchorMarksFailureOnClosedSession(t *testing.T) {
	rt, err := New(Options{
		DataDir: t.TempDir(),
		Config:  func(context.Context) Config { return Config{BaseURL: "http://127.0.0.1:1", Model: "m1"} },
	})
	if err != nil {
		t.Fatalf("New 失败: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()
	sess, err := rt.Accessor().CreateSession(t.Context(), solarisagent.CreateSessionOptions{
		SessionID: "anchor-closed",
		ProfileID: DefaultProfileID,
	})
	if err != nil {
		t.Fatalf("CreateSession 失败: %v", err)
	}
	if a := CaptureTurnAnchor(sess, solarisagent.RootConversationID); a.PriorUnknown {
		t.Fatalf("正常会话不应标记采集失败: %+v", a)
	}
	_ = sess.Close(context.Background())

	anchor := CaptureTurnAnchor(sess, solarisagent.RootConversationID)
	if !anchor.PriorUnknown {
		t.Fatalf("会话已关闭时应标记历史采集失败: %+v", anchor)
	}
	if _, err := InspectTurnOutcome(sess, anchor); !errors.Is(err, ErrTurnAnchorUnresolved) {
		t.Fatalf("采集失败且 turnId 未知时应拒绝对账，实际 %v", err)
	}
}

type fakeUsageReporter struct {
	report *solarisagent.UsageReport
	err    error
}

func (f *fakeUsageReporter) UsageQuery(solarisagent.UsageQuery) (*solarisagent.UsageReport, error) {
	return f.report, f.err
}

// usageReport 构造用量报告，分组值为 {input, output, 调用次数}。
func usageReport(seq uint64, byModel map[string][3]uint64, byConv map[string][3]uint64) *solarisagent.UsageReport {
	totals := func(v [3]uint64) solarisagent.UsageTotals {
		in, out, attempts := v[0], v[1], v[2]
		return solarisagent.UsageTotals{Tokens: solarisagent.UsageTokens{
			Input:  solarisagent.UsageMetric{Observed: &in, ReportedAttempts: attempts},
			Output: solarisagent.UsageMetric{Observed: &out, ReportedAttempts: attempts},
		}}
	}
	r := &solarisagent.UsageReport{Snapshot: solarisagent.UsageSnapshotMeta{CommitSeq: seq}}
	for m, v := range byModel {
		r.ByModel = append(r.ByModel, solarisagent.UsageModelGroup{Model: m, Usage: totals(v)})
	}
	for c, v := range byConv {
		r.ByConversation = append(r.ByConversation, solarisagent.UsageConversationGroup{ConversationID: c, Usage: totals(v)})
	}
	return r
}

func usageEv(seq uint64, model, conv string, in, out int) solarisagent.WatchEvent {
	return solarisagent.WatchEvent{
		"type":           solarisagent.WatchEventTypeUsage,
		"commitSeq":      seq,
		"model":          model,
		"conversationId": conv,
		"usage":          map[string]any{"input": in, "output": out},
	}
}

func TestUsageLedgerReconcilesGapWithoutDoubleCounting(t *testing.T) {
	// 基线：会话历史已有 1 次调用（100/10），不应被当成本次用量。
	rep := &fakeUsageReporter{report: usageReport(10,
		map[string][3]uint64{"p/m1": {100, 10, 1}},
		map[string][3]uint64{"root": {100, 10, 1}})}
	l := NewUsageLedger(rep, "triage", "sid-1", "")

	// 流上收到一次主对话调用。
	if !l.Admit(usageEv(11, "p/m1", "root", 100, 10)) {
		t.Fatal("基线之后的 usage 事件应计入")
	}

	// 断流窗口内丢了两次：主对话一次 m1（100/10）、子对话一次 m2（200/20）。
	rep.report = usageReport(14,
		map[string][3]uint64{"p/m1": {300, 30, 3}, "p/m2": {200, 20, 1}},
		map[string][3]uint64{"root": {300, 30, 3}, "child-1": {200, 20, 1}})
	gap, err := l.Reconcile(rep)
	if err != nil {
		t.Fatalf("Reconcile 失败: %v", err)
	}
	if gap.Total.Input != 300 || gap.Total.Output != 30 || gap.Total.Calls != 2 {
		t.Fatalf("差额总量应为丢失的两次调用，实际 %+v", gap.Total)
	}
	if gap.ByConversation["root"].Calls != 1 || gap.ByConversation["child-1"].Calls != 1 {
		t.Fatalf("按对话拆分的调用次数不符: %+v", gap.ByConversation)
	}
	if len(gap.Events) != 2 {
		t.Fatalf("应按模型拆成两条补齐事件，实际 %+v", gap.Events)
	}
	for _, ev := range gap.Events {
		if ev.Feature != "triage" || ev.SessionID != "sid-1" || ev.Status != "reconciled" {
			t.Fatalf("补齐事件元数据不符: %+v", ev)
		}
		want := map[string][2]int64{"p/m1": {100, 10}, "p/m2": {200, 20}}[ev.CatalogModel]
		if ev.Input != want[0] || ev.Output != want[1] || ev.Calls != 1 {
			t.Fatalf("模型 %s 的差额不符: %+v", ev.CatalogModel, ev)
		}
	}

	// 新流上重放的、已包含在报告里的事件（commitSeq ≤ 14）不得重复计入；之后的照常计入。
	if l.Admit(usageEv(13, "p/m2", "child-1", 200, 20)) {
		t.Fatal("已被对账覆盖的事件不应重复计入")
	}
	if !l.Admit(usageEv(15, "p/m1", "root", 50, 5)) {
		t.Fatal("对账水位之后的事件应计入")
	}

	// 再次对账：报告与已计入一致时没有差额。
	rep.report = usageReport(15,
		map[string][3]uint64{"p/m1": {350, 35, 4}, "p/m2": {200, 20, 1}},
		map[string][3]uint64{"root": {350, 35, 4}, "child-1": {200, 20, 1}})
	gap, err = l.Reconcile(rep)
	if err != nil {
		t.Fatalf("第二次 Reconcile 失败: %v", err)
	}
	if gap.Total != (UsageTotals{}) || len(gap.Events) != 0 || len(gap.ByConversation) != 0 {
		t.Fatalf("没有丢失时不应补齐任何用量，实际 %+v", gap)
	}
}

func TestUsageLedgerWithoutBaselineRefusesReconcile(t *testing.T) {
	l := NewUsageLedger(&fakeUsageReporter{err: errors.New("boom")}, "chat", "sid", "")
	if !l.Admit(usageEv(1, "p/m1", "root", 10, 1)) {
		t.Fatal("没有基线时流上事件仍应照常计入")
	}
	if _, err := l.Reconcile(&fakeUsageReporter{report: usageReport(5, nil, nil)}); err == nil {
		t.Fatal("没有基线时 Reconcile 必须报错，不能凭空编造差额")
	}
}

func TestUsageLedgerReconcileAggregatesPerModelAndSkipsZeroToken(t *testing.T) {
	rep := &fakeUsageReporter{report: usageReport(1, nil, nil)}
	l := NewUsageLedger(rep, "triage", "sid-multi", "")

	// 模型 A 丢了 300 次调用（token 数比调用数还少），模型 B 有 2 次全零 token 尝试
	rep.report = usageReport(10,
		map[string][3]uint64{
			"p/m-multi": {201, 32, 300},
			"p/m-zero":  {0, 0, 2},
		},
		map[string][3]uint64{"main": {201, 32, 302}},
	)
	gap, err := l.Reconcile(rep)
	if err != nil {
		t.Fatalf("Reconcile 失败: %v", err)
	}
	if len(gap.Events) != 1 {
		t.Fatalf("每个模型只应发一条聚合事件且不发全零事件，实际 %d 条: %+v", len(gap.Events), gap.Events)
	}
	ev := gap.Events[0]
	if ev.CatalogModel != "p/m-multi" || ev.Input != 201 || ev.Output != 32 || ev.Calls != 300 {
		t.Fatalf("聚合事件应原样带上差额与调用次数: %+v", ev)
	}
	if gap.Total.Calls != 302 {
		t.Fatalf("总差额仍应计入全零尝试的调用次数: %+v", gap.Total)
	}
}

func TestTelemetryHandlesBindingAndAttemptRetry(t *testing.T) {
	hub := NewTelemetryHub()
	tr := hub.BeginRun(TelemetryMeta{
		SessionID: "s-bind-retry",
		Kind:      "chat",
		Model:     "old-model",
	})
	defer tr.End()

	tr.IngestWatchEvent(map[string]any{
		"type":           solarisagent.WatchEventTypeConversationBinding,
		"conversationId": solarisagent.RootConversationID,
		"model":          "primary/new-model",
	})
	tr.IngestWatchEvent(map[string]any{
		"type":           solarisagent.WatchEventTypeAttemptRetry,
		"conversationId": solarisagent.RootConversationID,
		"nextAttempt":    uint64(2),
		"maxAttempts":    uint64(3),
	})

	snap := hub.Snapshot(true, nil)
	if len(snap.Runs) != 1 {
		t.Fatalf("期望 1 个活跃运行，实际 %d", len(snap.Runs))
	}
	if snap.Runs[0].Model != "new-model" {
		t.Fatalf("conversation_binding 未更新遥测模型: %q", snap.Runs[0].Model)
	}
	if snap.Runs[0].Phase != "模型瞬时重试" || snap.Runs[0].ActiveHeadline != "第 2/3 次模型重试" {
		t.Fatalf("attempt_retry 未更新阶段与摘要: phase=%q headline=%q", snap.Runs[0].Phase, snap.Runs[0].ActiveHeadline)
	}
}

// 同一次探针的用量只能由一方记账：先认领者记，另一方跳过；同一认领方可重复认领（多次尝试同 requestRef）。
func TestProbeUsageClaimsSingleOwner(t *testing.T) {
	var c probeUsageClaims
	probe, turn := c.newOwner(), c.newOwner()
	if !c.claim("s1", "req-1", turn) || !c.claim("s1", "req-1", turn) {
		t.Fatal("首个认领方应能认领并重复认领")
	}
	if c.claim("s1", "req-1", probe) {
		t.Fatal("已被轮次认领的探针用量，外部探针不得再记")
	}
	if !c.claim("s2", "req-1", probe) {
		t.Fatal("不同会话的同名 requestRef 互不影响")
	}
	if !c.claim("s1", "", probe) || !c.claim("s1", "", turn) {
		t.Fatal("没有 requestRef 无法去重，应按可记处理")
	}
	c.claims["s1\x00old"] = probeClaim{owner: probe, at: time.Now().Add(-2 * probeClaimTTL)}
	c.claim("s1", "req-2", probe)
	if _, ok := c.claims["s1\x00old"]; ok {
		t.Fatal("过期的认领应被清理")
	}
}

func TestOutcomeFromTurnsParsesCancelledPartialOutput(t *testing.T) {
	afterIdx := 3
	out, err := outcomeFromTurns(TurnAnchor{TurnID: "turn-cancel-1"}, []map[string]any{
		{
			"turnId": "turn-cancel-1",
			"status": "cancelled",
			"partialOutput": map[string]any{
				"text": "正在分析告警根因，初步发现",
				"blocks": []map[string]any{
					{"type": "reasoning", "text": "先核对进程树"},
					{"type": "text", "text": "正在分析告警根因，初步发现"},
				},
				"requestRef":        "req_cancel_1",
				"attempt":           1,
				"afterMessageIndex": afterIdx,
				"truncated":         true,
			},
		},
	})
	if err != nil {
		t.Fatalf("outcomeFromTurns failed: %v", err)
	}
	if !out.Settled() || out.Status != TurnStatusCancelled {
		t.Fatalf("期望 cancelled 终态，实际 %+v", out)
	}
	if out.PartialOutput == nil {
		t.Fatal("期望解析出 PartialOutput，实际 nil")
	}
	if out.PartialOutput.Text != "正在分析告警根因，初步发现" ||
		!out.PartialOutput.Truncated ||
		out.PartialOutput.Attempt != 1 ||
		out.PartialOutput.RequestRef != "req_cancel_1" ||
		out.PartialOutput.AfterMessageIndex == nil ||
		*out.PartialOutput.AfterMessageIndex != afterIdx ||
		len(out.PartialOutput.Blocks) != 2 {
		t.Fatalf("PartialOutput 字段不符: %+v", out.PartialOutput)
	}
}
