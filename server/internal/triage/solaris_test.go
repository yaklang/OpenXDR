package triage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/internal/airuntime"
)

type sseToolCall struct {
	ID   string
	Name string
	Args string
}

func writeTriageToolCallsSSE(w http.ResponseWriter, calls []sseToolCall, promptTok, compTok, cacheReadTok, reasoningTok int) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)

	tcPayload := make([]map[string]any, len(calls))
	for i, c := range calls {
		tcPayload[i] = map[string]any{
			"index": i,
			"id":    c.ID,
			"type":  "function",
			"function": map[string]any{
				"name":      c.Name,
				"arguments": c.Args,
			},
		}
	}
	writeChunk := func(payload any) {
		b, _ := json.Marshal(payload)
		_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}
	writeChunk(map[string]any{
		"id":     "chatcmpl-triage",
		"object": "chat.completion.chunk",
		"choices": []map[string]any{{
			"index": 0,
			"delta": map[string]any{
				"role":       "assistant",
				"tool_calls": tcPayload,
			},
		}},
	})
	writeChunk(map[string]any{
		"id":     "chatcmpl-triage",
		"object": "chat.completion.chunk",
		"choices": []map[string]any{{
			"index":         0,
			"delta":         map[string]any{},
			"finish_reason": "tool_calls",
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

type chatReqPayload struct {
	Model    string           `json:"model"`
	Messages []map[string]any `json:"messages"`
}

func newTestTriageRuntime(t *testing.T, cfg airuntime.Config, onUsage airuntime.UsageSink) *airuntime.Runtime {
	t.Helper()
	rt, err := airuntime.New(airuntime.Options{
		DataDir: t.TempDir(),
		NodeID:  "test-node-1",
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

// TestSolarisTriageParallelToolsBounceAndZeroMidHistorySystem 验证：
// 1. 只读查库工具通过 Solaris 5 通道并发执行（用屏障通道实证两个工具真正同时在运行）；
// 2. 工具回执内联 evidence_id/evidence_facts，全程绝不在历史中途插写 role="system"（保护前缀 KV 缓存）；
// 3. 错误 evidence_claims 触发 OutputValidateFn 原地退回自修正并计入 validation_bounces；
// 4. 最终结论由服务端归一化 query_evidence、evidence_observations、actions 与 controller_questions，并累计五维 Token。
func TestSolarisTriageParallelToolsBounceAndZeroMidHistorySystem(t *testing.T) {
	var step atomic.Int32
	var sawMidSystem atomic.Bool
	var sawEmbeddedEvidence atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req chatReqPayload
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		// 统计消息中的 system 角色数量：只能有索引 0 的静态系统提示词，严禁中途插入 system 台账。
		sysCount := 0
		for _, m := range req.Messages {
			if m["role"] == "system" {
				sysCount++
			}
			if m["role"] == "tool" {
				content, _ := m["content"].(string)
				if strings.Contains(content, `"evidence_id":"query-`) && strings.Contains(content, `"evidence_facts"`) {
					sawEmbeddedEvidence.Store(true)
				}
			}
		}
		if sysCount > 1 {
			sawMidSystem.Store(true)
		}

		switch step.Add(1) {
		case 1:
			// 同时发起两个只读查库工具，验证并发执行。
			writeTriageToolCallsSSE(w, []sseToolCall{
				{ID: "call_q1", Name: "query_events", Args: `{"keyword":"curl","hours":24}`},
				{ID: "call_q2", Name: "host_alerts", Args: fmt.Sprintf(`{"asset_id":%q,"days":7}`, uuid.NewString())},
			}, 300, 40, 100, 15)
		case 2:
			// 串行调用 ask_controller 挂出一条总控问题。
			writeTriageToolCallsSSE(w, []sseToolCall{
				{ID: "call_ask", Name: "ask_controller", Args: `{"type":"owner","subject":{"kind":"domain","value":"ops.example.com"},"question":"该域名是否属于内部运维？"}`},
			}, 450, 30, 280, 10)
		case 3:
			// 故意提交一个与台账不符的 evidence_claims（returned=99），验证 OutputValidateFn 原地退回修正。
			writeTriageToolCallsSSE(w, []sseToolCall{{
				ID:   "call_bad_submit",
				Name: "submit_turn_output",
				Args: `{"verdict":"suspicious","confidence":72,"summary":"web-01 可疑外联待核实\n存在未归属域名访问。","kill_chain":["执行 curl 外联"],"action_codes":["verify_source","monitor"],"evidence_claims":[{"evidence_id":"query-1","field":"returned","value":99}]}`,
			}}, 520, 60, 400, 20)
		default:
			// 收到退回反馈后提交准确引用。
			writeTriageToolCallsSSE(w, []sseToolCall{{
				ID:   "call_good_submit",
				Name: "submit_turn_output",
				Args: `{"verdict":"suspicious","confidence":75,"summary":"web-01 访问未确认域名 ops.example.com，来源待核实\n已通过 query-1 查证相关事件并向总控提交归属问题 Q-TEST1234。","kill_chain":["发现未归属域名外联"],"action_codes":["verify_source","monitor"],"evidence_claims":[{"evidence_id":"query-1","field":"returned","value":1},{"evidence_id":"query-3","field":"question_ref","value":"Q-TEST1234"}]}`,
			}}, 600, 80, 500, 25)
		}
	}))
	defer srv.Close()

	var usageEvents atomic.Int32
	rt := newTestTriageRuntime(t, airuntime.Config{
		BaseURL:  srv.URL,
		Model:    "triage-model",
		APIKey:   "sk-test",
		Protocol: airuntime.ProtocolChatCompletions,
	}, func(ev airuntime.UsageEvent) {
		if ev.Feature == "triage" {
			usageEvents.Add(1)
		}
	})

	// 并发屏障：若两个只读工具不能并发进入，等待 2 秒必超时失败。
	entered := make(chan string, 2)
	release := make(chan struct{})
	var barrierOnce sync.Once

	inc := &ent.Incident{
		ID:        uuid.New(),
		CreatedAt: time.Now().UTC(),
		Graph:     json.RawMessage(`{"nodes":[{"id":"asset:1","type":"asset","label":"web-01"}],"edges":[]}`),
	}
	e := &Engine{
		Runtime: rt,
		scopeMu: &sync.Mutex{},
		toolExecOverride: func(ctx context.Context, name, _ string) (any, error) {
			switch name {
			case "query_events", "host_alerts":
				entered <- name
				if len(entered) >= 2 {
					barrierOnce.Do(func() { close(release) })
				}
				select {
				case <-release:
				case <-time.After(2 * time.Second):
					return nil, errors.New("只读工具未能并发执行，触发屏障超时")
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				return map[string]any{
					"status":    "ok",
					"returned":  1,
					"truncated": false,
					"items": []map[string]any{{
						"event_id": uuid.NewString(),
						"ts":       time.Now().UTC().Format(time.RFC3339),
						"source":   "agent",
					}},
				}, nil
			case "ask_controller":
				return map[string]any{
					"status":          "ok",
					"answered":        false,
					"question_status": "queued",
					"question_ref":    "Q-TEST1234",
					"question_id":     uuid.NewString(),
					"kind":            "owner",
					"subject_kind":    "domain",
					"subject":         "ops.example.com",
					"merged":          false,
					"asked_count":     1,
				}, nil
			default:
				return nil, fmt.Errorf("未预期的工具调用: %s", name)
			}
		},
	}

	timing := &runTiming{}
	answer, model, keepSID, err := e.investigateWithSolaris(t.Context(), inc, nil, "# 事件: web-01 异常外联", "initial", "run-1", timing)
	if err != nil {
		t.Fatalf("investigateWithSolaris 失败: %v", err)
	}
	if model != "triage-model" {
		t.Fatalf("模型名不符: got %q, want triage-model", model)
	}
	if keepSID != triageSessionID(inc.ID, IncidentEvidenceKey(inc)) {
		t.Fatalf("可疑+有待答问题应保留当前 EvidenceKey 会话，实际 keepSID=%q", keepSID)
	}
	if sawMidSystem.Load() {
		t.Fatal("检测到对话历史中途存在多条 role=system 消息，破坏远端前缀 KV 缓存")
	}
	if !sawEmbeddedEvidence.Load() {
		t.Fatal("工具回执缺少内联 evidence_id / evidence_facts 台账元数据")
	}

	var verdict struct {
		Verdict             string                  `json:"verdict"`
		Actions             []string                `json:"actions"`
		QueryEvidence       []queryEvidence         `json:"query_evidence"`
		ControllerQuestions []ControllerQuestionRef `json:"controller_questions"`
		Observations        []evidenceObservation   `json:"evidence_observations"`
	}
	if err := json.Unmarshal([]byte(answer), &verdict); err != nil {
		t.Fatalf("解析结论失败: %v (%s)", err, answer)
	}
	if verdict.Verdict != "suspicious" {
		t.Fatalf("verdict 不符: %q", verdict.Verdict)
	}
	if len(verdict.Actions) != 2 {
		t.Fatalf("服务端应根据 action_codes 生成 2 条 actions，实际 %d", len(verdict.Actions))
	}
	if len(verdict.QueryEvidence) != 3 {
		t.Fatalf("应记录 3 条 query_evidence，实际 %d", len(verdict.QueryEvidence))
	}
	if len(verdict.ControllerQuestions) != 1 || verdict.ControllerQuestions[0].Ref != "Q-TEST1234" {
		t.Fatalf("controller_questions 不符: %+v", verdict.ControllerQuestions)
	}
	if len(verdict.Observations) != 2 {
		t.Fatalf("evidence_observations 应有 2 条，实际 %d", len(verdict.Observations))
	}

	snap := timing.snapshot()
	if snap.bounces != 1 {
		t.Fatalf("应记录 1 次校验退回自修正，实际 %d", snap.bounces)
	}
	if snap.cacheRead == 0 || snap.reasoning == 0 {
		t.Fatalf("五维 Token 统计缺失: cacheRead=%d reasoning=%d", snap.cacheRead, snap.reasoning)
	}
	if usageEvents.Load() != 4 {
		t.Fatalf("应上报 4 次 triage 用量事件，实际 %d", usageEvents.Load())
	}
	parallelRecorded := false
	for _, d := range snap.tools {
		if d["parallel"] == true {
			parallelRecorded = true
		}
	}
	if !parallelRecorded {
		t.Fatalf("tool_details 未记录并发执行标记: %+v", snap.tools)
	}
}

// TestSolarisTriageCompositeDelegationSharedLedger 验证复合事件按需启用子专家委派、
// 子专家共享同一份服务端证据台账，以及主协调者直接引用子专家产出的 query-1 完成最终定性。
func TestSolarisTriageCompositeDelegationSharedLedger(t *testing.T) {
	assetA, assetB := uuid.New(), uuid.New()
	singleInc := &ent.Incident{
		ID:        uuid.New(),
		CreatedAt: time.Now().UTC(),
		Graph:     json.RawMessage(fmt.Sprintf(`{"nodes":[{"id":"asset:%s","type":"asset","label":"web-a"}],"edges":[]}`, assetA)),
	}
	if isCompositeIncident(singleInc, []*ent.Alert{{AssetID: &assetA, RuleID: "sigma-1"}}) {
		t.Fatal("单主机单告警事件不应判定为复合事件")
	}

	compositeInc := &ent.Incident{
		ID:        uuid.New(),
		CreatedAt: time.Now().UTC(),
		Graph: json.RawMessage(fmt.Sprintf(
			`{"nodes":[{"id":"asset:%s","type":"asset","label":"web-a"},{"id":"asset:%s","type":"asset","label":"db-b"}],"edges":[{"from":"asset:%s","to":"asset:%s","rel":"lateral"}]}`,
			assetA, assetB, assetA, assetB,
		)),
	}
	if !isCompositeIncident(compositeInc, []*ent.Alert{{AssetID: &assetA}, {AssetID: &assetB}}) {
		t.Fatal("带 lateral 边的多主机事件必须判定为复合事件")
	}

	var rootStep atomic.Int32
	var childStep atomic.Int32
	var spawnedCID atomic.Value

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req chatReqPayload
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		sysMsg, _ := req.Messages[0]["content"].(string)
		isSpecialist := strings.Contains(sysMsg, "只读专项调查员（xdr-triage-specialist）")

		if isSpecialist {
			switch childStep.Add(1) {
			case 1:
				writeTriageToolCallsSSE(w, []sseToolCall{{
					ID:   "spec_q1",
					Name: "query_events",
					Args: `{"keyword":"bash -i","hours":24}`,
				}}, 180, 30, 0, 5)
			default:
				writeTriageToolCallsSSE(w, []sseToolCall{{
					ID:   "spec_submit",
					Name: "submit_turn_output",
					Args: `{"scope":"db-b 进程与外联排查","risk_signal":"malicious","summary":"在 db-b 查得交互式反弹 shell 记录。","evidence_ids":["query-1"],"gaps":"仅查询最近 24 小时热表"}`,
				}}, 220, 40, 120, 8)
			}
			return
		}

		// 从 tool 响应中提取刚生成的子对话 conversationId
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
			writeTriageToolCallsSSE(w, []sseToolCall{{
				ID:   "root_spawn",
				Name: "conversation_spawn",
				Args: `{"profileId":"xdr-triage-specialist","prompt":"排查横向目标主机 db-b 的可疑反弹 shell 活动"}`,
			}}, 300, 40, 0, 10)
		case 2:
			cid, _ := spawnedCID.Load().(string)
			args, _ := json.Marshal(map[string]any{"conversationIds": []string{cid}, "wait": true})
			writeTriageToolCallsSSE(w, []sseToolCall{{
				ID:   "root_obs",
				Name: "conversation_observe",
				Args: string(args),
			}}, 380, 30, 260, 10)
		default:
			// 主协调者直接引用子专家产出的 query-1！
			writeTriageToolCallsSSE(w, []sseToolCall{{
				ID:   "root_submit",
				Name: "submit_turn_output",
				Args: `{"verdict":"malicious","confidence":93,"summary":"web-a 横向至 db-b 并建立反弹 shell，确认恶意入侵\n子专家通过 query-1 查证 db-b 反弹 shell 原始事件，结合横向边确认攻击链成立。","kill_chain":["web-a 向 db-b 横向移动","db-b 执行反弹 shell"],"action_codes":["review_response","preserve_evidence"],"evidence_claims":[{"evidence_id":"query-1","field":"returned","value":1}]}`,
			}}, 460, 70, 350, 15)
		}
	}))
	defer srv.Close()

	rt := newTestTriageRuntime(t, airuntime.Config{
		BaseURL:  srv.URL,
		Model:    "composite-model",
		APIKey:   "sk-comp",
		Protocol: airuntime.ProtocolChatCompletions,
	}, nil)

	e := &Engine{
		Runtime: rt,
		scopeMu: &sync.Mutex{},
		toolExecOverride: func(_ context.Context, name, _ string) (any, error) {
			if name != "query_events" {
				return nil, fmt.Errorf("未预期工具: %s", name)
			}
			return map[string]any{
				"status":    "ok",
				"returned":  1,
				"truncated": false,
				"items": []map[string]any{{
					"event_id": uuid.NewString(),
					"asset_id": assetB.String(),
					"ts":       time.Now().UTC().Format(time.RFC3339),
					"source":   "agent",
				}},
			}, nil
		},
	}

	timing := &runTiming{}
	answer, _, keepSID, err := e.investigateWithSolaris(
		t.Context(),
		compositeInc,
		[]*ent.Alert{{AssetID: &assetA}, {AssetID: &assetB}},
		"# 复合横向移动事件",
		"initial",
		"run-comp-1",
		timing,
	)
	if err != nil {
		t.Fatalf("复合事件研判失败: %v", err)
	}
	wantSID := triageSessionID(compositeInc.ID, IncidentEvidenceKey(compositeInc))
	if keepSID != wantSID {
		t.Fatalf("归档策略下终态 malicious 应保留会话供 Trace 与 Copilot 追问，实际 keepSID=%q want=%q", keepSID, wantSID)
	}
	trace, traceErr := rt.ProjectEntityTrace(t.Context(), "incident", compositeInc.ID.String(), []airuntime.SessionBindingRef{{
		Stage:            "triage",
		SolarisSessionID: keepSID,
		Model:            "composite-model",
		Status:           "archived",
		CreatedAt:        time.Now(),
		UpdatedAt:        time.Now(),
	}})
	if traceErr != nil || !trace.HasTrace {
		t.Fatalf("无锁 ProjectEntityTrace 失败: err=%v trace=%+v", traceErr, trace)
	}
	if len(trace.Timeline.Agents) < 2 || len(trace.Timeline.Handoffs) < 1 {
		t.Fatalf("复合事件 Trace 应包含主协调者与持久化子专家及委派边: agents=%d handoffs=%d", len(trace.Timeline.Agents), len(trace.Timeline.Handoffs))
	}

	var verdict struct {
		Verdict            string              `json:"verdict"`
		QueryEvidence      []queryEvidence     `json:"query_evidence"`
		SpecialistFindings []SpecialistFinding `json:"specialist_findings"`
	}
	if err := json.Unmarshal([]byte(answer), &verdict); err != nil {
		t.Fatalf("解析复合事件结论失败: %v", err)
	}
	if verdict.Verdict != "malicious" {
		t.Fatalf("verdict 不符: %q", verdict.Verdict)
	}
	if len(verdict.QueryEvidence) != 1 || verdict.QueryEvidence[0].ID != "query-1" {
		t.Fatalf("应共享子专家产出的 query-1: %+v", verdict.QueryEvidence)
	}
	if len(verdict.SpecialistFindings) != 1 || verdict.SpecialistFindings[0].Scope != "db-b 进程与外联排查" {
		t.Fatalf("specialist_findings 不符: %+v", verdict.SpecialistFindings)
	}
	snap := timing.snapshot()
	if snap.delegations != 1 {
		t.Fatalf("delegation_count 应为 1，实际 %d", snap.delegations)
	}
	if len(snap.tools) != 1 || snap.tools[0]["conversation_id"] == "" || snap.tools[0]["parallel"] != true {
		t.Fatalf("子专家工具调用应标记 conversation_id 与 parallel: %+v", snap.tools)
	}
}

// TestSolarisTriageSessionIsolationAndFollowupReuse 验证：
// 1. 同一 EvidenceKey 下的 autonomy_followup 经 PostToInbox 复用既有会话，且新工具顺延编号 query-2 不与上轮 query-1 冲突；
// 2. EvidenceAt 变化后产生全新会话 ID，历史中不包含旧轮结论，消除旧结论锚定。
func TestSolarisTriageSessionIsolationAndFollowupReuse(t *testing.T) {
	var turn atomic.Int32
	var followupSawPriorContext atomic.Bool
	var newEvidenceSawOldContext atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req chatReqPayload
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		joinedBytes, _ := json.Marshal(req.Messages)
		joined := string(joinedBytes)

		switch turn.Add(1) {
		case 1:
			// Turn 1（证据版本 v1）：查 query-1
			writeTriageToolCallsSSE(w, []sseToolCall{{ID: "t1_q1", Name: "query_events", Args: `{"keyword":"v1"}`}}, 100, 20, 0, 0)
		case 2:
			// Turn 1 收口：suspicious（会话保留）
			writeTriageToolCallsSSE(w, []sseToolCall{{
				ID:   "t1_sub",
				Name: "submit_turn_output",
				Args: `{"verdict":"suspicious","confidence":60,"summary":"v1 初判可疑标记_UNIQUE_V1\n需后续跟进。","kill_chain":[],"action_codes":["monitor"],"evidence_claims":[{"evidence_id":"query-1","field":"returned","value":1}]}`,
			}}, 150, 30, 80, 0)
		case 3:
			// Turn 2（同 v1 autonomy_followup）：应当能看到 Turn 1 的历史，并查新工具（期望获得 query-2）
			if strings.Contains(joined, "UNIQUE_V1") {
				followupSawPriorContext.Store(true)
			}
			writeTriageToolCallsSSE(w, []sseToolCall{{ID: "t2_q2", Name: "query_events", Args: `{"keyword":"v1-followup"}`}}, 200, 20, 150, 0)
		case 4:
			// Turn 2 收口：同时引用上轮恢复的 query-1 与本轮新增的 query-2！
			writeTriageToolCallsSSE(w, []sseToolCall{{
				ID:   "t2_sub",
				Name: "submit_turn_output",
				Args: `{"verdict":"benign","confidence":88,"summary":"复查确认良性\n结合上轮 query-1 与本轮 query-2 确认合法运维。","kill_chain":[],"action_codes":["review_closure"],"evidence_claims":[{"evidence_id":"query-1","field":"returned","value":1},{"evidence_id":"query-2","field":"returned","value":1}]}`,
			}}, 260, 40, 210, 0)
		default:
			// Turn 3（新 EvidenceAt -> v2）：必须隔离，绝不能看到 UNIQUE_V1！
			if strings.Contains(joined, "UNIQUE_V1") {
				newEvidenceSawOldContext.Store(true)
			}
			writeTriageToolCallsSSE(w, []sseToolCall{{
				ID:   "t3_sub",
				Name: "submit_turn_output",
				Args: `{"verdict":"malicious","confidence":91,"summary":"新证据版本独立确认恶意\n全新会话无历史锚定。","kill_chain":["新增后门落盘"],"action_codes":["review_response"]}`,
			}}, 120, 35, 0, 0)
		}
	}))
	defer srv.Close()

	rt := newTestTriageRuntime(t, airuntime.Config{
		BaseURL:  srv.URL,
		Model:    "reuse-model",
		APIKey:   "sk-reuse",
		Protocol: airuntime.ProtocolChatCompletions,
	}, nil)

	e := &Engine{
		Runtime: rt,
		scopeMu: &sync.Mutex{},
		toolExecOverride: func(_ context.Context, _, _ string) (any, error) {
			return map[string]any{"status": "ok", "returned": 1, "truncated": false}, nil
		},
	}

	inc := &ent.Incident{ID: uuid.New(), CreatedAt: time.Now().UTC().Truncate(time.Second)}

	// 1. 初次研判（suspicious -> 保留 sid1）
	ans1, _, keep1, err := e.investigateWithSolaris(t.Context(), inc, nil, "# v1 初始上下文", "initial", "run-1", &runTiming{})
	if err != nil {
		t.Fatalf("Turn 1 失败: %v", err)
	}
	if keep1 == "" {
		t.Fatal("Turn 1 判 suspicious 应保留会话")
	}
	inc.AiVerdict = json.RawMessage(ans1)

	// 2. 同 EvidenceKey 下的 autonomy_followup -> 通过 PostToInbox 复用 sid1
	ans2, _, _, err := e.investigateWithSolaris(t.Context(), inc, nil, "# v1 跟进上下文", "autonomy_followup", "run-2", &runTiming{})
	if err != nil {
		t.Fatalf("Turn 2 (autonomy_followup) 失败: %v", err)
	}
	if !followupSawPriorContext.Load() {
		t.Fatal("同 EvidenceKey 下的 autonomy_followup 未能复用既有会话历史")
	}
	var v2 struct {
		QueryEvidence []queryEvidence `json:"query_evidence"`
	}
	_ = json.Unmarshal([]byte(ans2), &v2)
	if len(v2.QueryEvidence) != 2 || v2.QueryEvidence[0].ID != "query-1" || v2.QueryEvidence[1].ID != "query-2" {
		t.Fatalf("复查后证据编号应顺延为 query-1, query-2，实际: %+v", v2.QueryEvidence)
	}

	// 3. 新证据到来（EvidenceAt 推进）-> 全新 sid2，绝不继承旧结论历史
	evAt := inc.CreatedAt.Add(5 * time.Minute)
	inc.EvidenceAt = &evAt
	if triageSessionID(inc.ID, IncidentEvidenceKey(inc)) == keep1 {
		t.Fatal("EvidenceAt 变化后会话 ID 必须变更")
	}
	if _, _, _, err := e.investigateWithSolaris(t.Context(), inc, nil, "# v2 新证据上下文", "evidence", "run-3", &runTiming{}); err != nil {
		t.Fatalf("Turn 3 (new evidence) 失败: %v", err)
	}
	if newEvidenceSawOldContext.Load() {
		t.Fatal("新 EvidenceKey 研判错误继承了旧版本会话历史，违背防锚定隔离原则")
	}
}

// TestSolarisTriageFailoverAndTimeoutMapping 验证：
// 1. 主模型返回 402 时按冷却策略自动切换备用模型并成功产出结论；
// 2. 全部候选推理超时时返回 *LLMTransportError{Timeout > 0}，保持 retryLater / inference_timeout 语义。
func TestSolarisTriageFailoverAndTimeoutMapping(t *testing.T) {
	t.Run("failover_on_402", func(t *testing.T) {
		var primaryHits, backupHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req chatReqPayload
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.Model == "primary-bad" {
				primaryHits.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusPaymentRequired)
				_, _ = w.Write([]byte(`{"error":{"message":"insufficient balance"}}`))
				return
			}
			backupHits.Add(1)
			writeTriageToolCallsSSE(w, []sseToolCall{{
				ID:   "bk_sub",
				Name: "submit_turn_output",
				Args: `{"verdict":"benign","confidence":90,"summary":"备用模型完成良性研判\n单条低危探测无后续动作。","kill_chain":[],"action_codes":["review_closure"]}`,
			}}, 100, 30, 0, 0)
		}))
		defer srv.Close()

		rt := newTestTriageRuntime(t, airuntime.Config{
			BaseURL:        srv.URL,
			Model:          "primary-bad",
			APIKey:         "sk-primary",
			Protocol:       airuntime.ProtocolChatCompletions,
			FallbackModels: "backup-good",
		}, nil)

		e := &Engine{Runtime: rt, scopeMu: &sync.Mutex{}}
		inc := &ent.Incident{ID: uuid.New(), CreatedAt: time.Now().UTC()}
		_, usedModel, _, err := e.investigateWithSolaris(t.Context(), inc, nil, "# 故障切换测试", "initial", "run-fo", &runTiming{})
		if err != nil {
			t.Fatalf("故障切换失败: %v", err)
		}
		if usedModel != "backup-good" || primaryHits.Load() == 0 || backupHits.Load() == 0 {
			t.Fatalf("模型切换不符: usedModel=%q primaryHits=%d backupHits=%d", usedModel, primaryHits.Load(), backupHits.Load())
		}
		if !rt.Cooldown().IsCooling("primary/primary-bad") {
			t.Fatal("主模型 402 失败后应进入冷却表")
		}
	})

	t.Run("timeout_maps_to_LLMTransportError", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(3 * time.Second):
			case <-r.Context().Done():
			}
		}))
		defer srv.Close()

		rt := newTestTriageRuntime(t, airuntime.Config{
			BaseURL:  srv.URL,
			Model:    "slow-model",
			APIKey:   "sk-slow",
			Protocol: airuntime.ProtocolChatCompletions,
		}, nil)

		e := &Engine{
			Runtime:        rt,
			AttemptTimeout: 250 * time.Millisecond,
			scopeMu:        &sync.Mutex{},
		}
		inc := &ent.Incident{ID: uuid.New(), CreatedAt: time.Now().UTC()}
		_, _, _, err := e.investigateWithSolaris(t.Context(), inc, nil, "# 超时映射测试", "initial", "run-to", &runTiming{})
		var transport *LLMTransportError
		if !errors.As(err, &transport) || transport.Timeout <= 0 {
			t.Fatalf("超时应映射为带 Timeout>0 的 *LLMTransportError，实际 err=%T (%v)", err, err)
		}
	})
}

func TestSolarisEvaluateSnapshotWithRuntime(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeTriageToolCallsSSE(w, []sseToolCall{{
			ID:   "eval_sub",
			Name: "submit_turn_output",
			Args: `{"verdict":"suspicious","confidence":68,"summary":"离线快照确认存在待核实告警\n引用 query-1 返回条数。","kill_chain":[],"action_codes":["verify_source"],"evidence_claims":[{"evidence_id":"query-1","field":"returned","value":2}]}`,
		}}, 90, 25, 0, 0)
	}))
	defer srv.Close()

	rt := newTestTriageRuntime(t, airuntime.Config{
		BaseURL:  srv.URL,
		Model:    "eval-model",
		APIKey:   "sk-eval",
		Protocol: airuntime.ProtocolChatCompletions,
	}, nil)

	raw, err := EvaluateSnapshotWithRuntime(t.Context(), rt, "# 离线快照证据", EvidenceSnapshot{
		Tool:   "query_events",
		Result: json.RawMessage(`{"status":"ok","returned":2,"truncated":false}`),
	})
	if err != nil {
		t.Fatalf("EvaluateSnapshotWithRuntime 失败: %v", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("解码离线评测结果失败: %v", err)
	}
	if obj["verdict"] != "suspicious" {
		t.Fatalf("离线评测 verdict 不符: %v", obj["verdict"])
	}
	if actions, ok := obj["actions"].([]any); !ok || len(actions) != 1 {
		t.Fatalf("离线评测应生成服务端 actions: %v", obj["actions"])
	}
}

func TestSolarisTriageOutage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(402)
		_, _ = w.Write([]byte(`{"error":{"type":"insufficient_balance_error","message":"PRIVATE"}}`))
	}))
	defer srv.Close()
	rt := newTestTriageRuntime(t, airuntime.Config{BaseURL: srv.URL, Model: "primary", APIKey: "test", Protocol: airuntime.ProtocolChatCompletions}, nil)
	e := &Engine{Runtime: rt, scopeMu: &sync.Mutex{}}
	_, _, _, err := e.investigateWithSolaris(t.Context(), &ent.Incident{ID: uuid.New()}, nil, "test", "initial", "run", &runTiming{})
	if err == nil || strings.Contains(err.Error(), "PRIVATE") || !strings.Contains(err.Error(), "余额") {
		t.Fatalf("未识别断服或泄露上游原文: %v", err)
	}
}
