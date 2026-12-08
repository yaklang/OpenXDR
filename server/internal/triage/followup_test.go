package triage

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/verdictrevision"
	"openxdr/server/internal/airuntime"
)

func TestSolarisProbeAndForkSeedZeroPollution(t *testing.T) {
	var callNum atomic.Int32
	var probeSawOriginalHistory atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req chatReqPayload
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		joinedBytes, _ := json.Marshal(req.Messages)
		joined := string(joinedBytes)

		switch callNum.Add(1) {
		case 1:
			writeTriageToolCallsSSE(w, []sseToolCall{{ID: "q1", Name: "query_events", Args: `{"keyword":"nc -e"}`}}, 100, 20, 0, 0)
		case 2:
			writeTriageToolCallsSSE(w, []sseToolCall{{
				ID:   "sub1",
				Name: "submit_turn_output",
				Args: `{"verdict":"malicious","confidence":93,"summary":"TOKEN_ORIG_EVIDENCE_42 确认反弹 shell\n工具 query-1 返回真实外联。","kill_chain":["执行反弹 shell"],"action_codes":["review_response"],"evidence_claims":[{"evidence_id":"query-1","field":"returned","value":1}]}`,
			}}, 160, 40, 90, 0)
		default:
			// Probe 与 ForkSeed 均应命中原会话历史中的 TOKEN_ORIG_EVIDENCE_42
			if strings.Contains(joined, "TOKEN_ORIG_EVIDENCE_42") {
				probeSawOriginalHistory.Store(true)
			}
			// 返回纯文本 SSE（RunProbe 无结构化工具调用）
			w.Header().Set("Content-Type", "text/event-stream")
			flusher, _ := w.(http.Flusher)
			chunk1 := `{"id":"p1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","content":"已基于 query-1 核实反弹 shell 依据。"},"finish_reason":null}]}`
			chunk2 := `{"id":"p1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":180,"completion_tokens":18,"prompt_tokens_details":{"cached_tokens":150}}}`
			_, _ = w.Write([]byte("data: " + chunk1 + "\n\ndata: " + chunk2 + "\n\ndata: [DONE]\n\n"))
			if flusher != nil {
				flusher.Flush()
			}
		}
	}))
	defer srv.Close()

	rt := newTestTriageRuntime(t, airuntime.Config{
		BaseURL:  srv.URL,
		Model:    "probe-model",
		APIKey:   "sk-probe",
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
	_, _, sid, err := e.investigateWithSolaris(t.Context(), inc, nil, "# 事件: web-01 反弹 shell", "initial", "r1", &runTiming{})
	if err != nil {
		t.Fatalf("初始研判失败: %v", err)
	}

	// 1. 只读 Probe 应复用历史且不写入新 turn
	probeRes, err := e.ProbeSession(t.Context(), sid, "main", "请解释为什么判定恶意？")
	if err != nil {
		t.Fatalf("ProbeSession 失败: %v", err)
	}
	if !probeSawOriginalHistory.Load() {
		t.Fatal("ProbeSession 未复用原研判会话历史前缀")
	}
	if !strings.Contains(probeRes.Answer, "query-1") {
		t.Fatalf("ProbeSession 回答不符合预期: %q", probeRes.Answer)
	}

	// 2. 零拷贝 ForkSeed 应产出独立目标会话与交接摘要
	forkSID := "fork-test-" + uuid.NewString()[:8]
	seedRes, err := e.ForkSeedSession(t.Context(), sid, forkSID, "继续检查 crontab")
	if err != nil {
		t.Fatalf("ForkSeedSession 失败: %v", err)
	}
	if !seedRes.Forked || seedRes.SeedContext == "" {
		t.Fatalf("ForkSeedSession 未产出有效交接摘要: %+v", seedRes)
	}
}

func TestBuildRevisionChangeSummary(t *testing.T) {
	prev := &ent.VerdictRevision{
		Verdict:     "suspicious",
		Confidence:  62,
		VerdictJSON: json.RawMessage(`{"kill_chain":[],"query_evidence":[{"id":"q1"}]}`),
	}
	cur := parsedVerdictMeta{
		Verdict:       "malicious",
		Confidence:    91,
		KillChain:     []string{"初始入侵", "横向移动"},
		QueryEvidence: []json.RawMessage{json.RawMessage(`{}`), json.RawMessage(`{}`), json.RawMessage(`{}`)},
	}
	got := buildRevisionChangeSummary(prev, cur, verdictrevision.SourceEnrichment, "")
	for _, want := range []string{"定性 suspicious → malicious", "置信度 62 → 91", "新增取证记录 2 条", "补充攻击链 2 步"} {
		if !strings.Contains(got, want) {
			t.Fatalf("change_summary 缺少 %q，实际: %s", want, got)
		}
	}
}
