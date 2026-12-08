package eventai

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/internal/airuntime"
)

func TestExplainWithRuntimeFiltersUnknownCandidates(t *testing.T) {
	validID := uuid.New()
	bogusID := uuid.New()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		args, _ := json.Marshal(map[string]any{
			"verdict": "suspicious",
			"title":   "异常外连脚本执行",
			"summary": "进程拉起 curl 请求未知公网地址。",
			"points":  []string{"父进程为 web 服务"},
			"related": []map[string]any{
				{"id": validID.String(), "why": "同一进程发起连接"},
				{"id": bogusID.String(), "why": "模型虚构的 ID，应被服务端过滤"},
			},
			"next": []string{"核实该公网地址归属"},
		})
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		c1, _ := json.Marshal(map[string]any{
			"id":     "c1",
			"object": "chat.completion.chunk",
			"choices": []map[string]any{{
				"index": 0,
				"delta": map[string]any{
					"role": "assistant",
					"tool_calls": []map[string]any{{
						"index":    0,
						"id":       "call_1",
						"type":     "function",
						"function": map[string]any{"name": "submit_turn_output", "arguments": string(args)},
					}},
				},
			}},
		})
		c2, _ := json.Marshal(map[string]any{
			"id":      "c1",
			"object":  "chat.completion.chunk",
			"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "tool_calls"}},
			"usage":   map[string]any{"prompt_tokens": 90, "completion_tokens": 30},
		})
		_, _ = fmt.Fprintf(w, "data: %s\n\ndata: %s\n\ndata: [DONE]\n\n", c1, c2)
	}))
	defer srv.Close()

	rt, err := airuntime.New(airuntime.Options{
		DataDir: t.TempDir(),
		Config: func(context.Context) airuntime.Config {
			return airuntime.Config{BaseURL: srv.URL, Model: "explain-m"}
		},
	})
	if err != nil {
		t.Fatalf("airuntime.New: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()

	target := &ent.Event{ID: uuid.New(), Ts: time.Now(), ClassUID: 1007, Raw: json.RawMessage(`{"process":{"cmd_line":"curl http://1.2.3.4"}}`)}
	cand := &ent.Event{ID: validID, Ts: time.Now(), ClassUID: 4001, Raw: json.RawMessage(`{"dst_endpoint":{"ip":"1.2.3.4"}}`)}
	got, err := ExplainWithRuntime(t.Context(), rt, target, map[string]any{"hostname": "web-01"}, []Group{{Relation: "process", Events: []*ent.Event{cand}}}, "zh", HotOnlyCoverage)
	if err != nil {
		t.Fatalf("ExplainWithRuntime failed: %v", err)
	}
	if got.Verdict != "suspicious" || len(got.Related) != 1 || got.Related[0].ID != validID {
		t.Fatalf("unexpected explanation: %+v", got)
	}
}
