package findingreview

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/findings"
)

func writeToolSSE(w http.ResponseWriter, callID, args string) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	chunk1, _ := json.Marshal(map[string]any{
		"id":     "c1",
		"object": "chat.completion.chunk",
		"choices": []map[string]any{{
			"index": 0,
			"delta": map[string]any{
				"role": "assistant",
				"tool_calls": []map[string]any{{
					"index": 0,
					"id":    callID,
					"type":  "function",
					"function": map[string]any{
						"name":      "submit_turn_output",
						"arguments": args,
					},
				}},
			},
		}},
	})
	chunk2, _ := json.Marshal(map[string]any{
		"id":     "c1",
		"object": "chat.completion.chunk",
		"choices": []map[string]any{{
			"index":         0,
			"delta":         map[string]any{},
			"finish_reason": "tool_calls",
		}},
		"usage": map[string]any{"prompt_tokens": 80, "completion_tokens": 25},
	})
	_, _ = fmt.Fprintf(w, "data: %s\n\ndata: %s\n\ndata: [DONE]\n\n", chunk1, chunk2)
}

// 验证 findingreview 接入 Solaris OutputValidateFn 后，引文造假会被步内驳回并在同轮自动修正。
func TestReviewWithRuntimeOutputValidateBounce(t *testing.T) {
	cmdID := uuid.New()
	assetID := uuid.New()
	now := time.Now()
	cmdText := "systemctl status nginx"
	stdout := "● nginx.service - A high performance web server\n     Active: active (running) since Tue 2026-12-08 10:00:00 UTC"

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n == 1 {
			// 第一次故意提交未出现在 stdout 中的伪造引文
			args, _ := json.Marshal(map[string]any{
				"approve": true,
				"reason":  "服务已恢复",
				"proofs":  []map[string]any{{"command_id": cmdID.String(), "quote": "Active: running fine everywhere"}},
			})
			writeToolSSE(w, "call_1", string(args))
			return
		}
		// 第二次确认收到了 OutputValidateFn 驳回反馈，再提交逐字引文
		body, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(body), "逐字复制") {
			http.Error(w, "missing validation feedback", http.StatusBadRequest)
			return
		}
		args, _ := json.Marshal(map[string]any{
			"approve": true,
			"reason":  "只读探针确认 nginx 已恢复运行",
			"proofs":  []map[string]any{{"command_id": cmdID.String(), "quote": "Active: active (running)"}},
		})
		writeToolSSE(w, "call_2", string(args))
	}))
	defer srv.Close()

	rt, err := airuntime.New(airuntime.Options{
		DataDir: t.TempDir(),
		Config: func(context.Context) airuntime.Config {
			return airuntime.Config{BaseURL: srv.URL, PiModel: "audit-model"}
		},
	})
	if err != nil {
		t.Fatalf("airuntime.New: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()

	r := &Reviewer{Runtime: rt}
	session := &ent.AgentSession{ID: uuid.New(), CreatedAt: now.Add(-time.Minute), Model: "audit-model"}
	f := &ent.Finding{ID: uuid.New(), GroupID: uuid.New(), AssetID: assetID, Key: "svc:nginx", Title: "nginx 异常退出", Detail: "nginx.service inactive", FirstSeen: now.Add(-time.Hour)}
	cmd := &ent.Command{
		ID:          cmdID,
		AssetID:     assetID,
		Kind:        "exec",
		Status:      "succeeded",
		Cmd:         &cmdText,
		Stdout:      &stdout,
		ExitCode:    new(int32(0)),
		CreatedAt:   now,
		CompletedAt: &now,
	}

	approved, reason, err := r.Review(t.Context(), session, f, []*ent.Command{cmd}, findings.Resolution{Kind: "repaired"})
	if err != nil {
		t.Fatalf("Review failed: %v", err)
	}
	if !approved || !strings.Contains(reason, "Active: active (running)") || calls.Load() != 2 {
		t.Fatalf("unexpected review outcome: approved=%v reason=%q calls=%d", approved, reason, calls.Load())
	}
}
