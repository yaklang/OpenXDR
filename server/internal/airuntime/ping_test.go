package airuntime

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTestConnectionAnthropicAndResponses(t *testing.T) {
	t.Run("anthropic-messages", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/messages" || r.Header.Get("x-api-key") != "sk-anth-ping" || r.Header.Get("anthropic-version") == "" {
				http.Error(w, "bad anthropic request", http.StatusBadRequest)
				return
			}
			writeSSEHeaders(w)
			writeSSE(w, "message_start", map[string]any{
				"type":    "message_start",
				"message": map[string]any{"id": "m1", "usage": map[string]any{"input_tokens": 8}},
			})
			writeSSE(w, "content_block_start", map[string]any{
				"type":          "content_block_start",
				"index":         0,
				"content_block": map[string]any{"type": "text", "text": ""},
			})
			writeSSE(w, "content_block_delta", map[string]any{
				"type":  "content_block_delta",
				"index": 0,
				"delta": map[string]any{"type": "text_delta", "text": "OK"},
			})
			writeSSE(w, "content_block_stop", map[string]any{"type": "content_block_stop", "index": 0})
			writeSSE(w, "message_delta", map[string]any{
				"type":  "message_delta",
				"delta": map[string]any{"stop_reason": "end_turn"},
				"usage": map[string]any{"output_tokens": 2},
			})
			writeSSE(w, "message_stop", map[string]any{"type": "message_stop"})
		}))
		defer srv.Close()

		reply, err := TestConnection(t.Context(), Config{
			BaseURL:  srv.URL,
			Protocol: ProtocolAnthropicMessages,
			APIKey:   "sk-anth-ping",
		}, "claude-test")
		if err != nil || reply != "OK" {
			t.Fatalf("TestConnection(anthropic) = (%q, %v), want (OK, nil)", reply, err)
		}
	})

	t.Run("openai-responses", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/responses" || r.Header.Get("Authorization") != "Bearer sk-resp-ping" {
				http.Error(w, "bad responses request", http.StatusBadRequest)
				return
			}
			writeSSEHeaders(w)
			writeSSE(w, "response.output_text.delta", map[string]any{
				"type":          "response.output_text.delta",
				"output_index":  0,
				"content_index": 0,
				"delta":         "OK",
			})
			writeSSE(w, "response.completed", map[string]any{
				"type": "response.completed",
				"response": map[string]any{
					"status": "completed",
					"usage":  map[string]any{"input_tokens": 5, "output_tokens": 1},
				},
			})
		}))
		defer srv.Close()

		reply, err := TestConnection(t.Context(), Config{
			BaseURL:  srv.URL,
			Protocol: ProtocolOpenAIResponses,
			APIKey:   "sk-resp-ping",
		}, "gpt-resp")
		if err != nil || reply != "OK" {
			t.Fatalf("TestConnection(responses) = (%q, %v), want (OK, nil)", reply, err)
		}
	})

	t.Run("upstream-error-propagates", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprint(w, `{"error":{"message":"invalid key"}}`)
		}))
		defer srv.Close()

		if _, err := TestConnection(t.Context(), Config{
			BaseURL:  srv.URL,
			Protocol: ProtocolAnthropicMessages,
			APIKey:   "bad",
		}, "claude-test"); err == nil {
			t.Fatal("expected unauthorized error")
		}
	})
}

// details 按 Solaris PublicDiagnostics 的结构读：上游原文在 upstream.message（先脱敏），
// transport 错误的来源与状态码在 transport 下；上游明确返回 400 的 invalid-request 可以回退。
func TestClassifyTurnFailureReadsPublicDiagnostics(t *testing.T) {
	info := ClassifyTurnFailure("invalid-request", map[string]any{
		"status":   uint64(400),
		"upstream": map[string]any{"code": "bad_param", "message": "unsupported field, api_key=sk-abcdefghijklmnopqrstuvwxyz123456"},
	})
	if !info.FailoverEligible() {
		t.Fatalf("上游 400 invalid-request 应允许回退: %+v", info)
	}
	if !strings.Contains(info.Error(), "unsupported field") || strings.Contains(info.Error(), "sk-abcdefghijklmnopqrstuvwxyz123456") {
		t.Fatalf("应带上游原因且脱敏: %s", info.Error())
	}
	if local := ClassifyTurnFailure("invalid-request", nil); local.FailoverEligible() {
		t.Fatalf("本地契约错误不应回退: %+v", local)
	}
	tr := ClassifyTurnFailure("transport", map[string]any{"transport": map[string]any{"source": "http-status", "status": uint64(502), "elapsedMs": uint64(10)}})
	if tr.Source != "http-status" || tr.Status != 502 {
		t.Fatalf("transport 诊断未读到: %+v", tr)
	}
}
