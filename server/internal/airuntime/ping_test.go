package airuntime

import (
	"fmt"
	"net/http"
	"net/http/httptest"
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
