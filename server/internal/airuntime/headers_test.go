package airuntime

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"openxdr/server/internal/modelroute"
)

func TestBuildCatalogCarriesCustomHeaders(t *testing.T) {
	primaryHeaders := []modelroute.Header{{Name: "X-Tenant", Value: "tenant-a"}}
	backupHeaders := []modelroute.Header{{Name: "X-Backup", Value: "backup-b"}}
	cfg := Config{
		BaseURL: "http://primary/v1", APIKey: "pk", Model: "main", Headers: primaryHeaders,
		Providers: []ProviderConfig{{
			ID: "backup", Name: "备用", BaseURL: "http://backup/v1", APIKey: "bk", Model: "backup-model",
			Enabled: true, Headers: backupHeaders,
		}},
	}
	cat := BuildCatalog(cfg, nil, "")
	if len(cat.Providers) != 2 {
		t.Fatalf("应有两套服务: %d", len(cat.Providers))
	}
	check := func(prov map[string]any, want string) {
		ep, ok := prov["endpoint"].(map[string]any)
		if !ok {
			t.Fatalf("目录缺少 endpoint: %+v", prov)
		}
		headers, ok := ep["headers"].(map[string]any)
		if !ok || headers[want] == nil {
			t.Fatalf("目录缺少自定义请求头 %s: %+v", want, ep)
		}
	}
	check(cat.Providers[0], "X-Tenant")
	check(cat.Providers[1], "X-Backup")
	if cat.Providers[0]["endpoint"].(map[string]any)["headers"].(map[string]any)["X-Tenant"] != "tenant-a" ||
		cat.Providers[1]["endpoint"].(map[string]any)["headers"].(map[string]any)["X-Backup"] != "backup-b" {
		t.Fatal("自定义请求头的值不正确")
	}

	// 请求头值变化必须改变指纹，才能触发热更新
	cfg.Headers = []modelroute.Header{{Name: "X-Tenant", Value: "tenant-b"}}
	if BuildCatalog(cfg, nil, "").Fingerprint() == cat.Fingerprint() {
		t.Fatal("自定义请求头变化未反映到目录指纹")
	}
}

func TestBuildCatalogDefersEmptyHeadersToProtocol(t *testing.T) {
	cfg := Config{
		BaseURL: "http://primary/v1", APIKey: "pk", Model: "main",
		Headers: []modelroute.Header{{Name: "X-Tenant", Value: "tenant-a"}, {Name: "X-Empty", Value: ""}},
	}
	cat := BuildCatalog(cfg, nil, "")
	headers, _ := cat.Providers[0]["endpoint"].(map[string]any)["headers"].(map[string]any)
	if headers["X-Tenant"] != "tenant-a" {
		t.Fatalf("非空请求头应进入 Provider: %+v", headers)
	}
	if _, ok := headers["X-Empty"]; ok {
		t.Fatalf("空值请求头不应直接交给 SDK 校验: %+v", headers)
	}
	if got := cat.emptyHeaders[PrimaryProviderID]["X-Empty"]; got != "" {
		t.Fatalf("空值请求头应暂存到目录: %+v", cat.emptyHeaders)
	}
	withoutEmpty := cfg
	withoutEmpty.Headers = []modelroute.Header{{Name: "X-Tenant", Value: "tenant-a"}}
	if BuildCatalog(withoutEmpty, nil, "").Fingerprint() == cat.Fingerprint() {
		t.Fatal("空值请求头变化未反映到目录指纹")
	}
}

func TestTestConnectionSendsCustomHeadersThreeProtocols(t *testing.T) {
	headers := []modelroute.Header{{Name: "X-Tenant", Value: "tenant-a"}, {Name: "X-Custom", Value: "value-b"}, {Name: "X-Empty", Value: ""}}
	checkHeaders := func(t *testing.T, r *http.Request) bool {
		t.Helper()
		vals := r.Header.Values("X-Empty")
		if r.Header.Get("X-Tenant") != "tenant-a" || r.Header.Get("X-Custom") != "value-b" || len(vals) != 1 || vals[0] != "" {
			t.Errorf("自定义请求头未发送: %v", r.Header)
			return false
		}
		return true
	}

	t.Run("chat-completions", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/chat/completions" || r.Header.Get("Authorization") != "Bearer sk-chat" || !checkHeaders(t, r) {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			writeSSEHeaders(w)
			writeSSE(w, "", map[string]any{
				"id": "chatcmpl-1", "object": "chat.completion.chunk",
				"choices": []map[string]any{{"index": 0, "delta": map[string]any{"role": "assistant", "content": "OK"}}},
			})
			writeSSE(w, "", map[string]any{
				"id": "chatcmpl-1", "object": "chat.completion.chunk",
				"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "stop"}},
				"usage":   map[string]any{"prompt_tokens": 2, "completion_tokens": 1},
			})
			_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
		}))
		defer srv.Close()
		reply, err := TestConnection(t.Context(), Config{
			BaseURL: srv.URL, Protocol: ProtocolChatCompletions, APIKey: "sk-chat", Headers: headers,
		}, "chat-test")
		if err != nil || reply != "OK" {
			t.Fatalf("TestConnection(chat) = (%q, %v), want (OK, nil)", reply, err)
		}
	})

	t.Run("anthropic-messages", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/messages" || r.Header.Get("x-api-key") != "sk-anth" ||
				r.Header.Get("anthropic-version") == "" || !checkHeaders(t, r) {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			writeSSEHeaders(w)
			writeSSE(w, "message_start", map[string]any{
				"type": "message_start", "message": map[string]any{"id": "m1", "usage": map[string]any{"input_tokens": 8}},
			})
			writeSSE(w, "content_block_start", map[string]any{
				"type": "content_block_start", "index": 0, "content_block": map[string]any{"type": "text", "text": ""},
			})
			writeSSE(w, "content_block_delta", map[string]any{
				"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "text_delta", "text": "OK"},
			})
			writeSSE(w, "content_block_stop", map[string]any{"type": "content_block_stop", "index": 0})
			writeSSE(w, "message_delta", map[string]any{
				"type": "message_delta", "delta": map[string]any{"stop_reason": "end_turn"},
				"usage": map[string]any{"output_tokens": 2},
			})
			writeSSE(w, "message_stop", map[string]any{"type": "message_stop"})
		}))
		defer srv.Close()
		reply, err := TestConnection(t.Context(), Config{
			BaseURL: srv.URL, Protocol: ProtocolAnthropicMessages, APIKey: "sk-anth", Headers: headers,
		}, "claude-test")
		if err != nil || reply != "OK" {
			t.Fatalf("TestConnection(anthropic) = (%q, %v), want (OK, nil)", reply, err)
		}
	})

	t.Run("openai-responses", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/responses" || r.Header.Get("Authorization") != "Bearer sk-resp" || !checkHeaders(t, r) {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			writeSSEHeaders(w)
			writeSSE(w, "response.output_text.delta", map[string]any{
				"type": "response.output_text.delta", "output_index": 0, "content_index": 0, "delta": "OK",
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
			BaseURL: srv.URL, Protocol: ProtocolOpenAIResponses, APIKey: "sk-resp", Headers: headers,
		}, "gpt-resp")
		if err != nil || reply != "OK" {
			t.Fatalf("TestConnection(responses) = (%q, %v), want (OK, nil)", reply, err)
		}
	})
}
