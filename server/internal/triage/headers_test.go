package triage

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"openxdr/server/internal/modelroute"
)

func TestCustomHeadersOnPrimaryAndFallback(t *testing.T) {
	t.Run("primary", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			vals := r.Header.Values("X-Empty")
			if r.Header.Get("X-Tenant") != "tenant-a" || r.Header.Get("Authorization") != "Bearer primary-key" || len(vals) != 1 || vals[0] != "" {
				http.Error(w, "bad headers", http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"OK"}}]}`))
		}))
		defer srv.Close()
		l := NewLLM(srv.URL, "m1", "primary-key", time.Second)
		l.Headers = func() []modelroute.Header {
			return []modelroute.Header{
				{Name: "X-Tenant", Value: "tenant-a"},
				{Name: "X-Empty", Value: ""},
				// 即使调用方误传鉴权头，也不能覆盖协议层的真实密钥
				{Name: "Authorization", Value: "Bearer wrong"},
			}
		}
		if msg, err := l.Chat(context.Background(), nil, nil); err != nil || msg.Content != "OK" {
			t.Fatalf("主端点自定义请求头未生效: %q %v", msg.Content, err)
		}
	})

	t.Run("fallback", func(t *testing.T) {
		primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Primary") != "primary-h" {
				t.Error("主端点请求头缺失")
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer primary.Close()
		backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Backup") != "backup-h" || r.Header.Get("Authorization") != "Bearer backup-key" {
				t.Errorf("备用端点请求头或密钥错误: %v", r.Header)
			}
			if r.Header.Get("X-Primary") != "" {
				t.Error("主端点请求头不应泄露到备用端点")
			}
			_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"OK"}}]}`))
		}))
		defer backup.Close()
		l := NewLLM(primary.URL, "primary-model", "primary-key", time.Second)
		l.Headers = func() []modelroute.Header {
			return []modelroute.Header{{Name: "X-Primary", Value: "primary-h"}}
		}
		l.FallbackEndpoints = func() []modelroute.Endpoint {
			return []modelroute.Endpoint{{BaseURL: backup.URL, APIKey: "backup-key", Model: "backup-model",
				Headers: []modelroute.Header{{Name: "X-Backup", Value: "backup-h"}}}}
		}
		if msg, err := l.Chat(context.Background(), nil, nil); err != nil || msg.Content != "OK" {
			t.Fatalf("切换到备用端点失败: %q %v", msg.Content, err)
		}
	})
}
