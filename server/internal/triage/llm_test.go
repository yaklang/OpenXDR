package triage

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// GLM 的模板参数不发给其他模型；输出上限对所有端点生效
func TestNoThinkingOnlyForGLM(t *testing.T) {
	for _, c := range []struct {
		model string
		want  bool
	}{{"GLM-5.3-Flash", true}, {"zai/glm-4.6", true}, {"qwen3", false}, {"gpt-glmish", false}} {
		var got map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewDecoder(r.Body).Decode(&got)
			_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"{}"}}]}`))
		}))
		l := NewLLM(srv.URL, c.model, "", time.Second)
		l.NoThinking, l.MaxTokens = true, 2048
		if _, err := l.Chat(context.Background(), []Message{{Role: "user", Content: "x"}}, nil); err != nil {
			t.Fatal(err)
		}
		srv.Close()
		if _, ok := got["chat_template_kwargs"]; ok != c.want || got["max_tokens"] != float64(2048) {
			t.Errorf("%s: kwargs=%v max_tokens=%v", c.model, got["chat_template_kwargs"], got["max_tokens"])
		}
	}
}

// 控制台覆盖模型后，关闭思考仍使用实际模型对应的协议。
func TestDeepSeekNoThinking(t *testing.T) {
	for _, model := range []string{"deepseek-flash", "deepseek-v4-flash", "deepseek-v4-pro", "deepseek/deepseek-flash", "deepseek-r1", "qwen3"} {
		for _, disabled := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/%t", model, disabled), func(t *testing.T) {
				var got map[string]any
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
						t.Error(err)
					}
					_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"{}"}}]}`))
				}))
				defer srv.Close()
				l := NewLLM(srv.URL, "GLM-5.3-Flash", "", time.Second)
				l.Endpoint = func() (string, string, string) { return srv.URL, model, "" }
				l.NoThinking = disabled
				if _, err := l.Chat(context.Background(), []Message{{Role: "user", Content: "x"}}, nil); err != nil {
					t.Fatal(err)
				}
				want := disabled && model != "deepseek-r1" && model != "qwen3"
				thinking, ok := got["thinking"].(map[string]any)
				if ok != want || (want && thinking["type"] != "disabled") {
					t.Errorf("thinking=%v, want disabled=%t", got["thinking"], want)
				}
				if _, ok := got["chat_template_kwargs"]; ok {
					t.Fatal("DeepSeek 请求不应携带 GLM 模板参数")
				}
			})
		}
	}
}

// 自部署 vLLM 的路径型模型名：开关打开才发两种模板参数，已识别的模型仍走各自协议
func TestTemplateNoThinking(t *testing.T) {
	defer func(v bool) { templateNoThinking = v }(templateNoThinking)
	for _, c := range []struct {
		model   string
		enabled bool
		want    bool
	}{{"/model", true, true}, {"/model", false, false}, {"deepseek-v4-flash", true, false}} {
		var got map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewDecoder(r.Body).Decode(&got)
			_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"{}"}}]}`))
		}))
		templateNoThinking = c.enabled
		l := NewLLM(srv.URL, c.model, "", time.Second)
		l.NoThinking = true
		if _, err := l.Chat(context.Background(), []Message{{Role: "user", Content: "x"}}, nil); err != nil {
			t.Fatal(err)
		}
		srv.Close()
		kwargs, ok := got["chat_template_kwargs"].(map[string]any)
		if ok != c.want || (ok && (kwargs["thinking"] != false || kwargs["enable_thinking"] != false)) {
			t.Errorf("%s enabled=%t: kwargs=%v", c.model, c.enabled, got["chat_template_kwargs"])
		}
	}
}

func TestLLMDynamicTimeoutRetriesAndMaxOutputClamp(t *testing.T) {
	attempts := 0
	var gotMaxTokens float64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		gotMaxTokens, _ = body["max_tokens"].(float64)
		attempts++
		if attempts == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"ok"}}]}`))
	}))
	defer srv.Close()

	l := NewLLM(srv.URL, "qwen3", "", 0)
	l.MaxTokens = 16384
	l.MaxOutputTokens = func() int { return 2048 }
	l.RequestTimeout = func() time.Duration { return 5 * time.Second }
	l.MaxRetries = func() int { return 1 }

	msg, err := l.Chat(t.Context(), []Message{{Role: "user", Content: "hi"}}, nil)
	if err != nil {
		t.Fatalf("expected retry to succeed: %v", err)
	}
	if msg.Content != "ok" || attempts != 2 || gotMaxTokens != 2048 || l.Timeout() != 5*time.Second {
		t.Fatalf("unexpected behavior: content=%q attempts=%d max_tokens=%v timeout=%v", msg.Content, attempts, gotMaxTokens, l.Timeout())
	}
}
