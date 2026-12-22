package airuntime

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	solarisagent "github.com/LordCasser/solaris-agent/go/v2"
)

var errPolicyTestSchema = map[string]any{
	"type": "object",
	"properties": map[string]any{
		"ok": map[string]any{"type": "boolean"},
	},
	"required":             []string{"ok"},
	"additionalProperties": false,
}

func TestModelErrorPolicyRetriesHTTP502APIError(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Request-Id", "req-502-api-err")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"error":{"type":"api_error","message":"upstream bad gateway"}}`))
			return
		}
		writeChatSubmitToolSSE(w, "call_502", `{"ok":true}`, 50, 12, 0, 0)
	}))
	defer srv.Close()

	rt, err := New(Options{
		DataDir: t.TempDir(),
		Config: func(context.Context) Config {
			return Config{
				BaseURL:    srv.URL,
				Protocol:   ProtocolChatCompletions,
				APIKey:     "sk-test",
				Model:      "m-502",
				MaxRetries: new(1),
			}
		},
		ModelRetry: &solarisagent.ModelRetryOptions{
			MaxAttempts:      new(uint32(2)),
			InitialDelayMS:   new(uint64(10)),
			MaxDelayMS:       new(uint64(50)),
			RetryOnMidStream: new(false),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rt.Close(t.Context()) }()

	res, err := RunStructured[struct {
		OK bool `json:"ok"`
	}](t.Context(), rt, StructuredRequest{
		ProfileID:    "test-err-policy-502",
		Feature:      "test",
		SystemPrompt: "Return ok=true.",
		UserText:     "go",
		OutputSchema: errPolicyTestSchema,
	})
	if err != nil {
		t.Fatalf("HTTP 502 api_error 应经 ModelErrorPolicy 步内重试成功，实际失败: %v", err)
	}
	if !res.Value.OK || hits.Load() != 2 {
		t.Fatalf("期望命中 2 次且 ok=true，实际 hits=%d ok=%v", hits.Load(), res.Value.OK)
	}
}

func TestModelErrorPolicyFastFailsQuotaExhaustedAndClassifiesQuota(t *testing.T) {
	// 1. ClassifyTurnFailure 应把 HTTP 429 + insufficient_quota 识别为 FailureQuotaOrAuth（5m 冷却）。
	fi := ClassifyTurnFailure("rate-limit", map[string]any{
		"status": 429,
		"upstream": map[string]any{
			"type":    "insufficient_quota",
			"code":    "insufficient_quota",
			"message": "You exceeded your current quota",
		},
	})
	if fi.Kind != FailureQuotaOrAuth || fi.Cooldown != quotaAuthCooldown {
		t.Fatalf("insufficient_quota 应归类为 FailureQuotaOrAuth(%v)，实际 kind=%s cooldown=%v", quotaAuthCooldown, fi.Kind, fi.Cooldown)
	}

	// 2. 主模型返回 429 insufficient_quota 时应 0 次步内重试直接切备用模型。
	var primaryHits, backupHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Model string `json:"model"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Model == "m-primary" {
			primaryHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Request-Id", "req-quota-429")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":{"type":"insufficient_quota","code":"insufficient_quota","message":"quota exhausted"}}`))
			return
		}
		backupHits.Add(1)
		writeChatSubmitToolSSE(w, "call_quota", `{"ok":true}`, 40, 10, 0, 0)
	}))
	defer srv.Close()

	var reports []Outage
	rt, err := New(Options{
		OnAvailability: func(_ ModelScope, o Outage) { reports = append(reports, o) },
		DataDir:        t.TempDir(),
		Config: func(context.Context) Config {
			return Config{
				BaseURL:        srv.URL,
				Protocol:       ProtocolChatCompletions,
				APIKey:         "sk-test",
				Model:          "m-primary",
				FallbackModels: "m-backup",
				MaxRetries:     new(2),
			}
		},
		ModelRetry: &solarisagent.ModelRetryOptions{
			MaxAttempts:      new(uint32(3)),
			InitialDelayMS:   new(uint64(10)),
			MaxDelayMS:       new(uint64(50)),
			RetryOnMidStream: new(false),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rt.Close(t.Context()) }()

	res, err := RunStructured[struct {
		OK bool `json:"ok"`
	}](t.Context(), rt, StructuredRequest{
		ProfileID:    "test-err-policy-quota",
		Feature:      "test",
		SystemPrompt: "Return ok=true.",
		UserText:     "go",
		OutputSchema: errPolicyTestSchema,
	})
	if err != nil {
		t.Fatalf("配额耗尽后切备模失败: %v", err)
	}
	if len(reports) != 1 || reports[0] != 0 {
		t.Fatalf("备用模型成功时只能报告可用: %v", reports)
	}
	if !res.Value.OK || res.Model != "m-backup" {
		t.Fatalf("应切至 m-backup 成功，实际 model=%q ok=%v", res.Model, res.Value.OK)
	}
	if primaryHits.Load() != 1 || backupHits.Load() != 1 {
		t.Fatalf("insufficient_quota 不应步内重试，期望 primary=1 backup=1，实际 primary=%d backup=%d", primaryHits.Load(), backupHits.Load())
	}
}

func TestModelErrorPolicyLongRetryAfterFastFailoverVsSingleModel(t *testing.T) {
	t.Run("多候选模型跳过长 Retry-After 步内等待直接切备模", func(t *testing.T) {
		var primaryHits, backupHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				Model string `json:"model"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.Model == "m-primary" {
				primaryHits.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Retry-After", "60")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":{"type":"rate_limit_error","message":"slow down"}}`))
				return
			}
			backupHits.Add(1)
			writeChatSubmitToolSSE(w, "call_ra", `{"ok":true}`, 30, 10, 0, 0)
		}))
		defer srv.Close()

		rt, err := New(Options{
			DataDir: t.TempDir(),
			Config: func(context.Context) Config {
				return Config{
					BaseURL:        srv.URL,
					Protocol:       ProtocolChatCompletions,
					APIKey:         "sk-test",
					Model:          "m-primary",
					FallbackModels: "m-backup",
				}
			},
			ModelRetry: &solarisagent.ModelRetryOptions{
				MaxAttempts:      new(uint32(3)),
				InitialDelayMS:   new(uint64(10)),
				MaxDelayMS:       new(uint64(50)),
				RetryOnMidStream: new(false),
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rt.Close(t.Context()) }()

		res, err := RunStructured[struct {
			OK bool `json:"ok"`
		}](t.Context(), rt, StructuredRequest{
			ProfileID:    "test-err-policy-long-ra-multi",
			Feature:      "test",
			SystemPrompt: "Return ok=true.",
			UserText:     "go",
			OutputSchema: errPolicyTestSchema,
		})
		if err != nil {
			t.Fatalf("长 Retry-After 切备模失败: %v", err)
		}
		if res.Model != "m-backup" || primaryHits.Load() != 1 || backupHits.Load() != 1 {
			t.Fatalf("期望 primary=1 backup=1 model=m-backup，实际 primary=%d backup=%d model=%q", primaryHits.Load(), backupHits.Load(), res.Model)
		}
	})

	t.Run("单模型无备选时保留默认步内重试", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if hits.Add(1) == 1 {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Retry-After", "60")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":{"type":"rate_limit_error","message":"slow down"}}`))
				return
			}
			writeChatSubmitToolSSE(w, "call_ra", `{"ok":true}`, 30, 10, 0, 0)
		}))
		defer srv.Close()

		rt, err := New(Options{
			DataDir: t.TempDir(),
			Config: func(context.Context) Config {
				return Config{
					BaseURL:  srv.URL,
					Protocol: ProtocolChatCompletions,
					APIKey:   "sk-test",
					Model:    "m-only",
				}
			},
			ModelRetry: &solarisagent.ModelRetryOptions{
				MaxAttempts:      new(uint32(2)),
				InitialDelayMS:   new(uint64(10)),
				MaxDelayMS:       new(uint64(25)),
				RetryOnMidStream: new(false),
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rt.Close(t.Context()) }()

		res, err := RunStructured[struct {
			OK bool `json:"ok"`
		}](t.Context(), rt, StructuredRequest{
			ProfileID:    "test-err-policy-long-ra-single",
			Feature:      "test",
			SystemPrompt: "Return ok=true.",
			UserText:     "go",
			OutputSchema: errPolicyTestSchema,
		})
		if err != nil {
			t.Fatalf("单模型场景应保留步内重试并成功，实际失败: %v", err)
		}
		if !res.Value.OK || hits.Load() != 2 {
			t.Fatalf("期望单模型步内重试命中 2 次，实际 hits=%d ok=%v", hits.Load(), res.Value.OK)
		}
	})

	t.Run("AI_MODEL 与 AI_PI_MODEL 各自单模型时不跨用途跳过步内重试", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if hits.Add(1) == 1 {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Retry-After", "60")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":{"type":"rate_limit_error","message":"slow down"}}`))
				return
			}
			writeChatSubmitToolSSE(w, "call_ra_split", `{"ok":true}`, 30, 10, 0, 0)
		}))
		defer srv.Close()

		rt, err := New(Options{
			DataDir: t.TempDir(),
			Config: func(context.Context) Config {
				return Config{
					BaseURL:  srv.URL,
					Protocol: ProtocolChatCompletions,
					APIKey:   "sk-test",
					Model:    "m-triage",
					PiModel:  "m-chat",
				}
			},
			ModelRetry: &solarisagent.ModelRetryOptions{
				MaxAttempts:      new(uint32(2)),
				InitialDelayMS:   new(uint64(10)),
				MaxDelayMS:       new(uint64(25)),
				RetryOnMidStream: new(false),
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rt.Close(t.Context()) }()

		res, err := RunStructured[struct {
			OK bool `json:"ok"`
		}](t.Context(), rt, StructuredRequest{
			ProfileID:    "test-err-policy-split-role",
			Feature:      "test",
			SystemPrompt: "Return ok=true.",
			UserText:     "go",
			OutputSchema: errPolicyTestSchema,
		})
		if err != nil {
			t.Fatalf("同服务不同用途单模型不应误判存在备选模型跳过步内重试，实际失败: %v", err)
		}
		if !res.Value.OK || hits.Load() != 2 {
			t.Fatalf("期望步内重试命中 2 次，实际 hits=%d ok=%v", hits.Load(), res.Value.OK)
		}
	})
}
