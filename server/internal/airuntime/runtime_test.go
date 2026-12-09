package airuntime

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	solarisagent "github.com/LordCasser/solaris-agent/go"
)

type auditVerdict struct {
	Approve bool   `json:"approve"`
	Reason  string `json:"reason"`
}

var auditSchema = map[string]any{
	"type": "object",
	"properties": map[string]any{
		"approve": map[string]any{"type": "boolean"},
		"reason":  map[string]any{"type": "string", "minLength": 1},
	},
	"required":             []string{"approve", "reason"},
	"additionalProperties": false,
}

func writeSSEHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
}

func writeSSE(w http.ResponseWriter, event string, payload any) {
	b, _ := json.Marshal(payload)
	if event != "" {
		_, _ = fmt.Fprintf(w, "event: %s\n", event)
	}
	_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
}

func writeChatSubmitToolSSE(w http.ResponseWriter, callID, argsJSON string, promptTokens, completionTokens, cachedTokens, reasoningTokens int) {
	writeSSEHeaders(w)
	writeSSE(w, "", map[string]any{
		"id":     "chatcmpl-1",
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
						"arguments": argsJSON,
					},
				}},
			},
		}},
	})
	writeSSE(w, "", map[string]any{
		"id":     "chatcmpl-1",
		"object": "chat.completion.chunk",
		"choices": []map[string]any{{
			"index":         0,
			"delta":         map[string]any{},
			"finish_reason": "tool_calls",
		}},
		"usage": map[string]any{
			"prompt_tokens":     promptTokens,
			"completion_tokens": completionTokens,
			"prompt_tokens_details": map[string]any{
				"cached_tokens": cachedTokens,
			},
			"completion_tokens_details": map[string]any{
				"reasoning_tokens": reasoningTokens,
			},
		},
	})
	_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
}

func TestRunStructuredThreeProtocolsAndFiveDimUsage(t *testing.T) {
	tests := []struct {
		name         string
		protocol     string
		expectedPath string
		authHeader   string
		expectedAuth string
		handler      func(t *testing.T, w http.ResponseWriter, r *http.Request)
		wantCacheR   int64
		wantCacheW   int64
		wantReason   int64
	}{
		{
			name:         "chat-completions",
			protocol:     ProtocolChatCompletions,
			expectedPath: "/chat/completions",
			authHeader:   "Authorization",
			expectedAuth: "Bearer sk-chat-secret",
			handler: func(_ *testing.T, w http.ResponseWriter, _ *http.Request) {
				writeChatSubmitToolSSE(w, "call_chat_1", `{"approve":true,"reason":"证据完整"}`, 120, 30, 80, 12)
			},
			wantCacheR: 80,
			wantReason: 12,
		},
		{
			name:         "openai-responses",
			protocol:     ProtocolOpenAIResponses,
			expectedPath: "/responses",
			authHeader:   "Authorization",
			expectedAuth: "Bearer sk-resp-secret",
			handler: func(_ *testing.T, w http.ResponseWriter, r *http.Request) {
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				if store, ok := body["store"].(bool); !ok || store {
					http.Error(w, "must be stateless store=false", http.StatusBadRequest)
					return
				}
				writeSSEHeaders(w)
				writeSSE(w, "response.output_item.added", map[string]any{
					"type":         "response.output_item.added",
					"output_index": 0,
					"item": map[string]any{
						"id":      "fc_1",
						"type":    "function_call",
						"call_id": "call_resp_1",
						"name":    "submit_turn_output",
					},
				})
				writeSSE(w, "response.output_item.done", map[string]any{
					"type":         "response.output_item.done",
					"output_index": 0,
					"item": map[string]any{
						"id":        "fc_1",
						"type":      "function_call",
						"call_id":   "call_resp_1",
						"name":      "submit_turn_output",
						"arguments": `{"approve":false,"reason":"缺少正面只读回执"}`,
					},
				})
				writeSSE(w, "response.completed", map[string]any{
					"type": "response.completed",
					"response": map[string]any{
						"status": "completed",
						"usage": map[string]any{
							"input_tokens":  200,
							"output_tokens": 45,
							"input_tokens_details": map[string]any{
								"cached_tokens": 150,
							},
							"output_tokens_details": map[string]any{
								"reasoning_tokens": 20,
							},
						},
					},
				})
			},
			wantCacheR: 150,
			wantReason: 20,
		},
		{
			name:         "anthropic-messages",
			protocol:     ProtocolAnthropicMessages,
			expectedPath: "/messages",
			authHeader:   "x-api-key",
			expectedAuth: "sk-anth-secret",
			handler: func(_ *testing.T, w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("anthropic-version") == "" {
					http.Error(w, "missing anthropic-version", http.StatusBadRequest)
					return
				}
				writeSSEHeaders(w)
				writeSSE(w, "message_start", map[string]any{
					"type": "message_start",
					"message": map[string]any{
						"id": "msg_1",
						"usage": map[string]any{
							"input_tokens":                100,
							"cache_read_input_tokens":     300,
							"cache_creation_input_tokens": 40,
						},
					},
				})
				writeSSE(w, "content_block_start", map[string]any{
					"type":  "content_block_start",
					"index": 0,
					"content_block": map[string]any{
						"type":  "tool_use",
						"id":    "toolu_1",
						"name":  "submit_turn_output",
						"input": map[string]any{},
					},
				})
				writeSSE(w, "content_block_delta", map[string]any{
					"type":  "content_block_delta",
					"index": 0,
					"delta": map[string]any{
						"type":         "input_json_delta",
						"partial_json": `{"approve":true,"reason":"Anthropic 审计通过"}`,
					},
				})
				writeSSE(w, "content_block_stop", map[string]any{"type": "content_block_stop", "index": 0})
				writeSSE(w, "message_delta", map[string]any{
					"type":  "message_delta",
					"delta": map[string]any{"stop_reason": "tool_use"},
					"usage": map[string]any{"output_tokens": 35},
				})
				writeSSE(w, "message_stop", map[string]any{"type": "message_stop"})
			},
			wantCacheR: 300,
			wantCacheW: 40,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var gotPath, gotAuth string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotPath = r.URL.Path
				gotAuth = r.Header.Get(tc.authHeader)
				tc.handler(t, w, r)
			}))
			defer srv.Close()

			apiKey := strings.TrimPrefix(tc.expectedAuth, "Bearer ")
			var usageEvents []UsageEvent
			rt, err := New(Options{
				DataDir: t.TempDir(),
				Config: func(context.Context) Config {
					return Config{
						BaseURL:  srv.URL,
						Protocol: tc.protocol,
						APIKey:   apiKey,
						Model:    "test-model",
					}
				},
				OnUsage: func(ev UsageEvent) {
					usageEvents = append(usageEvents, ev)
				},
			})
			if err != nil {
				t.Fatalf("New failed: %v", err)
			}
			defer func() { _ = rt.Close(context.Background()) }()

			res, err := RunStructured[auditVerdict](t.Context(), rt, StructuredRequest{
				ProfileID:    "xdr-test-audit-" + tc.name,
				Feature:      "command_review",
				SystemPrompt: "你是独立命令审计员。",
				UserText:     "请审计命令 ls -la",
				OutputSchema: auditSchema,
			})
			if err != nil {
				t.Fatalf("RunStructured failed: %v", err)
			}
			if gotPath != tc.expectedPath {
				t.Fatalf("path = %q, want %q", gotPath, tc.expectedPath)
			}
			if gotAuth != tc.expectedAuth {
				t.Fatalf("auth header %s = %q, want %q", tc.authHeader, gotAuth, tc.expectedAuth)
			}
			if res.Model != "test-model" {
				t.Fatalf("display model = %q, want test-model", res.Model)
			}
			if res.Value.Reason == "" {
				t.Fatal("expected non-empty reason")
			}
			if res.Usage.CacheRead != tc.wantCacheR || res.Usage.CacheWrite != tc.wantCacheW || res.Usage.Reasoning != tc.wantReason {
				t.Fatalf("usage = %+v, want cacheRead=%d cacheWrite=%d reasoning=%d", res.Usage, tc.wantCacheR, tc.wantCacheW, tc.wantReason)
			}
			if len(usageEvents) != 1 || usageEvents[0].Feature != "command_review" {
				t.Fatalf("unexpected usage events: %+v", usageEvents)
			}

			// 验证临时会话已自动清理，无目录泄漏。
			entries, _ := os.ReadDir(filepath.Join(rt.opts.DataDir, solarisagent.DefaultSessionsDir))
			if len(entries) != 0 {
				t.Fatalf("expected ephemeral session directory cleaned up, found %d entries", len(entries))
			}
		})
	}
}

func TestRunStructuredOutputValidateBounceRecovery(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n == 1 {
			// 第 1 次故意给出不合规理由，触发 OutputValidateFn 拒绝
			writeChatSubmitToolSSE(w, "call_1", `{"approve":true,"reason":"ok"}`, 50, 10, 0, 0)
			return
		}
		// 第 2 次收到拒绝回执后提交合格理由
		body, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(body), "理由至少 8 个字符") {
			http.Error(w, "missing validator feedback", http.StatusBadRequest)
			return
		}
		writeChatSubmitToolSSE(w, "call_2", `{"approve":true,"reason":"只读探针已确认服务正常恢复"}`, 90, 20, 40, 0)
	}))
	defer srv.Close()

	rt, err := New(Options{
		DataDir: t.TempDir(),
		Config: func(context.Context) Config {
			return Config{BaseURL: srv.URL, Model: "v-model"}
		},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()

	res, err := RunStructured[auditVerdict](t.Context(), rt, StructuredRequest{
		ProfileID:    "xdr-test-validate",
		Feature:      "finding_review",
		SystemPrompt: "复核员",
		UserText:     "检查 stdout",
		OutputSchema: auditSchema,
		Validate: func(_ context.Context, raw any) (solarisagent.ValidationVerdict, error) {
			m, _ := raw.(map[string]any)
			reason, _ := m["reason"].(string)
			if len([]rune(reason)) < 8 {
				return solarisagent.ValidationVerdict{
					Accepted: false,
					Code:     "reason-too-short",
					Feedback: "理由至少 8 个字符，请补充具体只读证据说明。",
				}, nil
			}
			return solarisagent.ValidationVerdict{Accepted: true}, nil
		},
	})
	if err != nil {
		t.Fatalf("RunStructured failed: %v", err)
	}
	if !res.Value.Approve || res.Attempts != 1 || calls.Load() != 2 {
		t.Fatalf("got res=%+v calls=%d", res, calls.Load())
	}
	if res.Usage.Calls != 2 || res.Usage.CacheRead != 40 {
		t.Fatalf("expected combined 2 calls usage, got %+v", res.Usage)
	}
}

func TestHostFailoverCooldownAndKeyIsolation(t *testing.T) {
	var primaryHits, backupHits atomic.Int32
	var backupGotAuth string

	primarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusPaymentRequired)
		_, _ = w.Write([]byte(`{"error":{"message":"insufficient balance"}}`))
	}))
	defer primarySrv.Close()

	backupSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backupHits.Add(1)
		backupGotAuth = r.Header.Get("Authorization")
		writeChatSubmitToolSSE(w, "call_b", `{"approve":false,"reason":"备用端点审计拒绝"}`, 60, 15, 0, 0)
	}))
	defer backupSrv.Close()

	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	rt, err := New(Options{
		DataDir: t.TempDir(),
		Clock:   func() time.Time { return now },
		ModelRetry: &solarisagent.ModelRetryOptions{
			MaxAttempts: new(uint32(1)),
		},
		Config: func(context.Context) Config {
			return Config{
				BaseURL: primarySrv.URL,
				APIKey:  "sk-primary-only",
				Model:   "p-model",
				Providers: []ProviderConfig{{
					ID:      "alt",
					Name:    "备用",
					BaseURL: backupSrv.URL,
					APIKey:  "sk-backup-isolated",
					Model:   "b-model",
					Enabled: true,
				}},
			}
		},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()

	var switchedFrom, switchedTo string
	var switchedStatus int
	res, err := RunStructured[auditVerdict](t.Context(), rt, StructuredRequest{
		ProfileID:    "xdr-test-failover",
		Feature:      "suppress_review",
		SystemPrompt: "抑制审计员",
		UserText:     "评审草案",
		OutputSchema: auditSchema,
		OnModelSwitch: func(fromModel, toModel string, failure FailureInfo) {
			switchedFrom, switchedTo, switchedStatus = fromModel, toModel, failure.Status
		},
	})
	if err != nil {
		t.Fatalf("RunStructured failover failed: %v", err)
	}
	if res.Model != "b-model" || res.CatalogModel != "backup-alt/b-model" || res.Attempts != 2 {
		t.Fatalf("unexpected failover result: %+v", res)
	}
	if switchedFrom != "primary/p-model" || switchedTo != "backup-alt/b-model" || switchedStatus != 402 {
		t.Fatalf("unexpected switch info: from=%q to=%q status=%d", switchedFrom, switchedTo, switchedStatus)
	}
	if backupGotAuth != "Bearer sk-backup-isolated" {
		t.Fatalf("backup auth leaked or wrong: %q", backupGotAuth)
	}
	if !rt.Cooldown().IsCooling("primary/p-model") {
		t.Fatal("expected primary/p-model to enter cooldown after 402")
	}

	// 冷却窗口内的第二次请求应直接跳过主模型，命中备用模型（primaryHits 不增加）。
	res2, err := RunStructured[auditVerdict](t.Context(), rt, StructuredRequest{
		ProfileID:    "xdr-test-failover",
		Feature:      "suppress_review",
		SystemPrompt: "抑制审计员",
		UserText:     "第二次评审",
		OutputSchema: auditSchema,
	})
	if err != nil {
		t.Fatalf("second RunStructured failed: %v", err)
	}
	if res2.Attempts != 1 || primaryHits.Load() != 1 || backupHits.Load() != 2 {
		t.Fatalf("expected cooled primary skipped: attempts=%d primaryHits=%d backupHits=%d", res2.Attempts, primaryHits.Load(), backupHits.Load())
	}
}

func TestUpdateSurfaceHotReloadAndPersistentSwitchModel(t *testing.T) {
	srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeSSEHeaders(w)
		writeSSE(w, "", map[string]any{
			"id":     "c1",
			"object": "chat.completion.chunk",
			"choices": []map[string]any{{
				"index":         0,
				"delta":         map[string]any{"role": "assistant", "content": "来自模型一"},
				"finish_reason": "stop",
			}},
		})
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer srv1.Close()

	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeSSEHeaders(w)
		writeSSE(w, "", map[string]any{
			"id":     "c2",
			"object": "chat.completion.chunk",
			"choices": []map[string]any{{
				"index":         0,
				"delta":         map[string]any{"role": "assistant", "content": "来自热更新备用模型"},
				"finish_reason": "stop",
			}},
		})
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer srv2.Close()

	var mu sync.RWMutex
	cfg := Config{BaseURL: srv1.URL, Model: "m1"}

	rt, err := New(Options{
		DataDir: t.TempDir(),
		NodeID:  "node-a",
		Config: func(context.Context) Config {
			mu.RLock()
			defer mu.RUnlock()
			return cfg
		},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()

	// 验证单节点归属校验（Fail-Closed）。
	if err := rt.Accessor().CheckNodeOwnership("node-a"); err != nil {
		t.Fatalf("same node should pass: %v", err)
	}
	if err := rt.Accessor().CheckNodeOwnership("node-b"); !errors.Is(err, ErrWrongNode) {
		t.Fatalf("other node should return ErrWrongNode, got: %v", err)
	}

	sess, err := rt.Accessor().CreateSession(t.Context(), solarisagent.CreateSessionOptions{
		SessionID: "persist-1",
		ProfileID: DefaultProfileID,
	})
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}
	defer func() { _ = sess.Close(context.Background()) }()

	// 动态往配置加入一套新备用服务并触发热更新。
	mu.Lock()
	cfg.Providers = []ProviderConfig{{
		ID:      "hot",
		Name:    "热更新备用",
		BaseURL: srv2.URL,
		Model:   "m2",
		Enabled: true,
	}}
	mu.Unlock()

	conv, err := sess.Conversation(solarisagent.RootConversationID)
	if err != nil {
		t.Fatalf("Conversation failed: %v", err)
	}
	nextModel, switched, err := rt.SwitchModelOnFailure(
		t.Context(),
		conv,
		"primary/m1",
		ClassifyTurnFailure("rate-limit", map[string]any{"status": 429}),
		CandidateOptions{},
	)
	if err != nil || !switched || nextModel != "backup-hot/m2" {
		t.Fatalf("SwitchModelOnFailure = (%q, %v, %v), want (backup-hot/m2, true, nil)", nextModel, switched, err)
	}
}

func TestRunStructuredMultimodalImageParts(t *testing.T) {
	var sawImageURL atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), `"image_url"`) && strings.Contains(string(body), "data:image/png;base64,") {
			sawImageURL.Store(true)
		}
		writeChatSubmitToolSSE(w, "call_img", `{"approve":true,"reason":"已识别图像内容"}`, 80, 16, 0, 0)
	}))
	defer srv.Close()

	rt, err := New(Options{
		DataDir: t.TempDir(),
		Config: func(context.Context) Config {
			return Config{BaseURL: srv.URL, Model: "vision-m"}
		},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()

	// 使用 stdlib 生成合法的 1x1 PNG 图像
	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, image.NewRGBA(image.Rect(0, 0, 1, 1))); err != nil {
		t.Fatalf("png.Encode failed: %v", err)
	}
	pngBase64 := base64.StdEncoding.EncodeToString(pngBuf.Bytes())
	res, err := RunStructured[auditVerdict](t.Context(), rt, StructuredRequest{
		ProfileID:    "xdr-test-vision",
		Feature:      "host_import",
		SystemPrompt: "视觉文档解析器",
		UserParts: []solarisagent.ContentPart{
			solarisagent.TextPart("请读取图片中的主机清单"),
			solarisagent.ImagePart("image/png", pngBase64),
		},
		OutputSchema: auditSchema,
	})
	if err != nil {
		t.Fatalf("RunStructured multimodal failed: %v", err)
	}
	if !sawImageURL.Load() || !res.Value.Approve {
		t.Fatalf("expected multimodal image_url sent over wire, saw=%v res=%+v", sawImageURL.Load(), res)
	}
}

func TestBuildCatalogNotConfiguredAndKeyless(t *testing.T) {
	empty := BuildCatalog(Config{}, nil, "")
	if !empty.Empty() {
		t.Fatal("expected empty catalog")
	}
	if _, err := empty.ResolveCredential(CredentialRefPrimary); err == nil {
		t.Fatal("unknown credentialRef must fail closed")
	}

	keyless := BuildCatalog(Config{
		BaseURL: "http://127.0.0.1:11434/v1",
		Model:   "qwen3:32b",
	}, nil, "")
	cred, err := keyless.ResolveCredential(CredentialRefPrimary)
	if err != nil || cred == "" {
		t.Fatalf("keyless enabled provider should return placeholder credential, got (%q, %v)", cred, err)
	}
}

func TestCatalogTuningClampingAndRetryHotReload(t *testing.T) {
	cat1 := BuildCatalog(Config{
		BaseURL:               "http://127.0.0.1:11434/v1",
		Model:                 "small-ctx",
		ContextWindow:         32_768,
		MaxOutputTokens:       4_096,
		RequestTimeoutSeconds: 45,
		MaxRetries:            new(0),
	}, nil, "")
	models, _ := cat1.Providers[0]["models"].([]map[string]any)
	if len(models) != 1 || models[0]["contextTokens"] != uint64(32_768) || models[0]["maxOutputTokens"] != uint64(4_096) {
		t.Fatalf("catalog model limits mismatch: %#v", models)
	}
	if got := cat1.ClampMaxOutputTokens("primary/small-ctx", 16_384); got != 4_096 {
		t.Fatalf("expected ClampMaxOutputTokens=4096, got %d", got)
	}
	if got := cat1.ClampMaxOutputTokens("primary/small-ctx", 512); got != 512 {
		t.Fatalf("expected ClampMaxOutputTokens=512, got %d", got)
	}
	if got := cat1.ClampMaxOutputTokens("primary/small-ctx", 0); got != 4_096 {
		t.Fatalf("expected ClampMaxOutputTokens(0)=4096, got %d", got)
	}

	// 修改超时或重试次数须改变目录指纹，驱动 UpdateSurface 热更新。
	cat2 := BuildCatalog(Config{
		BaseURL:               "http://127.0.0.1:11434/v1",
		Model:                 "small-ctx",
		ContextWindow:         32_768,
		MaxOutputTokens:       4_096,
		RequestTimeoutSeconds: 90,
		MaxRetries:            new(0),
	}, nil, "")
	if cat1.Fingerprint() == cat2.Fingerprint() {
		t.Fatal("changing RequestTimeoutSeconds must change catalog fingerprint")
	}
	cat3 := BuildCatalog(Config{
		BaseURL:               "http://127.0.0.1:11434/v1",
		Model:                 "small-ctx",
		ContextWindow:         32_768,
		MaxOutputTokens:       4_096,
		RequestTimeoutSeconds: 90,
		MaxRetries:            new(2),
	}, nil, "")
	if cat2.Fingerprint() == cat3.Fingerprint() {
		t.Fatal("changing MaxRetries must change catalog fingerprint")
	}

	// 验证 MaxOutputTokens 夹紧不会触发 Solaris invalid-sampling，且 MaxRetries 控制步内重试次数。
	var hits atomic.Int32
	var gotMaxOut atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		for _, k := range []string{"max_completion_tokens", "max_tokens"} {
			if v, ok := body[k].(float64); ok && v > 0 {
				gotMaxOut.Store(int64(v))
			}
		}
		if hits.Add(1) == 1 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"message":"temporary overload"}}`))
			return
		}
		writeChatSubmitToolSSE(w, "call_retry_ok", `{"approve":true,"reason":"重试成功"}`, 50, 12, 0, 0)
	}))
	defer srv.Close()

	rt, err := New(Options{
		DataDir: t.TempDir(),
		Config: func(context.Context) Config {
			return Config{
				BaseURL:               srv.URL,
				Model:                 "m-cap",
				ContextWindow:         16_384,
				MaxOutputTokens:       1_024,
				RequestTimeoutSeconds: 30,
				MaxRetries:            new(1),
			}
		},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()

	res, err := RunStructured[auditVerdict](t.Context(), rt, StructuredRequest{
		ProfileID:       "xdr-test-clamp-retry",
		Feature:         "review",
		SystemPrompt:    "审计员",
		UserText:        "测试夹紧与重试",
		OutputSchema:    auditSchema,
		MaxOutputTokens: 16_384, // 远高于目录配置的 1024，必须被夹紧
	})
	if err != nil {
		t.Fatalf("RunStructured with clamped maxOutputTokens and retry failed: %v", err)
	}
	if !res.Value.Approve || hits.Load() != 2 || gotMaxOut.Load() != 1_024 {
		t.Fatalf("unexpected result: res=%+v hits=%d gotMaxOut=%d", res, hits.Load(), gotMaxOut.Load())
	}
}
