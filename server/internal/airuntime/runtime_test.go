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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	solarisagent "github.com/LordCasser/solaris-agent/go/v2"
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

func TestOwnedToolsRejectCrossOwnerCollisionAndSharedToolRoutesBySession(t *testing.T) {
	rt, err := New(Options{
		DataDir: t.TempDir(),
		Config: func(context.Context) Config {
			return Config{BaseURL: "http://127.0.0.1:11434/v1", Model: "m1"}
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()

	tdA, err := solarisagent.DefineTool(solarisagent.ToolOptions{
		Name:        "exclusive_tool",
		Description: "a",
		Parameters:  map[string]any{"type": "object", "properties": map[string]any{}},
		Execute:     func(context.Context, any, solarisagent.ToolContext) (any, error) { return "a", nil },
	})
	if err != nil {
		t.Fatalf("DefineTool: %v", err)
	}
	if err := rt.RegisterOwnedTools("ownerA", tdA); err != nil {
		t.Fatalf("RegisterOwnedTools ownerA: %v", err)
	}
	// 同 owner 幂等更新允许，跨 owner 覆盖必须报错
	if err := rt.RegisterOwnedTools("ownerA", tdA); err != nil {
		t.Fatalf("same owner re-register should succeed: %v", err)
	}
	if err := rt.RegisterOwnedTools("ownerB", tdA); err == nil {
		t.Fatal("cross-owner collision must be rejected")
	}

	// 共享工具按 sessionID 严格隔离派发
	if err := rt.EnsureSharedTool(solarisagent.ToolOptions{
		Name:        "shared_ask",
		Description: "shared",
		Parameters:  map[string]any{"type": "object", "properties": map[string]any{}},
	}); err != nil {
		t.Fatalf("EnsureSharedTool: %v", err)
	}
	if err := rt.RegisterOwnedTools("ownerC", &solarisagent.ToolDefinition{Name: "shared_ask"}); err == nil {
		t.Fatal("exclusive owner must not overwrite shared tool")
	}
	rt.RegisterSessionTool("sess-1", "shared_ask", func(context.Context, any, solarisagent.ToolContext) (any, error) {
		return "from-1", nil
	})
	rt.RegisterSessionTool("sess-2", "shared_ask", func(context.Context, any, solarisagent.ToolContext) (any, error) {
		return "from-2", nil
	})
	defer rt.UnregisterSessionTools("sess-1")
	defer rt.UnregisterSessionTools("sess-2")

	got1, err := rt.dispatchSessionTool(t.Context(), "shared_ask", nil, solarisagent.ToolContext{SessionID: "sess-1"})
	if err != nil || got1 != "from-1" {
		t.Fatalf("sess-1 dispatch = %v, %v", got1, err)
	}
	got2, err := rt.dispatchSessionTool(t.Context(), "shared_ask", nil, solarisagent.ToolContext{SessionID: "sess-2"})
	if err != nil || got2 != "from-2" {
		t.Fatalf("sess-2 dispatch = %v, %v", got2, err)
	}
	if _, err := rt.dispatchSessionTool(t.Context(), "shared_ask", nil, solarisagent.ToolContext{SessionID: "sess-unknown"}); err == nil {
		t.Fatal("unbound session must fail closed")
	}
	if got := BindingUint64(map[string]any{"maxOutputTokens": uint64(16384)}, "maxOutputTokens"); got != 16384 {
		t.Fatalf("BindingUint64 uint64 = %d", got)
	}
	if got := BindingUint64(map[string]any{"maxOutputTokens": float64(8192)}, "maxOutputTokens"); got != 8192 {
		t.Fatalf("BindingUint64 float64 = %d", got)
	}
}

func TestTwoPhaseProviderUnionThenPrune(t *testing.T) {
	var mu sync.Mutex
	curCfg := Config{
		BaseURL:  "http://127.0.0.1:11434/v1",
		APIKey:   "sk-primary-1",
		Model:    "m-primary",
		Protocol: ProtocolChatCompletions,
		Providers: []ProviderConfig{{
			ID:       "b1",
			Name:     "备用1",
			BaseURL:  "http://127.0.0.1:11435/v1",
			APIKey:   "sk-backup-secret",
			Model:    "m-backup",
			Protocol: ProtocolChatCompletions,
			Enabled:  true,
		}},
	}
	rt, err := New(Options{
		DataDir: t.TempDir(),
		Config: func(context.Context) Config {
			mu.Lock()
			defer mu.Unlock()
			return curCfg
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()

	// 初始化 AgentServer（含 primary 与 backup-b1）
	_, cat0, err := rt.ResolveOrderedCandidates(t.Context(), CandidateOptions{})
	if err != nil {
		t.Fatalf("ResolveOrderedCandidates init: %v", err)
	}
	backupKey := CatalogKey(BackupProviderPrefix+"b1", "m-backup")
	if !cat0.HasModel(backupKey) {
		t.Fatalf("初始目录应包含 %s", backupKey)
	}

	// 模拟在途会话占用了 backup-b1/m-backup；先轮换密钥（目录指纹不变），验证后续退役 Union 绝不复活旧密钥
	lease := rt.AcquireActiveModel("triage-live", backupKey)
	mu.Lock()
	curCfg.Providers[0].APIKey = "sk-backup-rotated"
	mu.Unlock()
	if err := rt.SyncSurface(t.Context()); err != nil {
		t.Fatalf("SyncSurface key rotation 失败: %v", err)
	}

	// 管理员移除备用服务商 b1 并更换主模型，触发热更新（阶段 1：Union）
	mu.Lock()
	curCfg.Model = "m-primary-v2"
	curCfg.Providers = nil
	mu.Unlock()

	if err := rt.SyncSurface(t.Context()); err != nil {
		t.Fatalf("SyncSurface Union 失败: %v", err)
	}
	// Union 阶段：在途租约仍保留 backup-b1 及其最新轮换密钥（绝不复活旧密钥），新会话候选自动转向 m-primary-v2
	cred, err := rt.resolveCredential(t.Context(), CredentialRefBackupPrefix+"b1")
	if err != nil || cred != "sk-backup-rotated" {
		t.Fatalf("Union 阶段退役服务商凭据必须为轮换后的新密钥，got=%q err=%v", cred, err)
	}
	cands, unionCat, err := rt.ResolveOrderedCandidates(t.Context(), CandidateOptions{})
	if err != nil {
		t.Fatalf("ResolveOrderedCandidates union: %v", err)
	}
	if len(cands) == 0 || cands[0] != CatalogKey(PrimaryProviderID, "m-primary-v2") {
		t.Fatalf("新会话应立即切向新主模型，实际 %v", cands)
	}
	if !unionCat.HasModel(backupKey) {
		t.Fatalf("Union 阶段目录仍应保留在途模型 %s", backupKey)
	}

	// 阶段 2：在途会话释放租约后自动触发 Prune，彻底移除退役服务商与凭据
	rt.ReleaseActiveModel(lease)

	if _, err := rt.resolveCredential(t.Context(), CredentialRefBackupPrefix+"b1"); err == nil {
		t.Fatal("Prune 阶段完成后退役服务商凭据必须 Fail-Closed 拒绝")
	}
	rt.credMu.RLock()
	prunedCat := rt.catalog
	rt.credMu.RUnlock()
	if prunedCat.HasModel(backupKey) {
		t.Fatalf("Prune 阶段完成后目录不得残留退役模型 %s", backupKey)
	}
}

func TestExtraModelsBoundedEviction(t *testing.T) {
	rt, err := New(Options{
		DataDir: t.TempDir(),
		Config: func(context.Context) Config {
			return Config{
				BaseURL:  "http://127.0.0.1:11434/v1",
				APIKey:   "sk-1",
				Model:    "m-base",
				Protocol: ProtocolChatCompletions,
			}
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()

	for i := range maxRetainedExtraModels + 15 {
		_, _, err := rt.ResolveOrderedCandidates(t.Context(), CandidateOptions{}, ExtraModel{
			ModelID: fmt.Sprintf("legacy-%02d", i),
		})
		if err != nil {
			t.Fatalf("ResolveOrderedCandidates #%d: %v", i, err)
		}
	}
	rt.mu.Lock()
	gotLen := len(rt.extraModels)
	rt.mu.Unlock()
	if gotLen > maxRetainedExtraModels {
		t.Fatalf("extraModels 超出上限：got=%d max=%d", gotLen, maxRetainedExtraModels)
	}
}

func TestKnowledgeAllowedSkillsRestrictedAndFilterLoaded(t *testing.T) {
	skillsDir := t.TempDir()
	for _, rel := range []struct {
		id   string
		body string
	}{
		{"domains/linux-intrusion", "---\nname: linux-intrusion\ndescription: linux\n---\n# Linux\n"},
		{"custom/corp-rule", "---\nname: corp-rule\ndescription: corp\n---\n# Corp\n"},
		{"private/hidden-secret", "---\nname: hidden-secret\ndescription: secret\n---\n# Secret\n"},
	} {
		dir := filepath.Join(skillsDir, filepath.FromSlash(rel.id))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(rel.body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	loader, err := solarisagent.CreateSkillLoader(solarisagent.SkillLoaderOptions{
		Roots: []string{skillsDir},
		DiscoverOptions: solarisagent.DiscoverSkillsOptions{
			IDStrategy:  solarisagent.SkillIDStrategyRelativePath,
			Validation:  solarisagent.SkillValidationLenient,
			OnDuplicate: solarisagent.SkillDuplicateLastWins,
		},
	})
	if err != nil {
		t.Fatalf("CreateSkillLoader: %v", err)
	}
	defer func() { _ = loader.Close(t.Context()) }()

	rt, err := New(Options{
		DataDir: t.TempDir(),
		Config: func(context.Context) Config {
			return Config{BaseURL: "http://127.0.0.1:11434/v1", APIKey: "sk-1", Model: "m1"}
		},
		SkillLoader: loader,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()

	if err := rt.RegisterProfile(ProfileSpec{
		ID:              "know-test",
		Instructions:    "test",
		EnableKnowledge: true,
	}); err != nil {
		t.Fatalf("RegisterProfile: %v", err)
	}

	rt.mu.Lock()
	cat := BuildCatalog(Config{BaseURL: "http://127.0.0.1:11434/v1", APIKey: "sk-1", Model: "m1"}, nil, "")
	defs, err := rt.buildProfilesLocked(cat)
	rt.mu.Unlock()
	if err != nil {
		t.Fatalf("buildProfilesLocked: %v", err)
	}
	var knowDef *solarisagent.ProfileDefinition
	for _, d := range defs {
		if d.ID == "know-test" {
			knowDef = d
			break
		}
	}
	if knowDef == nil || knowDef.Knowledge == nil {
		t.Fatal("未找到 know-test 画像的 Knowledge 配置")
	}
	if slices.Contains(knowDef.Knowledge.AllowedSkills, "*") {
		t.Fatalf("AllowedSkills 严禁通配 *：%v", knowDef.Knowledge.AllowedSkills)
	}
	if !slices.Equal(knowDef.Knowledge.AllowedSkills, DefaultAllowedSkills) {
		t.Fatalf("AllowedSkills = %v, want %v", knowDef.Knowledge.AllowedSkills, DefaultAllowedSkills)
	}

	filtered := rt.FilterLoadedSkills([]string{
		"domains/linux-intrusion",
		"domains/not-loaded",
		"private/hidden-secret",
		"custom/corp-rule",
		"domains/linux-intrusion",
	})
	want := []string{"domains/linux-intrusion", "custom/corp-rule"}
	if !slices.Equal(filtered, want) {
		t.Fatalf("FilterLoadedSkills = %v, want %v", filtered, want)
	}
}

// 热更新失败回滚只退目录结构：同一服务商的轮换密钥保留新值，端点或协议变了的服务商不沿用新密钥。
func TestCatalogRollbackKeepsRotatedCreds(t *testing.T) {
	prev := BuildCatalog(Config{
		BaseURL: "http://primary.example/v1",
		APIKey:  "old-primary",
		Model:   "m1",
		Providers: []ProviderConfig{
			{ID: "b1", BaseURL: "http://b1.example/v1", APIKey: "old-b1", Model: "m2", Enabled: true},
			{ID: "b2", BaseURL: "http://b2.example/v1", APIKey: "old-b2", Model: "m3", Enabled: true},
		},
	}, nil, "")
	fresh := BuildCatalog(Config{
		BaseURL: "http://primary.example/v1",
		APIKey:  "new-primary",
		Model:   "m1-new",
		Providers: []ProviderConfig{
			{ID: "b1", BaseURL: "http://b1-moved.example/v1", APIKey: "new-b1", Model: "m2", Enabled: true},
		},
	}, nil, "")
	rolled := prev.withRotatedCreds(fresh)
	if rolled.Fingerprint() != prev.Fingerprint() || !slices.Equal(rolled.AllModels, prev.AllModels) {
		t.Fatal("回滚后的目录结构必须与旧目录一致")
	}
	want := map[string]string{
		CredentialRefPrimary:             "new-primary",
		CredentialRefBackupPrefix + "b1": "old-b1",
		CredentialRefBackupPrefix + "b2": "old-b2",
	}
	for ref, key := range want {
		if got, err := rolled.ResolveCredential(ref); err != nil || got != key {
			t.Fatalf("%s 回滚后密钥应为 %q，实际 (%q, %v)", ref, key, got, err)
		}
	}
	if got, _ := prev.ResolveCredential(CredentialRefPrimary); got != "old-primary" {
		t.Fatalf("不得改写原目录的密钥表，实际 %q", got)
	}
}

func TestSkillDiscoverable(t *testing.T) {
	for id, want := range map[string]bool{
		"custom/my-playbook": true,
		"domains/linux/sshd": true,
		"playbooks/sshd":     false,
		"customer/playbook":  false,
		"domainsx/playbook":  false,
		"my-playbook":        false,
	} {
		if got := SkillDiscoverable(id); got != want {
			t.Errorf("SkillDiscoverable(%q) = %v, want %v", id, got, want)
		}
	}
}
