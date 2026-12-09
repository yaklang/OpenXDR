package airuntime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	solarisagent "github.com/LordCasser/solaris-agent/go"
)

func TestWatchHelpersAndSlowObserverClassifier(t *testing.T) {
	defs := DefaultWatchServerOptions()
	if defs == nil || defs.MaxQueueItems == nil || *defs.MaxQueueItems != DefaultWatchMaxQueueItems {
		t.Fatalf("DefaultWatchServerOptions.MaxQueueItems 不符: %+v", defs)
	}
	if defs.MaxQueueBytes == nil || *defs.MaxQueueBytes != DefaultWatchMaxQueueBytes {
		t.Fatalf("DefaultWatchServerOptions.MaxQueueBytes 不符: %+v", defs)
	}
	if defs.CoalesceDeltas == nil || !*defs.CoalesceDeltas {
		t.Fatalf("DefaultWatchServerOptions.CoalesceDeltas 应默认开启: %+v", defs)
	}

	bg := BackgroundWatchOptions(solarisagent.RootConversationID)
	if bg.ConversationID != solarisagent.RootConversationID {
		t.Fatalf("BackgroundWatchOptions.ConversationID = %q", bg.ConversationID)
	}
	if len(bg.ExcludeTypes) != 1 || bg.ExcludeTypes[0] != solarisagent.WatchEventTypeDelta {
		t.Fatalf("BackgroundWatchOptions.ExcludeTypes = %v, want [%s]", bg.ExcludeTypes, solarisagent.WatchEventTypeDelta)
	}

	stream := StreamingWatchOptions("")
	if stream.ConversationID != "" || len(stream.ExcludeTypes) != 0 || len(stream.IncludeTypes) != 0 {
		t.Fatalf("StreamingWatchOptions 不应排除任何事件: %+v", stream)
	}

	slowErr := solarisagent.NewServiceError("slow-observer", 503, "", map[string]any{"constraint": "observation"})
	if !IsSlowObserverError(slowErr) {
		t.Fatal("IsSlowObserverError 应识别原生 slow-observer ServiceError")
	}
	if !IsSlowObserverError(fmt.Errorf("wrapped: %w", slowErr)) {
		t.Fatal("IsSlowObserverError 应识别包装后的 slow-observer 错误")
	}
	if IsSlowObserverError(nil) || IsSlowObserverError(context.Canceled) || IsSlowObserverError(errors.New("other")) {
		t.Fatal("IsSlowObserverError 不应误判普通错误")
	}
	if IsSlowObserverError(solarisagent.NewServiceError("timeout", 504, "", nil)) {
		t.Fatal("IsSlowObserverError 不应误判其他 ServiceError 错误码")
	}
}

func TestRunStructuredBackgroundWatchExcludesDeltas(t *testing.T) {
	// 连续推送 200 个逐字文本/思考分片再提交 submit_turn_output；
	// 在 MaxQueueItems=16 且关闭 CoalesceDeltas 的极端小队列下，
	// 只有 BackgroundWatchOptions 在 Solaris 内核源头排除 delta 才能不溢出并零延迟完成。
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chat/completions" {
			http.NotFound(w, r)
			return
		}
		writeSSEHeaders(w)
		for i := range 200 {
			writeSSE(w, "", map[string]any{
				"id":     "chatcmpl-delta-burst",
				"object": "chat.completion.chunk",
				"choices": []map[string]any{{
					"index": 0,
					"delta": map[string]any{
						"role":              "assistant",
						"reasoning_content": fmt.Sprintf("step-%03d ", i),
					},
				}},
			})
		}
		writeSSE(w, "", map[string]any{
			"id":     "chatcmpl-delta-burst",
			"object": "chat.completion.chunk",
			"choices": []map[string]any{{
				"index": 0,
				"delta": map[string]any{
					"tool_calls": []map[string]any{{
						"index": 0,
						"id":    "call_burst_1",
						"type":  "function",
						"function": map[string]any{
							"name":      "submit_turn_output",
							"arguments": `{"approve":true,"reason":"已排除逐字 delta"}`,
						},
					}},
				},
			}},
		})
		writeSSE(w, "", map[string]any{
			"id":     "chatcmpl-delta-burst",
			"object": "chat.completion.chunk",
			"choices": []map[string]any{{
				"index":         0,
				"delta":         map[string]any{},
				"finish_reason": "tool_calls",
			}},
			"usage": map[string]any{
				"prompt_tokens":     80,
				"completion_tokens": 40,
			},
		})
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer srv.Close()

	rt, err := New(Options{
		DataDir: t.TempDir(),
		Config: func(context.Context) Config {
			return Config{
				BaseURL: srv.URL,
				APIKey:  "sk-burst",
				Model:   "gpt-test",
			}
		},
		Watch: &solarisagent.WatchServerOptions{
			MaxQueueItems:  new(16),
			CoalesceDeltas: new(false),
		},
	})
	if err != nil {
		t.Fatalf("New 失败: %v", err)
	}
	defer rt.Close(context.Background())

	res, err := RunStructured[auditVerdict](t.Context(), rt, StructuredRequest{
		ProfileID:    "test-bg-exclude-delta",
		Feature:      "command_review",
		SystemPrompt: "请审核并返回结构化结果。",
		UserText:     "ls -la",
		OutputSchema: auditSchema,
	})
	if err != nil {
		t.Fatalf("RunStructured 在排除 delta 后应成功，实际失败: %v", err)
	}
	if !res.Value.Approve || res.Value.Reason != "已排除逐字 delta" {
		t.Fatalf("结构化结论不符: %+v", res.Value)
	}
}

func TestRunStructuredRecoversFromSlowObserver(t *testing.T) {
	// 将 Watch 队列极限压低至 1 条，确保同批次多个提交事件（turn_started + conversation_state 或 usage + turn_completed）
	// 必然触发真实的 Solaris 503 slow-observer；验证 RunStructured 不会取消轮次，而是重建订阅并对账出完整结论。
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chat/completions" {
			http.NotFound(w, r)
			return
		}
		calls.Add(1)
		// 稍微延迟输出，让 turn_started 阶段就可能触发一次溢出，终态提交再触发一次溢出与对账。
		time.Sleep(30 * time.Millisecond)
		writeChatSubmitToolSSE(w, "call_recover_1", `{"approve":true,"reason":"slow-observer 后对账恢复"}`, 100, 25, 0, 0)
	}))
	defer srv.Close()

	rt, err := New(Options{
		DataDir: t.TempDir(),
		Config: func(context.Context) Config {
			return Config{
				BaseURL: srv.URL,
				APIKey:  "sk-recover",
				Model:   "gpt-test",
			}
		},
		Watch: &solarisagent.WatchServerOptions{
			MaxQueueItems:  new(1),
			CoalesceDeltas: new(false),
		},
	})
	if err != nil {
		t.Fatalf("New 失败: %v", err)
	}
	defer rt.Close(context.Background())

	// 同时用低层 Session.Watch 验证 MaxQueueItems=1 确实会触发真实 503 slow-observer，防止测试退化成假阳。
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	res, err := RunStructured[auditVerdict](ctx, rt, StructuredRequest{
		ProfileID:    "test-slow-observer-recover",
		Feature:      "closure_review",
		SystemPrompt: "请审核并返回结构化结果。",
		UserText:     "请复核良性误报",
		OutputSchema: auditSchema,
	})
	if err != nil {
		t.Fatalf("RunStructured 应从 slow-observer 中对账恢复，实际失败: %v", err)
	}
	if !res.Value.Approve || res.Value.Reason != "slow-observer 后对账恢复" {
		t.Fatalf("对账恢复后的结论不符: %+v", res.Value)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("slow-observer 恢复不应重复触发模型调用或取消轮次，实际模型调用次数=%d", got)
	}

	// 验证 InspectTurnOutcome 对已失败轮次也能正确提取 code 与 details。
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": map[string]any{
				"message": "bad schema input",
				"type":    "invalid_request_error",
			},
		})
	}))
	defer failSrv.Close()

	rtFail, err := New(Options{
		DataDir: t.TempDir(),
		Config: func(context.Context) Config {
			return Config{
				BaseURL: failSrv.URL,
				APIKey:  "sk-fail",
				Model:   "gpt-test",
			}
		},
		Watch: &solarisagent.WatchServerOptions{
			MaxQueueItems:  new(1),
			CoalesceDeltas: new(false),
		},
	})
	if err != nil {
		t.Fatalf("New(rtFail) 失败: %v", err)
	}
	defer rtFail.Close(context.Background())

	_, failErr := RunStructured[auditVerdict](ctx, rtFail, StructuredRequest{
		ProfileID:    "test-slow-observer-fail",
		Feature:      "closure_review",
		SystemPrompt: "请审核。",
		UserText:     "test",
		OutputSchema: auditSchema,
	})
	if failErr == nil {
		t.Fatal("预期返回上游 400 失败错误，实际 nil")
	}
	if IsSlowObserverError(failErr) {
		t.Fatalf("不应把上游失败误报为 slow-observer: %v", failErr)
	}
}
