package airuntime

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	solarisagent "github.com/LordCasser/solaris-agent/go"
)

func TestRunSafeProbeReusesBoundModelAndRetriesWithoutTools(t *testing.T) {
	var mu sync.Mutex
	var capturedModels []string
	var capturedHasTools []bool
	var capturedMaxTokens []int

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		model, _ := body["model"].(string)
		tools, _ := body["tools"].([]any)
		maxTok := int(BindingUint64(body, "max_tokens"))
		if maxTok == 0 {
			maxTok = int(BindingUint64(body, "max_completion_tokens"))
		}

		mu.Lock()
		call := len(capturedModels) + 1
		capturedModels = append(capturedModels, model)
		capturedHasTools = append(capturedHasTools, len(tools) > 0)
		capturedMaxTokens = append(capturedMaxTokens, maxTok)
		mu.Unlock()

		w.Header().Set("Content-Type", "text/event-stream")
		writeChunk := func(text string) {
			c1, _ := json.Marshal(map[string]any{
				"id": "p", "object": "chat.completion.chunk",
				"choices": []map[string]any{{"index": 0, "delta": map[string]any{"role": "assistant", "content": text}, "finish_reason": nil}},
			})
			c2, _ := json.Marshal(map[string]any{
				"id": "p", "object": "chat.completion.chunk",
				"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "stop"}},
				"usage":   map[string]any{"prompt_tokens": 120, "completion_tokens": 30},
			})
			_, _ = w.Write([]byte("data: " + string(c1) + "\n\ndata: " + string(c2) + "\n\ndata: [DONE]\n\n"))
		}

		switch call {
		case 1:
			// 首次会话 turn 完成建立对话上下文
			writeChunk("会话初始回答")
		case 2:
			// 首次 probe（inherit 工具）：模拟推理模型泄露超过 160 字节的带参伪工具调用标签
			writeChunk(`<｜DSML｜function_calls><｜DSML｜invoke name="query_events"><｜DSML｜parameter name="sql">SELECT id, ts, cmdline FROM events WHERE host = 'web-01' ORDER BY ts DESC LIMIT 50</｜DSML｜parameter></｜DSML｜invoke></｜DSML｜function_calls>`)
		default:
			// 二次 probe（disabled 工具）：返回干净回答
			writeChunk("这是禁用工具后的干净只读追问结果")
		}
	}))
	defer srv.Close()

	var usageEvents []UsageEvent
	rt, err := New(Options{
		DataDir: t.TempDir(),
		Config: func(ctx context.Context) Config {
			return Config{
				BaseURL:         srv.URL,
				Protocol:        ProtocolChatCompletions,
				APIKey:          "sk-probe",
				Model:           "fallback-model",
				FallbackModels:  "bound-model",
				ContextWindow:   65536,
				MaxOutputTokens: 16384,
			}
		},
		OnUsage: func(ev UsageEvent) {
			mu.Lock()
			usageEvents = append(usageEvents, ev)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rt.Close(t.Context()) })

	if err := rt.RegisterTools(&solarisagent.ToolDefinition{
		Name:        "probe_dummy_tool",
		Description: "测试工具",
		Parameters:  map[string]any{"type": "object", "properties": map[string]any{}},
		Execute:     func(context.Context, any, solarisagent.ToolContext) (any, error) { return "ok", nil },
	}); err != nil {
		t.Fatal(err)
	}
	if err := rt.RegisterProfile(ProfileSpec{
		ID:           "probe-test-profile",
		Instructions: "测试助手",
		Tools:        []string{"probe_dummy_tool"},
		Retention:    solarisagent.RetentionPersistent,
	}); err != nil {
		t.Fatal(err)
	}

	agentSrv, cat, err := rt.ensureServer(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	boundKey := PrimaryProviderID + "/bound-model"
	fallbackKey := PrimaryProviderID + "/fallback-model"

	sess, err := agentSrv.CreateSession(t.Context(), solarisagent.CreateSessionOptions{
		SessionID:       "probe-sess-1",
		ProfileID:       "probe-test-profile",
		Model:           boundKey,
		HasModel:        true,
		MaxOutputTokens: solarisagent.Set(uint64(8192)),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close(t.Context()) }()

	// 先跑一轮让对话建立历史与 activeBinding
	if _, err := sess.Directive(t.Context(), solarisagent.RootConversationID, solarisagent.DirectiveOptions{
		Control:   solarisagent.DirectiveFollowUp,
		Behaviors: []solarisagent.DirectiveBehavior{solarisagent.BehaviorMessage("hello")},
	}); err != nil {
		t.Fatal(err)
	}
	if err := sess.WhenConversationIdle(t.Context(), solarisagent.RootConversationID); err != nil {
		t.Fatal(err)
	}

	res, err := RunSafeProbe(t.Context(), rt, sess, solarisagent.RootConversationID, SafeProbeOptions{
		Prompt:           "总结上下文",
		FallbackModelKey: fallbackKey,
		Catalog:          cat,
		DesiredMaxTokens: 8192,
		Feature:          "probe",
	})
	if err != nil {
		t.Fatalf("RunSafeProbe 失败: %v", err)
	}
	if !res.RetriedClean {
		t.Fatalf("应触发 SidebandToolsDisabled 单次重试")
	}
	if res.ModelKey != boundKey || res.DisplayModel != "bound-model" {
		t.Fatalf("未复用会话绑定模型以保 KV Cache: got %s (%s), want %s", res.ModelKey, res.DisplayModel, boundKey)
	}
	if !strings.Contains(res.Text, "干净只读追问结果") {
		t.Fatalf("结果异常: %q", res.Text)
	}
	if res.Usage.Calls != 2 || res.Usage.Input != 240 || res.Usage.Output != 60 {
		t.Fatalf("探针用量应覆盖首次与重试两次调用: %+v", res.Usage)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(capturedModels) != 3 {
		t.Fatalf("期望 3 次模型调用（初始+inherit+disabled），实际 %d", len(capturedModels))
	}
	if capturedModels[1] != "bound-model" || capturedModels[2] != "bound-model" {
		t.Fatalf("两次探针均应沿用 bound-model: %v", capturedModels)
	}
	if !capturedHasTools[1] || capturedHasTools[2] {
		t.Fatalf("探针 1 应继承工具以复用前缀，探针 2 应禁用工具: %v", capturedHasTools)
	}
	if capturedMaxTokens[1] != 8192 || capturedMaxTokens[2] != 8192 {
		t.Fatalf("探针输出上限应为 8192，实际: %v", capturedMaxTokens)
	}
	if len(usageEvents) != 2 {
		t.Fatalf("期望写入 2 条 probe 用量事件，实际 %d", len(usageEvents))
	}
}
