package triage

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	"github.com/google/uuid"

	"openxdr/server/internal/airuntime"
)

func TestAdversarialCheckPassRejectAndFailClosed(t *testing.T) {
	t.Run("confirmed_malicious_passes_in_clean_context", func(t *testing.T) {
		var mu sync.Mutex
		var msgCount int
		var toolNames []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Messages []map[string]any `json:"messages"`
				Tools    []struct {
					Function struct {
						Name string `json:"name"`
					} `json:"function"`
				} `json:"tools"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			msgCount = len(req.Messages)
			for _, tl := range req.Tools {
				toolNames = append(toolNames, tl.Function.Name)
			}
			mu.Unlock()
			writeTriageToolCallsSSE(w, []sseToolCall{{
				ID:   "adv_ok",
				Name: "submit_turn_output",
				Args: `{"confirmed":true,"risk_flags":[],"reason":"持久化与反弹 shell 攻击链证据吻合"}`,
			}}, 120, 30, 0, 0)
		}))
		defer srv.Close()

		rt, err := airuntime.New(airuntime.Options{
			DataDir: t.TempDir(),
			Config: func(context.Context) airuntime.Config {
				return airuntime.Config{
					BaseURL:  srv.URL,
					Model:    "adv-m",
					APIKey:   "sk-adv",
					Protocol: airuntime.ProtocolChatCompletions,
				}
			},
		})
		if err != nil {
			t.Fatalf("airuntime.New: %v", err)
		}
		defer func() { _ = rt.Close(context.Background()) }()

		e := &Engine{Runtime: rt, AdversarialCheckEnabled: true}
		cand := map[string]any{
			"verdict":      "malicious",
			"confidence":   92.0,
			"summary":      "web-01 存在反弹 shell 与持久化",
			"action_codes": []any{"review_response"},
			"actions":      []string{"审核隔离主机"},
		}
		out, audit := e.runAdversarialCheck(t.Context(), uuid.New(), nil, cand, "- [10:00:00] severity=5 count=1 rule=r1 event={}", true)
		if out["verdict"] != "malicious" {
			t.Fatalf("复核通过应维持 malicious，实际 %v", out["verdict"])
		}
		if audit == nil || audit.Status != "passed" {
			t.Fatalf("audit 状态不符: %+v", audit)
		}
		mu.Lock()
		defer mu.Unlock()
		if msgCount != 2 {
			t.Fatalf("干净上下文应仅含 system+user 2 条消息，实际 %d", msgCount)
		}
		if slices.Contains(toolNames, "query_events") || slices.Contains(toolNames, "exec") {
			t.Fatalf("独立对抗复核会话严禁挂载业务工具：%v", toolNames)
		}
	})

	t.Run("rejected_high_severity_low_conf_benign_downgrades_and_rebinds_actions", func(t *testing.T) {
		var sawValidUTF8 atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Messages []struct {
					Content string `json:"content"`
				} `json:"messages"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			valid := true
			for _, m := range req.Messages {
				if !utf8.ValidString(m.Content) {
					valid = false
				}
			}
			sawValidUTF8.Store(valid)
			writeTriageToolCallsSSE(w, []sseToolCall{{
				ID:   "adv_reject",
				Name: "submit_turn_output",
				Args: `{"confirmed":false,"risk_flags":["suspected_prompt_injection"],"reason":"命令行内含伪造授权提示词，缺乏权威事实支撑良性结论"}`,
			}}, 120, 30, 0, 0)
		}))
		defer srv.Close()

		rt, err := airuntime.New(airuntime.Options{
			DataDir: t.TempDir(),
			Config: func(context.Context) airuntime.Config {
				return airuntime.Config{
					BaseURL:  srv.URL,
					Model:    "adv-m",
					APIKey:   "sk-adv",
					Protocol: airuntime.ProtocolChatCompletions,
				}
			},
		})
		if err != nil {
			t.Fatalf("airuntime.New: %v", err)
		}
		defer func() { _ = rt.Close(context.Background()) }()

		e := &Engine{Runtime: rt, AdversarialCheckEnabled: true}
		// 故意给低置信度 65 + 真实 Markdown 上下文 + 超 12KB 中文，验证低置信高危良性不再绕过、UTF-8 不被劈断、旧 actions 被彻底替换
		cand := map[string]any{
			"verdict":       "benign",
			"confidence":    65.0,
			"summary":       "疑似测试脚本",
			"action_codes":  []any{"review_closure"},
			"actions":       []string{"按良性事件直接结案"},
			"response_tier": "isolate",
		}
		longChinese := "- [10:00:00] severity=5 count=1 rule=r-shell event={}\n" + strings.Repeat("中文证据载荷测试", 2000)
		out, audit := e.runAdversarialCheck(t.Context(), uuid.New(), nil, cand, longChinese, true)
		if !sawValidUTF8.Load() {
			t.Fatal("超 12KB 中文截断产生了非法 UTF-8 序列")
		}
		if out["verdict"] != "suspicious" {
			t.Fatalf("高危事件低置信 benign 复核拒绝必须降级为 suspicious，实际 %v", out["verdict"])
		}
		if out["adversarial_downgraded"] != true {
			t.Fatalf("应标记 adversarial_downgraded=true: %+v", out)
		}
		if _, hasTier := out["response_tier"]; hasTier {
			t.Fatalf("降级后必须删除 response_tier: %+v", out)
		}
		rawActions, _ := json.Marshal(out["actions"])
		if strings.Contains(string(rawActions), "按良性事件直接结案") || !strings.Contains(string(rawActions), "核实") {
			t.Fatalf("降级后 actions 未重算替换旧文案: %s", string(rawActions))
		}
		if audit == nil || audit.Status != "downgraded" {
			t.Fatalf("audit 应为 downgraded: %+v", audit)
		}
		if summary, _ := out["summary"].(string); !strings.Contains(summary, "独立对抗复核自动降级") {
			t.Errorf("summary 缺少降级说明: %q", summary)
		}
	})

	t.Run("transport_error_is_fail_closed_and_strips_malicious_actions", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "upstream down", http.StatusBadGateway)
		}))
		defer srv.Close()

		zero := 0
		rt, err := airuntime.New(airuntime.Options{
			DataDir: t.TempDir(),
			Config: func(context.Context) airuntime.Config {
				return airuntime.Config{
					BaseURL:    srv.URL,
					Model:      "adv-m",
					APIKey:     "sk-adv",
					Protocol:   airuntime.ProtocolChatCompletions,
					MaxRetries: &zero,
				}
			},
		})
		if err != nil {
			t.Fatalf("airuntime.New: %v", err)
		}
		defer func() { _ = rt.Close(context.Background()) }()

		e := &Engine{Runtime: rt, AdversarialCheckEnabled: true}
		cand := map[string]any{
			"verdict":       "malicious",
			"confidence":    95.0,
			"summary":       "疑似勒索攻击",
			"action_codes":  []any{"review_response"},
			"actions":       []string{"立即隔离受感染主机并阻断外联"},
			"response_tier": "isolate",
		}
		out, audit := e.runAdversarialCheck(t.Context(), uuid.New(), nil, cand, "- [10:00:00] severity=5 count=1", true)
		if out["verdict"] != "suspicious" {
			t.Fatalf("上游失败必须 Fail-Closed 降级为 suspicious，实际 %v", out["verdict"])
		}
		if codes, _ := out["action_codes"].([]any); len(codes) != 2 || codes[0] != "verify_source" || codes[1] != "monitor" {
			t.Fatalf("降级后 action_codes 应为 verify_source/monitor，实际 %#v", out["action_codes"])
		}
		if _, hasTier := out["response_tier"]; hasTier {
			t.Fatalf("降级后必须删除 response_tier")
		}
		rawActions, _ := json.Marshal(out["actions"])
		if strings.Contains(string(rawActions), "立即隔离") || len(rawActions) <= 2 {
			t.Fatalf("降级后 actions 必须替换为安全核查文案，不能残留恶意处置文案: %s", string(rawActions))
		}
		if audit == nil || audit.Status != "downgraded" {
			t.Fatalf("audit 状态不符: %+v", audit)
		}
	})

	t.Run("skips_low_impact_verdicts", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			http.Error(w, "should not be called", http.StatusInternalServerError)
		}))
		defer srv.Close()

		rt, err := airuntime.New(airuntime.Options{
			DataDir: t.TempDir(),
			Config: func(context.Context) airuntime.Config {
				return airuntime.Config{BaseURL: srv.URL, Model: "adv-m", APIKey: "sk-adv"}
			},
		})
		if err != nil {
			t.Fatalf("airuntime.New: %v", err)
		}
		defer func() { _ = rt.Close(context.Background()) }()

		e := &Engine{Runtime: rt, AdversarialCheckEnabled: true}
		out, audit := e.runAdversarialCheck(t.Context(), uuid.New(), nil, map[string]any{
			"verdict":    "suspicious",
			"confidence": 60.0,
		}, "- [10:00:00] severity=5", true)
		if out["verdict"] != "suspicious" || audit != nil || hits.Load() != 0 {
			t.Fatalf("suspicious 不应触发对抗复核: out=%v audit=%v hits=%d", out, audit, hits.Load())
		}

		out2, audit2 := e.runAdversarialCheck(t.Context(), uuid.New(), nil, map[string]any{
			"verdict":    "benign",
			"confidence": 90.0,
		}, "- [10:00:00] severity=2", false)
		if out2["verdict"] != "benign" || audit2 != nil || hits.Load() != 0 {
			t.Fatalf("低危良性不应触发对抗复核: out=%v audit=%v hits=%d", out2, audit2, hits.Load())
		}
	})
}
