package triage

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	solarisagent "github.com/LordCasser/solaris-agent/go/v2"
	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/internal/airuntime"
)

func TestApplyEnrichmentVerdict(t *testing.T) {
	t.Run("upgrade_recomputes_actions", func(t *testing.T) {
		merged := map[string]any{"verdict": "benign", "confidence": 80.0, "action_codes": []any{"review_closure"}, "actions": []any{"旧文案"}, "response_tier": "observe"}
		prev, next, src := applyEnrichmentVerdict(merged, map[string]any{"verdict_changed": true, "revised_verdict": "malicious", "revised_confidence": 90.0})
		if prev != "benign" || next != "malicious" || src != "" {
			t.Fatalf("改判结果不对: %s -> %s src=%q", prev, next, src)
		}
		codes, _ := merged["action_codes"].([]any)
		if !slices.Contains(codes, any("review_response")) || slices.Contains(codes, any("review_closure")) {
			t.Fatalf("升为恶意应按新结论重算建议代码: %v", codes)
		}
		if _, ok := merged["response_tier"]; ok {
			t.Fatalf("改判后不应沿用旧 response_tier")
		}
		if acts, _ := merged["actions"].([]string); len(acts) != len(codes) {
			t.Fatalf("建议文案应随代码重新生成: %v", merged["actions"])
		}
		if err := bindActions(map[string]any{"verdict": merged["verdict"], "action_codes": merged["action_codes"]}); err != nil {
			t.Fatalf("重算后的建议代码应与新结论一致: %v", err)
		}
	})

	t.Run("downgrade_keeps_valid_actions", func(t *testing.T) {
		merged := map[string]any{"verdict": "malicious", "action_codes": []any{"review_response"}}
		_, next, src := applyEnrichmentVerdict(merged, map[string]any{"verdict_changed": true, "revised_verdict": "benign"})
		if next != "benign" || src != "enrichment" {
			t.Fatalf("降级结果不对: %s src=%q", next, src)
		}
		if err := bindActions(map[string]any{"verdict": "benign", "action_codes": merged["action_codes"]}); err != nil {
			t.Fatalf("降级后应有与 benign 一致的非空建议代码: %v %v", merged["action_codes"], err)
		}
	})

	t.Run("downgrade_note_follows_verdict", func(t *testing.T) {
		for _, changed := range []bool{true, false} {
			merged := downgradeHighImpactVerdict(map[string]any{"verdict": "malicious", "summary": "s"}, "测试降级", "证据不足", "")
			applyEnrichmentVerdict(merged, map[string]any{"verdict_changed": changed, "revised_verdict": "malicious"})
			_, from := merged["downgraded_from"]
			_, reason := merged["downgrade_reason"]
			if from == changed || reason == changed {
				t.Fatalf("改判=%v：改判才清掉原判说明，未改判要保留：%v", changed, merged)
			}
		}
	})

	t.Run("unchanged_keeps_actions", func(t *testing.T) {
		merged := map[string]any{"verdict": "suspicious", "action_codes": []any{"monitor"}}
		_, next, _ := applyEnrichmentVerdict(merged, map[string]any{"verdict_changed": false, "revised_verdict": "benign", "revised_confidence": 40.0})
		if next != "suspicious" || merged["confidence"] != 40.0 {
			t.Fatalf("未改判只更新置信度: %v", merged)
		}
		if codes, _ := merged["action_codes"].([]any); len(codes) != 1 || codes[0] != "monitor" {
			t.Fatalf("未改判不应动建议代码: %v", codes)
		}
	})
}

// 等级上升才重新通知：良性 < 可疑（没有结论同级）< 可疑且需立即知情 < 恶意
func TestRearmFollowsVerdictRank(t *testing.T) {
	const (
		benign     = `{"verdict":"benign"}`
		none       = ``
		suspicious = `{"verdict":"suspicious"}`
		fromBenign = `{"verdict":"suspicious","downgraded_from":"benign"}`
		downgraded = `{"verdict":"suspicious","downgraded_from":"malicious"}`
		contain    = `{"verdict":"suspicious","response_tier":"contain"}`
		isolate    = `{"verdict":"suspicious","response_tier":"isolate"}`
		malicious  = `{"verdict":"malicious"}`
	)
	levels := [][]string{{benign}, {none, suspicious, fromBenign}, {downgraded, contain, isolate}, {malicious}}
	for i, olds := range levels {
		for j, news := range levels {
			for _, prev := range olds {
				for _, next := range news {
					inc := &ent.Incident{Status: "triaged", AiVerdict: []byte(prev)}
					if got, err := rearm(t.Context(), nil, inc, []byte(next)); err != nil || got != (j > i) {
						t.Errorf("%q → %q：重推=%v，应为 %v（%v）", prev, next, got, j > i, err)
					}
				}
			}
		}
	}
}

// 降级说明只由服务端写：结论 schema 不收这两个字段，ledger.BindVerdict 才不用再清一遍
func TestVerdictSchemaRejectsDowngradeNote(t *testing.T) {
	props := triageVerdictSchema["properties"].(map[string]any)
	if triageVerdictSchema["additionalProperties"] != false || props["downgraded_from"] != nil || props["downgrade_reason"] != nil {
		t.Fatal("模型不应能自填降级说明；放开 schema 时须在 BindVerdict 里清掉")
	}
}

func TestEnforceEnrichmentGate(t *testing.T) {
	changed := map[string]any{"verdict_changed": true, "revised_verdict": "benign", "revised_confidence": 95.0, "summary_addendum": "运维已确认"}
	cases := []struct {
		name     string
		audit    *airuntime.TraceGateAudit
		reverted bool
	}{
		{"no_audit", nil, true},
		{"bounced", &airuntime.TraceGateAudit{Status: "bounced"}, true},
		{"rejected", &airuntime.TraceGateAudit{Status: "rejected", Reason: "无证据"}, true},
		{"skipped", &airuntime.TraceGateAudit{Status: "skipped"}, true},
		{"passed", &airuntime.TraceGateAudit{Status: "passed"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := enforceEnrichmentGate(changed, c.audit)
			got, _ := out["verdict_changed"].(bool)
			if got == c.reverted {
				t.Fatalf("verdict_changed=%v，期望撤销=%v", got, c.reverted)
			}
			if c.reverted {
				if _, ok := out["revised_confidence"]; ok {
					t.Fatalf("撤销改判时不应沿用改判置信度")
				}
				if !strings.Contains(strVal(out["summary_addendum"]), "未通过出厂证据门控") {
					t.Fatalf("撤销改判应留说明: %v", out["summary_addendum"])
				}
			}
		})
	}
	if changed["verdict_changed"] != true {
		t.Fatalf("不应修改入参")
	}
}

func TestEnrichmentEvidenceSettleGate(t *testing.T) {
	const sid = "enrich-gate-test"
	active := &activeTriageSession{timing: &runTiming{}}
	activeTriageSessions.Store(sid, active)
	defer activeTriageSessions.Delete(sid)

	probe := func(out any, err error) solarisagent.SettleProbeFn {
		return func(context.Context, solarisagent.SettleProbeOptions) (*solarisagent.SettleProbeResult, error) {
			if err != nil {
				return nil, err
			}
			return &solarisagent.SettleProbeResult{Output: out}, nil
		}
	}
	blocking := map[string]any{"pass": false, "severity": "blocking", "findings": []any{"无证据"}, "reason": "仅凭自述"}
	pass := map[string]any{"pass": true, "severity": "none", "findings": []any{}, "reason": "ok"}
	changed := map[string]any{"verdict_changed": true, "revised_verdict": "benign"}

	cases := []struct {
		name   string
		output map[string]any
		bounce int
		probe  solarisagent.SettleProbeFn
		action solarisagent.SettleAction
		status string
	}{
		{"unchanged_skips", map[string]any{"verdict_changed": false}, 0, nil, solarisagent.SettleActionSettle, ""},
		{"first_blocking_bounces", changed, 0, probe(blocking, nil), solarisagent.SettleActionContinue, "bounced"},
		{"second_blocking_rejects", changed, 1, probe(blocking, nil), solarisagent.SettleActionSettle, "rejected"},
		{"probe_error_rejects", changed, 0, probe(nil, errors.New("down")), solarisagent.SettleActionSettle, "rejected"},
		{"unstructured_rejects", changed, 0, probe("胡言乱语", nil), solarisagent.SettleActionSettle, "rejected"},
		{"no_probe_rejects", changed, 0, nil, solarisagent.SettleActionSettle, "rejected"},
		{"pass", changed, 0, probe(pass, nil), solarisagent.SettleActionSettle, "passed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			active.setGateAudit(nil)
			dec, err := triageEvidenceSettleGate(t.Context(), solarisagent.TurnSettleContext{
				SessionID:      sid,
				ConversationID: "enrichment",
				Candidate:      solarisagent.SettleCandidate{Output: c.output},
				BounceCount:    c.bounce,
				Probe:          c.probe,
			})
			if err != nil || dec.Action != c.action {
				t.Fatalf("动作=%v err=%v，期望 %v", dec.Action, err, c.action)
			}
			ga := active.getGateAudit()
			got := ""
			if ga != nil {
				got = ga.Status
			}
			if got != c.status {
				t.Fatalf("门控状态=%q，期望 %q", got, c.status)
			}
		})
	}
}

func TestEnrichmentSessionPerRound(t *testing.T) {
	inc := &ent.Incident{ID: uuid.New(), CreatedAt: time.Unix(1800000000, 0), TriageCount: 1}
	first := enrichmentSessionID(inc)
	if first != enrichmentSessionID(inc) {
		t.Fatal("同一轮的增强应去重")
	}
	inc.TriageCount++
	if first == enrichmentSessionID(inc) {
		t.Error("相同证据的下一轮不能替换已归档的增强会话")
	}
	// 两个纳秒时间戳相隔 1000 秒时，末 12 位完全相同。
	later := inc.CreatedAt.Add(1000 * time.Second)
	inc.EvidenceAt = &later
	if first == enrichmentSessionID(inc) {
		t.Error("不同轮次的增强会话不能因时间戳尾号相同而重名")
	}
}
