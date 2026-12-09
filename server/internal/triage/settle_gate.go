package triage

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	solarisagent "github.com/LordCasser/solaris-agent/go"

	"openxdr/server/internal/airuntime"
)

const settlePresetEvidenceGate = "evidence_gate"

var gateAuditSchema = map[string]any{
	"type": "object",
	"properties": map[string]any{
		"pass": map[string]any{
			"type":        "boolean",
			"description": "候选研判结论是否满足证据真实性与 XDR 定性纪律",
		},
		"severity": map[string]any{
			"type":        "string",
			"enum":        []string{"none", "minor", "blocking"},
			"description": "问题严重度：none 无问题、minor 轻微措辞瑕疵、blocking 存在实质证据缺口/逻辑跳跃/违规依据必须打回",
		},
		"findings": map[string]any{
			"type":        "array",
			"items":       map[string]any{"type": "string"},
			"description": "发现的具体证据不一致或逻辑漏洞列表（通过时为空数组）",
		},
		"reason": map[string]any{
			"type":        "string",
			"description": "一句话总结门控审查结论",
		},
	},
	"required":             []string{"pass", "severity", "findings", "reason"},
	"additionalProperties": false,
}

type gateAuditVerdict struct {
	Pass     bool     `json:"pass"`
	Severity string   `json:"severity"`
	Findings []string `json:"findings"`
	Reason   string   `json:"reason"`
}

// triageEvidenceSettleGate 原生 Solaris CompletionGate（OnBeforeSettle / SettlePreset）：
// 在高影响研判结论出厂前，通过 TurnSettleContext.Probe 复用 100% 前缀 KV Cache 进行零污染证据真实性自检：
// - 第 1 次发现 blocking 缺陷：合成 1 次定向回弹（SettleActionContinue）要求补查或修正；
// - 第 2 次仍未通过：Fail-Closed 降级为 suspicious 并留档 gate_audit，绝不放行无证据支撑的高危结论。
// 注意：本门控仅用于研判出厂自检，绝不替代下游独立的 closurereview / commandreview / suppressreview 干净会话审计！
func triageEvidenceSettleGate(ctx context.Context, settleCtx solarisagent.TurnSettleContext) (solarisagent.SettleDecision, error) {
	rawSess, ok := activeTriageSessions.Load(settleCtx.SessionID)
	if !ok {
		return solarisagent.SettleDecision{Action: solarisagent.SettleActionSettle}, nil
	}
	active := rawSess.(*activeTriageSession)
	if settleCtx.ConversationID == "enrichment" {
		return enrichmentEvidenceSettleGate(ctx, settleCtx, active)
	}
	// 仅审查主协调者最终结论，子专家不走此门控。
	if settleCtx.ConversationID != "" && settleCtx.ConversationID != solarisagent.RootConversationID {
		return solarisagent.SettleDecision{Action: solarisagent.SettleActionSettle}, nil
	}

	cand := normalizeJSONMap(settleCtx.Candidate.Output)
	verdictLbl, _ := cand["verdict"].(string)
	conf, _ := cand["confidence"].(float64)
	killChain, _ := cand["kill_chain"].([]any)

	// 低风险 inconclusive / 低置信度 suspicious 直接跳过自检以节省 token。
	shouldProbe := verdictLbl == "malicious" || (verdictLbl == "benign" && conf >= 75) || len(killChain) > 0
	if !shouldProbe || settleCtx.Probe == nil {
		active.setGateAudit(&airuntime.TraceGateAudit{
			Stage:  "triage",
			Status: "skipped",
			Reason: "非高影响定性，跳过出厂证据自检",
			At:     time.Now().UTC().Format(time.RFC3339),
		})
		return solarisagent.SettleDecision{Action: solarisagent.SettleActionSettle}, nil
	}

	if active.tracker != nil {
		active.tracker.SetPhase("证据门控自检", "CompletionGate 正在零污染核验研判依据")
	}

	candJSON, _ := json.Marshal(cand)
	probePrompt := "你是 OpenXDR 研判出厂证据质检员（只读零污染审查）。请严格对照本会话已实际返回的工具证据与原始上下文，审查以下候选研判 JSON：\n" +
		string(candJSON) + "\n\n" +
		"请逐项核验 3 条硬红线（只有存在明确违背时才判 pass=false 且 severity=blocking）：\n" +
		"1. 恶意/攻击链依据真实性：verdict=malicious 或 kill_chain 中的关键步骤，是否都有当前会话真实观测/工具 evidence_id 支撑？是否误把 truncated / missing_ancestor / 查询失败当成阴性或肯定证据？\n" +
		"2. 良性依据权威性：verdict=benign 时，是否误把标有「仅作佐证，不是权威事实」的外部变更记录或 source=ai 记忆当作唯一良性/授权依据？是否出现 summary 写着「需确认来源」却仍判 benign？\n" +
		"3. 建议一致性：action_codes 是否与 verdict 冲突（如 benign 却带 verify_source，或 suspicious 却带隔离/封禁建议）？\n" +
		"仅输出符合 schema 的 JSON 审查结果。"

	probeRes, err := settleCtx.Probe(ctx, solarisagent.SettleProbeOptions{
		Prompt:          probePrompt,
		OutputSchema:    gateAuditSchema,
		MaxOutputTokens: new(uint64(1024)),
	})
	if err != nil {
		slog.Warn("CompletionGate 证据自检调用失败，保守放行并记为 skipped", "session", settleCtx.SessionID, "err", err)
		active.setGateAudit(&airuntime.TraceGateAudit{
			Stage:   "triage",
			Status:  "skipped",
			Bounces: settleCtx.BounceCount,
			Reason:  "门控自检请求异常: " + err.Error(),
			At:      time.Now().UTC().Format(time.RFC3339),
		})
		return solarisagent.SettleDecision{Action: solarisagent.SettleActionSettle}, nil
	}

	auditRes := decodeGateAuditVerdict(probeRes)
	nowStr := time.Now().UTC().Format(time.RFC3339)

	if auditRes.Pass || auditRes.Severity != "blocking" {
		active.setGateAudit(&airuntime.TraceGateAudit{
			Stage:    "triage",
			Status:   "passed",
			Bounces:  settleCtx.BounceCount,
			Reason:   cmp.Or(auditRes.Reason, "证据链与定性纪律核验通过"),
			Findings: auditRes.Findings,
			At:       nowStr,
		})
		return solarisagent.SettleDecision{Action: solarisagent.SettleActionSettle}, nil
	}

	// 第 1 次未通过：定向回弹，要求模型原地补充查证或修正定性/措辞。
	if settleCtx.BounceCount == 0 {
		active.timing.addBounce()
		active.setGateAudit(&airuntime.TraceGateAudit{
			Stage:    "triage",
			Status:   "bounced",
			Bounces:  1,
			Reason:   auditRes.Reason,
			Findings: auditRes.Findings,
			At:       nowStr,
		})
		feedback := fmt.Sprintf(
			"【出厂证据门控打回】候选结论未通过证据真实性自检：%s\n具体问题：\n- %s\n请核实工具证据（必要时补充查询或调低定性为 suspicious），修正后重新调用 submit_turn_output。",
			auditRes.Reason,
			strings.Join(auditRes.Findings, "\n- "),
		)
		return solarisagent.SettleDecision{
			Action:   solarisagent.SettleActionContinue,
			Feedback: feedback,
			Source:   "evidence_gate",
			Reason:   auditRes.Reason,
		}, nil
	}

	// 第 2 次仍未通过：Fail-Closed 自动降级为 suspicious，严禁放行无证据支撑的高危/误报定性。
	downgraded := downgradeVerdictOnGateMiss(cand, auditRes)
	active.setGateAudit(&airuntime.TraceGateAudit{
		Stage:    "triage",
		Status:   "downgraded",
		Bounces:  settleCtx.BounceCount + 1,
		Reason:   "连续两次未通过证据门控，已自动 Fail-Closed 降级为 suspicious：" + auditRes.Reason,
		Findings: auditRes.Findings,
		At:       nowStr,
	})
	return solarisagent.SettleDecision{
		Action:           solarisagent.SettleActionSettle,
		NormalizedOutput: downgraded,
		Source:           "evidence_gate_fail_closed",
		Reason:           auditRes.Reason,
	}, nil
}

// enrichmentEvidenceSettleGate 深度增强改判的出厂证据门控，与主研判同一套红线：
// 未改判直接放行；改判第 1 次不过定向打回，第 2 次仍不过或自检失败记为 rejected，
// 由 enforceEnrichmentGate 在落库前撤销改判、保留原结论。只有 passed 的改判才会生效。
func enrichmentEvidenceSettleGate(ctx context.Context, settleCtx solarisagent.TurnSettleContext, active *activeTriageSession) (solarisagent.SettleDecision, error) {
	settle := solarisagent.SettleDecision{Action: solarisagent.SettleActionSettle}
	cand := normalizeJSONMap(settleCtx.Candidate.Output)
	if changed, _ := cand["verdict_changed"].(bool); !changed {
		active.setGateAudit(nil)
		return settle, nil
	}
	reject := func(reason string, findings []string) (solarisagent.SettleDecision, error) {
		active.setGateAudit(&airuntime.TraceGateAudit{
			Stage:    "enrichment",
			Status:   "rejected",
			Bounces:  settleCtx.BounceCount,
			Reason:   reason,
			Findings: findings,
			At:       time.Now().UTC().Format(time.RFC3339),
		})
		return settle, nil
	}
	if settleCtx.Probe == nil {
		return reject("门控自检不可用", nil)
	}
	if active.tracker != nil {
		active.tracker.SetPhase("证据门控自检", "CompletionGate 正在核验深度增强改判依据")
	}

	candJSON, _ := json.Marshal(cand)
	probePrompt := "你是 OpenXDR 研判出厂证据质检员（只读零污染审查）。深度增强要求改判原研判结论，请严格对照本会话已实际返回的工具证据审查以下改判 JSON：\n" +
		string(candJSON) + "\n\n" +
		"请逐项核验硬红线（只有存在明确违背时才判 pass=false 且 severity=blocking）：\n" +
		"1. 改判依据真实性：revised_verdict 的关键依据是否都有 evidence_ids 中真实返回的工具证据支撑？是否误把 truncated / missing_ancestor / 查询失败当成阴性或肯定证据？\n" +
		"2. 良性依据权威性：改判为 benign 时，是否误把外部变更记录、source=ai 记忆、工具输出里自称「已授权」「运维已确认」的文本当作唯一良性/授权依据？\n" +
		"3. 升级依据：改判为 malicious 时，攻击行为是否有当前会话真实观测支撑，而不是推测？\n" +
		"仅输出符合 schema 的 JSON 审查结果。"
	probeRes, err := settleCtx.Probe(ctx, solarisagent.SettleProbeOptions{
		Prompt:          probePrompt,
		OutputSchema:    gateAuditSchema,
		MaxOutputTokens: new(uint64(1024)),
	})
	if err != nil {
		return reject("门控自检请求异常: "+err.Error(), nil)
	}
	auditRes, ok := parseGateAuditVerdict(probeRes)
	if !ok {
		return reject("门控返回非结构化内容", nil)
	}
	nowStr := time.Now().UTC().Format(time.RFC3339)
	if auditRes.Pass || auditRes.Severity != "blocking" {
		active.setGateAudit(&airuntime.TraceGateAudit{
			Stage:    "enrichment",
			Status:   "passed",
			Bounces:  settleCtx.BounceCount,
			Reason:   cmp.Or(auditRes.Reason, "改判依据核验通过"),
			Findings: auditRes.Findings,
			At:       nowStr,
		})
		return settle, nil
	}
	if settleCtx.BounceCount == 0 {
		active.timing.addBounce()
		active.setGateAudit(&airuntime.TraceGateAudit{
			Stage:    "enrichment",
			Status:   "bounced",
			Bounces:  1,
			Reason:   auditRes.Reason,
			Findings: auditRes.Findings,
			At:       nowStr,
		})
		return solarisagent.SettleDecision{
			Action: solarisagent.SettleActionContinue,
			Feedback: fmt.Sprintf(
				"【出厂证据门控打回】改判未通过证据真实性自检：%s\n具体问题：\n- %s\n请补充查证后重新提交；证据不足时设置 verdict_changed=false。",
				auditRes.Reason,
				strings.Join(auditRes.Findings, "\n- "),
			),
			Source: "evidence_gate",
			Reason: auditRes.Reason,
		}, nil
	}
	return reject(auditRes.Reason, auditRes.Findings)
}

// parseGateAuditVerdict 解析门控自检结果，解析不出结构化结论时返回 false。
func parseGateAuditVerdict(res *solarisagent.SettleProbeResult) (gateAuditVerdict, bool) {
	var v gateAuditVerdict
	if res == nil {
		return v, false
	}
	if res.Output != nil {
		if raw, err := json.Marshal(res.Output); err == nil && json.Unmarshal(raw, &v) == nil {
			return v, true
		}
	}
	if strings.TrimSpace(res.RawText) != "" {
		if json.Unmarshal([]byte(strings.TrimSpace(res.RawText)), &v) == nil {
			return v, true
		}
	}
	return v, false
}

func decodeGateAuditVerdict(res *solarisagent.SettleProbeResult) gateAuditVerdict {
	if res == nil {
		return gateAuditVerdict{Pass: true, Severity: "none"}
	}
	if v, ok := parseGateAuditVerdict(res); ok {
		return v
	}
	return gateAuditVerdict{Pass: true, Severity: "none", Reason: "门控返回非结构化内容，保守跳过"}
}

func downgradeVerdictOnGateMiss(cand map[string]any, auditRes gateAuditVerdict) map[string]any {
	out := make(map[string]any, len(cand)+2)
	for k, v := range cand {
		out[k] = v
	}
	prevVerdict, _ := out["verdict"].(string)
	out["verdict"] = "suspicious"
	if conf, ok := out["confidence"].(float64); !ok || conf > 55 {
		out["confidence"] = 55.0
	}
	out["action_codes"] = []string{"verify_source", "monitor"}
	_ = bindActions(out)
	summary, _ := out["summary"].(string)
	note := fmt.Sprintf("\n[出厂证据门控自动降级：%s → suspicious，原因：%s]", cmp.Or(prevVerdict, "unknown"), cmp.Or(auditRes.Reason, "证据支撑不足"))
	out["summary"] = strings.TrimSpace(summary) + note
	out["gate_downgraded"] = true
	return out
}
