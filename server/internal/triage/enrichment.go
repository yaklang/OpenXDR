package triage

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	solarisagent "github.com/LordCasser/solaris-agent/go/v2"
	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/aisessionbinding"
	"openxdr/server/ent/incident"
	"openxdr/server/ent/verdictrevision"
	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/incidentwork"
	"openxdr/server/internal/review"
)

const (
	profileTriageEnrichment   = "xdr-triage-enrichment"
	maxConcurrentEnrichments  = 2
	enrichmentMaxOutputTokens = uint64(6_000)
	enrichmentTimeout         = 3 * time.Minute
)

var enrichmentOutputSchema = map[string]any{
	"type": "object",
	"properties": map[string]any{
		"verdict_changed": map[string]any{
			"type":        "boolean",
			"description": "是否因发现确凿新证据/硬反证需要调整原研判 verdict",
		},
		"revised_verdict": map[string]any{
			"type":        "string",
			"enum":        []string{"malicious", "suspicious", "benign"},
			"description": "深度增强复核后的定性（未变化时保持原 verdict）",
		},
		"revised_confidence": map[string]any{
			"type":        "number",
			"minimum":     0,
			"maximum":     100,
			"description": "更新后的置信度",
		},
		"blast_radius": map[string]any{
			"type":        "array",
			"items":       map[string]any{"type": "string"},
			"description": "跨主机扩散、同源 IOC 或关联受影响资产清单（无新扩散为空数组）",
		},
		"persistence_findings": map[string]any{
			"type":        "array",
			"items":       map[string]any{"type": "string"},
			"description": "事发窗口后的持久化/账户/容器二阶段痕迹（无则为空数组）",
		},
		"counter_evidence": map[string]any{
			"type":        "array",
			"items":       map[string]any{"type": "string"},
			"description": "反证核查结果：是否存在可推翻误报的硬反证（无则为空数组）",
		},
		"summary_addendum": map[string]any{
			"type":        "string",
			"minLength":   1,
			"description": "给原研判摘要追加的 2–4 句深度增强结论，明确区分已核实事实与未覆盖缺口",
		},
		"evidence_ids": map[string]any{
			"type":        "array",
			"items":       map[string]any{"type": "string"},
			"description": "本次深度增强新调用的只读工具返回的 evidence_id 列表",
		},
	},
	"required":             []string{"verdict_changed", "revised_verdict", "revised_confidence", "blast_radius", "persistence_findings", "counter_evidence", "summary_addendum", "evidence_ids"},
	"additionalProperties": false,
}

func solarisEnrichmentInstructions() string {
	return fmt.Sprintf(`你是 OpenXDR 告警后异步深度增强狩猎员（xdr-triage-enrichment），在 Fast Verdict 已落盘并通知后，零拷贝继承初判上下文在后台执行更深一层的只读排查。
核心任务（严格只读，不触发主机写操作）：
1. 跨主机同源扩散狩猎：提取初判中的关键命令特征、外联 IP/域名、哈希或账户，检索同组其他资产近 7 天是否存在同源命中或横向移动；
2. 二阶段与持久化检查：核查受影响主机在告警时间窗之后是否新增异常进程、持久化、容器变动或关联告警；
3. 对抗式反证复核：主动检查是否存在能证伪误报的硬证据（权威事实/已知基线）。
纪律：
- 仅引用本次或原台账真实工具返回的 evidence_id，绝不编造；
- 如无实质新发现，保持 verdict_changed=false，简洁记录核查范围与覆盖限制；
- 仅在获得确凿硬证据或硬反证时设置 verdict_changed=true；
- 预算：最多 %d 次查询、%d 轮带查询的模型调用，回执的 budget 是余量。先查最能改变结论的线索，互不依赖的查询放在同一轮并行；
- 余量将尽就收尾；预算用完后查询不再执行，须立即提交，没查到的范围写成未查完，不得写成没有发现；
- 完成后必须调用 submit_turn_output 输出结构化增强结论。`, enrichmentQueryBudget, enrichmentRoundBudget) + TimeNote()
}

func buildEnrichmentProfileSpec() airuntime.ProfileSpec {
	return airuntime.ProfileSpec{
		ID:           profileTriageEnrichment,
		Instructions: solarisEnrichmentInstructions(),
		Tools:        triageReadOnlyTools,
		ToolScheduling: &solarisagent.ToolSchedulingOptions{
			MaxConcurrentTools: new(triageMaxConcurrentTools),
		},
		Completion: solarisagent.CompletionPolicy{
			Mode:         solarisagent.CompletionModeStrict,
			OutputSchema: enrichmentOutputSchema,
			SettlePresets: map[string]solarisagent.SettlePolicyFn{
				settlePresetEvidenceGate: triageEvidenceSettleGate,
			},
			MaxSettleBounces: new(1),
		},
		Retention: solarisagent.RetentionPersistent,
		TaskBoard: &solarisagent.TaskBoardConfig{
			Visibility:           solarisagent.TaskBoardVisibilityTree,
			RequireCleanOnSettle: new(false),
		},
		Context: triageContextOptions(),
		Delegation: &solarisagent.DelegationOptions{
			AllowedProfiles:    []string{profileTriageSpecialist},
			MaxDepth:           1,
			MaxOpenChildren:    2,
			DefaultRetention:   solarisagent.RetentionPersistent,
			AllowCommunication: new(false),
			AllowConfigure:     new(false),
		},
		MaxOutputTokens:     new(enrichmentMaxOutputTokens),
		UseSessionValidator: true,
		EnableKnowledge:     true,
		Limits: solarisagent.ProfileLimits{
			// 正常收尾靠 turnBudget，这里只兜底
			MaxTurnSteps:      new(uint64(16)),
			MaxTurnModelCalls: new(uint64(14)),
			MaxTurnToolCalls:  new(uint64(48)),
		},
	}
}

func canEnrich(inc *ent.Incident) bool {
	return inc != nil && (inc.Status == "open" || inc.Status == "triaged") &&
		(inc.Work == nil || !inc.Work.ManualLock)
}

// shouldTriggerEnrichment 判断一次刚完成的 Fast Verdict 是否值得后台异步 ForkSession 深度增强。
func shouldTriggerEnrichment(inc *ent.Incident, sampledAlerts []*ent.Alert, verdict json.RawMessage) bool {
	if !canEnrich(inc) {
		return false
	}
	lbl := verdictLabel(verdict)
	if lbl == "malicious" {
		return true
	}
	if lbl != "suspicious" {
		return false
	}
	if isCompositeIncident(inc, sampledAlerts) {
		return true
	}
	for _, a := range sampledAlerts {
		if a != nil && a.Severity >= 4 {
			return true
		}
	}
	return false
}

var (
	enrichmentSem = make(chan struct{}, maxConcurrentEnrichments)
	// externalEnrichmentSem 只含连接器告警的事件单独一路，不占第一方深度增强的并发
	externalEnrichmentSem = make(chan struct{}, 1)
	activeEnrichRuns      sync.Map // key: enrichmentSessionID -> struct{}
)

// MaybeLaunchEnrichment 在 Fast Verdict 落库后非阻塞触发后台零拷贝 ForkSession 深度增强。
// 有界并发信号量（最多 2 路）+ 按事件和研判轮次去重，绝不拖慢 Tier 1 首报速度与自主响应。
func (e *Engine) MaybeLaunchEnrichment(
	baseCtx context.Context,
	inc *ent.Incident,
	sampledAlerts []*ent.Alert,
	verdict json.RawMessage,
	sourceSessionID string,
	model string,
	fingerprint string,
) {
	if e == nil || !get(e.EnrichmentEnabled) || e.Runtime == nil || e.DB == nil || sourceSessionID == "" {
		return
	}
	if !shouldTriggerEnrichment(inc, sampledAlerts, verdict) {
		return
	}
	enrichSID := enrichmentSessionID(inc)
	if _, loaded := activeEnrichRuns.LoadOrStore(enrichSID, struct{}{}); loaded {
		return
	}

	parentCtx := context.Background()
	if baseCtx != nil {
		parentCtx = baseCtx
	}

	go func() {
		defer activeEnrichRuns.Delete(enrichSID)
		if e.reuseEnrichment(parentCtx, inc, verdict, fingerprint) {
			return
		}
		sem := enrichmentSem
		if external, err := e.DB.Incident.Query().Where(incident.IDEQ(inc.ID), review.ExternalOnly()).Exist(parentCtx); err != nil || external {
			sem = externalEnrichmentSem
		}
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		case <-parentCtx.Done():
			return
		}
		ctx, cancel := context.WithTimeout(parentCtx, max(enrichmentTimeout, e.Runtime.RequestTimeout(parentCtx)))
		defer cancel()
		if err := e.runAsyncEnrichment(ctx, inc, verdict, sourceSessionID, model, fingerprint); err != nil {
			slog.Warn("告警后异步深度增强未能完成", "incident", inc.ID, "err", err)
		}
	}()
}

func (e *Engine) runAsyncEnrichment(
	ctx context.Context,
	base *ent.Incident,
	baseVerdict json.RawMessage,
	sourceSessionID string,
	baseModel string,
	fingerprint string,
) error {
	if err := ensureSolarisSurface(e.Runtime); err != nil {
		return err
	}
	inc, err := e.DB.Incident.Get(ctx, base.ID)
	if err != nil {
		return err
	}
	if inc.TriageCount != base.TriageCount || !canEnrich(inc) {
		return nil
	}
	cands, cat, err := e.Runtime.ResolveOrderedCandidates(ctx, airuntime.CandidateOptions{Pi: false})
	if err != nil {
		return err
	}
	modelKey := cands[0]
	displayModel := airuntime.DisplayModel(modelKey)

	evKey := IncidentEvidenceKey(inc)
	enrichSID := enrichmentSessionID(inc)
	enrichLease := e.Runtime.AcquireActiveModel(enrichSID, modelKey)
	defer e.Runtime.ReleaseActiveModel(enrichLease)

	worker := &Engine{
		scopeMu:                 &sync.Mutex{},
		investigationID:         inc.ID,
		DB:                      e.DB,
		SQL:                     e.SQL,
		Runtime:                 e.Runtime,
		SessionTTL:              e.SessionTTL,
		Rules:                   e.Rules,
		EvidenceGateEnabled:     e.EvidenceGateEnabled,
		AdversarialCheckEnabled: e.AdversarialCheckEnabled,
		GroupPolicy:             e.GroupPolicy,
		OnVerdict:               e.OnVerdict,
	}
	worker.investigationMembers, err = worker.investigationMembership(ctx)
	if err != nil {
		return err
	}
	groupID := worker.incidentSingleGroupID(ctx, inc.ID)
	groupPolicy := worker.groupPolicyFor(groupID)
	groupIDStr := ""
	if groupID != nil && *groupID != uuid.Nil {
		groupIDStr = groupID.String()
	}
	hasHighSeverity := worker.incidentHasHighSeverity(ctx, inc.ID, nil)

	accessor := e.Runtime.Accessor()
	_ = accessor.DeleteSession(ctx, enrichSID)

	forked, err := accessor.ForkSession(ctx, sourceSessionID, solarisagent.ForkSessionOptions{
		NewSessionID: enrichSID,
	})
	if err != nil {
		return fmt.Errorf("ForkSession 失败: %w", err)
	}
	bindingRegistered := false
	defer func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer ccancel()
		_ = accessor.ReleaseSession(cctx, forked)
		if !bindingRegistered {
			_ = accessor.DeleteSession(cctx, enrichSID)
		}
	}()
	_, _ = forked.Rebind(ctx, solarisagent.RebindOptions{})

	// 校验源会话资产组归属与当前一致后，才对 root 对话零污染提取 Tier 1 摘要，避免跨组/转组后泄露原单组 L1' 策略。
	rootGroupMatches := true
	if view, vErr := forked.View(); vErr == nil && view != nil {
		if prevGID, exists := view.Metadata["group_id"]; exists {
			prevStr, _ := prevGID.(string)
			rootGroupMatches = prevStr == groupIDStr
		}
	}
	seed := ""
	if rootGroupMatches {
		if res, pErr := airuntime.RunSafeProbe(ctx, e.Runtime, forked, solarisagent.RootConversationID, airuntime.SafeProbeOptions{
			Prompt:           "用 12 行以内向后台深度狩猎员交接：1) 已确认的受影响主机、进程、命令、IOC 与定性；2) 本会话已查的 evidence_id；3) 最值得跨主机扩散狩猎或反证核查的 2–3 个线索。",
			FallbackModelKey: modelKey,
			Catalog:          cat,
			DesiredMaxTokens: 4096,
			Feature:          "enrichment_seed",
		}); pErr == nil {
			seed = res.Text
		}
	}

	conv, err := forked.Conversations().Create(ctx, solarisagent.CreateConversationOptions{
		ConversationID:  "enrichment",
		ProfileID:       profileTriageEnrichment,
		Retention:       string(solarisagent.RetentionPersistent),
		Model:           modelKey,
		HasModel:        true,
		MaxOutputTokens: solarisagent.Set(cat.ClampMaxOutputTokens(modelKey, enrichmentMaxOutputTokens)),
		InitialTasks: []map[string]any{
			{"id": "e1", "title": "跨主机同源扩散狩猎（IOC/命令特征/横向移动）", "status": "pending"},
			{"id": "e2", "title": "事发窗口后二阶段持久化与异常活动排查", "status": "pending"},
			{"id": "e3", "title": "对抗式反证核查并输出结构化深度增强结论", "status": "pending"},
		},
	})
	if err != nil {
		return fmt.Errorf("创建 enrichment 对话失败: %w", err)
	}
	_ = conv

	incTitle := inc.ID.String()
	if inc.Title != nil && strings.TrimSpace(*inc.Title) != "" {
		incTitle = strings.TrimSpace(*inc.Title)
	}
	tracker := e.Runtime.Telemetry().BeginRun(airuntime.TelemetryMeta{
		SessionID:  enrichSID,
		Kind:       "enrichment",
		Stage:      "enrichment",
		StageLabel: "深度增强",
		EntityKind: "incident",
		EntityID:   inc.ID.String(),
		GroupID:    groupID,
		Title:      incTitle,
		Model:      cmp.Or(displayModel, baseModel),
	})
	defer tracker.End()
	worker.upsertSessionBinding(ctx, inc.ID, groupID, "enrichment", enrichSID, evKey, profileTriageEnrichment, displayModel, aisessionbinding.StatusActive)
	bindingRegistered = true
	bindingArchived := false
	defer func() {
		if !bindingArchived {
			pctx, pcancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer pcancel()
			worker.upsertSessionBinding(pctx, inc.ID, groupID, "enrichment", enrichSID, evKey, profileTriageEnrichment, displayModel, aisessionbinding.StatusArchived)
		}
	}()

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	ledger := newEvidenceLedger()
	ledger.RestoreFromVerdict(baseVerdict)
	worker.noteExternal(ledger.hasTraffic())
	timing := &runTiming{}
	active := &activeTriageSession{
		engine:      worker,
		runCtx:      runCtx,
		ledger:      ledger,
		timing:      timing,
		tracker:     tracker,
		gateMaxOut:  cat.ClampMaxOutputTokens(modelKey, airuntime.DefaultProbeMaxOutputTokens),
		cancelRunFn: cancelRun,
		budget: &turnBudget{conversationID: "enrichment", rounds: func() int {
			// 模型调用先记账再派发工具；读不到就只按查询次数约束，硬上限兜底
			rep, err := forked.UsageQuery(solarisagent.UsageQuery{ConversationID: "enrichment", Purpose: "turn"})
			if err != nil || rep == nil {
				return 0
			}
			return int(rep.Totals.Attempts)
		}},
	}
	activeTriageSessions.Store(enrichSID, active)
	defer activeTriageSessions.Delete(enrichSID)

	e.Runtime.RegisterSessionValidator(enrichSID, func(vCtx context.Context, rawOutput any, valCtx solarisagent.TurnValidationContext) (solarisagent.ValidationVerdict, error) {
		if scopeErr := active.getScopeErr(); scopeErr != nil {
			return solarisagent.ValidationVerdict{Accepted: false, Feedback: scopeErr.Error(), Code: "scope-changed"}, nil
		}
		if err := worker.checkInvestigationScope(vCtx); err != nil {
			active.setScopeErr(err)
			return solarisagent.ValidationVerdict{Accepted: false, Feedback: err.Error(), Code: "scope-changed"}, nil
		}
		if valCtx.ProfileKey == profileTriageSpecialist {
			return validateSpecialistOutput(ledger, rawOutput), nil
		}
		m := normalizeJSONMap(rawOutput)
		if strings.TrimSpace(strVal(m["summary_addendum"])) == "" {
			return solarisagent.ValidationVerdict{Accepted: false, Feedback: "summary_addendum 不能为空", Code: "enrichment-invalid"}, nil
		}
		rawIDs, _ := m["evidence_ids"].([]any)
		if changed, _ := m["verdict_changed"].(bool); changed && len(rawIDs) == 0 {
			return solarisagent.ValidationVerdict{
				Accepted: false,
				Feedback: "verdict_changed=true 时 evidence_ids 必须列出支撑改判的已核查证据",
				Code:     "enrichment-unverified-evidence",
			}, nil
		}
		if len(rawIDs) > 0 {
			var invalid []string
			for _, item := range rawIDs {
				id := strings.TrimSpace(strVal(item))
				if id != "" && !ledger.HasEvidenceID(id) {
					invalid = append(invalid, id)
				}
			}
			if len(invalid) > 0 {
				return solarisagent.ValidationVerdict{
					Accepted: false,
					Feedback: "evidence_ids 包含未在本会话核查的 ID：" + strings.Join(invalid, ", "),
					Code:     "enrichment-unverified-evidence",
				}, nil
			}
		}
		return solarisagent.ValidationVerdict{Accepted: true, NormalizedOutput: m}, nil
	})
	defer e.Runtime.UnregisterSessionValidator(enrichSID)

	e.Runtime.RegisterSessionSpawnResolver(enrichSID, func(_ context.Context, spawnCtx solarisagent.SpawnResolveContext) (*solarisagent.SpawnResolution, error) {
		if spawnCtx.ProfileID != profileTriageSpecialist {
			return nil, fmt.Errorf("深度增强仅允许委派 %s", profileTriageSpecialist)
		}
		if spent, _, _ := active.budget.state(); spent {
			return nil, fmt.Errorf("%s", budgetSpentNote)
		}
		return &solarisagent.SpawnResolution{Metadata: solarisagent.InheritMetadata(), Model: modelKey}, nil
	})
	defer e.Runtime.UnregisterSessionSpawnResolver(enrichSID)

	prompt := fmt.Sprintf("【Tier 1 初判交接摘要】\n%s\n\n【当前初判结论】\n%s\n\n请基于以上线索执行跨主机扩散狩猎、持久化核查与反证复核，完成后调用 submit_turn_output 提交结构化增强结论。",
		cmp.Or(seed, "（无额外交接摘要）"),
		string(baseVerdict),
	)
	behaviors := []solarisagent.DirectiveBehavior{solarisagent.BehaviorMessage(prompt)}
	if groupPolicy != "" {
		behaviors = append(behaviors, solarisagent.BehaviorInstructions(solarisagent.Set(
			solarisEnrichmentInstructions()+"\n\n【当前资产组专属防御策略（L1'，仅限本组，不得削弱平台证据与安全红线）】\n"+groupPolicy,
		)))
	}
	if eff := strings.TrimSpace(cat.ReasoningEffort); eff != "" {
		behaviors = append(behaviors, solarisagent.BehaviorEffort(solarisagent.Set(eff)))
	}
	if get(e.EvidenceGateEnabled) {
		behaviors = append(behaviors, solarisagent.BehaviorSettlePolicy(solarisagent.Set(settlePresetEvidenceGate)))
	}

	turnRes, err := airuntime.RunTurn(runCtx, e.Runtime, forked, airuntime.RunTurnOptions{
		ConversationID: "enrichment",
		Feature:        "enrichment",
		WatchOptions:   airuntime.BackgroundWatchOptions(""),
		Tracker:        tracker,
		Dispatch: func(dCtx context.Context) (string, error) {
			dRes, dErr := forked.Directive(dCtx, "enrichment", solarisagent.DirectiveOptions{
				Control:   solarisagent.DirectiveFollowUp,
				Behaviors: behaviors,
			})
			if dErr != nil {
				return "", dErr
			}
			if dRes != nil {
				return dRes.TurnID, nil
			}
			return "", nil
		},
	})
	if err != nil {
		return err
	}
	var outMap map[string]any
	switch turnRes.Outcome.Status {
	case airuntime.TurnStatusCompleted:
		outMap = normalizeJSONMap(turnRes.Outcome.Output)
	case airuntime.TurnStatusFailed:
		return fmt.Errorf("enrichment 轮次异常结束: %s", turnRes.Outcome.Code)
	case airuntime.TurnStatusCancelled:
		return fmt.Errorf("enrichment 轮次异常结束: cancelled")
	default:
		return fmt.Errorf("enrichment 轮次异常结束: %s", turnRes.Outcome.Status)
	}
	worker.upsertSessionBinding(ctx, inc.ID, groupID, "enrichment", enrichSID, evKey, profileTriageEnrichment, displayModel, aisessionbinding.StatusArchived)
	bindingArchived = true
	if scopeErr := active.getScopeErr(); scopeErr != nil {
		return scopeErr
	}
	if len(outMap) == 0 {
		return nil
	}
	if get(e.EvidenceGateEnabled) {
		outMap = enforceEnrichmentGate(outMap, active.getGateAudit())
	}
	outMap = enforceEnrichmentBudget(outMap, active.budget, verdictLabel(baseVerdict))
	outMap["evidence_fingerprint"] = fingerprint
	outMap = worker.reviewEnrichmentRevision(ctx, inc, groupID, outMap, ledger.Snapshot(), hasHighSeverity)

	return worker.commitEnrichmentOutcome(ctx, base.TriageCount, groupID, enrichSID, evKey, displayModel, outMap)
}

// reviewEnrichmentRevision 深度增强请求高影响改判（改判为 malicious 或高危事件改判为 benign）时，
// 过独立干净上下文对抗复核。复核员看的是服务端权威上下文与改判引用的台账条目，不看交接摘要等模型产物。
// 复核不确认或调用失败都撤销改判、保留原结论（连同置信度），只追加说明；复核结果记进增强元数据。
func (e *Engine) reviewEnrichmentRevision(
	ctx context.Context,
	inc *ent.Incident,
	groupID *uuid.UUID,
	outMap map[string]any,
	ledger []queryEvidence,
	hasHighSeverity bool,
) map[string]any {
	if changed, _ := outMap["verdict_changed"].(bool); !changed {
		return outMap
	}
	cand := map[string]any{
		"verdict":          strings.TrimSpace(strVal(outMap["revised_verdict"])),
		"confidence":       outMap["revised_confidence"],
		"summary":          strVal(outMap["summary_addendum"]),
		"evidence_ids":     outMap["evidence_ids"],
		"counter_evidence": outMap["counter_evidence"],
	}
	if !e.adversarialDue(cand, hasHighSeverity) {
		return outMap
	}
	var audit *airuntime.TraceGateAudit
	material, err := e.adversarialMaterial(ctx, inc, cand, ledger)
	if err == nil {
		_, audit, err = e.runAdversarialCheck(ctx, inc.ID, groupID, cand, material, hasHighSeverity)
	}
	if err != nil {
		audit = &airuntime.TraceGateAudit{
			Stage:  "triage_adversarial",
			Status: "error",
			Reason: err.Error(),
			At:     time.Now().UTC().Format(time.RFC3339),
		}
	}
	out := make(map[string]any, len(outMap)+1)
	for k, v := range outMap {
		out[k] = v
	}
	out["adversarial_audit"] = audit
	note := ""
	switch audit.Status {
	case "passed":
		return out
	case "downgraded":
		note = "独立对抗复核已拦截深度增强改判，保留原研判结论：" + cmp.Or(audit.Reason, "干净上下文复核未确认")
	default:
		note = "独立对抗复核调用失败，本次不改判，保留原研判结论"
	}
	out["verdict_changed"] = false
	delete(out, "revised_confidence")
	out["summary_addendum"] = strings.TrimSpace(strings.TrimSpace(strVal(outMap["summary_addendum"])) + "\n[" + note + "]")
	return out
}

func (e *Engine) commitEnrichmentOutcome(
	ctx context.Context,
	baseRound int,
	groupID *uuid.UUID,
	enrichSID string,
	evKey string,
	model string,
	enrichOut map[string]any,
) error {
	tx, err := e.DB.Tx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	inc, err := e.lockInvestigationScope(ctx, tx)
	if err != nil {
		return err
	}
	// 重研判和追问都会递增轮次，即使证据版本相同，旧增强也不能合入新版结论。
	if inc.TriageCount != baseRound || !canEnrich(inc) {
		return nil
	}

	merged := normalizeJSONMap(inc.AiVerdict)
	if merged == nil {
		merged = map[string]any{}
	}
	prevVerdict, newVerdict, downgradeSrc := applyEnrichmentVerdict(merged, enrichOut)

	now := time.Now().UTC()
	if add := strings.TrimSpace(strVal(enrichOut["summary_addendum"])); add != "" {
		baseSum := strings.TrimSpace(strVal(merged["summary"]))
		merged["summary"] = baseSum + "\n\n【深度增强核查】" + add
	}
	meta := map[string]any{
		"session_id":           enrichSID,
		"model":                model,
		"blast_radius":         enrichOut["blast_radius"],
		"persistence_findings": enrichOut["persistence_findings"],
		"counter_evidence":     enrichOut["counter_evidence"],
		"summary_addendum":     enrichOut["summary_addendum"],
		"evidence_fingerprint": enrichOut["evidence_fingerprint"],
		"updated_at":           now.Format(time.RFC3339),
	}
	if audit := enrichOut["adversarial_audit"]; audit != nil {
		meta["adversarial_audit"] = audit
	}
	if budget := enrichOut["budget"]; budget != nil {
		meta["budget"] = budget
	}
	merged["enrichment"] = meta
	// 已落库结论的标记随 merged 保留，增强期间看到的在这里补上
	if e.sawExternal() {
		merged[externalField] = true
	}

	encoded, err := json.Marshal(merged)
	if err != nil {
		return err
	}

	upd := tx.Incident.UpdateOneID(inc.ID).
		Where(incident.StatusIn("open", "triaged")).
		SetAiVerdict(encoded)
	// triaged_at 保留主研判取上下文的时刻：增强期间新到的证据仍晚于它，照常触发重研判，冷却也不被重置
	again, err := rearm(ctx, tx, inc, encoded)
	if err != nil {
		return err
	}
	if again && newVerdict != prevVerdict {
		upd.ClearNotifiedAt()
	}
	if err := upd.Exec(ctx); err != nil {
		return err
	}

	note := "告警后异步深度增强核查"
	if blast, ok := enrichOut["blast_radius"].([]any); ok && len(blast) > 0 {
		note = fmt.Sprintf("深度增强发现 %d 条跨主机扩散/同源线索", len(blast))
	}
	rev, err := RecordVerdictRevision(ctx, tx.Client(), RevisionInput{
		IncidentID:       inc.ID,
		Source:           verdictrevision.SourceEnrichment,
		Actor:            model,
		SolarisSessionID: enrichSID,
		EvidenceKey:      evKey,
		VerdictJSON:      encoded,
		Note:             note,
		DowngradeSource:  downgradeSrc,
	})
	if err != nil {
		return err
	}
	current, err := tx.Incident.Get(ctx, inc.ID)
	if err != nil {
		return err
	}
	if err := incidentwork.Refresh(ctx, tx.Client(), current, now); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if newVerdict != prevVerdict && e.OnVerdict != nil {
		e.OnVerdict(ctx, inc.ID, encoded)
	}

	e.Runtime.Telemetry().Publish(airuntime.TelemetryEvent{
		Type:    "verdict.revised",
		GroupID: groupID,
		Data: map[string]any{
			"incidentId":    inc.ID.String(),
			"revisionNo":    rev.RevisionNo,
			"source":        string(verdictrevision.SourceEnrichment),
			"prevVerdict":   prevVerdict,
			"newVerdict":    newVerdict,
			"changeSummary": rev.ChangeSummary,
		},
	})
	slog.Info("告警后异步深度增强完成", "incident", inc.ID, "rev", rev.RevisionNo, "changed", newVerdict != prevVerdict, "verdict", newVerdict)
	return nil
}

// enrichmentDefaultActions 增强改判后按新结论重新给出建议代码，不沿用旧结论的处置建议。
var enrichmentDefaultActions = map[string][]any{
	"benign":     {"review_closure"},
	"suspicious": {"verify_source", "monitor"},
	"malicious":  {"review_response", "preserve_evidence"},
}

// applyEnrichmentVerdict 把增强结论合入已落库结论：改判时按新结论重算建议代码与文案，
// 清掉旧的 response_tier；返回改判前后的定性与降级来源。
func applyEnrichmentVerdict(merged, enrichOut map[string]any) (prevVerdict, newVerdict, downgradeSrc string) {
	prevVerdict = strVal(merged["verdict"])
	newVerdict = prevVerdict
	if rc, ok := enrichOut["revised_confidence"].(float64); ok && rc > 0 {
		merged["confidence"] = rc
	}
	changed, _ := enrichOut["verdict_changed"].(bool)
	rv := strVal(enrichOut["revised_verdict"])
	if _, known := enrichmentDefaultActions[rv]; !changed || !known || rv == prevVerdict {
		return prevVerdict, newVerdict, ""
	}
	newVerdict = rv
	merged["verdict"] = rv
	// 改判后不再是当初被降级的那个结论
	delete(merged, "downgraded_from")
	delete(merged, "downgrade_reason")
	merged["action_codes"] = slices.Clone(enrichmentDefaultActions[rv])
	delete(merged, "actions")
	delete(merged, "response_tier")
	_ = bindActions(merged)
	if (prevVerdict == "malicious" || prevVerdict == "suspicious") && newVerdict == "benign" {
		downgradeSrc = "enrichment"
		merged["downgrade_source"] = downgradeSrc
	}
	return prevVerdict, newVerdict, downgradeSrc
}

// enforceEnrichmentGate 改判必须通过出厂证据门控：门控未跑、打回后未再过、被拒或自检失败，
// 一律撤销改判并保留原结论；只追加核查说明，不动定性和置信度。
func enforceEnrichmentGate(out map[string]any, ga *airuntime.TraceGateAudit) map[string]any {
	if changed, _ := out["verdict_changed"].(bool); !changed || ga != nil && ga.Status == "passed" {
		return out
	}
	reason := "门控未执行"
	if ga != nil {
		reason = cmp.Or(ga.Reason, ga.Status)
	}
	reverted := make(map[string]any, len(out))
	for k, v := range out {
		reverted[k] = v
	}
	reverted["verdict_changed"] = false
	delete(reverted, "revised_confidence")
	reverted["summary_addendum"] = strings.TrimSpace(strVal(out["summary_addendum"])) +
		fmt.Sprintf("\n[增强改判 %s 未通过出厂证据门控，保留原结论：%s]", strVal(out["revised_verdict"]), reason)
	slog.Warn("深度增强改判未通过证据门控，已撤销改判", "revised", out["revised_verdict"], "reason", reason)
	return reverted
}

func strVal(v any) string {
	s, _ := v.(string)
	return s
}

// 同一份证据也可能再次研判，每轮单独归档，旧修订仍指向原会话。
func enrichmentSessionID(inc *ent.Incident) string {
	return fmt.Sprintf("enrich-%s-r%d", inc.ID, inc.TriageCount)
}
