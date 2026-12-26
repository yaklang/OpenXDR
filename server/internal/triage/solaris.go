package triage

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	solarisagent "github.com/LordCasser/solaris-agent/go/v2"
	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/aisessionbinding"
	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/questions"
)

const (
	profileTriageInvestigator = "xdr-triage-investigator"
	profileTriageComposite    = "xdr-triage-composite"
	profileTriageSpecialist   = "xdr-triage-specialist"

	triageMaxConcurrentTools = uint64(4)
	triageMaxOutputTokens    = uint64(8_000)
	specialistMaxOutputToken = uint64(4_000)
)

var (
	triageAllTools = []string{
		"query_events",
		"query_event_raw",
		"query_event_context",
		"process_lineage",
		"host_alerts",
		"process_baseline",
		"collect_endpoint_evidence",
		"ask_controller",
	}
	triageReadOnlyTools = []string{
		"query_events",
		"query_event_raw",
		"query_event_context",
		"process_lineage",
		"host_alerts",
		"process_baseline",
	}
	triageSerialTools = []string{
		"collect_endpoint_evidence",
		"ask_controller",
	}
)

var triageVerdictSchema = map[string]any{
	"type": "object",
	"properties": map[string]any{
		"verdict": map[string]any{
			"type":        "string",
			"enum":        []string{"malicious", "suspicious", "benign"},
			"description": "安全事件定性：malicious 恶意、suspicious 可疑、benign 良性",
		},
		"confidence": map[string]any{
			"type":        "number",
			"minimum":     0,
			"maximum":     100,
			"description": "0 到 100 之间的置信度数值",
		},
		"summary": map[string]any{
			"type":        "string",
			"minLength":   1,
			"description": "用 \\n 分为两段：第一段是一句话核心结论（≤65 字）；第二段写具体取证依据与证据覆盖限制",
		},
		"kill_chain": map[string]any{
			"type":        "array",
			"items":       map[string]any{"type": "string"},
			"description": "按时间顺序还原的攻击链步骤，非攻击事件为空数组",
		},
		"action_codes": map[string]any{
			"type":        "array",
			"minItems":    1,
			"items":       map[string]any{"type": "string"},
			"description": "从服务端建议目录中选择的代码，按优先级排序，不可为空",
		},
		"evidence_claims": map[string]any{
			"type":        "array",
			"description": "已有工具证据时必须非空：逐项引用工具返回中 evidence_id / evidence_facts / evidence_records 里的字段与原值",
			"items": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"evidence_id": map[string]any{"type": "string"},
					"field":       map[string]any{"type": "string"},
					"value":       map[string]any{},
				},
				"required":             []string{"evidence_id", "field", "value"},
				"additionalProperties": false,
			},
		},
	},
	"required":             []string{"verdict", "confidence", "summary", "kill_chain", "action_codes"},
	"additionalProperties": false,
}

var specialistFindingSchema = map[string]any{
	"type": "object",
	"properties": map[string]any{
		"scope": map[string]any{
			"type":        "string",
			"minLength":   1,
			"description": "本子专家负责调查的主机、容器或子范围说明",
		},
		"risk_signal": map[string]any{
			"type":        "string",
			"enum":        []string{"malicious", "suspicious", "benign", "inconclusive"},
			"description": "局部风险信号（最终定性由主协调者综合全部证据判断）",
		},
		"summary": map[string]any{
			"type":        "string",
			"minLength":   1,
			"description": "基于实际工具返回证据的简洁事实摘要，严禁编造未查到的事实或授权",
		},
		"evidence_ids": map[string]any{
			"type":        "array",
			"items":       map[string]any{"type": "string"},
			"description": "本次调查所调用工具返回的 evidence_id 列表（如 query-1、query-2）",
		},
		"gaps": map[string]any{
			"type":        "string",
			"description": "本次调查存在的覆盖限制或证据缺口（截断、缺失父进程、无基线等）",
		},
	},
	"required":             []string{"scope", "risk_signal", "summary", "evidence_ids"},
	"additionalProperties": false,
}

// activeTriageSession 绑定一次运行中的 Solaris 研判会话与服务端权威状态。
// 主协调者与委派子专家共享同一个 SessionID，因此共享同一份线程安全证据台账、范围守卫与耗时统计。
type activeTriageSession struct {
	engine          *Engine
	runCtx          context.Context
	ledger          *evidenceLedger
	timing          *runTiming
	tracker         *airuntime.RunTracker
	gateMaxOut      uint64
	hasHighSeverity bool
	inFlight        atomic.Int32
	scopeErrMu      sync.Mutex
	scopeErr        error
	gateMu          sync.Mutex
	gateAudit       *airuntime.TraceGateAudit
	cancelRunFn     context.CancelFunc
	// budget 深度增强的核查预算；主研判为空，不限
	budget *turnBudget
}

func (s *activeTriageSession) resolveGateMaxOutputTokens() uint64 {
	if s != nil && s.gateMaxOut > 0 {
		return s.gateMaxOut
	}
	return airuntime.DefaultProbeMaxOutputTokens
}

func (s *activeTriageSession) setGateAudit(ga *airuntime.TraceGateAudit) {
	if s == nil {
		return
	}
	s.gateMu.Lock()
	s.gateAudit = ga
	s.gateMu.Unlock()
}

func (s *activeTriageSession) getGateAudit() *airuntime.TraceGateAudit {
	if s == nil {
		return nil
	}
	s.gateMu.Lock()
	defer s.gateMu.Unlock()
	return s.gateAudit
}

func (s *activeTriageSession) setScopeErr(err error) {
	if err == nil {
		return
	}
	s.scopeErrMu.Lock()
	if s.scopeErr == nil {
		s.scopeErr = err
	}
	s.scopeErrMu.Unlock()
	if s.cancelRunFn != nil {
		s.cancelRunFn()
	}
}

func (s *activeTriageSession) getScopeErr() error {
	s.scopeErrMu.Lock()
	defer s.scopeErrMu.Unlock()
	return s.scopeErr
}

// activeTriageSessions 以 Solaris sessionID 为键派发全局注册的调查工具调用。
var activeTriageSessions sync.Map

func solarisBaseInstructions() string {
	return systemPrompt +
		"\n调查工具由服务端绑定当前事件，只能访问该事件资产所在组；未知归属或组外资产会拒绝，查询结果不代表全局数据。" +
		"\n每次工具返回都附带服务端生成的 evidence_id、evidence_facts 与 evidence_records；提交最终结论时必须通过 submit_turn_output 工具输出严格符合契约的结构化对象，不要把 JSON 当作普通聊天文本回复。" +
		"\n仅当事件存在未决的归属、授权、策略或权限关键缺口且上下文未给出权威事实时，调用 ask_controller 向自治总控确定性查找或提交待答问题。" +
		"\n服务端建议目录（未指定 verdict 的代码适用于所有结论；指定 verdict 必须匹配）：\n" +
		ActionContract() + TimeNote()
}

func solarisCompositeInstructions() string {
	return solarisBaseInstructions() + `
复合安全事件协同调查指引：
- 本事件涉及多台主机、跨主机横向边或同一主机上多个容器，已按需启用只读子专家委派能力。
- 若需并行排查不同受影响主机或容器的进程血缘、原文或历史告警，可通过 conversation_spawn(profileId="xdr-triage-specialist", prompt="明确写明待查主机/容器、关键 event_id/process_guid 与要核实的问题") 启动最多 3 个并行子专家，随后调用 conversation_observe(conversationIds=[...], wait=true) 汇总结论。
- 证据已足够明确时直接调查并下结论，不必为了委派而委派。
- 所有子专家调用只读工具产生的 evidence_id（query-1、query-2…）都写入与你共享的同一份服务端证据台账，你可以在最终 submit_turn_output 的 evidence_claims 中直接引用子专家产出的 evidence_id。`
}

func solarisSpecialistInstructions() string {
	return `你是 OpenXDR 复合安全事件的只读专项调查员（xdr-triage-specialist），负责在主协调者指定的单一主机、容器或子问题范围内快速取证。
工作纪律：
- 仅使用提供的只读查询工具核查分配给你的主机、进程血缘、原文、上下文、历史告警或进程基线，不要越权扩展到无关目标。
- 严格区分「本次证据未提供」「查询未命中」「明确未采集」，区分 truncated（条数截断）、raw_truncated（单条正文裁剪）与 missing_ancestor（血缘缺失）；不得编造未查到的事实或未核验授权。
- 调查完成后必须调用 submit_turn_output 提交结构化调查结果，并在 evidence_ids 中准确列出你调用工具返回的 evidence_id（如 query-1、query-2），供主协调者综合研判与引用。` + TimeNote()
}

// triageContextOptions 配置研判与深度增强画像的上下文压缩与 Solaris v2 纯本地三模态召回预算，
// 确保多轮追问与长调查压缩后保留关键 evidence_id、进程血缘、主机/容器标识与总控答复，并启用 <unit_spine> 目录索引。
func triageContextOptions() *solarisagent.ContextOptions {
	return &solarisagent.ContextOptions{
		Compaction: &solarisagent.CompactionOptions{
			Prompt: "请精炼压缩早期只读安全取证历史，严格保留全部已取得的 evidence_id、主机/容器标识、process_guid、关键告警原文事实、总控答复编号及未核实证据缺口。",
		},
		Recall: &solarisagent.RecallConfig{
			MaxPageBytes:  new(solarisagent.DefaultRecallMaxPageBytes),
			SpineMaxBytes: new(solarisagent.DefaultRecallSpineMaxBytes),
		},
	}
}

// EnsureSolarisSurface 向统一 AI 运行时注册研判调查工具与全套画像（幂等）。
func EnsureSolarisSurface(rt *airuntime.Runtime) error {
	return ensureSolarisSurface(rt)
}

// ensureSolarisSurface 按需向统一 AI 运行时注册研判调查工具与三套画像（幂等）。
func ensureSolarisSurface(rt *airuntime.Runtime) error {
	if rt == nil {
		return errors.New("triage: airuntime.Runtime 为空")
	}
	if rt.HasProfile(profileTriageInvestigator) && rt.HasProfile(profileTriageComposite) && rt.HasProfile(profileTriageSpecialist) && rt.HasProfile(profileTriageEnrichment) && rt.HasProfile(profileTriageComposite+trafficSuffix) {
		return nil
	}

	if err := rt.EnsureSharedTool(solarisagent.ToolOptions{
		Name:        questions.AskControllerToolName,
		Description: questions.AskControllerToolDescription,
		Parameters:  questions.AskControllerToolParameters(),
		Idempotent:  new(false),
		Replay:      "unsafe",
	}); err != nil {
		return err
	}

	toolDefs, err := buildSolarisTriageTools()
	if err != nil {
		return err
	}
	if err := rt.RegisterOwnedTools("triage", toolDefs...); err != nil {
		return err
	}

	triageCtxOpts := triageContextOptions()

	investigatorSpec := airuntime.ProfileSpec{
		ID:           profileTriageInvestigator,
		Instructions: solarisBaseInstructions(),
		Tools:        triageAllTools,
		ToolScheduling: &solarisagent.ToolSchedulingOptions{
			MaxConcurrentTools: new(triageMaxConcurrentTools),
			SerialTools:        triageSerialTools,
		},
		Completion: solarisagent.CompletionPolicy{
			Mode:         solarisagent.CompletionModeStrict,
			OutputSchema: triageVerdictSchema,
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
		Context:             triageCtxOpts,
		MaxOutputTokens:     new(triageMaxOutputTokens),
		UseSessionValidator: true,
		EnableKnowledge:     true,
		Limits: solarisagent.ProfileLimits{
			MaxTurnSteps:      new(uint64(10)),
			MaxTurnModelCalls: new(uint64(9)),
			MaxTurnToolCalls:  new(uint64(24)),
		},
	}

	compositeSpec := investigatorSpec
	compositeSpec.ID = profileTriageComposite
	compositeSpec.Instructions = solarisCompositeInstructions()
	compositeSpec.Delegation = &solarisagent.DelegationOptions{
		AllowedProfiles:    []string{profileTriageSpecialist},
		MaxDepth:           1,
		MaxOpenChildren:    3,
		DefaultRetention:   solarisagent.RetentionPersistent,
		AllowCommunication: new(false),
		AllowConfigure:     new(false),
	}
	compositeSpec.Limits = solarisagent.ProfileLimits{
		MaxTurnSteps:      new(uint64(12)),
		MaxTurnModelCalls: new(uint64(11)),
		MaxTurnToolCalls:  new(uint64(32)),
	}

	specialistSpec := airuntime.ProfileSpec{
		ID:           profileTriageSpecialist,
		Instructions: solarisSpecialistInstructions(),
		Tools:        triageReadOnlyTools,
		ToolScheduling: &solarisagent.ToolSchedulingOptions{
			MaxConcurrentTools: new(triageMaxConcurrentTools),
		},
		Completion: solarisagent.CompletionPolicy{
			Mode:         solarisagent.CompletionModeStrict,
			OutputSchema: specialistFindingSchema,
		},
		Retention:           solarisagent.RetentionPersistent,
		MaxOutputTokens:     new(specialistMaxOutputToken),
		UseSessionValidator: true,
		Limits: solarisagent.ProfileLimits{
			MaxTurnSteps:      new(uint64(6)),
			MaxTurnModelCalls: new(uint64(5)),
			MaxTurnToolCalls:  new(uint64(12)),
		},
	}

	for _, spec := range []airuntime.ProfileSpec{investigatorSpec, compositeSpec, specialistSpec, buildEnrichmentProfileSpec(), withTraffic(investigatorSpec), withTraffic(compositeSpec)} {
		if err := rt.RegisterProfile(spec); err != nil {
			return err
		}
	}
	return nil
}

func buildSolarisTriageTools() ([]*solarisagent.ToolDefinition, error) {
	tools := append(slices.Clone(investigationTools), trafficTool)
	defs := make([]*solarisagent.ToolDefinition, 0, len(tools))
	for _, t := range tools {
		var params map[string]any
		if err := json.Unmarshal(t.Function.Parameters, &params); err != nil {
			return nil, fmt.Errorf("triage: 解析工具 %s 参数契约失败: %w", t.Function.Name, err)
		}
		name := t.Function.Name
		td, err := solarisagent.DefineTool(solarisagent.ToolOptions{
			Name:        name,
			Description: t.Function.Description,
			Parameters:  params,
			Idempotent:  new(true),
			Replay:      "safe",
			Execute: func(ctx context.Context, args any, toolCtx solarisagent.ToolContext) (any, error) {
				return executeSolarisTriageTool(ctx, name, args, toolCtx)
			},
		})
		if err != nil {
			return nil, fmt.Errorf("triage: 定义 Solaris 工具 %s 失败: %w", name, err)
		}
		defs = append(defs, td)
	}
	return defs, nil
}

func executeSolarisTriageTool(ctx context.Context, name string, args any, toolCtx solarisagent.ToolContext) (any, error) {
	rawSess, ok := activeTriageSessions.Load(toolCtx.SessionID)
	if !ok {
		return map[string]any{
			"status":   "error",
			"coverage": "unknown",
			"error":    "当前研判会话已结束或未绑定调查上下文",
		}, nil
	}
	sess := rawSess.(*activeTriageSession)
	e := sess.engine
	budgetNote, ok := sess.budget.take(toolCtx.ConversationID)
	if !ok {
		return refusedQueryResult(budgetNote), nil
	}
	trafficLeft := 0
	if name == toolQueryTraffic {
		left, refusal := e.takeTraffic(sess.ledger, toolCtx.ConversationID)
		if refusal != "" {
			return map[string]any{"status": "not_executed", "coverage": "unknown", "error": refusal}, nil
		}
		trafficLeft = left
	}

	started := time.Now()
	limit := toolTimeout
	if name == "collect_endpoint_evidence" {
		limit = evidenceToolTimeout
	}
	baseCtx := ctx
	var stopLink func() bool
	if sess.runCtx != nil {
		linked, cancelLinked := context.WithCancel(sess.runCtx)
		stopLink = context.AfterFunc(ctx, cancelLinked)
		defer func() {
			stopLink()
			cancelLinked()
		}()
		baseCtx = linked
	}
	tctx, cancel := context.WithTimeout(baseCtx, limit)
	defer cancel()

	concurrent := sess.inFlight.Add(1) > 1
	defer sess.inFlight.Add(-1)

	argsBytes, _ := json.Marshal(args)
	argsStr := string(argsBytes)

	var out any
	var err error
	if e.toolExecOverride != nil {
		out, err = e.toolExecOverride(tctx, name, argsStr)
	} else {
		switch name {
		case "process_baseline":
			out, err = e.toolProcessBaseline(tctx, argsStr)
		case "query_events":
			out, err = e.toolQueryEvents(tctx, argsStr)
		case "query_event_context":
			out, err = e.toolEventContext(tctx, argsStr)
		case "query_event_raw":
			out, err = e.toolEventRaw(tctx, argsStr)
		case "collect_endpoint_evidence":
			out, err = e.toolEndpointEvidence(tctx, argsStr)
		case "process_lineage":
			out, err = e.toolProcessLineage(tctx, argsStr)
		case "host_alerts":
			out, err = e.toolHostAlerts(tctx, argsStr)
		case "ask_controller":
			out, err = e.toolAskController(tctx, argsStr)
		case toolQueryTraffic:
			out, err = e.toolTraffic(tctx, argsStr)
		default:
			err = fmt.Errorf("未知工具 %s", name)
		}
	}

	if errors.Is(err, errInvestigationScopeChanged) {
		sess.setScopeErr(err)
	}

	elapsed := time.Since(started).Milliseconds()
	failed := err != nil
	var resultMap map[string]any
	if failed {
		resultMap = map[string]any{
			"status":   "error",
			"coverage": "unknown",
			"error":    err.Error(),
		}
	} else {
		resultMap = normalizeJSONMap(out)
		if name == "ask_controller" {
			if qRef, _ := resultMap["question_ref"].(string); qRef != "" {
				qID, _ := resultMap["question_id"].(string)
				qStatus, _ := resultMap["question_status"].(string)
				kind, _ := resultMap["kind"].(string)
				subjKind, _ := resultMap["subject_kind"].(string)
				subj, _ := resultMap["subject"].(string)
				merged, _ := resultMap["merged"].(bool)
				sess.ledger.RecordQuestion(ControllerQuestionRef{
					Ref:         qRef,
					ID:          qID,
					Status:      qStatus,
					Kind:        kind,
					SubjectKind: subjKind,
					Subject:     subj,
					Merged:      merged,
				})
			}
		}
	}

	qe := sess.ledger.Record(name, resultMap)
	enriched := EmbedIntoToolResult(resultMap, qe)
	if name == toolQueryTraffic {
		failed = resultMap["status"] != "ok"
		enriched = trafficReply(resultMap, qe, trafficLeft)
	}
	if budgetNote != nil {
		enriched["budget"] = budgetNote
	}

	toolLabel := name
	if toolLabel != toolQueryTraffic && !isKnownInvestigationTool(toolLabel) {
		toolLabel = "unknown"
	}
	detail := map[string]any{
		"tool":        toolLabel,
		"duration_ms": elapsed,
		"failed":      failed,
	}
	if name == toolQueryTraffic {
		// 只记查了哪条告警、哪种视图、结果如何；筛选值与返回内容不记
		for _, key := range []string{"alert_id", "view", "result", "reason"} {
			if v, ok := resultMap[key]; ok {
				detail[key] = v
			}
		}
	}
	if n, ok := resultMap["returned"].(float64); ok {
		detail["returned"] = int(n)
	}
	if v, ok := resultMap["truncated"].(bool); ok {
		detail["truncated"] = v
	}
	if concurrent || (toolCtx.ConversationID != "" && toolCtx.ConversationID != solarisagent.RootConversationID) {
		detail["parallel"] = true
	}
	if toolCtx.ConversationID != "" && toolCtx.ConversationID != solarisagent.RootConversationID {
		detail["conversation_id"] = toolCtx.ConversationID
	}
	sess.timing.recordTool(detail, elapsed, failed)
	slog.Info("调查", "tool", name, "evidence_id", qe.ID, "conversation", toolCtx.ConversationID, "failed", failed)
	return enriched, nil
}

func (e *Engine) triageAttemptTimeout(cat airuntime.Catalog) time.Duration {
	if e.AttemptTimeout > 0 {
		return e.AttemptTimeout
	}
	if cat.RequestTimeoutSeconds > 0 {
		return max(cat.EffectiveRequestTimeout(), 180*time.Second)
	}
	if e.LLM != nil {
		return max(e.LLM.Timeout(), 180*time.Second)
	}
	return 180 * time.Second
}

// investigateWithSolaris 使用统一 Solaris AI 运行时执行事件研判：
//   - 按 (incident_id, evidence_key) 隔离会话，避免新证据到来时被旧结论锚定；
//   - 同一 evidence_key 内的 autonomy_followup 尝试通过 PostToInbox 复用既有会话前缀；
//   - 复合事件（多主机/横向边/多容器）启用按需只读子专家并行委派（xdr-triage-composite -> xdr-triage-specialist）；
//   - 全程经 Solaris 5 通道并发执行只读查库工具，以 CompletionModeStrict + OutputValidateFn 实现原地自修正；
//   - 通过观测 WatchEventTypeTurnFailed 执行宿主层模型冷却与多模型/多服务商回退。
func (e *Engine) investigateWithSolaris(
	ctx context.Context,
	inc *ent.Incident,
	sampledAlerts []*ent.Alert,
	incidentContext string,
	trigger string,
	runID string,
	timing *runTiming,
) (answer string, actualModel string, keepSessionID string, err error) {
	if err := ensureSolarisSurface(e.Runtime); err != nil {
		return "", "", "", err
	}

	candidates, cat, err := e.Runtime.ResolveOrderedCandidates(ctx, airuntime.CandidateOptions{Pi: false})
	if err != nil {
		return "", "", "", err
	}

	evidenceKey := IncidentEvidenceKey(inc)
	sid := triageSessionID(inc.ID, evidenceKey)
	composite := isCompositeIncident(inc, sampledAlerts)
	profileID := e.triageProfile(composite)
	effort := strings.TrimSpace(cat.ReasoningEffort)
	timeout := e.triageAttemptTimeout(cat)
	tryReuse := trigger == "autonomy_followup" && inc.TriageFailures == 0 && len(inc.AiVerdict) > 0

	var lastErr error
	var lastFailure *airuntime.FailureInfo
	failures := airuntime.ModelFailures{}
	allTimedOut := true

	for idx, modelKey := range candidates {
		if err := ctx.Err(); err != nil {
			return "", "", "", err
		}
		if err := e.checkInvestigationScope(ctx); err != nil {
			return "", "", "", err
		}

		maxOut := cat.ClampMaxOutputTokens(modelKey, triageMaxOutputTokens)
		attemptCtx, cancel := context.WithTimeout(ctx, timeout)
		resAnswer, resVerdictLabel, hasQuestions, failure, runErr := e.runOneSolarisTriageAttempt(
			attemptCtx,
			inc,
			sampledAlerts,
			sid,
			profileID,
			modelKey,
			effort,
			maxOut,
			incidentContext,
			runID,
			tryReuse && idx == 0,
			timing,
		)
		cancel()

		if runErr == nil {
			e.Runtime.ModelSucceeded(modelKey)
			// 全部成功研判会话默认归档保留（供无锁 Trace 投影与 Copilot probe/followup/fork_explore 复用），
			// 由 janitor 按 SOLARIS_SESSION_TTL_DAYS 与磁盘水位统一回收。
			_ = resVerdictLabel
			_ = hasQuestions
			keepSessionID = sid
			return resAnswer, airuntime.DisplayModel(modelKey), keepSessionID, nil
		}

		lastErr = runErr
		lastFailure = failure

		if ctx.Err() != nil {
			return "", "", "", ctx.Err()
		}
		if errors.Is(runErr, errInvestigationScopeChanged) {
			return "", "", "", runErr
		}

		isAttemptTimeout := errors.Is(runErr, context.DeadlineExceeded)
		if isAttemptTimeout {
			failures[modelKey] = airuntime.FailureInfo{Kind: airuntime.FailureUpstream, Code: "timeout"}
		} else {
			allTimedOut = false
		}

		if failure != nil && failure.FailoverEligible() {
			failures[modelKey] = *failure
			e.Runtime.Cooldown().RecordFailure(modelKey, failure.Cooldown)
			if idx+1 < len(candidates) {
				slog.Warn("事件研判模型调用失败，按冷却策略切换至备用模型",
					"incident", inc.ID,
					"from", modelKey,
					"to", candidates[idx+1],
					"code", failure.Code,
					"status", failure.Status,
					"cooldown", failure.Cooldown.String(),
				)
				continue
			}
		} else if isAttemptTimeout && idx+1 < len(candidates) {
			e.Runtime.Cooldown().RecordFailure(modelKey, time.Minute)
			slog.Warn("事件研判模型推理超时，切换至备用模型",
				"incident", inc.ID,
				"from", modelKey,
				"to", candidates[idx+1],
				"timeout", timeout.String(),
			)
			continue
		} else {
			break
		}
	}

	if outage := e.Runtime.Exhausted(false, failures); outage != 0 {
		return "", "", "", outage
	}
	if allTimedOut && errors.Is(lastErr, context.DeadlineExceeded) {
		return "", "", "", &LLMTransportError{Timeout: timeout}
	}
	if lastFailure != nil && lastFailure.Kind == airuntime.FailureUpstream {
		if lastFailure.Code == "timeout" || lastFailure.Code == "stream-idle-timeout" {
			return "", "", "", &LLMTransportError{Timeout: timeout}
		}
		return "", "", "", &LLMTransportError{}
	}
	return "", "", "", lastErr
}

func (e *Engine) groupPolicyFor(groupID *uuid.UUID) string {
	if e == nil || e.GroupPolicy == nil || groupID == nil || *groupID == uuid.Nil {
		return ""
	}
	return strings.TrimSpace(e.GroupPolicy(*groupID))
}

func solarisInstructionsForProfile(profileID, groupPolicy string) string {
	base := solarisBaseInstructions()
	profileID, withTraffic := strings.CutSuffix(profileID, trafficSuffix)
	if profileID == profileTriageComposite {
		base = solarisCompositeInstructions()
	}
	if withTraffic {
		base += trafficInstructions
	}
	if strings.TrimSpace(groupPolicy) == "" {
		return base
	}
	return base + "\n\n【当前资产组专属防御策略（L1'，仅限本组，不得削弱平台证据与安全红线）】\n" + strings.TrimSpace(groupPolicy)
}

// selectPinnedSkillsForIncident 基于权威 sampledAlerts（资产 OS、容器归属、事件原始字段）与真实
// buildContextWithAlerts 上下文标记，确定性钉选最相关的 L2 Skill（最多 2 项）。
func selectPinnedSkillsForIncident(sampledAlerts []*ent.Alert, incidentContext string) []string {
	var out []string
	push := func(id string) {
		if len(out) >= 2 || slices.Contains(out, id) {
			return
		}
		out = append(out, id)
	}

	var hasContainer, hasWebRCE, hasWindows, hasLinux bool
	scanText := func(lower string) {
		if lower == "" {
			return
		}
		if strings.Contains(lower, "nsenter") ||
			strings.Contains(lower, "docker.sock") ||
			strings.Contains(lower, "release_agent") ||
			strings.Contains(lower, "container=") ||
			strings.Contains(lower, `"runtime":"docker"`) ||
			strings.Contains(lower, `\"runtime\":\"docker\"`) ||
			strings.Contains(lower, `"runtime":"lxc"`) ||
			strings.Contains(lower, `\"runtime\":\"lxc\"`) ||
			strings.Contains(lower, "container_escape") ||
			strings.Contains(lower, "容器逃逸") {
			hasContainer = true
		}
		if strings.Contains(lower, "php-fpm") ||
			strings.Contains(lower, "mysqld") ||
			strings.Contains(lower, "postgres") ||
			strings.Contains(lower, "redis-server") ||
			strings.Contains(lower, "webshell") ||
			strings.Contains(lower, "nginx") ||
			strings.Contains(lower, "tomcat") ||
			strings.Contains(lower, "web-rce") ||
			strings.Contains(lower, "数据库进程拉起") {
			hasWebRCE = true
		}
		if strings.Contains(lower, "powershell") ||
			strings.Contains(lower, "lsass") ||
			strings.Contains(lower, `"event_id":4104`) ||
			strings.Contains(lower, `\"event_id\":4104`) ||
			strings.Contains(lower, `"event_id":4624`) ||
			strings.Contains(lower, `\"event_id\":4624`) ||
			strings.Contains(lower, `"event_id":4625`) ||
			strings.Contains(lower, `\"event_id\":4625`) ||
			strings.Contains(lower, `"event_id":4648`) ||
			strings.Contains(lower, `\"event_id\":4648`) ||
			strings.Contains(lower, "defender") ||
			strings.Contains(lower, "wmi") ||
			strings.Contains(lower, "windows") {
			hasWindows = true
		}
		if strings.Contains(lower, "/dev/tcp") ||
			strings.Contains(lower, "/bin/bash") ||
			strings.Contains(lower, "/bin/sh") ||
			strings.Contains(lower, "/etc/cron") ||
			strings.Contains(lower, "/proc/modules") ||
			strings.Contains(lower, "sshd") ||
			strings.Contains(lower, "authorized_keys") {
			hasLinux = true
		}
	}

	for _, a := range sampledAlerts {
		if a == nil {
			continue
		}
		if a.Edges.Asset != nil && a.Edges.Asset.Os != nil {
			switch strings.ToLower(strings.TrimSpace(*a.Edges.Asset.Os)) {
			case "windows":
				hasWindows = true
			case "linux":
				hasLinux = true
			}
		}
		if a.Edges.Event != nil {
			if containerTag(a.Edges.Event) != "" {
				hasContainer = true
			}
			if len(a.Edges.Event.Raw) > 0 {
				scanText(strings.ToLower(string(a.Edges.Event.Raw)))
			}
		}
		if a.RuleID != "" {
			scanText(strings.ToLower(a.RuleID))
		}
	}
	scanText(strings.ToLower(incidentContext))

	if hasContainer {
		push("domains/container-escape")
	}
	if hasWebRCE {
		push("domains/web-rce")
	}
	if hasWindows {
		push("domains/windows-ad")
	}
	if hasLinux {
		push("domains/linux-intrusion")
	}
	return out
}

func (e *Engine) runOneSolarisTriageAttempt(
	ctx context.Context,
	inc *ent.Incident,
	sampledAlerts []*ent.Alert,
	sid string,
	profileID string,
	modelKey string,
	effort string,
	maxOut uint64,
	incidentContext string,
	runID string,
	tryReuse bool,
	timing *runTiming,
) (answer string, verdictLbl string, hasQuestions bool, failure *airuntime.FailureInfo, err error) {
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	// 从尝试一开始即持有所选模型租约，覆盖 CreateSession → RunTurn 全周期，防止热重载空窗剪除服务商。
	attemptLease := e.Runtime.AcquireActiveModel(sid, modelKey)
	defer e.Runtime.ReleaseActiveModel(attemptLease)

	gateMaxOut := airuntime.DefaultProbeMaxOutputTokens
	if maxOut > 0 && maxOut < gateMaxOut {
		gateMaxOut = maxOut
	}
	hasHighSeverity := e.incidentHasHighSeverity(runCtx, inc.ID, sampledAlerts)
	ledger := newEvidenceLedger()
	active := &activeTriageSession{
		engine:          e,
		runCtx:          runCtx,
		ledger:          ledger,
		timing:          timing,
		gateMaxOut:      gateMaxOut,
		hasHighSeverity: hasHighSeverity,
		cancelRunFn:     cancelRun,
	}
	activeTriageSessions.Store(sid, active)
	defer activeTriageSessions.Delete(sid)
	e.Runtime.RegisterSessionTool(sid, questions.AskControllerToolName, func(tCtx context.Context, args any, toolCtx solarisagent.ToolContext) (any, error) {
		return executeSolarisTriageTool(tCtx, questions.AskControllerToolName, args, toolCtx)
	})
	defer e.Runtime.UnregisterSessionTools(sid)

	// 绑定本次会话的结构化输出校验器：区分主协调者与子专家契约。
	e.Runtime.RegisterSessionValidator(sid, func(vCtx context.Context, rawOutput any, valCtx solarisagent.TurnValidationContext) (solarisagent.ValidationVerdict, error) {
		if scopeErr := active.getScopeErr(); scopeErr != nil {
			return solarisagent.ValidationVerdict{Accepted: false, Feedback: scopeErr.Error(), Code: "scope-changed"}, nil
		}
		if err := e.checkInvestigationScope(vCtx); err != nil {
			active.setScopeErr(err)
			return solarisagent.ValidationVerdict{Accepted: false, Feedback: err.Error(), Code: "scope-changed"}, nil
		}

		// 子专家契约校验：确保其引用的 evidence_ids 全部真实存在于共享证据台账中。
		if valCtx.ProfileKey == profileTriageSpecialist || (valCtx.ConversationID != "" && valCtx.ConversationID != solarisagent.RootConversationID) {
			return validateSpecialistOutput(ledger, rawOutput), nil
		}

		normalized, bindErr := ledger.BindVerdict(rawOutput)
		if bindErr != nil {
			timing.addBounce()
			return solarisagent.ValidationVerdict{
				Accepted: false,
				Feedback: "结论格式、证据引用或建议代码未通过服务端校验，请基于已有工具证据修正后重新调用 submit_turn_output（不要伪造事实或自写 actions 文案）：" + bindErr.Error(),
				Code:     "verdict-validation-failed",
			}, nil
		}
		return solarisagent.ValidationVerdict{
			Accepted:         true,
			NormalizedOutput: normalized,
		}, nil
	})
	defer e.Runtime.UnregisterSessionValidator(sid)

	// 锁定子专家委派边界：强制继承父级不可变元数据与相同模型，拒绝放宽作用域。
	e.Runtime.RegisterSessionSpawnResolver(sid, func(_ context.Context, spawnCtx solarisagent.SpawnResolveContext) (*solarisagent.SpawnResolution, error) {
		if spawnCtx.ProfileID != profileTriageSpecialist {
			return nil, fmt.Errorf("研判仅允许委派 %s 画像", profileTriageSpecialist)
		}
		return &solarisagent.SpawnResolution{
			Metadata: solarisagent.InheritMetadata(),
			Model:    modelKey,
		}, nil
	})
	defer e.Runtime.UnregisterSessionSpawnResolver(sid)

	accessor := e.Runtime.Accessor()
	var sess *solarisagent.Session
	reused := false

	// 严格按单组归属解析组级 L1' 防御策略：跨组事件（groupID == nil）绝不混入任何单一资产组策略。
	groupID := e.incidentSingleGroupID(runCtx, inc.ID)
	groupPolicy := e.groupPolicyFor(groupID)
	groupIDStr := ""
	if groupID != nil && *groupID != uuid.Nil {
		groupIDStr = groupID.String()
	}

	var reusedNeedsDirective bool
	if tryReuse {
		if existing, openErr := accessor.OpenSession(runCtx, sid, solarisagent.OpenSessionOptions{}); openErr == nil {
			_, _ = existing.Rebind(runCtx, solarisagent.RebindOptions{})
			// 校验既有根对话画像与资产组归属与当前预期一致，资产转组/跨组或画像漂移时严禁复用，防止跨组 L1' 策略泄露。
			rootConv, cErr := existing.Conversation(solarisagent.RootConversationID)
			var snap map[string]any
			if cErr == nil {
				snap, cErr = rootConv.Snapshot()
			}
			snapProfile, _ := snap["profileKey"].(string)
			groupMatch := false
			if view, vErr := existing.View(); vErr == nil && view != nil {
				if prevGID, exists := view.Metadata["group_id"]; exists {
					prevStr, _ := prevGID.(string)
					groupMatch = prevStr == groupIDStr
				} else {
					// 历史旧会话无 group_id 元数据时，仅在当前事件无组级策略或跨组不涉及组策略漂移时才允许复用
					groupMatch = groupPolicy == ""
				}
			}
			// 初判带过流量回查的会话照样续用，只是这一轮不再给工具
			if cErr == nil && strings.TrimSuffix(snapProfile, trafficSuffix) == profileID && groupMatch {
				sess = existing
				reused = true
				ledger.RestoreFromVerdict(inc.AiVerdict)
				e.noteExternal(ledger.hasTraffic())
				// 若模型、输出上限或推理力度已变更，先同步到根对话。
				airuntime.SyncConversationBinding(runCtx, rootConv, snap, modelKey, maxOut, effort)
				// 检查既有绑定中的指令（如组 L1' 策略热更新）或门控开关是否已变化；若有漂移则改用 Directive 原子刷新。
				ab, _ := snap["activeBinding"].(map[string]any)
				boundInst, _ := ab["instructions"].(string)
				wantInst := solarisInstructionsForProfile(profileID, groupPolicy)
				if (groupPolicy != "" && boundInst != wantInst) || (groupPolicy == "" && boundInst != "" && boundInst != wantInst) {
					reusedNeedsDirective = true
				}
				if snapProfile != profileID {
					reusedNeedsDirective = reusedNeedsDirective || boundInst != wantInst
					if _, oErr := sess.SetOverrides(runCtx, solarisagent.SessionOverridesPatch{Tools: map[string]solarisagent.ToolOverrideState{
						toolQueryTraffic: solarisagent.ToolOverrideDisabled,
					}}); oErr != nil {
						slog.Warn("续用会话未能收起流量回查工具，调用时会被拒绝", "session", sid, "err", oErr)
					}
				}
				boundSettle, _ := ab["settlePreset"].(string)
				wantSettle := ""
				if get(e.EvidenceGateEnabled) {
					wantSettle = settlePresetEvidenceGate
				}
				if boundSettle != wantSettle {
					reusedNeedsDirective = true
				}
			} else {
				cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = accessor.ReleaseSession(cctx, existing)
				ccancel()
			}
		} else if isTransientTriageOpenErr(openErr) {
			return "", "", false, nil, fmt.Errorf("研判会话正忙或已中断，请稍后重试: %w", openErr)
		}
	}

	if !reused {
		// 创建全新隔离会话前先清除同 sid 可能残留的失败/旧会话目录。
		_ = accessor.DeleteSession(runCtx, sid)
		createOpts := solarisagent.CreateSessionOptions{
			SessionID:       sid,
			ProfileID:       profileID,
			Model:           modelKey,
			HasModel:        true,
			MaxOutputTokens: solarisagent.Set(maxOut),
			Metadata: map[string]any{
				"incident_id":  inc.ID.String(),
				"group_id":     groupIDStr,
				"evidence_key": IncidentEvidenceKey(inc),
				"node_id":      accessor.NodeID(),
			},
		}
		if effort != "" {
			createOpts.Effort = solarisagent.Set(effort)
		}
		if pinned := e.Runtime.FilterLoadedSkills(selectPinnedSkillsForIncident(sampledAlerts, incidentContext)); len(pinned) > 0 {
			createOpts.Skills = pinned
			createOpts.HasSkills = true
		}
		if strings.TrimSuffix(profileID, trafficSuffix) == profileTriageComposite {
			createOpts.InitialTasks = []map[string]any{
				{"id": "t1", "title": "梳理事件图谱、高危告警与受影响资产/容器边界", "status": "pending"},
				{"id": "t2", "title": "按主机/容器分片取证进程血缘、命令原文与上下文", "status": "pending"},
				{"id": "t3", "title": "核对权威事实/自动化基线并提交结构化研判结论", "status": "pending"},
			}
		}
		created, cErr := accessor.CreateSession(runCtx, createOpts)
		if cErr != nil {
			return "", "", false, nil, cErr
		}
		sess = created
	}

	// 注册全局 AI 可观测性遥测，让顶栏 LiveAgentBar 与事件 Trace 实时呈现研判进展。

	keepOnExit := false
	bindingRegistered := false
	defer func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer ccancel()
		_ = accessor.ReleaseSession(cctx, sess)
		deleted := false
		if !keepOnExit && !reused {
			_ = accessor.DeleteSession(cctx, sid)
			deleted = true
		}
		if bindingRegistered {
			nextStatus := aisessionbinding.StatusArchived
			if deleted {
				nextStatus = aisessionbinding.StatusPruned
			}
			e.upsertSessionBinding(cctx, inc.ID, groupID, "triage", sid, IncidentEvidenceKey(inc), profileID, airuntime.DisplayModel(modelKey), nextStatus)
		}
	}()
	incTitle := inc.ID.String()
	if inc.Title != nil && strings.TrimSpace(*inc.Title) != "" {
		incTitle = strings.TrimSpace(*inc.Title)
	}
	tracker := e.Runtime.Telemetry().BeginRun(airuntime.TelemetryMeta{
		SessionID:  sid,
		Kind:       "triage",
		Stage:      "triage",
		EntityKind: "incident",
		EntityID:   inc.ID.String(),
		GroupID:    groupID,
		Title:      incTitle,
		Model:      airuntime.DisplayModel(modelKey),
	})
	defer tracker.End()
	active.tracker = tracker

	// 运行期登记 active 绑定，确保前端在首轮执行期间就能无锁投影实时轨迹。
	e.upsertSessionBinding(runCtx, inc.ID, groupID, "triage", sid, IncidentEvidenceKey(inc), profileID, airuntime.DisplayModel(modelKey), aisessionbinding.StatusActive)
	bindingRegistered = true

	// 订阅会话级事件流（ConversationID="" 覆盖主协调者与所有委派子专家；研判不消费逐字 delta）。
	specialists := captureSpecialistTurns(sess)
	turnStart := time.Now()

	turnRes, turnErr := airuntime.RunTurn(runCtx, e.Runtime, sess, airuntime.RunTurnOptions{
		ConversationID: solarisagent.RootConversationID,
		Feature:        "triage",
		WatchOptions:   airuntime.BackgroundWatchOptions(""),
		Tracker:        tracker,
		OnUsageDelta: func(delta airuntime.UsageTotals, _ map[string]airuntime.UsageTotals) {
			timing.addUsage(int(delta.Input), int(delta.Output), int(delta.CacheRead),
				int(delta.CacheWrite), int(delta.Reasoning), int(delta.Calls))
		},
		OnReconnect: func(context.Context) error {
			for _, sf := range specialists.backfill(sess, inc.ID) {
				ledger.RecordSpecialist(sf)
				timing.addDelegation()
			}
			return nil
		},
		OnEvent: func(_ context.Context, ev solarisagent.WatchEvent) error {
			evType, _ := ev["type"].(string)
			convID, _ := ev["conversationId"].(string)
			if convID == "" || convID == solarisagent.RootConversationID {
				return nil
			}
			switch evType {
			case solarisagent.WatchEventTypeTurnCompleted:
				if !specialists.claim(convID, strVal(ev["turnId"])) {
					return nil
				}
				if sf, ok := decodeSpecialistFinding(convID, ev["output"]); ok {
					ledger.RecordSpecialist(sf)
					timing.addDelegation()
				}
			case solarisagent.WatchEventTypeTurnFailed:
				// 单个子专家失败不直接击穿主协调者，主协调者可通过 observe 感知失败并继续研判。
				slog.Warn("复合研判子专家轮次失败", "incident", inc.ID, "conversation", convID, "code", ev["code"])
			}
			return nil
		},
		Dispatch: func(dCtx context.Context) (string, error) {
			if reused && !reusedNeedsDirective {
				followupMsg := incidentContext
				if !strings.HasPrefix(incidentContext, copilotFollowupPrefix) {
					followupMsg = "自治跟进复查触发（同一证据版本内上下文已刷新）。请结合既有调查记录与下方最新状态核查是否存在已回答的总控问题、新回执或可补齐证据，完成后调用 submit_turn_output 输出更新后的完整研判结论：\n\n" + incidentContext
				}
				pRes, pErr := sess.PostToInbox(dCtx, solarisagent.PostToInboxOptions{
					ConversationID: solarisagent.RootConversationID,
					Source:         "triage_followup",
					Content:        followupMsg,
					Wake:           solarisagent.PostToInboxWakeAlways,
					RequestID:      runID,
					HasRequestID:   runID != "",
				})
				if pErr != nil {
					return "", pErr
				}
				if pRes != nil {
					return pRes.TurnID, nil
				}
				return "", nil
			}
			msgText := incidentContext
			if reused && !strings.HasPrefix(incidentContext, copilotFollowupPrefix) {
				msgText = "自治跟进复查触发（同一证据版本内上下文已刷新）。请结合既有调查记录与下方最新状态核查是否存在已回答的总控问题、新回执或可补齐证据，完成后调用 submit_turn_output 输出更新后的完整研判结论：\n\n" + incidentContext
			}
			behaviors := []solarisagent.DirectiveBehavior{solarisagent.BehaviorMessage(msgText)}
			if groupPolicy != "" || reusedNeedsDirective {
				behaviors = append(behaviors, solarisagent.BehaviorInstructions(solarisagent.Set(solarisInstructionsForProfile(profileID, groupPolicy))))
			}
			if get(e.EvidenceGateEnabled) {
				behaviors = append(behaviors, solarisagent.BehaviorSettlePolicy(solarisagent.Set(settlePresetEvidenceGate)))
			} else {
				behaviors = append(behaviors, solarisagent.BehaviorSettlePolicy(solarisagent.Clear[string]()))
			}
			dRes, dErr := sess.Directive(dCtx, solarisagent.RootConversationID, solarisagent.DirectiveOptions{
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
	// 终态后再做一次子专家持久化补录，确保断流或尾部竞态下零遗漏。
	for _, sf := range specialists.backfill(sess, inc.ID) {
		ledger.RecordSpecialist(sf)
		timing.addDelegation()
	}
	if turnErr != nil {
		if scopeErr := active.getScopeErr(); scopeErr != nil {
			return "", "", false, nil, scopeErr
		}
		return "", "", false, nil, turnErr
	}

	switch turnRes.Outcome.Status {
	case airuntime.TurnStatusCompleted:
		timing.addModelDuration(max(0, time.Since(turnStart).Milliseconds()-timing.snapshot().toolMS))
		outMap := normalizeJSONMap(turnRes.Outcome.Output)
		// 兜底确保所有已收集的子专家摘要与总控问题引用落入最终结论。
		if qs := ledger.Questions(); len(qs) > 0 {
			outMap["controller_questions"] = qs
		}
		if sfs := ledger.Specialists(); len(sfs) > 0 {
			outMap["specialist_findings"] = sfs
		}
		// 对高影响结论执行独立干净上下文对抗复核（Fail-Closed，零共享执行历史防间接提示词注入）。
		// 复核员只看服务端材料（引用到的台账条目 + 按权威度排序的事件上下文），不看本会话的执行历史。
		// 复核调用失败返回错误：本次结论不落库，走研判重试与退避，不当成复核结论永久降级。
		var advAudit *airuntime.TraceGateAudit
		if e.adversarialDue(outMap, hasHighSeverity) {
			material, matErr := e.adversarialMaterial(runCtx, inc, outMap, ledger.Snapshot())
			if matErr != nil {
				return "", "", false, nil, matErr
			}
			var advErr error
			outMap, advAudit, advErr = e.runAdversarialCheck(runCtx, inc.ID, groupID, outMap, material, hasHighSeverity)
			if advErr != nil {
				return "", "", false, nil, advErr
			}
		}
		encoded, mErr := json.Marshal(outMap)
		if mErr != nil {
			return "", "", false, nil, mErr
		}
		metaPatch := map[string]any{}
		if ga := active.getGateAudit(); ga != nil {
			metaPatch["gate_audit"] = ga
		}
		if advAudit != nil {
			metaPatch["adversarial_audit"] = advAudit
			if advAudit.Status == "downgraded" {
				metaPatch["gate_audit"] = advAudit
			}
		}
		if len(metaPatch) > 0 {
			mctx, mcancel := context.WithTimeout(context.Background(), 3*time.Second)
			_, _ = sess.UpdateMetadata(mctx, metaPatch)
			mcancel()
		}
		lbl, _ := outMap["verdict"].(string)
		keepOnExit = true
		return string(encoded), lbl, len(ledger.Questions()) > 0, nil, nil

	case airuntime.TurnStatusFailed:
		if scopeErr := active.getScopeErr(); scopeErr != nil {
			return "", "", false, nil, scopeErr
		}
		info := airuntime.ClassifyTurnFailure(turnRes.Outcome.Code, turnRes.Outcome.Details)
		return "", "", false, &info, errors.New(info.Error())

	case airuntime.TurnStatusCancelled:
		if scopeErr := active.getScopeErr(); scopeErr != nil {
			return "", "", false, nil, scopeErr
		}
		return "", "", false, nil, context.Canceled

	default:
		return "", "", false, nil, fmt.Errorf("triage: 未预期的轮次终态 %q", turnRes.Outcome.Status)
	}
}

func validateSpecialistOutput(ledger *evidenceLedger, rawOutput any) solarisagent.ValidationVerdict {
	m := normalizeJSONMap(rawOutput)
	scope, _ := m["scope"].(string)
	summary, _ := m["summary"].(string)
	if strings.TrimSpace(scope) == "" || strings.TrimSpace(summary) == "" {
		return solarisagent.ValidationVerdict{
			Accepted: false,
			Feedback: "子专家结论的 scope 与 summary 均不能为空",
			Code:     "specialist-invalid",
		}
	}
	if rawIDs, exists := m["evidence_ids"]; exists && rawIDs != nil {
		arr, ok := rawIDs.([]any)
		if !ok {
			return solarisagent.ValidationVerdict{
				Accepted: false,
				Feedback: "evidence_ids 必须是字符串数组",
				Code:     "specialist-invalid",
			}
		}
		for _, item := range arr {
			id, ok := item.(string)
			if !ok || !ledger.HasEvidenceID(id) {
				return solarisagent.ValidationVerdict{
					Accepted: false,
					Feedback: fmt.Sprintf("evidence_id %q 不存在于服务端证据台账中；有效编号（最多 20 项）：%v", id, ledger.ValidIDs(20)),
					Code:     "specialist-invalid-evidence",
				}
			}
		}
	}
	return solarisagent.ValidationVerdict{Accepted: true, NormalizedOutput: m}
}

// specialistTurns 记录派发前各子对话已有的轮次与本次研判已采集的子专家轮次，
// 断流重连后只补录本次研判期间新完成、且尚未经事件采集的子专家结论。
type specialistTurns struct {
	ready bool
	seen  map[string]struct{}
}

func specialistTurnKey(convID, turnID string) string { return convID + "\x00" + turnID }

// captureSpecialistTurns 必须在派发主轮次与订阅事件流之前调用。采集失败时不做补录（宁缺勿把历史结论当成本次）。
func captureSpecialistTurns(sess *solarisagent.Session) *specialistTurns {
	turns, err := listChildTurns(sess)
	if err != nil {
		slog.Warn("采集子专家历史轮次失败，断流窗口内完成的子专家结论将无法补录", "err", err)
		return &specialistTurns{seen: map[string]struct{}{}}
	}
	return newSpecialistTurns(turns)
}

func newSpecialistTurns(prior []childTurn) *specialistTurns {
	st := &specialistTurns{ready: true, seen: make(map[string]struct{}, len(prior))}
	for _, t := range prior {
		st.seen[specialistTurnKey(t.convID, t.turnID)] = struct{}{}
	}
	return st
}

// claim 登记一条子专家轮次，返回 false 表示已采集过（或属于本次研判之前），不得重复记录。
// 缺 turnId 的事件无法去重，照常放行。
func (st *specialistTurns) claim(convID, turnID string) bool {
	if turnID == "" {
		return true
	}
	key := specialistTurnKey(convID, turnID)
	if _, ok := st.seen[key]; ok {
		return false
	}
	st.seen[key] = struct{}{}
	return true
}

// backfill 遍历子对话持久化轮次，返回本次研判期间已完成但未经事件采集的子专家结论。
func (st *specialistTurns) backfill(sess *solarisagent.Session, incID uuid.UUID) []SpecialistFinding {
	if !st.ready {
		slog.Warn("缺少子专家历史轮次基线，跳过断流窗口内的子专家结论补录", "incident", incID)
		return nil
	}
	turns, err := listChildTurns(sess)
	if err != nil {
		slog.Warn("读取子专家持久化轮次失败，断流窗口内完成的子专家结论可能缺失", "incident", incID, "err", err)
		return nil
	}
	return st.collect(turns)
}

func (st *specialistTurns) collect(turns []childTurn) []SpecialistFinding {
	var out []SpecialistFinding
	for _, t := range turns {
		if strVal(t.turn["status"]) != string(airuntime.TurnStatusCompleted) || !st.claim(t.convID, t.turnID) {
			continue
		}
		if sf, ok := decodeSpecialistFinding(t.convID, t.turn["output"]); ok {
			out = append(out, sf)
		}
	}
	return out
}

type childTurn struct {
	convID string
	turnID string
	turn   map[string]any
}

// listChildTurns 列出除主对话外所有对话的持久化轮次。
func listChildTurns(sess *solarisagent.Session) ([]childTurn, error) {
	if sess == nil {
		return nil, errors.New("triage: 会话不可用")
	}
	convs, err := sess.Conversations().List()
	if err != nil {
		return nil, err
	}
	var out []childTurn
	for _, c := range convs {
		convID := strVal(c["conversationId"])
		if convID == "" || convID == solarisagent.RootConversationID {
			continue
		}
		turns, tErr := sess.Turns(convID)
		if tErr != nil {
			return nil, tErr
		}
		for _, t := range turns {
			if turnID := strVal(t["turnId"]); turnID != "" {
				out = append(out, childTurn{convID: convID, turnID: turnID, turn: t})
			}
		}
	}
	return out, nil
}

func decodeSpecialistFinding(convID string, raw any) (SpecialistFinding, bool) {
	data, err := json.Marshal(raw)
	if err != nil {
		return SpecialistFinding{}, false
	}
	var sf SpecialistFinding
	if json.Unmarshal(data, &sf) != nil {
		return SpecialistFinding{}, false
	}
	sf.ConversationID = convID
	if strings.TrimSpace(sf.Scope) == "" && strings.TrimSpace(sf.Summary) == "" {
		return SpecialistFinding{}, false
	}
	sf.RiskSignal = cmp.Or(sf.RiskSignal, "inconclusive")
	return sf, true
}

func isTransientTriageOpenErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{
		"session-already-open",
		"already open",
		"session-busy",
		"busy",
		"locked",
		"canceled",
		"cancelled",
		"deadline exceeded",
		"server-closed",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}
