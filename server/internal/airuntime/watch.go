package airuntime

import (
	"cmp"
	"encoding/json"
	"errors"
	"log/slog"

	solarisagent "github.com/LordCasser/solaris-agent/go/v2"
)

const (
	// DefaultWatchMaxQueueItems OpenXDR 进程内 Solaris WatchStream 的默认队列条数（覆盖 SDK 默认 128）。
	DefaultWatchMaxQueueItems = 2048
	// DefaultWatchMaxQueueBytes OpenXDR 进程内 Solaris WatchStream 的默认字节预算（8 MiB，覆盖 SDK 默认 1 MiB）。
	DefaultWatchMaxQueueBytes = 8 * 1024 * 1024
	// DefaultMaxSlowObserverReconnects 单次等待轮次终态期间允许连续因 slow-observer 重建订阅的最大次数。
	DefaultMaxSlowObserverReconnects = 16
)

// DefaultWatchServerOptions 返回 OpenXDR 推荐的 AgentServer WatchStream 默认参数：
// 放大队列缓冲并默认开启无损因果屏障 delta 合并，避免流式突发或慢落库击穿监听流。
func DefaultWatchServerOptions() *solarisagent.WatchServerOptions {
	return &solarisagent.WatchServerOptions{
		MaxQueueItems:  new(DefaultWatchMaxQueueItems),
		MaxQueueBytes:  new(DefaultWatchMaxQueueBytes),
		CoalesceDeltas: new(true),
	}
}

// BackgroundWatchOptions 构造无需消费逐字 delta 的后台 WatchOptions（结构化审计、探测、研判、增强与定时任务）。
// 通过 ExcludeTypes 排除 delta，使 Solaris 内核的 19 位 activeTypeMask 在源头零锁跳过逐字帧构建与投递。
func BackgroundWatchOptions(conversationID string) solarisagent.WatchOptions {
	return solarisagent.WatchOptions{
		ConversationID: conversationID,
		ExcludeTypes:   []string{solarisagent.WatchEventTypeDelta},
	}
}

// StreamingWatchOptions 构造需要逐字流式输出的 WatchOptions（交互式 Copilot 对话）。
// 队列容量与无损 delta 合并策略默认继承 AgentServerOptions.Watch。
func StreamingWatchOptions(conversationID string) solarisagent.WatchOptions {
	return solarisagent.WatchOptions{
		ConversationID: conversationID,
	}
}

// IsSlowObserverError 判断错误是否为 Solaris WatchStream 观察者缓冲溢出（503 slow-observer）。
// 该错误仅表示单条观察流队列溢出，底层轮次仍在正常执行，调用方应重建订阅并对账状态而非取消轮次。
func IsSlowObserverError(err error) bool {
	return solarisagent.IsErrorCode(err, "slow-observer")
}

// TurnStatus 表示 Solaris 持久化轮次记录的状态值。
type TurnStatus string

const (
	TurnStatusRunning   TurnStatus = "running"
	TurnStatusCompleted TurnStatus = "completed"
	TurnStatusFailed    TurnStatus = "failed"
	TurnStatusCancelled TurnStatus = "cancelled"
)

// TurnOutcome 描述通过持久化 Turn 记录对账得到的轮次状态与终态负载。
type TurnOutcome struct {
	Found         bool
	TurnID        string
	Status        TurnStatus
	Output        any
	PartialOutput *solarisagent.TurnPartialOutput
	Code          string
	Details       map[string]any
}

// Settled 报告该轮次是否已落盘终态（completed / failed / cancelled）。
func (o TurnOutcome) Settled() bool {
	return o.Found && (o.Status == TurnStatusCompleted || o.Status == TurnStatusFailed || o.Status == TurnStatusCancelled)
}

// ErrTurnAnchorUnresolved 表示派发前历史轮次采集失败且始终没拿到本轮 turnId，无法区分本轮与历史轮次。
// 调用方必须按失败处理，不得把历史轮次的结论当成本轮结果。
var ErrTurnAnchorUnresolved = errors.New("airuntime: 本轮 turnId 未知且历史轮次基线采集失败，无法对账轮次终态")

// TurnAnchor 记录派发新轮次前的历史基线与目标 turnId，用于在 slow-observer 重建订阅时精准定位本轮终态。
type TurnAnchor struct {
	ConversationID string
	TurnID         string
	PriorTurnIDs   map[string]struct{}
	// PriorUnknown 历史轮次采集失败（区别于“本来就没有历史轮次”），此时只能凭 TurnID 对账。
	PriorUnknown bool
}

// CaptureTurnAnchor 在派发新轮次前采集目标对话已有的持久化轮次 ID 集合。
func CaptureTurnAnchor(sess *solarisagent.Session, conversationID string) TurnAnchor {
	anchor := TurnAnchor{ConversationID: conversationID}
	if sess == nil {
		return anchor
	}
	turns, err := sess.Turns(conversationID)
	if err != nil {
		slog.Warn("采集历史轮次基线失败，断流对账将只认本轮 turnId", "conversation", conversationID, "err", err)
		anchor.PriorUnknown = true
		return anchor
	}
	return anchorFromTurns(anchor, turns)
}

func anchorFromTurns(anchor TurnAnchor, turns []map[string]any) TurnAnchor {
	if len(turns) == 0 {
		return anchor
	}
	anchor.PriorTurnIDs = make(map[string]struct{}, len(turns))
	for _, t := range turns {
		if id := strField(t, "turnId"); id != "" {
			anchor.PriorTurnIDs[id] = struct{}{}
		}
	}
	return anchor
}

// ObserveTurnID 在获得本次派发轮次的 turnId（来自 Directive/PostToInbox 回执或 turn_started 事件）后锁定锚点。
func (a *TurnAnchor) ObserveTurnID(turnID string) {
	if a == nil || turnID == "" || a.TurnID != "" {
		return
	}
	a.TurnID = turnID
}

// InspectTurnOutcome 读取 Solaris 持久化 Turn 列表，对账锚定轮次是否已在断流窗口内进入终态。
// 调用方必须先重建新的 sess.Watch 订阅再调用本函数，以消除“检查为运行中→随后完成→尚未重连”的漏事件竞态。
// 历史基线采集失败且 turnId 未知时返回 ErrTurnAnchorUnresolved，调用方须按失败处理。
func InspectTurnOutcome(sess *solarisagent.Session, anchor TurnAnchor) (TurnOutcome, error) {
	if sess == nil {
		return TurnOutcome{}, nil
	}
	if anchor.TurnID == "" && anchor.PriorUnknown {
		return TurnOutcome{}, ErrTurnAnchorUnresolved
	}
	turns, err := sess.Turns(anchor.ConversationID)
	if err != nil {
		return TurnOutcome{}, err
	}
	return outcomeFromTurns(anchor, turns)
}

func outcomeFromTurns(anchor TurnAnchor, turns []map[string]any) (TurnOutcome, error) {
	if anchor.TurnID == "" && anchor.PriorUnknown {
		return TurnOutcome{}, ErrTurnAnchorUnresolved
	}
	var matched map[string]any
	if anchor.TurnID != "" {
		for i := len(turns) - 1; i >= 0; i-- {
			if strField(turns[i], "turnId") == anchor.TurnID {
				matched = turns[i]
				break
			}
		}
	} else {
		for i := len(turns) - 1; i >= 0; i-- {
			id := strField(turns[i], "turnId")
			if id == "" {
				continue
			}
			if _, existed := anchor.PriorTurnIDs[id]; !existed {
				matched = turns[i]
				break
			}
		}
	}
	if matched == nil {
		return TurnOutcome{}, nil
	}
	out := TurnOutcome{
		Found:  true,
		TurnID: strField(matched, "turnId"),
		Status: TurnStatus(strField(matched, "status")),
	}
	switch out.Status {
	case TurnStatusCompleted:
		out.Output = matched["output"]
	case TurnStatusFailed:
		out.Code = cmp.Or(strField(matched, "code"), nestedStrField(matched, "error", "code"), "internal-error")
		if d, ok := matched["details"].(map[string]any); ok && len(d) > 0 {
			out.Details = d
		} else if errObj, ok := matched["error"].(map[string]any); ok && errObj != nil {
			if d, ok := errObj["details"].(map[string]any); ok && len(d) > 0 {
				out.Details = d
			}
		}
	case TurnStatusCancelled:
		out.PartialOutput = parseTurnPartialOutput(matched["partialOutput"])
	}
	return out, nil
}

func parseTurnPartialOutput(raw any) *solarisagent.TurnPartialOutput {
	if raw == nil {
		return nil
	}
	switch v := raw.(type) {
	case *solarisagent.TurnPartialOutput:
		if v == nil {
			return nil
		}
		cp := *v
		return &cp
	case solarisagent.TurnPartialOutput:
		cp := v
		return &cp
	default:
		b, err := json.Marshal(raw)
		if err != nil || len(b) == 0 || string(b) == "null" {
			return nil
		}
		var po solarisagent.TurnPartialOutput
		if json.Unmarshal(b, &po) != nil {
			return nil
		}
		if po.Text == "" && len(po.Blocks) == 0 && po.RequestRef == "" {
			return nil
		}
		return &po
	}
}

func nestedStrField(m map[string]any, outer, inner string) string {
	if m == nil {
		return ""
	}
	sub, ok := m[outer].(map[string]any)
	if !ok || sub == nil {
		return ""
	}
	return strField(sub, inner)
}

// usagePurposeProbe Solaris 只读探针的用量用途。
const usagePurposeProbe = "probe"

// UsageReporter 提供 Solaris 持久化用量报告（*solarisagent.Session 满足该接口）。
type UsageReporter interface {
	UsageQuery(query solarisagent.UsageQuery) (*solarisagent.UsageReport, error)
}

// UsageLedger 记录一次等待期间经 WatchStream 计入的用量，slow-observer 重建订阅后以
// Solaris 持久化用量报告补齐断流窗口内丢失的 usage 事件。
//
// 口径：基线 = 订阅前的用量报告；已计入 = 流上收到的 usage 事件 + 历次补齐的差额；
// 对账时差额 = (当前报告 − 基线) − 已计入，并把水位推进到报告的 commitSeq，
// 之后流上 commitSeq 不晚于水位的 usage 事件已包含在报告里，不再重复计入。
type UsageLedger struct {
	feature        string
	sessionID      string
	conversationID string
	ready          bool
	watermark      uint64
	baseModel      map[string]UsageTotals
	baseConv       map[string]UsageTotals
	seenModel      map[string]UsageTotals
	seenConv       map[string]UsageTotals
}

// UsageGap 一次对账补齐的用量差额。
type UsageGap struct {
	// Total 按模型汇总的差额总量（Calls 为补齐的模型调用次数）。
	Total UsageTotals
	// ByConversation 按对话拆分的差额，供只统计主对话调用次数的调用方使用。
	ByConversation map[string]UsageTotals
	// Events 按模型拆分的差额，可直接交给 EmitUsage 落库（Status 为 "reconciled"）。
	Events []UsageEvent
}

// NewUsageLedger 采集用量基线，必须在 sess.Watch 订阅之前调用。
// conversationID 必须与 WatchOptions.ConversationID 一致（空串表示整个会话）。
// 基线采集失败时账本仍可用于过滤，但 Reconcile 会报错，调用方须记录可能少记。
func NewUsageLedger(rep UsageReporter, feature, sessionID, conversationID string) *UsageLedger {
	l := &UsageLedger{
		feature:        feature,
		sessionID:      sessionID,
		conversationID: conversationID,
		seenModel:      map[string]UsageTotals{},
		seenConv:       map[string]UsageTotals{},
	}
	if rep == nil {
		return l
	}
	report, err := rep.UsageQuery(solarisagent.UsageQuery{ConversationID: conversationID})
	if err != nil || report == nil {
		slog.Warn("采集用量基线失败，断流窗口内的用量将无法补齐", "session", sessionID, "feature", feature, "err", err)
		return l
	}
	l.baseModel, l.baseConv = usageReportGroups(report)
	l.watermark = report.Snapshot.CommitSeq
	l.ready = true
	return l
}

// Admit 登记一条 WatchStream usage 事件。返回 false 表示该事件已被之前的对账计入，调用方不得再累加。
func (l *UsageLedger) Admit(ev solarisagent.WatchEvent) bool {
	if seq, ok := uint64Field(ev, "commitSeq"); ok && seq <= l.watermark {
		return false
	}
	usageMap, _ := ev["usage"].(map[string]any)
	u := UsageTotals{
		Input:      int64Field(usageMap, "input"),
		Output:     int64Field(usageMap, "output"),
		CacheRead:  int64Field(usageMap, "cacheRead"),
		CacheWrite: int64Field(usageMap, "cacheWrite"),
		Reasoning:  int64Field(usageMap, "reasoning"),
		Calls:      1,
	}
	addTo(l.seenModel, strField(ev, "model"), u)
	addTo(l.seenConv, strField(ev, "conversationId"), u)
	return true
}

// Reconcile 读取当前持久化用量报告，返回断流窗口内未经事件流计入的差额并登记为已计入。
// 必须在重建订阅之后调用，保证报告之后提交的用量都能从新流上收到。
func (l *UsageLedger) Reconcile(rep UsageReporter) (UsageGap, error) {
	if !l.ready {
		return UsageGap{}, errors.New("airuntime: 缺少用量基线，无法对账断流窗口内的用量")
	}
	if rep == nil {
		return UsageGap{}, errors.New("airuntime: 会话不可用，无法对账用量")
	}
	report, err := rep.UsageQuery(solarisagent.UsageQuery{ConversationID: l.conversationID})
	if err != nil {
		return UsageGap{}, err
	}
	if report == nil {
		return UsageGap{}, errors.New("airuntime: 用量报告为空")
	}
	nowModel, nowConv := usageReportGroups(report)
	gap := UsageGap{ByConversation: map[string]UsageTotals{}}
	for model, now := range nowModel {
		d := usageDelta(now, l.baseModel[model], l.seenModel[model])
		if d == (UsageTotals{}) {
			continue
		}
		addTo(l.seenModel, model, d)
		gap.Total.Add(d)
		// 仅 Calls > 0 但五维 token 全为 0 时不发空用量事件，与 ParseWatchUsageEvent 同口径。
		if d.Input == 0 && d.Output == 0 && d.CacheRead == 0 && d.CacheWrite == 0 && d.Reasoning == 0 {
			continue
		}
		// 每个模型只发一条聚合事件：大缺口按调用拆分会塞爆全局用量队列，调用次数记在 Calls 上。
		gap.Events = append(gap.Events, UsageEvent{
			Feature:        l.feature,
			Model:          DisplayModel(model),
			CatalogModel:   model,
			SessionID:      l.sessionID,
			ConversationID: l.conversationID,
			Status:         "reconciled",
			Calls:          max(1, d.Calls),
			Input:          d.Input,
			Output:         d.Output,
			CacheRead:      d.CacheRead,
			CacheWrite:     d.CacheWrite,
			Reasoning:      d.Reasoning,
		})
	}
	for conv, now := range nowConv {
		d := usageDelta(now, l.baseConv[conv], l.seenConv[conv])
		if d == (UsageTotals{}) {
			continue
		}
		addTo(l.seenConv, conv, d)
		gap.ByConversation[conv] = d
	}
	l.watermark = max(l.watermark, report.Snapshot.CommitSeq)
	return gap, nil
}

func addTo(m map[string]UsageTotals, key string, u UsageTotals) {
	cur := m[key]
	cur.Add(u)
	m[key] = cur
}

// usageDelta 逐维计算 now − base − seen，负数（理论上不应出现）按 0 处理，宁可少补也不重复计入。
func usageDelta(now, base, seen UsageTotals) UsageTotals {
	d := func(n, b, s int64) int64 { return max(0, n-b-s) }
	return UsageTotals{
		Input:      d(now.Input, base.Input, seen.Input),
		Output:     d(now.Output, base.Output, seen.Output),
		CacheRead:  d(now.CacheRead, base.CacheRead, seen.CacheRead),
		CacheWrite: d(now.CacheWrite, base.CacheWrite, seen.CacheWrite),
		Reasoning:  d(now.Reasoning, base.Reasoning, seen.Reasoning),
		Calls:      d(now.Calls, base.Calls, seen.Calls),
	}
}

// usageReportGroups 把用量报告拆成按模型、按对话的五维汇总。
// 调用次数取各维度上报次数的最大值：usage 事件只在尝试终态且至少上报一维时产生，与之同口径；
// 未上报用量的待定尝试不计入。没有对话归属的尝试不会产生 usage 事件，按对话汇总时也自然排除。
func usageReportGroups(r *solarisagent.UsageReport) (byModel, byConv map[string]UsageTotals) {
	byModel = make(map[string]UsageTotals, len(r.ByModel))
	for _, g := range r.ByModel {
		byModel[g.Model] = usageTotalsOf(g.Usage)
	}
	byConv = make(map[string]UsageTotals, len(r.ByConversation))
	for _, g := range r.ByConversation {
		byConv[g.ConversationID] = usageTotalsOf(g.Usage)
	}
	return byModel, byConv
}

func usageTotalsOf(t solarisagent.UsageTotals) UsageTotals {
	tok := t.Tokens
	val := func(m solarisagent.UsageMetric) int64 {
		if m.Observed == nil {
			return 0
		}
		return int64(*m.Observed)
	}
	return UsageTotals{
		Input:      val(tok.Input),
		Output:     val(tok.Output),
		CacheRead:  val(tok.CacheRead),
		CacheWrite: val(tok.CacheWrite),
		Reasoning:  val(tok.Reasoning),
		Calls: int64(max(tok.Input.ReportedAttempts, tok.Output.ReportedAttempts, tok.CacheRead.ReportedAttempts,
			tok.CacheWrite.ReportedAttempts, tok.Reasoning.ReportedAttempts)),
	}
}

func uint64Field(m map[string]any, key string) (uint64, bool) {
	switch v := m[key].(type) {
	case uint64:
		return v, true
	case int:
		return uint64(max(v, 0)), v >= 0
	case int64:
		return uint64(max(v, 0)), v >= 0
	case float64:
		return uint64(max(v, 0)), v >= 0
	default:
		return 0, false
	}
}
