package airuntime

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	solarisagent "github.com/LordCasser/solaris-agent/go/v2"
	"github.com/google/uuid"
)

const (
	maxTelemetrySteps    = 12
	telemetryFlushWindow = 75 * time.Millisecond
)

// TelemetryMeta 一次运行中 AI 任务向全局 TelemetryHub 注册时的静态元数据。
type TelemetryMeta struct {
	SessionID  string
	Kind       string // triage / enrichment / chat / copilot / task / audit
	Stage      string
	StageLabel string
	EntityKind string // incident / finding / task_run / asset / session
	EntityID   string
	GroupID    *uuid.UUID
	Title      string
	Model      string
	StartedAt  time.Time
}

// TelemetryToolStep 面向前端 LiveAgentBar 的紧凑工具调用步骤。
type TelemetryToolStep struct {
	ID       string         `json:"id"`
	Tool     string         `json:"tool"`
	Label    string         `json:"label"`
	Status   string         `json:"status"` // running / completed / failed
	Schedule map[string]any `json:"schedule,omitempty"`
}

// TelemetryChildRun 运行中委派子专家/子巡检员的实时状态。
type TelemetryChildRun struct {
	ConversationID string         `json:"conversationId"`
	Profile        string         `json:"profile"`
	DisplayName    string         `json:"displayName"`
	Phase          string         `json:"phase"`
	ActiveHeadline string         `json:"activeHeadline,omitempty"`
	TaskBoard      map[string]any `json:"taskBoard,omitempty"`
	ToolProgress   string         `json:"toolProgress,omitempty"`
}

// TelemetryRun 单个在跑 AI 会话的实时快照，供顶栏 LiveAgentBar 与事件 Trace 复用。
type TelemetryRun struct {
	SessionID      string              `json:"sessionId"`
	Kind           string              `json:"kind"`
	Stage          string              `json:"stage"`
	StageLabel     string              `json:"stageLabel"`
	EntityKind     string              `json:"entityKind,omitempty"`
	EntityID       string              `json:"entityId,omitempty"`
	GroupID        *uuid.UUID          `json:"groupId,omitempty"`
	Title          string              `json:"title"`
	Model          string              `json:"model,omitempty"`
	Phase          string              `json:"phase"`
	ActiveHeadline string              `json:"activeHeadline,omitempty"`
	TaskBoard      map[string]any      `json:"taskBoard,omitempty"`
	ToolProgress   string              `json:"toolProgress,omitempty"`
	Compacting     bool                `json:"compacting,omitzero"`
	StartedAt      int64               `json:"startedAt"`
	UpdatedAt      int64               `json:"updatedAt"`
	InputTokens    int64               `json:"inputTokens,omitzero"`
	OutputTokens   int64               `json:"outputTokens,omitzero"`
	CacheRead      int64               `json:"cacheRead,omitzero"`
	CacheHitRate   float64             `json:"cacheHitRate,omitzero"`
	Steps          []TelemetryToolStep `json:"steps,omitempty"`
	ActiveChildren []TelemetryChildRun `json:"activeChildren,omitempty"`
}

// LiveAgentsSnapshot GET /api/ai/live-agents 与 SSE agents.update 推送载荷。
type LiveAgentsSnapshot struct {
	Status           string         `json:"status"` // idle / active
	ActiveCount      int            `json:"activeCount"`
	TelemetryVersion int64          `json:"telemetryVersion"`
	SolarisVersion   string         `json:"solarisVersion,omitempty"`
	Runs             []TelemetryRun `json:"runs"`
}

// TelemetryEvent 全局 AI SSE 事件帧（GET /api/ai/events）。
type TelemetryEvent struct {
	Type    string         `json:"type"` // agents.update / incident.updated / verdict.revised / question.opened
	GroupID *uuid.UUID     `json:"groupId,omitempty"`
	Global  bool           `json:"-"`
	Version int64          `json:"version"`
	Data    map[string]any `json:"data,omitempty"`
	At      time.Time      `json:"at"`
}

type activeRunState struct {
	meta           TelemetryMeta
	phase          string
	activeHeadline string
	taskBoard      map[string]any
	toolProgress   string
	compacting     bool
	updatedAt      time.Time
	inputTokens    int64
	outputTokens   int64
	cacheRead      int64
	stepOrder      []string
	steps          map[string]TelemetryToolStep
	children       map[string]*TelemetryChildRun
	childOrder     []string
}

type telemetrySub struct {
	allowAll bool
	groups   map[uuid.UUID]struct{}
	ch       chan TelemetryEvent
}

func (s *telemetrySub) canSee(groupID *uuid.UUID, global bool) bool {
	if s.allowAll || global {
		return true
	}
	if groupID == nil {
		return false
	}
	_, ok := s.groups[*groupID]
	return ok
}

// TelemetryHub 进程内跨模块全局 AI 可观测性中枢（triage / enrichment / chat / copilot / task / audit）。
// 消费各会话 Solaris WatchStream，向前端提供 <100ms 合并防抖且按资产组严格隔离的全局 SSE 推送。
type TelemetryHub struct {
	mu       sync.RWMutex
	version  atomic.Int64
	runs     map[string]*activeRunState
	runOrder []string
	subs     map[*telemetrySub]struct{}

	// 合并高频工具/token 变动，在 75ms 窗口内最多推一次 agents.update，避免淹没前端。
	flushMu    sync.Mutex
	flushTimer *time.Timer
	dirty      bool
}

// NewTelemetryHub 创建全局 AI 可观测性中枢。
func NewTelemetryHub() *TelemetryHub {
	return &TelemetryHub{
		runs: make(map[string]*activeRunState),
		subs: make(map[*telemetrySub]struct{}),
	}
}

// RunTracker 单个在跑 AI 会话向 TelemetryHub 上报实时状态的轻量句柄。
type RunTracker struct {
	hub       *TelemetryHub
	sessionID string
	ended     atomic.Bool
}

// BeginRun 注册一个开始运行的 AI 会话，立即通知订阅方。
func (h *TelemetryHub) BeginRun(meta TelemetryMeta) *RunTracker {
	if h == nil || meta.SessionID == "" {
		return nil
	}
	now := time.Now().UTC()
	if meta.StartedAt.IsZero() {
		meta.StartedAt = now
	}
	meta.StageLabel = cmp.Or(meta.StageLabel, stageLabelFor(meta.Kind, meta.Stage))
	meta.Title = cmp.Or(strings.TrimSpace(meta.Title), meta.EntityID, meta.SessionID)

	h.mu.Lock()
	if _, exists := h.runs[meta.SessionID]; !exists {
		h.runOrder = append(h.runOrder, meta.SessionID)
	}
	h.runs[meta.SessionID] = &activeRunState{
		meta:      meta,
		phase:     "准备推理",
		updatedAt: now,
		steps:     make(map[string]TelemetryToolStep),
		children:  make(map[string]*TelemetryChildRun),
	}
	h.mu.Unlock()

	h.version.Add(1)
	h.broadcastAgentsNow()
	return &RunTracker{hub: h, sessionID: meta.SessionID}
}

// SetModel 更新当前实际命中的模型名（例如发生故障切换后）。
func (t *RunTracker) SetModel(model string) {
	if t == nil || t.hub == nil || t.ended.Load() || model == "" {
		return
	}
	t.hub.mu.Lock()
	if r, ok := t.hub.runs[t.sessionID]; ok {
		r.meta.Model = model
		r.updatedAt = time.Now().UTC()
	}
	t.hub.mu.Unlock()
	t.hub.scheduleAgentsFlush()
}

// SetPhase 手动更新阶段说明（例如进入 CompletionGate 证据自检或异步增强）。
func (t *RunTracker) SetPhase(phase, headline string) {
	if t == nil || t.hub == nil || t.ended.Load() {
		return
	}
	t.hub.mu.Lock()
	if r, ok := t.hub.runs[t.sessionID]; ok {
		if phase != "" {
			r.phase = phase
		}
		if headline != "" {
			r.activeHeadline = headline
		}
		r.updatedAt = time.Now().UTC()
	}
	t.hub.mu.Unlock()
	t.hub.scheduleAgentsFlush()
}

// IngestWatchEvent 消费 Solaris WatchStream 标准事件帧并更新内存热快照。
func (t *RunTracker) IngestWatchEvent(ev map[string]any) {
	if t == nil || t.hub == nil || t.ended.Load() || ev == nil {
		return
	}
	evType, _ := ev["type"].(string)
	if evType == "" || evType == solarisagent.WatchEventTypeDelta {
		// 高频逐字 delta 不驱动顶栏全局 SSE（单会话聊天流自行推送 delta）。
		return
	}
	convID, _ := ev["conversationId"].(string)
	isChild := convID != "" && convID != solarisagent.RootConversationID

	changed := false
	t.hub.mu.Lock()
	r, ok := t.hub.runs[t.sessionID]
	if ok {
		r.updatedAt = time.Now().UTC()
		switch evType {
		case solarisagent.WatchEventTypeTurnStarted:
			if isChild {
				ch := ensureChild(r, convID, stringField(ev, "profileKey"))
				ch.Phase = "子任务调查中"
			} else {
				r.phase = "推理分析中"
			}
			changed = true

		case solarisagent.WatchEventTypeActivity:
			phase := stringField(ev, "phase")
			headline := stringField(ev, "summary")
			if isChild {
				ch := ensureChild(r, convID, stringField(ev, "profileKey"))
				if phase != "" {
					ch.Phase = humanizePhase(phase)
				}
				if headline != "" {
					ch.ActiveHeadline = headline
				}
			} else {
				if phase != "" {
					r.phase = humanizePhase(phase)
				}
				if headline != "" {
					r.activeHeadline = headline
				}
			}
			changed = true

		case solarisagent.WatchEventTypeTool:
			name := stringField(ev, "name")
			if name != "" && name != "task_board" {
				callRef := cmp.Or(stringField(ev, "callRef"), name)
				status := normalizeToolStatus(stringField(ev, "status"))
				label := HumanizeToolSummary(name, ev["rawArguments"], ev["prepared"])
				var sched map[string]any
				if sm, ok := ev["schedule"].(map[string]any); ok {
					sched = maps.Clone(sm)
				}
				if _, exists := r.steps[callRef]; !exists {
					r.stepOrder = append(r.stepOrder, callRef)
					if len(r.stepOrder) > maxTelemetrySteps*2 {
						drop := r.stepOrder[0]
						r.stepOrder = r.stepOrder[1:]
						delete(r.steps, drop)
					}
				}
				r.steps[callRef] = TelemetryToolStep{
					ID:       callRef,
					Tool:     name,
					Label:    label,
					Status:   status,
					Schedule: sched,
				}
				if status == "running" {
					if isChild {
						ch := ensureChild(r, convID, "")
						ch.Phase = "调用工具"
						ch.ActiveHeadline = label
					} else {
						r.phase = "调用工具"
						r.activeHeadline = label
					}
				}
				changed = true
			}

		case solarisagent.WatchEventTypeToolProgress:
			summary := stringField(ev, "summary")
			if isChild {
				ch := ensureChild(r, convID, "")
				ch.ToolProgress = summary
			} else {
				r.toolProgress = summary
			}
			changed = true

		case solarisagent.WatchEventTypeTaskBoard:
			board := normalizeTaskBoardMap(ev["board"])
			if board == nil {
				board = normalizeTaskBoardMap(ev)
			}
			if board != nil {
				if isChild {
					ch := ensureChild(r, convID, "")
					ch.TaskBoard = board
					if hl := activeHeadlineFromBoard(board); hl != "" {
						ch.ActiveHeadline = hl
					}
				} else {
					r.taskBoard = board
					if hl := activeHeadlineFromBoard(board); hl != "" {
						r.activeHeadline = hl
					}
				}
				changed = true
			}

		case solarisagent.WatchEventTypeCompactionStarted:
			r.compacting = true
			r.phase = "压缩上下文"
			changed = true

		case solarisagent.WatchEventTypeCompactionSettled:
			r.compacting = false
			changed = true

		case solarisagent.WatchEventTypeConversationBinding:
			if !isChild {
				if model := DisplayModel(stringField(ev, "model")); model != "" && r.meta.Model != model {
					r.meta.Model = model
					changed = true
				}
			}

		case solarisagent.WatchEventTypeAttemptRetry:
			if !isChild {
				nextAtt := BindingUint64(ev, "nextAttempt")
				maxAtt := BindingUint64(ev, "maxAttempts")
				r.phase = "模型瞬时重试"
				if nextAtt > 0 && maxAtt > 0 {
					r.activeHeadline = fmt.Sprintf("第 %d/%d 次模型重试", nextAtt, maxAtt)
				} else {
					r.activeHeadline = "等待退避后重试模型调用"
				}
				changed = true
			}

		case solarisagent.WatchEventTypeUsage:
			if ue, ok := ParseWatchUsageEvent(ev, r.meta.Kind, r.meta.SessionID); ok {
				r.inputTokens += ue.Input
				r.outputTokens += ue.Output
				r.cacheRead += ue.CacheRead
				changed = true
			}

		case solarisagent.WatchEventTypeConversationState:
			if isChild {
				// SDK 在 turn_* 之后才发 conversation_state：子对话轮次结束后紧跟 idle，不能把它重建成幽灵子任务
				switch lifecycle := stringField(ev, "lifecycle"); lifecycle {
				case "active":
					ensureChild(r, convID, stringField(ev, "profileKey"))
				case "paused":
					ensureChild(r, convID, stringField(ev, "profileKey")).Phase = humanizePhase(lifecycle)
				case "":
					if _, ok := r.children[convID]; ok {
						ensureChild(r, convID, stringField(ev, "profileKey"))
					}
				default:
					deleteChild(r, convID)
				}
				changed = true
			}

		case solarisagent.WatchEventTypeTurnCompleted, solarisagent.WatchEventTypeTurnFailed, solarisagent.WatchEventTypeTurnCancelled:
			if isChild {
				deleteChild(r, convID)
				changed = true
			}
		}
	}
	t.hub.mu.Unlock()

	if changed {
		t.hub.scheduleAgentsFlush()
	}
}

// End 注销已完成的运行态，立即向订阅方推送最新快照。
func (t *RunTracker) End() {
	if t == nil || t.hub == nil || !t.ended.CompareAndSwap(false, true) {
		return
	}
	t.hub.mu.Lock()
	delete(t.hub.runs, t.sessionID)
	t.hub.runOrder = slices.DeleteFunc(t.hub.runOrder, func(id string) bool { return id == t.sessionID })
	t.hub.mu.Unlock()

	t.hub.version.Add(1)
	t.hub.broadcastAgentsNow()
}

// LiveRunSnapshot 返回指定 Solaris sessionID 的当前在跑快照（用于 Trace 实时叠加）。
func (h *TelemetryHub) LiveRunSnapshot(sessionID string) (TelemetryRun, bool) {
	if h == nil || sessionID == "" {
		return TelemetryRun{}, false
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	r, ok := h.runs[sessionID]
	if !ok {
		return TelemetryRun{}, false
	}
	return r.toSnapshot(), true
}

// Snapshot 返回调用方有权看到的全部在跑 AI 任务快照（按资产组严格过滤）。
func (h *TelemetryHub) Snapshot(allowAll bool, allowedGroups []uuid.UUID) LiveAgentsSnapshot {
	if h == nil {
		return LiveAgentsSnapshot{Status: "idle", Runs: []TelemetryRun{}}
	}
	var allowed map[uuid.UUID]struct{}
	if !allowAll {
		allowed = make(map[uuid.UUID]struct{}, len(allowedGroups))
		for _, gid := range allowedGroups {
			allowed[gid] = struct{}{}
		}
	}

	h.mu.RLock()
	runs := make([]TelemetryRun, 0, len(h.runOrder))
	for _, sid := range h.runOrder {
		r, ok := h.runs[sid]
		if !ok {
			continue
		}
		if !allowAll {
			if r.meta.GroupID == nil {
				continue
			}
			if _, ok := allowed[*r.meta.GroupID]; !ok {
				continue
			}
		}
		runs = append(runs, r.toSnapshot())
	}
	h.mu.RUnlock()

	status := "idle"
	if len(runs) > 0 {
		status = "active"
	}
	return LiveAgentsSnapshot{
		Status:           status,
		ActiveCount:      len(runs),
		TelemetryVersion: h.version.Load(),
		SolarisVersion:   SolarisAgentVersion(),
		Runs:             runs,
	}
}

// Publish 向满足组权限的订阅者广播平台领域事件（incident.updated / verdict.revised / question.opened）。
func (h *TelemetryHub) Publish(ev TelemetryEvent) {
	if h == nil || ev.Type == "" {
		return
	}
	if ev.At.IsZero() {
		ev.At = time.Now().UTC()
	}
	ev.Version = h.version.Add(1)

	h.mu.RLock()
	defer h.mu.RUnlock()
	for sub := range h.subs {
		if !sub.canSee(ev.GroupID, ev.Global) {
			continue
		}
		select {
		case sub.ch <- ev:
		default:
		}
	}
}

// Subscribe 订阅按资产组过滤的全局 AI 事件流；返回初始快照、事件通道与退订回调。
func (h *TelemetryHub) Subscribe(allowAll bool, allowedGroups []uuid.UUID) (LiveAgentsSnapshot, <-chan TelemetryEvent, func()) {
	ch := make(chan TelemetryEvent, 64)
	if h == nil {
		close(ch)
		return LiveAgentsSnapshot{Status: "idle", SolarisVersion: SolarisAgentVersion(), Runs: []TelemetryRun{}}, ch, func() {}
	}
	groupSet := make(map[uuid.UUID]struct{}, len(allowedGroups))
	for _, g := range allowedGroups {
		groupSet[g] = struct{}{}
	}
	sub := &telemetrySub{
		allowAll: allowAll,
		groups:   groupSet,
		ch:       ch,
	}
	h.mu.Lock()
	h.subs[sub] = struct{}{}
	snap := h.snapshotLocked(allowAll, groupSet)
	h.mu.Unlock()

	unsub := func() {
		h.mu.Lock()
		if _, ok := h.subs[sub]; ok {
			delete(h.subs, sub)
			close(sub.ch)
		}
		h.mu.Unlock()
	}
	return snap, ch, unsub
}

func (h *TelemetryHub) snapshotLocked(allowAll bool, allowed map[uuid.UUID]struct{}) LiveAgentsSnapshot {
	runs := make([]TelemetryRun, 0, len(h.runOrder))
	for _, sid := range h.runOrder {
		r, ok := h.runs[sid]
		if !ok {
			continue
		}
		if !allowAll {
			if r.meta.GroupID == nil {
				continue
			}
			if _, ok := allowed[*r.meta.GroupID]; !ok {
				continue
			}
		}
		runs = append(runs, r.toSnapshot())
	}
	status := "idle"
	if len(runs) > 0 {
		status = "active"
	}
	return LiveAgentsSnapshot{
		Status:           status,
		ActiveCount:      len(runs),
		TelemetryVersion: h.version.Load(),
		SolarisVersion:   SolarisAgentVersion(),
		Runs:             runs,
	}
}

func (h *TelemetryHub) scheduleAgentsFlush() {
	h.version.Add(1)
	h.flushMu.Lock()
	h.dirty = true
	if h.flushTimer == nil {
		h.flushTimer = time.AfterFunc(telemetryFlushWindow, func() {
			h.flushMu.Lock()
			wasDirty := h.dirty
			h.dirty = false
			h.flushTimer = nil
			h.flushMu.Unlock()
			if wasDirty {
				h.broadcastAgentsNow()
			}
		})
	}
	h.flushMu.Unlock()
}

func (h *TelemetryHub) broadcastAgentsNow() {
	// 全程持读锁保护 sub.ch 发送，防止与 unsub() 的 close(sub.ch) 并发导致 send on closed channel panic。
	h.mu.RLock()
	defer h.mu.RUnlock()
	if len(h.subs) == 0 {
		return
	}
	runs := make([]TelemetryRun, 0, len(h.runOrder))
	for _, sid := range h.runOrder {
		if r, ok := h.runs[sid]; ok {
			runs = append(runs, r.toSnapshot())
		}
	}
	ver := h.version.Load()
	now := time.Now().UTC()

	for sub := range h.subs {
		filtered := make([]TelemetryRun, 0, len(runs))
		for _, r := range runs {
			if sub.canSee(r.GroupID, false) {
				filtered = append(filtered, r)
			}
		}
		status := "idle"
		if len(filtered) > 0 {
			status = "active"
		}
		ev := TelemetryEvent{
			Type:    "agents.update",
			Version: ver,
			At:      now,
			Data: map[string]any{
				"status":           status,
				"activeCount":      len(filtered),
				"telemetryVersion": ver,
				"solarisVersion":   SolarisAgentVersion(),
				"runs":             filtered,
			},
		}
		select {
		case sub.ch <- ev:
		default:
		}
	}
}

func (r *activeRunState) toSnapshot() TelemetryRun {
	steps := make([]TelemetryToolStep, 0, min(len(r.stepOrder), maxTelemetrySteps))
	start := max(0, len(r.stepOrder)-maxTelemetrySteps)
	for _, id := range r.stepOrder[start:] {
		if st, ok := r.steps[id]; ok {
			steps = append(steps, st)
		}
	}
	children := make([]TelemetryChildRun, 0, len(r.children))
	for _, cid := range r.childOrder {
		if ch, ok := r.children[cid]; ok {
			cp := *ch
			if ch.TaskBoard != nil {
				cp.TaskBoard = maps.Clone(ch.TaskBoard)
			}
			children = append(children, cp)
		}
	}
	var board map[string]any
	if r.taskBoard != nil {
		board = maps.Clone(r.taskBoard)
	}
	return TelemetryRun{
		SessionID:      r.meta.SessionID,
		Kind:           r.meta.Kind,
		Stage:          r.meta.Stage,
		StageLabel:     r.meta.StageLabel,
		EntityKind:     r.meta.EntityKind,
		EntityID:       r.meta.EntityID,
		GroupID:        r.meta.GroupID,
		Title:          r.meta.Title,
		Model:          r.meta.Model,
		Phase:          r.phase,
		ActiveHeadline: r.activeHeadline,
		TaskBoard:      board,
		ToolProgress:   r.toolProgress,
		Compacting:     r.compacting,
		StartedAt:      r.meta.StartedAt.UnixMilli(),
		UpdatedAt:      r.updatedAt.UnixMilli(),
		InputTokens:    r.inputTokens,
		OutputTokens:   r.outputTokens,
		CacheRead:      r.cacheRead,
		CacheHitRate:   (UsageTotals{Input: r.inputTokens, CacheRead: r.cacheRead}).CacheHitRate(),
		Steps:          steps,
		ActiveChildren: children,
	}
}

func ensureChild(r *activeRunState, convID, profile string) *TelemetryChildRun {
	if ch, ok := r.children[convID]; ok {
		if profile != "" && ch.Profile == "" {
			ch.Profile = profile
			ch.DisplayName = ProfileDisplayName(profile)
		}
		return ch
	}
	ch := &TelemetryChildRun{
		ConversationID: convID,
		Profile:        profile,
		DisplayName:    ProfileDisplayName(cmp.Or(profile, convID)),
		Phase:          "调查中",
	}
	r.children[convID] = ch
	r.childOrder = append(r.childOrder, convID)
	return ch
}

func deleteChild(r *activeRunState, convID string) {
	delete(r.children, convID)
	r.childOrder = slices.DeleteFunc(r.childOrder, func(id string) bool { return id == convID })
}

// ProfileDisplayName 将内部 Solaris 画像 ID 转为中文可读显示名。
func ProfileDisplayName(profile string) string {
	switch profile {
	case "xdr-triage-investigator", "xdr-triage-investigator-traffic":
		return "安全研判员"
	case "xdr-triage-composite", "xdr-triage-composite-traffic":
		return "复合事件协调者"
	case "xdr-triage-specialist":
		return "专项取证子专家"
	case "xdr-triage-enrichment":
		return "深度扩散狩猎员"
	case "xdr-chat-assistant", "xdr-copilot-orchestrator":
		return "AI 安全助手"
	case "xdr-task-runner", "xdr-task-runner-large":
		return "定时巡检主控"
	case "xdr-task-worker":
		return "分片巡检子员"
	default:
		return profile
	}
}

// StageLabelFor 将阶段标识转为中文可读标签。
func StageLabelFor(stage string) string {
	return stageLabelFor("", stage)
}

func stageLabelFor(kind, stage string) string {
	switch strings.ToLower(cmp.Or(stage, kind)) {
	case "triage":
		return "事件研判"
	case "triage_adversarial":
		return "对抗复核"
	case "enrichment":
		return "深度增强"
	case "closure_review":
		return "结案复核"
	case "command_review":
		return "命令审计"
	case "suppress_review":
		return "抑制审计"
	case "finding_review":
		return "待办审计"
	case "task":
		return "定时任务"
	case "copilot", "copilot_explore", "chat":
		return "Copilot 对话"
	case "annotate":
		return "资产标注"
	default:
		return cmp.Or(stage, kind, "AI 任务")
	}
}

func humanizePhase(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "sampling", "thinking", "model", "streaming":
		return "模型推理中"
	case "tool", "tools", "executing":
		return "执行工具中"
	case "compacting":
		return "压缩上下文"
	case "waiting_interaction", "paused":
		return "等待人工确认"
	case "delegating":
		return "等待子专家"
	case "settling", "gate":
		return "证据门控自检"
	default:
		return cmp.Or(raw, "运行中")
	}
}

func normalizeToolStatus(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "completed", "succeeded", "ok":
		return "completed"
	case "failed", "error", "interrupted", "cancelled", "rejected":
		return "failed"
	default:
		return "running"
	}
}

// HumanizeToolSummary 根据工具名和入参生成面向操作员的紧凑中文摘要。
func HumanizeToolSummary(name string, rawArgs, prepared any) string {
	args := parseToolArgsMap(rawArgs, prepared)
	switch name {
	case "query_events":
		if kw := stringField(args, "keyword"); kw != "" {
			return "检索事件：" + truncateRune(kw, 32)
		}
		return "检索原始事件"
	case "query_event_raw":
		return "读取告警原文"
	case "query_event_context":
		return "查询事件前后上下文"
	case "process_lineage":
		return "回溯进程血缘树"
	case "host_alerts":
		return "查询主机历史告警"
	case "process_baseline":
		return "对照主机进程基线"
	case "collect_endpoint_evidence":
		if tpl := stringField(args, "template"); tpl != "" {
			return "终端取证：" + tpl
		}
		return "采集终端证据"
	case "query_traffic":
		return "回查告警前后的流量"
	case "ask_controller":
		if subj := stringField(args, "subject"); subj != "" {
			return "核询自治总控：" + truncateRune(subj, 28)
		}
		return "核询自治总控"
	case "exec":
		if cmd := cmp.Or(stringField(args, "cmd"), stringField(args, "command")); cmd != "" {
			return "主机命令：" + truncateRune(RedactSecretText(cmd), 36)
		}
		return "执行主机命令"
	case "query":
		if sqlText := stringField(args, "sql"); sqlText != "" {
			compact := strings.Join(strings.Fields(sqlText), " ")
			return "只读 SQL：" + truncateRune(RedactSecretText(compact), 44)
		}
		return "只读 SQL 查询"
	case "sandbox_exec":
		if cmd := cmp.Or(stringField(args, "cmd"), stringField(args, "command")); cmd != "" {
			return "离线沙箱：" + truncateRune(RedactSecretText(cmd), 36)
		}
		return "离线沙箱分析"
	case "command_status":
		return "查询指令回执"
	case "verify_command":
		return "复核指令结果"
	case "repair_capabilities":
		return "检查可用修复能力"
	case "track":
		if title := stringField(args, "title"); title != "" {
			return "更新运维待办：" + truncateRune(title, 28)
		}
		return "更新运维待办"
	case "ignore":
		return "忽略运维待办"
	case "suppress":
		return "提交抑制草案"
	case "report":
		if title := stringField(args, "title"); title != "" {
			return "提交巡检报告：" + truncateRune(title, 28)
		}
		return "提交巡检报告"
	case "memories":
		return "读取组长期记忆"
	case "remember":
		return "写入组长期记忆"
	case "forget":
		return "删除过时记忆"
	case "identify":
		return "记录服务调查结论"
	case "egress":
		return "记录外联调查结论"
	case "dispatch_entity_session":
		mode := stringField(args, "mode")
		switch mode {
		case "probe":
			return "只读追问原会话"
		case "followup":
			return "原地唤醒会话修订"
		case "fork_explore":
			return "零拷贝分叉深挖"
		default:
			return "调度关联会话"
		}
	case "inspect_entity_sessions":
		return "检视实体会话清单"
	case "conversation_spawn":
		return "委派专项子专家"
	case "conversation_observe":
		return "汇聚子专家结果"
	case "propose_close":
		return "提交结案建议"
	case "submit_turn_output":
		return "提交结构化结论"
	case "recall_context":
		if q := stringField(args, "query"); q != "" {
			return "检索压缩历史：" + truncateRune(q, 28)
		}
		if stringField(args, "cursor") != "" {
			return "翻页检索压缩历史"
		}
		if startUnit := stringField(args, "startUnitId"); startUnit != "" {
			if endUnit := stringField(args, "endUnitId"); endUnit != "" && endUnit != startUnit {
				return "展开压缩单元：" + startUnit + ".." + endUnit
			}
			return "展开压缩单元：" + startUnit
		}
		if stringField(args, "callId") != "" || (args != nil && args["messageIndex"] != nil) {
			return "读取历史消息切片"
		}
		return "召回压缩历史"
	case "search_tools":
		if names := stringSliceField(args, "names"); len(names) > 0 {
			return "启用延迟工具：" + truncateRune(strings.Join(names, ", "), 32)
		}
		if q := stringField(args, "query"); q != "" {
			return "检索可用工具：" + truncateRune(q, 28)
		}
		return "检索可用工具"
	case "search_skills":
		if q := stringField(args, "query"); q != "" {
			return "检索领域技能：" + truncateRune(q, 28)
		}
		return "检索领域技能"
	case "load_skill":
		if id := stringField(args, "id"); id != "" {
			return "加载领域技能：" + truncateRune(id, 32)
		}
		return "加载领域技能"
	case "read_artifact":
		return "分页读取工具产物"
	case "ask_user":
		return "请求用户确认"
	default:
		return name
	}
}

func stringSliceField(m map[string]any, key string) []string {
	if m == nil {
		return nil
	}
	switch v := m[key].(type) {
	case []string:
		var out []string
		for _, s := range v {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
		return out
	case []any:
		var out []string
		for _, item := range v {
			if s, ok := item.(string); ok {
				if s = strings.TrimSpace(s); s != "" {
					out = append(out, s)
				}
			}
		}
		return out
	default:
		return nil
	}
}

func parseToolArgsMap(rawArgs, prepared any) map[string]any {
	if m, ok := prepared.(map[string]any); ok && len(m) > 0 {
		return m
	}
	if m, ok := rawArgs.(map[string]any); ok && len(m) > 0 {
		return m
	}
	if s, ok := rawArgs.(string); ok && strings.TrimSpace(s) != "" {
		var m map[string]any
		if json.Unmarshal([]byte(s), &m) == nil {
			return m
		}
	}
	return nil
}

func normalizeTaskBoardMap(raw any) map[string]any {
	m, ok := raw.(map[string]any)
	if !ok || len(m) == 0 {
		return nil
	}
	if _, hasItems := m["items"]; !hasItems {
		return nil
	}
	return maps.Clone(m)
}

func activeHeadlineFromBoard(board map[string]any) string {
	items, ok := board["items"].([]any)
	if !ok {
		return ""
	}
	for _, it := range items {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		if stringField(m, "status") == "in_progress" {
			return cmp.Or(stringField(m, "activeLabel"), stringField(m, "title"))
		}
	}
	return ""
}

func stringField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, _ := m[key].(string)
	return strings.TrimSpace(v)
}

func truncateRune(s string, maxRunes int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= maxRunes {
		return string(r)
	}
	return string(r[:maxRunes]) + "…"
}
