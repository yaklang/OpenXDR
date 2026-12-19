package airuntime

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	solarisagent "github.com/LordCasser/solaris-agent/go/v2"
)

// SessionBindingRef 传递给无锁 Trace 投影器的实体会话绑定引用。
type SessionBindingRef struct {
	Stage            string    `json:"stage"`
	StageLabel       string    `json:"stageLabel"`
	SolarisSessionID string    `json:"sessionId"`
	NodeID           string    `json:"nodeId"`
	Model            string    `json:"model"`
	Status           string    `json:"status"`
	EvidenceKey      string    `json:"evidenceKey,omitempty"`
	CreatedAt        time.Time `json:"createdAt"`
	UpdatedAt        time.Time `json:"updatedAt"`
}

// TraceSessionSummary Trace 中单条 Solaris 会话的摘要。
type TraceSessionSummary struct {
	Stage       string         `json:"stage"`
	StageLabel  string         `json:"stageLabel"`
	SessionID   string         `json:"sessionId"`
	NodeID      string         `json:"nodeId,omitempty"`
	Model       string         `json:"model,omitempty"`
	Status      string         `json:"status"`
	Live        bool           `json:"live"`
	Unavailable bool           `json:"unavailable,omitzero"`
	Reason      string         `json:"reason,omitempty"`
	UpdatedAt   string         `json:"updatedAt,omitempty"`
	TurnCount   int            `json:"turnCount"`
	Metadata    map[string]any `json:"metadata,omitempty"`
}

// TraceTaskBoard 单个会话或子专家的 TaskBoard 投影。
type TraceTaskBoard struct {
	Stage          string         `json:"stage"`
	StageLabel     string         `json:"stageLabel"`
	SessionID      string         `json:"sessionId"`
	ConversationID string         `json:"conversationId"`
	AgentName      string         `json:"agentName"`
	Board          map[string]any `json:"board"`
}

// TraceAgent 多 Agent 时间轴中的参与者节点。
type TraceAgent struct {
	ID             string `json:"id"`
	Stage          string `json:"stage"`
	SessionID      string `json:"sessionId"`
	ConversationID string `json:"conversationId"`
	ParentID       string `json:"parentId,omitempty"`
	Profile        string `json:"profile"`
	Name           string `json:"name"`
	Model          string `json:"model,omitempty"`
	Lifecycle      string `json:"lifecycle,omitempty"`
}

// TraceSpan 多 Agent 时间轴中的轮次/工具执行区间。
type TraceSpan struct {
	ID         string `json:"id"`
	AgentID    string `json:"agentId"`
	Stage      string `json:"stage"`
	Kind       string `json:"kind"` // turn / tool / gate
	Label      string `json:"label"`
	Status     string `json:"status"`
	StartedAt  string `json:"startedAt,omitempty"`
	FinishedAt string `json:"finishedAt,omitempty"`
	DurationMS int64  `json:"durationMs,omitzero"`
}

// TraceHandoff 主协调者到子专家或阶段间的委派/交接边。
type TraceHandoff struct {
	FromAgentID string `json:"fromAgentId"`
	ToAgentID   string `json:"toAgentId"`
	Label       string `json:"label"`
}

// TraceTimeline 多 Agent 协同时间轴。
type TraceTimeline struct {
	Title           string         `json:"title"`
	Agents          []TraceAgent   `json:"agents"`
	Spans           []TraceSpan    `json:"spans"`
	Handoffs        []TraceHandoff `json:"handoffs"`
	TotalTokens     uint64         `json:"totalTokens"`
	InputTokens     uint64         `json:"inputTokens"`
	OutputTokens    uint64         `json:"outputTokens"`
	CacheReadTokens uint64         `json:"cacheReadTokens"`
	CacheHitRate    float64        `json:"cacheHitRate"`
}

// TraceToolCall 工具调用审计明细（敏感字段已脱敏）。
type TraceToolCall struct {
	CallRef        string         `json:"callRef"`
	Stage          string         `json:"stage"`
	StageLabel     string         `json:"stageLabel"`
	SessionID      string         `json:"sessionId"`
	ConversationID string         `json:"conversationId"`
	AgentName      string         `json:"agentName"`
	Tool           string         `json:"tool"`
	Summary        string         `json:"summary"`
	Status         string         `json:"status"`
	StartedAt      string         `json:"startedAt,omitempty"`
	FinishedAt     string         `json:"finishedAt,omitempty"`
	DurationMS     int64          `json:"durationMs,omitzero"`
	Arguments      map[string]any `json:"arguments,omitempty"`
	Error          string         `json:"error,omitempty"`
	ArtifactRef    string         `json:"artifactRef,omitempty"`
	Schedule       map[string]any `json:"schedule,omitempty"`
}

// TraceContextWindow 上下文窗口预算与缓存命中视图。
type TraceContextWindow struct {
	Stage                string  `json:"stage"`
	SessionID            string  `json:"sessionId"`
	Model                string  `json:"model"`
	InputTokens          uint64  `json:"inputTokens"`
	OutputTokens         uint64  `json:"outputTokens"`
	CacheReadTokens      uint64  `json:"cacheReadTokens"`
	CacheWriteTokens     uint64  `json:"cacheWriteTokens"`
	ReasoningTokens      uint64  `json:"reasoningTokens"`
	CacheHitRate         float64 `json:"cacheHitRate"`
	ContextTokens        uint64  `json:"contextTokens,omitzero"`
	EstimatedInputTokens uint64  `json:"estimatedInputTokens,omitzero"`
	UsageRatio           float64 `json:"usageRatio,omitzero"`
}

// TraceGateAudit CompletionGate 证据真实性门控自检结果。
type TraceGateAudit struct {
	Stage    string   `json:"stage"`
	Status   string   `json:"status"` // passed / bounced / downgraded / skipped
	Bounces  int      `json:"bounces"`
	Reason   string   `json:"reason,omitempty"`
	Findings []string `json:"findings,omitempty"`
	At       string   `json:"at,omitempty"`
}

// EntityTrace GET /api/incidents/{id}/trace 等接口返回的全景无锁轨迹投影。
type EntityTrace struct {
	EntityKind    string                `json:"entityKind"`
	EntityID      string                `json:"entityId"`
	HasTrace      bool                  `json:"hasTrace"`
	Live          bool                  `json:"live"`
	Stages        []string              `json:"stages"`
	Sessions      []TraceSessionSummary `json:"sessions"`
	TaskBoards    []TraceTaskBoard      `json:"taskBoards"`
	Timeline      TraceTimeline         `json:"timeline"`
	ToolCalls     []TraceToolCall       `json:"toolCalls"`
	ContextWindow *TraceContextWindow   `json:"contextWindow,omitempty"`
	GateAudit     *TraceGateAudit       `json:"gateAudit,omitempty"`
}

// ArtifactReadResult GET /api/ai/sessions/{sid}/artifacts/{ref} 返回的脱敏产物切片。
type ArtifactReadResult struct {
	SessionID   string `json:"sessionId"`
	ArtifactRef string `json:"artifactRef"`
	SHA256      string `json:"sha256,omitempty"`
	Kind        string `json:"kind"`
	Content     string `json:"content"`
	Offset      uint64 `json:"offset"`
	TotalBytes  uint64 `json:"totalBytes"`
	Done        bool   `json:"done"`
}

var stageDisplayRank = map[string]int{
	"triage":          0,
	"enrichment":      1,
	"closure_review":  2,
	"copilot_explore": 3,
	"task":            4,
}

// ProjectEntityTrace 基于无锁 SessionInspector 与内存 TelemetryHub 叠加，投影实体的全生命周期 AI 轨迹。
func (r *Runtime) ProjectEntityTrace(ctx context.Context, entityKind, entityID string, bindings []SessionBindingRef) (*EntityTrace, error) {
	trace := &EntityTrace{
		EntityKind: entityKind,
		EntityID:   entityID,
		Stages:     []string{},
		Sessions:   []TraceSessionSummary{},
		TaskBoards: []TraceTaskBoard{},
		Timeline: TraceTimeline{
			Title:    entityKind + " " + entityID,
			Agents:   []TraceAgent{},
			Spans:    []TraceSpan{},
			Handoffs: []TraceHandoff{},
		},
		ToolCalls: []TraceToolCall{},
	}
	if r == nil || len(bindings) == 0 {
		return trace, nil
	}

	ordered := slices.Clone(bindings)
	slices.SortFunc(ordered, func(a, b SessionBindingRef) int {
		ra, okA := stageDisplayRank[a.Stage]
		if !okA {
			ra = 99
		}
		rb, okB := stageDisplayRank[b.Stage]
		if !okB {
			rb = 99
		}
		if c := cmp.Compare(ra, rb); c != 0 {
			return c
		}
		return a.CreatedAt.Compare(b.CreatedAt)
	})

	accessor := r.Accessor()
	telem := r.Telemetry()
	localNode := accessor.NodeID()

	var grandInput, grandOutput, grandCacheRead uint64
	stageSeen := make(map[string]struct{})
	var lastMainAgentID string

	for _, b := range ordered {
		stage := cmp.Or(b.Stage, "triage")
		stageLabel := cmp.Or(b.StageLabel, StageLabelFor(stage))
		sid := b.SolarisSessionID
		if sid == "" {
			continue
		}
		if _, ok := stageSeen[stage]; !ok {
			stageSeen[stage] = struct{}{}
			trace.Stages = append(trace.Stages, stage)
		}

		liveRun, isLive := telem.LiveRunSnapshot(sid)
		if isLive {
			trace.Live = true
		}

		if b.Status == "pruned" {
			trace.Sessions = append(trace.Sessions, TraceSessionSummary{
				Stage:       stage,
				StageLabel:  stageLabel,
				SessionID:   sid,
				NodeID:      b.NodeID,
				Model:       b.Model,
				Status:      "pruned",
				Unavailable: true,
				Reason:      "会话日志已按保留期清理",
				UpdatedAt:   b.UpdatedAt.UTC().Format(time.RFC3339),
			})
			continue
		}

		// 若归属远端节点且本机无副本，明确标示等待跨节点路由/本机不可见。
		if b.NodeID != "" && localNode != "" && b.NodeID != localNode && !isLive {
			trace.Sessions = append(trace.Sessions, TraceSessionSummary{
				Stage:       stage,
				StageLabel:  stageLabel,
				SessionID:   sid,
				NodeID:      b.NodeID,
				Model:       b.Model,
				Status:      b.Status,
				Unavailable: true,
				Reason:      "会话位于节点 " + b.NodeID,
				UpdatedAt:   b.UpdatedAt.UTC().Format(time.RFC3339),
			})
			continue
		}

		ins, err := accessor.InspectSession(ctx, sid)
		if err != nil {
			// 若会话正在首轮写入前，允许先展示实时 TelemetryHub 状态。
			if isLive {
				trace.HasTrace = true
				appendLiveOnlySession(trace, b, stage, stageLabel, liveRun)
				continue
			}
			reason := "本地会话目录不可读或已清理"
			if IsUnsupportedSessionSchemaError(err) {
				reason = "旧版会话日志格式（Schema v7），升级至 Solaris v2 后仅保留数据库结论与修订记录"
			}
			trace.Sessions = append(trace.Sessions, TraceSessionSummary{
				Stage:       stage,
				StageLabel:  stageLabel,
				SessionID:   sid,
				NodeID:      b.NodeID,
				Model:       b.Model,
				Status:      b.Status,
				Unavailable: true,
				Reason:      reason,
				UpdatedAt:   b.UpdatedAt.UTC().Format(time.RFC3339),
			})
			continue
		}

		trace.HasTrace = true
		view, _ := ins.View()
		convs, _ := ins.Conversations()
		usage, _ := ins.Usage()

		metaMap := map[string]any{}
		updatedAt := b.UpdatedAt.UTC().Format(time.RFC3339)
		if view != nil {
			if view.Metadata != nil {
				metaMap = redactSensitiveMap(view.Metadata)
			}
			if view.UpdatedAt != nil && *view.UpdatedAt != "" {
				updatedAt = *view.UpdatedAt
			}
		}

		// 检出可能记录在会话元数据中的 CompletionGate 自检审计摘要（避免 Fork 阶段覆写初判门控记录）。
		if ga := extractGateAudit(stage, metaMap); ga != nil && (trace.GateAudit == nil || stage == "triage") {
			trace.GateAudit = ga
		}

		// enrichment 会话通过零拷贝 ForkSession 克隆自 triage，会话内保留了只读快照性质的根对话，
		// 若同实体轨迹已包含 triage 阶段，跳过克隆根对话以避免重复投影初判工具调用与双计 Token。
		skipClonedRoot := false
		if stage == "enrichment" {
			if _, hasTriage := stageSeen["triage"]; hasTriage {
				for _, c := range convs {
					if cid := stringField(c, "conversationId"); cid != "" && cid != solarisagent.RootConversationID {
						skipClonedRoot = true
						break
					}
				}
			}
		}

		// 按 main 优先排序会话内的全部对话（主协调者 + 委派子专家）。
		slices.SortFunc(convs, func(a, b map[string]any) int {
			ca := stringField(a, "conversationId")
			cb := stringField(b, "conversationId")
			if ca == solarisagent.RootConversationID && cb != solarisagent.RootConversationID {
				return -1
			}
			if cb == solarisagent.RootConversationID && ca != solarisagent.RootConversationID {
				return 1
			}
			return cmp.Compare(ca, cb)
		})

		agentIDByConv := make(map[string]string, len(convs))
		agentNameByConv := make(map[string]string, len(convs))
		turnCount := 0
		var stageMainAgentID string

		for _, c := range convs {
			cid := stringField(c, "conversationId")
			if cid == "" {
				continue
			}
			if skipClonedRoot && cid == solarisagent.RootConversationID {
				continue
			}
			profile := stringField(c, "profileKey")
			parentCID := stringField(c, "parentId")
			lifecycle := stringField(c, "lifecycle")
			agentID := sid + "::" + cid
			agentName := ProfileDisplayName(cmp.Or(profile, cid))
			if cid == solarisagent.RootConversationID {
				agentName = stageLabel + " · " + agentName
				stageMainAgentID = agentID
			} else if skipClonedRoot && stageMainAgentID == "" {
				stageMainAgentID = agentID
			}
			agentIDByConv[cid] = agentID
			agentNameByConv[cid] = agentName

			parentAgentID := ""
			if parentCID != "" {
				parentAgentID = sid + "::" + parentCID
			}

			trace.Timeline.Agents = append(trace.Timeline.Agents, TraceAgent{
				ID:             agentID,
				Stage:          stage,
				SessionID:      sid,
				ConversationID: cid,
				ParentID:       parentAgentID,
				Profile:        profile,
				Name:           agentName,
				Model:          b.Model,
				Lifecycle:      lifecycle,
			})

			if parentAgentID != "" {
				trace.Timeline.Handoffs = append(trace.Timeline.Handoffs, TraceHandoff{
					FromAgentID: parentAgentID,
					ToAgentID:   agentID,
					Label:       "委派 " + ProfileDisplayName(profile),
				})
			}

			turns, _ := ins.Turns(cid)
			if cid == solarisagent.RootConversationID || (skipClonedRoot && agentID == stageMainAgentID) {
				turnCount = len(turns)
			}
			for idx, tm := range turns {
				tid := cmp.Or(stringField(tm, "turnId"), stringField(tm, "id"))
				status := normalizeToolStatus(cmp.Or(stringField(tm, "status"), "completed"))
				started := cmp.Or(stringField(tm, "startedAt"), stringField(tm, "createdAt"))
				finished := cmp.Or(stringField(tm, "completedAt"), stringField(tm, "finishedAt"), stringField(tm, "updatedAt"))
				trace.Timeline.Spans = append(trace.Timeline.Spans, TraceSpan{
					ID:         agentID + ":turn:" + cmp.Or(tid, strconv.Itoa(idx+1)),
					AgentID:    agentID,
					Stage:      stage,
					Kind:       "turn",
					Label:      agentName,
					Status:     status,
					StartedAt:  started,
					FinishedAt: finished,
					DurationMS: diffRFC3339MS(started, finished),
				})
			}

			facts, _ := ins.ToolFactsWithOptions(cid, solarisagent.ToolFactsOptions{IncludeArguments: true})
			for _, fact := range facts {
				toolName := stringField(fact, "name")
				if toolName == "" || toolName == "task_board" {
					continue
				}
				callRef := cmp.Or(stringField(fact, "callRef"), toolName)
				args := parseToolArgsMap(fact["rawArguments"], fact["prepared"])
				redactedArgs := redactSensitiveMap(args)
				errMsg := extractErrorSummary(fact["error"])
				status := normalizeToolStatus(stringField(fact, "status"))
				if errMsg != "" {
					status = "failed"
				}
				started := cmp.Or(stringField(fact, "startedAt"), stringField(fact, "createdAt"))
				finished := cmp.Or(stringField(fact, "completedAt"), stringField(fact, "finishedAt"))
				dur := diffRFC3339MS(started, finished)
				artRef := extractArtifactRef(fact)
				var sched map[string]any
				if sm, ok := fact["schedule"].(map[string]any); ok {
					sched = maps.Clone(sm)
				}
				summary := HumanizeToolSummary(toolName, redactedArgs, nil)

				trace.ToolCalls = append(trace.ToolCalls, TraceToolCall{
					CallRef:        callRef,
					Stage:          stage,
					StageLabel:     stageLabel,
					SessionID:      sid,
					ConversationID: cid,
					AgentName:      agentName,
					Tool:           toolName,
					Summary:        summary,
					Status:         status,
					StartedAt:      started,
					FinishedAt:     finished,
					DurationMS:     dur,
					Arguments:      redactedArgs,
					Error:          errMsg,
					ArtifactRef:    artRef,
					Schedule:       sched,
				})
				trace.Timeline.Spans = append(trace.Timeline.Spans, TraceSpan{
					ID:         callRef,
					AgentID:    agentID,
					Stage:      stage,
					Kind:       "tool",
					Label:      summary,
					Status:     status,
					StartedAt:  started,
					FinishedAt: finished,
					DurationMS: dur,
				})
			}
		}

		// 若有跨阶段连接（如 triage → enrichment），添加阶段间交接边。
		if lastMainAgentID != "" && stageMainAgentID != "" && lastMainAgentID != stageMainAgentID {
			trace.Timeline.Handoffs = append(trace.Timeline.Handoffs, TraceHandoff{
				FromAgentID: lastMainAgentID,
				ToAgentID:   stageMainAgentID,
				Label:       "进入 " + stageLabel,
			})
		}
		if stageMainAgentID != "" {
			lastMainAgentID = stageMainAgentID
		}

		// TaskBoard：优先叠加内存实时态，否则读取会话快照中的 taskBoard。
		if isLive && liveRun.TaskBoard != nil {
			trace.TaskBoards = append(trace.TaskBoards, TraceTaskBoard{
				Stage:          stage,
				StageLabel:     stageLabel,
				SessionID:      sid,
				ConversationID: solarisagent.RootConversationID,
				AgentName:      cmp.Or(agentNameByConv[solarisagent.RootConversationID], stageLabel),
				Board:          liveRun.TaskBoard,
			})
		} else {
			for _, c := range convs {
				cid := stringField(c, "conversationId")
				if skipClonedRoot && cid == solarisagent.RootConversationID {
					continue
				}
				if board := normalizeTaskBoardMap(c["taskBoard"]); board != nil {
					trace.TaskBoards = append(trace.TaskBoards, TraceTaskBoard{
						Stage:          stage,
						StageLabel:     stageLabel,
						SessionID:      sid,
						ConversationID: cid,
						AgentName:      cmp.Or(agentNameByConv[cid], stageLabel),
						Board:          board,
					})
				}
			}
		}

		// 汇总 Token 用量与上下文窗口视角（跳过克隆根对话时仅统计本阶段新增子对话增量）。
		var sInput, sOutput, sCacheRead, sCacheWrite, sReasoning uint64
		if skipClonedRoot {
			for _, c := range convs {
				cid := stringField(c, "conversationId")
				if cid == "" || cid == solarisagent.RootConversationID {
					continue
				}
				if cu, uErr := ins.UsageQuery(solarisagent.UsageQuery{ConversationID: cid}); uErr == nil && cu != nil {
					sInput += observedMetric(cu.Totals.Tokens.Input)
					sOutput += observedMetric(cu.Totals.Tokens.Output)
					sCacheRead += observedMetric(cu.Totals.Tokens.CacheRead)
					sCacheWrite += observedMetric(cu.Totals.Tokens.CacheWrite)
					sReasoning += observedMetric(cu.Totals.Tokens.Reasoning)
				}
			}
		} else if usage != nil {
			sInput = observedMetric(usage.Totals.Tokens.Input)
			sOutput = observedMetric(usage.Totals.Tokens.Output)
			sCacheRead = observedMetric(usage.Totals.Tokens.CacheRead)
			sCacheWrite = observedMetric(usage.Totals.Tokens.CacheWrite)
			sReasoning = observedMetric(usage.Totals.Tokens.Reasoning)
		}
		grandInput += sInput
		grandOutput += sOutput
		grandCacheRead += sCacheRead

		trace.ContextWindow = &TraceContextWindow{
			Stage:            stage,
			SessionID:        sid,
			Model:            b.Model,
			InputTokens:      sInput,
			OutputTokens:     sOutput,
			CacheReadTokens:  sCacheRead,
			CacheWriteTokens: sCacheWrite,
			ReasoningTokens:  sReasoning,
			CacheHitRate:     (UsageTotals{Input: int64(sInput), CacheRead: int64(sCacheRead)}).CacheHitRate(),
		}

		trace.Sessions = append(trace.Sessions, TraceSessionSummary{
			Stage:      stage,
			StageLabel: stageLabel,
			SessionID:  sid,
			NodeID:     b.NodeID,
			Model:      b.Model,
			Status:     b.Status,
			Live:       isLive,
			UpdatedAt:  updatedAt,
			TurnCount:  turnCount,
			Metadata:   metaMap,
		})

		_ = ins.Close()
	}

	trace.Timeline.InputTokens = grandInput
	trace.Timeline.OutputTokens = grandOutput
	trace.Timeline.TotalTokens = grandInput + grandOutput
	trace.Timeline.CacheReadTokens = grandCacheRead
	trace.Timeline.CacheHitRate = (UsageTotals{Input: int64(grandInput), CacheRead: int64(grandCacheRead)}).CacheHitRate()
	return trace, nil
}

func observedMetric(m solarisagent.UsageMetric) uint64 {
	if m.Observed == nil {
		return 0
	}
	return *m.Observed
}

const maxArtifactRedactBytes = 4 * 1024 * 1024

// ReadRedactedArtifactSlice 先在完整产物内容上执行凭据脱敏，再按 UTF-8 边界切片返回 [offset, offset+limit)，
// 杜绝调用方通过平移 offset 跳过关键字前缀（如 password=、Authorization: Bearer ）或截断 PEM 边界绕过脱敏。
func ReadRedactedArtifactSlice(
	readChunk func(offset uint64, limit int) (*solarisagent.ArtifactSlice, error),
	sessionID string,
	offset uint64,
	limit int,
) (*ArtifactReadResult, error) {
	if readChunk == nil {
		return nil, errors.New("airuntime: artifact reader 为空")
	}
	limit = min(max(limit, 1), 262144)

	var (
		buf         []byte
		artifactRef string
		sha256Hex   string
		kind        string
		cursor      uint64
		truncated   bool
	)
	const chunkSize = 256 * 1024
	for {
		sl, err := readChunk(cursor, chunkSize)
		if err != nil {
			return nil, err
		}
		if artifactRef == "" {
			artifactRef = sl.ArtifactRef
			sha256Hex = sl.SHA256
			kind = string(sl.Kind)
		}
		if len(sl.Bytes) > 0 {
			remain := maxArtifactRedactBytes - len(buf)
			if len(sl.Bytes) > remain {
				buf = append(buf, sl.Bytes[:remain]...)
				truncated = true
				break
			}
			buf = append(buf, sl.Bytes...)
			cursor = sl.Offset + uint64(len(sl.Bytes))
		}
		if sl.Done || len(sl.Bytes) == 0 {
			break
		}
	}

	redacted := RedactSecretText(string(buf))
	if truncated {
		redacted += "\n...[产物超过脱敏读取上限已截断]"
	}
	total := uint64(len(redacted))
	if offset >= total {
		return &ArtifactReadResult{
			SessionID:   sessionID,
			ArtifactRef: artifactRef,
			SHA256:      sha256Hex,
			Kind:        kind,
			Content:     "",
			Offset:      total,
			TotalBytes:  total,
			Done:        true,
		}, nil
	}
	start := int(offset)
	for start > 0 && !utf8.RuneStart(redacted[start]) {
		start--
	}
	end := min(start+limit, len(redacted))
	for end < len(redacted) && !utf8.RuneStart(redacted[end]) {
		end--
	}
	if end <= start && start < len(redacted) {
		_, size := utf8.DecodeRuneInString(redacted[start:])
		end = min(start+max(size, 1), len(redacted))
	}
	chunk := redacted[start:end]
	return &ArtifactReadResult{
		SessionID:   sessionID,
		ArtifactRef: artifactRef,
		SHA256:      sha256Hex,
		Kind:        kind,
		Content:     chunk,
		Offset:      uint64(start),
		TotalBytes:  total,
		Done:        uint64(end) >= total,
	}, nil
}

// ReadSessionArtifact 无锁读取并脱敏单个 Solaris 会话的工具产物切片。
func (r *Runtime) ReadSessionArtifact(ctx context.Context, sessionID, artifactRef string, offset uint64, limit int) (*ArtifactReadResult, error) {
	if r == nil {
		return nil, errors.New("airuntime: Runtime 为空")
	}
	if strings.TrimSpace(sessionID) == "" || strings.TrimSpace(artifactRef) == "" {
		return nil, errors.New("sessionId 与 artifactRef 必填")
	}
	limit = min(max(limit, 1024), 65536)

	ins, err := r.Accessor().InspectSession(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = ins.Close() }()

	return ReadRedactedArtifactSlice(func(off uint64, lim int) (*solarisagent.ArtifactSlice, error) {
		return ins.ReadArtifact("", artifactRef, solarisagent.ReadArtifactOptions{
			Offset: off,
			Limit:  new(lim),
		})
	}, sessionID, offset, limit)
}

func appendLiveOnlySession(trace *EntityTrace, b SessionBindingRef, stage, stageLabel string, live TelemetryRun) {
	agentID := b.SolarisSessionID + "::" + solarisagent.RootConversationID
	trace.Sessions = append(trace.Sessions, TraceSessionSummary{
		Stage:      stage,
		StageLabel: stageLabel,
		SessionID:  b.SolarisSessionID,
		NodeID:     b.NodeID,
		Model:      cmp.Or(live.Model, b.Model),
		Status:     "active",
		Live:       true,
		UpdatedAt:  time.UnixMilli(live.UpdatedAt).UTC().Format(time.RFC3339),
	})
	trace.Timeline.Agents = append(trace.Timeline.Agents, TraceAgent{
		ID:             agentID,
		Stage:          stage,
		SessionID:      b.SolarisSessionID,
		ConversationID: solarisagent.RootConversationID,
		Name:           stageLabel,
		Model:          cmp.Or(live.Model, b.Model),
		Lifecycle:      "active",
	})
	if live.TaskBoard != nil {
		trace.TaskBoards = append(trace.TaskBoards, TraceTaskBoard{
			Stage:          stage,
			StageLabel:     stageLabel,
			SessionID:      b.SolarisSessionID,
			ConversationID: solarisagent.RootConversationID,
			AgentName:      stageLabel,
			Board:          live.TaskBoard,
		})
	}
	for _, st := range live.Steps {
		trace.ToolCalls = append(trace.ToolCalls, TraceToolCall{
			CallRef:        st.ID,
			Stage:          stage,
			StageLabel:     stageLabel,
			SessionID:      b.SolarisSessionID,
			ConversationID: solarisagent.RootConversationID,
			AgentName:      stageLabel,
			Tool:           st.Tool,
			Summary:        st.Label,
			Status:         st.Status,
			Schedule:       st.Schedule,
		})
	}
}

func extractGateAudit(stage string, meta map[string]any) *TraceGateAudit {
	raw, ok := meta["gate_audit"]
	if !ok || raw == nil {
		return nil
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return nil
	}
	var ga TraceGateAudit
	if json.Unmarshal(data, &ga) != nil || ga.Status == "" {
		return nil
	}
	ga.Stage = cmp.Or(ga.Stage, stage)
	return &ga
}

func extractErrorSummary(raw any) string {
	if raw == nil {
		return ""
	}
	switch v := raw.(type) {
	case string:
		return redactSecretText(v)
	case map[string]any:
		msg := cmp.Or(stringField(v, "message"), stringField(v, "error"), stringField(v, "code"))
		return redactSecretText(msg)
	default:
		return ""
	}
}

func extractArtifactRef(fact map[string]any) string {
	if ref := stringField(fact, "artifactRef"); ref != "" {
		return ref
	}
	if res, ok := fact["result"].(map[string]any); ok {
		if ref := stringField(res, "artifactRef"); ref != "" {
			return ref
		}
	}
	if val, ok := fact["value"].(map[string]any); ok {
		if ref := stringField(val, "artifactRef"); ref != "" {
			return ref
		}
	}
	return ""
}

func diffRFC3339MS(started, finished string) int64 {
	if started == "" || finished == "" {
		return 0
	}
	t1, err1 := time.Parse(time.RFC3339Nano, started)
	t2, err2 := time.Parse(time.RFC3339Nano, finished)
	if err1 != nil || err2 != nil || t2.Before(t1) {
		return 0
	}
	return t2.Sub(t1).Milliseconds()
}

var (
	sensitiveKeyFragments = []string{"password", "passwd", "secret", "token", "api_key", "apikey", "authorization", "cookie", "private_key", "privatekey", "passphrase", "api-key", "access_key", "accesskey", "credential"}
	// secretTextPatterns 按顺序替换；带分组的规则保留键名/命令前缀，只替换值。
	secretTextPatterns = []struct {
		re   *regexp.Regexp
		repl string
	}{
		// PEM / PGP 私钥块，含截断未闭合的情况
		{regexp.MustCompile(`(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*`), "[REDACTED]"},
		// Authorization 头（Bearer / Basic / Token / Digest 等任意方案），JSON 写法只替换引号内的值
		{regexp.MustCompile(`(?i)(authorization["']?[ \t]*[:=][ \t]*)(?:"(?:[^"\\\r\n]|\\.)*"|'[^'\r\n]*'|[^\r\n]+)`), "${1}[REDACTED]"},
		{regexp.MustCompile(`(?i)(?:bearer|basic)\s+[a-z0-9._\-+/=]{12,}`), "[REDACTED]"},
		{regexp.MustCompile(`(?i)(?:set-cookie|cookie)\s*:\s*[^\r\n]{6,}`), "[REDACTED]"},
		{regexp.MustCompile(`(?i)[a-z][a-z0-9+.\-]*://[^\s:@/"']+:[^\s@/"']+@`), "[REDACTED]"},
		// 键值写法：password= / "password": "x" / AWS_SECRET_ACCESS_KEY= / DB_PASS= / 密码：，引号内允许空格
		{regexp.MustCompile(`(?i)([a-z0-9_.\-]*(?:password|passwd|passphrase|pass|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credentials?)["']?[ \t]*[:=：][ \t]*|(?:密码|口令|密钥|令牌)[ \t]*[:=：][ \t]*)(?:"(?:[^"\\\r\n]|\\.)*"|'[^'\r\n]*'|[^\s"',;，；]+)`), "${1}[REDACTED]"},
		// mysql 系命令行 -p 紧跟密码（-P 是端口，大小写敏感）
		{regexp.MustCompile(`(\bmysql(?:dump|admin|import|check|show)?\b[^\r\n]*?\s-p)(?:'[^'\r\n]*'|"[^"\r\n]*"|[^\s]+)`), "${1}[REDACTED]"},
		// sshpass -p、redis-cli -a 紧跟口令；curl/wget 等 -u / --user 的 user:pass 只替换口令
		{regexp.MustCompile(`(\b(?:sshpass\b[^\r\n]*?\s-p|redis-cli\b[^\r\n]*?\s(?:-a|--pass))[ \t]*)(?:'[^'\r\n]*'|"[^"\r\n]*"|[^\s]+)`), "${1}[REDACTED]"},
		{regexp.MustCompile(`(\s(?:-u|--user)[ \t=]*['"]?[^\s:'"]+:)(?:[^\s'"]+)`), "${1}[REDACTED]"},
		// GitHub token
		{regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})`), "[REDACTED]"},
		// crypt(3) 口令哈希（shadow 的 $1$ / $5$ / $6$ / $y$ / bcrypt 等）
		{regexp.MustCompile(`\$(?:1|2[abxy]|5|6|7|y|gy)\$[^\s:]{8,}`), "[REDACTED]"},
	}
)

func redactSensitiveMap(m map[string]any) map[string]any {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		lower := strings.ToLower(k)
		isSecretKey := false
		for _, frag := range sensitiveKeyFragments {
			if strings.Contains(lower, frag) {
				isSecretKey = true
				break
			}
		}
		if isSecretKey {
			out[k] = "[REDACTED]"
			continue
		}
		out[k] = redactSensitiveValue(v)
	}
	return out
}

func redactSensitiveValue(v any) any {
	switch val := v.(type) {
	case string:
		return RedactSecretText(val)
	case map[string]any:
		return redactSensitiveMap(val)
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = redactSensitiveValue(item)
		}
		return out
	default:
		return v
	}
}

// RedactSecretText 脱敏文本中的常见凭据、私钥块、Cookie 与 URL 密码。
func RedactSecretText(s string) string {
	if s == "" {
		return ""
	}
	for _, p := range secretTextPatterns {
		s = p.re.ReplaceAllString(s, p.repl)
	}
	return s
}

func redactSecretText(s string) string {
	return RedactSecretText(s)
}
