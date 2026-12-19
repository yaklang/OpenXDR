package agentchat

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"sync"
	"time"

	solarisagent "github.com/LordCasser/solaris-agent/go/v2"
	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/auth"
)

// LiveEvent 推送给前端聊天页 SSE（GET /api/agent-sessions/{id}/events）的实时事件帧。
type LiveEvent struct {
	Type           string         `json:"type"`
	SessionID      string         `json:"session_id"`
	ConversationID string         `json:"conversation_id,omitempty"`
	Data           map[string]any `json:"data,omitempty"`
	At             time.Time      `json:"at"`
}

// liveChatSession 保存单条运行中 Solaris 会话的实时投影与 SSE 订阅扇出中心。
type liveChatSession struct {
	sessionID uuid.UUID
	solarisID string
	groupID   uuid.UUID
	initiator string

	mu                  sync.Mutex
	sess                *solarisagent.Session
	conv                *solarisagent.ConversationHandle
	model               string
	status              string
	streamingText       strings.Builder
	activeTools         map[string]map[string]any
	taskBoard           map[string]any
	pendingInteractions map[string]map[string]any
	compacting          bool
	activeWorkers       int
	wrappingUp          bool
	subs                map[chan LiveEvent]struct{}
	closed              bool

	// steerMu 串起轮次派发、收尾 Steer 与用户手动纠偏：turnActive 只在根对话有在途轮次时为真，
	// 空闲时注入 Steer 会退化成 FollowUp 拉起幽灵轮次，所以三条路径都先在这把锁下看它。
	steerMu    sync.Mutex
	turnActive bool
}

// errSteerTurnEnded 本轮已经结束（或尚未派发），中途纠偏没有可注入的轮次。
var errSteerTurnEnded = errors.New("本轮已结束，请直接发送新消息")

// setTurnActive 在 steerMu 下更新轮次状态。
func (l *liveChatSession) setTurnActive(active bool) {
	l.steerMu.Lock()
	l.turnActive = active
	l.steerMu.Unlock()
}

// steer 仅在根对话轮次仍在进行时注入用户纠偏，否则返回 errSteerTurnEnded。
func (l *liveChatSession) steer(ctx context.Context, text string) error {
	l.steerMu.Lock()
	defer l.steerMu.Unlock()
	if !l.turnActive {
		return errSteerTurnEnded
	}
	l.mu.Lock()
	conv := l.conv
	l.mu.Unlock()
	if conv == nil {
		return errors.New("会话尚未就绪，请稍后重试")
	}
	steerCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, err := conv.SteerMessage(steerCtx, text)
	return err
}

func newLiveChatSession(session *ent.AgentSession, solarisID, model string, sess *solarisagent.Session, conv *solarisagent.ConversationHandle) *liveChatSession {
	return &liveChatSession{
		sessionID:           session.ID,
		solarisID:           solarisID,
		groupID:             session.GroupID,
		initiator:           session.Initiator,
		sess:                sess,
		conv:                conv,
		model:               model,
		status:              "running",
		activeTools:         make(map[string]map[string]any),
		pendingInteractions: make(map[string]map[string]any),
		subs:                make(map[chan LiveEvent]struct{}),
	}
}

func (l *liveChatSession) subscribe() (LiveEvent, <-chan LiveEvent, func()) {
	ch := make(chan LiveEvent, 64)
	l.mu.Lock()
	snap := l.snapshotLocked()
	if !l.closed {
		l.subs[ch] = struct{}{}
	} else {
		close(ch)
	}
	l.mu.Unlock()

	unsub := func() {
		l.mu.Lock()
		if _, ok := l.subs[ch]; ok {
			delete(l.subs, ch)
			close(ch)
		}
		l.mu.Unlock()
	}
	return snap, ch, unsub
}

func (l *liveChatSession) broadcast(ev LiveEvent) {
	if ev.At.IsZero() {
		ev.At = time.Now().UTC()
	}
	if ev.SessionID == "" {
		ev.SessionID = l.sessionID.String()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for ch := range l.subs {
		select {
		case ch <- ev:
		default:
			// 慢客户端缓冲满时丢弃瞬态帧，绝不阻塞 Agent 推理主循环。
		}
	}
}

func (l *liveChatSession) appendDelta(kind, text string) {
	if text == "" {
		return
	}
	l.mu.Lock()
	if kind == "" || kind == "text" {
		l.streamingText.WriteString(text)
	}
	l.mu.Unlock()
	l.broadcast(LiveEvent{
		Type:           "delta",
		ConversationID: solarisagent.RootConversationID,
		Data:           map[string]any{"kind": kind, "text": text},
	})
}

func (l *liveChatSession) resetStreamingText() {
	l.mu.Lock()
	l.streamingText.Reset()
	l.mu.Unlock()
}

// resetStreamingDraft 在 Solaris attempt_retry 且 hadDelta=true 时清空已推送的残缺流式草稿并通知前端重置。
func (l *liveChatSession) resetStreamingDraft(reason string) {
	l.mu.Lock()
	l.streamingText.Reset()
	l.mu.Unlock()
	l.broadcast(LiveEvent{
		Type:           "delta_reset",
		ConversationID: solarisagent.RootConversationID,
		Data:           map[string]any{"reason": reason},
	})
}

func (l *liveChatSession) setModel(model string) {
	l.mu.Lock()
	l.model = model
	l.mu.Unlock()
	l.broadcast(LiveEvent{
		Type: "model_switched",
		Data: map[string]any{"model": model},
	})
}

func (l *liveChatSession) setCompacting(active bool) {
	l.mu.Lock()
	l.compacting = active
	l.mu.Unlock()
	l.broadcast(LiveEvent{
		Type: "compaction",
		Data: map[string]any{"active": active},
	})
}

func (l *liveChatSession) setWrappingUp(reason string) {
	l.mu.Lock()
	l.wrappingUp = true
	l.mu.Unlock()
	l.broadcast(LiveEvent{
		Type: "wrap_up",
		Data: map[string]any{"reason": reason},
	})
}

func (l *liveChatSession) updateWorker(convID, status string, delta int) {
	l.mu.Lock()
	l.activeWorkers = max(0, l.activeWorkers+delta)
	count := l.activeWorkers
	l.mu.Unlock()
	l.broadcast(LiveEvent{
		Type:           "delegation",
		ConversationID: convID,
		Data: map[string]any{
			"conversation_id": convID,
			"status":          status,
			"active_workers":  count,
		},
	})
}

func (l *liveChatSession) updateTool(callRef string, info map[string]any) {
	l.mu.Lock()
	status, _ := info["status"].(string)
	if status == "succeeded" || status == "failed" || status == "cancelled" || status == "denied" {
		delete(l.activeTools, callRef)
	} else if callRef != "" {
		l.activeTools[callRef] = maps.Clone(info)
	}
	l.mu.Unlock()
	l.broadcast(LiveEvent{
		Type: "tool",
		Data: info,
	})
}

func (l *liveChatSession) updateTaskBoard(board map[string]any) {
	l.mu.Lock()
	l.taskBoard = maps.Clone(board)
	l.mu.Unlock()
	l.broadcast(LiveEvent{
		Type: "task_board",
		Data: board,
	})
}

func (l *liveChatSession) updateInteraction(inter map[string]any) {
	iid, _ := inter["interactionId"].(string)
	status, _ := inter["status"].(string)
	l.mu.Lock()
	if iid != "" {
		if status == "" || status == "pending" {
			l.pendingInteractions[iid] = maps.Clone(inter)
		} else {
			delete(l.pendingInteractions, iid)
		}
	}
	l.mu.Unlock()
	l.broadcast(LiveEvent{
		Type: "interaction",
		Data: map[string]any{"interaction": inter},
	})
}

func (l *liveChatSession) finish(status, errMsg string) {
	l.mu.Lock()
	l.status = status
	l.compacting = false
	l.activeWorkers = 0
	l.wrappingUp = false
	l.streamingText.Reset()
	clear(l.activeTools)
	clear(l.pendingInteractions)
	ev := LiveEvent{
		Type:      "session_state",
		SessionID: l.sessionID.String(),
		Data:      map[string]any{"status": status, "model": l.model},
		At:        time.Now().UTC(),
	}
	if errMsg != "" {
		ev.Data["error"] = errMsg
	}
	for ch := range l.subs {
		select {
		case ch <- ev:
		default:
		}
		delete(l.subs, ch)
		close(ch)
	}
	l.closed = true
	l.mu.Unlock()
}

func (l *liveChatSession) snapshotLocked() LiveEvent {
	tools := make([]map[string]any, 0, len(l.activeTools))
	for _, t := range l.activeTools {
		tools = append(tools, maps.Clone(t))
	}
	interactions := make([]map[string]any, 0, len(l.pendingInteractions))
	for _, inter := range l.pendingInteractions {
		interactions = append(interactions, maps.Clone(inter))
	}
	data := map[string]any{
		"status":               l.status,
		"model":                l.model,
		"streaming_text":       l.streamingText.String(),
		"active_tools":         tools,
		"pending_interactions": interactions,
		"compacting":           l.compacting,
		"active_workers":       l.activeWorkers,
		"wrapping_up":          l.wrappingUp,
	}
	if l.taskBoard != nil {
		data["task_board"] = maps.Clone(l.taskBoard)
	}
	return LiveEvent{
		Type:      "snapshot",
		SessionID: l.sessionID.String(),
		Data:      data,
		At:        time.Now().UTC(),
	}
}

// SubscribeEvents 订阅指定会话的实时 SSE 事件流。
// 若会话正在本节点运行，返回原子初始 snapshot 与实时通道；否则返回静态快照且 active=false。
func (s *Service) SubscribeEvents(ctx context.Context, session *ent.AgentSession) (LiveEvent, <-chan LiveEvent, func(), bool) {
	if raw, ok := s.liveSessions.Load(session.ID); ok {
		live := raw.(*liveChatSession)
		snap, ch, unsub := live.subscribe()
		return snap, ch, unsub, true
	}
	data := map[string]any{
		"status":               session.Status,
		"model":                session.Model,
		"streaming_text":       "",
		"active_tools":         []map[string]any{},
		"pending_interactions": []map[string]any{},
		"compacting":           false,
		"active_workers":       0,
		"wrapping_up":          false,
	}
	if session.Error != nil {
		data["error"] = *session.Error
	}
	if tb, err := s.ReadTaskBoard(ctx, session.ID); err == nil && tb != nil {
		data["task_board"] = taskBoardToMap(tb)
	}
	return LiveEvent{
		Type:      "snapshot",
		SessionID: session.ID.String(),
		Data:      data,
		At:        time.Now().UTC(),
	}, nil, func() {}, false
}

// Steer 向运行中的 Solaris 对话会话发送中途纠偏指令（不中断工具执行，由 Solaris 在下一步边界注入）。
func (s *Service) Steer(ctx context.Context, id uuid.UUID, u *ent.User, text string) error {
	text = strings.TrimSpace(text)
	if text == "" {
		return errors.New("引导内容不能为空")
	}
	session, err := s.allowed(ctx, id, u)
	if err != nil {
		return err
	}
	if err := s.checkNodeOwnership(session); err != nil {
		return err
	}
	raw, ok := s.liveSessions.Load(id)
	if !ok {
		return errors.New("会话当前未在运行，请直接发送消息")
	}
	live := raw.(*liveChatSession)
	if err := live.steer(ctx, text); err != nil {
		return err
	}
	live.broadcast(LiveEvent{
		Type: "steered",
		Data: map[string]any{"text": text},
	})
	return nil
}

// ResolveInteraction 回答运行中 Solaris 会话发起的 ask_user 人机交互提问。
func (s *Service) ResolveInteraction(ctx context.Context, id uuid.UUID, u *ent.User, interactionID string, resolution map[string]any) (*solarisagent.InteractionRecord, error) {
	if strings.TrimSpace(interactionID) == "" {
		return nil, errors.New("interactionId 不能为空")
	}
	current, err := s.DB.User.Get(ctx, u.ID)
	if err != nil {
		return nil, errors.New("用户不存在")
	}
	session, err := s.DB.AgentSession.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	role := auth.GroupRole(ctx, s.DB, current, session.GroupID)
	if !auth.Allowed(role, "analyst") || (session.Initiator != current.Username && !auth.Allowed(role, "admin")) {
		return nil, errors.New("无权回复该会话的提问")
	}
	if err := s.checkNodeOwnership(session); err != nil {
		return nil, err
	}
	raw, ok := s.liveSessions.Load(id)
	if !ok {
		return nil, errors.New("会话当前未在运行或提问已失效")
	}
	live := raw.(*liveChatSession)
	live.mu.Lock()
	sess := live.sess
	live.mu.Unlock()
	if sess == nil {
		return nil, errors.New("会话句柄不可用")
	}
	rec, err := sess.Interactions().Resolve(ctx, interactionID, solarisagent.InteractionResolution(resolution))
	if err != nil {
		return nil, err
	}
	live.updateInteraction(map[string]any{
		"interactionId": rec.InteractionID,
		"status":        string(rec.Status),
		"kind":          string(rec.Kind),
	})
	return rec, nil
}

// ReadTaskBoard 读取会话当前或最后一次提交的 Solaris 任务看板（TaskBoard）。
func (s *Service) ReadTaskBoard(ctx context.Context, id uuid.UUID) (*solarisagent.TaskBoardRecord, error) {
	if raw, ok := s.liveSessions.Load(id); ok {
		live := raw.(*liveChatSession)
		live.mu.Lock()
		conv := live.conv
		live.mu.Unlock()
		if conv != nil {
			return conv.TaskBoard()
		}
	}
	if cached, ok := s.taskBoardCache.Load(id); ok {
		tb := cached.(*solarisagent.TaskBoardRecord)
		return tb, nil
	}
	// 服务重启后缓存冷缺失时，无锁从本地 Solaris 持久卷恢复一次任务看板并缓存（绝不抢占会话排他锁）。
	if s.AIRuntime != nil {
		if ins, err := s.AIRuntime.Accessor().InspectSession(ctx, solarisChatSessionID(id)); err == nil && ins != nil {
			defer func() { _ = ins.Close() }()
			if convs, cErr := ins.Conversations(); cErr == nil {
				for _, c := range convs {
					if cid, _ := c["conversationId"].(string); cid != solarisagent.RootConversationID {
						continue
					}
					if rawTB, ok := c["taskBoard"]; ok && rawTB != nil {
						if encoded, mErr := json.Marshal(rawTB); mErr == nil {
							var tb solarisagent.TaskBoardRecord
							if uErr := json.Unmarshal(encoded, &tb); uErr == nil {
								s.cacheTaskBoard(id, &tb)
								return &tb, nil
							}
						}
					}
				}
			}
		}
	}
	return nil, nil
}

// ReadRedactedArtifact 分片读取并脱敏 Solaris 持久化卷中的工具产物（支持运行中、已结束与跨节点会话）。
func (s *Service) ReadRedactedArtifact(ctx context.Context, session *ent.AgentSession, artifactRef string, offset uint64, limit int) (*airuntime.ArtifactReadResult, error) {
	if session == nil {
		return nil, errors.New("会话不存在")
	}
	if limit <= 0 || limit > 256*1024 {
		limit = 64 * 1024
	}
	sid := solarisChatSessionID(session.ID)
	if session.OwnerNodeID != nil && *session.OwnerNodeID != "" && s.AIRuntime != nil && *session.OwnerNodeID != s.AIRuntime.Accessor().NodeID() && s.NodeRouter != nil {
		var remote airuntime.ArtifactReadResult
		if err := s.NodeRouter.Call(ctx, strings.TrimSpace(*session.OwnerNodeID), airuntime.NodeSessionRequest{
			Op:               "artifact",
			SolarisSessionID: sid,
			ArtifactRef:      artifactRef,
			Offset:           offset,
			Limit:            limit,
		}, &remote); err != nil {
			return nil, err
		}
		return &remote, nil
	}
	if raw, ok := s.liveSessions.Load(session.ID); ok {
		live := raw.(*liveChatSession)
		live.mu.Lock()
		sess := live.sess
		live.mu.Unlock()
		if sess != nil {
			return airuntime.ReadRedactedArtifactSlice(func(off uint64, lim int) (*solarisagent.ArtifactSlice, error) {
				return sess.ReadArtifact("", artifactRef, solarisagent.ReadArtifactOptions{
					Offset: off,
					Limit:  new(lim),
				})
			}, sid, offset, limit)
		}
	}
	if s.AIRuntime == nil {
		return nil, errors.New("当前未启用 Solaris 运行时")
	}
	ins, err := s.AIRuntime.Accessor().InspectSession(ctx, sid)
	if err != nil {
		return nil, err
	}
	defer ins.Close()
	return airuntime.ReadRedactedArtifactSlice(func(off uint64, lim int) (*solarisagent.ArtifactSlice, error) {
		return ins.ReadArtifact("", artifactRef, solarisagent.ReadArtifactOptions{
			Offset: off,
			Limit:  new(lim),
		})
	}, sid, offset, limit)
}

func (s *Service) checkNodeOwnership(session *ent.AgentSession) error {
	if s.AIRuntime == nil || session == nil || session.OwnerNodeID == nil || *session.OwnerNodeID == "" {
		return nil
	}
	return s.AIRuntime.Accessor().CheckNodeOwnership(*session.OwnerNodeID)
}

func (s *Service) cacheTaskBoard(id uuid.UUID, tb *solarisagent.TaskBoardRecord) {
	if tb == nil {
		return
	}
	s.taskBoardCache.Store(id, tb)
}

func taskBoardToMap(tb *solarisagent.TaskBoardRecord) map[string]any {
	if tb == nil {
		return nil
	}
	return map[string]any{
		"rev":             tb.Rev,
		"active_headline": tb.ActiveHeadline,
		"summary":         tb.Summary,
		"items":           tb.Items,
	}
}

// IsWrongNodeError 供 API 层识别跨节点写会话的 Fail-Closed 冲突（映射 HTTP 409）。
func IsWrongNodeError(err error) bool {
	return errors.Is(err, airuntime.ErrWrongNode)
}
