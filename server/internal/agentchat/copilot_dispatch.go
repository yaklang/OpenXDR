package agentchat

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/aisessionbinding"
	"openxdr/server/ent/finding"
	"openxdr/server/ent/question"
	"openxdr/server/ent/verdictrevision"
	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/triage"
)

const (
	inspectEntitySessionsDescription = "查看安全事件（incident）或定时任务执行（task_run）已归档/运行中的 Solaris AI 会话列表、子专家对话 ID 以及历史研判版本（verdict_revisions），用于决定后续追问或修订目标。"
	dispatchEntitySessionDescription = "三态调度实体关联的持久化 Solaris 会话（仅限当前组内对象）：" +
		"1) mode='probe'（默认优先）：只读零污染追问原研判员或指定子专家（100% 复用 KV Cache，不改动原会话与结论）；常规提问、核查依据、解释原因一律使用 probe；" +
		"2) mode='followup'（严格受限）：原地唤醒原研判会话重新核查并落盘新版本 verdict_revision（仅支持未结案 incident，受人工锁定保护；message 按未经人工核验的线索处理，改判只认平台证据并经证据门控；严禁在用户仅常规提问、未明确要求纠偏或重评时擅自调用）；" +
		"3) mode='fork_explore'：从原研判会话零拷贝分叉并提取 15 行已核实证据/缺口交接摘要，便于继续深度排查而不重复查库。"
)

var (
	inspectEntitySessionsParameters = json.RawMessage(`{
		"type": "object",
		"properties": {
			"entity_kind": {"type": "string", "enum": ["incident", "task_run"]},
			"entity_id": {"type": "string", "format": "uuid"}
		},
		"required": ["entity_kind", "entity_id"],
		"additionalProperties": false
	}`)
	dispatchEntitySessionParameters = json.RawMessage(`{
		"type": "object",
		"properties": {
			"entity_kind": {"type": "string", "enum": ["incident", "task_run"]},
			"entity_id": {"type": "string", "format": "uuid"},
			"mode": {"type": "string", "enum": ["probe", "followup", "fork_explore"]},
			"message": {"type": "string", "minLength": 1, "maxLength": 8192},
			"stage": {"type": "string", "description": "可选阶段名，如 triage / enrichment / task"},
			"conversation_id": {"type": "string", "description": "可选对话 ID，如 main 或具体子专家 ID"}
		},
		"required": ["entity_kind", "entity_id", "mode", "message"],
		"additionalProperties": false
	}`)
)

// AttachedContext 前端悬浮 Copilot 在用户发送消息时传递的当前浏览焦点对象。
// 服务端按对象状态签名实现「变更时懒注入一次」，同对象多轮追问不再重复注入以保护 Prefix KV Cache。
type AttachedContext struct {
	Kind  string `json:"kind"`  // incident / finding / asset / question / task_run
	ID    string `json:"id"`    // UUID
	Label string `json:"label"` // 可选展示标题
}

// StartWithContext 带可选悬浮焦点上下文启动一轮对话；若焦点签名与上轮一致则零注入直发原 prompt。
func (s *Service) StartWithContext(ctx context.Context, id uuid.UUID, u *ent.User, prompt string, attached *AttachedContext) error {
	effectivePrompt := prompt
	pendingSig := ""
	if attached != nil && strings.TrimSpace(attached.Kind) != "" && strings.TrimSpace(attached.ID) != "" {
		if sess, err := s.DB.AgentSession.Get(ctx, id); err == nil {
			if prefix, sig, ok := s.buildLazyAttachedContext(ctx, sess, attached); ok {
				prev, _ := s.lastContextSig.Load(id)
				if prevStr, _ := prev.(string); prevStr != sig {
					effectivePrompt = prefix + "\n\n【用户问题】\n" + prompt
					pendingSig = sig
				}
			}
		}
	}
	if err := s.start(ctx, id, u, effectivePrompt, prompt); err != nil {
		return err
	}
	if pendingSig != "" {
		s.storeContextSig(id, pendingSig)
	}
	return nil
}

func (s *Service) storeContextSig(id uuid.UUID, sig string) {
	count := 0
	s.lastContextSig.Range(func(_, _ any) bool {
		count++
		return count < 4096
	})
	if count >= 4096 {
		s.lastContextSig.Clear()
	}
	s.lastContextSig.Store(id, sig)
}

func (s *Service) buildLazyAttachedContext(ctx context.Context, session *ent.AgentSession, att *AttachedContext) (string, string, bool) {
	eid, err := uuid.Parse(strings.TrimSpace(att.ID))
	if err != nil {
		return "", "", false
	}
	kind := strings.ToLower(strings.TrimSpace(att.Kind))
	var b strings.Builder

	switch kind {
	case "incident":
		allowed, err := s.incidentInGroup(ctx, eid, session.GroupID)
		if err != nil || !allowed {
			return "", "", false
		}
		inc, err := s.DB.Incident.Get(ctx, eid)
		if err != nil {
			return "", "", false
		}
		bindings, _ := s.DB.AISessionBinding.Query().
			Where(aisessionbinding.EntityKindEQ("incident"), aisessionbinding.EntityIDEQ(eid)).
			Order(ent.Desc(aisessionbinding.FieldUpdatedAt)).
			Limit(6).
			All(ctx)
		revCount, _ := s.DB.VerdictRevision.Query().Where(verdictrevision.IncidentIDEQ(eid)).Count(ctx)

		var vMeta struct {
			Verdict    string  `json:"verdict"`
			Confidence float64 `json:"confidence"`
			Summary    string  `json:"summary"`
		}
		_ = json.Unmarshal(inc.AiVerdict, &vMeta)

		sig := fmt.Sprintf("incident:%s:%s:%d:%d", eid, inc.Status, inc.TriageCount, revCount)
		b.WriteString("[Attached XDR Context · 安全事件]\n")
		fmt.Fprintf(&b, "- incident_id: %s\n- title: %s\n- status: %s\n", eid, deref(inc.Title), inc.Status)
		if vMeta.Verdict != "" {
			fmt.Fprintf(&b, "- current_verdict: %s (confidence=%.0f, revisions=%d)\n- summary: %s\n",
				vMeta.Verdict, vMeta.Confidence, revCount, truncateContext(vMeta.Summary, 400))
		}
		if inc.Work != nil && inc.Work.ManualLock {
			b.WriteString("- manual_lock: true（事件已由人工接管锁定）\n")
		}
		if len(bindings) > 0 {
			b.WriteString("- bound_solaris_sessions:\n")
			for _, bd := range bindings {
				fmt.Fprintf(&b, "  * stage=%s session_id=%s status=%s model=%s\n", bd.Stage, bd.SolarisSessionID, bd.Status, bd.Model)
			}
			b.WriteString("- 调度指引：常规询问原因、证据链与建议一律优先只读调用 dispatch_entity_session(mode=\"probe\")；仅当用户明确给出线下核验事实并要求修订/重新评估结论时，才调用 mode=\"followup\"；需要延续深查请调用 mode=\"fork_explore\"。\n")
		}
		return b.String(), sig, true

	case "finding":
		f, err := s.DB.Finding.Query().Where(finding.IDEQ(eid), finding.GroupIDEQ(session.GroupID)).Only(ctx)
		if err != nil {
			return "", "", false
		}
		sig := fmt.Sprintf("finding:%s:%s:%d", eid, f.Status, f.WorkAttempts)
		b.WriteString("[Attached XDR Context · 运维待办]\n")
		fmt.Fprintf(&b, "- finding_id: %s\n- key: %s\n- title: %s\n- status: %s\n- severity: %s\n- detail: %s\n",
			f.ID, f.Key, f.Title, f.Status, f.Severity, truncateContext(f.Detail, 400))
		return b.String(), sig, true

	case "asset":
		a, err := s.DB.Asset.Get(ctx, eid)
		if err != nil || a.GroupID == nil || *a.GroupID != session.GroupID {
			return "", "", false
		}
		sig := fmt.Sprintf("asset:%s:%s", eid, a.Hostname)
		if !a.LastSeen.IsZero() {
			sig += ":" + a.LastSeen.UTC().Format(time.RFC3339)
		}
		b.WriteString("[Attached XDR Context · 资产主机]\n")
		fmt.Fprintf(&b, "- asset_id: %s\n- hostname: %s\n- os: %s\n", a.ID, a.Hostname, deref(a.Os))
		return b.String(), sig, true

	case "question":
		q, err := s.DB.Question.Query().Where(question.IDEQ(eid)).Only(ctx)
		if err != nil {
			return "", "", false
		}
		// 严格校验当前组归属：未归组（平台管理员专属）或不属于本组的待答问题一律拒绝注入上下文
		if !containsUUID(q.GroupIds, session.GroupID) {
			return "", "", false
		}
		sig := fmt.Sprintf("question:%s:%s:%d", eid, q.Status, q.AskedCount)
		b.WriteString("[Attached XDR Context · 总控待答问题]\n")
		fmt.Fprintf(&b, "- question_id: %s\n- kind: %s / subject: %s (%s)\n- status: %s / asked_count: %d\n",
			q.ID, q.Kind, q.Subject, q.SubjectKind, q.Status, q.AskedCount)
		if len(q.IncidentIds) > 0 {
			ids := make([]string, 0, min(len(q.IncidentIds), 5))
			for _, incID := range q.IncidentIds {
				if len(ids) >= 5 {
					break
				}
				if ok, iErr := s.incidentInGroup(ctx, incID, session.GroupID); iErr == nil && ok {
					ids = append(ids, incID.String())
				}
			}
			if len(ids) > 0 {
				fmt.Fprintf(&b, "- linked_incidents: %s（可对其中事件调用 dispatch_entity_session(mode=\"probe\") 追问当时研判依据）\n", strings.Join(ids, ", "))
			}
		}
		b.WriteString("- 权限红线：如需帮管理员起草回答、权威事实或常设规矩，只输出结构化草案供管理员在总控界面点击确认，不得越权直接写入。\n")
		return b.String(), sig, true

	case "task_run":
		ts, err := s.DB.AgentSession.Get(ctx, eid)
		if err != nil || ts.GroupID != session.GroupID {
			return "", "", false
		}
		sig := fmt.Sprintf("task_run:%s:%s", eid, ts.Status)
		b.WriteString("[Attached XDR Context · 定时任务执行]\n")
		fmt.Fprintf(&b, "- task_run_id: %s\n- title: %s\n- status: %s\n", ts.ID, deref(ts.Title), ts.Status)
		b.WriteString("- 可调用 dispatch_entity_session(entity_kind=\"task_run\", entity_id=\"...\", mode=\"probe\") 追问该次定时巡检细节。\n")
		return b.String(), sig, true
	}
	return "", "", false
}

func (s *Service) inspectEntitySessions(ctx context.Context, session *ent.AgentSession, args json.RawMessage) (string, error) {
	var body struct {
		EntityKind string    `json:"entity_kind"`
		EntityID   uuid.UUID `json:"entity_id"`
	}
	if err := json.Unmarshal(args, &body); err != nil {
		return "", err
	}
	if err := s.verifyEntityInSessionGroup(ctx, session, body.EntityKind, body.EntityID); err != nil {
		return "", err
	}
	bindings, err := s.DB.AISessionBinding.Query().
		Where(aisessionbinding.EntityKindEQ(body.EntityKind), aisessionbinding.EntityIDEQ(body.EntityID)).
		Order(ent.Desc(aisessionbinding.FieldUpdatedAt)).
		Limit(12).
		All(ctx)
	if err != nil {
		return "", err
	}
	items := make([]map[string]any, 0, len(bindings))
	for _, b := range bindings {
		row := map[string]any{
			"stage":         b.Stage,
			"session_id":    b.SolarisSessionID,
			"node_id":       b.NodeID,
			"model":         b.Model,
			"status":        b.Status,
			"evidence_key":  b.EvidenceKey,
			"updated_at":    b.UpdatedAt,
			"conversations": []map[string]any{},
		}
		// 若会话位于本节点且未清理，无锁附加子对话清单（含子专家 ID）供精准定向 probe。
		if s.AIRuntime != nil && b.Status != aisessionbinding.StatusPruned && (b.NodeID == "" || b.NodeID == s.AIRuntime.Accessor().NodeID()) {
			if ins, iErr := s.AIRuntime.Accessor().InspectSession(ctx, b.SolarisSessionID); iErr == nil {
				if convs, cErr := ins.Conversations(); cErr == nil {
					summaryConvs := make([]map[string]any, 0, len(convs))
					for _, c := range convs {
						summaryConvs = append(summaryConvs, map[string]any{
							"conversation_id": c["conversationId"],
							"profile":         c["profileKey"],
							"parent_id":       c["parentId"],
							"lifecycle":       c["lifecycle"],
						})
					}
					row["conversations"] = summaryConvs
				}
				_ = ins.Close()
			}
		}
		items = append(items, row)
	}

	out := map[string]any{
		"entity_kind": body.EntityKind,
		"entity_id":   body.EntityID,
		"sessions":    items,
	}
	if body.EntityKind == "incident" {
		revs, _ := s.DB.VerdictRevision.Query().
			Where(verdictrevision.IncidentIDEQ(body.EntityID)).
			Order(ent.Desc(verdictrevision.FieldRevisionNo)).
			Limit(5).
			All(ctx)
		revList := make([]map[string]any, 0, len(revs))
		for _, rv := range revs {
			revList = append(revList, map[string]any{
				"revision_no":    rv.RevisionNo,
				"source":         rv.Source,
				"verdict":        rv.Verdict,
				"confidence":     rv.Confidence,
				"change_summary": rv.ChangeSummary,
				"created_at":     rv.CreatedAt,
			})
		}
		out["revisions"] = revList
	}
	return marshal(out)
}

func (s *Service) dispatchEntitySession(ctx context.Context, session *ent.AgentSession, args json.RawMessage) (string, error) {
	var body struct {
		EntityKind     string    `json:"entity_kind"`
		EntityID       uuid.UUID `json:"entity_id"`
		Mode           string    `json:"mode"`
		Message        string    `json:"message"`
		Stage          string    `json:"stage"`
		ConversationID string    `json:"conversation_id"`
	}
	if err := json.Unmarshal(args, &body); err != nil {
		return "", err
	}
	if err := s.verifyEntityInSessionGroup(ctx, session, body.EntityKind, body.EntityID); err != nil {
		return "", err
	}
	// 追问、重新研判与分叉探索都在旁路调模型，用量不进本会话的消息，轮内额度检查看不到；调用前先看组额度
	if err := s.checkBudget(ctx, session.GroupID); err != nil {
		return "", err
	}

	// 查找目标 Solaris 会话绑定；followup 未显式指定 stage 时优先命中 canonical triage 会话。
	q := s.DB.AISessionBinding.Query().
		Where(aisessionbinding.EntityKindEQ(body.EntityKind), aisessionbinding.EntityIDEQ(body.EntityID))
	targetStage := strings.TrimSpace(body.Stage)
	if targetStage == "" && body.Mode == "followup" && body.EntityKind == "incident" {
		if tb, tErr := s.DB.AISessionBinding.Query().
			Where(
				aisessionbinding.EntityKindEQ(body.EntityKind),
				aisessionbinding.EntityIDEQ(body.EntityID),
				aisessionbinding.StageEQ("triage"),
			).
			Order(ent.Desc(aisessionbinding.FieldUpdatedAt)).
			First(ctx); tErr == nil && tb != nil {
			targetStage = "triage"
		}
	}
	if targetStage != "" {
		q = q.Where(aisessionbinding.StageEQ(targetStage))
	}
	binding, err := q.Order(ent.Desc(aisessionbinding.FieldUpdatedAt)).First(ctx)
	if err != nil && !ent.IsNotFound(err) {
		return "", err
	}

	switch body.Mode {
	case "probe":
		if binding == nil || binding.Status == aisessionbinding.StatusPruned {
			return s.degradedSnapshotReply(ctx, body.EntityKind, body.EntityID, "原会话未归档或已按保留期清理，已降级返回数据库最新快照")
		}
		convID := strings.TrimSpace(body.ConversationID)
		// enrichment 会话的深度狩猎运行在 peer 对话 "enrichment" 中（main 为克隆的初判只读快照）。
		if convID == "" && binding.Stage == "enrichment" {
			convID = "enrichment"
		}
		req := airuntime.NodeSessionRequest{
			Op:               "probe",
			SolarisSessionID: binding.SolarisSessionID,
			ConversationID:   convID,
			Prompt:           body.Message,
		}
		var res triage.ProbeResult
		if err := s.callNodeSession(ctx, binding.NodeID, req, &res); err != nil {
			if errors.Is(err, airuntime.ErrNodeOffline) || airuntime.IsSessionUnavailableError(err) {
				reason := err.Error()
				if airuntime.IsUnsupportedSessionSchemaError(err) {
					reason = "原会话为升级前旧版格式（Schema v7），已降级返回数据库最新快照"
				}
				return s.degradedSnapshotReply(ctx, body.EntityKind, body.EntityID, reason)
			}
			return "", err
		}
		return marshal(map[string]any{
			"mode":            "probe",
			"session_id":      res.SessionID,
			"conversation_id": res.ConversationID,
			"model":           res.Model,
			"answer":          res.Answer,
		})

	case "followup":
		if session.Kind != "chat" {
			return "", errors.New("定时任务会话不允许使用 followup 修改事件结论")
		}
		if body.EntityKind != "incident" {
			return "", errors.New("followup 原地修订仅支持安全事件（incident）")
		}
		// 人工接管锁定是强安全边界，绝不允许由 LLM 工具参数绕过。
		const allowLocked = false
		targetNode := ""
		targetSID := ""
		if binding != nil && binding.Status != aisessionbinding.StatusPruned {
			targetNode = binding.NodeID
			targetSID = binding.SolarisSessionID
		}
		req := airuntime.NodeSessionRequest{
			Op:                "followup",
			IncidentID:        body.EntityID.String(),
			SolarisSessionID:  targetSID,
			Prompt:            body.Message,
			Actor:             session.Initiator,
			AllowManualLocked: allowLocked,
		}
		var res triage.FollowupResult
		if err := s.callNodeSession(ctx, targetNode, req, &res); err != nil {
			// 若远端属主节点离线，降级在本节点直接基于最新事件上下文修订
			if errors.Is(err, airuntime.ErrNodeOffline) && s.Triage != nil {
				localRes, lErr := s.Triage.FollowupIncident(ctx, body.EntityID, "", body.Message, session.Initiator, allowLocked)
				if lErr != nil {
					return "", lErr
				}
				res = *localRes
			} else {
				return "", err
			}
		}
		return marshal(map[string]any{
			"mode":           "followup",
			"incident_id":    res.IncidentID,
			"revision_no":    res.RevisionNo,
			"prev_verdict":   res.PrevVerdict,
			"new_verdict":    res.NewVerdict,
			"confidence":     res.Confidence,
			"change_summary": res.ChangeSummary,
			"summary":        res.Summary,
			"session_id":     res.SessionID,
		})

	case "fork_explore":
		if binding == nil || binding.Status == aisessionbinding.StatusPruned {
			return s.degradedSnapshotReply(ctx, body.EntityKind, body.EntityID, "原会话已清理，无法分叉；已返回数据库最新快照供继续调查")
		}
		tempSID := "fork-explore-" + uuid.NewString()[:12]
		req := airuntime.NodeSessionRequest{
			Op:               "fork_seed",
			SolarisSessionID: binding.SolarisSessionID,
			ConversationID:   tempSID,
			Prompt:           body.Message,
		}
		var res triage.ForkSeedResult
		if err := s.callNodeSession(ctx, binding.NodeID, req, &res); err != nil {
			if errors.Is(err, airuntime.ErrNodeOffline) || airuntime.IsSessionUnavailableError(err) {
				reason := err.Error()
				if airuntime.IsUnsupportedSessionSchemaError(err) {
					reason = "原会话为升级前旧版格式（Schema v7），无法分叉；已返回数据库最新快照供继续调查"
				}
				return s.degradedSnapshotReply(ctx, body.EntityKind, body.EntityID, reason)
			}
			return "", err
		}
		// 探索种子提取完毕后立即回收临时分叉目录，避免垃圾堆积。
		if s.AIRuntime != nil && (binding.NodeID == "" || binding.NodeID == s.AIRuntime.Accessor().NodeID()) {
			_ = s.AIRuntime.Accessor().DeleteSession(ctx, tempSID)
		}
		return marshal(map[string]any{
			"mode":              "fork_explore",
			"forked":            res.Forked,
			"source_session_id": res.SourceSessionID,
			"handoff_summary":   res.SeedContext,
			"note":              "已零拷贝继承原研判全部已查证据摘要且未污染原会话；请结合以上交接线索继续执行后续只读/受控排查。",
		})

	default:
		return "", fmt.Errorf("不支持的调度模式: %s", body.Mode)
	}
}

func (s *Service) verifyEntityInSessionGroup(ctx context.Context, session *ent.AgentSession, kind string, id uuid.UUID) error {
	switch kind {
	case "incident":
		allowed, err := s.incidentInGroup(ctx, id, session.GroupID)
		if err != nil {
			return err
		}
		if !allowed {
			return errors.New("事件不存在或不属于当前会话所在资产组")
		}
		return nil
	case "task_run":
		ts, err := s.DB.AgentSession.Get(ctx, id)
		if err != nil {
			return errors.New("定时任务会话不存在")
		}
		if ts.GroupID != session.GroupID {
			return errors.New("定时任务不属于当前会话所在资产组")
		}
		return nil
	default:
		return errors.New("不支持的对象类型")
	}
}

func (s *Service) callNodeSession(ctx context.Context, targetNode string, req airuntime.NodeSessionRequest, out any) error {
	if s.NodeRouter != nil {
		return s.NodeRouter.Call(ctx, targetNode, req, out)
	}
	if s.Triage == nil {
		return errors.New("研判引擎未注入，无法调度历史会话")
	}
	// 纯单机回退直调
	res, err := HandleLocalNodeSession(ctx, s.Triage, s.AIRuntime, req)
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	raw, err := json.Marshal(res)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

// HandleLocalNodeSession 本节点处理来自本地或 NATS 跨节点路由的 Solaris 会话请求。
func HandleLocalNodeSession(ctx context.Context, tr *triage.Engine, rt *airuntime.Runtime, req airuntime.NodeSessionRequest) (any, error) {
	if rt != nil && strings.HasPrefix(strings.TrimSpace(req.SolarisSessionID), "chat-") && (req.Op == "probe" || req.Op == "fork_seed") {
		if err := ensureSolarisChatSurface(rt); err != nil {
			return nil, err
		}
	}
	switch req.Op {
	case "probe":
		if tr == nil {
			return nil, errors.New("研判引擎未启用")
		}
		return tr.ProbeSession(ctx, req.SolarisSessionID, req.ConversationID, req.Prompt)
	case "followup":
		if tr == nil {
			return nil, errors.New("研判引擎未启用")
		}
		incID, err := uuid.Parse(req.IncidentID)
		if err != nil {
			return nil, errors.New("无效的 incidentId")
		}
		return tr.FollowupIncident(ctx, incID, req.SolarisSessionID, req.Prompt, req.Actor, req.AllowManualLocked)
	case "fork_seed":
		if tr == nil {
			return nil, errors.New("研判引擎未启用")
		}
		target := cmp.Or(req.ConversationID, "fork-"+uuid.NewString()[:12])
		return tr.ForkSeedSession(ctx, req.SolarisSessionID, target, req.Prompt)
	case "artifact":
		if rt == nil {
			return nil, errors.New("AI 运行时未启用")
		}
		return rt.ReadSessionArtifact(ctx, req.SolarisSessionID, req.ArtifactRef, req.Offset, req.Limit)
	default:
		return nil, fmt.Errorf("未知会话路由操作: %s", req.Op)
	}
}

func (s *Service) degradedSnapshotReply(ctx context.Context, kind string, id uuid.UUID, reason string) (string, error) {
	if kind == "incident" {
		inc, err := s.DB.Incident.Get(ctx, id)
		if err != nil {
			return "", err
		}
		revs, _ := s.DB.VerdictRevision.Query().
			Where(verdictrevision.IncidentIDEQ(id)).
			Order(ent.Desc(verdictrevision.FieldRevisionNo)).
			Limit(3).
			All(ctx)
		return marshal(map[string]any{
			"degraded":  true,
			"reason":    reason,
			"incident":  map[string]any{"id": inc.ID, "title": inc.Title, "status": inc.Status, "ai_verdict": inc.AiVerdict},
			"revisions": revs,
		})
	}
	return marshal(map[string]any{"degraded": true, "reason": reason})
}

func containsUUID(list []uuid.UUID, target uuid.UUID) bool {
	for _, x := range list {
		if x == target {
			return true
		}
	}
	return false
}

func truncateContext(s string, maxRunes int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= maxRunes {
		return string(r)
	}
	return string(r[:maxRunes]) + "…"
}
