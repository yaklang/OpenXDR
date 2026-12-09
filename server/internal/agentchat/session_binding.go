package agentchat

import (
	"context"
	"log/slog"
	"time"

	"openxdr/server/ent"
	"openxdr/server/ent/aisessionbinding"
)

const defaultTaskSessionTTL = 14 * 24 * time.Hour

// sessionBindingTarget 定时任务按 task_run 登记，对话会话按 session 登记；
// 两者都进 ai_session_bindings，janitor 才能按 TTL 与磁盘水位回收对应目录。
func sessionBindingTarget(kind string) (entityKind, stage string) {
	if kind == "task" {
		return "task_run", "task"
	}
	return "session", "copilot"
}

func (s *Service) upsertSessionBinding(
	ctx context.Context,
	session *ent.AgentSession,
	solarisSessionID string,
	profileID string,
	model string,
	status aisessionbinding.Status,
) {
	if s == nil || s.DB == nil || s.AIRuntime == nil || session == nil || solarisSessionID == "" {
		return
	}
	now := time.Now().UTC()
	exp := now.Add(defaultTaskSessionTTL)
	nodeID := s.AIRuntime.Accessor().NodeID()

	existing, err := s.DB.AISessionBinding.Query().
		Where(aisessionbinding.SolarisSessionIDEQ(solarisSessionID)).
		Only(ctx)
	if err == nil {
		if uErr := s.DB.AISessionBinding.UpdateOneID(existing.ID).
			SetGroupID(session.GroupID).
			SetNodeID(nodeID).
			SetProfileID(profileID).
			SetModel(model).
			SetStatus(status).
			SetUpdatedAt(now).
			SetExpiresAt(exp).
			Exec(ctx); uErr != nil {
			slog.Warn("更新 AI 会话绑定失败", "session", solarisSessionID, "err", uErr)
		}
		return
	}

	entityKind, stage := sessionBindingTarget(session.Kind)
	if _, cErr := s.DB.AISessionBinding.Create().
		SetEntityKind(entityKind).
		SetEntityID(session.ID).
		SetGroupID(session.GroupID).
		SetStage(stage).
		SetSolarisSessionID(solarisSessionID).
		SetNodeID(nodeID).
		SetProfileID(profileID).
		SetModel(model).
		SetStatus(status).
		SetUpdatedAt(now).
		SetExpiresAt(exp).
		Save(ctx); cErr != nil {
		slog.Warn("写入 AI 会话绑定失败", "session", solarisSessionID, "err", cErr)
	}
}
