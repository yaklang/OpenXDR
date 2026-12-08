package agentchat

import (
	"context"
	"log/slog"
	"time"

	"openxdr/server/ent"
	"openxdr/server/ent/aisessionbinding"
)

const defaultTaskSessionTTL = 14 * 24 * time.Hour

func (s *Service) upsertTaskSessionBinding(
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
			slog.Warn("更新定时任务 AI 会话绑定失败", "session", solarisSessionID, "err", uErr)
		}
		return
	}

	if _, cErr := s.DB.AISessionBinding.Create().
		SetEntityKind("task_run").
		SetEntityID(session.ID).
		SetGroupID(session.GroupID).
		SetStage("task").
		SetSolarisSessionID(solarisSessionID).
		SetNodeID(nodeID).
		SetProfileID(profileID).
		SetModel(model).
		SetStatus(status).
		SetUpdatedAt(now).
		SetExpiresAt(exp).
		Save(ctx); cErr != nil {
		slog.Warn("写入定时任务 AI 会话绑定失败", "session", solarisSessionID, "err", cErr)
	}
}
