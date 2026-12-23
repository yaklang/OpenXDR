package triage

import (
	"context"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/aisessionbinding"
	"openxdr/server/ent/alert"
	"openxdr/server/ent/asset"
	"openxdr/server/internal/alertscope"
)

const defaultSessionTTL = 14 * 24 * time.Hour

func (e *Engine) sessionTTL() time.Duration {
	if e != nil {
		if ttl := get(e.SessionTTL); ttl > 0 {
			return ttl
		}
	}
	return defaultSessionTTL
}

// incidentSingleGroupID 返回事件所有告警共同归属的唯一组（口径见 alertscope）；
// 跨组、含未归属告警或数据库未注入时返回 nil（Fail-Closed：仅全局 admin 在顶栏可见）。
func (e *Engine) incidentSingleGroupID(ctx context.Context, incidentID uuid.UUID) *uuid.UUID {
	if e == nil || e.DB == nil || incidentID == uuid.Nil {
		return nil
	}
	alerts, err := e.DB.Alert.Query().Where(alert.IncidentIDEQ(incidentID)).
		Select(alert.FieldAssetID, alert.FieldGroupID).
		WithAsset(func(q *ent.AssetQuery) { q.Select(asset.FieldGroupID) }).All(ctx)
	if err != nil || len(alerts) == 0 {
		return nil
	}
	first := alertscope.Group(alerts[0])
	for _, a := range alerts {
		g := alertscope.Group(a)
		if g == nil || *g != *first {
			return nil
		}
	}
	return first
}

// upsertSessionBinding 幂等登记或更新实体与 Solaris 持久化会话的绑定关系。
func (e *Engine) upsertSessionBinding(
	ctx context.Context,
	incidentID uuid.UUID,
	groupID *uuid.UUID,
	stage string,
	solarisSessionID string,
	evidenceKey string,
	profileID string,
	model string,
	status aisessionbinding.Status,
) {
	if e == nil || e.DB == nil || e.Runtime == nil || solarisSessionID == "" {
		return
	}
	now := time.Now().UTC()
	exp := now.Add(e.sessionTTL())
	nodeID := e.Runtime.Accessor().NodeID()

	existing, err := e.DB.AISessionBinding.Query().
		Where(aisessionbinding.SolarisSessionIDEQ(solarisSessionID)).
		Only(ctx)
	if err == nil {
		upd := e.DB.AISessionBinding.UpdateOneID(existing.ID).
			SetNodeID(nodeID).
			SetEvidenceKey(evidenceKey).
			SetProfileID(profileID).
			SetModel(model).
			SetStatus(status).
			SetUpdatedAt(now).
			SetExpiresAt(exp)
		if groupID != nil {
			upd.SetGroupID(*groupID)
		}
		if uErr := upd.Exec(ctx); uErr != nil {
			slog.Warn("更新 AI 会话绑定失败", "session", solarisSessionID, "err", uErr)
		}
		return
	}

	create := e.DB.AISessionBinding.Create().
		SetEntityKind("incident").
		SetEntityID(incidentID).
		SetStage(stage).
		SetSolarisSessionID(solarisSessionID).
		SetNodeID(nodeID).
		SetEvidenceKey(evidenceKey).
		SetProfileID(profileID).
		SetModel(model).
		SetStatus(status).
		SetUpdatedAt(now).
		SetExpiresAt(exp)
	if groupID != nil {
		create.SetGroupID(*groupID)
	}
	if _, cErr := create.Save(ctx); cErr != nil {
		slog.Warn("写入 AI 会话绑定失败", "session", solarisSessionID, "err", cErr)
	}
}
