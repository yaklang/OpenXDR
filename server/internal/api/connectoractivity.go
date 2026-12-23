package api

import (
	"context"
	"slices"
	"time"

	"entgo.io/ent/dialect/sql"
	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/alert"
	"openxdr/server/ent/integration"
)

// connectorWindow 集成页统计连接器告警的回看时长
const connectorWindow = 24 * time.Hour

// integrationRef 告警来自哪个第三方集成；名称查不到（集成已不在）时为空
type integrationRef struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
}

// connectorActivity 能写事件的集成近况：令牌最近使用、近 24 小时告警数与最近一条告警
type connectorActivity struct {
	LastUsedAt  *time.Time `json:"lastUsedAt"`
	Alerts24h   int        `json:"alerts24h"`
	LastAlertAt *time.Time `json:"lastAlertAt"`
}

// integrationRefs 告警 → 第三方来源，第一方告警不在结果里
func integrationRefs(ctx context.Context, db *ent.Client, alerts []*ent.Alert) (map[uuid.UUID]*integrationRef, error) {
	out := map[uuid.UUID]*integrationRef{}
	var ids []uuid.UUID
	for _, a := range alerts {
		if a.IntegrationID != nil {
			out[a.ID] = &integrationRef{ID: *a.IntegrationID}
			ids = append(ids, *a.IntegrationID)
		}
	}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := db.Integration.Query().Where(integration.IDIn(ids...)).
		Select(integration.FieldID, integration.FieldName).All(ctx)
	if err != nil {
		return nil, err
	}
	names := map[uuid.UUID]string{}
	for _, r := range rows {
		names[r.ID] = r.Name
	}
	for _, ref := range out {
		ref.Name = names[ref.ID]
	}
	return out, nil
}

// connectorActivities 各集成的近况。告警按集成绑定的组查，走 (group_id, ts) 索引
func connectorActivities(ctx context.Context, db *ent.Client, tokens []*ent.IntegrationToken, groups []uuid.UUID, now time.Time) (map[uuid.UUID]*connectorActivity, error) {
	out := map[uuid.UUID]*connectorActivity{}
	of := func(id uuid.UUID) *connectorActivity {
		if out[id] == nil {
			out[id] = &connectorActivity{}
		}
		return out[id]
	}
	for _, tok := range tokens {
		if !slices.Contains(tok.Scopes, "events:write") || tok.LastUsedAt == nil {
			continue
		}
		if a := of(tok.IntegrationID); a.LastUsedAt == nil || tok.LastUsedAt.After(*a.LastUsedAt) {
			a.LastUsedAt = tok.LastUsedAt
		}
	}
	if len(groups) == 0 {
		return out, nil
	}
	var rows []struct {
		ID    uuid.UUID `json:"integration_id"`
		Count int       `json:"count"`
		Last  time.Time `json:"last"`
	}
	err := db.Alert.Query().
		Where(alert.GroupIDIn(groups...), alert.TsGT(now.Add(-connectorWindow)), alert.IntegrationIDNotNil()).
		GroupBy(alert.FieldIntegrationID).
		Aggregate(ent.Count(), func(s *sql.Selector) string {
			return sql.As("MAX(COALESCE("+s.C(alert.FieldLastTs)+", "+s.C(alert.FieldTs)+"))", "last")
		}).
		Scan(ctx, &rows)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		a := of(r.ID)
		a.Alerts24h, a.LastAlertAt = r.Count, &r.Last
	}
	return out, nil
}
