package api

import (
	"context"
	"net/http"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/linkcode"
	"openxdr/server/ent/trafficsource"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/containment"
	iapi "openxdr/server/internal/integration"
	"openxdr/server/internal/traffic"
)

type linkCapability struct {
	Name              string     `json:"name"`
	Status            string     `json:"status"`
	LastAt            *time.Time `json:"lastAt,omitempty"`
	Count24h          int64      `json:"count24h"`
	ExpiresAt         *time.Time `json:"expiresAt,omitempty"`
	ActivityStatus    string     `json:"activityStatus,omitempty"`
	ActivityCheckedAt *time.Time `json:"activityCheckedAt,omitempty"`
	ActivityError     string     `json:"activityError,omitempty"`
}
type linkSummary struct {
	ID                 uuid.UUID        `json:"id"`
	Product            string           `json:"product"`
	Name               string           `json:"name"`
	GroupID            uuid.UUID        `json:"groupId"`
	GroupName          string           `json:"groupName"`
	AlertIntegrationID *uuid.UUID       `json:"alertIntegrationId,omitempty"`
	ExecutorID         *uuid.UUID       `json:"executorId,omitempty"`
	TrafficSourceID    *uuid.UUID       `json:"trafficSourceId,omitempty"`
	AIApprove          bool             `json:"aiApprove"`
	Capabilities       []linkCapability `json:"capabilities"`
}

// 只查对接的授权和分钟桶。连接器上报按接收条数，执行按任务数，回查按成功次数，情报只看最近一次。
// 同一权限有多枚令牌时显示最近到期的一枚，已过期的令牌不会掩盖有效的。
const linkSummarySQL = `SELECT l.id,l.product,l.name,l.group_id,g.name,l.alert_integration_id,l.executor_id,l.traffic_source_id,
 coalesce(x.ai_approve,false),c.cap,CASE WHEN c.cap='actions' THEN x.last_seen_at ELSE stats.last_at END,coalesce(stats.total,0),tok.expiry,
 CASE WHEN c.cap='lookup' THEN
   CASE WHEN t.id IS NULL THEN 'error' WHEN NOT t.enabled THEN 'pending'
        WHEN NOT $2 THEN 'off' WHEN t.last_error_at IS NOT NULL AND (t.last_success_at IS NULL OR t.last_error_at>t.last_success_at) THEN 'error' ELSE 'idle' END
 WHEN i.id IS NULL OR NOT (i.scopes ? c.scope) OR NOT EXISTS(SELECT 1 FROM integration_groups ig WHERE ig.integration_id=i.id AND ig.group_id=l.group_id)
   OR EXISTS(SELECT 1 FROM integration_groups ig WHERE ig.integration_id=i.id AND ig.group_id<>l.group_id)
   OR (c.cap='actions' AND x.id IS NULL) THEN 'error'
 WHEN NOT i.enabled OR (c.cap='alerts' AND NOT $3) OR (c.cap='actions' AND (NOT $4 OR NOT x.enabled)) THEN 'off'
 WHEN tok.expiry IS NULL OR tok.expiry<=now() THEN 'error'
 WHEN c.cap='actions' AND (x.last_seen_at IS NULL OR x.last_seen_at<$5) THEN 'idle'
 WHEN c.cap='actions' THEN 'ok' ELSE 'idle' END,
 CASE WHEN c.cap='lookup' THEN coalesce(t.activity_status,'') ELSE '' END,
 CASE WHEN c.cap='lookup' THEN t.activity_checked_at ELSE NULL END,
 CASE WHEN c.cap='lookup' THEN coalesce(t.activity_error,'') ELSE '' END
FROM product_links l JOIN groups g ON g.id=l.group_id
LEFT JOIN executors x ON x.integration_id=l.executor_id AND x.group_id=l.group_id
LEFT JOIN traffic_sources t ON t.id=l.traffic_source_id AND t.group_id=l.group_id
CROSS JOIN LATERAL (VALUES ('alerts','events:write',l.alert_integration_id),('intel','intel:read',l.alert_integration_id),
 ('actions','actions:execute',l.executor_id),('lookup','',l.traffic_source_id)) c(cap,scope,source)
LEFT JOIN integrations i ON i.id=c.source AND c.cap<>'lookup'
LEFT JOIN LATERAL (SELECT coalesce(min(expires_at) FILTER(WHERE expires_at>now()),max(expires_at)) expiry
 FROM integration_tokens WHERE integration_id=i.id AND NOT revoked AND scopes ? c.scope) tok ON true
LEFT JOIN LATERAL (SELECT max(last_at) last_at,sum(total) FILTER(WHERE last_at>now()-interval '24 hours') total
 FROM link_activities WHERE source_id=c.source AND capability=c.cap) stats ON true
WHERE ($1::uuid IS NULL OR l.id=$1) AND c.source IS NOT NULL
 AND (c.cap<>'intel' OR (l.product='ndr' AND i.scopes ? c.scope))
 AND (c.cap<>'alerts' OR l.product='waf' OR i.scopes ? 'events:write' OR NOT (i.scopes ? 'intel:read') OR i.id IS NULL)
ORDER BY l.id,c.cap`

func (l *Links) summaries(ctx context.Context, id *uuid.UUID) ([]linkSummary, error) {
	rows, err := l.Traffic.DB.QueryContext(ctx, linkSummarySQL, id, l.Traffic.enabled(), l.ConnectorEnabled != nil && l.ConnectorEnabled(), l.Engine != nil && l.Engine.ExecutorsEnabled, time.Now().Add(-containment.ExecutorOnlineWindow))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []linkSummary{}
	for rows.Next() {
		var x linkSummary
		var c linkCapability
		if err = rows.Scan(&x.ID, &x.Product, &x.Name, &x.GroupID, &x.GroupName, &x.AlertIntegrationID, &x.ExecutorID, &x.TrafficSourceID, &x.AIApprove, &c.Name, &c.LastAt, &c.Count24h, &c.ExpiresAt, &c.Status, &c.ActivityStatus, &c.ActivityCheckedAt, &c.ActivityError); err != nil {
			return nil, err
		}
		if c.Status == "idle" && c.Name != "actions" && c.LastAt != nil && time.Since(*c.LastAt) < 24*time.Hour {
			c.Status = "ok"
		}
		for _, t := range []*time.Time{c.LastAt, c.ExpiresAt, c.ActivityCheckedAt} {
			if t != nil {
				*t = t.UTC()
			}
		}
		if len(out) == 0 || out[len(out)-1].ID != x.ID {
			out = append(out, x)
		}
		item := &out[len(out)-1]
		item.Capabilities = append(item.Capabilities, c)
	}
	return out, rows.Err()
}

func (l *Links) list(w http.ResponseWriter, r *http.Request) {
	items, err := l.summaries(r.Context(), nil)
	if integrationFailure(w, err) {
		return
	}
	pending, err := l.Traffic.DB.LinkCode.Query().Where(linkcode.UsedAtIsNil(), linkcode.RevokedAtIsNil(), linkcode.AttemptsLT(5), linkcode.ExpiresAtGT(time.Now())).Order(ent.Desc(linkcode.FieldExpiresAt)).All(r.Context())
	if integrationFailure(w, err) {
		return
	}
	codes := make([]map[string]any, 0, len(pending))
	for _, c := range pending {
		codes = append(codes, map[string]any{"id": c.ID, "product": c.Product, "name": c.Name, "groupId": c.GroupID, "expiresAt": c.ExpiresAt.UTC(), "capabilities": c.Capabilities})
	}
	iapi.JSON(w, 200, map[string]any{"items": items, "codes": codes, "platformUrl": l.Origin(r.Context())})
}

// 上报、任务、情报均由产品主动连接，只检查授权和实收记录。回查必须先由管理员启用。
func (l *Links) check(w http.ResponseWriter, r *http.Request) {
	id, ok := integrationID(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	link, err := l.Traffic.DB.ProductLink.Get(ctx, id)
	if integrationFailure(w, err) {
		return
	}
	if integrationFailure(w, audit.Checked(ctx, l.Traffic.DB.AuditLog.Create(), audit.Actor(ctx), audit.RemoteAddr(r), "link_checked", id.String(), "")) {
		return
	}
	lookupFailed := false
	if link.TrafficSourceID != nil && l.Traffic.enabled() {
		src, err := l.Traffic.DB.TrafficSource.Query().Where(trafficsource.IDEQ(*link.TrafficSourceID), trafficsource.GroupIDEQ(link.GroupID), trafficsource.EnabledEQ(true)).Only(ctx)
		if err != nil && !ent.IsNotFound(err) {
			linkError(w, err)
			return
		}
		if src != nil {
			_, reason := l.Traffic.Lookup(ctx, src, trafficTestQuery())
			if reason != "" {
				lookupFailed = true
			} else {
				l.Traffic.Lookup(ctx, src, trafficActivityTestQuery())
			}
		}
	}
	items, err := l.summaries(ctx, &id)
	if integrationFailure(w, err) {
		return
	}
	if len(items) != 1 {
		linkError(w, errLinkConflict)
		return
	}
	if lookupFailed {
		for i, c := range items[0].Capabilities {
			if c.Name == "lookup" {
				items[0].Capabilities[i].Status = "error"
			}
		}
	}
	iapi.JSON(w, 200, items[0])
}

func trafficTestQuery() traffic.Query {
	now := time.Now().UTC()
	return traffic.Query{Window: traffic.Window{Address: "192.0.2.1", From: now.Add(-time.Minute), To: now}, Filters: traffic.Filters{View: "sessions"}, Limit: 1}
}

func trafficActivityTestQuery() traffic.Query {
	now := time.Now().UTC()
	return traffic.Query{Window: traffic.Window{Address: "192.0.2.1", From: now.Add(-time.Minute), To: now}, Filters: traffic.Filters{View: "activity"}}
}
