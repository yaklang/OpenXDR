package api

import (
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"openxdr/server/ent"
	"openxdr/server/ent/containment"
	"openxdr/server/ent/incident"
	"openxdr/server/ent/ipinfo"
	"openxdr/server/internal/auth"
	"openxdr/server/internal/connector"
	engine "openxdr/server/internal/containment"
	iapi "openxdr/server/internal/integration"
)

type addressEvidence struct {
	GroupID    *uuid.UUID `json:"groupId"`
	Source     string     `json:"source"`
	Rule       string     `json:"rule"`
	RuleName   string     `json:"ruleName,omitempty"`
	Site       string     `json:"site,omitempty"`
	Method     string     `json:"method,omitempty"`
	Path       string     `json:"path,omitempty"`
	Count      int        `json:"count"`
	Hits       int        `json:"hits,omitempty"`
	LastAt     time.Time  `json:"lastAt"`
	HTTPStatus string     `json:"httpStatus,omitempty"`
	IncidentID *uuid.UUID `json:"incidentId,omitempty"`
}
type addressDecision struct {
	ID         uuid.UUID  `json:"id"`
	GroupID    *uuid.UUID `json:"groupId"`
	CreatedAt  time.Time  `json:"createdAt"`
	Point      string     `json:"point"`
	State      string     `json:"state"`
	Reason     string     `json:"reason,omitempty"`
	Approver   string     `json:"approver,omitempty"`
	Verify     string     `json:"verify,omitempty"`
	VerifiedAt *time.Time `json:"verifiedAt,omitempty"`
	ExpiresAt  *time.Time `json:"expiresAt,omitempty"`
	EndedAt    *time.Time `json:"endedAt,omitempty"`
	Liftable   bool       `json:"liftable"`
}
type addressDetails struct {
	Address    string            `json:"address"`
	Org        string            `json:"org"`
	Country    string            `json:"country"`
	Owners     []string          `json:"owners"`
	Logins     int               `json:"logins7d"`
	OtherCount int               `json:"otherCount"`
	Total      int               `json:"total"`
	History    []addressDecision `json:"history"`
	Evidence   []addressEvidence `json:"evidence"`
}

func containmentAddress(db *ent.Client, e *engine.Engine) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-ID", uuid.NewString())
		s, ok := requireScope(w, r, db, "viewer")
		if !ok {
			return
		}
		ip, err := netip.ParseAddr(r.PathValue("ip"))
		if err != nil || ip.Zone() != "" {
			iapi.Error(w, 400, "invalid_argument", "来源地址无效")
			return
		}
		data, err := readAddress(r, db, e, s, ip.Unmap())
		if err != nil {
			iapi.Error(w, 503, "unavailable", "暂时无法查询地址")
			return
		}
		iapi.JSON(w, 200, data)
	}
}

func readAddress(r *http.Request, db *ent.Client, e *engine.Engine, s scope, ip netip.Addr) (addressDetails, error) {
	ctx := r.Context()
	out := addressDetails{Address: ip.String(), History: []addressDecision{}, Owners: []string{}}
	addresses := out.Address
	if ip.Is4() {
		addresses += ",::ffff:" + out.Address
	}
	q := db.Containment.Query().Where(containment.TargetIn(strings.Split(addresses, ",")...), containment.KindIn("block_network", engine.KindBlockAddress))
	all, err := q.Clone().Count(ctx)
	if err != nil {
		return out, err
	}
	// 资产调组后，同时检查当前资产与处置时的组。组外只统计数量。
	if !s.all {
		q.Where(containment.AssetIDIn(s.assets...), containment.GroupIDIn(s.groups...))
	}
	out.Total, err = q.Clone().Count(ctx)
	if err != nil {
		return out, err
	}
	out.OtherCount = max(0, all-out.Total)
	records, err := q.Order(ent.Desc(containment.FieldCreatedAt), ent.Desc(containment.FieldID)).Limit(100).All(ctx)
	if err != nil {
		return out, err
	}
	rows, err := containmentRows(r, db, e, s, records)
	if err != nil {
		return out, err
	}
	analyst, err := scopeOf(ctx, db, "analyst")
	if err != nil {
		return out, err
	}
	for i, c := range records {
		row := rows[i]
		x := addressDecision{ID: c.ID, GroupID: c.GroupID, CreatedAt: c.CreatedAt.UTC(), Point: row.AssetHostname, State: row.State, ExpiresAt: c.ExpiresAt, EndedAt: c.EndedAt,
			Liftable: row.Liftable && analyst.has(c.AssetID) && auth.Allowed(auth.From(ctx).Role, "analyst")}
		if row.Executor != nil && row.Executor.Label != "" {
			x.Point = row.Executor.Label
		}
		if c.State != containment.StateProposed {
			x.Approver = engine.BlockApprover(c.DecidedBy)
		}
		x.Reason = row.Reason
		if c.Verify != nil {
			x.Verify = string(*c.Verify)
			x.VerifiedAt = c.VerifiedAt
		}
		out.History = append(out.History, x)
	}
	info, err := db.IPInfo.Query().Where(ipinfo.IPEQ(out.Address)).Only(ctx)
	if err != nil && !ent.IsNotFound(err) {
		return out, err
	}
	if info != nil {
		out.Org = cmp.Or(info.IpdbOrg, info.AsOwner)
		out.Country = cmp.Or(info.IpdbCountry, info.Country)
	}
	owners, err := engine.LoadAddressOwners(ctx, db)
	if err != nil {
		return out, err
	}
	for _, f := range owners {
		if !s.all && f.GroupID != nil && !slices.Contains(s.groups, *f.GroupID) {
			continue
		}
		if label := (engine.AddressOwners{f}).Of(f.GroupID, out.Address); label != "" {
			out.Owners = append(out.Owners, label)
		}
	}
	groups := make([]string, len(s.groups))
	for i, g := range s.groups {
		groups[i] = g.String()
	}
	ids := strings.Join(groups, ",")
	loginRows, err := db.QueryContext(ctx, `SELECT count(*) FROM auth_events a JOIN assets h ON h.id=a.asset_id
 WHERE a.success AND a.src_ip=ANY(string_to_array($1,',')) AND a.ts>=now()-interval '7 days'
 AND h.retired_at IS NULL AND ($2 OR h.group_id=ANY(string_to_array($3,',')::uuid[]))`, addresses, s.all, ids)
	if err != nil {
		return out, err
	}
	defer loginRows.Close()
	if loginRows.Next() {
		if err = loginRows.Scan(&out.Logins); err != nil {
			return out, err
		}
	}
	if err = loginRows.Err(); err != nil {
		return out, err
	}
	loginRows.Close()
	out.Evidence, err = addressAlerts(ctx, db, s, ids, addresses)
	return out, err
}

// 限定最近七天的可见告警，再按编号查事件。只展示该来源的结构化字段。
// OFFSET 0 阻止拉平子查询，避免反过来按来源地址扫描整周事件。
func addressAlerts(ctx context.Context, db *ent.Client, s scope, groups, addresses string) ([]addressEvidence, error) {
	rows, err := db.QueryContext(ctx, `WITH visible AS MATERIALIZED (
 SELECT a.event_id,a.incident_id,a.integration_id,a.rule_id,a.count,coalesce(a.last_ts,a.ts) AS last_at,
 CASE WHEN a.asset_id IS NULL THEN a.group_id ELSE h.group_id END AS gid
 FROM alerts a LEFT JOIN assets h ON h.id=a.asset_id WHERE a.ts>=now()-interval '7 days' AND a.event_id IS NOT NULL
 AND ($2 OR (CASE WHEN a.asset_id IS NULL THEN a.group_id ELSE h.group_id END=ANY(string_to_array($3,',')::uuid[])
 AND (a.group_id IS NULL OR a.group_id=ANY(string_to_array($3,',')::uuid[]))))
)
SELECT a.gid,a.incident_id,coalesce(l.name,e.source),a.rule_id,
 coalesce(e.raw#>>'{evidences,0,http_request,url,hostname}',e.raw#>>'{dst_endpoint,hostname}',''),
 CASE WHEN a.integration_id IS NULL THEN 1 ELSE a.count END,
 a.last_at,
 coalesce(e.raw#>>'{evidences,0,http_response,code}',e.raw#>>'{http_response,code}',''),
 e.raw
 FROM visible a JOIN LATERAL (
   SELECT e.source,e.raw FROM events e WHERE e.id=a.event_id AND e.ts>=now()-interval '8 days' AND e.ts<now()+interval '1 day'
   OFFSET 0
 ) e ON true
 LEFT JOIN product_links l ON l.alert_integration_id=a.integration_id AND l.group_id=a.gid
 WHERE `+connector.SourceSQL+`=ANY(string_to_array($1,','))
 AND (a.integration_id IS NULL OR (e.raw#>>'{metadata,observer}'=a.integration_id::text AND e.raw#>>'{metadata,group_id}'=a.gid::text))
 ORDER BY a.last_at DESC LIMIT 100`, addresses, s.all, groups)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []addressEvidence{}
	var ids []uuid.UUID
	for rows.Next() {
		var a addressEvidence
		var raw json.RawMessage
		if err = rows.Scan(&a.GroupID, &a.IncidentID, &a.Source, &a.Rule, &a.Site, &a.Count, &a.LastAt, &a.HTTPStatus, &raw); err != nil {
			return nil, err
		}
		a.RuleName = connector.AnalyticName(raw)
		a.Hits = connector.HitCount(raw)
		if reqs := connector.HTTPRequests(raw); len(reqs) > 0 {
			if m, p, ok := strings.Cut(reqs[0], " "); ok {
				a.Method, a.Path = m, p
			} else {
				a.Path = reqs[0]
			}
		}
		if a.IncidentID != nil {
			ids = append(ids, *a.IncidentID)
		}
		a.LastAt = a.LastAt.UTC()
		result = append(result, a)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if !s.all && len(ids) > 0 {
		allowed, err := db.Incident.Query().Where(incident.IDIn(ids...)).Where(s.incident()...).IDs(ctx)
		if err != nil {
			return nil, err
		}
		for i, a := range result {
			if a.IncidentID != nil && !slices.Contains(allowed, *a.IncidentID) {
				result[i].IncidentID = nil
			}
		}
	}
	return result, nil
}
