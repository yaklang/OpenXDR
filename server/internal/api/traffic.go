package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"

	"github.com/google/uuid"
	"openxdr/server/ent"
	"openxdr/server/ent/alert"
	"openxdr/server/ent/asset"
	"openxdr/server/internal/audit"
	redacttext "openxdr/server/internal/redact"
	"openxdr/server/internal/traffic"
)

func (t *Traffic) mark(ctx context.Context, id uuid.UUID, alerts []*ent.Alert, rows []alertRow) error {
	if !t.enabled() {
		return nil
	}
	var src *ent.TrafficSource
	for i, a := range alerts {
		if _, reason := traffic.Resolve(id, a); reason != "" {
			continue
		}
		if src == nil {
			var err error
			src, _, err = t.Source(ctx, id, *a.GroupID)
			if err != nil || src == nil {
				return err
			}
		}
		rows[i].Traffic = src.GroupID == *a.GroupID
	}
	return nil
}

func trafficFilters(raw string) (traffic.Filters, bool) {
	values, err := url.ParseQuery(raw)
	for k, v := range values {
		if len(v) != 1 || (k != "view" && k != "peer" && k != "protocol" && k != "communityId") {
			return traffic.Filters{}, false
		}
	}
	f := traffic.Filters{View: values.Get("view"), Peer: values.Get("peer"), Protocol: values.Get("protocol"), CommunityID: values.Get("communityId")}
	return f, err == nil && f.Valid()
}

func (t *Traffic) query(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ctx := r.Context()
	id, err := uuid.Parse(r.PathValue("id"))
	aid, err2 := uuid.Parse(r.PathValue("alertId"))
	if err != nil || err2 != nil {
		http.NotFound(w, r)
		return
	}
	filters, valid := trafficFilters(r.URL.RawQuery)
	s, ok := requireScope(w, r, t.DB, "analyst")
	if !ok {
		return
	}
	a, err := t.DB.Alert.Query().Where(alert.IDEQ(aid), alert.IncidentIDEQ(id), alert.HasIncidentWith(s.incident()...)).
		WithEvent().WithAsset(func(q *ent.AssetQuery) { q.Select(asset.FieldID, asset.FieldGroupID) }).Only(ctx)
	if ent.IsNotFound(err) {
		http.NotFound(w, r)
		return
	}
	if integrationFailure(w, err) {
		return
	}
	detail := map[string]any{"alertId": aid}
	if valid {
		detail["view"] = filters.View
		detail["peer"] = filters.Peer
		detail["protocol"] = filters.Protocol
		detail["communityId"] = redacttext.String(filters.CommunityID)
	} else {
		detail["invalidArgument"] = true
	}
	data, _ := json.Marshal(detail)
	if integrationFailure(w, audit.Checked(ctx, t.DB.AuditLog.Create(), audit.Actor(ctx), audit.RemoteAddr(r), "traffic_query", id.String(), string(data))) {
		return
	}
	if !valid {
		http.Error(w, "流量查询参数无效", 400)
		return
	}
	unavailable := func(reason string) { writeJSON(w, map[string]string{"status": "unavailable", "reason": reason}) }
	if !t.enabled() {
		unavailable("disabled")
		return
	}
	win, reason := traffic.Resolve(id, a)
	if reason != "" {
		unavailable(reason)
		return
	}
	src, reason, err := t.Source(ctx, id, *a.GroupID)
	if integrationFailure(w, err) {
		return
	}
	if reason != "" {
		unavailable(reason)
		return
	}
	answer, reason := t.Lookup(ctx, src, traffic.Query{Window: win, Filters: filters, Limit: 50})
	if reason == "invalid_argument" {
		http.Error(w, "流量查询参数无效", 400)
		return
	}
	if reason != "" {
		unavailable(reason)
		return
	}
	writeJSON(w, map[string]any{"status": "ok", "source": src.Name, "address": win.Address, "from": win.From, "to": win.To, "clipped": win.Clipped, "truncated": answer.Truncated, filters.View: answer.Items})
}
