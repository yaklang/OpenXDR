package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"unicode/utf8"

	"entgo.io/ent/dialect/sql"
	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/group"
	"openxdr/server/ent/trafficsource"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/auth"
	"openxdr/server/internal/hostimport"
	integrationapi "openxdr/server/internal/integration"
	"openxdr/server/internal/runparam"
	"openxdr/server/internal/traffic"
)

type Traffic struct{ traffic.Investigator }

func (t *Traffic) enabled() bool { return t != nil && t.Enabled != nil && t.Enabled() }

const trafficSources = "/api/system-integrations/traffic-sources"

// NewTraffic 人工查询与研判引擎共用这一个：并发额度与熔断按节点、按源合计
func NewTraffic(db *ent.Client, vault *hostimport.Vault, allow *integrationapi.OutboundAllow, params *runparam.Store) *Traffic {
	return &Traffic{traffic.Investigator{Client: &traffic.Client{DB: db, Vault: vault, Allow: allow}, Enabled: func() bool { return params.Bool("TRAFFIC_LOOKUP_ENABLED") }}}
}

func MapTraffic(routes *http.ServeMux, t *Traffic) *Traffic {
	admin := http.NewServeMux()
	admin.HandleFunc("GET "+trafficSources, t.list)
	admin.HandleFunc("POST "+trafficSources, t.save)
	admin.HandleFunc("PUT "+trafficSources+"/{id}", t.save)
	admin.HandleFunc("DELETE "+trafficSources+"/{id}", t.remove)
	admin.HandleFunc("POST "+trafficSources+"/{id}/test", t.test)
	guard := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-ID", uuid.NewString())
		w.Header().Set("Cache-Control", "no-store")
		if u := auth.From(r.Context()); u == nil || u.Role != "admin" {
			integrationapi.Error(w, 403, "forbidden", "仅全局管理员可管理流量源")
			return
		}
		admin.ServeHTTP(w, r)
	})
	routes.Handle(trafficSources, guard)
	routes.Handle(trafficSources+"/", guard)
	routes.HandleFunc("GET /api/incidents/{id}/alerts/{alertId}/traffic", t.query)
	return t
}

func trafficRow(s *ent.TrafficSource, name string) map[string]any {
	return map[string]any{"id": s.ID, "name": s.Name, "groupId": s.GroupID, "groupName": name, "url": s.URL,
		"tokenHint": s.TokenHint, "hasCa": s.Ca != "", "enabled": s.Enabled,
		"lastSuccessAt": s.LastSuccessAt, "lastErrorAt": s.LastErrorAt, "lastError": s.LastError,
		"activityStatus": s.ActivityStatus, "activityCheckedAt": s.ActivityCheckedAt, "activityError": s.ActivityError}
}

func (t *Traffic) list(w http.ResponseWriter, r *http.Request) {
	rows, err := t.DB.TrafficSource.Query().Order(ent.Desc(trafficsource.FieldCreatedAt)).All(r.Context())
	if integrationFailure(w, err) {
		return
	}
	groups, err := t.DB.Group.Query().Select(group.FieldID, group.FieldName).All(r.Context())
	if integrationFailure(w, err) {
		return
	}
	names := map[uuid.UUID]string{}
	for _, g := range groups {
		names[g.ID] = g.Name
	}
	items := make([]map[string]any, 0, len(rows))
	for _, s := range rows {
		items = append(items, trafficRow(s, names[s.GroupID]))
	}
	integrationapi.JSON(w, 200, map[string]any{"vaultConfigured": t.Vault != nil, "lookupEnabled": t.enabled(), "items": items})
}

func (t *Traffic) save(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name    string     `json:"name"`
		GroupID *uuid.UUID `json:"groupId"`
		URL     string     `json:"url"`
		Token   *string    `json:"token"`
		Ca      *string    `json:"ca"`
		Enabled *bool      `json:"enabled"`
	}
	if !integrationDecode(w, r, &body) {
		return
	}
	invalid := func(msg string) { integrationapi.Error(w, 400, "invalid_argument", msg) }
	body.Name = strings.TrimSpace(body.Name)
	body.URL = strings.TrimSpace(body.URL)
	if body.Name == "" || utf8.RuneCountInString(body.Name) > 100 || body.Enabled == nil {
		invalid("必须填写名称（最多 100 字符）和启用状态")
		return
	}
	if !validTrafficURL(body.URL) {
		invalid("请填写无凭据、查询参数和片段的 HTTPS 地址")
		return
	}
	if body.Ca != nil && !validTrafficCA(body.Ca) {
		invalid("CA 必须为 PEM 格式的证书")
		return
	}
	ctx := r.Context()
	tx, err := t.DB.Tx(ctx)
	if integrationFailure(w, err) {
		return
	}
	defer tx.Rollback()
	creating := r.Method == http.MethodPost
	var id, gid uuid.UUID
	var urlChanged bool
	if creating {
		if body.GroupID == nil || body.Token == nil {
			invalid("必须指定资产组和访问令牌")
			return
		}
		gid = *body.GroupID
		id, err = uuid.NewV7()
		if integrationFailure(w, err) {
			return
		}
	} else {
		var ok bool
		id, ok = integrationID(w, r)
		if !ok {
			return
		}
		cur, err := tx.TrafficSource.Query().Where(trafficsource.IDEQ(id)).Where(func(s *sql.Selector) { s.ForUpdate() }).Only(ctx)
		if integrationFailure(w, err) {
			return
		}
		if body.GroupID != nil && *body.GroupID != cur.GroupID {
			invalid("不可更换资产组")
			return
		}
		urlChanged = cur.URL != body.URL
		if urlChanged && body.Token == nil {
			invalid("修改地址时必须重新填写令牌")
			return
		}
		gid = cur.GroupID
	}
	groups := tx.Group.Query().Where(group.IDEQ(gid))
	if creating {
		groups.Where(func(s *sql.Selector) { s.ForUpdate() })
	}
	g, err := groups.Only(ctx)
	if integrationFailure(w, err) {
		return
	}
	var sealed []byte
	var hint string
	if body.Token != nil {
		token := strings.TrimSpace(*body.Token)
		if !validTrafficToken(token) {
			invalid("访问令牌格式无效")
			return
		}
		sealed, hint, err = sealTrafficToken(t.Vault, id, token)
		if err != nil {
			integrationapi.Error(w, 503, "vault_unavailable", "无法加密访问令牌，请检查 HOST_CREDENTIAL_KEY")
			return
		}

	}
	var saved *ent.TrafficSource
	status := 200
	if creating {
		status = 201
		saved, err = tx.TrafficSource.Create().SetID(id).SetGroupID(gid).
			SetName(body.Name).SetURL(body.URL).SetSecret(sealed).SetTokenHint(hint).
			SetNillableCa(body.Ca).SetEnabled(*body.Enabled).SetCreatedBy(audit.Actor(ctx)).Save(ctx)
	} else {
		upd := tx.TrafficSource.UpdateOneID(id).SetName(body.Name).SetURL(body.URL).SetNillableCa(body.Ca).SetEnabled(*body.Enabled)
		if sealed != nil {
			upd.SetSecret(sealed).SetTokenHint(hint)
		}
		if urlChanged || sealed != nil || body.Ca != nil {
			upd.SetActivityStatus("").ClearActivityCheckedAt().SetActivityError("")
		}
		saved, err = upd.Save(ctx)
	}
	if ent.IsConstraintError(err) {
		integrationapi.Error(w, 409, "conflict", "该组已有流量源")
		return
	}
	if integrationFailure(w, err) {
		return
	}
	detail, _ := json.Marshal(map[string]any{"name": saved.Name, "groupId": gid, "url": saved.URL, "enabled": saved.Enabled, "tokenChanged": sealed != nil, "caChanged": body.Ca != nil})
	if integrationFailure(w, audit.Checked(ctx, tx.AuditLog.Create(), audit.Actor(ctx), audit.RemoteAddr(r), "traffic_source_saved", id.String(), string(detail))) || integrationFailure(w, tx.Commit()) {
		return
	}
	integrationapi.JSON(w, status, trafficRow(saved, g.Name))
}

func (t *Traffic) remove(w http.ResponseWriter, r *http.Request) {
	id, ok := integrationID(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	tx, err := t.DB.Tx(ctx)
	if integrationFailure(w, err) {
		return
	}
	defer tx.Rollback()
	if integrationFailure(w, deleteTrafficSource(r, tx, id)) || integrationFailure(w, tx.Commit()) {
		return
	}
	w.WriteHeader(204)
}

func (t *Traffic) test(w http.ResponseWriter, r *http.Request) {
	id, ok := integrationID(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	src, err := t.DB.TrafficSource.Get(ctx, id)
	if integrationFailure(w, err) {
		return
	}
	if integrationFailure(w, audit.Checked(ctx, t.DB.AuditLog.Create(), audit.Actor(ctx), audit.RemoteAddr(r), "traffic_source_test", id.String(), "")) {
		return
	}
	_, reason := t.Lookup(ctx, src, trafficTestQuery())
	result := map[string]any{"ok": reason == ""}
	if reason != "" {
		result["error"] = reason
	} else {
		t.Lookup(ctx, src, trafficActivityTestQuery())
		if refreshed, err := t.DB.TrafficSource.Get(ctx, id); err == nil && refreshed.ActivityStatus != "" {
			result["activityStatus"] = refreshed.ActivityStatus
			if refreshed.ActivityError != "" {
				result["activityError"] = refreshed.ActivityError
			}
		}
	}
	integrationapi.JSON(w, 200, result)
}

func deleteGroupTrafficSource(r *http.Request, tx *ent.Tx, gid uuid.UUID) error {
	ctx := r.Context()
	id, err := tx.TrafficSource.Query().Where(trafficsource.GroupIDEQ(gid)).OnlyID(ctx)
	if ent.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return deleteTrafficSource(r, tx, id)
}

func deleteTrafficSource(r *http.Request, tx *ent.Tx, id uuid.UUID) error {
	ctx := r.Context()
	if err := tx.TrafficSource.DeleteOneID(id).Exec(ctx); err != nil {
		return err
	}
	return audit.Checked(ctx, tx.AuditLog.Create(), audit.Actor(ctx), audit.RemoteAddr(r), "traffic_source_deleted", id.String(), "")
}

func validTrafficURL(raw string) bool {
	u, err := integrationapi.ValidateTarget(raw)
	return err == nil && !u.ForceQuery && !strings.Contains(raw, "#")
}
func validTrafficCA(ca *string) bool {
	*ca = strings.TrimSpace(*ca)
	_, err := traffic.Roots(*ca)
	return err == nil
}
func validTrafficToken(token string) bool {
	return !(token == "" || len(token) > 1024 || strings.IndexFunc(token, func(r rune) bool { return r < 33 || r > 126 }) >= 0)
}
func sealTrafficToken(vault *hostimport.Vault, id uuid.UUID, token string) ([]byte, string, error) {
	sealed, err := vault.Seal(hostimport.Secret{Password: token}, traffic.Binding(id))
	hint := "••••"
	if len(token) >= 8 {
		hint += token[len(token)-4:]
	}
	return sealed, hint, err
}
