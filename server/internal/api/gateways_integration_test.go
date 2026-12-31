//go:build integration

package api

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	entauditlog "openxdr/server/ent/auditlog"
	"openxdr/server/internal/auth"
	"openxdr/server/internal/containment"
	"openxdr/server/internal/response"
	"openxdr/server/internal/testdb"
)

// 网关封锁点只有全局管理员能配；主机绑着时不能换组，手上有封锁时不能删；处置列表带上封锁点状态
func TestGatewayConsole(t *testing.T) {
	ctx, db := testdb.New(t)
	admin := db.User.Create().SetUsername("admin").SetPasswordHash("x").SetRole("admin").SaveX(ctx)
	groupAdmin := db.User.Create().SetUsername("ga").SetPasswordHash("x").SetRole("viewer").SaveX(ctx)
	g, g2 := db.Group.Create().SetName("edge").SaveX(ctx), db.Group.Create().SetName("other").SaveX(ctx)
	db.GroupMember.Create().SetGroupID(g.ID).SetUserID(groupAdmin.ID).SetRole("admin").SaveX(ctx)
	host := db.Asset.Create().SetHostname("gw").SetAgentID(uuid.New()).SetGroupID(g.ID).SaveX(ctx)
	source := func(scope string, group uuid.UUID) *ent.Integration {
		i := db.Integration.Create().SetName(uuid.NewString()).SetPurpose("探针").SetOwnerID(admin.ID).SetScopes([]string{scope}).SaveX(ctx)
		db.IntegrationGroup.Create().SetIntegrationID(i.ID).SetGroupID(group).ExecX(ctx)
		return i
	}
	probe, foreign := source("events:write", g.ID), source("events:write", g2.ID)

	_, key, _ := ed25519.GenerateKey(nil)
	hub := response.NewHub(db, true)
	hub.Signer = key
	store := &containment.Store{DB: db}
	engine := &containment.Engine{DB: db, Hub: hub, Config: store, TTL: func() time.Duration { return time.Hour }, MaxPerHour: func() int { return 10 }}
	mux := http.NewServeMux()
	mux.Handle("/api/gateways", Gateways(db, engine))
	mux.Handle("/api/gateways/", Gateways(db, engine))
	mux.Handle("/api/containments", Containments(db, hub, engine, store))
	mux.HandleFunc("PUT /api/groups/{id}/assets/{assetId}", groupAsset(db))
	mux.HandleFunc("DELETE /api/groups/{id}", deleteGroup(db, nil))
	call := func(u *ent.User, method, path string, body any, code int, out any) string {
		t.Helper()
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest(method, path, strings.NewReader(string(raw)))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r.WithContext(auth.WithUser(r.Context(), u)))
		if w.Code != code {
			t.Fatalf("%s %s 应为 %d，实际 %d %s", method, path, code, w.Code, w.Body.String())
		}
		if out != nil {
			if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
				t.Fatal(err)
			}
		}
		return w.Body.String()
	}

	body := map[string]any{"assetId": host.ID, "label": "入口\n", "alertIntegrationIds": []uuid.UUID{probe.ID}, "enabled": true, "aiApprove": true}
	call(groupAdmin, "GET", "/api/gateways", nil, 403, nil)
	call(groupAdmin, "POST", "/api/gateways", body, 403, nil)
	with := func(k string, v any) map[string]any {
		out := map[string]any{}
		for key, value := range body {
			out[key] = value
		}
		out[k] = v
		return out
	}
	call(admin, "POST", "/api/gateways", with("label", " "), 400, nil)
	call(admin, "POST", "/api/gateways", with("assetId", uuid.New()), 400, nil)
	call(admin, "POST", "/api/gateways", with("alertIntegrationIds", []uuid.UUID{foreign.ID}), 400, nil)
	var row gatewayRow
	call(admin, "POST", "/api/gateways", body, 200, &row)
	if row.Label != "入口" || row.GroupID != g.ID || row.AssetHostname != "gw" || !row.AIApprove || row.Online || row.Unavailable != "offline" || len(row.AlertIntegrationIDs) != 1 {
		t.Fatalf("封锁点不对：%+v", row)
	}
	call(admin, "POST", "/api/gateways", body, 409, nil)
	path := "/api/gateways/" + row.ID.String()
	call(admin, "PUT", path, with("enabled", false), 200, &row)
	if row.Enabled || row.Unavailable != "disabled" || row.TrustForwarded {
		t.Fatalf("停用后不对：%+v", row)
	}
	call(admin, "PUT", path, map[string]any{"assetId": host.ID, "label": "入口", "alertIntegrationIds": []uuid.UUID{probe.ID}, "trustForwarded": true}, 200, &row)
	if !row.TrustForwarded {
		t.Fatal("应存下信任转发头")
	}

	if got := call(admin, "PUT", "/api/groups/"+g2.ID.String()+"/assets/"+host.ID.String(), nil, 409, nil); !strings.Contains(got, "网关封锁点") {
		t.Fatalf("应提示先删封锁点：%s", got)
	}
	call(admin, "DELETE", "/api/groups/"+g.ID.String(), nil, 409, nil)

	c := db.Containment.Create().SetAlertID(uuid.New()).SetKey("gw:203.0.113.7").SetGroupID(g.ID).SetAssetID(host.ID).SetKind("block_network").SetTarget("203.0.113.7").SetRole("edge").
		SetSignal("ai:review").SetReason("扫描").SetState("active").SetBlockHours(4).SetExpiresAt(time.Now().Add(time.Hour)).SaveX(ctx)
	var list struct{ Items []containmentRow }
	call(groupAdmin, "GET", "/api/containments", nil, 200, &list)
	if len(list.Items) != 1 || list.Items[0].BlockHours != 4 || list.Items[0].Executor == nil || list.Items[0].Executor.Label != "入口" ||
		list.Items[0].Executor.Enabled || list.Items[0].Executor.Online || list.Items[0].Executor.Unavailable != "disabled" {
		t.Fatalf("处置行不对：%+v", list.Items)
	}
	call(admin, "DELETE", path, nil, 409, nil)
	db.Containment.UpdateOne(c).SetState("lifted").ExecX(ctx)
	call(admin, "DELETE", path, nil, 204, nil)
	call(admin, "DELETE", path, nil, 404, nil)
	for action, want := range map[string]int{"gateway_saved": 3, "gateway_deleted": 1} {
		if n := db.AuditLog.Query().Where(entauditlog.ActionEQ(action)).CountX(ctx); n != want {
			t.Fatalf("%s 应记 %d 条审计，实际 %d", action, want, n)
		}
	}
}
