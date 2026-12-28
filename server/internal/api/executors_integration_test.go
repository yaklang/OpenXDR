//go:build integration

package api

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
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
	"openxdr/server/internal/hostimport"
	integrationapi "openxdr/server/internal/integration"
	"openxdr/server/internal/response"
	"openxdr/server/internal/testdb"
)

func TestExecutorConsole(t *testing.T) {
	ctx, db := testdb.New(t)
	user := func(name, role string) *ent.User {
		return db.User.Create().SetUsername(name).SetPasswordHash("x").SetRole(role).SaveX(ctx)
	}
	admin, groupAdmin, analyst := user("admin", "admin"), user("ga", "viewer"), user("ana", "viewer")
	g, g2 := db.Group.Create().SetName("shop").SaveX(ctx), db.Group.Create().SetName("other").SaveX(ctx)
	db.GroupMember.Create().SetGroupID(g.ID).SetUserID(groupAdmin.ID).SetRole("admin").SaveX(ctx)
	db.GroupMember.Create().SetGroupID(g.ID).SetUserID(analyst.ID).SetRole("analyst").SaveX(ctx)
	web := db.Asset.Create().SetHostname("web").SetGroupID(g.ID).SaveX(ctx)

	pub, key, _ := ed25519.GenerateKey(nil)
	hub := response.NewHub(db, true)
	hub.Signer = key
	store := &containment.Store{DB: db}
	engine := &containment.Engine{DB: db, Hub: hub, Config: store, ExecutorsEnabled: true,
		TTL: func() time.Duration { return time.Hour }, MaxPerHour: func() int { return 10 }}
	vault, err := hostimport.NewVault(base64.StdEncoding.EncodeToString([]byte(strings.Repeat("v", 32))))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/api/executors", Executors(db, hub, engine))
	mux.Handle("/api/executors/", Executors(db, hub, engine))
	mux.Handle("/api/containments", Containments(db, hub, engine, store))
	mux.Handle("/api/containments/", Containments(db, hub, engine, store))
	mux.HandleFunc("PUT /api/groups/{id}/assets/{assetId}", groupAsset(db))
	mux.HandleFunc("DELETE /api/groups/{id}/assets/{assetId}", ungroupAsset(db))
	mux.HandleFunc("DELETE /api/groups/{id}", deleteGroup(db, nil))
	mux.Handle("/", Integrations(db, vault, &integrationapi.OutboundAllow{DB: db}))
	call := func(u *ent.User, method, path string, body any, code int, out any) string {
		t.Helper()
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest(method, path, strings.NewReader(string(raw)))
		r = r.WithContext(auth.WithUser(r.Context(), u))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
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

	// 集成：恰好一组，不与写权限同集成
	in := integrationInput{Name: "waf", Purpose: "WAF", OwnerID: admin.ID, Enabled: true, Scopes: []string{"actions:execute", "alerts:write"}, GroupIDs: []uuid.UUID{g.ID}}
	call(admin, "POST", "/api/system-integrations", in, 400, nil)
	in.Scopes = []string{"actions:execute", "incidents:resolve"}
	call(admin, "POST", "/api/system-integrations", in, 400, nil)
	in.Scopes, in.GroupIDs = []string{"actions:execute"}, []uuid.UUID{g.ID, g2.ID}
	call(admin, "POST", "/api/system-integrations", in, 400, nil)
	in.GroupIDs = in.GroupIDs[:1]
	var row integrationRow
	call(admin, "POST", "/api/system-integrations", in, 201, &row)

	path := "/api/executors/" + row.ID.String()
	call(groupAdmin, "GET", "/api/executors", nil, 403, nil)
	call(groupAdmin, "PUT", path, map[string]any{}, 403, nil)
	call(admin, "PUT", path, map[string]any{"assetId": web.ID, "label": " ", "enabled": true}, 400, nil)
	call(admin, "PUT", path, map[string]any{"assetId": uuid.New(), "label": "shop", "enabled": true}, 400, nil)
	call(admin, "PUT", path, map[string]any{"assetId": web.ID, "alertIntegrationId": row.ID, "label": "shop", "enabled": true}, 400, nil)
	var x executorRow
	call(admin, "PUT", path, map[string]any{"assetId": web.ID, "label": "sh\u202eop\n", "enabled": true}, 200, &x)
	if x.Label != "shop" || x.Online || x.AssetHostname != "web" || x.GroupID != g.ID {
		t.Fatalf("执行器不对：%+v", x)
	}
	var list struct {
		Enabled   bool
		PublicKey string
		Items     []executorRow
	}
	call(admin, "GET", "/api/executors", nil, 200, &list)
	if !list.Enabled || list.PublicKey != base64.StdEncoding.EncodeToString(pub) || len(list.Items) != 1 {
		t.Fatalf("列表不对：%+v", list)
	}
	in.GroupIDs = []uuid.UUID{g2.ID}
	call(admin, "PUT", "/api/system-integrations/"+row.ID.String(), in, 409, nil)
	in.Scopes, in.GroupIDs = []string{"assets:read"}, []uuid.UUID{g.ID}
	call(admin, "PUT", "/api/system-integrations/"+row.ID.String(), in, 409, nil)

	// 绑着执行器的主机不能换组、移出，组也不能删；重复归入本组、动别的主机不受影响
	hostIn := func(g *ent.Group, a *ent.Asset) string {
		return "/api/groups/" + g.ID.String() + "/assets/" + a.ID.String()
	}
	idle := db.Asset.Create().SetHostname("idle").SetGroupID(g.ID).SaveX(ctx)
	for _, req := range [][2]string{{"PUT", hostIn(g2, web)}, {"DELETE", hostIn(g, web)}, {"DELETE", "/api/groups/" + g.ID.String()}} {
		if body := call(admin, req[0], req[1], nil, 409, nil); !strings.Contains(body, "删除执行器") {
			t.Fatalf("应提示先删执行器：%s", body)
		}
	}
	if got := db.Asset.GetX(ctx, web.ID); got.GroupID == nil || *got.GroupID != g.ID || db.IntegrationGroup.Query().CountX(ctx) != 1 {
		t.Fatal("拒绝后不应留下改动")
	}
	call(admin, "PUT", hostIn(g, web), nil, 204, nil)
	call(admin, "PUT", hostIn(g2, idle), nil, 204, nil)
	call(admin, "DELETE", hostIn(g2, idle), nil, 204, nil)
	if n := db.AuditLog.Query().Where(entauditlog.ActionEQ("executor_saved")).CountX(ctx); n != 1 {
		t.Fatalf("应记一条审计：%d", n)
	}

	// 事件页：候选、提出、批准
	inc := db.Incident.Create().SetGraph(json.RawMessage(`{}`)).SaveX(ctx)
	ev := db.Event.Create().SetTs(time.Now()).SetClassUID(4002).SetSource("agent").SetAssetID(web.ID).
		SetRaw(json.RawMessage(`{"connection_info":{"direction":"inbound"},"src_endpoint":{"ip":"203.0.113.7"}}`)).SaveX(ctx)
	db.Alert.Create().SetTs(ev.Ts).SetRuleID("waf:sqli").SetSeverity(4).SetIncidentID(inc.ID).SetEventID(ev.ID).SetAssetID(web.ID).SaveX(ctx)
	options := "/api/containments/block-options?incidentId=" + inc.ID.String()
	call(analyst, "GET", options, nil, 403, nil)
	var opts struct {
		Executors []struct {
			ID         uuid.UUID
			Online     bool
			Candidates []struct{ Address string }
		}
		Hours        []int
		DefaultHours int
	}
	call(groupAdmin, "GET", options, nil, 200, &opts)
	if len(opts.Executors) != 1 || opts.Executors[0].ID != x.ID || len(opts.Executors[0].Candidates) != 1 || opts.Executors[0].Candidates[0].Address != "203.0.113.7" || opts.DefaultHours != 4 {
		t.Fatalf("候选不对：%+v", opts)
	}
	block := map[string]any{"incidentId": inc.ID, "executorId": x.ID, "address": "203.0.113.7", "hours": 12}
	call(analyst, "POST", "/api/containments/block", block, 403, nil)
	db.Fact.Create().SetKind("owner").SetSubject("owner:ip:203.0.113.7").SetGroupID(g.ID).SetContent("合作方").SetCreatedBy("admin").ExecX(ctx)
	var c containmentRow
	call(groupAdmin, "POST", "/api/containments/block", block, 200, &c)
	if c.State != "proposed" || c.BlockHours != 12 || c.Executor == nil || c.Executor.Online || !c.Executor.Enabled || c.Executor.Unavailable != "offline" || !strings.Contains(c.AddressOwner, "合作方") {
		t.Fatalf("提出的处置不对：%+v", c)
	}
	call(groupAdmin, "POST", "/api/containments/block", block, 409, nil)
	block["address"] = "203.0.113.99"
	call(groupAdmin, "POST", "/api/containments/block", block, 409, nil)

	approve := fmt.Sprintf("/api/containments/%s/approve", c.ID)
	call(analyst, "POST", approve, nil, 403, nil)
	if body := call(groupAdmin, "POST", approve, nil, 409, nil); !strings.Contains(body, "离线") {
		t.Fatalf("应说明离线：%s", body)
	}
	// 停用优先于离线，两样分开给
	var rows struct{ Items []containmentRow }
	db.Executor.UpdateOneID(x.ID).SetEnabled(false).ExecX(ctx)
	call(groupAdmin, "GET", "/api/containments", nil, 200, &rows)
	if e := rows.Items[0].Executor; e.Unavailable != "disabled" || e.Enabled || e.Online || rows.Items[0].AddressOwner == "" {
		t.Fatalf("应报停用：%+v", e)
	}
	db.Executor.UpdateOneID(x.ID).SetEnabled(true).ExecX(ctx)
	db.Executor.UpdateOneID(x.ID).SetLastSeenAt(time.Now()).ExecX(ctx)
	// 命中保护被跳过：不记成已批准
	guard := db.Fact.Create().SetKind("channel").SetSubject("203.0.113.7").SetGroupID(g.ID).SetContent("办公出口").SetCreatedBy("admin").SaveX(ctx)
	var skipped containmentRow
	call(groupAdmin, "POST", approve, nil, 200, &skipped)
	if skipped.State != "skipped" || db.AuditLog.Query().Where(entauditlog.ActionEQ("containment_approved")).CountX(ctx) != 0 ||
		db.AuditLog.Query().Where(entauditlog.ActionEQ("containment_approve_failed")).CountX(ctx) != 1 {
		t.Fatalf("跳过的不应记批准：%s", skipped.State)
	}
	db.Fact.DeleteOne(guard).ExecX(ctx)
	block["address"] = "203.0.113.7"
	call(groupAdmin, "POST", "/api/containments/block", block, 200, &c)
	approve = fmt.Sprintf("/api/containments/%s/approve", c.ID)
	call(groupAdmin, "POST", approve, nil, 200, nil)
	if n := db.AuditLog.Query().Where(entauditlog.ActionEQ("containment_approved")).CountX(ctx); n != 1 {
		t.Fatalf("批准应记审计：%d", n)
	}
	call(admin, "PUT", path, map[string]any{"assetId": db.Asset.Create().SetHostname("web2").SetGroupID(g.ID).SaveX(ctx).ID, "label": "shop", "enabled": true}, 409, nil)
	call(admin, "DELETE", path, nil, 409, nil)
	call(groupAdmin, "POST", fmt.Sprintf("/api/containments/%s/lift", c.ID), map[string]any{"reason": "误封"}, 200, nil)
	if got := db.Containment.GetX(ctx, c.ID); got.State != "lifted" {
		t.Fatalf("没领取的应直接作废：%s", got.State)
	}
	call(admin, "DELETE", path, nil, 204, nil)
	if db.Executor.Query().CountX(ctx) != 0 {
		t.Fatal("没有删掉")
	}
	call(admin, "PUT", hostIn(g2, web), nil, 204, nil)
	call(admin, "DELETE", "/api/groups/"+g.ID.String(), nil, 204, nil)
}
