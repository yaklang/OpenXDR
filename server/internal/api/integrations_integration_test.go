//go:build integration

package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"github.com/google/uuid"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"openxdr/server/ent"
	"openxdr/server/internal/auth"
	"openxdr/server/internal/connector"
	"openxdr/server/internal/hostimport"
	integrationapi "openxdr/server/internal/integration"
	"openxdr/server/internal/testdb"
)

func TestIntegrationManagement(t *testing.T) {
	ctx, db := testdb.New(t)
	admin := db.User.Create().SetUsername("admin").SetPasswordHash("x").SetRole("admin").SaveX(ctx)
	viewer := db.User.Create().SetUsername("viewer").SetPasswordHash("x").SetRole("viewer").SaveX(ctx)
	g := db.Group.Create().SetName("ops").SaveX(ctx)
	vault, err := hostimport.NewVault(base64.StdEncoding.EncodeToString([]byte(strings.Repeat("v", 32))))
	if err != nil {
		t.Fatal(err)
	}
	allow := &integrationapi.OutboundAllow{DB: db}
	h := Integrations(db, vault, allow)
	call := func(method, path string, body any, isAdmin bool) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(method, path, bytes.NewReader(b))
		u := admin
		if !isAdmin {
			u = viewer
		}
		r = r.WithContext(auth.WithUser(r.Context(), u))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := call("GET", "/api/system-integrations", nil, false); w.Code != 403 {
		t.Fatal("viewer 可管理集成")
	}
	body := integrationInput{Name: "cmdb", Purpose: "资产同步", OwnerID: admin.ID, Enabled: true, Scopes: []string{"assets:read"}, GroupIDs: []uuid.UUID{g.ID}}
	w := call("POST", "/api/system-integrations", body, true)
	if w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	var row integrationRow
	if err := json.Unmarshal(w.Body.Bytes(), &row); err != nil {
		t.Fatal(err)
	}
	path := "/api/system-integrations/" + row.ID.String() + "/tokens"
	w = call("POST", path, map[string]any{"days": 90, "scopes": []string{"incidents:read"}}, true)
	if w.Code != 400 {
		t.Fatal("超范围 Token 被签发")
	}
	w = call("POST", path, map[string]any{"days": 90, "scopes": []string{"assets:read"}}, true)
	if w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	var token integrationTokenRow
	if err := json.Unmarshal(w.Body.Bytes(), &token); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(token.Token, "oxi_") || len(token.Token) < 40 {
		t.Fatal("Token 无效")
	}
	w = call("GET", path, nil, true)
	if bytes.Contains(w.Body.Bytes(), []byte(token.Token)) || bytes.Contains(w.Body.Bytes(), []byte("token_hash")) {
		t.Fatal("泄漏秘密")
	}
	w = call("DELETE", path+"/"+token.ID.String(), nil, true)
	if w.Code != 204 || !db.IntegrationToken.GetX(ctx, token.ID).Revoked {
		t.Fatal("吊销未落库")
	}
	body.Enabled = false
	w = call("PUT", "/api/system-integrations/"+row.ID.String(), body, true)
	if w.Code != 200 || db.Integration.GetX(ctx, row.ID).PermissionVersion != 2 {
		t.Fatal("修改权限未提升版本")
	}
}

func TestIntegrationOwnerAndGroupLifecycle(t *testing.T) {
	ctx, db := testdb.New(t)
	admin := db.User.Create().SetUsername("administrator").SetPasswordHash("x").SetRole("admin").SaveX(ctx)
	owner := db.User.Create().SetUsername("integration-owner").SetPasswordHash("x").SetRole("viewer").SaveX(ctx)
	g := db.Group.Create().SetName("linked").SaveX(ctx)
	i := db.Integration.Create().SetName("sync").SetPurpose("test").SetOwnerID(owner.ID).SetEnabled(true).SetScopes([]string{"assets:read"}).SaveX(ctx)
	db.IntegrationGroup.Create().SetIntegrationID(i.ID).SetGroupID(g.ID).SaveX(ctx)
	mux := http.NewServeMux()
	mapUsers(mux, db)
	mux.HandleFunc("DELETE /api/groups/{id}", deleteGroup(db, nil))
	call := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("DELETE", path, nil)
		r = r.WithContext(auth.WithUser(r.Context(), admin))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	if w := call("/api/users/" + owner.ID.String()); w.Code != 409 {
		t.Fatal("删除启用集成负责人未拒绝", w.Code, w.Body.String())
	}
	if w := call("/api/groups/" + g.ID.String()); w.Code != 204 {
		t.Fatal(w.Code, w.Body.String())
	}
	if db.IntegrationGroup.Query().CountX(ctx) != 0 || db.Integration.GetX(ctx, i.ID).PermissionVersion != 2 {
		t.Fatal("删除组未撤销授权")
	}
	db.Integration.UpdateOne(i).SetEnabled(false).ExecX(ctx)
	if w := call("/api/users/" + owner.ID.String()); w.Code != 204 {
		t.Fatal(w.Code, w.Body.String())
	}
}

// 出站允许清单在控制台保存即生效；环境变量配置了就锁定；保存同事务审计；非管理员不能改。
func TestOutboundAllowSettings(t *testing.T) {
	ctx, db := testdb.New(t)
	admin := db.User.Create().SetUsername("admin").SetPasswordHash("x").SetRole("admin").SaveX(ctx)
	viewer := db.User.Create().SetUsername("viewer").SetPasswordHash("x").SetRole("viewer").SaveX(ctx)
	allow := &integrationapi.OutboundAllow{DB: db}
	h := Integrations(db, nil, allow)
	call := func(method string, body any, u *ent.User) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(method, "/api/system-integrations/outbound-allow", bytes.NewReader(b))
		r = r.WithContext(auth.WithUser(r.Context(), u))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := call("PUT", map[string]any{"entries": []string{"10.0.0.0/8"}}, viewer); w.Code != 403 {
		t.Fatal("非管理员改了放行清单", w.Code)
	}
	if w := call("PUT", map[string]any{"entries": []string{"https://desk.example"}}, admin); w.Code != 400 {
		t.Fatal("接受了非域名/CIDR", w.Code)
	}
	if w := call("PUT", map[string]any{"entries": []string{" Desk.Internal ", "10.66.0.0/16", "desk.internal"}}, admin); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	policy, err := allow.Policy(ctx)
	if err != nil || len(policy.Hosts) != 1 || policy.Hosts[0] != "desk.internal" || len(policy.Networks) != 1 {
		t.Fatalf("保存后未生效: %+v %v", policy, err)
	}
	if db.AuditLog.Query().CountX(ctx) != 1 {
		t.Fatal("放宽出站边界没有审计")
	}
	locked := Integrations(db, nil, &integrationapi.OutboundAllow{DB: db, Locked: "192.168.0.0/16"})
	r := httptest.NewRequest("PUT", "/api/system-integrations/outbound-allow", strings.NewReader(`{"entries":[]}`))
	w := httptest.NewRecorder()
	locked.ServeHTTP(w, r.WithContext(auth.WithUser(r.Context(), admin)))
	if w.Code != 409 {
		t.Fatal("环境变量锁定时仍可修改", w.Code)
	}
	r = httptest.NewRequest("GET", "/api/system-integrations/outbound-allow", nil)
	w = httptest.NewRecorder()
	locked.ServeHTTP(w, r.WithContext(auth.WithUser(r.Context(), admin)))
	if !strings.Contains(w.Body.String(), `"locked":true`) || !strings.Contains(w.Body.String(), "192.168.0.0/16") {
		t.Fatal("锁定值未展示", w.Body.String())
	}
}

// events:write 创建时须恰好一个组；带此 scope、签发过该 scope 令牌或写过连接器事件/告警的集成一律禁止改组。
func TestConnectorIntegrationGroupImmutability(t *testing.T) {
	ctx, db := testdb.New(t)
	admin := db.User.Create().SetUsername("admin").SetPasswordHash("x").SetRole("admin").SaveX(ctx)
	gA := db.Group.Create().SetName("A").SaveX(ctx)
	gB := db.Group.Create().SetName("B").SaveX(ctx)
	vault, err := hostimport.NewVault(base64.StdEncoding.EncodeToString([]byte(strings.Repeat("v", 32))))
	if err != nil {
		t.Fatal(err)
	}
	h := Integrations(db, vault, &integrationapi.OutboundAllow{DB: db})
	call := func(method, path string, body any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(method, path, bytes.NewReader(b))
		r = r.WithContext(auth.WithUser(r.Context(), admin))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// 1. 创建时 0 组或 2 组均被 400 拒绝
	for _, groups := range [][]uuid.UUID{{}, {gA.ID, gB.ID}} {
		w := call("POST", "/api/system-integrations", integrationInput{
			Name: "zeek", Purpose: "ingest", OwnerID: admin.ID, Enabled: true,
			Scopes: []string{"events:write"}, GroupIDs: groups,
		})
		if w.Code != 400 {
			t.Fatalf("events:write 绑定 %d 个组应 400，实际 %d %s", len(groups), w.Code, w.Body.String())
		}
	}

	// 2. 绑定恰好 1 组创建成功
	base := integrationInput{
		Name: "zeek", Purpose: "ingest", OwnerID: admin.ID, Enabled: true,
		Scopes: []string{"events:write"}, GroupIDs: []uuid.UUID{gA.ID},
	}
	w := call("POST", "/api/system-integrations", base)
	if w.Code != 201 {
		t.Fatalf("合法创建应 201: %d %s", w.Code, w.Body.String())
	}
	var created integrationRow
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	putPath := "/api/system-integrations/" + created.ID.String()

	// 3. 不改组更新名称/启用态允许
	base.Name = "zeek-prod"
	if w := call("PUT", putPath, base); w.Code != 200 {
		t.Fatalf("同组更新名称应 200: %d %s", w.Code, w.Body.String())
	}

	// 4. 带 events:write 尝试换组 -> 409；同时移除 events:write 并换组 -> 同样 409
	changeGroup := base
	changeGroup.GroupIDs = []uuid.UUID{gB.ID}
	if w := call("PUT", putPath, changeGroup); w.Code != 409 {
		t.Fatalf("带 events:write 换组应 409: %d %s", w.Code, w.Body.String())
	}
	dropAndChange := changeGroup
	dropAndChange.Scopes = []string{"assets:read"}
	if w := call("PUT", putPath, dropAndChange); w.Code != 409 {
		t.Fatalf("移除 events:write 同时换组应 409: %d %s", w.Code, w.Body.String())
	}

	// 5. 先签过 events:write 令牌，即使不改组地移除了 events:write，后续再改组依然 409
	if w := call("POST", putPath+"/tokens", map[string]any{"days": 30, "scopes": []string{"events:write"}}); w.Code != 201 {
		t.Fatalf("签发令牌应 201: %d %s", w.Code, w.Body.String())
	}
	dropOnly := base
	dropOnly.Scopes = []string{"assets:read"}
	if w := call("PUT", putPath, dropOnly); w.Code != 200 {
		t.Fatalf("仅移除 scope 不改组应 200: %d %s", w.Code, w.Body.String())
	}
	dropOnly.GroupIDs = []uuid.UUID{gB.ID}
	if w := call("PUT", putPath, dropOnly); w.Code != 409 {
		t.Fatalf("曾签发 events:write 令牌的集成改组应 409: %d %s", w.Code, w.Body.String())
	}

	// 6. 写过连接器事件（即便当前没有 events:write scope 与令牌）也禁止改组
	writer := db.Integration.Create().SetName("written").SetPurpose("test").SetOwnerID(admin.ID).SetEnabled(true).SetScopes([]string{"assets:read"}).SaveX(ctx)
	db.IntegrationGroup.Create().SetIntegrationID(writer.ID).SetGroupID(gA.ID).SaveX(ctx)
	rawEv, _ := json.Marshal(map[string]any{"metadata": map[string]any{"observer": writer.ID.String(), "group_id": gA.ID.String()}})
	db.Event.Create().SetTs(time.Now().UTC()).SetClassUID(4001).SetSource(connector.Source).SetRaw(rawEv).SaveX(ctx)
	if w := call("PUT", "/api/system-integrations/"+writer.ID.String(), integrationInput{
		Name: "written", Purpose: "test", OwnerID: admin.ID, Enabled: true,
		Scopes: []string{"assets:read"}, GroupIDs: []uuid.UUID{gB.ID},
	}); w.Code != 409 {
		t.Fatalf("写过事件的集成改组应 409: %d %s", w.Code, w.Body.String())
	}

	// 7. 普通未带 events:write 且未写过事件的集成允许正常改组
	plain := db.Integration.Create().SetName("reader").SetPurpose("test").SetOwnerID(admin.ID).SetEnabled(true).SetScopes([]string{"assets:read"}).SaveX(ctx)
	db.IntegrationGroup.Create().SetIntegrationID(plain.ID).SetGroupID(gA.ID).SaveX(ctx)
	if w := call("PUT", "/api/system-integrations/"+plain.ID.String(), integrationInput{
		Name: "reader", Purpose: "test", OwnerID: admin.ID, Enabled: true,
		Scopes: []string{"assets:read"}, GroupIDs: []uuid.UUID{gB.ID},
	}); w.Code != 200 {
		t.Fatalf("普通只读集成改组应 200: %d %s", w.Code, w.Body.String())
	}
}
