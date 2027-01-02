//go:build integration

package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/integrationtoken"
	"openxdr/server/internal/auth"
	"openxdr/server/internal/hostimport"
	iapi "openxdr/server/internal/integration"
	"openxdr/server/internal/testdb"
	"openxdr/server/internal/traffic"
)

type linkFixture struct {
	ctx   context.Context
	db    *ent.Client
	l     *Links
	admin *ent.User
	g     *ent.Group
	host  *ent.Asset
	api   http.Handler
}

func newLinkFixture(t *testing.T) *linkFixture {
	ctx, db := testdb.New(t)
	key := make([]byte, 32)
	rand.Read(key)
	vault, err := hostimport.NewVault(base64.StdEncoding.EncodeToString(key))
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	g := db.Group.Create().SetName("group").SaveX(ctx)
	yes := func() bool { return true }
	l := &Links{Traffic: &Traffic{traffic.Investigator{Client: &traffic.Client{DB: db, Vault: vault}, Enabled: yes}}, PublicKey: pub, ConnectorEnabled: yes, Origin: func(context.Context) string { return "https://example.org" }}
	routes := http.NewServeMux()
	l.MapAdmin(routes)
	l.MapPublic(routes, &iapi.Service{DB: db})
	return &linkFixture{ctx, db, l, db.User.Create().SetUsername("owner").SetRole("admin").SetPasswordHash("x").SaveX(ctx), g, db.Asset.Create().SetGroupID(g.ID).SetHostname("host").SaveX(ctx), routes}
}

func linkCall(h http.Handler, u *ent.User, method, path string, input any) *httptest.ResponseRecorder {
	b, _ := json.Marshal(input)
	r := httptest.NewRequest(method, path, bytes.NewReader(b))
	if u != nil {
		r = r.WithContext(auth.WithUser(r.Context(), u))
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func linkExpect(t *testing.T, w *httptest.ResponseRecorder, status int, out any) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("状态 %d，期望 %d", w.Code, status)
	}
	if out != nil && json.Unmarshal(w.Body.Bytes(), out) != nil {
		t.Fatal("返回格式错误")
	}
}

type issuedCode struct {
	ID   uuid.UUID
	Code string
}

func (f *linkFixture) issue(t *testing.T, product string, link *uuid.UUID, caps ...string) issuedCode {
	t.Helper()
	req := codeRequest{Product: product, GroupID: f.g.ID, Name: "instance", Capabilities: caps, LinkID: link}
	if slices.Contains(caps, "actions") && (link == nil || f.db.ProductLink.GetX(f.ctx, *link).ExecutorID == nil) {
		req.AssetID = &f.host.ID
	}
	var c issuedCode
	linkExpect(t, linkCall(f.api, f.admin, "POST", "/api/links/codes", req), 201, &c)
	return c
}
func (f *linkFixture) exchange(code, product string, lookup *lookupInput) *httptest.ResponseRecorder {
	return linkCall(f.api, nil, "POST", "/api/integration/v1/link", exchangeRequest{Code: code, Product: product, Name: "instance", Lookup: lookup})
}

func TestLinkCodeLifecycle(t *testing.T) {
	f := newLinkFixture(t)
	linkExpect(t, linkCall(f.api, &ent.User{Role: "viewer"}, "GET", "/api/links", nil), 403, nil)
	linkExpect(t, linkCall(f.api, f.admin, "POST", "/api/links/codes", codeRequest{Product: "ndr", Name: "x", Capabilities: []string{"actions"}, GroupID: f.g.ID}), 400, nil)
	for _, mode := range []string{"expired", "revoked", "attempts"} {
		c := f.issue(t, "ndr", nil, "alerts")
		switch mode {
		case "expired":
			f.db.LinkCode.UpdateOneID(c.ID).SetExpiresAt(time.Now().Add(-time.Minute)).ExecX(f.ctx)
		case "revoked":
			linkExpect(t, linkCall(f.api, f.admin, "DELETE", "/api/links/codes/"+c.ID.String(), nil), 204, nil)
		case "attempts":
			for range 5 {
				linkExpect(t, f.exchange(c.Code+"x", "ndr", nil), 401, nil)
			}
			if f.db.LinkCode.GetX(f.ctx, c.ID).Attempts != 5 {
				t.Fatal("错误次数丢失")
			}
		}
		linkExpect(t, f.exchange(c.Code, "ndr", nil), 401, nil)
	}
	c := f.issue(t, "ndr", nil, "alerts")
	linkExpect(t, f.exchange(c.Code, "waf", nil), 400, nil)
	linkExpect(t, f.exchange(c.Code, "ndr", &lookupInput{}), 400, nil)
	parts := strings.Split(c.Code, ".")
	var h linkHeader
	data, _ := base64.RawURLEncoding.DecodeString(parts[1])
	if json.Unmarshal(data, &h) != nil || h.Product != "ndr" || len(h.Capabilities) != 1 || h.URL != f.l.Origin(f.ctx) {
		t.Fatal("预览头错误")
	}
	h.Capabilities = []string{"actions"}
	data, _ = json.Marshal(h)
	parts[1] = base64.RawURLEncoding.EncodeToString(data)
	var out exchangeResult
	linkExpect(t, f.exchange(strings.Join(parts, "."), "ndr", nil), 200, &out)
	if len(out.Grants) != 1 || out.Grants[0].Scopes[0] != "events:write" || out.Executor != nil {
		t.Fatal("接受了预览头的提权")
	}
	linkExpect(t, f.exchange(c.Code, "ndr", nil), 401, nil)
	for _, a := range f.db.AuditLog.Query().AllX(f.ctx) {
		b, _ := json.Marshal(a)
		if bytes.Contains(b, []byte(parts[3])) || bytes.Contains(b, []byte(out.Grants[0].Token)) {
			t.Fatal("审计泄漏")
		}
	}
}

func TestLinkConcurrentAndRotate(t *testing.T) {
	f := newLinkFixture(t)
	c := f.issue(t, "waf", nil, "alerts", "actions")
	ch := make(chan *httptest.ResponseRecorder, 8)
	for range cap(ch) {
		go func() { ch <- f.exchange(c.Code, "waf", nil) }()
	}
	var out exchangeResult
	successes := 0
	for range cap(ch) {
		w := <-ch
		if w.Code == 200 {
			successes++
			linkExpect(t, w, 200, &out)
		} else {
			linkExpect(t, w, 401, nil)
		}
	}
	if successes != 1 || len(out.Grants) != 2 || out.Grants[0].IntegrationID == out.Grants[1].IntegrationID || out.Grants[0].Token == out.Grants[1].Token {
		t.Fatal("兑换次数或身份分离错误")
	}
	db, ctx := f.db, f.ctx
	x := db.Executor.Query().OnlyX(ctx)
	link := db.ProductLink.Query().OnlyX(ctx)
	if !x.Enabled || x.AiApprove || *x.AlertIntegrationID != out.Grants[0].IntegrationID || x.IntegrationID != out.Grants[1].IntegrationID || out.Executor["executorId"] != x.IntegrationID.String() {
		t.Fatal("执行器绑定错误")
	}
	now := time.Now().UTC().Truncate(time.Second)
	db.Executor.UpdateOne(x).SetAiApprove(true).SetLastSeenAt(now).ExecX(ctx)
	var summary struct{ Items []linkSummary }
	linkExpect(t, linkCall(f.api, f.admin, "GET", "/api/links", nil), 200, &summary)
	if a := summary.Items[0].Capabilities[0]; a.Name != "actions" || a.Count24h != 0 || a.LastAt == nil || !a.LastAt.Equal(now) {
		t.Fatal("最近联系时间应来自执行器，空轮询不能算作封锁")
	}
	c = f.issue(t, "waf", &link.ID, "actions")
	var next exchangeResult
	linkExpect(t, f.exchange(c.Code, "waf", nil), 200, &next)
	if len(next.Grants) != 1 || next.Grants[0].IntegrationID != x.IntegrationID || !db.Executor.GetX(ctx, x.ID).AiApprove {
		t.Fatal("重接改变执行配置")
	}
	for i, g := range out.Grants {
		row := db.IntegrationToken.Query().Where(integrationtoken.TokenHashEQ(iapi.TokenHash(g.Token))).OnlyX(ctx)
		if row.Revoked != (i == 1) {
			t.Fatal("重接吊销范围错误")
		}
	}
	linkExpect(t, linkCall(f.api, f.admin, "DELETE", "/api/links/"+link.ID.String(), nil), 204, nil)
	if db.IntegrationToken.Query().CountX(ctx) != 3 || db.Executor.Query().CountX(ctx) != 1 {
		t.Fatal("删除登记影响原有配置")
	}
	b := map[string]any{"name": "manual", "product": "waf", "groupId": f.g.ID, "alertIntegrationId": x.AlertIntegrationID, "executorId": x.IntegrationID}
	linkExpect(t, linkCall(f.api, f.admin, "POST", "/api/links", b), 201, nil)
	linkExpect(t, linkCall(f.api, f.admin, "POST", "/api/links", b), 409, nil)
	b["groupId"] = db.Group.Create().SetName("other").SaveX(ctx).ID
	linkExpect(t, linkCall(f.api, f.admin, "POST", "/api/links", b), 400, nil)
}

func TestLinkLookupRollbackAndStatus(t *testing.T) {
	f := newLinkFixture(t)
	ctx, db := f.ctx, f.db
	c := f.issue(t, "ndr", nil, "alerts", "intel", "lookup")
	lookup := &lookupInput{URL: "https://probe.example.org", Token: uuid.NewString(), CA: "invalid"}
	linkExpect(t, f.exchange(c.Code, "ndr", lookup), 400, nil)
	if db.LinkCode.GetX(ctx, c.ID).UsedAt != nil || db.ProductLink.Query().CountX(ctx)+db.Integration.Query().CountX(ctx)+db.IntegrationToken.Query().CountX(ctx)+db.IntegrationGroup.Query().CountX(ctx) != 0 {
		t.Fatal("回滚残留记录")
	}
	lookup.CA = ""
	var out exchangeResult
	linkExpect(t, f.exchange(c.Code, "ndr", lookup), 200, &out)
	src := db.TrafficSource.Query().OnlyX(ctx)
	if src.Enabled || out.Lookup["status"] != "pending" || bytes.Contains(src.Secret, []byte(lookup.Token)) {
		t.Fatal("回查源未加密或被自动启用")
	}
	link := db.ProductLink.Query().OnlyX(ctx)
	iapi.RecordActivity(ctx, db, *link.AlertIntegrationID, "alerts", 3)
	iapi.RecordActivity(ctx, db, *link.AlertIntegrationID, "alerts", 5)
	w := linkCall(f.api, f.admin, "GET", "/api/links", nil)
	var list struct{ Items []linkSummary }
	linkExpect(t, w, 200, &list)
	if len(list.Items) != 1 || len(list.Items[0].Capabilities) != 3 || list.Items[0].Capabilities[0].Count24h != 8 || bytes.Contains(w.Body.Bytes(), []byte(lookup.Token)) || bytes.Contains(w.Body.Bytes(), []byte(out.Grants[0].Token)) {
		t.Fatal("对接摘要不正确")
	}
	linkExpect(t, linkCall(f.api, f.admin, "POST", "/api/links/"+link.ID.String()+"/check", nil), 200, nil)
	if db.TrafficSource.GetX(ctx, src.ID).LastErrorAt != nil {
		t.Fatal("未确认就发起回查")
	}
	db.TrafficSource.UpdateOne(src).SetEnabled(true).ExecX(ctx)
	for _, changed := range []bool{false, true} {
		c = f.issue(t, "ndr", &link.ID, "lookup")
		linkExpect(t, f.exchange(c.Code, "ndr", nil), 400, nil)
		if changed {
			lookup.URL += "/other"
		}
		var next exchangeResult
		linkExpect(t, f.exchange(c.Code, "ndr", lookup), 200, &next)
		if next.Grants == nil || len(next.Grants) != 0 || db.TrafficSource.GetX(ctx, src.ID).Enabled == changed {
			t.Fatal("重接回查状态错误")
		}
	}
	c = f.issue(t, "ndr", &link.ID, "alerts", "lookup")
	var next exchangeResult
	linkExpect(t, f.exchange(c.Code, "ndr", nil), 200, &next)
	old := db.IntegrationToken.Query().Where(integrationtoken.TokenHashEQ(iapi.TokenHash(out.Grants[0].Token))).OnlyX(ctx)
	if next.Lookup["status"] != "skipped" || old.Revoked || len(old.Scopes) != 1 || old.Scopes[0] != "intel:read" {
		t.Fatal("未选能力受影响")
	}
}

func TestLinkAddressScope(t *testing.T) {
	f := newLinkFixture(t)
	ctx, db := f.ctx, f.db
	viewer := db.User.Create().SetUsername("viewer").SetRole("viewer").SetPasswordHash("x").SaveX(ctx)
	db.GroupMember.Create().SetGroupID(f.g.ID).SetUserID(viewer.ID).SetRole("viewer").SaveX(ctx)
	other := db.Group.Create().SetName("hidden").SaveX(ctx)
	host := db.Asset.Create().SetHostname("hidden").SetGroupID(other.ID).SaveX(ctx)
	for _, a := range []*ent.Asset{f.host, host} {
		ev := db.Event.Create().SetSource("agent").SetTs(time.Now().Add(-6 * 24 * time.Hour)).SetClassUID(4001).SetAssetID(a.ID).SetRaw(json.RawMessage(`{"src_endpoint":{"ip":"203.0.113.47"}}`)).SaveX(ctx)
		al := db.Alert.Create().SetAssetID(a.ID).SetRuleID(a.Hostname).SetSeverity(3).SetTs(ev.Ts).SetEventID(ev.ID).SaveX(ctx)
		db.Containment.Create().SetAssetID(a.ID).SetGroupID(*a.GroupID).SetKind("block_network").SetTarget("203.0.113.47").SetKey(a.Hostname).SetSignal("test").SetAlertID(al.ID).SetRole("victim").SetState("active").SetReason(a.Hostname + " reason").SaveX(ctx)
	}
	h := Containments(db, nil, nil, nil)
	w := linkCall(h, viewer, "GET", "/api/containments/addresses/203.0.113.47", nil)
	var data addressDetails
	linkExpect(t, w, 200, &data)
	if data.OtherCount != 1 || len(data.History) != 1 || len(data.Evidence) != 1 || data.History[0].Liftable || data.History[0].Reason != "host reason" || strings.Contains(w.Body.String(), "hidden") || strings.Contains(w.Body.String(), other.ID.String()) {
		t.Fatal("地址记录未按组过滤")
	}
	// 地址详情复用 connector.HTTPRequests，路径段里的令牌与矩阵参数必须脱敏
	waf := db.Integration.Create().SetName("waf-ev").SetOwnerID(f.admin.ID).SetPurpose("manual").SetScopes([]string{"events:write"}).SaveX(ctx)
	evRaw := fmt.Sprintf(`{"count":12,"metadata":{"observer":%q,"group_id":%q},"src_endpoint":{"ip":"203.0.113.47"},"finding_info":{"analytic":{"name":"敏感探测"}},"evidences":[{"http_request":{"http_method":"GET","url":{"hostname":"shop.example","path":"/reset-password/Abc123456;jsessionid=SECRET"}}}]}`, waf.ID, f.g.ID)
	wev := db.Event.Create().SetSource("connector").SetTs(time.Now().Add(-time.Hour)).SetClassUID(2004).SetRaw(json.RawMessage(evRaw)).SaveX(ctx)
	db.Alert.Create().SetGroupID(f.g.ID).SetIntegrationID(waf.ID).SetRuleID("ext:" + waf.ID.String() + ":ban:other").SetSeverity(4).SetTs(wev.Ts).SetEventID(wev.ID).SaveX(ctx)
	w2 := linkCall(h, viewer, "GET", "/api/containments/addresses/203.0.113.47", nil)
	var data2 addressDetails
	linkExpect(t, w2, 200, &data2)
	if strings.Contains(w2.Body.String(), "Abc123456") || strings.Contains(w2.Body.String(), "SECRET") {
		t.Fatalf("地址详情页泄露了令牌或矩阵参数：%s", w2.Body.String())
	}
	if len(data2.Evidence) < 1 || data2.Evidence[0].Path != "/reset-password/***" || data2.Evidence[0].Method != "GET" || data2.Evidence[0].Hits != 12 || data2.Evidence[0].RuleName != "敏感探测" {
		t.Fatalf("地址详情证据口径不对：%+v", data2.Evidence)
	}
	linkExpect(t, linkCall(h, viewer, "GET", "/api/containments/addresses/invalid", nil), 400, nil)
}

func TestLinkWAFInStages(t *testing.T) {
	for _, first := range []string{"alerts", "actions"} {
		t.Run(first, func(t *testing.T) {
			f := newLinkFixture(t)
			db, ctx := f.db, f.ctx
			c := f.issue(t, "waf", nil, first)
			linkExpect(t, f.exchange(c.Code, "waf", nil), 200, nil)
			link := db.ProductLink.Query().OnlyX(ctx)
			second := "alerts"
			if first == "alerts" {
				second = "actions"
			}
			c = f.issue(t, "waf", &link.ID, second)
			linkExpect(t, f.exchange(c.Code, "waf", nil), 200, nil)
			x := db.Executor.Query().OnlyX(ctx)
			link = db.ProductLink.GetX(ctx, link.ID)
			if x.AlertIntegrationID == nil || *x.AlertIntegrationID != *link.AlertIntegrationID {
				t.Fatal("分步接入后告警来源未绑定")
			}
			manual := db.Integration.Create().SetName("manual").SetOwnerID(f.admin.ID).SetPurpose("manual").SetScopes([]string{"events:write"}).SaveX(ctx)
			db.IntegrationGroup.Create().SetIntegrationID(manual.ID).SetGroupID(f.g.ID).ExecX(ctx)
			db.Executor.UpdateOne(x).SetAlertIntegrationID(manual.ID).SetAiApprove(true).ExecX(ctx)
			c = f.issue(t, "waf", &link.ID, "alerts", "actions")
			linkExpect(t, f.exchange(c.Code, "waf", nil), 200, nil)
			x = db.Executor.GetX(ctx, x.ID)
			if *x.AlertIntegrationID != manual.ID || !x.AiApprove {
				t.Fatal("重接覆盖了手工配置")
			}
		})
	}
}

func TestLinkExistingResourcesAndGroupDeletion(t *testing.T) {
	f := newLinkFixture(t)
	ctx, db := f.ctx, f.db
	c := f.issue(t, "ndr", nil, "lookup")
	linkExpect(t, f.exchange(c.Code, "ndr", &lookupInput{URL: "https://probe.example.org", Token: uuid.NewString()}), 200, nil)
	link := db.ProductLink.Query().OnlyX(ctx)
	linkExpect(t, linkCall(f.api, f.admin, "DELETE", "/api/links/"+link.ID.String(), nil), 204, nil)
	linkExpect(t, linkCall(f.api, f.admin, "POST", "/api/links/codes", codeRequest{Name: "probe", Product: "ndr", GroupID: f.g.ID, Capabilities: []string{"lookup"}}), 409, nil)
	x := db.Executor.Create().SetIntegrationID(uuid.New()).SetGroupID(f.g.ID).SetAssetID(f.host.ID).SetLabel("manual").SaveX(ctx)
	linkExpect(t, linkCall(f.api, f.admin, "POST", "/api/links/codes", codeRequest{Name: "waf", Product: "waf", GroupID: f.g.ID, AssetID: &f.host.ID, Capabilities: []string{"actions"}}), 409, nil)
	db.Executor.DeleteOne(x).ExecX(ctx)
	linkExpect(t, linkCall(f.api, f.admin, "POST", "/api/links", map[string]any{"groupId": f.g.ID, "name": "manual", "product": "ndr", "trafficSourceId": link.TrafficSourceID}), 201, nil)
	pending := f.issue(t, "waf", nil, "alerts")
	mux := http.NewServeMux()
	mapGroups(mux, db, nil)
	linkExpect(t, linkCall(mux, f.admin, "DELETE", "/api/groups/"+f.g.ID.String(), nil), 204, nil)
	if db.ProductLink.Query().CountX(ctx) != 0 || db.LinkCode.GetX(ctx, pending.ID).RevokedAt == nil || db.LinkCode.GetX(ctx, c.ID).RevokedAt != nil {
		t.Fatal("组删除未清理对接或误改已用码")
	}
	linkExpect(t, f.exchange(pending.Code, "waf", nil), 401, nil)
}
