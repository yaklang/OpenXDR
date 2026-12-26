//go:build integration

package integration

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/av"
	"openxdr/server/internal/testdb"
)

// AV 写入走集成 Token：需要 av:write 且恰好一个授权组；来源组与观察者只取自集成本身。
func TestAVEventsEndpoint(t *testing.T) {
	ctx, db := testdb.New(t)
	owner := db.User.Create().SetUsername("owner").SetPasswordHash("x").SetRole("admin").SaveX(ctx)
	g := db.Group.Create().SetName("A").SaveX(ctx)
	i := db.Integration.Create().SetName("av-a").SetPurpose("test").SetOwnerID(owner.ID).SetEnabled(true).SetScopes([]string{"av:write", "assets:read"}).SaveX(ctx)
	db.IntegrationGroup.Create().SetIntegrationID(i.ID).SetGroupID(g.ID).SaveX(ctx)
	token := func(name string, scopes ...string) string {
		plain := "oxi_" + name + strings.Repeat("y", 40)
		db.IntegrationToken.Create().SetIntegrationID(i.ID).SetPrefix("oxi_" + name).SetTokenHash(TokenHash(plain)).SetScopes(scopes).SetExpiresAt(time.Now().Add(time.Hour)).SaveX(ctx)
		return plain
	}
	writer, reader := token("w", "av:write"), token("r", "assets:read")
	var got []av.Origin
	var gotEvents []av.Event
	h := (&Service{DB: db, CursorKey: []byte(strings.Repeat("s", 32)), AV: func(_ context.Context, origin av.Origin, event av.Event) error {
		got = append(got, origin)
		gotEvents = append(gotEvents, event)
		return nil
	}}).Handler()
	body := `{"timestamp":"2026-10-21T10:20:30+0800","engine":"clamav","verdict":"malicious","signature":"Eicar","file":{"path":"/tmp/eicar.com","sha256":"` + strings.Repeat("a", 64) + `"},"asset":{"hostname":"host-1"}}`
	post := func(plain string) int {
		r := httptest.NewRequest("POST", "/api/integration/v1/av/events", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+plain)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if code := post(reader); code != 403 {
		t.Fatalf("缺 av:write 的令牌不能写入: %d", code)
	}
	// 持续扫描结论流不受人工调用的限流约束
	for n := range 50 {
		if code := post(writer); code != 202 {
			t.Fatalf("第 %d 条写入失败: %d", n, code)
		}
	}
	if len(got) != 50 || got[0].GroupID != g.ID || got[0].Observer != i.ID.String() || got[0].IntegrationID != i.ID || got[0].Received.IsZero() {
		t.Fatalf("来源不是集成本身: %+v", got[0])
	}
	if gotEvents[0].RuleID() != "av:clamav:eicar" || gotEvents[0].File.SHA256 != strings.Repeat("a", 64) {
		t.Fatalf("事件解析/规范化不对: %+v", gotEvents[0])
	}
	// 坏报文映射 400
	r := httptest.NewRequest("POST", "/api/integration/v1/av/events", strings.NewReader(`{"engine":"clamav"}`))
	r.Header.Set("Authorization", "Bearer "+writer)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "invalid_argument") {
		t.Fatalf("坏报文应 400 invalid_argument: %d %s", w.Code, w.Body.String())
	}
	// 多组授权时无从判断归属，应拒绝
	db.IntegrationGroup.Create().SetIntegrationID(i.ID).SetGroupID(db.Group.Create().SetName("B").SaveX(ctx).ID).SaveX(ctx)
	if code := post(writer); code != 403 {
		t.Fatalf("多组授权应拒绝: %d", code)
	}
	// GET av/rules 同样要求 av:write，但不要求恰好一个组
	db.AVRule.Create().SetEngine("clamav").SetName("r1").SetContent("sig").SetSha256("abc").SaveX(ctx)
	db.AVRule.Create().SetEngine("yara").SetName("r2").SetContent("rule x {}").SetSha256("def").SetEnabled(false).SaveX(ctx)
	get := func(plain string) (int, string) {
		r := httptest.NewRequest("GET", "/api/integration/v1/av/rules", nil)
		r.Header.Set("Authorization", "Bearer "+plain)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	if code, _ := get(reader); code != 403 {
		t.Fatalf("GET rules 缺 av:write 应 403: %d", code)
	}
	code, rulesBody := get(writer)
	if code != 200 || !strings.Contains(rulesBody, `"r1"`) || strings.Contains(rulesBody, `"r2"`) || !strings.Contains(rulesBody, "generatedAt") {
		t.Fatalf("GET rules 结果不对: %d %s", code, rulesBody)
	}
	// 总内容超过 4 MiB 时明确 503，避免下发扫描节点无法接收的清单
	db.AVRule.Create().SetEngine("yara").SetName("big").SetContent(strings.Repeat("x", maxAVRulesTotalBytes+1)).SetSha256("big").SaveX(ctx)
	if code, body := get(writer); code != 503 || !strings.Contains(body, "4 MiB") {
		t.Fatalf("规则总量超限应 503: %d %s", code, body)
	}
	if uuid.Nil == g.ID {
		t.Fatal("组 ID 为空")
	}
}
