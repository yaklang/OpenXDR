//go:build integration

package integration

import (
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/containment"
	entintel "openxdr/server/ent/intel"
	"openxdr/server/ent/intelallow"
	"openxdr/server/internal/intel"
	"openxdr/server/internal/testdb"
)

// 导出的 CSV 与 testdata/intel-export.csv 逐字一致；omniel 仓库用同一份文件验证它能解析。
func TestIntelExport(t *testing.T) {
	ctx, db := testdb.New(t)
	owner := db.User.Create().SetUsername("owner").SetPasswordHash("x").SetRole("admin").SaveX(ctx)
	ga, gb := db.Group.Create().SetName("A").SaveX(ctx), db.Group.Create().SetName("B").SaveX(ctx)
	hostA := db.Asset.Create().SetHostname("a").SetGroupID(ga.ID).SaveX(ctx)
	hostA2 := db.Asset.Create().SetHostname("a2").SetGroupID(ga.ID).SaveX(ctx)
	hostB := db.Asset.Create().SetHostname("b").SetGroupID(gb.ID).SaveX(ctx)

	integration := func(name string, scopes []string, groups ...uuid.UUID) string {
		i := db.Integration.Create().SetName(name).SetPurpose("test").SetOwnerID(owner.ID).SetEnabled(true).SetScopes(scopes).SaveX(ctx)
		for _, g := range groups {
			db.IntegrationGroup.Create().SetIntegrationID(i.ID).SetGroupID(g).SaveX(ctx)
		}
		plain := "oxi_" + name + strings.Repeat("x", 40)
		db.IntegrationToken.Create().SetIntegrationID(i.ID).SetPrefix("oxi_" + name).SetTokenHash(TokenHash(plain)).SetScopes(scopes).SetExpiresAt(time.Now().Add(time.Hour)).SaveX(ctx)
		return plain
	}
	reader := []string{"intel:read"}
	tokenA, tokenB, none := integration("a", reader, ga.ID), integration("b", reader, gb.ID), integration("none", reader)
	other := integration("other", []string{"assets:read", "events:write"}, ga.ID)

	past, future := time.Now().Add(-time.Minute), time.Date(2099, 1, 2, 3, 4, 5, 678e6, time.UTC)
	add := func(kind entintel.Kind, value, source string, severity int16, expires *time.Time) *ent.Intel {
		return db.Intel.Create().SetKind(kind).SetValue(value).SetSource(source).SetSeverity(severity).
			SetNote("incident=secret-note").SetNillableExpiresAt(expires).SaveX(ctx)
	}
	add("ip", "203.0.113.7", "manual", 4, nil)
	add("ip", "2001:db8::7", "manual", 5, &future)
	add("ip", "2001:DB8::7", "manual", 5, &future) // 同一地址的另一种写法
	add("ip", "203.0.113.61", "manual", 4, nil)
	add("domain", "c2.example", "manual", 3, nil)
	add("domain", "=cmd|' /c calc'!a1", "manual", 4, nil)
	add("domain", "bad.example\nip,192.0.2.99", "manual", 4, nil)
	add("domain", "ok.trusted.example", "manual", 4, nil)
	add("hash", strings.Repeat("a", 32), "manual", 4, nil)
	add("hash", strings.Repeat("b", 64), "confirmed", 4, &future)
	add("hash", strings.Repeat("c", 64), "confirmed", 4, &past)
	add("fuzzy", strings.Repeat("d", 70), "confirmed", 4, nil)
	add("ip", "203.0.113.50", "virustotal", 4, &future)
	add("ip", "203.0.113.51", "feed:x", 4, &future)
	add("ip", "203.0.113.52", "my \"list\"\n=x", 4, nil)
	db.IntelAllow.Create().SetKind(intelallow.KindDomain).SetValue("trusted.example").SetReason("test").SaveX(ctx)
	// 旧版本存下的映射写法，盖住 203.0.113.61
	db.IntelAllow.Create().SetKind(intelallow.KindIP).SetValue("::ffff:203.0.113.60/126").SetReason("test").SaveX(ctx)

	block := func(host *ent.Asset, kind, target string, state containment.State, expires time.Time) *ent.Containment {
		return db.Containment.Create().SetAssetID(host.ID).SetNillableGroupID(host.GroupID).SetKind(kind).SetTarget(target).
			SetKey(uuid.NewString()).SetSignal("secret-signal").SetAlertID(uuid.New()).SetRole("victim").SetReason("secret-reason").
			SetState(state).SetExpiresAt(expires).SaveX(ctx)
	}
	block(hostA, "block_network", "203.0.113.7", "active", future)
	block(hostA, "block_network", "203.0.113.20", "active", future.Add(-time.Hour))
	block(hostA2, "block_network", "203.0.113.20", "active", future)
	block(hostA, "block_network", "198.51.100.9/24", "active", future)
	block(hostA2, "block_network", "::ffff:198.51.100.0/120", "active", future)
	block(hostA, "block_network", "203.0.113.21", "active", past)
	block(hostA, "block_network", "203.0.113.22", "pending", future)
	block(hostA, "block_network", "203.0.113.23", "lifted", future)
	block(hostA, "block_network", "10.0.0.9", "active", future)
	block(hostA, "block_network", "c2.example", "active", future)
	block(hostA, "isolate_host", "", "active", future)
	onB := block(hostB, "block_network", "203.0.113.30", "active", future)

	h := (&Service{DB: db, CursorKey: []byte(strings.Repeat("s", 32))}).Handler()
	get := func(token, query, match string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest("GET", "/api/integration/v1/intel"+query, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		if match != "" {
			r.Header.Set("If-None-Match", match)
		}
		w := httptest.NewRecorder()
		// 每次换一个 Service，免得撞上限流
		(&Service{DB: db, CursorKey: []byte(strings.Repeat("s", 32))}).Handler().ServeHTTP(w, r)
		return w
	}

	want, err := os.ReadFile("testdata/intel-export.csv")
	if err != nil {
		t.Fatal(err)
	}
	first := get(tokenA, "?format=csv", "")
	if first.Code != 200 || first.Body.String() != string(want) || first.Header().Get("Content-Type") != "text/csv; charset=utf-8" {
		t.Fatalf("%d\n%s", first.Code, first.Body.String())
	}

	etag := first.Header().Get("ETag")
	for _, match := range []string{etag, "W/" + etag} {
		if w := get(tokenA, "?format=csv", match); w.Code != 304 || w.Body.Len() != 0 || w.Header().Get("ETag") != etag {
			t.Fatalf("内容没变应回 304: %d %s", w.Code, w.Body.String())
		}
	}
	one, two := get(tokenA, "", ""), get(tokenA, "?format=json", "")
	if one.Header().Get("ETag") == "" || one.Header().Get("ETag") != two.Header().Get("ETag") {
		t.Fatalf("生成时刻不该影响 ETag: %q %q", one.Header().Get("ETag"), two.Header().Get("ETag"))
	}
	if strings.Contains(one.Body.String(), "secret") {
		t.Fatalf("导出带出了备注或处置细节: %s", one.Body.String())
	}
	type answer struct {
		GeneratedAt time.Time         `json:"generatedAt"`
		Indicators  []intel.Indicator `json:"indicators"`
	}
	values := func(w *httptest.ResponseRecorder) string {
		t.Helper()
		var a answer
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &a) != nil || a.GeneratedAt.IsZero() || a.Indicators == nil {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
		var out []string
		for _, i := range a.Indicators {
			out = append(out, i.Value)
		}
		return strings.Join(out, " ")
	}
	for _, tc := range []struct{ token, query, want string }{
		{tokenA, "?sources=blocked", "198.51.100.0/24 203.0.113.20 203.0.113.7"},
		{tokenB, "?sources=blocked", "203.0.113.30"},
		{none, "?sources=blocked", ""},
		{none, "?kinds=ip", "2001:db8::7 203.0.113.7"},
		{tokenA, "?kinds=domain,hash&sources=blocked", ""},
		{tokenA, "?kinds=domain", "c2.example"},
		{tokenA, "?sources=virustotal,feed:x", "203.0.113.50 203.0.113.51"},
		{tokenA, "?sources=import,feed:none", ""},
		{tokenA, "?sources=" + url.QueryEscape("my \"list\"\n=x"), "203.0.113.52"},
	} {
		if got := values(get(tc.token, tc.query, "")); got != tc.want {
			t.Errorf("%s: %q，应为 %q", tc.query, got, tc.want)
		}
	}
	if w := get(tokenA, "?format=csv&sources="+url.QueryEscape("my \"list\"\n=x"), ""); w.Body.String() !=
		"type,value,source,confidence,tags,expires\nip,203.0.113.52,\"openxdr:my \"\"list\"\"\n=x\",,severity:4,\n" {
		t.Errorf("来源名没有转义: %q", w.Body.String())
	}
	if w := get(none, "?format=csv&sources=blocked", ""); w.Body.String() != "type,value,source,confidence,tags,expires\n" {
		t.Errorf("没有条目也要有表头: %q", w.Body.String())
	}
	for _, query := range []string{"?format=xml", "?format=", "?kinds=", "?kinds=ip,url", "?kinds=fuzzy", "?sources=", "?sources=nope", "?sources=manual,%00", "?limit=1", "?kinds=ip&kinds=hash"} {
		if w := get(tokenA, query, ""); w.Code != 400 {
			t.Errorf("%s 应回 400: %d", query, w.Code)
		}
	}
	if w := get(other, "", ""); w.Code != 403 {
		t.Errorf("缺 intel:read 应回 403: %d", w.Code)
	}

	// 主机移走之后，原来的组不再看得到它上面的封锁
	db.Asset.UpdateOneID(onB.AssetID).SetGroupID(ga.ID).ExecX(ctx)
	if got := values(get(tokenB, "?sources=blocked", "")); got != "" {
		t.Errorf("主机已不在本组: %q", got)
	}
	if w := get(tokenA, "?format=csv", etag); w.Code != 200 || w.Header().Get("ETag") == etag {
		t.Errorf("内容变了 ETag 也要变: %d", w.Code)
	}

	// 超过上限整份拒绝，不截断
	if _, err := db.ExecContext(ctx, `INSERT INTO intels (id, created_at, kind, value, source, severity, matched_count)
SELECT gen_random_uuid(), now(), 'hash', md5(n::text), 'manual', 4, 0 FROM generate_series(1, $1) n`, intel.MaxExport+1); err != nil {
		t.Fatal(err)
	}
	if w := get(tokenA, "?format=csv", etag); w.Code != 503 || w.Header().Get("ETag") != "" {
		t.Errorf("超限应回 503: %d", w.Code)
	}
	if w := get(tokenA, "?kinds=ip", ""); w.Code != 200 {
		t.Errorf("收窄范围后应可用: %d", w.Code)
	}

	// 和其他读接口共用按集成的限流
	limited := false
	for range 30 {
		r := httptest.NewRequest("GET", "/api/integration/v1/intel?kinds=ip", nil)
		r.Header.Set("Authorization", "Bearer "+tokenA)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		limited = limited || w.Code == 429
	}
	if !limited {
		t.Error("没有限流")
	}
}
