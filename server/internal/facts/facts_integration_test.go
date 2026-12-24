//go:build integration

package facts

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/auditlog"
	"openxdr/server/ent/fact"
	"openxdr/server/internal/testdb"
)

const royal = "SHA256:mtwVQQEIr75wGTFfVAuMn6y/LsfD5ULsqChRXqfXqJY"

func TestIntentOwnershipAndCoverage(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("g").SaveX(ctx)
	other := db.Group.Create().SetName("other").SaveX(ctx)
	host := db.Asset.Create().SetHostname("dd").SetGroupID(g.ID).SaveX(ctx)
	far := db.Asset.Create().SetHostname("far").SetGroupID(g.ID).SaveX(ctx)
	now := time.Now().UTC().Truncate(time.Second)
	kei, mallory := "integration:kei", "user:mallory"
	db.Fact.Create().SetKind("key").SetSubject(royal).SetHolder(kei).SetContent("凯伊运维钥匙").SetCreatedBy("admin").ExecX(ctx)
	db.Fact.Create().SetKind("channel").SetSubject("10.66.1.3/32").SetHolder(kei).SetContent("WireGuard 出口").SetCreatedBy("admin").ExecX(ctx)
	// 过期、停用、别的组的事实都不生效
	db.Fact.Create().SetKind("asset_role").SetAssetID(host.ID).SetGroupID(g.ID).SetContent("WAF").SetCreatedBy("admin").ExecX(ctx)
	db.Fact.Create().SetKind("decision").SetSubject("备份").SetGroupID(g.ID).SetContent("过期").SetCreatedBy("admin").SetExpiresAt(now.Add(-time.Hour)).ExecX(ctx)
	db.Fact.Create().SetKind("decision").SetSubject("备份").SetGroupID(g.ID).SetContent("停用").SetCreatedBy("admin").SetRetiredAt(now).ExecX(ctx)
	db.Fact.Create().SetKind("decision").SetSubject("别组").SetGroupID(other.ID).SetContent("别组").SetCreatedBy("admin").ExecX(ctx)
	all := func(uuid.UUID) bool { return true }
	req := IntentRequest{KeyFingerprint: royal, SourceAddr: "10.66.1.3", Assets: []uuid.UUID{host.ID}, Category: "deploy", StartsAt: now, Duration: time.Hour}

	if _, err := Register(ctx, db, mallory, "", req, all, nil, now); !errors.Is(err, ErrNotOwner) {
		t.Fatalf("别人名下的通道不能登记：%v", err)
	}
	bad := req
	bad.SourceAddr = "10.66.1.161"
	if _, err := Register(ctx, db, kei, "", bad, all, nil, now); !errors.Is(err, ErrNotOwner) {
		t.Fatalf("来源不在名下通道里不能登记：%v", err)
	}
	for name, mut := range map[string]func(*IntentRequest){
		"超时长":   func(r *IntentRequest) { r.Duration = 5 * time.Hour },
		"没主机":   func(r *IntentRequest) { r.Assets = nil },
		"未知用途":  func(r *IntentRequest) { r.Category = "anything" },
		"补登太晚":  func(r *IntentRequest) { r.StartsAt = now.Add(-3 * time.Hour) },
		"预登记将来": func(r *IntentRequest) { r.StartsAt = now.Add(time.Hour) },
	} {
		r := req
		mut(&r)
		var inv ErrInvalid
		if _, err := Register(ctx, db, kei, "", r, all, nil, now); !errors.As(err, &inv) {
			t.Errorf("%s 应被拒绝：%v", name, err)
		}
	}
	if _, err := Register(ctx, db, kei, "", req, func(uuid.UUID) bool { return false }, nil, now); !errors.Is(err, ErrForbiddenHost) {
		t.Fatalf("没有主机权限不能登记：%v", err)
	}
	var notes []string
	notify := func(_ context.Context, title, body, _ string) error { notes = append(notes, title+body); return nil }
	in, err := Register(ctx, db, kei, "10.66.1.3", req, all, notify, now)
	if err != nil || in.Late || len(notes) != 1 || !strings.Contains(notes[0], "dd") {
		t.Fatalf("登记应成功并推送：%v %+v %v", err, in, notes)
	}
	if mapped, err := Register(ctx, db, kei, "", IntentRequest{KeyFingerprint: royal, SourceAddr: " ::ffff:10.66.1.3 ", Assets: []uuid.UUID{far.ID}, Category: "deploy", StartsAt: now, Duration: time.Hour}, all, nil, now); err != nil || mapped.SourceAddr != "10.66.1.3" {
		t.Fatalf("来源应规范化后存储：%v %+v", err, mapped)
	} else {
		db.Intent.DeleteOneID(mapped.ID).ExecX(ctx) // 只验存储，不影响下面的覆盖判定
	}
	late := req
	late.StartsAt = now.Add(-90 * time.Minute)
	late.Duration = 3 * time.Hour
	if in, err := Register(ctx, db, kei, "", late, all, nil, now); err != nil || !in.Late {
		t.Fatalf("2 小时内可以补登并标记：%v", err)
	}

	logins := []Login{
		{KeyFP: royal, SrcIP: "10.66.1.3", AssetID: host.ID, At: now.Add(10 * time.Minute)},   // 覆盖
		{KeyFP: royal, SrcIP: "10.66.1.161", AssetID: host.ID, At: now.Add(10 * time.Minute)}, // 来源不对
		{KeyFP: royal, SrcIP: "10.66.1.3", AssetID: far.ID, At: now.Add(10 * time.Minute)},    // 主机不对
		{KeyFP: royal, SrcIP: "10.66.1.3", AssetID: host.ID, At: now.Add(2 * time.Hour)},      // 时间窗外
	}
	b, err := Lookup(ctx, db, []uuid.UUID{g.ID}, []uuid.UUID{host.ID, far.ID}, logins, now)
	if err != nil {
		t.Fatal(err)
	}
	matched := map[uuid.UUID]int{}
	for _, m := range b.Intents {
		if m.Login.SrcIP != "10.66.1.3" || m.Login.AssetID != host.ID {
			t.Fatalf("不该覆盖：%+v", m.Login)
		}
		matched[m.Intent.ID]++
	}
	if len(b.Intents) != 2 {
		t.Fatalf("正常登记与补登各覆盖一次：%d", len(b.Intents))
	}
	var kinds []string
	for _, f := range b.Facts {
		kinds = append(kinds, f.Kind+":"+f.Content)
	}
	if got := strings.Join(kinds, ","); got != "key:凯伊运维钥匙,channel:WireGuard 出口,asset_role:WAF" {
		t.Fatalf("只取有效、本组、相关的事实：%s", got)
	}
	text := Render(b, map[uuid.UUID]string{host.ID: "dd"})
	if !strings.Contains(text, "事后补登") || !strings.Contains(text, "部署发布") || strings.Contains(text, in.Note+"x") {
		t.Fatalf("渲染不对：%s", text)
	}
	if err := Cite(ctx, db, b, now); err != nil {
		t.Fatal(err)
	}
	if n := db.Fact.Query().Where(fact.CitedCountEQ(1)).CountX(ctx); n != 3 {
		t.Fatalf("被引用的三条事实各记一次：%d", n)
	}

	// 提前结束的意图到结束为止：正常那条结束后只剩补登的一条
	db.Intent.UpdateOneID(in.ID).SetEndedAt(now.Add(5 * time.Minute)).ExecX(ctx)
	b, _ = Lookup(ctx, db, []uuid.UUID{g.ID}, []uuid.UUID{host.ID}, logins[:1], now)
	if len(b.Intents) != 1 || !b.Intents[0].Intent.Late {
		t.Fatalf("提前结束的意图不再覆盖结束之后的登录：%+v", b.Intents)
	}
}

// 事实超过条数上限时，先保住与本次登录、本主机对得上的
func TestLookupKeepsMatchingFactsWithinLimit(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("g").SaveX(ctx)
	host := db.Asset.Create().SetHostname("web").SetGroupID(g.ID).SaveX(ctx)
	now := time.Now().UTC().Truncate(time.Second)
	for range 210 {
		db.Fact.Create().SetKind("decision").SetSubject("x").SetContent("无关").SetCreatedBy("admin").SetCreatedAt(now.Add(-time.Hour)).ExecX(ctx)
	}
	want := map[uuid.UUID]bool{
		db.Fact.Create().SetKind("key").SetSubject(royal).SetContent("钥匙").SetCreatedBy("admin").SaveX(ctx).ID:                                          true,
		db.Fact.Create().SetKind("channel").SetSubject("10.0.0.0/24").SetContent("通道").SetCreatedBy("admin").SaveX(ctx).ID:                              true,
		db.Fact.Create().SetKind("decision").SetSubject("本机").SetAssetID(host.ID).SetGroupID(g.ID).SetContent("本机").SetCreatedBy("admin").SaveX(ctx).ID: true,
	}
	b, err := Lookup(ctx, db, []uuid.UUID{g.ID}, []uuid.UUID{host.ID}, []Login{{KeyFP: royal, SrcIP: "10.0.0.9", AssetID: host.ID, At: now}}, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range b.Facts[:3] {
		if !want[f.ID] {
			t.Fatalf("前三条应是对得上的事实，得到 %s %s", f.Kind, f.Subject)
		}
	}
	if len(b.Facts) != 200 || !b.More {
		t.Fatalf("条数上限应为 200 并标明还有没取的：%d %v", len(b.Facts), b.More)
	}
}

// 对不上的通道再多，也不能把主机事实挤出条数上限
func TestLookupUnmatchedChannelsDoNotCrowdHostFacts(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("g").SaveX(ctx)
	host := db.Asset.Create().SetHostname("web").SetGroupID(g.ID).SaveX(ctx)
	now := time.Now().UTC().Truncate(time.Second)
	for i := range 210 {
		db.Fact.Create().SetKind("channel").SetSubject(fmt.Sprintf("10.9.%d.0/24", i)).SetContent("别的网段").SetCreatedBy("admin").SetCreatedAt(now.Add(-time.Hour)).ExecX(ctx)
	}
	db.Fact.Create().SetKind("channel").SetSubject("10.0.0.0/24").SetContent("通道").SetCreatedBy("admin").ExecX(ctx)
	db.Fact.Create().SetKind("asset_role").SetAssetID(host.ID).SetGroupID(g.ID).SetContent("角色").SetCreatedBy("admin").ExecX(ctx)
	b, err := Lookup(ctx, db, []uuid.UUID{g.ID}, []uuid.UUID{host.ID}, []Login{{KeyFP: royal, SrcIP: "10.0.0.9", AssetID: host.ID, At: now}}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Facts) != 2 || b.Facts[0].Content != "通道" || b.Facts[1].Content != "角色" || b.More {
		t.Fatalf("应只有对得上的通道与主机角色：%+v", b.Facts)
	}
}

// 登记了适用主机的钥匙与通道，只对那台主机上的登录成立；写进材料时指纹、网段与主机都要有
func TestLookupHostBoundLoginFacts(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("g").SaveX(ctx)
	web := db.Asset.Create().SetHostname("web").SetGroupID(g.ID).SaveX(ctx)
	other := db.Asset.Create().SetHostname("other").SetGroupID(g.ID).SaveX(ctx)
	now := time.Now().UTC().Truncate(time.Second)
	db.Fact.Create().SetKind("key").SetSubject(royal).SetAssetID(web.ID).SetContent("钥匙").SetCreatedBy("admin").ExecX(ctx)
	db.Fact.Create().SetKind("channel").SetSubject("10.0.0.0/24").SetAssetID(web.ID).SetContent("通道").SetCreatedBy("admin").ExecX(ctx)
	// 两台主机都涉事，登录只发生在其中一台
	for _, tc := range []struct {
		on   uuid.UUID
		want int
	}{{web.ID, 2}, {other.ID, 0}} {
		b, err := Lookup(ctx, db, []uuid.UUID{g.ID}, []uuid.UUID{web.ID, other.ID}, []Login{{KeyFP: royal, SrcIP: "10.0.0.9", AssetID: tc.on, At: now}}, now)
		if err != nil {
			t.Fatal(err)
		}
		if len(b.Facts) != tc.want {
			t.Fatalf("登录在 %s 时应有 %d 条，得到 %d", tc.on, tc.want, len(b.Facts))
		}
		if tc.want == 0 {
			continue
		}
		text := Render(b, map[uuid.UUID]string{web.ID: "web"})
		for _, want := range []string{"钥匙 " + royal + "（主机 web）", "通道 10.0.0.0/24（主机 web）"} {
			if !strings.Contains(text, want) {
				t.Errorf("材料缺少 %q：%s", want, text)
			}
		}
	}
}

// 意图通知过滤与文案：熟悉组合不推只留审计；五种陌生情形、撤销过的历史、超 30 天历史、查询失败与并发首次登记都推；
// 集成登记显示集成名称而非 integration:<uuid>，截止时刻按显示时区展示
func TestIntentNotifyFilteringAndFormatting(t *testing.T) {
	shanghai, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	prevTZ := DisplayLocation
	DisplayLocation = shanghai
	t.Cleanup(func() { DisplayLocation = prevTZ })

	ctx, db := testdb.New(t)
	owner := db.User.Create().SetUsername("owner").SetRole("admin").SetPasswordHash("x").SaveX(ctx)
	g := db.Group.Create().SetName("ops").SaveX(ctx)
	h1 := db.Asset.Create().SetHostname("web-1").SetGroupID(g.ID).SaveX(ctx)
	h2 := db.Asset.Create().SetHostname("web-2").SetGroupID(g.ID).SaveX(ctx)
	h3 := db.Asset.Create().SetHostname("db-1").SetGroupID(g.ID).SaveX(ctx)
	it := db.Integration.Create().SetName("巡检机器人").SetPurpose("运维登记").SetEnabled(true).SetOwnerID(owner.ID).SetScopes([]string{"intents:write"}).SaveX(ctx)
	holder := "integration:" + it.ID.String()

	const key1 = "SHA256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const key2 = "SHA256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	db.Fact.Create().SetKind("key").SetSubject(key1).SetHolder(holder).SetContent("主钥匙").SetCreatedBy("admin").ExecX(ctx)
	db.Fact.Create().SetKind("key").SetSubject(key2).SetHolder(holder).SetContent("备用钥匙").SetCreatedBy("admin").ExecX(ctx)
	db.Fact.Create().SetKind("channel").SetSubject("10.66.1.0/24").SetHolder(holder).SetContent("办公网段").SetCreatedBy("admin").ExecX(ctx)

	all := func(uuid.UUID) bool { return true }
	now := time.Date(2026, 12, 24, 2, 0, 0, 0, time.UTC)

	var notes []string
	var mu sync.Mutex
	notify := func(_ context.Context, _, body, _ string) error {
		mu.Lock()
		notes = append(notes, body)
		mu.Unlock()
		return nil
	}
	popNotes := func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := notes
		notes = nil
		return out
	}

	reqAt := func(at time.Time) IntentRequest {
		return IntentRequest{KeyFingerprint: key1, SourceAddr: "10.66.1.3", Assets: []uuid.UUID{h1.ID}, Category: "deploy", StartsAt: at, Duration: time.Hour}
	}

	// 1. 首次登记：必须推，显示集成名称、原因、北京时间与警示语
	if _, err := Register(ctx, db, holder, "10.66.1.3", reqAt(now), all, notify, now); err != nil {
		t.Fatal(err)
	}
	got := popNotes()
	if len(got) != 1 {
		t.Fatalf("首次登记应推送一次，实际 %d", len(got))
	}
	if strings.Contains(got[0], holder) {
		t.Fatalf("集成登记不应暴露原始标识 %s：%s", holder, got[0])
	}
	for _, want := range []string{"巡检机器人", "近 30 天首次登记", "10.66.1.3", "web-1", "12-24 11:00 (UTC+08:00)", "不是你认可的操作，请在总控结束它并更换凭据"} {
		if !strings.Contains(got[0], want) {
			t.Errorf("首次登记通知缺 %q：%s", want, got[0])
		}
	}

	// 2. 熟悉组合（同一登记人、同一钥匙、同一来源、已登记过全部主机）：不推，但仍写审计
	auditsBefore := db.AuditLog.Query().Where(auditlog.ActionEQ("intent_registered")).CountX(ctx)
	t2 := now.Add(time.Minute)
	if _, err := Register(ctx, db, holder, "10.66.1.3", reqAt(t2), all, notify, t2); err != nil {
		t.Fatal(err)
	}
	if got := popNotes(); len(got) != 0 {
		t.Fatalf("熟悉组合不应推送：%v", got)
	}
	if db.AuditLog.Query().Where(auditlog.ActionEQ("intent_registered")).CountX(ctx) != auditsBefore+1 {
		t.Fatal("熟悉组合跳过推送时仍必须留审计")
	}

	// 3. 新主机（含已有主机 web-1 与新主机 web-2）：推，并只点出新主机 web-2
	t3 := now.Add(2 * time.Minute)
	reqH12 := reqAt(t3)
	reqH12.Assets = []uuid.UUID{h1.ID, h2.ID}
	if _, err := Register(ctx, db, holder, "10.66.1.3", reqH12, all, notify, t3); err != nil {
		t.Fatal(err)
	}
	if got := popNotes(); len(got) != 1 || !strings.Contains(got[0], "首次出现主机 web-2") {
		t.Fatalf("新主机应推送并注明 web-2：%v", got)
	}

	// 再登记 [h1, h2]（已全部在 30 天内登记过）：熟悉不推
	t4 := now.Add(3 * time.Minute)
	reqH12.StartsAt = t4
	if _, err := Register(ctx, db, holder, "10.66.1.3", reqH12, all, notify, t4); err != nil {
		t.Fatal(err)
	}
	if got := popNotes(); len(got) != 0 {
		t.Fatalf("全部主机都已熟悉后不应推送：%v", got)
	}

	// 4. 新钥匙：推
	t5 := now.Add(4 * time.Minute)
	reqNewKey := reqAt(t5)
	reqNewKey.KeyFingerprint = key2
	if _, err := Register(ctx, db, holder, "10.66.1.3", reqNewKey, all, notify, t5); err != nil {
		t.Fatal(err)
	}
	if got := popNotes(); len(got) != 1 || !strings.Contains(got[0], "首次出现该钥匙") {
		t.Fatalf("新钥匙应推送：%v", got)
	}

	// 5. 新来源：推
	t6 := now.Add(5 * time.Minute)
	reqNewSrc := reqAt(t6)
	reqNewSrc.SourceAddr = "10.66.1.4"
	if _, err := Register(ctx, db, holder, "10.66.1.4", reqNewSrc, all, notify, t6); err != nil {
		t.Fatal(err)
	}
	if got := popNotes(); len(got) != 1 || !strings.Contains(got[0], "首次出现该来源地址") {
		t.Fatalf("新来源应推送：%v", got)
	}

	// 6. 新用途类别（同登记人、钥匙、来源、主机，但没用过「排障」）：推，原因写「首次用于「排障」」；再次用「排障」则熟悉不推
	tCat1 := now.Add(5*time.Minute + 30*time.Second)
	reqNewCat := reqAt(tCat1)
	reqNewCat.Category = "troubleshoot"
	if _, err := Register(ctx, db, holder, "10.66.1.3", reqNewCat, all, notify, tCat1); err != nil {
		t.Fatal(err)
	}
	if got := popNotes(); len(got) != 1 || !strings.Contains(got[0], "首次用于「排障」") {
		t.Fatalf("新用途类别应推送并注明原因：%v", got)
	}
	tCat2 := now.Add(5*time.Minute + 45*time.Second)
	reqNewCat.StartsAt = tCat2
	if _, err := Register(ctx, db, holder, "10.66.1.3", reqNewCat, all, notify, tCat2); err != nil {
		t.Fatal(err)
	}
	if got := popNotes(); len(got) != 0 {
		t.Fatalf("同一用途类别再次登记应算熟悉不推：%v", got)
	}

	// 7. 事后补登（即使钥匙、来源、主机、用途全都熟悉）：必须推
	t7 := now.Add(6 * time.Minute)
	reqLate := reqAt(t7.Add(-30 * time.Minute))
	reqLate.Duration = 2 * time.Hour
	if _, err := Register(ctx, db, holder, "10.66.1.3", reqLate, all, notify, t7); err != nil {
		t.Fatal(err)
	}
	if got := popNotes(); len(got) != 1 || !strings.Contains(got[0], "事后补登") {
		t.Fatalf("事后补登必须推送：%v", got)
	}

	// 7. 已被人工结束（撤销）的历史登记不能算作熟悉依据
	t8 := now.Add(7 * time.Minute)
	reqH3 := reqAt(t8)
	reqH3.Assets = []uuid.UUID{h3.ID}
	inH3, err := Register(ctx, db, holder, "10.66.1.3", reqH3, all, notify, t8)
	if err != nil {
		t.Fatal(err)
	}
	if got := popNotes(); len(got) != 1 {
		t.Fatalf("首次登记 db-1 应推：%v", got)
	}
	db.Intent.UpdateOneID(inH3.ID).SetEndedAt(now.Add(8 * time.Minute)).SetEndedBy("admin").ExecX(ctx)
	t9 := now.Add(9 * time.Minute)
	reqH3.StartsAt = t9
	if _, err := Register(ctx, db, holder, "10.66.1.3", reqH3, all, notify, t9); err != nil {
		t.Fatal(err)
	}
	if got := popNotes(); len(got) != 1 || !strings.Contains(got[0], "首次出现主机 db-1") {
		t.Fatalf("被人工撤销的历史不能算熟悉，应再次推送：%v", got)
	}

	// 8. 超过 30 天的历史不算熟悉依据；用户身份显示用户名而非 user:<用户名>
	bob := "user:bob"
	db.Fact.Create().SetKind("key").SetSubject(key1).SetHolder(bob).SetContent("bob 钥匙").SetCreatedBy("admin").ExecX(ctx)
	db.Fact.Create().SetKind("channel").SetSubject("10.66.1.3/32").SetHolder(bob).SetContent("bob 出口").SetCreatedBy("admin").ExecX(ctx)
	db.Intent.Create().SetCreatedAt(now.Add(-31 * 24 * time.Hour)).SetCreatedBy(bob).SetKeyFingerprint(key1).
		SetSourceAddr("10.66.1.3").SetAssetIds([]uuid.UUID{h1.ID}).SetCategory("deploy").
		SetStartsAt(now.Add(-31 * 24 * time.Hour)).SetExpiresAt(now.Add(-31*24*time.Hour + time.Hour)).ExecX(ctx)
	t10 := now.Add(10 * time.Minute)
	if _, err := Register(ctx, db, bob, "10.66.1.3", reqAt(t10), all, notify, t10); err != nil {
		t.Fatal(err)
	}
	if got := popNotes(); len(got) != 1 || !strings.Contains(got[0], "bob 登记运维意图") || strings.Contains(got[0], "user:bob") {
		t.Fatalf("超 30 天历史应推且显示用户名：%v", got)
	}

	// 9. 查询历史失败必须推，且不阻塞登记与审计
	prevQuery := queryRecentIntents
	queryRecentIntents = func(context.Context, *ent.Client, string, time.Time) ([]*ent.Intent, error) {
		return nil, errors.New("db hiccup")
	}
	t.Cleanup(func() { queryRecentIntents = prevQuery })
	t11 := now.Add(11 * time.Minute)
	if _, err := Register(ctx, db, holder, "10.66.1.3", reqAt(t11), all, notify, t11); err != nil {
		t.Fatalf("历史查询失败不应阻止登记：%v", err)
	}
	queryRecentIntents = prevQuery
	if got := popNotes(); len(got) != 1 || !strings.Contains(got[0], "历史记录查询失败") {
		t.Fatalf("历史查询失败必须推送：%v", got)
	}

	// 10. 并发首次登记：不能互相把对方当成历史导致全部静默
	conc := "user:conc"
	db.Fact.Create().SetKind("key").SetSubject(key1).SetHolder(conc).SetContent("conc 钥匙").SetCreatedBy("admin").ExecX(ctx)
	db.Fact.Create().SetKind("channel").SetSubject("10.66.1.3/32").SetHolder(conc).SetContent("conc 出口").SetCreatedBy("admin").ExecX(ctx)
	t12 := now.Add(12 * time.Minute)
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := Register(ctx, db, conc, "10.66.1.3", reqAt(t12), all, notify, t12)
			errs <- err
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("并发登记不应出错：%v", err)
		}
	}
	if got := popNotes(); len(got) == 0 {
		t.Fatal("并发首次登记绝不能全部静默")
	}
}
