//go:build integration

package triage

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/alert"
	"openxdr/server/internal/authevents"
	"openxdr/server/internal/facts"
	"openxdr/server/internal/testdb"
)

const reviewKey = "SHA256:mtwVQQEIr75wGTFfVAuMn6y/LsfD5ULsqChRXqfXqJY"

type reviewFixture struct {
	db    *ent.Client
	sql   *sql.DB
	e     *Engine
	group *ent.Group
	host  *ent.Asset
	inc   *ent.Incident
	now   time.Time
}

func newReviewFixture(t *testing.T) *reviewFixture {
	ctx, db := testdb.New(t)
	raw, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	f := &reviewFixture{db: db, sql: raw, now: time.Now().UTC().Truncate(time.Second)}
	f.group = db.Group.Create().SetName("g").SaveX(ctx)
	f.host = db.Asset.Create().SetHostname("web").SetGroupID(f.group.ID).SaveX(ctx)
	f.inc = db.Incident.Create().SetStatus("open").SetCreatedAt(f.now).SetGraph([]byte(`{}`)).SaveX(ctx)
	f.e = &Engine{DB: db, SQL: raw, investigationID: f.inc.ID}
	return f
}

// alert 一条带 login_session 的进程告警，source 决定事件由谁上报
func (f *reviewFixture) alert(t *testing.T, source, srcIP string) {
	raw := fmt.Sprintf(`{"process":{"cmd_line":"id"},"login_session":{"user":"ops","src_ip":%q,"auth_method":"publickey","key_fp":%q}}`, srcIP, reviewKey)
	ev := f.db.Event.Create().SetTs(f.now).SetClassUID(1007).SetSource(source).SetAssetID(f.host.ID).SetRaw(json.RawMessage(raw)).SaveX(t.Context())
	f.db.Alert.Create().SetTs(f.now).SetEventID(ev.ID).SetRuleID(uuid.NewString()).SetSeverity(4).SetAssetID(f.host.ID).SetIncidentID(f.inc.ID).ExecX(t.Context())
}

// sshd 平台单独收到的一条 sshd 登录成功事件
func (f *reviewFixture) sshd(t *testing.T, srcIP string, at time.Time) {
	raw := fmt.Sprintf(`{"status_id":1,"user":{"name":"ops"},"service":{"name":"sshd"},"login_session":{"user":"ops","src_ip":%q,"auth_method":"publickey","key_fp":%q}}`, srcIP, reviewKey)
	ev := f.db.Event.Create().SetTs(at).SetClassUID(3002).SetSource("agent").SetAssetID(f.host.ID).SetRaw(json.RawMessage(raw)).SaveX(t.Context())
	if err := authevents.Record(t.Context(), f.sql, ev.ID, f.host.ID, at, 3002, "agent", "linux", "ops", []byte(raw)); err != nil {
		t.Fatal(err)
	}
}

func (f *reviewFixture) material(t *testing.T, summary string) string {
	text, err := f.e.adversarialMaterial(t.Context(), f.inc, map[string]any{"verdict": "benign", "summary": summary}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return truncateUTF8Bytes(text, adversarialLedgerBudget+adversarialContextBudget)
}

func TestReviewMaterialLogin(t *testing.T) {
	const confirmed, bare = "平台另收到同一身份的 sshd 登录成功事件", "仅有进程事件上的标记"
	for _, tc := range []struct {
		name     string
		prepare  func(*testing.T, *reviewFixture)
		contains []string
		absent   []string
	}{
		{"对得上登录事件", func(t *testing.T, f *reviewFixture) {
			f.alert(t, "agent", "10.0.0.9")
			f.sshd(t, "10.0.0.9", f.now.Add(-time.Minute))
		}, []string{"## 登录归属", "来源 10.0.0.9", reviewKey, confirmed, "不证明行为获授权"}, []string{bare}},
		{"登录事件来自别的地址", func(t *testing.T, f *reviewFixture) {
			f.alert(t, "agent", "10.0.0.9")
			f.sshd(t, "10.0.0.8", f.now.Add(-time.Minute))
		}, []string{bare}, []string{confirmed}},
		{"登录事件太早", func(t *testing.T, f *reviewFixture) {
			f.alert(t, "agent", "10.0.0.9")
			f.sshd(t, "10.0.0.9", f.now.Add(-25*time.Hour))
		}, []string{bare}, []string{confirmed}},
		{"非 agent 事件自称的登录不算", func(t *testing.T, f *reviewFixture) {
			f.alert(t, "syslog", "10.0.0.9")
			f.sshd(t, "10.0.0.9", f.now.Add(-time.Minute))
		}, []string{"明细里的 1 条告警都没有平台记录的登录归属"}, []string{"来源 10.0.0.9", confirmed}},
		{"没有归属的告警照实计数", func(t *testing.T, f *reviewFixture) {
			f.alert(t, "agent", "10.0.0.9")
			f.alert(t, "syslog", "10.0.0.9")
		}, []string{"另有 1 条告警没有登录归属"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newReviewFixture(t)
			tc.prepare(t, f)
			got := f.material(t, "s")
			for _, want := range tc.contains {
				if !strings.Contains(got, want) {
					t.Errorf("材料缺少 %q：%s", want, got)
				}
			}
			for _, no := range tc.absent {
				if strings.Contains(got, no) {
					t.Errorf("材料不应出现 %q：%s", no, got)
				}
			}
		})
	}
}

// 事实再多，对得上登录的钥匙与候选引用的决定都要在材料里；引用了别的主机、别的组或编造的编号要看得出来
func TestReviewMaterialFacts(t *testing.T) {
	ctx := t.Context()
	f := newReviewFixture(t)
	other := f.db.Group.Create().SetName("other").SaveX(ctx)
	far := f.db.Asset.Create().SetHostname("far").SetGroupID(f.group.ID).SaveX(ctx)
	add := func(kind, subject, content string) *ent.FactCreate {
		return f.db.Fact.Create().SetKind(kind).SetSubject(subject).SetContent(content).SetCreatedBy("admin")
	}
	for i := range 250 {
		add("decision", fmt.Sprint("d", i), strings.Repeat("无关决定", 40)).SetCreatedAt(f.now.Add(-time.Hour)).ExecX(ctx)
	}
	cited := add("decision", "巡检", "CITED_DECISION").SaveX(ctx)
	add("key", reviewKey, "KEY_FACT").SaveX(ctx)
	elsewhere := add("asset_role", "", "FAR_ROLE").SetAssetID(far.ID).SetGroupID(f.group.ID).SaveX(ctx)
	hidden := add("decision", "别组", "OTHER_GROUP").SetGroupID(other.ID).SaveX(ctx)
	retired := add("decision", "停用", "RETIRED_FACT").SetRetiredAt(f.now).SaveX(ctx)
	f.alert(t, "agent", "10.0.0.9")

	ref := func(x *ent.Fact) string { return facts.Ref("F", x.ID) }
	got := f.material(t, fmt.Sprintf("依据 %s %s %s %s F-00000000", ref(cited), ref(elsewhere), ref(hidden), ref(retired)))
	for _, want := range []string{"KEY_FACT", "CITED_DECISION", "因篇幅未列出的有效事实", "FAR_ROLE", "资产角色 far", "F-00000000", "条数超过读取上限", "## 告警明细"} {
		if !strings.Contains(got, want) {
			t.Errorf("材料缺少 %q", want)
		}
	}
	for _, no := range []string{"OTHER_GROUP", "RETIRED_FACT"} {
		if strings.Contains(got, no) {
			t.Errorf("材料不应出现 %q", no)
		}
	}
	mismatch := strings.Index(got, "## 没有与本事件对上的引用事实")
	if mismatch < 0 || strings.Index(got, "FAR_ROLE") < mismatch {
		t.Error("别的主机的事实只能列在「对不上」一节")
	}
	missing, _, _ := strings.Cut(got[strings.Index(got, "查不到有效内容的事实编号"):], "\n")
	for _, want := range []string{ref(hidden), ref(retired), "F-00000000"} {
		if !strings.Contains(missing, want) {
			t.Errorf("应写明 %s 没有内容", want)
		}
	}
	if strings.Contains(missing, ref(cited)) {
		t.Error("引用到的事实不应算作缺失")
	}
}

// 外部来源的事件体能带同名字段：自称的登录不能匹配任何钥匙、通道或意图，主研判与复核材料都一样
func TestForeignLoginMatchesNothing(t *testing.T) {
	for _, tc := range []struct {
		source string
		want   bool
	}{{"agent", true}, {"syslog", false}, {"sensor", false}, {"connector:x", false}} {
		t.Run(tc.source, func(t *testing.T) {
			ctx := t.Context()
			f := newReviewFixture(t)
			f.db.Fact.Create().SetKind("key").SetSubject(reviewKey).SetContent("KEY_FACT").SetCreatedBy("admin").ExecX(ctx)
			f.db.Fact.Create().SetKind("channel").SetSubject("10.0.0.0/24").SetContent("CHANNEL_FACT").SetCreatedBy("admin").ExecX(ctx)
			f.db.Intent.Create().SetCreatedAt(f.now).SetCreatedBy("INTENT_OWNER").SetKeyFingerprint(reviewKey).SetSourceAddr("10.0.0.9").
				SetAssetIds([]uuid.UUID{f.host.ID}).SetCategory("deploy").SetStartsAt(f.now.Add(-time.Hour)).SetExpiresAt(f.now.Add(time.Hour)).ExecX(ctx)
			f.alert(t, tc.source, "10.0.0.9")
			main, _, err := f.e.buildContextParts(ctx, f.inc, false)
			if err != nil {
				t.Fatal(err)
			}
			for name, text := range map[string]string{"主研判": main.triage(), "复核": f.material(t, "s")} {
				for _, mark := range []string{"KEY_FACT", "CHANNEL_FACT", "INTENT_OWNER"} {
					if strings.Contains(text, mark) != tc.want {
						t.Errorf("%s材料里 %s 出现与否应为 %v", name, mark, tc.want)
					}
				}
			}
		})
	}
}

// 候选引用再多，与本次登录、本主机对上的事实也有固定额度；跳过的长条不占篇幅
func TestReviewMaterialReservesMatchingFacts(t *testing.T) {
	ctx := t.Context()
	f := newReviewFixture(t)
	add := func(kind, subject, content string) *ent.FactCreate {
		return f.db.Fact.Create().SetKind(kind).SetSubject(subject).SetContent(content).SetCreatedBy("admin")
	}
	var cited []string
	for i := range 30 {
		cited = append(cited, facts.Ref("F", add("decision", fmt.Sprint("d", i), strings.Repeat("被引用的决定", 20)).SaveX(ctx).ID))
	}
	add("key", reviewKey, "KEY_FACT").ExecX(ctx)
	add("asset_role", "", strings.Repeat("长", 990)).SetAssetID(f.host.ID).SetGroupID(f.group.ID).SetCreatedAt(f.now.Add(-time.Hour)).ExecX(ctx)
	add("asset_role", "", "HOST_ROLE").SetAssetID(f.host.ID).SetGroupID(f.group.ID).SetCreatedAt(f.now).ExecX(ctx)
	f.alert(t, "agent", "10.0.0.9")
	got := f.material(t, strings.Join(cited, " "))
	for _, want := range []string{"KEY_FACT", "HOST_ROLE", "被引用的决定", "因篇幅未列出的有效事实"} {
		if !strings.Contains(got, want) {
			t.Errorf("材料缺少 %q", want)
		}
	}
}

// 最相关的一条自己就超过预留额时也要留住，总篇幅不变
func TestReviewMaterialKeepsLongestHostFact(t *testing.T) {
	ctx := t.Context()
	f := newReviewFixture(t)
	role := strings.Repeat("长", 1000)
	f.db.Fact.Create().SetKind("asset_role").SetAssetID(f.host.ID).SetGroupID(f.group.ID).SetContent(role).SetCreatedBy("admin").ExecX(ctx)
	var cited []string
	for i := range 30 {
		x := f.db.Fact.Create().SetKind("decision").SetSubject(fmt.Sprint("d", i)).SetGroupID(f.group.ID).
			SetContent(strings.Repeat("被引用的决定", 20)).SetCreatedBy("admin").SaveX(ctx)
		cited = append(cited, facts.Ref("F", x.ID))
	}
	f.alert(t, "agent", "10.0.0.9")
	if got := f.material(t, strings.Join(cited, " ")); !strings.Contains(got, role) || !strings.Contains(got, "被引用的决定") {
		t.Errorf("主机角色与放得下的引用都应保留")
	}
	alerts, err := f.e.sampleAlerts(ctx, 50, alert.IncidentIDEQ(f.inc.ID), representatives(f.inc.ID, uuid.Nil), true)
	if err != nil {
		t.Fatal(err)
	}
	b, scope := f.e.relatedFacts(ctx, alerts)
	kept, omitted := pickFacts(b.Facts, scope.hostnames, cited)
	size := 0
	for _, x := range kept {
		size += len(facts.Line(x, scope.hostnames))
	}
	if size > reviewFactsBudget || len(kept)+len(omitted) != 31 {
		t.Errorf("事实共 %d 字节，列出 %d 条、省略 %d 条", size, len(kept), len(omitted))
	}
}

// 不带指纹的登录不参与钥匙与通道的核对：不能当依据，也不能写成通道与它无关
func TestReviewMaterialKeylessLogin(t *testing.T) {
	const note = "明细里有 1 条告警的登录没有公钥指纹"
	ctx := t.Context()
	f := newReviewFixture(t)
	channel := f.db.Fact.Create().SetKind("channel").SetSubject("10.0.0.0/24").SetContent("CHANNEL_FACT").SetCreatedBy("admin").SaveX(ctx)
	raw := json.RawMessage(`{"process":{"cmd_line":"id"},"login_session":{"user":"ops","src_ip":"10.0.0.9","auth_method":"password"}}`)
	ev := f.db.Event.Create().SetTs(f.now).SetClassUID(1007).SetSource("agent").SetAssetID(f.host.ID).SetRaw(raw).SaveX(ctx)
	f.db.Alert.Create().SetTs(f.now).SetEventID(ev.ID).SetRuleID("r").SetSeverity(4).SetAssetID(f.host.ID).SetIncidentID(f.inc.ID).ExecX(ctx)
	got := f.material(t, facts.Ref("F", channel.ID))
	heading := strings.Index(got, "## 没有与本事件对上的引用事实")
	if !strings.Contains(got, note) || !strings.Contains(got, "没有参与钥匙、通道与意图的核对") {
		t.Errorf("应写明口令登录没有参与核对：%s", got)
	}
	if heading < 0 || strings.Index(got, "CHANNEL_FACT") < heading || strings.Contains(got, "对不上") {
		t.Errorf("通道只能列在没有对上的一节，也不能断言对不上：%s", got)
	}

	f = newReviewFixture(t)
	f.alert(t, "agent", "10.0.0.9")
	if strings.Contains(f.material(t, "s"), "没有公钥指纹") {
		t.Error("登录都带指纹时不应出现这条说明")
	}
}

// 因条数上限没取到的引用，核对后按对得上算；核对个数有上限，没核对的要写明
func TestReviewMaterialCitedBeyondLimit(t *testing.T) {
	ctx := t.Context()
	f := newReviewFixture(t)
	add := func(content string, at time.Time) *ent.Fact {
		return f.db.Fact.Create().SetKind("decision").SetSubject("d").SetContent(content).SetCreatedBy("admin").SetCreatedAt(at).SaveX(ctx)
	}
	for range 205 {
		add("无关", f.now.Add(-time.Hour))
	}
	last := add("LATE_DECISION", f.now)
	f.alert(t, "agent", "10.0.0.9")
	cited := []string{facts.Ref("F", last.ID)}
	for i := range 24 {
		cited = append(cited, fmt.Sprintf("F-%08x", i))
	}
	got := f.material(t, strings.Join(cited, " "))
	if !strings.Contains(got, "LATE_DECISION") || strings.Contains(got, "登录对上的事实") {
		t.Errorf("没赶上条数上限的引用应照常列出，不能写成对不上：%s", got)
	}
	if !strings.Contains(got, "另有 5 个未核对") {
		t.Errorf("应写明没核对的编号数")
	}
}

func TestLoginPartStatesGaps(t *testing.T) {
	f := newReviewFixture(t)
	for i := range 10 {
		f.alert(t, "agent", fmt.Sprintf("10.0.1.%d", i+1))
	}
	f.alert(t, "agent", "10.0.1.10")
	alerts, err := f.e.sampleAlerts(t.Context(), 50, alert.IncidentIDEQ(f.inc.ID), representatives(f.inc.ID, uuid.Nil), true)
	if err != nil {
		t.Fatal(err)
	}
	// 同一秒的告警先后不定，未列出的可能含有两条告警的那个身份
	got := f.e.loginPart(t.Context(), alerts, 40)
	head, _, _ := strings.Cut(got, "- 主机 ")
	for _, want := range []string{"事件共 40 条告警，本节只覆盖明细中的 11 条", "共 10 个登录身份，下面只列 8 个；另有 2 个身份", "条告警未列出也未核对", "代表事件", "时钟容差"} {
		if !strings.Contains(head, want) {
			t.Errorf("汇总应在最前并含 %q：%s", want, got)
		}
	}
	if n := strings.Count(got, "- 主机 "); n != reviewLogins {
		t.Errorf("应列 %d 个身份：%d", reviewLogins, n)
	}
}
