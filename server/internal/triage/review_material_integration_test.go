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
		}, nil, []string{"## 登录归属"}},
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
	for _, want := range []string{"KEY_FACT", "CITED_DECISION", "因篇幅未列出的有效事实", "FAR_ROLE", "资产角色 far", "F-00000000", "## 告警明细"} {
		if !strings.Contains(got, want) {
			t.Errorf("材料缺少 %q", want)
		}
	}
	for _, no := range []string{"OTHER_GROUP", "RETIRED_FACT"} {
		if strings.Contains(got, no) {
			t.Errorf("材料不应出现 %q", no)
		}
	}
	mismatch := strings.Index(got, "与本事件的主机和登录身份对不上的事实")
	if mismatch < 0 || strings.Index(got, "FAR_ROLE") < mismatch {
		t.Error("别的主机的事实只能列在「对不上」一节")
	}
	missing := got[strings.Index(got, "没有给出内容的事实编号"):]
	for _, want := range []string{ref(hidden), ref(retired), "F-00000000"} {
		if !strings.Contains(strings.SplitN(missing, "\n", 2)[0], want) {
			t.Errorf("应写明 %s 没有内容", want)
		}
	}
	if strings.Contains(missing, "CITED_DECISION") {
		t.Error("引用到的事实不应算作缺失")
	}
}
