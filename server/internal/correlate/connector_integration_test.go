//go:build integration

package correlate

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/event"
	"openxdr/server/internal/connector"
	"openxdr/server/internal/sigma"
	"openxdr/server/internal/testdb"
)

type connectorFixture struct {
	t   *testing.T
	ctx context.Context
	db  *ent.Client
	e   *Engine
	now time.Time
}

func newConnectorFixture(t *testing.T) *connectorFixture {
	ctx, db := testdb.New(t)
	return &connectorFixture{t, ctx, db, &Engine{DB: db, Rules: &sigma.Engine{}, Window: 5 * time.Minute, MaxGraphNodes: 50}, time.Now().UTC().Truncate(time.Microsecond)}
}

// add 一条连接器告警连同事件，asset 为空即没认出主机
func (f *connectorFixture) add(integration, group uuid.UUID, asset *uuid.UUID, scope, rule, extra string, ago time.Duration) *ent.Alert {
	f.t.Helper()
	raw := `{"metadata":{"correlation_scope":"` + scope + `"}` + extra + `}`
	ev := f.db.Event.Create().SetTs(f.now.Add(-ago)).SetClassUID(connector.ClassDetectionFinding).SetSource(connector.Source).
		SetNillableAssetID(asset).SetRaw(json.RawMessage(raw)).SaveX(f.ctx)
	return f.db.Alert.Create().SetTs(ev.Ts).SetEventID(ev.ID).SetRuleID(rule).SetSeverity(3).SetDetail("外部\n标题").
		SetNillableAssetID(asset).SetIntegrationID(integration).SetGroupID(group).SaveX(f.ctx)
}

func (f *connectorFixture) run() {
	f.t.Helper()
	if err := f.e.batch(f.ctx); err != nil {
		f.t.Fatal(err)
	}
}

func (f *connectorFixture) incident(al *ent.Alert) *ent.Incident {
	f.t.Helper()
	inc, err := f.db.Alert.GetX(f.ctx, al.ID).QueryIncident().Only(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	return inc
}

// 没认出主机的连接器告警只按平台写入的范围归并，同批与跨批（查库）两条路径口径一致
func TestConnectorBuckets(t *testing.T) {
	f := newConnectorFixture(t)
	i1, i2, g := uuid.New(), uuid.New(), uuid.New()
	first := f.add(i1, g, nil, "s1", "ext:a:1", "", 60*time.Second)
	same := f.add(i1, g, nil, "s1", "ext:a:2", "", 50*time.Second)
	other := f.add(i1, g, nil, "s2", "ext:a:1", "", 50*time.Second)
	bare1 := f.add(i1, g, nil, "", "ext:a:1", "", 50*time.Second)
	bare2 := f.add(i1, g, nil, "", "ext:a:1", "", 49*time.Second)
	unknown1 := f.db.Alert.Create().SetTs(f.now.Add(-48 * time.Second)).SetRuleID("r").SetSeverity(3).SaveX(f.ctx)
	f.run()
	later := f.add(i1, g, nil, "s1", "ext:a:3", "", 40*time.Second)
	foreign := f.add(i2, g, nil, "s1", "ext:b:1", "", 40*time.Second)
	bare3 := f.add(i1, g, nil, "", "ext:a:1", "", 40*time.Second)
	unknown2 := f.db.Alert.Create().SetTs(f.now.Add(-39 * time.Second)).SetRuleID("r2").SetSeverity(3).SaveX(f.ctx)
	f.run()

	if a := f.incident(first).ID; f.incident(same).ID != a || f.incident(later).ID != a {
		t.Fatal("同一范围应归入同一 incident")
	}
	if f.incident(unknown1).ID != f.incident(unknown2).ID {
		t.Fatal("原有 unknown 桶行为不应改变")
	}
	seen := map[uuid.UUID]bool{}
	for _, al := range []*ent.Alert{first, other, bare1, bare2, bare3, foreign, unknown1} {
		id := f.incident(al).ID
		if seen[id] {
			t.Fatalf("告警 %s 不该与别的范围合并", al.RuleID)
		}
		seen[id] = true
	}
	if title := *f.incident(first).Title; !strings.Contains(title, "外部 标题") || strings.Contains(title, "\n") {
		t.Fatalf("标题应取外部标题并压成一行：%q", title)
	}
}

func TestConnectorGraphNodes(t *testing.T) {
	f := newConnectorFixture(t)
	i, g := uuid.New(), uuid.New()
	conn := f.add(i, g, nil, "c", "ext:a:1", `,"src_endpoint":{"ip":"198.51.100.2"},"dst_endpoint":{"ip":"10.0.0.2","port":80}`, time.Minute)
	find := f.add(i, g, nil, "f", "ext:a:1", `,"finding_info":{"title":"控制台异常登录"},"process":{"name":"evil"}`, time.Minute)
	f.run()
	if graph := string(f.incident(conn).Graph); !strings.Contains(graph, `"connection"`) || !strings.Contains(graph, "10.0.0.2") {
		t.Fatalf("有端点应画成连接：%s", graph)
	}
	if graph := string(f.incident(find).Graph); !strings.Contains(graph, `"finding"`) || !strings.Contains(graph, "控制台异常登录") || strings.Contains(graph, "evil") {
		t.Fatalf("没有端点应画成发现：%s", graph)
	}
}

// 连接器先报过同一条规则，第一方随后的同规则告警仍是新证据，须触发重研判
func TestConnectorDoesNotMaskFirstPartyEvidence(t *testing.T) {
	f := newConnectorFixture(t)
	g := f.db.Group.Create().SetName("g").SaveX(f.ctx)
	host := f.db.Asset.Create().SetHostname("web").SetGroupID(g.ID).SaveX(f.ctx)
	rule := "intel:ip:203.0.113.9"
	ext := f.add(uuid.New(), g.ID, &host.ID, "", rule, "", 2*time.Minute)
	f.run()
	inc := f.incident(ext)
	f.db.Incident.UpdateOne(inc).SetStatus("triaged").SetTriagedAt(f.now.Add(-time.Minute)).ClearEvidenceAt().ClearUrgentAt().
		SetAiVerdict(json.RawMessage(`{"verdict":"suspicious"}`)).ExecX(f.ctx)
	ev := f.db.Event.Create().SetTs(f.now.Add(-30 * time.Second)).SetClassUID(4001).SetSource("agent").SetAssetID(host.ID).
		SetRaw(json.RawMessage(`{"dst_endpoint":{"ip":"203.0.113.9"}}`)).SaveX(f.ctx)
	own := f.db.Alert.Create().SetTs(ev.Ts).SetEventID(ev.ID).SetAssetID(host.ID).SetRuleID(rule).SetSeverity(3).SaveX(f.ctx)
	f.run()
	if got := f.incident(own); got.ID != inc.ID || got.EvidenceAt == nil {
		t.Fatalf("第一方命中应并入并记为新证据：同一事件=%v evidence_at=%v", got.ID == inc.ID, got.EvidenceAt)
	}
}

// 会跨主机、跨组并案的两条路都不认连接器：它的告警不能当对端，它报来的会话也不能把主机串起来
func TestConnectorDoesNotBridgeHosts(t *testing.T) {
	f := newConnectorFixture(t)
	g1 := f.db.Group.Create().SetName("g1").SaveX(f.ctx)
	g2 := f.db.Group.Create().SetName("g2").SaveX(f.ctx)
	a := f.db.Asset.Create().SetHostname("a").SetGroupID(g1.ID).SetIPAddrs([]string{"10.0.0.1"}).SaveX(f.ctx)
	b := f.db.Asset.Create().SetHostname("b").SetGroupID(g1.ID).SetIPAddrs([]string{"10.0.0.2"}).SaveX(f.ctx)
	c := f.db.Asset.Create().SetHostname("c").SetGroupID(g2.ID).SetIPAddrs([]string{"10.0.0.3"}).SaveX(f.ctx)
	own := func(host *ent.Asset, rule string, class int, raw string, ago time.Duration) *ent.Alert {
		ev := f.db.Event.Create().SetTs(f.now.Add(-ago)).SetClassUID(class).SetSource("agent").SetAssetID(host.ID).SetRaw(json.RawMessage(raw)).SaveX(f.ctx)
		return f.db.Alert.Create().SetTs(ev.Ts).SetEventID(ev.ID).SetAssetID(host.ID).SetRuleID(rule).SetSeverity(3).SaveX(f.ctx)
	}
	login := `{"activity_id":1,"status_id":1,"src_endpoint":{"ip":"10.0.0.1"},"user":{"name":"root"}}`

	ext := f.add(uuid.New(), g1.ID, &a.ID, "", "ext:a:1", "", 2*time.Minute)
	victim := own(c, "login-rule", 3002, login, time.Minute)
	f.run()
	if f.incident(ext).ID == f.incident(victim).ID {
		t.Fatal("别组的第一方告警并进了连接器的 incident")
	}

	first := own(a, "proc-rule", 1007, `{"process":{"cmd_line":"x"}}`, 50*time.Second)
	f.db.Event.Create().SetTs(f.now.Add(-45 * time.Second)).SetClassUID(4001).SetSource(connector.Source).SetAssetID(a.ID).
		SetConnTuple("tcp:10.0.0.1:1000>10.0.0.2:22").SetRaw(json.RawMessage(`{}`)).SaveX(f.ctx)
	second := own(b, "proc-rule", 1007, `{"process":{"cmd_line":"y"}}`, 40*time.Second)
	third := f.add(uuid.New(), g1.ID, &b.ID, "", "ext:b:1", "", 39*time.Second)
	f.run()
	if id := f.incident(first).ID; f.incident(second).ID == id || f.incident(third).ID == id {
		t.Fatal("连接器报来的会话把两台主机串进了同一个 incident")
	}
}

// 连接器告警并入第一方事件只算普通新证据：换规则名、抬级别都不触发立即重研判，也不替事件续期
func TestConnectorCannotRushOrHoldOwnIncident(t *testing.T) {
	f := newConnectorFixture(t)
	g := f.db.Group.Create().SetName("g").SaveX(f.ctx)
	host := f.db.Asset.Create().SetHostname("web").SetGroupID(g.ID).SaveX(f.ctx)
	integration := uuid.New()
	own := f.db.Alert.Create().SetTs(f.now.Add(-12 * time.Minute)).SetAssetID(host.ID).SetRuleID("own").SetSeverity(2).SaveX(f.ctx)
	f.run()
	inc := f.incident(own)
	f.db.Incident.UpdateOne(inc).SetStatus("triaged").SetTriagedAt(f.now.Add(-11 * time.Minute)).ClearEvidenceAt().ClearUrgentAt().
		SetAiVerdict(json.RawMessage(`{"verdict":"suspicious"}`)).ExecX(f.ctx)
	joined := f.add(integration, g.ID, &host.ID, "", "ext:a:1", "", 8*time.Minute)
	f.run()
	if got := f.incident(joined); got.ID != inc.ID || got.EvidenceAt == nil || got.UrgentAt != nil {
		t.Fatalf("应并入、记新证据、不算紧急：%+v", got)
	}
	// 距第一方告警已超过窗口，中间只有连接器告警：另开事件。分两次跑覆盖批内与查库两条路径
	late := f.add(integration, g.ID, &host.ID, "", "ext:a:2", "", 5*time.Minute)
	f.run()
	if got := f.incident(late); got.ID == inc.ID {
		t.Fatal("连接器告警不应替第一方事件续期")
	}
	next := f.add(integration, g.ID, &host.ID, "", "ext:a:3", "", time.Minute)
	f.run()
	if f.incident(next).ID != f.incident(late).ID {
		t.Fatal("只含连接器告警的事件应照常续期")
	}
}

// 没认出主机时，不同访客打同一网站的同一条规则，隔多久都并进同一起未结案事件；换网站、规则、集成或组都另开
func TestConnectorSiteRecurrence(t *testing.T) {
	f := newConnectorFixture(t)
	f.e.RecurSpan = 24 * time.Hour
	i1, i2, g := uuid.New(), uuid.New(), uuid.New()
	add := func(integration uuid.UUID, client, site, rule string, ago time.Duration) *ent.Alert {
		al := f.add(integration, g, nil, client, rule, "", ago)
		f.db.Event.Update().Where(event.IDEQ(*al.EventID)).
			SetRaw(json.RawMessage(`{"metadata":{"correlation_scope":"` + client + `","site_scope":"` + site + `"}}`)).ExecX(f.ctx)
		return al
	}
	// 同批
	first := add(i1, "c1", "g|i1|a.test", "ext:a:decoy", 20*time.Hour)
	second := add(i1, "c2", "g|i1|a.test", "ext:a:decoy", 18*time.Hour)
	f.run()
	inc := f.incident(first)
	if f.incident(second).ID != inc.ID {
		t.Fatal("同批里同一网站同一规则应并成一起")
	}
	f.db.Incident.UpdateOne(inc).SetCreatedAt(first.Ts).SetStatus("triaged").SetAiVerdict(json.RawMessage(`{"verdict":"suspicious"}`)).
		ClearEvidenceAt().ExecX(f.ctx)
	// 跨批查库，且同一规则不算新证据，不反复重研判
	third := add(i1, "c3", "g|i1|a.test", "ext:a:decoy", 10*time.Hour)
	f.run()
	if got := f.incident(third); got.ID != inc.ID || got.EvidenceAt != nil {
		t.Fatalf("应并回且不重研判：%+v", got)
	}
	for name, al := range map[string]*ent.Alert{
		"别的网站": add(i1, "c4", "g|i1|b.test", "ext:a:decoy", 8*time.Hour),
		"别的规则": add(i1, "c5", "g|i1|a.test", "ext:a:canary", 6*time.Hour),
		"别的集成": add(i2, "c6", "g|i2|a.test", "ext:b:decoy", 4*time.Hour),
		"别的组":  add(i1, "c7", "g2|i1|a.test", "ext:a:decoy", 3*time.Hour),
		"没有网站": add(i1, "c8", "", "ext:a:decoy", 2*time.Hour),
	} {
		f.run()
		if f.incident(al).ID == inc.ID {
			t.Fatalf("%s不应并入", name)
		}
	}
	// 高危不并进已判良性的，中危照并；结案后另开
	f.db.Incident.UpdateOne(inc).SetAiVerdict(json.RawMessage(`{"verdict":"benign"}`)).ExecX(f.ctx)
	high := add(i1, "c9", "g|i1|a.test", "ext:a:decoy", 90*time.Minute)
	f.db.Alert.UpdateOne(high).SetSeverity(4).ExecX(f.ctx)
	f.run()
	if f.incident(high).ID == inc.ID {
		t.Fatal("高危告警不应被已判良性的事件吸收")
	}
	f.db.Incident.Update().SetStatus("closed").ExecX(f.ctx)
	after := add(i1, "c10", "g|i1|a.test", "ext:a:decoy", time.Hour)
	f.run()
	if got := f.incident(after).ID; got == inc.ID || got == f.incident(high).ID {
		t.Fatal("已结案的不应再并入")
	}
	// 超过跨度另开
	f.db.Incident.UpdateOne(f.incident(after)).SetCreatedAt(f.now.Add(-25 * time.Hour)).ExecX(f.ctx)
	fresh := add(i1, "c11", "g|i1|a.test", "ext:a:decoy", time.Minute)
	f.run()
	if f.incident(fresh).ID == f.incident(after).ID {
		t.Fatal("起始超过跨度的不应再并入")
	}
}
