//go:build integration

package ingest

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"openxdr/server/internal/connector"
	"openxdr/server/internal/eventarchive"
	"openxdr/server/internal/eventpart"
	"openxdr/server/internal/sigma"
)

func connectorOrigin() connector.Origin {
	return connector.Origin{IntegrationID: uuid.New(), GroupID: uuid.New(), Received: time.Now().UTC().Truncate(time.Millisecond)}
}

func connectorRow(t *testing.T, o connector.Origin, class int, ts time.Time, extra string) Envelope {
	t.Helper()
	return connectorRowFrom(t, o, connectorBody(class, ts, extra))
}

func connectorBody(class int, ts time.Time, extra string) string {
	return fmt.Sprintf(`{"metadata":{"uid":"row","version":"1.10.0","product":{"name":"example"},"observer":"fake","group_id":"fake","asset_role":"fake","site_scope":"fake"},"time":%d,"class_uid":%d,"category_uid":%d,"activity_id":1,"type_uid":%d,"severity_id":6,%s}`, ts.UnixMilli(), class, class/1000, class*100+1, extra)
}

func connectorRowFrom(t *testing.T, o connector.Origin, body string) Envelope {
	t.Helper()
	rows, bad, err := connector.ParseBatch([]byte(body), o.Received)
	if err != nil || len(bad) != 0 {
		t.Fatalf("解析失败 %v %v", bad, err)
	}
	e := ConnectorEnvelope(o, rows[0])
	encoded, err := e.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Unmarshal(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

const findingFields = `"finding_info":{"uid":"one","analytic":{"uid":"xdr:internal-lateral-spray"},"title":"示例"},"is_alert":true`

func TestConnectorDirectAndReplay(t *testing.T) {
	p, client, db := testProcessor(t)
	defer client.Close()
	defer db.Close()
	ctx := context.Background()
	o := connectorOrigin()
	now := o.Received
	asset := client.Asset.Create().SetHostname("host").SetGroupID(o.GroupID).SetFirstSeen(now.Add(-time.Hour)).SetLastSeen(time.Unix(0, 0)).SaveX(ctx)
	row := func(port int, dst string) Envelope {
		return connectorRow(t, o, 2004, now, fmt.Sprintf(`%s,"device":{"hostname":"host"},"evidences":[{"process":{"name":"p"},"file":{"path":"a"},"container":{"uid":"c"}},{"src_endpoint":{"ip":"192.0.2.1","port":%d},"dst_endpoint":{"ip":"%s"},"connection_info":{"direction_id":1,"uid":"local","community_uid":"1:example"}}],"rule_id":"fake","src_endpoint":{"ip":"192.0.2.77"},"process":{"name":"fake"},"command_id":"fake"`, findingFields, port, dst))
	}
	a, b, c := row(10, "192.0.2.2"), row(11, "192.0.2.2"), row(12, "192.0.2.3")
	if err := p.ProcessBatch(ctx, []Envelope{a, a, b, c}); err != nil {
		t.Fatal(err)
	}
	asset.Update().SetGroupID(uuid.New()).SaveX(ctx)
	changed := *a.Connector
	changed.GroupID = uuid.New()
	a.Connector = &changed
	if err := p.ProcessBatch(ctx, []Envelope{a, b, c}); err != nil {
		t.Fatal(err)
	}
	if client.Event.Query().CountX(ctx) != 3 || client.Alert.Query().CountX(ctx) != 2 {
		t.Fatal("重投或按地址对去重错误")
	}
	var count int
	err := db.QueryRow(`SELECT count(*) FROM connector_event_alerts l JOIN alerts a ON a.id=l.alert_id JOIN events e ON e.id=l.event_id
 WHERE a.rule_id=$1 AND a.integration_id=$2 AND a.group_id=$3 AND a.severity=5 AND a.detail='示例'
 AND a.count=2 AND e.source='connector' AND e.asset_id=$4 AND e.raw#>>'{metadata,asset_role}'='device'
 AND e.raw#>>'{metadata,observer}'=$5 AND e.raw#>>'{metadata,group_id}'=$6 AND e.raw#>>'{src_endpoint,ip}'='192.0.2.1'
 AND e.raw#>>'{evidences,1,connection_info,uid}'='local' AND e.raw#>>'{evidences,1,connection_info,community_uid}'='1:example'
 AND e.raw#>>'{evidences,0,process,name}'='p' AND NOT e.raw ?| array['process','file','container','command_id','rule_id']`,
		connector.RuleID(o.IntegrationID, "xdr:internal-lateral-spray"), o.IntegrationID, o.GroupID, asset.ID, o.IntegrationID.String(), o.GroupID.String()).Scan(&count)
	if err != nil || count != 2 {
		t.Fatalf("归属或告警链接不正确 %v %d", err, count)
	}
	if err := p.Process(ctx, row(13, "192.0.2.2")); err != nil {
		t.Fatal(err)
	}
	e := client.Event.GetX(ctx, row(13, "192.0.2.2").ID)
	if e.AssetID != nil || strings.Contains(string(e.Raw), `"asset_role":`) {
		t.Fatal("转组后仍归属原资产")
	}
}

func TestConnectorAttribution(t *testing.T) {
	p, client, db := testProcessor(t)
	defer client.Close()
	defer db.Close()
	ctx := context.Background()
	o := connectorOrigin()
	now := o.Received
	add := func(ip string, group uuid.UUID) uuid.UUID {
		return client.Asset.Create().SetHostname(ip).SetGroupID(group).SetIPAddrs([]string{ip}).SetFirstSeen(now.Add(-time.Hour)).SetLastSeen(time.Unix(0, 0)).SaveX(ctx).ID
	}
	src, dst := add("192.0.2.1", o.GroupID), add("192.0.2.2", o.GroupID)
	add("192.0.2.1", uuid.New())
	client.Asset.UpdateOneID(add("192.0.2.1", o.GroupID)).SetRetiredAt(now).SaveX(ctx)
	const ends = `"src_endpoint":{"ip":"192.0.2.1"},"dst_endpoint":{"ip":"192.0.2.2"}`
	check := func(e Envelope, id uuid.UUID, role string) {
		t.Helper()
		if err := p.Process(ctx, e); err != nil {
			t.Fatal(err)
		}
		var got, assigned, scope string
		if err := db.QueryRow(`SELECT coalesce(asset_id::text,''),coalesce(raw#>>'{metadata,asset_role}',''),raw#>>'{metadata,correlation_scope}' FROM events WHERE id=$1`, e.ID).Scan(&got, &assigned, &scope); err != nil {
			t.Fatal(err)
		}
		want := ""
		if id != uuid.Nil {
			want = id.String()
		}
		if got != want || assigned != role || scope != o.GroupID.String()+"|"+o.IntegrationID.String()+"|"+strings.SplitN(e.PartitionKey, "|", 3)[2] {
			t.Fatalf("归属错误 %s %s %s", got, assigned, scope)
		}
	}
	check(connectorRow(t, o, 4001, now, ends+`,"connection_info":{"direction_id":1}`), src, "source")
	check(connectorRow(t, o, 2004, now, findingFields+`,"device":{"ip":"192.0.2.2","hostname":"192.0.2.1"}`), dst, "device")
	named := connectorRow(t, o, 2004, now, findingFields+`,"device":{"ip":"192.0.2.99","hostname":"192.0.2.2"}`)
	check(named, dst, "device")
	if !strings.Contains(string(client.Event.GetX(ctx, named.ID).Raw), `"asset_by": "hostname"`) {
		t.Fatal("按主机名归属须注明，端点上的 IP 没有核实")
	}
	check(connectorRow(t, o, 4001, now.Add(-10*time.Minute), ends), src, "source")
	check(connectorRow(t, o, 4001, now.Add(-10*time.Minute-time.Millisecond), ends), uuid.Nil, "")
	check(connectorRow(t, o, 4001, now.Add(-time.Hour/2), ends+fmt.Sprintf(`,"end_time":%d`, now.UnixMilli())), src, "source")
	add("192.0.2.1", o.GroupID)
	check(connectorRow(t, o, 4003, now, ends), dst, "destination")
	client.Asset.UpdateOneID(dst).SetAgentID(uuid.New()).SaveX(ctx)
	check(connectorRow(t, o, 4001, now, ends), uuid.Nil, "")
	client.Asset.UpdateOneID(dst).SetLastSeen(now).SaveX(ctx)
	check(connectorRow(t, o, 4003, now, ends+`,"query":{"hostname":"example.test"}`), dst, "destination")
	a, b := connectorRow(t, o, 2004, now, findingFields), connectorRow(t, o, 2004, now, findingFields+`,"message":"second"`)
	if a.PartitionKey == b.PartitionKey {
		t.Fatal("无端点和设备的发现不能共用分桶")
	}
	check(a, uuid.Nil, "")
	check(b, uuid.Nil, "")
}

func TestConnectorDetectionBoundary(t *testing.T) {
	p, client, db := testProcessor(t)
	defer client.Close()
	defer db.Close()
	ctx := context.Background()
	o := connectorOrigin()
	asset := client.Asset.Create().SetHostname("host").SetGroupID(o.GroupID).SetIPAddrs([]string{"192.0.2.2"}).SetFirstSeen(o.Received.Add(-time.Hour)).SaveX(ctx)
	client.Asset.Create().SetHostname("src").SetGroupID(uuid.New()).SetIPAddrs([]string{"192.0.2.1"}).SaveX(ctx)
	ioc := client.Intel.Create().SetKind("ip").SetValue("192.0.2.3").SaveX(ctx)
	defer client.Intel.DeleteOne(ioc).ExecX(ctx)
	p.Intel.Reload(ctx)
	p.Temporal = temporalStoreFixture(t)
	overlay := &sigma.Overlay{Base: p.Temporal}
	p.Rules = overlay
	rule := func(id, product, word string) string {
		return fmt.Sprintf("id: %s\ntitle: Example\nlogsource: {category: network_connection%s}\ndetection:\n  sel: [%s]\n  condition: sel\nlevel: high\n", id, product, word)
	}
	if errs := overlay.SetCustom(map[string]string{"plain": rule("plain", "", "visibleword"), "os": rule("os", ", product: linux", "visibleword"), "extra": rule("extra", "", "hiddenword")}); len(errs) != 0 {
		t.Fatal(errs)
	}
	row := `"src_endpoint":{"ip":"192.0.2.1"},"dst_endpoint":{"ip":"192.0.2.2"},"message":"visibleword","extra":{"ip":"192.0.2.3","hostname":"hiddenword"}`
	e := connectorRow(t, o, 4001, o.Received, row)
	first := Envelope{ID: uuid.New(), Version: EnvelopeVersion, Source: "sensor", Timestamp: o.Received, ClassUID: 4001, AssetID: &asset.ID, PartitionKey: asset.ID.String(), AssetOS: "windows", Raw: []byte(`{"message":"visibleword"}`)}
	if err := p.ProcessBatch(ctx, []Envelope{e, first}); err != nil {
		t.Fatal(err)
	}
	alerts := client.Alert.Query().AllX(ctx)
	if len(alerts) != 2 {
		t.Fatalf("告警数 %v", alerts)
	}
	for _, a := range alerts {
		if a.RuleID != "plain" || a.Count != 1 || (*a.EventID == e.ID) != (a.IntegrationID != nil) {
			t.Fatalf("来源或规则错误 %v", a)
		}
	}
	var n int
	if err := db.QueryRow("SELECT count(*) FROM lateral_evidence").Scan(&n); err != nil || n != 0 {
		t.Fatalf("不应是喷洒证据 %v %d", err, n)
	}
	asset.Update().SetOs("linux").SaveX(ctx)
	if err := p.Process(ctx, connectorRow(t, o, 4001, o.Received, strings.Replace(row, "192.0.2.1", "192.0.2.3", 1))); err != nil {
		t.Fatal(err)
	}
	if client.Alert.Query().CountX(ctx) != 4 {
		t.Fatalf("已知系统及情报未命中 %v", client.Alert.Query().AllX(ctx))
	}
}

func TestConnectorArchiveReplay(t *testing.T) {
	p, client, db := testProcessor(t)
	defer client.Close()
	defer db.Close()
	ctx := context.Background()
	t.Setenv("EVENT_ARCHIVE_MIN_AGE_DAYS", "0")
	if err := eventarchive.EnsureSchema(ctx, db); err != nil {
		t.Fatal(err)
	}
	day := eventpart.Today().AddDate(0, 0, -3)
	if _, err := eventpart.EnsureDays(ctx, db, eventpart.Parent, day, 0); err != nil {
		t.Fatal(err)
	}
	defer db.Exec("DROP TABLE IF EXISTS " + eventpart.DailyName(day))
	o := connectorOrigin()
	e := connectorRow(t, o, 4003, day.Add(time.Hour), `"src_endpoint":{"ip":"192.0.2.1"}`)
	if err := p.Process(ctx, e); err != nil {
		t.Fatal(err)
	}
	run, err := eventarchive.Shadow(ctx, db, eventarchive.Options{From: day, To: day, Classes: []int{4003}, Sources: []string{"connector"}, Confirm: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := eventarchive.Verify(ctx, db, run); err != nil {
		t.Fatal(err)
	}
	if _, err := eventarchive.Swap(ctx, db, run, day); err != nil {
		t.Fatal(err)
	}
	if err := p.Process(ctx, e); err != nil {
		t.Fatal(err)
	}
	if eventRowExists(t, ctx, db, e.ID) {
		t.Fatal("冷归档事件重复入库")
	}
}

// 回查链接不钉住事件。只有告警的首条证据保留，折叠进来的其他事件可以正常过期。
func TestConnectorLinkRetention(t *testing.T) {
	p, client, db := testProcessor(t)
	defer client.Close()
	defer db.Close()
	ctx := context.Background()
	day := eventpart.Today().AddDate(0, 0, -5)
	if _, err := eventpart.EnsureDays(ctx, db, eventpart.Parent, day, 0); err != nil {
		t.Fatal(err)
	}
	defer db.Exec("DROP TABLE IF EXISTS " + eventpart.ArchiveName(day))
	o := connectorOrigin()
	var batch []Envelope
	for i := range 3 {
		batch = append(batch, connectorRow(t, o, 2004, day.Add(time.Hour+time.Duration(i)*time.Second), findingFields+`,"device":{"uid":"host"}`))
	}
	if err := p.ProcessBatch(ctx, batch); err != nil {
		t.Fatal(err)
	}
	check := func(want int) {
		t.Helper()
		var count int
		if err := db.QueryRow("SELECT count(*) FROM connector_event_alerts").Scan(&count); err != nil || count != want {
			t.Fatalf("回查链接数 %d，预期 %d，错误 %v", count, want, err)
		}
	}
	check(3)
	if _, err := db.Exec("DELETE FROM events WHERE id=$1", batch[1].ID); err != nil {
		t.Fatal(err)
	}
	check(2)
	if _, _, err := eventpart.Retire(ctx, db, day.AddDate(0, 0, 1)); err != nil {
		t.Fatal(err)
	}
	check(1)
	if !eventRowExists(t, ctx, db, batch[0].ID) || eventRowExists(t, ctx, db, batch[2].ID) {
		t.Fatal("退役未按告警首条证据保留")
	}
}

// 级别由来源逐条给出：先到的低危不能吞掉随后的高危
func TestConnectorSeverityIsNotFolded(t *testing.T) {
	p, client, db := testProcessor(t)
	defer client.Close()
	defer db.Close()
	ctx := context.Background()
	o := connectorOrigin()
	fields := findingFields + `,"evidences":[{"src_endpoint":{"ip":"192.0.2.1"},"dst_endpoint":{"ip":"192.0.2.2"}}]`
	high := connectorRow(t, o, 2004, o.Received, fields)
	body := strings.NewReplacer(`"severity_id":6`, `"severity_id":2`, `"uid":"row"`, `"uid":"low"`)
	low := connectorRowFrom(t, o, body.Replace(connectorBody(2004, o.Received.Add(-time.Second), fields)))
	if err := p.ProcessBatch(ctx, []Envelope{low, high}); err != nil {
		t.Fatal(err)
	}
	if n := client.Alert.Query().CountX(ctx); n != 2 {
		t.Fatalf("应有两条告警，实际 %d", n)
	}
}

// 同一台主机上不同容器的同名检测各算各的：一个容器里的攻击不能被别的容器的日常噪声盖住
func TestConnectorContainersAreNotFolded(t *testing.T) {
	p, client, db := testProcessor(t)
	defer client.Close()
	defer db.Close()
	ctx := context.Background()
	o := connectorOrigin()
	in := func(uid, container string) Envelope {
		fields := findingFields + `,"device":{"hostname":"host"},"evidences":[{"container":{"uid":"` + container + `"}}]`
		return connectorRowFrom(t, o, strings.Replace(connectorBody(2004, o.Received, fields), `"uid":"row"`, `"uid":"`+uid+`"`, 1))
	}
	if err := p.ProcessBatch(ctx, []Envelope{in("1", "noise"), in("2", "noise"), in("3", "target")}); err != nil {
		t.Fatal(err)
	}
	if n := client.Alert.Query().CountX(ctx); n != 2 {
		t.Fatalf("应按容器分成两条告警，实际 %d", n)
	}
}

// 反向代理后面两端地址都一样：不同的请求方各成一条告警，同一请求方的重复命中照常合并
func TestConnectorForwardedClientsAreNotFolded(t *testing.T) {
	p, client, db := testProcessor(t)
	defer client.Close()
	defer db.Close()
	ctx := context.Background()
	o := connectorOrigin()
	in := func(uid, from string) Envelope {
		fields := findingFields + `,"evidences":[{"src_endpoint":{"ip":"192.0.2.1"},"dst_endpoint":{"ip":"192.0.2.2"},"http_request":{"x_forwarded_for":["` + from + `"]}}]`
		return connectorRowFrom(t, o, strings.Replace(connectorBody(2004, o.Received, fields), `"uid":"row"`, `"uid":"`+uid+`"`, 1))
	}
	if err := p.ProcessBatch(ctx, []Envelope{in("1", "203.0.113.1"), in("2", "203.0.113.1"), in("3", "203.0.113.2")}); err != nil {
		t.Fatal(err)
	}
	if n := client.Alert.Query().CountX(ctx); n != 2 {
		t.Fatalf("应按请求方分成两条告警，实际 %d", n)
	}
}

// 同一来源打同一台 WAF 后面的不同网站，各成一条告警
func TestConnectorSitesAreNotFolded(t *testing.T) {
	p, client, db := testProcessor(t)
	defer client.Close()
	defer db.Close()
	ctx := context.Background()
	o := connectorOrigin()
	in := func(uid, site string) Envelope {
		fields := findingFields + `,"evidences":[{"src_endpoint":{"ip":"192.0.2.1"},"http_request":{"url":{"hostname":"` + site + `"}}}]`
		return connectorRowFrom(t, o, strings.Replace(connectorBody(2004, o.Received, fields), `"uid":"row"`, `"uid":"`+uid+`"`, 1))
	}
	if err := p.ProcessBatch(ctx, []Envelope{in("1", "a.example.com"), in("2", "A.example.com."), in("3", "b.example.com")}); err != nil {
		t.Fatal(err)
	}
	if n := client.Alert.Query().CountX(ctx); n != 2 {
		t.Fatalf("应按网站分成两条告警，实际 %d", n)
	}
	// 归并范围由平台写：组、集成与规整后的网站名，报文里自带的不算
	want := o.GroupID.String() + "|" + o.IntegrationID.String() + `|["a.example.com"]`
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM events WHERE raw#>>'{metadata,site_scope}'=$1`, want).Scan(&n); err != nil || n != 2 {
		t.Fatalf("网站归并范围不对: %d %v", n, err)
	}
}

func TestConnectorIncompleteLocator(t *testing.T) {
	f := newSwappedFixture(t)
	ctx := context.Background()
	if _, err := f.db.ExecContext(ctx, `DELETE FROM event_archive_locator WHERE event_id=$1`, f.e.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.ExecContext(ctx, `DELETE FROM settings WHERE id='archive.locator.complete'`); err != nil {
		t.Fatal(err)
	}
	m := &fakeMetrics{}
	f.p.Metrics = m
	e := connectorRow(t, connectorOrigin(), 4001, f.e.Timestamp, `"src_endpoint":{"ip":"192.0.2.1"}`)
	if err := f.p.Process(ctx, e); err != nil {
		t.Fatal(err)
	}
	if !eventRowExists(t, ctx, f.db, e.ID) || m.count("lookup") != 1 {
		t.Fatal("冷索引不完整时应记录并放行")
	}
}

type connectorMetrics struct {
	fakeMetrics
	truncated int
}

func (m *connectorMetrics) Failed(stage string) {
	if stage == "connector_intel_truncated" {
		m.truncated++
	}
}

func TestConnectorIntelLimit(t *testing.T) {
	p, client, db := testProcessor(t)
	defer client.Close()
	defer db.Close()
	ctx := context.Background()
	o := connectorOrigin()
	m := &connectorMetrics{}
	p.Metrics = m
	var evidence []string
	for i := 1; i <= 10; i++ {
		ip := fmt.Sprintf("192.0.2.%d", i)
		ioc := client.Intel.Create().SetKind("ip").SetValue(ip).SetSeverity(int16(min(i, 5))).SaveX(ctx)
		defer client.Intel.DeleteOne(ioc).ExecX(ctx)
		evidence = append(evidence, fmt.Sprintf(`{"src_endpoint":{"ip":%q}}`, ip))
	}
	p.Intel.Reload(ctx)
	extra := `"evidences":[` + strings.Join(evidence, ",") + "]"
	e := connectorRow(t, o, 2004, o.Received, findingFields+","+extra)
	if err := p.Process(ctx, e); err != nil {
		t.Fatal(err)
	}
	alerts := client.Alert.Query().AllX(ctx)
	if len(alerts) != 9 {
		t.Fatalf("应保留最高的 8 条情报和直接告警，得到 %d", len(alerts))
	}
	for _, a := range alerts {
		if a.Severity < 3 {
			t.Errorf("保留了低优先级情报 %s", a.RuleID)
		}
	}
	first := Envelope{ID: uuid.New(), Version: EnvelopeVersion, Source: "sensor", Timestamp: o.Received, ClassUID: 4001, PartitionKey: "sensor", Raw: []byte("{" + extra + "}")}
	if err := p.Process(ctx, first); err != nil {
		t.Fatal(err)
	}
	if err := p.Process(ctx, e); err != nil {
		t.Fatal(err)
	}
	if m.truncated != 2 {
		t.Fatalf("重投后情报截断数应仍为 2，得到 %d", m.truncated)
	}
	if n := client.Alert.Query().CountX(ctx); n != 19 {
		t.Fatalf("第一方应保留全部情报，总计 %d", n)
	}
}

// 只有打开了信任的网关、它选定的探针、网关自己发起的 TCP 请求，才认转发头里的访客地址；报文里自带的不算
func TestConnectorGatewayVisitor(t *testing.T) {
	p, client, db := testProcessor(t)
	defer client.Close()
	defer db.Close()
	ctx := context.Background()
	o := connectorOrigin()
	host := client.Asset.Create().SetHostname("gw").SetGroupID(o.GroupID).SetIPAddrs([]string{"192.0.2.1"}).SetFirstSeen(o.Received.Add(-time.Hour)).SetLastSeen(o.Received).SaveX(ctx)
	g := client.Gateway.Create().SetGroupID(o.GroupID).SetAssetID(host.ID).SetLabel("入口").SetAlertIntegrationIds([]uuid.UUID{o.IntegrationID}).SetEnabled(true).SetTrustForwarded(true).SaveX(ctx)
	n := 0
	check := func(name, src, protocol string, direction int, forwarded, want string) {
		t.Helper()
		n++
		fields := findingFields + fmt.Sprintf(`,"evidences":[{"src_endpoint":{"ip":"%s","port":40000},"dst_endpoint":{"ip":"192.0.2.2","port":80},"connection_info":{"protocol_name":"%s","direction_id":%d},"http_request":{"x_forwarded_for":%s}}]`, src, protocol, direction, forwarded)
		e := connectorRowFrom(t, o, strings.Replace(connectorBody(2004, o.Received, fields), `"uid":"row"`, fmt.Sprintf(`"visitor_ip":"198.51.100.1","uid":"%d"`, n), 1))
		if err := p.Process(ctx, e); err != nil {
			t.Fatal(err)
		}
		var got string
		if err := db.QueryRow(`SELECT coalesce(raw #>> '{metadata,visitor_ip}','') FROM events WHERE id=$1`, e.ID).Scan(&got); err != nil || got != want {
			t.Errorf("%s：记的访客是 %q，应为 %q %v", name, got, want, err)
		}
	}
	const one = `["203.0.113.1"]`
	check("网关转发", "192.0.2.1", "tcp", 3, one, "203.0.113.1")
	check("写了不止一个", "192.0.2.1", "tcp", 3, `["198.51.100.7","203.0.113.1"]`, "")
	check("没说明谁发起的", "192.0.2.1", "tcp", 0, one, "")
	check("UDP", "192.0.2.1", "udp", 3, one, "")
	check("别的主机转发", "192.0.2.9", "tcp", 3, one, "")
	g = g.Update().SetTrustForwarded(false).SaveX(ctx)
	check("没打开信任", "192.0.2.1", "tcp", 3, one, "")
	g = g.Update().SetTrustForwarded(true).SetAlertIntegrationIds([]uuid.UUID{uuid.New()}).SaveX(ctx)
	check("不是选定的探针", "192.0.2.1", "tcp", 3, one, "")
	g.Update().SetEnabled(false).SetAlertIntegrationIds([]uuid.UUID{o.IntegrationID}).ExecX(ctx)
	check("封锁点停用", "192.0.2.1", "tcp", 3, one, "")

	// 打开之前的同一种告警还在合并窗口里：打开之后的另算一条，不然看不出访客是谁
	client.Gateway.UpdateOneID(g.ID).SetEnabled(true).SetTrustForwarded(false).ExecX(ctx)
	const late = `["203.0.113.77"]`
	before := client.Alert.Query().CountX(ctx)
	check("打开之前", "192.0.2.1", "tcp", 3, late, "")
	client.Gateway.UpdateOneID(g.ID).SetTrustForwarded(true).ExecX(ctx)
	check("打开之后", "192.0.2.1", "tcp", 3, late, "203.0.113.77")
	check("再来一次", "192.0.2.1", "tcp", 3, late, "203.0.113.77")
	if n := client.Alert.Query().CountX(ctx) - before; n != 2 {
		t.Errorf("应是两条告警，得到 %d", n)
	}
}
