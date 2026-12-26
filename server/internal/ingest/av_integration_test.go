//go:build integration

package ingest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent/alert"
	"openxdr/server/internal/av"
	"openxdr/server/internal/sigma"
	"openxdr/server/internal/suppress"
)

var avIntegrationID = uuid.MustParse("11111111-1111-4111-8111-111111111111")

func avEnvelopeFor(t *testing.T, group uuid.UUID, ts time.Time, verdict, hostname, ip string, mutate func(map[string]any)) Envelope {
	t.Helper()
	doc := map[string]any{
		"eventId":   "av-" + verdict + "-" + hostname + "-" + ts.Format(time.RFC3339Nano),
		"timestamp": ts.Format(time.RFC3339Nano),
		"engine":    "clamav",
		"verdict":   verdict,
		"signature": "Win.Test.EICAR_HDB-1",
		"file":      map[string]any{"path": "/tmp/eicar.com", "sha256": avSHA, "size": 68},
	}
	if hostname != "" || ip != "" {
		asset := map[string]any{}
		if hostname != "" {
			asset["hostname"] = hostname
		}
		if ip != "" {
			asset["ip"] = ip
		}
		doc["asset"] = asset
	}
	if mutate != nil {
		mutate(doc)
	}
	raw, _ := json.Marshal(doc)
	event, err := av.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return AVEnvelope(av.Origin{IntegrationID: avIntegrationID, Observer: "integ-av", GroupID: group, Received: time.Now().UTC()}, event)
}

func TestAVIngestAttributionAndVerdict(t *testing.T) {
	p, client, db := testProcessor(t)
	defer client.Close()
	defer db.Close()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	group := uuid.New()
	byName := client.Asset.Create().SetHostname("host-1").SetOs("linux").SetGroupID(group).SetIPAddrs([]string{"10.0.0.5"}).SetFirstSeen(now.Add(-time.Hour)).SetLastSeen(now).SaveX(ctx)
	byIP := client.Asset.Create().SetHostname("host-2").SetOs("windows").SetGroupID(group).SetIPAddrs([]string{"10.0.0.6"}).SetFirstSeen(now.Add(-time.Hour)).SetLastSeen(now).SaveX(ctx)
	// 同主机名、同 IP 在别的组，不能串组
	otherGroup := uuid.New()
	otherAsset := client.Asset.Create().SetHostname("host-1").SetGroupID(otherGroup).SetIPAddrs([]string{"10.0.0.5"}).SaveX(ctx)
	client.Asset.Create().SetHostname("other").SetGroupID(otherGroup).SetIPAddrs([]string{"10.0.0.6"}).SaveX(ctx)

	// 1) malicious 按 hostname 归属，产生 severity 4 告警
	e1 := avEnvelopeFor(t, group, now, "malicious", "host-1", "", nil)
	encoded, _ := e1.Marshal()
	replay, err := Unmarshal(encoded)
	if err != nil {
		t.Fatal(err)
	}
	for _, env := range []Envelope{e1, replay} {
		if err := p.Process(ctx, env); err != nil {
			t.Fatal(err)
		}
	}
	if n := client.Event.Query().CountX(ctx); n != 1 {
		t.Fatalf("重传产生重复事件: %d", n)
	}
	stored := client.Event.GetX(ctx, e1.ID)
	if stored.AssetID == nil || *stored.AssetID != byName.ID || stored.ClassUID != 2004 || stored.Source != "av" {
		t.Fatalf("按 hostname 归属错误: %+v", stored)
	}
	got := client.Alert.Query().OnlyX(ctx)
	if got.Severity != 4 || got.AssetID == nil || *got.AssetID != byName.ID || got.RuleID != "av:clamav:win.test.eicar_hdb-1" || got.Detail == nil {
		t.Fatalf("malicious 告警错误: %+v", got)
	}
	if got.IntegrationID == nil || *got.IntegrationID != avIntegrationID || got.GroupID == nil || *got.GroupID != group {
		t.Fatalf("AV 告警应记下来源集成与组: %+v", got)
	}

	// 2) 主机名匹配不到时按 ip 归属
	e2 := avEnvelopeFor(t, group, now.Add(time.Second), "suspicious", "unknown-host", "10.0.0.6", nil)
	if err := p.Process(ctx, e2); err != nil {
		t.Fatal(err)
	}
	if stored := client.Event.GetX(ctx, e2.ID); stored.AssetID == nil || *stored.AssetID != byIP.ID {
		t.Fatalf("按 ip 归属错误: %+v", stored)
	}
	if got := client.Alert.Query().Where(alert.RuleIDEQ("av:clamav:win.test.eicar_hdb-1")).AllX(ctx); len(got) < 2 {
		t.Fatal("suspicious 应产生告警")
	}

	// 3) clean 只存事件不出告警
	beforeAlerts := client.Alert.Query().CountX(ctx)
	e3 := avEnvelopeFor(t, group, now.Add(2*time.Second), "clean", "host-1", "", nil)
	if err := p.Process(ctx, e3); err != nil {
		t.Fatal(err)
	}
	if n := client.Alert.Query().CountX(ctx); n != beforeAlerts {
		t.Fatalf("clean 不应产生告警: %d -> %d", beforeAlerts, n)
	}
	if n := client.Event.Query().CountX(ctx); n != 3 {
		t.Fatalf("clean 应落事件: %d", n)
	}

	// 4) 跨组线索不能命中本组资产（同主机名/IP 只在别组存在，应归到别组那台）
	e4 := avEnvelopeFor(t, otherGroup, now.Add(3*time.Second), "malicious", "host-1", "10.0.0.5", nil)
	if err := p.Process(ctx, e4); err != nil {
		t.Fatal(err)
	}
	if stored := client.Event.GetX(ctx, e4.ID); stored.AssetID == nil || *stored.AssetID != otherAsset.ID {
		t.Fatalf("跨组串了归属: %+v", stored)
	}

	// 5) 转组后消费重新核对：资产转走，新事件不归属
	client.Asset.UpdateOneID(byName.ID).SetGroupID(uuid.New()).SaveX(ctx)
	e5 := avEnvelopeFor(t, group, now.Add(4*time.Second), "malicious", "host-1", "", nil)
	if err := p.Process(ctx, e5); err != nil {
		t.Fatal(err)
	}
	if stored := client.Event.GetX(ctx, e5.ID); stored.AssetID != nil {
		t.Fatalf("转组后仍错误归属: %+v", stored)
	}

	// 6) 抑制：按规则与资产抑制后不出新告警但事件照落
	client.Suppression.Create().SetRuleID("av:clamav:win.test.eicar_hdb-1").SetAssetID(byIP.ID).SetCreatedBy("test").SetConditions([]suppress.Condition{{Field: "file.path", Op: "equals", Value: "/tmp/eicar.com"}}).SaveX(ctx)
	p.Suppress.Reload(ctx)
	beforeAlerts = client.Alert.Query().CountX(ctx)
	e6 := avEnvelopeFor(t, group, now.Add(5*time.Second), "malicious", "unknown-host", "10.0.0.6", nil)
	if err := p.Process(ctx, e6); err != nil {
		t.Fatal(err)
	}
	if n := client.Alert.Query().CountX(ctx); n != beforeAlerts {
		t.Fatalf("抑制未生效: %d -> %d", beforeAlerts, n)
	}
	if n := client.Event.Query().CountX(ctx); n != 6 {
		t.Fatalf("抑制不能丢事件: %d", n)
	}
}

// clean 结论只落事件，不跑 Sigma 与情报检测：即使原文里的 sha256 命中情报、asset.hostname 命中规则，也不重复告警。
func TestAVCleanSkipsSigmaAndIntel(t *testing.T) {
	p, client, db := testProcessor(t)
	defer client.Close()
	defer db.Close()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	group := uuid.New()
	client.Asset.Create().SetHostname("host-1").SetOs("linux").SetGroupID(group).SetIPAddrs([]string{"10.0.0.5"}).SetFirstSeen(now.Add(-time.Hour)).SetLastSeen(now).SaveX(ctx)
	// 情报命中该 sha256
	client.Intel.Create().SetKind("hash").SetValue(avSHA).SetSource("manual").SetSeverity(5).SaveX(ctx)
	p.Intel.Reload(ctx)
	// 规则命中 AV raw 里的 hostname 字段（2004 事件）
	dir := t.TempDir()
	rule := `title: AV Host Match
id: 22222222-2222-4222-8222-222222222222
status: test
logsource:
  product: linux
detection:
  selection:
    asset.hostname|contains: host-1
  condition: selection
level: high
`
	if err := os.WriteFile(filepath.Join(dir, "rule.yml"), []byte(rule), 0o600); err != nil {
		t.Fatal(err)
	}
	p.Rules = sigma.LoadDir(dir)

	clean := avEnvelopeFor(t, group, now, "clean", "host-1", "", nil)
	if err := p.Process(ctx, clean); err != nil {
		t.Fatal(err)
	}
	if n := client.Alert.Query().CountX(ctx); n != 0 {
		t.Fatalf("clean 不应产生 Sigma/情报告警: %d", n)
	}
	if n := client.Event.Query().Where().CountX(ctx); n != 1 {
		t.Fatalf("clean 应落事件: %d", n)
	}
	// 对照：malicious 仍照常走 Sigma/情报（外加 av 告警）
	mal := avEnvelopeFor(t, group, now.Add(time.Second), "malicious", "host-1", "", nil)
	if err := p.Process(ctx, mal); err != nil {
		t.Fatal(err)
	}
	alerts := client.Alert.Query().AllX(ctx)
	if len(alerts) < 2 {
		t.Fatalf("malicious 应保留 AV 告警及 Sigma/情报命中: %#v", alerts)
	}
	foundAV, foundSigma, foundIntel := false, false, false
	for _, a := range alerts {
		switch {
		case strings.HasPrefix(a.RuleID, "av:"):
			foundAV = true
		case strings.HasPrefix(a.RuleID, "intel:"):
			foundIntel = true
		default:
			foundSigma = true
		}
	}
	if !foundAV || !foundIntel || !foundSigma {
		t.Fatalf("malicious 检测组合不完整: av=%v intel=%v sigma=%v", foundAV, foundIntel, foundSigma)
	}
}

// 路径可长达 4096 字节，且没有主机名时分片键也用它：告警照常落库，不能因去重表主键超长让事件反复重投
func TestAVLongPathIsStored(t *testing.T) {
	p, client, db := testProcessor(t)
	defer client.Close()
	defer db.Close()
	ctx := context.Background()
	raw := make([]byte, 2000)
	rand.Read(raw) // 随机内容压缩不掉，才会真正碰到索引上限
	env := avEnvelopeFor(t, uuid.New(), time.Now().UTC().Truncate(time.Second), "malicious", "", "", func(doc map[string]any) {
		doc["file"] = map[string]any{"path": "/srv/" + hex.EncodeToString(raw)}
	})
	for range 2 {
		if err := p.Process(ctx, env); err != nil {
			t.Fatal(err)
		}
	}
	if n := client.Alert.Query().CountX(ctx); n != 1 {
		t.Fatalf("应有 1 条告警，实际 %d", n)
	}
}
