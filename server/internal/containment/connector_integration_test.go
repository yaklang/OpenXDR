//go:build integration

package containment

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	entcontainment "openxdr/server/ent/containment"
	"openxdr/server/internal/sigma"
)

// 连接器触发的告警不进快路径，哪怕规则 ID 与内置信号一样
func TestConnectorAlertsSkipFastPath(t *testing.T) {
	f := setup(t)
	web := f.host(t, "web", "10.66.1.183", nil, "")
	id := uuid.New()
	for _, rule := range []string{"intel:ip:203.0.113.7", RuleShellStdio, RuleDatabaseShell, sigma.RuleBruteforceSuccess} {
		al := f.alertOn(t, web, rule, 1007, "", curlShell)
		f.client.Alert.UpdateOne(al).SetIntegrationID(id).ExecX(f.ctx)
	}
	if err := f.engine(ScopeAll).Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if n := f.client.Containment.Query().CountX(f.ctx); n != 0 || len(f.received("web")) != 0 {
		t.Fatalf("不应产生处置：%d", n)
	}
}

// 事件里有一条连接器告警，恶意高置信也只提出；连接器事件只贡献公网对端，不贡献进程与容器
func TestConnectorIncidentOnlyProposes(t *testing.T) {
	f := setup(t)
	web := f.host(t, "web", "10.66.1.183", nil, "")
	own := f.alertOn(t, web, "rule-x", 1007, "", curlShell)
	ext := f.alertOn(t, web, "ext:a:1", 2004, "", `{"metadata":{"asset_role":"destination"},"process":{"pid":77,"name":"x"},"container":{"uid":"4f173e0d45b0","runtime":"docker"},"src_endpoint":{"ip":"198.51.100.8"},"dst_endpoint":{"ip":"192.0.2.99"}}`)
	f.client.Alert.UpdateOne(ext).SetIntegrationID(uuid.New()).ExecX(f.ctx)
	f.client.Event.UpdateOneID(*ext.EventID).SetSource("connector").ExecX(f.ctx)
	f.incidentWith(t, "malicious", 99, own, ext)
	if err := f.verdictEngine().Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if got := f.received("web"); len(got) != 0 {
		t.Fatalf("不应自动执行：%v", got)
	}
	st := f.states()
	if len(st) != 3 || st["block_network 198.51.100.8"] != entcontainment.StateProposed || st["block_network 203.0.113.7"] != entcontainment.StateProposed {
		t.Fatalf("应提出结束第一方进程与封锁两个对端：%v", st)
	}
}

// 租约复核只看第一方告警：连接器不能替攻击「续命」，也不能把规则预埋成背景
func TestReviewIgnoresConnectorAlerts(t *testing.T) {
	f := setup(t)
	web := f.host(t, "web", "10.66.1.183", nil, "")
	c := f.client.Containment.Create().SetKey("isolate_host web").SetSignal("s").SetAssetID(web.ID).SetAlertID(uuid.New()).SetKind("isolate_host").SetRole("host").
		SetTarget("web").SetReason("r").SetState(entcontainment.StateActive).SetCreatedAt(f.now.Add(-time.Hour)).SaveX(f.ctx)
	integration := uuid.New()
	ext := f.alertOn(t, web, "ext:a:1", 2004, "", `{}`)
	seed := f.alertOn(t, web, "rule-y", 1007, "", `{}`)
	f.client.Alert.UpdateOne(ext).SetIntegrationID(integration).ExecX(f.ctx)
	f.client.Alert.UpdateOne(seed).SetIntegrationID(integration).SetTs(c.CreatedAt.Add(-(baselineFrom + baselineTo) / 2)).ExecX(f.ctx)
	f.alertOn(t, web, "rule-y", 1007, "", `{}`)
	got, err := f.engine(ScopeAll).briefs(f.ctx, c, web.ID, f.now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Rule != "rule-y" {
		t.Fatalf("只应剩第一方告警：%+v", got)
	}
}

// 事件里没有连接器告警，但研判时模型看过连接器内容：平台标记同样只提出
func TestExternalEvidenceVerdictOnlyProposes(t *testing.T) {
	f := setup(t)
	web := f.host(t, "web", "10.66.1.183", nil, "")
	inc := f.incidentWith(t, "malicious", 99, f.alertOn(t, web, "rule-x", 1007, "", curlShell))
	f.client.Incident.UpdateOne(inc).SetAiVerdict(json.RawMessage(`{"verdict":"malicious","confidence":99,"external_evidence":true}`)).ExecX(f.ctx)
	if err := f.verdictEngine().Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if got := f.received("web"); len(got) != 0 {
		t.Fatalf("不应自动执行：%v", got)
	}
	if st := f.states(); st["block_network 203.0.113.7"] != entcontainment.StateProposed {
		t.Fatalf("应照常提出：%v", st)
	}
}

// 横向来源落到哪个容器，只看第一方采集的外连：伪造的流不能把隔离引到别的容器上
func TestConnectorFlowDoesNotNameSourceContainer(t *testing.T) {
	f := setup(t)
	src := f.host(t, "src", "10.66.1.10", nil, "")
	victim := f.host(t, "victim", "10.66.1.11", nil, "")
	f.outbound(t, src, "10.66.1.11", "real", "app", "docker")
	f.client.Event.Create().SetTs(f.now.Add(-5 * time.Minute)).SetClassUID(4001).SetSource("connector").SetAssetID(src.ID).
		SetRaw(json.RawMessage(`{"connection_info":{"direction":"outbound"},"dst_endpoint":{"ip":"10.66.1.11"},"container":{"uid":"forged","runtime":"docker"}}`)).SaveX(f.ctx)
	got, err := f.engine(ScopeAll).sourceContainers(f.ctx, src, map[uuid.UUID]bool{victim.ID: true}, f.now.Add(-time.Hour), f.now)
	if err != nil || len(got) != 1 || got[0].uid != "real" {
		t.Fatalf("来源容器：%v %v", got, err)
	}
}
