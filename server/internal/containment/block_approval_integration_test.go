//go:build integration

package containment

import (
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent/alert"
	entasset "openxdr/server/ent/asset"
	entcontainment "openxdr/server/ent/containment"
	entintel "openxdr/server/ent/intel"
	"openxdr/server/internal/response"
	"openxdr/server/pb"
)

func TestRuleBlockApproval(t *testing.T) {
	f := setup(t)
	host := f.host(t, "approval-host", "10.1.1.10", nil, "")
	e := f.engine(ScopeAll)
	e.RequireBlockApproval = true
	e.Verdicts = fixed(VerdictPolicy{ProposalTTL: time.Hour})

	propose := func(target string) {
		t.Helper()
		al := f.spray(t, host, target)
		if err := e.decide(f.ctx, al, nil, action{asset: host, kind: "block_network", target: target, role: "victim"}, f.now); err != nil {
			t.Fatal(err)
		}
	}
	propose("192.0.2.12")
	row := f.client.Containment.Query().Where(entcontainment.TargetEQ("192.0.2.12")).OnlyX(f.ctx)
	if row.State != entcontainment.StateProposed || row.CommandID != nil || len(f.received(host.Hostname)) != 0 {
		t.Fatalf("规则命中后应等待审批: %+v", row)
	}
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() { _, _ = e.Approve(f.ctx, row, "admin") })
	}
	wg.Wait()
	if got := len(f.received(host.Hostname)); got != 1 {
		t.Fatalf("并发批准应只下发一次，实际 %d 次", got)
	}
	row = f.client.Containment.GetX(f.ctx, row.ID)
	if row.ApprovedAt == nil || row.ExpiresAt == nil || !row.ExpiresAt.Equal(f.now.Add(get(e.TTL))) {
		t.Fatalf("租约应从审批时间起算: %+v", row)
	}

	propose("198.51.100.10")
	protected := f.client.Containment.Query().Where(entcontainment.TargetEQ("198.51.100.10")).OnlyX(f.ctx)
	networks, err := response.ParseManagementNetworks("198.51.100.0/24")
	if err != nil {
		t.Fatal(err)
	}
	f.hub.ManagementNetworks = networks
	decided, err := e.Approve(f.ctx, protected, "admin")
	if err != nil || decided.State != entcontainment.StateSkipped || len(f.received(host.Hostname)) != 0 {
		t.Fatalf("审批时必须重查 SSH 管理网段: %+v / %v", decided, err)
	}
}

func TestLocalIntelIPAutoBlock(t *testing.T) {
	f := setup(t)
	host := f.host(t, "ioc-host", "10.1.1.10", tierPtr(entasset.ResponseTierProduction), "")
	edge := f.host(t, "ioc-edge", "10.1.1.11", nil, "")
	core := f.host(t, "ioc-core", "10.1.1.12", tierPtr(entasset.ResponseTierCore), "")
	e := f.engine(ScopeLab)
	e.RequireBlockApproval, e.AutoBlockIntelIP = true, true
	e.IntelIPIncludeProduction = true
	if skip, err := e.scoped(f.ctx, host); err != nil || skip == "" {
		t.Fatalf("其他动作仍受全局 lab 范围限制: %q / %v", skip, err)
	}
	e.Verdicts = fixed(VerdictPolicy{ProposalTTL: time.Hour})
	e.EdgeHosts = fixed([]string{edge.Hostname})
	addIOC := func(ip string, level int16, expired bool) {
		row := f.client.Intel.Create().SetKind(entintel.KindIP).SetValue(ip).SetSeverity(level).SetCreatedAt(f.now.Add(-time.Hour))
		if expired {
			row.SetExpiresAt(f.now.Add(-time.Minute))
		}
		row.SaveX(f.ctx)
	}
	alertIP := func(ip string) {
		f.alertOn(t, host, intelIPPrefix+ip, 4001, "", `{"process":{"pid":4242,"name":"client"},"connection_info":{"direction":"outbound"},"dst_endpoint":{"ip":"`+ip+`"}}`)
	}
	addIOC("198.51.100.7", 4, false)
	addIOC("198.51.100.8", 3, false)
	addIOC("198.51.100.9", 5, true)
	addIOC("10.1.1.199", 5, false)
	addIOC("198.51.100.11", 4, false)
	f.alertOn(t, core, intelIPPrefix+"198.51.100.11", 4001, "", `{}`)
	for _, ip := range []string{"198.51.100.7", "198.51.100.8", "198.51.100.9", "198.51.100.10", "10.1.1.199"} {
		alertIP(ip)
	}
	f.client.Alert.Update().Where(alert.RuleIDEQ(intelIPPrefix + "198.51.100.8")).SetSeverity(3).ExecX(f.ctx)
	lab := f.host(t, "ioc-lab", "10.1.1.13", tierPtr(entasset.ResponseTierLab), "")
	f.alertOn(t, lab, "intel:domain:example.invalid", 4001, "", `{}`)
	if err := e.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	got := f.received(host.Hostname)
	targets := map[string]bool{}
	for _, cmd := range got {
		if cmd.Kind != pb.CommandKind_BLOCK_NETWORK {
			t.Fatalf("不应执行封禁以外的动作：%v", cmd)
		}
		targets[cmd.Target] = true
	}
	if len(got) != 2 || !targets["198.51.100.7"] || !targets["198.51.100.8"] {
		t.Fatalf("只应在告警主机封禁命中的有效 IP，不受情报等级限制：%v", got)
	}
	if got := f.received(edge.Hostname); len(got) != 0 {
		t.Fatalf("边界网关不应收到自动处置：%v", got)
	}
	if got := f.received(core.Hostname); len(got) != 0 || f.states()["block_network 198.51.100.11"] != entcontainment.StateSkipped {
		t.Fatalf("核心资产不应收到自动处置：%v", got)
	}
	states := f.states()
	if states["block_network example.invalid"] != entcontainment.StateProposed || states["block_network 10.1.1.199"] != entcontainment.StateSkipped {
		t.Fatalf("其他目标仍应审批或被保护：%v", states)
	}
	e.MaxPerHour, e.IntelIPMaxPerHour = fixed(1), 3
	// 占满普通配额的人工审批处置不能挤占 IP 情报配额。
	f.client.Containment.Create().SetAssetID(host.ID).SetKind("block_network").
		SetTarget("198.51.100.100").SetKey("普通响应").SetSignal("intel:ip:198.51.100.100").
		SetRole(entcontainment.RoleHost).SetAlertID(uuid.New()).SetCreatedAt(f.now).
		SetApprovedAt(f.now).SetDecidedBy("admin").SetState(entcontainment.StateActive).SetReason("审批").
		SaveX(f.ctx)
	addIOC("198.51.100.12", 5, false)
	alertIP("198.51.100.12")
	addIOC("198.51.100.13", 5, false)
	alertIP("198.51.100.13")
	if err := e.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if got := f.received(host.Hostname); len(got) != 1 {
		t.Fatalf("独立配额剩余一次，应仅下发一次：%v", got)
	}
	e.MaxPerHour = fixed(2)
	if reason, err := e.fuse(f.ctx, action{asset: host, kind: "block_network"}); err != nil || reason != "" {
		t.Fatalf("情报自动封禁不能挤占普通配额：%q / %v", reason, err)
	}
	e.Config = &Store{DB: f.client, EnvOn: "true", EnvScope: ScopeLab}
	st, err := StatusOf(f.ctx, f.client, e)
	if err != nil || st.Tripped || !st.IntelIPTripped || st.ExecutedLastHour != 1 || st.IntelIPLastHour != 3 {
		t.Fatalf("两类配额应独立统计：%+v / %v", st, err)
	}
}
