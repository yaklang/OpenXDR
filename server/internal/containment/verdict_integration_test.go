//go:build integration

package containment

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"openxdr/server/ent"
	entasset "openxdr/server/ent/asset"
	entcontainment "openxdr/server/ent/containment"
	"openxdr/server/ent/setting"
	"openxdr/server/internal/triage"
	"openxdr/server/pb"
)

func (f *fixture) verdictEngine() *Engine {
	e := f.engine(ScopeAll)
	e.Verdicts = fixed(VerdictPolicy{Auto: true, AutoConfidence: 90, ProposeConfidence: 70, ProposalTTL: 4 * time.Hour})
	return e
}

// incidentWith 一个研判过的事件，把告警挂进去
func (f *fixture) incidentWith(t *testing.T, verdict string, confidence int, alerts ...*ent.Alert) *ent.Incident {
	raw, _ := json.Marshal(map[string]any{"verdict": verdict, "confidence": confidence, "summary": "测试"})
	inc := f.client.Incident.Create().SetTitle("测试事件").SetStatus("triaged").SetGraph(json.RawMessage(`{}`)).
		SetAiVerdict(raw).SetTriagedAt(f.now.Add(-time.Minute)).SaveX(f.ctx)
	for _, al := range alerts {
		f.client.Alert.UpdateOne(al).SetIncidentID(inc.ID).ExecX(f.ctx)
	}
	return inc
}

const curlShell = `{"process":{"pid":4242,"name":"sh","file":{"path":"/usr/bin/sh"}},"dst_endpoint":{"ip":"203.0.113.7","port":443},"connection_info":{"direction":"outbound"}}`

// 恶意且高置信度：结束涉事进程、封锁外部地址，不隔离主机
func TestMaliciousVerdictContainsMinimally(t *testing.T) {
	f := setup(t)
	web := f.host(t, "web", "10.66.1.183", nil, "")
	f.incidentWith(t, "malicious", 95, f.alertOn(t, web, "rule-x", 1007, "", curlShell))
	if err := f.verdictEngine().Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	got := f.received("web")
	if len(got) != 2 || got[0].Kind != pb.CommandKind_KILL_PROCESS || got[0].Pid != 4242 ||
		got[1].Kind != pb.CommandKind_BLOCK_NETWORK || got[1].Target != "203.0.113.7" {
		t.Fatalf("应结束进程并封锁外部地址：%v", got)
	}
}

// 容器里的告警只隔离容器；内网地址不封
func TestMaliciousVerdictIsolatesContainer(t *testing.T) {
	f := setup(t)
	web := f.host(t, "web", "10.66.1.183", nil, "")
	raw := `{"process":{"pid":77,"name":"bash"},"dst_endpoint":{"ip":"10.66.1.50"},"container":{"uid":"4f173e0d45b0","name":"app","runtime":"docker"}}`
	f.incidentWith(t, "malicious", 92, f.alertOn(t, web, "rule-x", 1007, "", raw))
	if err := f.verdictEngine().Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if got := f.received("web"); len(got) != 1 || got[0].Kind != pb.CommandKind_ISOLATE_CONTAINER || got[0].Target != "4f173e0d45b0" {
		t.Fatalf("应只隔离容器：%v", got)
	}
}

// 可疑：只提出处置并入库，不推送通知；批准后才下发，驳回的作废，过期的作废
func TestSuspiciousVerdictWaitsForApproval(t *testing.T) {
	f := setup(t)
	web := f.host(t, "web", "10.66.1.183", nil, "")
	f.incidentWith(t, "suspicious", 75, f.alertOn(t, web, "rule-x", 1007, "", curlShell))
	e := f.verdictEngine()
	var pushed []string
	e.Notify = func(_ context.Context, title, text, path string) error { pushed = append(pushed, title); return nil }
	if err := e.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if got := f.received("web"); len(got) != 0 {
		t.Fatalf("可疑结论不该直接执行：%v", got)
	}
	if st := f.states(); st["block_network 203.0.113.7"] != entcontainment.StateProposed {
		t.Fatalf("可疑事件应照常提出处置入库：%v", st)
	}
	if len(pushed) != 0 {
		t.Fatalf("可疑事件的提议不应推送通知：%v", pushed)
	}
	// 再跑一轮不重复提出、也不推送
	if err := e.Tick(f.ctx); err != nil || len(pushed) != 0 {
		t.Fatal("可疑事件不应推送", err, pushed)
	}
	kill := f.client.Containment.Query().Where(entcontainment.KindEQ("kill_process")).OnlyX(f.ctx)
	approved, err := e.Approve(f.ctx, kill, "admin")
	if err != nil || approved.State == entcontainment.StateProposed || approved.DecidedBy == nil || *approved.DecidedBy != "admin" {
		t.Fatalf("批准后应下发：%v %v", approved, err)
	}
	if got := f.received("web"); len(got) != 1 || got[0].Kind != pb.CommandKind_KILL_PROCESS {
		t.Fatalf("批准后应下发结束进程：%v", got)
	}
	if _, err := e.Approve(f.ctx, approved, "admin"); err != ErrNotProposed {
		t.Fatalf("不能重复批准：%v", err)
	}
	block := f.client.Containment.Query().Where(entcontainment.KindEQ("block_network")).OnlyX(f.ctx)
	f.now = f.now.Add(5 * time.Hour)
	if err := e.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if st := f.client.Containment.GetX(f.ctx, block.ID).State; st != entcontainment.StateDeclined {
		t.Fatalf("审批超时应作废：%v", st)
	}
	if got := f.received("web"); len(got) != 0 {
		t.Fatalf("过期的不能执行：%v", got)
	}
}

// 批准租约类处置（封锁地址）：审批期限换成租约到期，同一 update 不能既清又设 expires_at（PG 报重复赋值）
func TestApproveLeaseSetsExpiry(t *testing.T) {
	f := setup(t)
	web := f.host(t, "web", "10.66.1.183", nil, "")
	f.incidentWith(t, "suspicious", 75, f.alertOn(t, web, "rule-x", 1007, "", curlShell))
	e := f.verdictEngine()
	if err := e.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	block := f.client.Containment.Query().Where(entcontainment.KindEQ("block_network")).OnlyX(f.ctx)
	approved, err := e.Approve(f.ctx, block, "admin")
	if err != nil {
		t.Fatalf("批准租约类处置不应失败：%v", err)
	}
	if approved.ExpiresAt == nil || !approved.ExpiresAt.Equal(f.now.Add(e.TTL())) {
		t.Fatalf("批准后应按租约到期：%v", approved.ExpiresAt)
	}
	if got := f.received("web"); len(got) != 1 || got[0].Kind != pb.CommandKind_BLOCK_NETWORK {
		t.Fatalf("批准后应下发封锁：%v", got)
	}
}

// 认不出更小的处置对象：实验等级自动隔离主机，生产只提出，核心不动；低于门槛、诱饵观察都不处置
func TestVerdictHostIsolationByTier(t *testing.T) {
	f := setup(t)
	lab := f.host(t, "range", "10.66.1.170", tierPtr(entasset.ResponseTierLab), "")
	prod := f.host(t, "web", "10.66.1.183", nil, "")
	core := f.host(t, "db", "10.66.1.51", tierPtr(entasset.ResponseTierCore), "")
	low := f.host(t, "dev", "10.66.1.52", nil, "")
	login := `{"src_endpoint":{"ip":"10.66.1.9"},"user":{"name":"root"}}`
	f.incidentWith(t, "malicious", 95, f.alertOn(t, lab, "rule-x", 3002, "root", login),
		f.alertOn(t, prod, "rule-x", 3002, "root", login), f.alertOn(t, core, "rule-x", 3002, "root", login))
	f.incidentWith(t, "suspicious", 50, f.alertOn(t, low, "rule-x", 1007, "", curlShell))
	f.incidentWith(t, "malicious", 99, f.alertOn(t, low, "decoy.observation.x", 1007, "", curlShell))
	if err := f.verdictEngine().Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if got := f.received("range"); len(got) != 1 || got[0].Kind != pb.CommandKind_ISOLATE_HOST {
		t.Fatalf("实验等级应自动隔离：%v", got)
	}
	if got := f.received("web"); len(got) != 0 {
		t.Fatalf("生产不自动隔离：%v", got)
	}
	if c := f.client.Containment.Query().Where(entcontainment.AssetIDEQ(prod.ID)).OnlyX(f.ctx); c.Kind != "isolate_host" || c.State != entcontainment.StateProposed {
		t.Fatalf("生产应提出隔离等批准：%v", c)
	}
	for _, h := range []*ent.Asset{core, low} {
		if n := f.client.Containment.Query().Where(entcontainment.AssetIDEQ(h.ID)).CountX(f.ctx); n != 0 {
			t.Fatalf("%s 不该有处置：%d", h.Hostname, n)
		}
	}
}

// 涉事进程已经退出：不提结束进程，外部地址照样封
func TestVerdictSkipsExitedProcess(t *testing.T) {
	f := setup(t)
	web := f.host(t, "web", "10.66.1.183", nil, "")
	al := f.alertOn(t, web, "rule-x", 1007, "", curlShell)
	ev := f.client.Event.GetX(f.ctx, *al.EventID)
	f.client.Event.Create().SetTs(ev.Ts.Add(3 * time.Second)).SetClassUID(1007).SetSource("agent").SetAssetID(web.ID).
		SetProcessGUID(*ev.ProcessGUID).SetRaw(json.RawMessage(`{"activity_id":2,"process":{"pid":4242}}`)).SaveX(f.ctx)
	f.incidentWith(t, "suspicious", 75, al)
	if err := f.verdictEngine().Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	st := f.states()
	if len(st) != 1 || st["block_network 203.0.113.7"] != entcontainment.StateProposed {
		t.Fatalf("只应提出封锁：%v", st)
	}
}

// 恶意事件的待审批提议应推送，文案按一行写清动作、目标、影响与显示时区截止时刻，并按 review.External() 标注外部证据
func TestMaliciousProposalNotifiesWithDetailsAndTimezone(t *testing.T) {
	shanghai, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	prev := triage.DisplayLocation
	triage.DisplayLocation = shanghai
	t.Cleanup(func() { triage.DisplayLocation = prev })

	f := setup(t)
	f.now = time.Date(2026, 12, 24, 2, 0, 0, 0, time.UTC)
	web := f.host(t, "web", "10.66.1.183", nil, "")
	app := f.host(t, "app", "10.66.1.184", nil, "")
	prod := f.host(t, "prod", "10.66.1.185", nil, "")
	dockerRaw := `{"process":{"pid":77,"name":"bash"},"dst_endpoint":{"ip":"10.66.1.50"},"container":{"uid":"4f173e0d45b0","name":"api","runtime":"docker"}}`
	loginRaw := `{"src_endpoint":{"ip":"10.66.1.9"},"user":{"name":"root"}}`
	inc := f.incidentWith(t, "malicious", 80,
		f.alertOn(t, web, "rule-x", 1007, "", curlShell),
		f.alertOn(t, app, "rule-y", 1007, "", dockerRaw),
		f.alertOn(t, prod, "rule-z", 3002, "root", loginRaw),
	)
	// 带 external_evidence 标记：走 review.External() 口径，不靠文案猜
	f.client.Incident.UpdateOne(inc).SetAiVerdict(json.RawMessage(`{"verdict":"malicious","confidence":80,"external_evidence":true}`)).ExecX(f.ctx)

	e := f.verdictEngine()
	var titles, bodies []string
	e.Notify = func(_ context.Context, title, text, path string) error {
		if path != "/containment" {
			t.Errorf("路径应为 /containment，实际 %q", path)
		}
		titles, bodies = append(titles, title), append(bodies, text)
		return nil
	}
	if err := e.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if len(titles) != 1 || titles[0] != "处置待审批：测试事件" {
		t.Fatalf("恶意提议应推送一次，实际 %v", titles)
	}
	body := bodies[0]
	for _, want := range []string{
		"研判为恶意（置信度 80%）；含第三方连接器或 AV 扫描集成未核实内容，须人工批准",
		"· 结束进程｜web 进程 sh（PID 4242）｜若仍在运行则终止（可能已退出，按身份核对）｜截止 12-24 14:00 (UTC+08:00)",
		"· 封锁外部地址｜web 封锁 203.0.113.7｜阻断该主机通信（租约 24 小时，到期自动解除）｜截止 12-24 14:00 (UTC+08:00)",
		"· 隔离容器｜app 容器 api（4f173e0d45b0）｜断容器网，不影响宿主机（租约 24 小时，到期自动解除）｜截止 12-24 14:00 (UTC+08:00)",
		"· 隔离主机｜prod｜断主机外网，仅留控制面与放行地址（租约 24 小时，到期自动解除）｜截止 12-24 14:00 (UTC+08:00)",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("恶意提议通知正文缺少 %q：\n%s", want, body)
		}
	}
	// 再跑一轮不重复推
	if err := e.Tick(f.ctx); err != nil || len(titles) != 1 {
		t.Fatalf("已通知的提议不应重复推：len=%d err=%v", len(titles), err)
	}
}

// 可疑提议入库时不推；后续事件改判为恶意后推送且只推一次
func TestSuspiciousReclassifiedToMaliciousNotifiesOnce(t *testing.T) {
	f := setup(t)
	web := f.host(t, "web", "10.66.1.183", nil, "")
	inc := f.incidentWith(t, "suspicious", 75, f.alertOn(t, web, "rule-x", 1007, "", curlShell))

	e := f.verdictEngine()
	var pushed []string
	e.Notify = func(_ context.Context, title, text, _ string) error {
		pushed = append(pushed, title+"\n"+text)
		return nil
	}
	for range 2 {
		if err := e.Tick(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	if len(pushed) != 0 {
		t.Fatalf("可疑事件始终不应推送：%v", pushed)
	}
	if n := f.client.Containment.Query().Where(entcontainment.StateEQ(entcontainment.StateProposed)).CountX(f.ctx); n != 2 {
		t.Fatalf("可疑提议应照常入库：%d", n)
	}

	// 事件改判为恶意：同键提议已在途，按状态扫描应补推且只推一次
	f.now = f.now.Add(2 * time.Minute)
	f.client.Incident.UpdateOne(inc).
		SetAiVerdict(json.RawMessage(`{"verdict":"malicious","confidence":82,"summary":"改判恶意"}`)).
		SetTriagedAt(f.now).ExecX(f.ctx)
	if err := e.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if len(pushed) != 1 || !strings.Contains(pushed[0], "203.0.113.7") {
		t.Fatalf("改判恶意后应推送已有待审批提议：%v", pushed)
	}
	if err := e.Tick(f.ctx); err != nil || len(pushed) != 1 {
		t.Fatalf("改判推送后不应重复推：len=%d err=%v", len(pushed), err)
	}
}

// 提议入库后尚未通知即重启，新实例仍会推；通知失败当轮即停、下轮重试成功且不重复；
// 已批准、已驳回、已过期的均不推，已离开 proposed 的 ID 从 settings 自动剪枝
func TestMaliciousProposalCrashRecoveryRetryAndPrune(t *testing.T) {
	f := setup(t)
	f.now = time.Date(2026, 12, 24, 2, 0, 0, 0, time.UTC)
	web := f.host(t, "web", "10.66.1.183", nil, "")
	app := f.host(t, "app", "10.66.1.184", nil, "")
	al1 := f.alertOn(t, web, "rule-x", 1007, "", curlShell)
	alKeep := f.alertOn(t, app, "rule-keep", 1007, "", `{"activity_id":1,"process":{"pid":4243,"name":"nc","file":{"path":"/usr/bin/nc"}}}`)
	al2 := f.alertOn(t, app, "rule-y", 1007, "", `{"dst_endpoint":{"ip":"198.51.100.9"},"connection_info":{"direction":"outbound"}}`)
	f.incidentWith(t, "malicious", 80, al1, alKeep)
	f.incidentWith(t, "malicious", 80, al2)

	// 1. 模拟提议已落库但未发送通知即进程崩溃（先仅用 Notify=nil 入库）
	crash := f.verdictEngine()
	crash.Notify = nil
	if err := crash.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if n := f.client.Containment.Query().Where(entcontainment.StateEQ(entcontainment.StateProposed)).CountX(f.ctx); n != 4 {
		t.Fatalf("应已落库 4 条提议：%d", n)
	}

	// 2. 重启后新实例首次通知失败：遇到第一个失败当轮立即停止，不逐条拖住循环
	fail := true
	attempts := 0
	var bodies []string
	notify := func(_ context.Context, _, text, _ string) error {
		attempts++
		if fail {
			return errors.New("webhook down")
		}
		bodies = append(bodies, text)
		return nil
	}
	restarted := f.verdictEngine()
	restarted.Notify = notify
	if err := restarted.Tick(f.ctx); err != nil {
		t.Fatalf("通知失败不应让 Tick 返回错误：%v", err)
	}
	if attempts != 1 || len(bodies) != 0 {
		t.Fatalf("首次失败应立刻停止本轮不再尝试后续事件：attempts=%d bodies=%d", attempts, len(bodies))
	}

	// 期间：事件 1 的封锁被驳回、web 上 sh(4242) 退出而 app 上 nc(4243) 仍存活；事件 2 的封锁被批准
	block1 := f.client.Containment.Query().Where(entcontainment.TargetEQ("203.0.113.7")).OnlyX(f.ctx)
	if _, err := restarted.Decline(f.ctx, block1, "admin", "误报"); err != nil {
		t.Fatal(err)
	}
	block2 := f.client.Containment.Query().Where(entcontainment.TargetEQ("198.51.100.9")).OnlyX(f.ctx)
	if _, err := restarted.Approve(f.ctx, block2, "admin"); err != nil {
		t.Fatal(err)
	}
	ev := f.client.Event.GetX(f.ctx, *al1.EventID)
	f.client.Event.Create().SetTs(ev.Ts.Add(5 * time.Second)).SetClassUID(1007).SetSource("agent").SetAssetID(web.ID).
		SetProcessGUID(*ev.ProcessGUID).SetRaw(json.RawMessage(`{"activity_id":2,"process":{"pid":4242,"name":"sh"}}`)).SaveX(f.ctx)

	// 3. 下一轮渠道恢复：已退出的 sh(4242) 已自动收掉，只推仍存活的 nc(4243)，已批准/已驳回的绝不推
	fail = false
	f.now = f.now.Add(10 * time.Second)
	if err := restarted.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if len(bodies) != 1 {
		t.Fatalf("恢复后应只推送剩余 1 个事件，实际 %d：%v", len(bodies), bodies)
	}
	if strings.Contains(bodies[0], "203.0.113.7") || strings.Contains(bodies[0], "198.51.100.9") {
		t.Fatalf("已驳回或已批准的提议不应推送：\n%s", bodies[0])
	}
	if strings.Contains(bodies[0], "PID 4242") || !strings.Contains(bodies[0], "进程 nc（PID 4243）") {
		t.Fatalf("已退出的 sh(4242) 应自动收掉，仅推送存活的 nc(4243)：\n%s", bodies[0])
	}

	// 4. 再跑一轮不重复推；审批到期后自动剪掉 settings 中的旧 ID
	if err := restarted.Tick(f.ctx); err != nil || len(bodies) != 1 {
		t.Fatalf("不应重复推送：len=%d err=%v", len(bodies), err)
	}
	f.now = f.now.Add(5 * time.Hour)
	if err := restarted.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if exists, err := f.client.Setting.Query().Where(setting.IDEQ(proposalNotifiedKey)).Exist(f.ctx); err != nil || exists {
		t.Fatalf("全部提议离开 proposed 后应清理已通知集合：exists=%v err=%v", exists, err)
	}

	// 5. 失败后一直拖到过期：不再补推
	al3 := f.alertOn(t, web, "rule-exp", 1007, "", `{"dst_endpoint":{"ip":"198.51.100.77"},"connection_info":{"direction":"outbound"}}`)
	f.incidentWith(t, "malicious", 80, al3)
	fail = true
	if err := restarted.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	fail = false
	f.now = f.now.Add(5 * time.Hour)
	if err := restarted.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if len(bodies) != 1 {
		t.Fatalf("过期的提议不应补推：len=%d", len(bodies))
	}
}

// 通知渠道故障不影响同一轮里的到期租约解除，且渠道恢复后提议照常补推
func TestProposalNotifyFailureDoesNotBlockExpiry(t *testing.T) {
	f := setup(t)
	web := f.host(t, "web", "10.66.1.183", nil, "")
	al := f.alertOn(t, web, "rule-x", 1007, "", `{"dst_endpoint":{"ip":"203.0.113.7"},"connection_info":{"direction":"outbound"}}`)
	f.incidentWith(t, "malicious", 80, al)
	// 一条已到期的活跃租约
	active := f.client.Containment.Create().
		SetCreatedAt(f.now.Add(-25 * time.Hour)).
		SetAssetID(web.ID).SetKind("block_network").SetTarget("198.51.100.5").
		SetKey(web.ID.String() + "|block_network|198.51.100.5").
		SetSignal("intel:ip:198.51.100.5").SetAlertID(al.ID).
		SetRole(entcontainment.RoleHost).SetState(entcontainment.StateActive).
		SetReason("到期测试").SetExpiresAt(f.now.Add(-time.Minute)).SaveX(f.ctx)

	fail := true
	var pushed []string
	e := f.verdictEngine()
	e.Notify = func(_ context.Context, title, _, _ string) error {
		if fail {
			return errors.New("webhook down")
		}
		pushed = append(pushed, title)
		return nil
	}
	if err := e.Tick(f.ctx); err != nil {
		t.Fatalf("通知失败不应影响 Tick 主流程：%v", err)
	}
	got := f.received("web")
	if len(got) != 1 || got[0].Kind != pb.CommandKind_UNBLOCK_NETWORK {
		t.Fatalf("应已下发解除封锁指令：%v", got)
	}
	if len(pushed) != 0 {
		t.Fatalf("失败时不应计为已推送：%v", pushed)
	}
	// 收到解除成功回执后，即便通知仍然失败，对账也照常把租约推进为 expired
	if err := f.hub.Complete(f.ctx, f.agents["web"], &pb.CommandResult{
		CommandId: got[0].Id, Status: pb.CommandResult_SUCCEEDED, Detail: "unblocked",
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.Tick(f.ctx); err != nil {
		t.Fatalf("通知持续失败也不应阻断对账：%v", err)
	}
	if st := f.client.Containment.GetX(f.ctx, active.ID).State; st != entcontainment.StateExpired {
		t.Fatalf("到期租约应照常解除，实际状态 %s", st)
	}

	fail = false
	if err := e.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if len(pushed) != 1 {
		t.Fatalf("渠道恢复后应补推一次，实际 %d", len(pushed))
	}
}

// 已结案、判误报、已授权的事件即使仍有未过期 proposed 提议也不再推送
func TestClosedOrResolvedIncidentDoesNotNotifyProposals(t *testing.T) {
	f := setup(t)
	web := f.host(t, "web", "10.66.1.183", nil, "")
	for i, status := range []string{"closed", "false_positive", "authorized"} {
		ip := "203.0.113." + string(rune('1'+i))
		al := f.alertOn(t, web, "rule-"+status, 1007, "", `{"dst_endpoint":{"ip":"`+ip+`"},"connection_info":{"direction":"outbound"}}`)
		inc := f.incidentWith(t, "malicious", 80, al)
		// 先入库 proposed（尚未推送），再把事件设为已结案/误报/授权
		seed := f.verdictEngine()
		seed.Notify = nil
		if err := seed.Tick(f.ctx); err != nil {
			t.Fatal(err)
		}
		f.client.Incident.UpdateOne(inc).SetStatus(status).ExecX(f.ctx)
	}
	if n := f.client.Containment.Query().Where(entcontainment.StateEQ(entcontainment.StateProposed)).CountX(f.ctx); n != 3 {
		t.Fatalf("应有 3 条未过期 proposed 提议：%d", n)
	}

	e := f.verdictEngine()
	var pushed []string
	e.Notify = func(_ context.Context, title, _, _ string) error {
		pushed = append(pushed, title)
		return nil
	}
	if err := e.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if len(pushed) != 0 {
		t.Fatalf("非活跃事件不应推送待审批处置：%v", pushed)
	}
}

// 第一次查询之后、发送前被批准的提议不推，也不记入已通知集合；配置了边界网关时文案写明尝试边界网关
func TestProposalApprovedAfterInitialScanIsSkipped(t *testing.T) {
	f := setup(t)
	web := f.host(t, "web", "10.66.1.183", nil, "")
	app := f.host(t, "app", "10.66.1.184", nil, "")
	seed := f.verdictEngine()
	seed.Notify = nil
	// 分两轮入库：发送按创建时间排序，同一时刻的先后不固定
	for i, host := range []*ent.Asset{web, app} {
		al := f.alertOn(t, host, "rule-"+string(rune('1'+i)), 1007, "", `{"dst_endpoint":{"ip":"203.0.113.1`+string(rune('1'+i))+`"},"connection_info":{"direction":"outbound"}}`)
		inc := f.incidentWith(t, "malicious", 80, al)
		f.client.Incident.UpdateOne(inc).SetTitle([]string{"事件一", "事件二"}[i]).ExecX(f.ctx)
		if err := seed.Tick(f.ctx); err != nil {
			t.Fatal(err)
		}
		f.now = f.now.Add(time.Second)
	}
	prop2 := f.client.Containment.Query().Where(entcontainment.TargetEQ("203.0.113.12")).OnlyX(f.ctx)

	e := f.verdictEngine()
	e.EdgeHosts = fixed([]string{"gw-edge"})
	var pushed []string
	e.Notify = func(ctx context.Context, title, body, _ string) error {
		pushed = append(pushed, title+"\n"+body)
		// 在发送事件一时批准事件二的提议（初次扫描已把两者都查出来了）
		if strings.Contains(title, "事件一") {
			if _, err := e.Approve(ctx, prop2, "admin"); err != nil {
				return err
			}
		}
		return nil
	}
	if err := e.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if len(pushed) != 1 || !strings.Contains(pushed[0], "事件一") {
		t.Fatalf("发前已被批准的事件二不应推送：%v", pushed)
	}
	if !strings.Contains(pushed[0], "阻断该主机，并按配置尝试边界网关") {
		t.Fatalf("配置边界网关时文案不对：\n%s", pushed[0])
	}
	notified, err := e.loadProposalNotified(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if notified[prop2.ID] {
		t.Fatal("跳过的提议不应记入已通知集合")
	}
}

// 每轮 Tick 最多发送 3 个事件，4 个恶意事件分两轮发完且不重复
func TestProposalNotifyBatchLimitAcrossTicks(t *testing.T) {
	f := setup(t)
	for i := range 4 {
		host := f.host(t, "host-"+string(rune('a'+i)), "10.66.1."+string(rune('1'+i)), nil, "")
		ip := "198.51.100." + string(rune('1'+i))
		al := f.alertOn(t, host, "rule-x", 1007, "", `{"dst_endpoint":{"ip":"`+ip+`"},"connection_info":{"direction":"outbound"}}`)
		inc := f.incidentWith(t, "malicious", 80, al)
		f.client.Incident.UpdateOne(inc).SetTitle("事件-" + string(rune('A'+i))).ExecX(f.ctx)
		f.now = f.now.Add(time.Second)
	}

	e := f.verdictEngine()
	var pushed []string
	e.Notify = func(_ context.Context, title, _, _ string) error {
		pushed = append(pushed, title)
		return nil
	}
	if err := e.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if len(pushed) != 3 {
		t.Fatalf("第一轮应最多发送 3 个事件，实际 %d：%v", len(pushed), pushed)
	}
	if err := e.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if len(pushed) != 4 {
		t.Fatalf("第二轮应补完第 4 个事件，实际 %d：%v", len(pushed), pushed)
	}
	if err := e.Tick(f.ctx); err != nil || len(pushed) != 4 {
		t.Fatalf("第三轮不应再重复推送：len=%d err=%v", len(pushed), err)
	}
}
