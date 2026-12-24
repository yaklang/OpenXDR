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

// 恶意事件的待审批提议应推送，文案写清动作、目标、影响与显示时区截止时刻，进程文案不把短命进程写成确定在跑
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
	// 恶意但置信度 80（低于 AutoConfidence=90）：全部走待审批提议
	f.incidentWith(t, "malicious", 80,
		f.alertOn(t, web, "rule-x", 1007, "", curlShell),
		f.alertOn(t, app, "rule-y", 1007, "", dockerRaw),
		f.alertOn(t, prod, "rule-z", 3002, "root", loginRaw),
	)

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
		"研判为恶意（置信度 80%）",
		"动作：结束进程",
		"web 进程 sh（PID 4242）",
		"若进程仍在运行将立即终止",
		"动作：封锁外部地址",
		"web 封锁 203.0.113.7",
		"阻断该主机与该地址通信",
		"动作：隔离容器",
		"app 容器 api（4f173e0d45b0）",
		"切断该容器网络",
		"动作：隔离主机",
		"目标：prod",
		"切断该主机除平台控制面与放行地址外的全部网络",
		"审批截止：12-24 14:00 (UTC+08:00)",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("恶意提议通知正文缺少 %q：\n%s", want, body)
		}
	}
}

// 恶意提议首次推送失败不能丢：持久化到 settings 后在退避到期时补发（跨重启/换实例也生效），
// 仅重发仍处于 proposed 的条目，且进程已退出时文案标明已退出；全部处理或过期后不再补发并清理队列
func TestMaliciousProposalRetriesAfterNotifyFailure(t *testing.T) {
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
	al := f.alertOn(t, web, "rule-x", 1007, "", curlShell)
	f.incidentWith(t, "malicious", 80, al)

	fail := true
	var bodies []string
	notify := func(_ context.Context, _, text, _ string) error {
		if fail {
			return errors.New("webhook down")
		}
		bodies = append(bodies, text)
		return nil
	}
	e := f.verdictEngine()
	e.Notify = notify
	if err := e.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if len(bodies) != 0 {
		t.Fatalf("首次失败不应记录成功推送：%v", bodies)
	}
	if _, err := f.client.Setting.Get(f.ctx, proposalNoticeKey); err != nil {
		t.Fatalf("发送失败应把待补发队列持久化到 settings：%v", err)
	}

	// 退避未到期前即使恢复也不立刻重复打扰
	fail = false
	f.now = f.now.Add(30 * time.Second)
	if err := e.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if len(bodies) != 0 {
		t.Fatalf("退避未到期不应补发：%v", bodies)
	}

	// 期间：封锁被人工驳回、涉事进程收到退出事件；模拟重启换一个新 Engine 实例
	block := f.client.Containment.Query().Where(entcontainment.KindEQ("block_network")).OnlyX(f.ctx)
	if _, err := e.Decline(f.ctx, block, "admin", "误报"); err != nil {
		t.Fatal(err)
	}
	ev := f.client.Event.GetX(f.ctx, *al.EventID)
	f.client.Event.Create().SetTs(ev.Ts.Add(5 * time.Second)).SetClassUID(1007).SetSource("agent").SetAssetID(web.ID).
		SetProcessGUID(*ev.ProcessGUID).SetRaw(json.RawMessage(`{"activity_id":2,"process":{"pid":4242,"name":"sh"}}`)).SaveX(f.ctx)

	restarted := f.verdictEngine()
	restarted.Notify = notify
	f.now = f.now.Add(time.Minute)
	if err := restarted.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if len(bodies) != 1 {
		t.Fatalf("重启后退避到期应补发一次，实际 %d 次", len(bodies))
	}
	if strings.Contains(bodies[0], "203.0.113.7") {
		t.Fatalf("已驳回的提议不应出现在补发正文里：\n%s", bodies[0])
	}
	if !strings.Contains(bodies[0], "涉事进程已退出，无需再终止") {
		t.Fatalf("已退出的进程不应写得像还在跑：\n%s", bodies[0])
	}
	if exists, err := f.client.Setting.Query().Where(setting.IDEQ(proposalNoticeKey)).Exist(f.ctx); err != nil || exists {
		t.Fatalf("补发成功后应清空待补发队列：exists=%v err=%v", exists, err)
	}

	// 再跑一轮不再重复发
	f.now = f.now.Add(10 * time.Minute)
	if err := restarted.Tick(f.ctx); err != nil || len(bodies) != 1 {
		t.Fatalf("补发完成后不应重复推送：len=%d err=%v", len(bodies), err)
	}
}
