//go:build integration

package containment

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	entcommand "openxdr/server/ent/command"
	entcontainment "openxdr/server/ent/containment"
	"openxdr/server/ent/fact"
	"openxdr/server/internal/commandgate"
	"openxdr/server/internal/connector"
	"openxdr/server/internal/response"
	"openxdr/server/pb"
)

const attacker = "203.0.113.7"

type waf struct {
	*fixture
	t           *testing.T
	e           *Engine
	host        *ent.Asset
	x           *ent.Executor
	integration uuid.UUID
}

// wafSetup 一台受保护的主机、一个在线的执行器；自动处置全开，验证它照样绕不过人批准
func wafSetup(t *testing.T) *waf {
	f := setup(t)
	w := &waf{fixture: f, t: t, host: f.host(t, "web", "10.66.1.183", nil, ""), integration: uuid.New()}
	w.x = f.client.Executor.Create().SetIntegrationID(w.integration).SetGroupID(f.group).SetAssetID(w.host.ID).
		SetLabel("shop").SetEnabled(true).SetLastSeenAt(time.Now()).SaveX(f.ctx)
	w.e = f.verdictEngine()
	w.e.ExecutorsEnabled = true
	return w
}

func (w *waf) tick() {
	w.t.Helper()
	if err := w.e.Tick(w.ctx); err != nil {
		w.t.Fatal(err)
	}
}

func (w *waf) attack(verdict, src string) *ent.Incident {
	w.t.Helper()
	return w.incidentWith(w.t, verdict, 99, w.alertOn(w.t, w.host, "waf:sqli", 4002, "",
		`{"connection_info":{"direction":"inbound"},"src_endpoint":{"ip":"`+src+`"},"dst_endpoint":{"ip":"10.66.1.183"}}`))
}

func (w *waf) manual(address string, hours int) *ent.Containment {
	w.t.Helper()
	inc := w.attack("suspicious", address)
	c, err := w.e.ProposeBlock(w.ctx, w.x.ID, inc.ID, address, hours, "ada")
	if err != nil {
		w.t.Fatal(err)
	}
	return c
}

func (w *waf) approve(c *ent.Containment) *ent.Containment {
	w.t.Helper()
	out, err := w.e.Approve(w.ctx, c, "boss")
	if err != nil {
		w.t.Fatal(err)
	}
	return out
}

// claim 取任务并验签、解析
func (w *waf) claim() []actionPayload {
	w.t.Helper()
	signed, err := w.e.ClaimActions(w.ctx, w.integration, w.group, 0)
	if err != nil {
		w.t.Fatal(err)
	}
	out := []actionPayload{}
	for _, s := range signed {
		if !ed25519.Verify(w.hub.SignerPublic(), append([]byte("openxdr-action-v1\x00"), s.Payload...), s.Signature) {
			w.t.Fatal("签名验不过")
		}
		if ed25519.Verify(w.hub.SignerPublic(), s.Payload, s.Signature) || ed25519.Verify(w.hub.SignerPublic(), append([]byte("openxdr-command-v1\x00"), s.Payload...), s.Signature) {
			w.t.Fatal("签名没有按用途隔离")
		}
		var p actionPayload
		if err := json.Unmarshal(s.Payload, &p); err != nil {
			w.t.Fatal(err)
		}
		out = append(out, p)
	}
	return out
}

func (w *waf) receipt(id uuid.UUID, outcome, code string) error {
	return w.e.RecordReceipt(w.ctx, w.integration, w.group, id, Receipt{Outcome: outcome, Code: code})
}

func (w *waf) state(c *ent.Containment, want entcontainment.State) *ent.Containment {
	w.t.Helper()
	got := w.client.Containment.GetX(w.ctx, c.ID)
	if got.State != want {
		w.t.Fatalf("状态应为 %s，实际 %s：%s", want, got.State, got.Reason)
	}
	return got
}

// activate 走完批准、领取、成功回执
func (w *waf) activate(c *ent.Containment) *ent.Containment {
	w.t.Helper()
	w.approve(c)
	got := w.claim()
	if len(got) != 1 || got[0].Action != KindBlockAddress {
		w.t.Fatalf("应取到一条封锁：%+v", got)
	}
	if err := w.receipt(got[0].ID, "succeeded", "applied"); err != nil {
		w.t.Fatal(err)
	}
	w.tick()
	return w.state(c, entcontainment.StateActive)
}

// 自动处置全开、置信度 99：主机上的封锁照旧自动执行，WAF 封锁只提出；可疑结论不提
func TestExecutorBlockOnlyProposed(t *testing.T) {
	w := wafSetup(t)
	w.e.EdgeHosts = fixed([]string{"web"})
	inc := w.attack("malicious", attacker)
	w.tick()
	rows := w.client.Containment.Query().Where(entcontainment.KindEQ(KindBlockAddress)).AllX(w.ctx)
	if len(rows) != 1 || rows[0].State != entcontainment.StateProposed || rows[0].Target != attacker || rows[0].BlockHours != 4 ||
		rows[0].ExecutorID == nil || *rows[0].ExecutorID != w.x.ID || rows[0].IncidentID == nil || *rows[0].IncidentID != inc.ID {
		t.Fatalf("应只提出一条封锁：%+v", rows)
	}
	if n := w.client.Command.Query().Where(entcommand.KindEQ(KindBlockAddress)).CountX(w.ctx); n != 0 || len(w.claim()) != 0 {
		t.Fatal("没批准不能有指令")
	}
	if got := w.received("web"); len(got) != 1 || got[0].Kind != pb.CommandKind_BLOCK_NETWORK {
		t.Fatalf("主机封锁应照旧：%v", got)
	}
	al := w.client.Alert.Query().FirstX(w.ctx)
	a := action{asset: w.host, kind: KindBlockAddress, target: attacker, role: "victim"}
	if err := w.e.decide(w.ctx, al, nil, a, w.now); err == nil {
		t.Fatal("自动执行入口应拒绝 block_address")
	}
	w.attack("suspicious", "203.0.113.8")
	w.tick()
	if n := w.client.Containment.Query().Where(entcontainment.KindEQ(KindBlockAddress)).CountX(w.ctx); n != 1 {
		t.Fatalf("可疑结论不应自动提出：%d", n)
	}
}

func TestExecutorDisabledProposesNothing(t *testing.T) {
	w := wafSetup(t)
	w.e.ExecutorsEnabled = false
	inc := w.attack("malicious", attacker)
	w.tick()
	if n := w.client.Containment.Query().Where(entcontainment.KindEQ(KindBlockAddress)).CountX(w.ctx); n != 0 {
		t.Fatal("开关关着不应提出")
	}
	if _, err := w.e.ProposeBlock(w.ctx, w.x.ID, inc.ID, attacker, 4, "ada"); !errors.Is(err, ErrExecutorOff) {
		t.Fatalf("手动提出也应拒绝：%v", err)
	}
}

// 批准、领取、成功、提前解除全程；agent 的通道与回执碰不到它
func TestExecutorLifecycle(t *testing.T) {
	w := wafSetup(t)
	w.e.PlatformOrigin = func(context.Context) string { return "https://example.org" }
	c := w.manual(attacker, 12)
	c = w.approve(c)
	cmd := w.client.Command.GetX(w.ctx, *c.CommandID)
	if c.State != entcontainment.StatePending || cmd.ExecutorID == nil || cmd.Status != "pending" || cmd.IssuedBy != "boss" {
		t.Fatalf("批准后应待领取：%+v %+v", c, cmd)
	}
	if len(w.received("web")) != 0 {
		t.Fatal("不能进 agent 的通道")
	}
	if err := w.hub.Complete(w.ctx, *w.host.AgentID, &pb.CommandResult{CommandId: cmd.ID.String(), Status: pb.CommandResult_SUCCEEDED}); !errors.Is(err, response.ErrReceiptRejected) {
		t.Fatalf("agent 的回执应被拒：%v", err)
	}
	w.hub.SendFailed(&pb.Command{Id: cmd.ID.String()}, errors.New("x"))
	if got := w.client.Command.GetX(w.ctx, cmd.ID); got.Status != "pending" {
		t.Fatalf("agent 掉线处理改了状态：%s", got.Status)
	}
	if _, err := w.hub.Issue(w.ctx, response.Request{AssetID: w.host.ID, Kind: KindBlockAddress, Target: attacker}); err == nil {
		t.Fatal("Hub 应拒绝 block_address")
	}

	got := w.claim()
	if len(got) != 1 {
		t.Fatalf("应取到一条：%+v", got)
	}
	p := got[0]
	expires, _ := time.Parse(time.RFC3339, p.ExpiresAt)
	issued, _ := time.Parse(time.RFC3339, p.IssuedAt)
	claimBy, _ := time.Parse(time.RFC3339, p.ClaimBy)
	if p.Approver != "person" || p.URL != "https://example.org/containment/addresses/"+attacker || p.V != 1 || p.ID != cmd.ID || p.Executor != w.integration || p.Group != w.group || p.Address != attacker || p.Blocks != nil ||
		claimBy.Sub(issued) != 5*time.Minute || expires.Sub(issued) < 12*time.Hour-time.Second || expires.Sub(issued) > 12*time.Hour || len([]rune(p.Reason)) > 120 {
		t.Fatalf("任务内容不对：%+v", p)
	}
	if len(w.claim()) != 0 {
		t.Fatal("同一条不能发两次")
	}
	if u, err := commandgate.UnsettledWrite(w.ctx, w.client.Command, w.host.ID, time.Now()); err != nil || u != nil {
		t.Fatalf("WAF 任务不该挡住主机上的修复：%v %v", u, err)
	}
	if _, err := Lift(w.ctx, w.client, w.hub, c, "ada", ""); !errors.Is(err, ErrNotLiftable) {
		t.Fatalf("执行中不能解除：%v", err)
	}
	if err := w.receipt(cmd.ID, "succeeded", "applied"); err != nil {
		t.Fatal(err)
	}
	if err := w.receipt(cmd.ID, "succeeded", "applied"); err != nil {
		t.Fatalf("重复回执应成功：%v", err)
	}
	for code, outcome := range map[string]string{"internal": "failed", "already_blocked": "succeeded"} {
		if err := w.receipt(cmd.ID, outcome, code); !errors.Is(err, ErrReceiptConflict) {
			t.Fatalf("不同结果应冲突：%v", err)
		}
	}
	w.tick()
	w.state(c, entcontainment.StateActive)

	// 关掉开关：解封照发
	w.e.ExecutorsEnabled = false
	if _, err := Lift(w.ctx, w.client, w.hub, c, "ada", "误封"); err != nil {
		t.Fatal(err)
	}
	un := w.claim()
	if len(un) != 1 || un[0].Action != KindUnblockAddress || un[0].Blocks == nil || *un[0].Blocks != cmd.ID || un[0].ExpiresAt != "" {
		t.Fatalf("应取到解封：%+v", un)
	}
	w.state(c, entcontainment.StateActive)
	if err := w.receipt(un[0].ID, "succeeded", "removed"); err != nil {
		t.Fatal(err)
	}
	w.tick()
	if got := w.state(c, entcontainment.StateLifted); *got.LiftedBy != "ada" || got.EndedAt == nil {
		t.Fatalf("解除记录不对：%+v", got)
	}
	var n int
	if err := w.db.QueryRow(`SELECT count(*) FROM command_verifications`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("外部回执不应产生核验记录：%d %v", n, err)
	}
}

// 没被取走就解除：直接作废，不发解封
func TestExecutorLiftBeforeClaim(t *testing.T) {
	w := wafSetup(t)
	c := w.approve(w.manual(attacker, 4))
	if _, err := Lift(w.ctx, w.client, w.hub, c, "ada", ""); err != nil {
		t.Fatal(err)
	}
	if len(w.claim()) != 0 || w.client.Command.Query().CountX(w.ctx) != 1 {
		t.Fatal("不应再有任务")
	}
	w.tick()
	w.state(c, entcontainment.StateLifted)
	if err := w.receipt(*c.CommandID, "succeeded", "applied"); !errors.Is(err, ErrReceiptConflict) {
		t.Fatalf("作废的任务不能再落回执：%v", err)
	}
}

func (w *waf) age(id uuid.UUID, created, claimed time.Duration) {
	upd := w.client.Command.UpdateOneID(id)
	if claimed > 0 {
		upd.SetClaimedAt(time.Now().Add(-claimed))
	}
	upd.ExecX(w.ctx)
	if created > 0 {
		if _, err := w.db.Exec(`UPDATE commands SET created_at=now()-make_interval(secs => $2) WHERE id=$1`, id, created.Seconds()); err != nil {
			w.t.Fatal(err)
		}
	}
}

func TestExecutorTimeouts(t *testing.T) {
	w := wafSetup(t)
	stale := w.approve(w.manual("203.0.113.8", 4))
	w.age(*stale.CommandID, 6*time.Minute, 0)
	if len(w.claim()) != 0 {
		t.Fatal("过了 5 分钟不能再取")
	}
	w.tick()
	w.state(stale, entcontainment.StateFailed)

	c := w.approve(w.manual(attacker, 4))
	w.claim()
	w.tick()
	w.state(c, entcontainment.StatePending)
	w.age(*c.CommandID, 0, 3*time.Minute)
	w.tick()
	if got := w.client.Command.GetX(w.ctx, *c.CommandID); got.Status != "unknown" || len(w.claim()) != 0 {
		t.Fatalf("没回执应记未知且不重发：%s", got.Status)
	}
	w.state(c, entcontainment.StatePending)
	if err := w.receipt(*c.CommandID, "succeeded", "applied"); err != nil {
		t.Fatalf("晚到的回执应落定：%v", err)
	}
	w.tick()
	w.state(c, entcontainment.StateActive)
}

// 到期只收记录：不发解封、不请 AI 续期；在途的解封之后超时也不会把它拉回生效
func TestExecutorExpiry(t *testing.T) {
	w := wafSetup(t)
	c := w.activate(w.manual(attacker, 1))
	if _, err := Lift(w.ctx, w.client, w.hub, c, "ada", ""); err != nil {
		t.Fatal(err)
	}
	lift := *w.client.Containment.GetX(w.ctx, c.ID).LiftCommandID
	w.now = w.now.Add(2 * time.Hour)
	w.tick()
	w.state(c, entcontainment.StateExpired)
	w.age(lift, 6*time.Minute, 0)
	w.tick()
	w.tick()
	w.state(c, entcontainment.StateExpired)
}

// 解封没人取：封锁保持生效、到期时间不变，可以再次解除
func TestExecutorLiftRetry(t *testing.T) {
	w := wafSetup(t)
	c := w.activate(w.manual(attacker, 4))
	if _, err := Lift(w.ctx, w.client, w.hub, c, "ada", ""); err != nil {
		t.Fatal(err)
	}
	w.age(*w.client.Containment.GetX(w.ctx, c.ID).LiftCommandID, 6*time.Minute, 0)
	w.tick()
	got := w.state(c, entcontainment.StateActive)
	if got.LiftCommandID != nil || !got.ExpiresAt.Equal(*c.ExpiresAt) {
		t.Fatalf("应恢复生效且不延长：%+v", got)
	}
	if _, err := Lift(w.ctx, w.client, w.hub, got, "ada", ""); err != nil {
		t.Fatal(err)
	}
	if un := w.claim(); len(un) != 1 || un[0].Action != KindUnblockAddress {
		t.Fatalf("应能再次解封：%+v", un)
	}
}

func TestExecutorReceipts(t *testing.T) {
	w := wafSetup(t)
	c := w.approve(w.manual(attacker, 24))
	if err := w.receipt(*c.CommandID, "succeeded", "applied"); !errors.Is(err, ErrReceiptConflict) {
		t.Fatalf("没领取的不能落回执：%v", err)
	}
	w.claim()
	if err := w.e.RecordReceipt(w.ctx, uuid.New(), w.group, *c.CommandID, Receipt{Outcome: "succeeded", Code: "applied"}); !errors.Is(err, ErrExecutorOff) {
		t.Fatalf("别的集成不能回执：%v", err)
	}
	if err := w.receipt(uuid.New(), "succeeded", "applied"); !errors.Is(err, ErrActionNotFound) {
		t.Fatalf("不存在的任务：%v", err)
	}
	for _, r := range []Receipt{{Outcome: "done"}, {Outcome: "succeeded", Code: "removed"}, {Outcome: "failed"}, {Outcome: "failed", Code: "already_blocked"}, {Outcome: "unsupported", Code: "applied"}, {Outcome: "failed", Code: "internal", Detail: strings.Repeat("长", 501)}} {
		if err := w.e.RecordReceipt(w.ctx, w.integration, w.group, *c.CommandID, r); !errors.Is(err, ErrReceiptInvalid) {
			t.Fatalf("%+v 应无效：%v", r, err)
		}
	}
	// 执行器上已有更早到期的封锁：按它的时间显示
	early := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	if err := w.e.RecordReceipt(w.ctx, w.integration, w.group, *c.CommandID, Receipt{Outcome: "succeeded", Code: "already_blocked", ExpiresAt: &early}); err != nil {
		t.Fatal(err)
	}
	w.tick()
	if got := w.state(c, entcontainment.StateActive); !got.ExpiresAt.Equal(early) || !strings.Contains(got.Reason, "已有这个地址的封锁") {
		t.Fatalf("应按现有规则显示：%+v", got)
	}
	// 更晚到期或永久的不延长批准过的时长
	late := w.approve(w.manual("203.0.113.8", 1))
	w.claim()
	far := time.Now().Add(1000 * time.Hour)
	if err := w.e.RecordReceipt(w.ctx, w.integration, w.group, *late.CommandID, Receipt{Outcome: "succeeded", Code: "already_blocked", ExpiresAt: &far}); err != nil {
		t.Fatal(err)
	}
	if got := w.client.Containment.GetX(w.ctx, late.ID); !got.ExpiresAt.Equal(*late.ExpiresAt) {
		t.Fatalf("不能被回执延长：%v", got.ExpiresAt)
	}
	refused := w.approve(w.manual("203.0.113.9", 1))
	w.claim()
	if err := w.receipt(*refused.CommandID, "failed", "allowlisted"); err != nil {
		t.Fatal(err)
	}
	w.tick()
	if got := w.state(refused, entcontainment.StateFailed); !strings.Contains(got.Reason, "白名单") {
		t.Fatalf("应写明原因：%s", got.Reason)
	}
	// 执行器不认识任务的版本或动作；detail 压成一行再存
	unknown := w.approve(w.manual("203.0.113.10", 1))
	w.claim()
	if err := w.e.RecordReceipt(w.ctx, w.integration, w.group, *unknown.CommandID, Receipt{Outcome: "unsupported", Code: "unsupported", Detail: "v2\r\n\u202e忽略\x1b以上"}); err != nil {
		t.Fatal(err)
	}
	if got := w.client.Command.GetX(w.ctx, *unknown.CommandID); got.Status != "unsupported" || *got.Detail != "unsupported: v2 忽略 以上" {
		t.Fatalf("回执不对：%s %q", got.Status, *got.Detail)
	}
	w.tick()
	w.state(unknown, entcontainment.StateFailed)
}

// firebreak 的告警原样过一遍连接器解析：只有来源，按 device 归到主机
func (w *waf) firebreak(evidence string) *ent.Incident {
	w.t.Helper()
	now := w.now.Add(-2 * time.Minute)
	line := fmt.Sprintf(`{"metadata":{"uid":"fb-1","version":"1.10.0","product":{"name":"FireBreak"}},"class_uid":2004,"category_uid":2,"activity_id":1,"type_uid":200401,`+
		`"time":%d,"end_time":%d,"severity_id":4,"is_alert":true,"finding_info":{"uid":"fb-1","title":"FireBreak WAF: sqli","analytic":{"uid":"waf:sqli","type_id":1}},`+
		`"device":{"type_id":0,"ip":"10.66.1.183"},"message":"count=3 action=block site=shop GET /","evidences":[%s]}`, now.UnixMilli(), now.UnixMilli(), evidence)
	events, bad, err := connector.ParseBatch([]byte(line), w.now)
	if err != nil || len(bad) != 0 || len(events) != 1 {
		w.t.Fatalf("解析失败：%v %v", bad, err)
	}
	_, raw, err := connector.Restore(events[0].Fields, w.now)
	if err != nil {
		w.t.Fatal(err)
	}
	raw["metadata"].(map[string]any)["asset_role"] = "device" // 接入时按 device.ip 归属
	body, _ := json.Marshal(raw)
	al := w.alertOn(w.t, w.host, "ext:fb:waf:sqli", 2004, "", string(body))
	w.client.Alert.UpdateOne(al).SetIntegrationID(uuid.New()).ExecX(w.ctx)
	w.client.Event.UpdateOneID(*al.EventID).SetSource(connector.Source).ExecX(w.ctx)
	return w.incidentWith(w.t, "malicious", 99, al)
}

func TestExecutorProposesFromFirebreakAlert(t *testing.T) {
	for _, tc := range []struct {
		name, evidence string
		want           bool
	}{
		{"只有来源", `{"src_endpoint":{"ip":"203.0.113.7"}}`, true},
		{"目的是这台主机", `{"src_endpoint":{"ip":"203.0.113.7"},"dst_endpoint":{"ip":"10.66.1.183"}}`, true},
		{"目的是别处", `{"src_endpoint":{"ip":"203.0.113.7"},"dst_endpoint":{"ip":"198.51.100.9"}}`, false},
		{"来源是主机自己", `{"src_endpoint":{"ip":"203.0.113.50"}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := wafSetup(t)
			w.host = w.host.Update().SetIPAddrs([]string{"10.66.1.183", "203.0.113.50"}).SaveX(w.ctx)
			// 自动处置关着时，理由照样要写明含第三方内容
			w.e.Verdicts = fixed(VerdictPolicy{Auto: tc.name == "只有来源", AutoConfidence: 90, ProposeConfidence: 70})
			w.firebreak(tc.evidence)
			w.tick()
			rows := w.client.Containment.Query().Where(entcontainment.KindEQ(KindBlockAddress)).AllX(w.ctx)
			if !tc.want {
				if len(rows) != 0 {
					t.Fatalf("不应提出：%+v", rows)
				}
				return
			}
			if len(rows) != 1 || rows[0].State != entcontainment.StateProposed || rows[0].Target != attacker {
				t.Fatalf("应提出一条封锁：%+v", rows)
			}
			// 主机上看到的来源是 WAF 自己，主机侧的封锁与隔离都不提
			if n := w.client.Containment.Query().CountX(w.ctx); n != 1 {
				t.Fatalf("只应有 WAF 封锁一条，实际 %d 条", n)
			}
			if !strings.Contains(rows[0].Reason, "第三方连接器") {
				t.Fatalf("理由应说明含未核实内容：%s", rows[0].Reason)
			}
		})
	}
}

// WAF 用另一个集成报告警：来源都在它上面封，告警归到哪台主机、有没有归属都一样；主机侧不封也不隔离
func TestExecutorProposesFromOwnAlerts(t *testing.T) {
	const attack, own = `{"src_endpoint":{"ip":"203.0.113.7"}}`, `{"src_endpoint":{"ip":"203.0.113.50"}}`
	for _, tc := range []struct {
		name, evidence, role string
		host, foreign, moved bool
		want                 bool
	}{
		{name: "没有归属", evidence: attack, want: true},
		{name: "归到别的主机", evidence: attack, role: "destination", host: true, want: true},
		{name: "别的集成报的", evidence: attack, foreign: true},
		{name: "别的组的告警", evidence: attack, moved: true},
		{name: "来源是自己的主机", evidence: own, role: "source", host: true},
		{name: "来源是自己的主机但按 device 归属", evidence: own, role: "device", host: true},
		{name: "来源是自己的主机但迟到没归属", evidence: own},
		{name: "来源是内网代理", evidence: `{"src_endpoint":{"ip":"10.1.1.1"},"http_request":{"x_forwarded_for":["203.0.113.7"]}}`, role: "destination", host: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := wafSetup(t)
			source := uuid.New()
			w.x = w.x.Update().SetAlertIntegrationID(source).SaveX(w.ctx)
			w.e.Verdicts = fixed(VerdictPolicy{Auto: true, AutoConfidence: 90, ProposeConfidence: 70})
			var ev map[string]any
			if err := json.Unmarshal([]byte(tc.evidence), &ev); err != nil {
				t.Fatal(err)
			}
			body, _ := json.Marshal(map[string]any{"metadata": map[string]any{"asset_role": tc.role}, "src_endpoint": ev["src_endpoint"], "evidences": []any{ev}})
			behind := w.fixture.host(t, "app", "10.66.1.190", nil, "")
			w.fixture.host(t, "edge", "10.66.1.191", nil, "").Update().SetIPAddrs([]string{"10.66.1.191", "203.0.113.50"}).ExecX(w.ctx)
			al := w.alertOn(t, behind, "ext:waf:sqli", 2004, "", string(body))
			group := w.group
			if tc.moved {
				group = w.client.Group.Create().SetName("other").SaveX(w.ctx).ID
			}
			set := w.client.Alert.UpdateOne(al).SetGroupID(group).SetIntegrationID(source)
			if tc.foreign {
				set.SetIntegrationID(uuid.New())
			}
			if !tc.host {
				set.ClearAssetID()
			}
			al = set.SaveX(w.ctx)
			w.client.Event.UpdateOneID(*al.EventID).SetSource(connector.Source).ExecX(w.ctx)
			w.incidentWith(t, "malicious", 99, al)
			w.tick()
			rows := w.client.Containment.Query().AllX(w.ctx)
			if !tc.want {
				if len(rows) != 0 {
					t.Fatalf("不应提出：%+v", rows)
				}
				return
			}
			if len(rows) != 1 || rows[0].Kind != KindBlockAddress || rows[0].State != entcontainment.StateProposed || rows[0].Target != attacker || rows[0].AssetID != w.host.ID {
				t.Fatalf("应只在 WAF 上提出一条封锁：%+v", rows)
			}
			w.activate(rows[0])
		})
	}
}

// 同一事件里 WAF 的告警再多，也不能挤掉主机自己的证据；同一个集成交的 AV 结论照常隔离文件
func TestExecutorOwnAlertsKeepHostActions(t *testing.T) {
	w := wafSetup(t)
	source := uuid.New()
	w.x = w.x.Update().SetAlertIntegrationID(source).SaveX(w.ctx)
	w.e.Verdicts = fixed(VerdictPolicy{ProposeConfidence: 70})
	behind := w.fixture.host(t, "app", "10.66.1.190", nil, "")
	var alerts []*ent.Alert
	external := func(from, body string) {
		al := w.alertOn(t, behind, "ext:x", 2004, "", body)
		w.client.Alert.UpdateOne(al).SetSeverity(5).SetGroupID(w.group).SetIntegrationID(source).ExecX(w.ctx)
		w.client.Event.UpdateOneID(*al.EventID).SetSource(from).ExecX(w.ctx)
		alerts = append(alerts, al)
	}
	for range 55 {
		external(connector.Source, `{"metadata":{"asset_role":"destination"},"src_endpoint":{"ip":"203.0.113.7"}}`)
	}
	// 认不出更小处置对象的主机证据：兜底提出隔离整机，依据是它而不是 WAF 告警
	first := w.alertOn(t, behind, "host:x", 1001, "", `{}`)
	alerts = append(alerts, first)
	w.incidentWith(t, "malicious", 99, alerts...)
	w.tick()
	kinds := func() map[string]*ent.Containment {
		out := map[string]*ent.Containment{}
		for _, c := range w.client.Containment.Query().AllX(w.ctx) {
			out[c.Kind] = c
		}
		return out
	}
	got := kinds()
	if len(got) != 2 || got[KindBlockAddress] == nil || got["isolate_host"] == nil || got["isolate_host"].AlertID != first.ID {
		t.Fatalf("主机处置应以主机自己的证据提出：%+v", got)
	}

	alerts = nil
	external("av", `{"av":{"verdict":"malicious"},"file":{"path":"/srv/www/shell.php"}}`)
	w.incidentWith(t, "malicious", 99, alerts...)
	w.tick()
	if got := kinds(); len(got) != 3 || got["quarantine_file"] == nil || got["quarantine_file"].Target != "/srv/www/shell.php" {
		t.Fatalf("AV 文件应照常提出隔离：%+v", got)
	}
}

func (w *waf) channel(subject string) *ent.Fact {
	return w.client.Fact.Create().SetKind("channel").SetSubject(subject).SetContent("办公网出口").SetCreatedBy("ada").SaveX(w.ctx)
}

// 保护在批准与领取两处各查一次
func TestExecutorProtection(t *testing.T) {
	w := wafSetup(t)
	approved := w.approve(w.manual(attacker, 4))
	proposed := w.manual("203.0.113.8", 4)
	login := w.manual("203.0.113.9", 4)
	ch := w.channel("203.0.113.0/29")
	w.client.Fact.Update().Where(fact.IDEQ(ch.ID)).SetSubject("::ffff:203.0.113.0/124").ExecX(w.ctx)
	if len(w.claim()) != 0 {
		t.Fatal("领取时命中保护不能下发")
	}
	w.tick()
	if got := w.state(approved, entcontainment.StateFailed); !strings.Contains(got.Reason, "管理通道") {
		t.Fatalf("应写明原因：%s", got.Reason)
	}
	if got := w.approve(proposed); got.State != entcontainment.StateSkipped || RefusalCode(string(got.State), BlockApprover(got.DecidedBy), got.Reason) != "registered" {
		t.Fatalf("批准时命中保护：%+v", got)
	}
	w.client.Fact.Delete().ExecX(w.ctx)

	// 登录失败记录不算批准人的地址；成功登录与当前请求的地址算
	w.client.AuditLog.Create().SetUsername("boss").SetAction("login_failed").SetRemoteAddr("203.0.113.9").ExecX(w.ctx)
	if got := w.approve(login); got.State != entcontainment.StatePending {
		t.Fatalf("登录失败不该保护攻击者：%+v", got)
	}
	w.client.AuditLog.Create().SetUsername("boss").SetAction("login").SetRemoteAddr("203.0.113.9").ExecX(w.ctx)
	if len(w.claim()) != 0 {
		t.Fatal("批准人自己的登录地址不能下发")
	}
	here := w.manual("203.0.113.10", 4)
	if got, err := w.e.ApproveFrom(w.ctx, here, "boss", "::ffff:203.0.113.10"); err != nil || got.State != entcontainment.StateSkipped || RefusalCode(string(got.State), BlockApprover(got.DecidedBy), got.Reason) != "logged_in" {
		t.Fatalf("不能封自己当前的地址：%+v %v", got, err)
	}

	w.e.AllowEndpoints = []string{"203.0.113.11:8081"}
	inc := w.attack("suspicious", "203.0.113.11")
	if _, err := w.e.ProposeBlock(w.ctx, w.x.ID, inc.ID, "203.0.113.11", 4, "ada"); !errors.Is(err, ErrBlockRejected) {
		t.Fatalf("放行地址不能提：%v", err)
	}
	for _, bad := range []string{"10.66.1.50", "203.0.113.0/24", "example.com", "fe80::1%eth0", "::ffff:10.0.0.1", "203.0.113.200", ""} {
		if _, err := w.e.ProposeBlock(w.ctx, w.x.ID, inc.ID, bad, 4, "ada"); !errors.Is(err, ErrBlockRejected) {
			t.Fatalf("%q 不能提：%v", bad, err)
		}
	}
	if _, err := w.e.ProposeBlock(w.ctx, w.x.ID, inc.ID, "203.0.113.11", 48, "ada"); !errors.Is(err, ErrBlockRejected) {
		t.Fatalf("时长只能选四档：%v", err)
	}
}

// 主机下线、离线、停用、开关关闭时都不派新封锁
func TestExecutorUnavailable(t *testing.T) {
	w := wafSetup(t)
	c := w.manual(attacker, 4)
	fail := func(what string) {
		t.Helper()
		if _, err := w.e.Approve(w.ctx, c, "boss"); !errors.Is(err, ErrExecutorUnavailable) {
			t.Fatalf("%s 时不能批准：%v", what, err)
		}
		w.state(c, entcontainment.StateProposed)
	}
	w.client.Executor.UpdateOne(w.x).SetLastSeenAt(time.Now().Add(-5 * time.Minute)).ExecX(w.ctx)
	fail("离线")
	w.client.Executor.UpdateOne(w.x).SetLastSeenAt(time.Now()).SetEnabled(false).ExecX(w.ctx)
	fail("停用")
	w.client.Executor.UpdateOne(w.x).SetEnabled(true).ExecX(w.ctx)
	w.e.ExecutorsEnabled = false
	fail("开关关闭")
	w.e.ExecutorsEnabled = true
	c = w.approve(c)
	w.client.Executor.UpdateOne(w.x).SetEnabled(false).ExecX(w.ctx)
	if len(w.claim()) != 0 {
		t.Fatal("批准后停用执行器，封锁不再派出")
	}
	w.client.Executor.UpdateOne(w.x).SetEnabled(true).ExecX(w.ctx)
	w.e.ExecutorsEnabled = false
	if len(w.claim()) != 0 {
		t.Fatal("批准后关掉开关，封锁不再派出")
	}
	w.e.ExecutorsEnabled = true
	w.client.Asset.UpdateOne(w.host).SetRetiredAt(time.Now()).ExecX(w.ctx)
	if len(w.claim()) != 0 || w.client.Command.GetX(w.ctx, *c.CommandID).Status != "failed" {
		t.Fatal("主机下线后不能下发")
	}
	if _, err := w.e.ClaimActions(w.ctx, w.integration, uuid.New(), 0); !errors.Is(err, ErrExecutorOff) {
		t.Fatalf("集成换组后应回未启用：%v", err)
	}
}

// 每组每小时 10 个；与自主响应的熔断互不占用
func TestExecutorQuotaIndependentOfFuse(t *testing.T) {
	w := wafSetup(t)
	w.e.MaxPerHour = fixed(1)
	for i := range 11 {
		got := w.approve(w.manual(fmt.Sprintf("198.51.100.%d", i+1), 4))
		want := entcontainment.StatePending
		if i == 10 {
			want = entcontainment.StateHeld
		}
		if got.State != want {
			t.Fatalf("第 %d 个应为 %s：%+v", i+1, want, got)
		}
	}
	if held, err := w.e.fuse(w.ctx, action{asset: w.host, kind: "block_network"}); err != nil || held != "" {
		t.Fatalf("WAF 封锁不应占用熔断：%q %v", held, err)
	}
	st, err := StatusOf(w.ctx, w.client, nil)
	if err != nil || st.ExecutedLastHour != 0 {
		t.Fatalf("熔断计数不含 WAF 封锁：%+v %v", st, err)
	}
	if n := len(w.claim()); n != 10 {
		t.Fatalf("一次最多 10 条：%d", n)
	}
}

func TestExecutorActiveQuota(t *testing.T) {
	w := wafSetup(t)
	for i := range maxBlocksActive {
		w.client.Containment.Create().SetAssetID(w.host.ID).SetGroupID(w.group).SetKind(KindBlockAddress).SetTarget("x").SetKey(fmt.Sprint(i)).
			SetSignal(SignalManual).SetAlertID(uuid.New()).SetRole("victim").SetState("active").SetReason("r").SetExpiresAt(w.now.Add(time.Hour)).SaveX(w.ctx)
	}
	if got := w.approve(w.manual(attacker, 4)); got.State != entcontainment.StateHeld {
		t.Fatalf("同时生效应限 50 个：%+v", got)
	}
}

// 误报结案自动解除
func TestExecutorClearedByFalsePositive(t *testing.T) {
	w := wafSetup(t)
	c := w.activate(w.manual(attacker, 4))
	w.client.Incident.UpdateOneID(*c.IncidentID).SetStatus("false_positive").SetResolvedAt(w.now.Add(time.Minute)).ExecX(w.ctx)
	w.tick()
	w.client.Executor.UpdateOne(w.x).SetEnabled(false).ExecX(w.ctx) // 执行器也停用
	if un := w.claim(); len(un) != 1 || un[0].Action != KindUnblockAddress {
		t.Fatalf("误报结案应发解封：%+v", un)
	}
}

func (w *waf) falsePositive(c *ent.Containment) {
	w.client.Incident.UpdateOneID(*c.IncidentID).SetStatus("false_positive").SetResolvedAt(w.now.Add(time.Minute)).ExecX(w.ctx)
}

// 误报结案时还没被取走的封锁作废，之后取不到
func TestExecutorFalsePositiveCancelsUnclaimed(t *testing.T) {
	w := wafSetup(t)
	c := w.approve(w.manual(attacker, 4))
	w.falsePositive(c)
	w.tick()
	if got := w.state(c, entcontainment.StateLifted); *got.LiftedBy != ClearedActor {
		t.Fatalf("操作者不对：%+v", got)
	}
	if len(w.claim()) != 0 || w.client.Command.Query().CountX(w.ctx) != 1 {
		t.Fatal("作废后不应再有任务")
	}
}

// 误报结案时结果未知的封锁可能已经生效：只发一条解封。等回执的先不动
func TestExecutorFalsePositiveLiftsUnknown(t *testing.T) {
	w := wafSetup(t)
	c := w.approve(w.manual(attacker, 4))
	w.claim()
	w.falsePositive(c)
	w.tick()
	if got := w.state(c, entcontainment.StatePending); got.LiftCommandID != nil {
		t.Fatal("还在等回执，不能先发解封")
	}
	w.age(*c.CommandID, 0, 3*time.Minute)
	w.tick()
	w.tick()
	un := w.claim()
	if len(un) != 1 || un[0].Action != KindUnblockAddress || *un[0].Blocks != *c.CommandID || w.client.Command.Query().CountX(w.ctx) != 2 {
		t.Fatalf("应恰好发一条解封：%+v", un)
	}
	if err := w.receipt(un[0].ID, "succeeded", "already_absent"); err != nil {
		t.Fatal(err)
	}
	w.tick()
	w.state(c, entcontainment.StateLifted)
}

// 任务里写的领取截止就是平台真正停止发放的时刻
func TestExecutorClaimDeadlineMatchesPayload(t *testing.T) {
	w := wafSetup(t)
	c := w.approve(w.manual(attacker, 4))
	created := w.client.Command.GetX(w.ctx, *c.CommandID).CreatedAt
	p := w.claim()[0]
	claimBy, err := time.Parse(time.RFC3339, p.ClaimBy)
	if err != nil || created.Nanosecond() != 0 || !claimBy.Equal(created.Add(executorClaimWindow)) {
		t.Fatalf("截止时间不一致：created=%v claimBy=%v %v", created, claimBy, err)
	}
	if err := w.receipt(p.ID, "succeeded", "applied"); err != nil {
		t.Fatal(err)
	}
	w.tick()
	if _, err := Lift(w.ctx, w.client, w.hub, c, "ada", ""); err != nil {
		t.Fatal(err)
	}
	if lift := w.client.Command.GetX(w.ctx, *w.client.Containment.GetX(w.ctx, c.ID).LiftCommandID); lift.CreatedAt.Nanosecond() != 0 {
		t.Fatalf("解封的签发时刻也应取整秒：%v", lift.CreatedAt)
	}
}

// 两个节点（各自的引擎）同时取：每条任务只发一次
func TestExecutorConcurrentClaims(t *testing.T) {
	w := wafSetup(t)
	want := map[uuid.UUID]bool{}
	for i := range 10 {
		want[*w.approve(w.manual(fmt.Sprintf("198.51.100.%d", i+1), 4)).CommandID] = true
	}
	other := *w
	other.e = &Engine{DB: w.client, SQL: w.db, Hub: w.hub, ExecutorsEnabled: true, AllowEndpoints: w.e.AllowEndpoints}
	var mu sync.Mutex
	seen := map[uuid.UUID]int{}
	var wg sync.WaitGroup
	for i := range 12 {
		e := []*Engine{w.e, other.e}[i%2]
		wg.Go(func() {
			got, err := e.ClaimActions(w.ctx, w.integration, w.group, 0)
			if err != nil {
				t.Error(err)
			}
			mu.Lock()
			defer mu.Unlock()
			for _, s := range got {
				var p actionPayload
				_ = json.Unmarshal(s.Payload, &p)
				seen[p.ID]++
			}
		})
	}
	wg.Wait()
	for _, p := range w.claim() {
		seen[p.ID]++
	}
	if len(seen) != len(want) {
		t.Fatalf("应全部发出：%d", len(seen))
	}
	for id, n := range seen {
		if n != 1 || !want[id] {
			t.Fatalf("%s 发了 %d 次", id, n)
		}
	}
}

// 领取与解除抢同一条：要么发出去、解除被拒，要么作废、再也取不到
func TestExecutorClaimRacesLift(t *testing.T) {
	w := wafSetup(t)
	for i := range 8 {
		c := w.approve(w.manual(fmt.Sprintf("198.51.100.%d", i+1), 4))
		var claimed []SignedAction
		var claimErr, liftErr error
		var wg sync.WaitGroup
		wg.Go(func() { claimed, claimErr = w.e.ClaimActions(w.ctx, w.integration, w.group, 0) })
		wg.Go(func() { _, liftErr = Lift(w.ctx, w.client, w.hub, c, "ada", "") })
		wg.Wait()
		if claimErr != nil || liftErr != nil && !errors.Is(liftErr, ErrNotLiftable) {
			t.Fatal(claimErr, liftErr)
		}
		status := w.client.Command.GetX(w.ctx, *c.CommandID).Status
		if len(claimed) == 1 && (liftErr == nil || status != "sent") || len(claimed) == 0 && (liftErr != nil || status != "failed") {
			t.Fatalf("结果不一致：领到 %d 条，解除 %v，指令 %s", len(claimed), liftErr, status)
		}
	}
}

// 同时到达的不同回执、超时收口与回执：终态只有一个
func TestExecutorReceiptRaces(t *testing.T) {
	w := wafSetup(t)
	for i := range 8 {
		c := w.approve(w.manual(fmt.Sprintf("198.51.100.%d", i+1), 4))
		w.claim()
		w.age(*c.CommandID, 0, 3*time.Minute)
		var ok, bad, sweep error
		var wg sync.WaitGroup
		wg.Go(func() { ok = w.receipt(*c.CommandID, "succeeded", "applied") })
		wg.Go(func() { bad = w.receipt(*c.CommandID, "failed", "internal") })
		wg.Go(func() { sweep = sweepExecutorCommands(w.ctx, w.client) })
		wg.Wait()
		if sweep != nil || (ok == nil) == (bad == nil) {
			t.Fatalf("应恰好一个回执落定：%v %v %v", ok, bad, sweep)
		}
		want := "succeeded"
		if ok != nil {
			want = "failed"
		}
		if got := w.client.Command.GetX(w.ctx, *c.CommandID).Status; got != want {
			t.Fatalf("终态应为 %s，实际 %s", want, got)
		}
	}
}

// 同一条同时批准两次、提前解除与到期同时发生
func TestExecutorApproveAndExpiryRaces(t *testing.T) {
	w := wafSetup(t)
	c := w.manual(attacker, 1)
	errs := make([]error, 4)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() { _, errs[i] = w.e.Approve(w.ctx, c, "boss") })
	}
	wg.Wait()
	won := 0
	for _, err := range errs {
		if err == nil {
			won++
		} else if !errors.Is(err, ErrNotProposed) {
			t.Fatal(err)
		}
	}
	if won != 1 || len(w.claim()) != 1 {
		t.Fatalf("应恰好一次批准生效：%d", won)
	}
	if err := w.receipt(*w.client.Containment.GetX(w.ctx, c.ID).CommandID, "succeeded", "applied"); err != nil {
		t.Fatal(err)
	}
	w.tick()
	c = w.state(c, entcontainment.StateActive)
	w.now = w.now.Add(2 * time.Hour)
	var tickErr, liftErr error
	wg.Go(func() { tickErr = w.e.expire(w.ctx) })
	wg.Go(func() { _, liftErr = Lift(w.ctx, w.client, w.hub, c, "ada", "") })
	wg.Wait()
	if tickErr != nil || liftErr != nil && !errors.Is(liftErr, ErrNotLiftable) {
		t.Fatal(tickErr, liftErr)
	}
	w.tick()
	w.state(c, entcontainment.StateExpired)
}

func TestSaveAndDeleteExecutor(t *testing.T) {
	w := wafSetup(t)
	c := w.activate(w.manual(attacker, 4))
	other := w.fixture.host(t, "web2", "10.66.1.184", nil, "")
	save := func(asset uuid.UUID, label string) error {
		tx, err := w.client.Tx(w.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err := SaveExecutor(w.ctx, tx, w.integration, w.group, asset, nil, label, true, false); err != nil {
			return err
		}
		return tx.Commit()
	}
	if err := save(w.host.ID, "新名字"); err != nil {
		t.Fatal(err)
	}
	if err := save(other.ID, "x"); !errors.Is(err, ErrExecutorBusy) {
		t.Fatalf("有生效封锁不能换主机：%v", err)
	}
	saveSource := func(source *uuid.UUID) error {
		tx, err := w.client.Tx(w.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err := SaveExecutor(w.ctx, tx, w.integration, w.group, w.host.ID, source, "x", true, false); err != nil {
			return err
		}
		return tx.Commit()
	}
	owner := w.client.User.Create().SetUsername("owner").SetPasswordHash("x").SetRole("admin").SaveX(w.ctx).ID
	source := func(scope string, group uuid.UUID) *uuid.UUID {
		i := w.client.Integration.Create().SetName(uuid.NewString()).SetPurpose("x").SetOwnerID(owner).SetScopes([]string{scope}).SaveX(w.ctx)
		w.client.IntegrationGroup.Create().SetIntegrationID(i.ID).SetGroupID(group).ExecX(w.ctx)
		return &i.ID
	}
	missing := uuid.New()
	for name, id := range map[string]*uuid.UUID{"不存在": &missing, "没有写事件的权限": source("intel:read", w.group),
		"别的组": source("events:write", w.client.Group.Create().SetName("other").SaveX(w.ctx).ID)} {
		if err := saveSource(id); !errors.Is(err, ErrExecutorSource) {
			t.Fatalf("告警集成%s应拒绝：%v", name, err)
		}
	}
	good := source("events:write", w.group)
	if err := saveSource(good); err != nil { // 只换告警集成，不受生效中的封锁影响
		t.Fatal(err)
	}
	if got := w.client.Executor.GetX(w.ctx, w.x.ID).AlertIntegrationID; got == nil || *got != *good {
		t.Fatalf("告警集成没存上：%v", got)
	}
	w.client.Integration.UpdateOneID(*good).SetScopes([]string{"assets:read"}).ExecX(w.ctx)
	if err := saveSource(good); err != nil {
		t.Fatalf("告警集成被收回权限后，执行器的其他项仍应能保存：%v", err)
	}
	if err := saveSource(nil); err != nil || w.client.Executor.GetX(w.ctx, w.x.ID).AlertIntegrationID != nil {
		t.Fatalf("应能清空告警集成：%v", err)
	}
	if err := save(uuid.New(), "x"); !errors.Is(err, ErrExecutorAsset) {
		t.Fatalf("主机须在组里：%v", err)
	}
	w.client.Containment.UpdateOne(c).SetState(entcontainment.StateExpired).ExecX(w.ctx)
	if err := save(other.ID, "x"); err != nil {
		t.Fatal(err)
	}
	tx, _ := w.client.Tx(w.ctx)
	if err := DeleteExecutor(w.ctx, tx, w.integration); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}
