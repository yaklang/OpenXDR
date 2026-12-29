//go:build integration

package containment

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/auditlog"
	entcontainment "openxdr/server/ent/containment"
)

// 生效满 10 分钟才查一次；查不到隔几分钟再试；经网关仍有应答就停掉 AI 审批并通知，封锁本身不动
func TestGatewayVerify(t *testing.T) {
	a := gatewaySetup(t)
	a.incidentWith(t, "suspicious", 60, a.flow(attacker, "console.example", nil))
	a.review()
	a.succeed(a.received("web")[0].Id)
	a.tick()
	if got := a.onGateway()[0]; got.State != entcontainment.StateActive {
		t.Fatalf("应先生效：%+v", got)
	}
	began := *a.client.Command.GetX(a.ctx, *a.onGateway()[0].CommandID).CompletedAt
	now := began
	a.e.Now = func() time.Time { return now }
	var notices []string
	var refuse error
	a.e.Notify = func(_ context.Context, title, text, _ string) error {
		notices = append(notices, title+"\n"+text)
		return refuse
	}
	asked, reason := 0, "timeout"
	var contacts []Contact
	a.e.Contacts = func(_ context.Context, group uuid.UUID, address string, from, to time.Time) (Contacts, string, error) {
		asked++
		if group != a.group || address != attacker || !from.Equal(began.Add(verifyGrace)) || !to.Equal(now) {
			t.Errorf("回查条件不对：%s %s %s–%s", group, address, from, to)
		}
		return Contacts{Items: contacts}, reason, nil
	}
	check := func(after time.Duration, calls int, want string) *ent.Containment {
		t.Helper()
		now = began.Add(after)
		if err := a.e.verifyBlocks(a.ctx); err != nil {
			t.Fatal(err)
		}
		c := a.onGateway()[0]
		got := ""
		if c.Verify != nil {
			got = string(*c.Verify) + " " + c.VerifyNote
		}
		if asked != calls || got != want {
			t.Fatalf("%s 后查了 %d 次，记的是 %q", after, asked, got)
		}
		return c
	}
	check(9*time.Minute, 0, "")
	check(10*time.Minute, 1, "unknown timeout")
	check(11*time.Minute, 1, "unknown timeout")
	reason, contacts = "", []Contact{{Host: a.host.IPAddrs[0], Port: 443, Start: began.Add(5 * time.Minute), Counted: true, Sent: true, Answered: true}}
	refuse = errors.New("群机器人连不上")
	check(16*time.Minute, 2, "unknown timeout")
	if a.client.Gateway.GetX(a.ctx, a.g.ID).AiApprove {
		t.Fatal("通知没发出去也要先停掉 AI 审批")
	}
	check(17*time.Minute, 2, "unknown timeout")
	refuse, notices = nil, nil
	c := check(22*time.Minute, 3, "answered "+a.host.IPAddrs[0]+":443")
	if c.State != entcontainment.StateActive || a.client.Gateway.GetX(a.ctx, a.g.ID).AiApprove {
		t.Fatal("应停掉 AI 审批，封锁照旧")
	}
	if len(notices) != 1 || !strings.Contains(notices[0], "已停用 AI 审批") || a.client.AuditLog.Query().Where(auditlog.ActionEQ("gateway_ai_stopped")).CountX(a.ctx) != 1 {
		t.Fatalf("应通知一次并留审计：%q", notices)
	}
	check(30*time.Minute, 3, "answered "+a.host.IPAddrs[0]+":443")

	// 查不到的过了时限不再试；已经在解除的不查
	reset := func() {
		a.client.Containment.UpdateOne(c).ClearVerify().SetVerifyNote("").ClearVerifiedAt().ExecX(a.ctx)
	}
	reset()
	reason = "no_source"
	check(35*time.Minute, 4, "unknown no_source")
	check(41*time.Minute, 4, "unknown no_source")
	// 快到期就不查：之后的应答是 agent 自己解封了
	reset()
	check(4*time.Hour-time.Minute, 4, "")
	a.client.Containment.UpdateOne(c).SetLiftCommandID(uuid.New()).ExecX(a.ctx)
	check(42*time.Minute, 4, "")
	if len(notices) != 1 {
		t.Fatalf("查不到不该通知：%q", notices)
	}
}
