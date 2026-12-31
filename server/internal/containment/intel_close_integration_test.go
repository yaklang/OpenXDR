//go:build integration

package containment

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/auditlog"
	entcontainment "openxdr/server/ent/containment"
	entintel "openxdr/server/ent/intel"
	"openxdr/server/ent/schema"
	"openxdr/server/pb"
)

func TestIntelIPIncidentClosesOnlyWithAllReceipts(t *testing.T) {
	f := setup(t)
	host := f.host(t, "ip-receipt-host", "10.1.1.10", tierPtr("lab"), "")
	e := f.engine(ScopeLab)
	e.AutoBlockIntelIP = true
	pure := f.client.Incident.Create().SetGraph(json.RawMessage("{}")).SaveX(f.ctx)
	mixed := f.client.Incident.Create().SetGraph(json.RawMessage("{}")).SaveX(f.ctx)
	manual := f.client.Incident.Create().SetGraph(json.RawMessage("{}")).
		SetWork(&schema.IncidentWork{ManualOwner: "analyst"}).SaveX(f.ctx)
	addAlert := func(inc *ent.Incident, rule string) *ent.Alert {
		a := f.alertOn(t, host, rule, 4001, "", "{}")
		if inc != nil {
			a.Update().SetIncidentID(inc.ID).ExecX(f.ctx)
		}
		return a
	}
	first, second, failed := "198.51.100.21", "198.51.100.22", "198.51.100.23"
	for _, ip := range []string{first, second, failed} {
		f.client.Intel.Create().SetKind(entintel.KindIP).SetValue(ip).SetSeverity(4).
			SetCreatedAt(f.now.Add(-time.Hour)).SaveX(f.ctx)
	}
	unlinked := addAlert(nil, intelIPPrefix+first)
	addAlert(pure, intelIPPrefix+second)
	addAlert(mixed, intelIPPrefix+first)
	addAlert(mixed, "ordinary-sigma")
	addAlert(manual, intelIPPrefix+first)
	failedCase := f.client.Incident.Create().SetGraph(json.RawMessage("{}")).SaveX(f.ctx)
	addAlert(failedCase, intelIPPrefix+failed)
	tick := func() {
		t.Helper()
		if err := e.Tick(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	assertOpen := func(id uuid.UUID) {
		t.Helper()
		if got := f.client.Incident.GetX(f.ctx, id); got.Status != "open" {
			t.Fatalf("事件应保持待处理：%+v", got)
		}
	}
	tick()
	assertOpen(pure.ID)
	cmds := make(map[string]*pb.Command)
	for len(cmds) < 3 {
		select {
		case cmd := <-f.inbox[host.Hostname]:
			cmds[cmd.Target] = cmd
		default:
			t.Fatalf("应下发三条封禁指令，实际 %v", cmds)
		}
	}
	reply := func(ip string, status pb.CommandResult_Status) {
		t.Helper()
		err := f.hub.Complete(f.ctx, f.agents[host.Hostname], &pb.CommandResult{CommandId: cmds[ip].Id, Status: status})
		if err != nil {
			t.Fatal(err)
		}
	}
	reply(first, pb.CommandResult_SUCCEEDED)
	reply(failed, pb.CommandResult_FAILED)
	unlinked.Update().SetIncidentID(pure.ID).ExecX(f.ctx)
	tick()
	assertOpen(pure.ID)
	assertOpen(failedCase.ID)
	reply(second, pb.CommandResult_SUCCEEDED)
	tick()
	tick()
	done := f.client.Incident.GetX(f.ctx, pure.ID)
	if done.Status != "closed" || done.ResolutionSource == nil || *done.ResolutionSource != intelIPResolutionSource || done.TriagedAt != nil {
		t.Fatalf("应按封禁回执直接结案：%+v", done)
	}
	for _, ip := range []string{first, second} {
		if f.states()["block_network "+ip] != entcontainment.StateActive {
			t.Fatalf("结案不能提前解除封禁：%s", ip)
		}
	}
	if n := f.client.AuditLog.Query().Where(auditlog.ActionEQ("incident_status"), auditlog.TargetEQ(pure.ID.String())).CountX(f.ctx); n != 1 {
		t.Fatalf("应仅记录一次结案审计，实际 %d", n)
	}
	assertOpen(mixed.ID)
	assertOpen(manual.ID)
	assertOpen(failedCase.ID)
}
