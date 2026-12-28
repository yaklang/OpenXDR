//go:build integration

package closurereview

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/containment"
)

// externalBlock 把告警的处置换成一条 WAF 封锁；keep 为真时保留原来主机上的处置
func externalBlock(t *testing.T, state containment.State, keep bool) (*fixture, *ent.Containment) {
	f, c := setupContained(t)
	cmd := f.db.Command.Create().SetAssetID(f.asset.ID).SetKind("block_address").SetTarget("203.0.113.7").SetExecutorID(uuid.New()).
		SetStatus("succeeded").SetCompletedAt(c.CreatedAt.Add(time.Minute)).SaveX(f.ctx)
	x := f.db.Containment.Create().SetAssetID(f.asset.ID).SetAlertID(f.al.ID).SetIncidentID(f.inc.ID).SetCreatedAt(c.CreatedAt).SetKind("block_address").
		SetTarget("203.0.113.7").SetKey("waf").SetSignal("ai:verdict").SetRole(containment.RoleVictim).SetReason("封锁").SetState(state).SetCommandID(cmd.ID).
		SetExecutorID(*cmd.ExecutorID).SetExpiresAt(time.Now().Add(time.Hour)).SaveX(f.ctx)
	if !keep {
		f.db.Containment.DeleteOneID(c.ID).ExecX(f.ctx)
	}
	return f, x
}

// WAF 说封上了不算处置成功的证据：只有它时事件不能按已遏制结案
func TestExternalReceiptCannotCloseIncident(t *testing.T) {
	for _, state := range []containment.State{containment.StateActive, containment.StateExpired, containment.StateLifted} {
		f, _ := externalBlock(t, state, false)
		if _, err := loadContained(f.ctx, f.db, f.db.Incident.GetX(f.ctx, f.inc.ID)); !errors.Is(err, ErrIneligible) {
			t.Fatalf("%s：应不具备结案条件：%v", state, err)
		}
		if ok, _ := f.r.Review(f.ctx, f.inc.ID); ok || f.db.Incident.GetX(f.ctx, f.inc.ID).Status == "closed" {
			t.Fatalf("%s：WAF 回执让事件结了案", state)
		}
	}
}

// 主机上的处置本来就够时，WAF 封锁不挡结案，也不进审计材料；还没落定的照样挡住
func TestExternalBlockBesideHostContainment(t *testing.T) {
	f, x := externalBlock(t, containment.StateActive, true)
	m, err := loadContained(f.ctx, f.db, f.db.Incident.GetX(f.ctx, f.inc.ID))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range m.Contained.Rows {
		if c.ID == x.ID {
			t.Fatal("WAF 封锁进了处置证据")
		}
	}
	for _, state := range []containment.State{containment.StateProposed, containment.StatePending, containment.StateFailed} {
		f.db.Containment.UpdateOne(x).SetState(state).ExecX(f.ctx)
		if _, err := loadContained(f.ctx, f.db, f.db.Incident.GetX(f.ctx, f.inc.ID)); !errors.Is(err, ErrIneligible) {
			t.Fatalf("%s：应不具备结案条件：%v", state, err)
		}
	}
}
