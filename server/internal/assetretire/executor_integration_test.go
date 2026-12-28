//go:build integration

package assetretire

import (
	"testing"
	"time"

	"github.com/google/uuid"

	entcontainment "openxdr/server/ent/containment"
	"openxdr/server/internal/testdb"
)

// 主机下线：WAF 上没批准的封锁作废，已经派出或生效的留着，仍可提前解除
func TestRetireKeepsExternalBlocks(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("ops").SaveX(ctx)
	a := db.Asset.Create().SetHostname("web").SetGroupID(g.ID).SaveX(ctx)
	want := map[uuid.UUID]entcontainment.State{}
	for _, state := range []entcontainment.State{entcontainment.StateProposed, entcontainment.StatePending, entcontainment.StateActive} {
		c := db.Containment.Create().SetAssetID(a.ID).SetGroupID(g.ID).SetKind("block_address").SetTarget("203.0.113.7").SetKey(string(state)).SetSignal("manual").
			SetAlertID(uuid.New()).SetRole("victim").SetState(state).SetReason("r").SetExecutorID(uuid.New()).SaveX(ctx)
		want[c.ID] = state
		if state == entcontainment.StateProposed {
			want[c.ID] = ""
		}
	}
	if _, err := Retire(ctx, db, a, "admin", "下架", time.Now()); err != nil {
		t.Fatal(err)
	}
	for id, state := range want {
		got := db.Containment.GetX(ctx, id).State
		if state == "" && got == entcontainment.StateProposed || state != "" && got != state {
			t.Errorf("应为 %q，实际 %s", state, got)
		}
	}
}
