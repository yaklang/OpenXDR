//go:build integration

package alertscope

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent/alert"
	"openxdr/server/ent/incident"
	"openxdr/server/internal/testdb"
)

// 一个 incident 对各组可见与否，由它全部告警的归属决定；Group 与查询谓词须是同一口径
func TestScope(t *testing.T) {
	ctx, db := testdb.New(t)
	a := db.Group.Create().SetName("a").SaveX(ctx)
	b := db.Group.Create().SetName("b").SaveX(ctx)
	hostA := db.Asset.Create().SetHostname("a1").SetGroupID(a.ID).SaveX(ctx)
	loose := db.Asset.Create().SetHostname("loose").SaveX(ctx)
	type owner struct{ asset, group *uuid.UUID }
	for name, tc := range map[string]struct {
		alerts     []owner
		a, b, both bool
	}{
		"本组资产":         {[]owner{{asset: &hostA.ID}}, true, false, true},
		"资产的组压过告警自带的组": {[]owner{{asset: &hostA.ID, group: &b.ID}}, true, false, true},
		"没有资产看告警的组":    {[]owner{{group: &b.ID}}, false, true, true},
		"跨组须都授权":       {[]owner{{asset: &hostA.ID}, {group: &b.ID}}, false, false, true},
		"资产未分组不回退":     {[]owner{{asset: &loose.ID, group: &a.ID}}, false, false, false},
		"完全未归属":        {[]owner{{}}, false, false, false},
		"混入一条未归属":      {[]owner{{group: &a.ID}, {}}, false, false, false},
		"没有告警":         {nil, false, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			inc := db.Incident.Create().SetGraph(json.RawMessage(`{}`)).SaveX(ctx)
			for _, o := range tc.alerts {
				db.Alert.Create().SetTs(time.Now()).SetRuleID("r").SetSeverity(3).SetIncidentID(inc.ID).
					SetNillableAssetID(o.asset).SetNillableGroupID(o.group).SaveX(ctx)
			}
			for _, q := range []struct {
				groups []uuid.UUID
				want   bool
			}{{[]uuid.UUID{a.ID}, tc.a}, {[]uuid.UUID{b.ID}, tc.b}, {[]uuid.UUID{a.ID, b.ID}, tc.both}, {nil, false}} {
				if got := db.Incident.Query().Where(incident.IDEQ(inc.ID), Incident(q.groups...)).ExistX(ctx); got != q.want {
					t.Errorf("%v 可见性 %v，应为 %v", q.groups, got, q.want)
				}
			}
			for _, al := range db.Alert.Query().Where(alert.IncidentIDEQ(inc.ID)).WithAsset().AllX(ctx) {
				g := Group(al)
				if got := db.Alert.Query().Where(alert.IDEQ(al.ID), In(a.ID)).ExistX(ctx); got != (g != nil && *g == a.ID) {
					t.Errorf("Group=%v 与查询谓词 %v 不一致", g, got)
				}
			}
		})
	}
}
