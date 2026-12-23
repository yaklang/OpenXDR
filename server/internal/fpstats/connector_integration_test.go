//go:build integration

package fpstats

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent/alert"
	"openxdr/server/ent/incident"
	"openxdr/server/internal/testdb"
)

// 看过连接器内容得出的良性不推导抑制；连接器事件碰上内置规则的命中也不算这条规则的历史
func TestSweepIgnoresExternalEvidence(t *testing.T) {
	ctx, db := testdb.New(t)
	db.User.Create().SetUsername("alice").SetPasswordHash("x").SetRole("admin").SaveX(ctx)
	group := db.Group.Create().SetName("g").SaveX(ctx)
	host := db.Asset.Create().SetHostname("runner").SetGroupID(group.ID).SaveX(ctx)
	f := &fixture{ctx: ctx, db: db, host: host.ID, t: t}
	s := &Stats{DB: db, Window: 30 * 24 * time.Hour, MinCount: 5, MinRatio: 90, Days: 30, Cooldown: 30 * 24 * time.Hour}
	for range 6 {
		f.judged("tainted", "benign", dns)
	}
	db.Incident.Update().Where(incident.HasAlertsWith(alert.RuleIDEQ("tainted"))).
		SetAiVerdict(json.RawMessage(`{"verdict":"benign","external_evidence":true}`)).ExecX(ctx)
	f.times(6, "foreign", "false_positive", "alice", "", dns)
	db.Alert.Update().Where(alert.RuleIDEQ("foreign")).SetIntegrationID(uuid.New()).ExecX(ctx)
	if n, err := s.Sweep(ctx, time.Now()); err != nil || n != 0 {
		t.Fatalf("不应生成草案，得到 %d %v", n, err)
	}
}
