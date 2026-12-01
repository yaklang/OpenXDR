//go:build integration

package standingrules

import (
	"encoding/json"
	"testing"
	"time"

	"openxdr/server/ent/standingrule"
	"openxdr/server/ent/standingrulerun"
	"openxdr/server/internal/findings"
	"openxdr/server/internal/testdb"
)

// 人工档拿 Tick 开头的旧快照转交时，不能冲掉期间会话写入的修复预留与证据；会话持有租约时本轮跳过
func TestHandleHumanKeepsConcurrentWork(t *testing.T) {
	ctx, db := testdb.New(t)
	if err := SeedBuiltins(ctx, db); err != nil {
		t.Fatal(err)
	}
	rule := db.StandingRule.Query().Where(standingrule.BuiltinKeyEQ(TplStaleConnArchive)).OnlyX(ctx)
	grp := db.Group.Create().SetName("prod").SaveX(ctx)
	host := db.Asset.Create().SetHostname("app-1").SetGroupID(grp.ID).SetOs("linux").SaveX(ctx)
	stale := db.Finding.Create().SetGroupID(grp.ID).SetAssetID(host.ID).SetKey("ssh-stale").SetTitle("发现废弃密钥").SaveX(ctx)
	r := &Runner{DB: db}

	// 会话领走待办（租约未到期）：本轮不动它
	lease := time.Now().Add(time.Hour)
	db.Finding.UpdateOneID(stale.ID).SetWorkLeaseUntil(lease).SetWork(findings.EncodeWork(findings.Work{RepairAttempts: 1})).ExecX(ctx)
	if err := r.handleHuman(ctx, rule, stale, host); err != nil {
		t.Fatal(err)
	}
	got := db.Finding.GetX(ctx, stale.ID)
	if got.WorkOwner == "human" || db.StandingRuleRun.Query().Where(standingrulerun.FindingIDEQ(stale.ID)).ExistX(ctx) {
		t.Fatalf("对方持有租约时应跳过本轮: owner=%s", got.WorkOwner)
	}

	// 租约释放后在最新 work 上转交：修复预留与证据都在
	db.Finding.UpdateOneID(stale.ID).ClearWorkLeaseUntil().ExecX(ctx)
	if err := r.handleHuman(ctx, rule, stale, host); err != nil {
		t.Fatal(err)
	}
	got = db.Finding.GetX(ctx, stale.ID)
	var w findings.Work
	_ = json.Unmarshal(got.Work, &w)
	if got.WorkOwner != "human" || w.RepairAttempts != 1 || w.Blocker != "manual_business_decision" {
		t.Fatalf("应在最新 work 上转交且保留修复预留: owner=%s work=%+v", got.WorkOwner, w)
	}
}
