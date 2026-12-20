//go:build integration

package triage

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/testdb"
)

// TestQueuePrioritizesHighSeverityAndCoreAssets 验证待研判新事件队列优先级：
// 高危告警与高重要度核心资产必须插队排在更早到达的低危扫描积压之前，同分严格按 created_at 先进先出。
func TestQueuePrioritizesHighSeverityAndCoreAssets(t *testing.T) {
	ctx, db := testdb.New(t)
	e := &Engine{DB: db, Cooldown: every(30 * time.Minute)}
	now := time.Now()

	group := db.Group.Create().SetName("g-prio").SaveX(ctx)
	normalAsset := db.Asset.Create().SetHostname("edge-01").SetGroupID(group.ID).SetOs("linux").SetCriticality(2).SaveX(ctx)
	coreAsset := db.Asset.Create().SetHostname("db-core").SetGroupID(group.ID).SetOs("linux").SetCriticality(5).SaveX(ctx)

	mkIncident := func(title string, createdAt time.Time, assetID uuid.UUID, sev int16) uuid.UUID {
		inc := db.Incident.Create().
			SetStatus("open").
			SetTitle(title).
			SetCreatedAt(createdAt).
			SetGraph([]byte(`{}`)).
			SaveX(ctx)
		db.Alert.Create().
			SetTs(createdAt).
			SetRuleID("r-" + title).
			SetSeverity(sev).
			SetAssetID(assetID).
			SetIncidentID(inc.ID).
			SaveX(ctx)
		return inc.ID
	}

	// 5 条更早的低危积压事件
	low1 := mkIncident("low-1", now.Add(-10*time.Minute), normalAsset.ID, 2)
	low2 := mkIncident("low-2", now.Add(-9*time.Minute), normalAsset.ID, 2)
	low3 := mkIncident("low-3", now.Add(-8*time.Minute), normalAsset.ID, 2)
	_ = mkIncident("low-4", now.Add(-7*time.Minute), normalAsset.ID, 2)
	_ = mkIncident("low-5", now.Add(-6*time.Minute), normalAsset.ID, 2)

	// 两条较晚到达的严重告警：先普通资产，后核心资产（核心资产分值 55 > 普通资产 52 > 低危 22）
	sev5Normal := mkIncident("sev5-normal", now.Add(-2*time.Minute), normalAsset.ID, 5)
	sev5Core := mkIncident("sev5-core", now.Add(-1*time.Minute), coreAsset.ID, 5)

	got, err := e.queue(ctx, now)
	if err != nil {
		t.Fatalf("queue: %v", err)
	}
	want := []uuid.UUID{sev5Core, sev5Normal, low1, low2, low3}
	if !slices.Equal(ids(got), want) {
		t.Fatalf("优先级队列顺序不符：\n got %v\nwant %v", ids(got), want)
	}
}

// 老化防饿死：等得够久的低危积压追平最高档后，按先来先研判排在新到的严重告警前面；没等够的仍被高危插队。
func TestQueueAgingPreventsLowSeverityStarvation(t *testing.T) {
	ctx, db := testdb.New(t)
	e := &Engine{DB: db, Cooldown: every(30 * time.Minute)}
	now := time.Now()

	group := db.Group.Create().SetName("g-aging").SaveX(ctx)
	normalAsset := db.Asset.Create().SetHostname("edge-01").SetGroupID(group.ID).SetOs("linux").SetCriticality(0).SaveX(ctx)
	coreAsset := db.Asset.Create().SetHostname("db-core").SetGroupID(group.ID).SetOs("linux").SetCriticality(5).SaveX(ctx)
	mk := func(title string, createdAt time.Time, assetID uuid.UUID, sev int16) uuid.UUID {
		inc := db.Incident.Create().SetStatus("open").SetTitle(title).SetCreatedAt(createdAt).SetGraph([]byte(`{}`)).SaveX(ctx)
		db.Alert.Create().SetTs(createdAt).SetRuleID("r-" + title).SetSeverity(sev).SetAssetID(assetID).SetIncidentID(inc.ID).SaveX(ctx)
		return inc.ID
	}

	// 分值 10，等了 8 小时（+48，封顶 55）
	starved := mk("low-starved", now.Add(-8*time.Hour), normalAsset.ID, 1)
	// 分值 10，只等了 1 小时（+6 = 16）
	recentLow := mk("low-recent", now.Add(-time.Hour), normalAsset.ID, 1)
	// 新到的最高档 55
	var fresh []uuid.UUID
	for i := range 4 {
		fresh = append(fresh, mk(fmt.Sprintf("sev5-core-%d", i), now.Add(-time.Duration(4-i)*time.Second), coreAsset.ID, 5))
	}

	got, err := e.queue(ctx, now)
	if err != nil {
		t.Fatalf("queue: %v", err)
	}
	want := append([]uuid.UUID{starved}, fresh...)
	if !slices.Equal(ids(got), want) {
		t.Fatalf("老化顺序不符：\n got %v\nwant %v", ids(got), want)
	}
	if slices.Contains(ids(got), recentLow) {
		t.Fatal("没等够的低危不应挤掉高危")
	}
}
