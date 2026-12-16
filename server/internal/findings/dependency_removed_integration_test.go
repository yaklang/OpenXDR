//go:build integration

package findings

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/internal/testdb"
)

// 资产换组删待办时摘掉别的待办指向它们的依赖边：等这条上游的 external_dependency 整组摘掉、留给人确认，
// 其余只摘失效的边；受影响的待办立即唤醒
func TestDeleteForAssetDetachesDependents(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("g").SaveX(ctx)
	moving := db.Asset.Create().SetHostname("moving").SetGroupID(g.ID).SaveX(ctx)
	staying := db.Asset.Create().SetHostname("staying").SetGroupID(g.ID).SaveX(ctx)
	upstream := db.Finding.Create().SetGroupID(g.ID).SetAssetID(moving.ID).SetKey("up").SetTitle("up").SaveX(ctx)
	resolved := db.Finding.Create().SetGroupID(g.ID).SetAssetID(staying.ID).SetKey("ok").SetTitle("ok").SetStatus("resolved").SaveX(ctx)
	later := time.Now().Add(24 * time.Hour)
	mk := func(key, blocker string) uuid.UUID {
		return db.Finding.Create().SetGroupID(g.ID).SetAssetID(staying.ID).SetKey(key).SetTitle(key).SetWorkNextCheckAt(later).
			SetWork(EncodeWork(Work{Stage: "blocked", Blocker: blocker, DependsOn: []uuid.UUID{upstream.ID, resolved.ID}})).SaveX(ctx).ID
	}
	blocked := mk("blocked", "external_dependency")
	other := mk("other", "")
	untouched := db.Finding.Create().SetGroupID(g.ID).SetAssetID(staying.ID).SetKey("plain").SetTitle("plain").
		SetWork(EncodeWork(Work{Stage: "waiting", DependsOn: []uuid.UUID{resolved.ID}})).SetWorkNextCheckAt(later).SaveX(ctx)

	now := time.Now()
	tx, err := db.Tx(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := DeleteForAsset(ctx, tx, moving.ID, now); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if db.Finding.Query().CountX(ctx) != 4 {
		t.Fatal("只删换组资产上的待办")
	}
	load := func(id uuid.UUID) (Work, *time.Time) {
		row := db.Finding.GetX(ctx, id)
		var w Work
		if err := json.Unmarshal(row.Work, &w); err != nil {
			t.Fatal(err)
		}
		return w, row.WorkNextCheckAt
	}
	if w, next := load(blocked); w.Blocker != "external_dependency" || len(w.DependsOn) != 0 || w.BlockerDetail == "" || w.LastWakeReason != "dependency_removed" || next.After(now.Add(time.Second)) {
		t.Fatalf("等被删上游的依赖阻塞应整组摘边、保留阻塞并唤醒: %+v %v", w, next)
	}
	if w, next := load(other); len(w.DependsOn) != 1 || w.DependsOn[0] != resolved.ID || w.LastWakeReason != "dependency_removed" || next.After(now.Add(time.Second)) {
		t.Fatalf("其余待办只摘失效的边: %+v %v", w, next)
	}
	if w, next := load(untouched.ID); len(w.DependsOn) != 1 || w.LastWakeReason != "" || next.Sub(later).Abs() > time.Second {
		t.Fatalf("不相关的待办不动: %+v %v", w, next)
	}
}

// 依赖指向已删除的上游时，RefreshWake 不再静默跳过：记一次 dependency_unverifiable 唤醒，依赖仍按未恢复算
func TestRefreshWakeFlagsMissingUpstreamOnce(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("g").SaveX(ctx)
	host := db.Asset.Create().SetHostname("a").SetGroupID(g.ID).SaveX(ctx)
	later := time.Now().Add(24 * time.Hour)
	f := db.Finding.Create().SetGroupID(g.ID).SetAssetID(host.ID).SetKey("k").SetTitle("t").SetWorkOwner("ai").SetWorkNextCheckAt(later).
		SetWork(EncodeWork(Work{Version: 3, Stage: "blocked", Blocker: "external_dependency", DependsOn: []uuid.UUID{uuid.New()}})).SaveX(ctx)
	eval, err := EvaluateDependencies(ctx, db, g.ID, f.ID, []uuid.UUID{uuid.New()})
	if err != nil || eval.Status != DepMissing || !eval.Unrecovered() || len(eval.Missing) != 1 {
		t.Fatalf("不存在的上游应记为无法核实: %+v %v", eval, err)
	}
	now := time.Now()
	if err := RefreshWake(ctx, db, g.ID, now, nil); err != nil {
		t.Fatal(err)
	}
	row := db.Finding.GetX(ctx, f.ID)
	var w Work
	_ = json.Unmarshal(row.Work, &w)
	if w.LastWakeReason != "dependency_unverifiable" || w.DependencyFingerprint == "" || row.WorkNextCheckAt.After(now.Add(time.Second)) {
		t.Fatalf("应唤醒一次: %+v %v", w, row.WorkNextCheckAt)
	}
	db.Finding.UpdateOneID(f.ID).SetWorkNextCheckAt(later).ExecX(ctx)
	if err := RefreshWake(ctx, db, g.ID, now, nil); err != nil {
		t.Fatal(err)
	}
	if next := db.Finding.GetX(ctx, f.ID).WorkNextCheckAt; next.Before(later.Add(-time.Second)) {
		t.Fatal("指纹不变不重复唤醒", next)
	}
}

func TestEvaluateDependenciesUsesOneSnapshot(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("g").SaveX(ctx)
	host := db.Asset.Create().SetHostname("a").SetGroupID(g.ID).SaveX(ctx)
	moved := db.Asset.Create().SetHostname("b").SaveX(ctx)
	mk := func(key string, asset uuid.UUID, status string) uuid.UUID {
		return db.Finding.Create().SetGroupID(g.ID).SetAssetID(asset).SetKey(key).SetTitle(key).SetStatus(status).SaveX(ctx).ID
	}
	gone := mk("moved", moved.ID, "resolved")
	ids := []uuid.UUID{gone, mk("a", host.ID, "resolved"), mk("b", host.ID, "open"), mk("c", host.ID, "resolved"), mk("d", host.ID, "resolved")}
	queries := 0
	db.Intercept(ent.InterceptFunc(func(next ent.Querier) ent.Querier {
		return ent.QuerierFunc(func(ctx context.Context, q ent.Query) (ent.Value, error) {
			queries++
			return next.Query(ctx, q)
		})
	}))
	first, err := EvaluateDependencies(ctx, db, g.ID, uuid.Nil, ids)
	if err != nil || first.Status != DepPending || !slices.Equal(first.Missing, []uuid.UUID{gone}) {
		t.Fatalf("未恢复与已移出组的上游应分别保留: %+v %v", first, err)
	}
	if queries != 1 {
		t.Fatalf("一次依赖求值执行了 %d 次查询", queries)
	}
	slices.Reverse(ids)
	second, err := EvaluateDependencies(ctx, db, g.ID, uuid.Nil, ids)
	if err != nil || first.Fingerprint == "" || first.Fingerprint != second.Fingerprint {
		t.Fatalf("上游顺序不应改变指纹: %+v %v", second, err)
	}
}
