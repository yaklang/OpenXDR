//go:build integration

package aiskills

import (
	"context"
	"testing"

	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/testdb"
)

func TestManagerGroupPolicyStrictIsolationAndReload(t *testing.T) {
	ctx, db := testdb.New(t)
	groupA := db.Group.Create().SetName("grp-a").SaveX(ctx)
	groupB := db.Group.Create().SetName("grp-b").SaveX(ctx)

	rt, err := airuntime.New(airuntime.Options{
		DataDir: t.TempDir(),
		Config: func(context.Context) airuntime.Config {
			return airuntime.Config{BaseURL: "http://127.0.0.1:11434/v1", APIKey: "sk-1", Model: "m1"}
		},
	})
	if err != nil {
		t.Fatalf("airuntime.New: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()

	mgr, err := New(ctx, db, rt, "")
	if err != nil {
		t.Fatalf("aiskills.New: %v", err)
	}
	defer mgr.Close(context.Background())

	if got := mgr.GroupPolicy(groupA.ID); got != "" {
		t.Fatalf("未配置组策略时应返回空，实际 %q", got)
	}

	// 写入 Group A 专属 L1' 策略并本地热重载
	db.AIPolicy.Create().
		SetScopeKey("group:" + groupA.ID.String()).
		SetGroupID(groupA.ID).
		SetTitle("A 组策略").
		SetContent("仅 A 组：数据库主节点变更须经 DBA 复核").
		SetVersion(1).
		SetUpdatedBy("admin").
		SaveX(ctx)

	if err := mgr.ReloadLocal(ctx); err != nil {
		t.Fatalf("ReloadLocal: %v", err)
	}
	if got := mgr.GroupPolicy(groupA.ID); got != "仅 A 组：数据库主节点变更须经 DBA 复核" {
		t.Fatalf("Group A 策略未加载: %q", got)
	}
	if got := mgr.GroupPolicy(groupB.ID); got != "" {
		t.Fatalf("Group B 严禁读取 Group A 策略: %q", got)
	}
}
