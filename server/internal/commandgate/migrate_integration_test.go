//go:build integration

package commandgate

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"openxdr/server/ent"
	"openxdr/server/ent/commandpolicy"
	"openxdr/server/internal/testdb"
)

// 有旧免审批名单的组换成默认高风险名单；人工名单不动；再跑一次什么都不变，
// 管理员清空的黑名单也不会被补回来。
func TestMigrateAllowToDeny(t *testing.T) {
	ctx, db := testdb.New(t)
	legacy := db.Group.Create().SetName("legacy").SaveX(ctx)
	db.Group.Create().SetName("cleared").SaveX(ctx)
	for _, p := range []string{"uptime", "df -hT"} {
		db.CommandPolicy.Create().SetGroupID(legacy.ID).SetOrigin(commandpolicy.OriginAi).SetMode(commandpolicy.ModeAllow).SetPattern(p).SaveX(ctx)
	}
	db.CommandPolicy.Create().SetGroupID(legacy.ID).SetOrigin(commandpolicy.OriginHuman).SetMode(commandpolicy.ModeDeny).SetPattern("reboot").SaveX(ctx)

	count := func(origin commandpolicy.Origin, mode commandpolicy.Mode) map[string]int {
		out := map[string]int{}
		for _, g := range db.Group.Query().AllX(ctx) {
			out[g.Name] = db.CommandPolicy.Query().Where(commandpolicy.GroupIDEQ(g.ID), commandpolicy.OriginEQ(origin), commandpolicy.ModeEQ(mode)).CountX(ctx)
		}
		return out
	}
	for range 2 {
		if err := MigrateAllowToDeny(ctx, db); err != nil {
			t.Fatal(err)
		}
		if n := count(commandpolicy.OriginAi, commandpolicy.ModeAllow); n["legacy"] != 0 {
			t.Fatalf("allow 行应删光：%v", n)
		}
		deny := count(commandpolicy.OriginAi, commandpolicy.ModeDeny)
		if deny["legacy"] != len(DefaultAIDeny) || deny["cleared"] != 0 {
			t.Fatalf("只应给删到 allow 行的组补一份默认名单：%v", deny)
		}
		if n := count(commandpolicy.OriginHuman, commandpolicy.ModeDeny); n["legacy"] != 1 {
			t.Fatalf("人工名单不应变动：%v", n)
		}
	}
	// 管理员把黑名单全删了，重启也不补回来
	db.CommandPolicy.Delete().Where(commandpolicy.GroupIDEQ(legacy.ID), commandpolicy.OriginEQ(commandpolicy.OriginAi)).ExecX(ctx)
	if err := MigrateAllowToDeny(ctx, db); err != nil {
		t.Fatal(err)
	}
	if n := count(commandpolicy.OriginAi, commandpolicy.ModeDeny); n["legacy"] != 0 {
		t.Fatalf("清空的名单被补回：%v", n)
	}
}

// 历次旧写法的默认条目都换成新写法；管理员改过的和人工条目不动；再跑一次不变
func TestUpgradeDefaults(t *testing.T) {
	ctx, db := testdb.New(t)
	i := slices.IndexFunc(DefaultAIDeny, func(p string) bool { return strings.HasPrefix(p, cmdPos) })
	pattern := DefaultAIDeny[i]
	var want []string
	for n, prev := range oldCmdPos {
		g := db.Group.Create().SetName(fmt.Sprintf("g%d", n)).SaveX(ctx)
		old := strings.Replace(pattern, cmdPos, prev, 1)
		db.CommandPolicy.Create().SetGroupID(g.ID).SetOrigin(commandpolicy.OriginAi).SetMode(commandpolicy.ModeDeny).SetPattern(old).SaveX(ctx)
		db.CommandPolicy.Create().SetGroupID(g.ID).SetOrigin(commandpolicy.OriginAi).SetMode(commandpolicy.ModeDeny).SetPattern(old + "x").SaveX(ctx)
		want = append(want, pattern, old+"x")
	}
	slices.Sort(want)
	for range 2 {
		if err := UpgradeDefaults(ctx, db); err != nil {
			t.Fatal(err)
		}
		// 在 Go 里排序再比：库里的排序随 collation 变（CI 的 en_US 与本地的 C 对标点排法不同）；按版本补上的新条目另测
		got := db.CommandPolicy.Query().Where(commandpolicy.PatternNotIn(slices.Concat(defaultsAdded...)...)).Select(commandpolicy.FieldPattern).StringsX(ctx)
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Fatalf("升级结果不对：%q", got)
		}
	}
}

// 老库按版本补上新加的默认条目：留着 AI 名单的组补齐，已有同写法的不重复，清空名单的组不补；
// 补过一次后管理员删掉新条目，再启动也不补回来
func TestUpgradeDefaultsAddsNewEntries(t *testing.T) {
	ctx, db := testdb.New(t)
	kept := db.Group.Create().SetName("kept").SaveX(ctx)
	partial := db.Group.Create().SetName("partial").SaveX(ctx)
	cleared := db.Group.Create().SetName("cleared").SaveX(ctx)
	for _, p := range DefaultAIDeny[:3] {
		db.CommandPolicy.Create().SetGroupID(kept.ID).SetOrigin(commandpolicy.OriginAi).SetMode(commandpolicy.ModeDeny).SetPattern(p).SaveX(ctx)
	}
	db.CommandPolicy.Create().SetGroupID(partial.ID).SetOrigin(commandpolicy.OriginAi).SetMode(commandpolicy.ModeDeny).SetPattern(containerDeny[0]).SaveX(ctx)
	db.CommandPolicy.Create().SetGroupID(partial.ID).SetOrigin(commandpolicy.OriginHuman).SetMode(commandpolicy.ModeDeny).SetPattern("reboot").SaveX(ctx)

	aiDeny := func(g *ent.Group) int {
		return db.CommandPolicy.Query().Where(commandpolicy.GroupIDEQ(g.ID), commandpolicy.OriginEQ(commandpolicy.OriginAi)).CountX(ctx)
	}
	for range 2 {
		if err := UpgradeDefaults(ctx, db); err != nil {
			t.Fatal(err)
		}
		if n := aiDeny(kept); n != 3+len(slices.Concat(defaultsAdded...)) {
			t.Fatalf("kept 应补上各版新加的条目：%d 条", n)
		}
		if n := aiDeny(partial); n != len(slices.Concat(defaultsAdded...)) {
			t.Fatalf("partial 已有的条目不应重复：%d 条", n)
		}
		if n := aiDeny(cleared); n != 0 {
			t.Fatalf("清空名单的组不应补：%d 条", n)
		}
		if n := db.CommandPolicy.Query().Where(commandpolicy.OriginEQ(commandpolicy.OriginHuman)).CountX(ctx); n != 1 {
			t.Fatalf("人工名单不应变动：%d", n)
		}
	}
	db.CommandPolicy.Delete().Where(commandpolicy.GroupIDEQ(kept.ID), commandpolicy.PatternIn(slices.Concat(defaultsAdded...)...)).ExecX(ctx)
	if err := UpgradeDefaults(ctx, db); err != nil {
		t.Fatal(err)
	}
	if n := aiDeny(kept); n != 3 {
		t.Fatalf("管理员删掉的新条目被补回：%d 条", n)
	}
}

// 已补到第 2 版的老库：只补之后新加的内核参数条目，管理员删掉的旧条目不补回来
func TestUpgradeDefaultsFromPreviousVersion(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("g").SaveX(ctx)
	db.CommandPolicy.Create().SetGroupID(g.ID).SetOrigin(commandpolicy.OriginAi).SetMode(commandpolicy.ModeDeny).SetPattern(fileDeny[0]).SaveX(ctx)
	db.Setting.Create().SetID(defaultsVersionKey).SetValue([]byte("2")).SaveX(ctx)
	for range 2 {
		if err := UpgradeDefaults(ctx, db); err != nil {
			t.Fatal(err)
		}
		got := db.CommandPolicy.Query().Where(commandpolicy.GroupIDEQ(g.ID)).Select(commandpolicy.FieldPattern).StringsX(ctx)
		want := slices.Concat([]string{fileDeny[0]}, kernelDeny, serviceDeny)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("应只补第 2 版之后的内核参数与服务条目：%q", got)
		}
	}
}
