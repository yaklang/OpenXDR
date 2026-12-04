//go:build integration

package customrule_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"openxdr/server/internal/customrule"
	"openxdr/server/internal/sigma"
	"openxdr/server/internal/testdb"
)

func TestReloadPreservesRulesOnInvalidSettingsAndRecovers(t *testing.T) {
	ctx, db := testdb.New(t)
	source := func(id, marker string) string {
		return fmt.Sprintf(`id: %s
title: Marker
logsource:
  category: process_creation
  product: linux
detection:
  sel:
    CommandLine: '%s'
  condition: sel
`, id, marker)
	}
	base, err := sigma.CompileSources(map[string]string{"builtin": source("builtin", "old")})
	if err != nil {
		t.Fatal(err)
	}
	loader := &customrule.Loader{DB: db, Rules: &sigma.Overlay{Base: base}}
	for id, content := range map[string]string{"valid": source("valid", "old"), "broken": "title: ["} {
		db.CustomRule.Create().SetID(id).SetContent(content).SetEnabled(true).
			SetCreatedBy("admin").SetUpdatedBy("admin").ExecX(ctx)
	}
	db.Setting.Create().SetID(customrule.DisabledRulesSettingKey).SetValue(json.RawMessage(`["builtin"]`)).ExecX(ctx)
	checkHits := func(marker string, want ...string) {
		t.Helper()
		raw := map[string]any{"process": map[string]any{"cmd_line": marker}}
		var ids []string
		for _, rule := range loader.Rules.Evaluate(1007, "linux", raw) {
			ids = append(ids, rule.ID)
		}
		slices.Sort(ids)
		if !slices.Equal(ids, want) {
			t.Fatalf("事件 %q 命中 %v，期望 %v", marker, ids, want)
		}
	}
	if err := loader.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	checkHits("old", "valid")
	if failed := loader.Failed(); len(failed) != 1 || failed["broken"] == "" {
		t.Fatalf("坏规则应单独报告: %v", failed)
	}

	db.CustomRule.UpdateOneID("valid").SetContent(source("valid", "new")).ExecX(ctx)
	db.CustomRule.UpdateOneID("broken").SetContent(source("broken", "new")).ExecX(ctx)
	db.Setting.UpdateOneID(customrule.DisabledRulesSettingKey).SetValue(json.RawMessage(`{"invalid":true}`)).ExecX(ctx)
	if err := loader.Reload(ctx); err == nil {
		t.Fatal("禁用清单类型错误应报告重载失败")
	}
	checkHits("old", "valid")
	checkHits("new")
	if loader.Failed()["broken"] == "" {
		t.Fatal("重载失败时应保留上一次的坏规则记录")
	}

	db.Setting.UpdateOneID(customrule.DisabledRulesSettingKey).SetValue(json.RawMessage(`[]`)).ExecX(ctx)
	if err := loader.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	checkHits("old", "builtin")
	checkHits("new", "broken", "valid")
	if failed := loader.Failed(); len(failed) != 0 {
		t.Fatalf("修复后的规则仍被标成失败: %v", failed)
	}
}
