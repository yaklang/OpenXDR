package aiskills

import (
	"os"
	"path/filepath"
	"testing"

	solarisagent "github.com/LordCasser/solaris-agent/go/v2"
)

func TestBuiltinSkillsValidateAndLoadWithSolaris(t *testing.T) {
	dir := t.TempDir()
	seeds := BuiltinSkills()
	if len(seeds) < 5 {
		t.Fatalf("应预置至少 5 套内置 L2 Skill，实际 %d", len(seeds))
	}

	for _, s := range seeds {
		if err := ValidateSkillMarkdown(s.SkillID, s.Name, s.Description, s.WhenToUse, s.Markdown); err != nil {
			t.Fatalf("内置 Skill %s 未通过 Solaris 校验: %v", s.SkillID, err)
		}
		target := filepath.Join(dir, filepath.FromSlash(s.SkillID))
		if err := os.MkdirAll(target, 0o755); err != nil {
			t.Fatal(err)
		}
		content := EnsureFrontmatter(s.SkillID, s.Name, s.Description, s.WhenToUse, s.Markdown)
		if err := os.WriteFile(filepath.Join(target, "SKILL.md"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	loader, err := solarisagent.CreateSkillLoader(solarisagent.SkillLoaderOptions{
		Roots: []string{dir},
		DiscoverOptions: solarisagent.DiscoverSkillsOptions{
			IDStrategy:  solarisagent.SkillIDStrategyRelativePath,
			Validation:  solarisagent.SkillValidationLenient,
			OnDuplicate: solarisagent.SkillDuplicateLastWins,
		},
	})
	if err != nil {
		t.Fatalf("CreateSkillLoader 失败: %v", err)
	}
	defer func() { _ = loader.Close(t.Context()) }()

	summaries, err := loader.Skills("")
	if err != nil {
		t.Fatalf("loader.Skills 失败: %v", err)
	}
	if len(summaries) != len(seeds) {
		t.Fatalf("Solaris SkillLoader 加载数量不符: got=%d want=%d (diags=%+v)", len(summaries), len(seeds), loader.Diagnostics())
	}
}

func TestValidateSkillMarkdownRejectsInvalidID(t *testing.T) {
	if err := ValidateSkillMarkdown("../escape", "bad", "desc", "", "# body"); err == nil {
		t.Fatal("路径穿越 Skill ID 应被拒绝")
	}
	if err := ValidateSkillMarkdown("custom/valid-skill", "有效技能", "用于测试", "命中测试场景时", "# 排查步骤\n1. 查日志"); err != nil {
		t.Fatalf("合法自定义 Skill 应通过校验: %v", err)
	}
}
