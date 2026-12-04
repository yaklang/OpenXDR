package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"openxdr/server/internal/sigma"
	"openxdr/server/internal/suppress"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 3 && os.Args[1] == "--detectcheck-child" {
		os.Args = []string{"detectcheck", "--strict", "testdata/rules", os.Args[2]}
		main()
		return
	}
	os.Exit(m.Run())
}

// 通过子进程校验 CI 依赖的真实退出码。
func TestDetectcheckExitStatus(t *testing.T) {
	for _, tc := range []struct {
		name, corpus, want string
		status             int
	}{
		{"一致", "", "0 不符合预期", 0},
		{"缺少语料", "", "语料目录没有", 2},
		{"语法错误", "cases: [", "解析", 2},
		{"未知结果", "cases: [{name: sample, expect: other}]", "未知 expect", 2},
		{"未知级别", "cases: [{name: sample, level: other}]", "未知 level", 2},
		{"实际仅信号", "technique: T1059\ncases: [{name: sample, class: 1007, os: linux, event: {process: {file: {path: /fixture/signal}}}}]", "预期 detected 但实际 signal", 1},
		{"期望告警未命中", "cases: [{name: sample, class: 1007}]", "1 不符合预期", 1},
		{"级别不一致", "technique: T1059\ncases: [{name: sample, class: 1007, os: linux, event: {process: {file: {path: /fixture/report}}}, level: high}]", "最高级别 \"medium\"，预期 \"high\"", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := "testdata/corpus"
			if tc.status != 0 {
				dir = t.TempDir()
			}
			if tc.corpus != "" {
				if err := os.WriteFile(filepath.Join(dir, "case.yml"), []byte(tc.corpus), 0600); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.CommandContext(t.Context(), os.Args[0], "--detectcheck-child", dir)
			raw, err := cmd.CombinedOutput()
			code := 0
			if err != nil {
				var exit *exec.ExitError
				if !errors.As(err, &exit) {
					t.Fatal(err)
				}
				code = exit.ExitCode()
			}
			if code != tc.status || !strings.Contains(string(raw), tc.want) {
				t.Fatalf("退出码 %d，预期 %d 且输出包含 %q：\n%s", code, tc.status, tc.want, raw)
			}
			if tc.status == 0 {
				for _, want := range []string{
					"✓ 子技术告警", "→ 标记告警", "◇ 父技术信号", "→ 标记信号",
					"○ 其他系统放行", "✓ 无规则的首次出现进程",
					"4 个用例：2 命中，1 仅信号，1 已知缺口/良性放行，0 不符合预期", "覆盖技术数：2 / 3",
				} {
					if !strings.Contains(string(raw), want) {
						t.Errorf("报告缺少 %q：\n%s", want, raw)
					}
				}
			}
		})
	}
}

func TestDetectcheckBenignLineage(t *testing.T) {
	parent := map[string]any{"name": "worker"}
	grandparent := map[string]any{"name": "scheduler"}
	raw := map[string]any{"process": map[string]any{"parent_process": parent}}
	lineage := buildLineage(raw, []map[string]any{grandparent})
	if !reflect.DeepEqual(lineage, []map[string]any{parent, grandparent}) {
		t.Fatalf("父进程链顺序错误：%v", lineage)
	}
	low := &sigma.Rule{ID: sigma.RuleNewProcess}
	protected := &sigma.Rule{ID: "intel:fixture"}
	hits := []*sigma.Rule{low, protected}
	for _, tc := range []struct {
		name     string
		rules    []string
		ancestor string
		want     []*sigma.Rule
	}{
		{"仅放行指定规则", []string{sigma.RuleNewProcess}, "scheduler", []*sigma.Rule{protected}},
		{"通配保留情报告警", []string{suppress.WildcardRule}, "scheduler", []*sigma.Rule{protected}},
		{"无关规则保留全部", []string{"other"}, "scheduler", hits},
		{"祖先进程不符", []string{sigma.RuleNewProcess}, "other", hits},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chains := []suppress.BuiltinChain{{Rules: tc.rules, Conditions: []suppress.Condition{{Field: "ancestor.name", Op: "equals", Value: tc.ancestor}}}}
			got := filterBuiltinChains(hits, raw, lineage, chains, nil)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("过滤结果 %v，预期 %v", got, tc.want)
			}
		})
	}
}

func TestDetectcheckTechniqueAttribution(t *testing.T) {
	hits := []*sigma.Rule{
		{Title: "无关规则", Techniques: []string{"T1000"}},
		{Title: "进程事件", Techniques: []string{"T1059.004"}},
	}
	for _, tc := range []struct{ name, technique, title string }{
		{"子技术精确匹配", "t1059.004", "进程事件"},
		{"命中归入父技术", "T1059", "进程事件"},
		{"兄弟技术各自计数", "T1059.003", ""},
		{"数字前缀不足以匹配", "T105", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := matchedBy(hits, tc.technique); got != tc.title {
				t.Errorf("%s 归入 %q，预期 %q", tc.technique, got, tc.title)
			}
		})
	}
}
