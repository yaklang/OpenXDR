package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// 在子进程中走真实命令入口，以便同时断言 CI 退出码与兼容性报告。
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "--sigmacheck-child" {
		os.Args = os.Args[1:]
		main()
		return
	}
	os.Exit(m.Run())
}

func TestSigmaCompatibilityReport(t *testing.T) {
	setup := func(files map[string]string) string {
		t.Helper()
		dir := t.TempDir()
		for path, body := range files {
			name := filepath.Join(dir, path)
			if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(name, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	const rule = "title: 测试标记\nid: %s\nlogsource: {%s}\ndetection:\n  selection: {activity_id: 1}\n  condition: selection\nlevel: low\n"
	valid := setup(map[string]string{
		"process.yml": fmt.Sprintf(rule, "process", "category: process_creation"),
		"web.yaml":    fmt.Sprintf(rule, "web", "category: webserver"),
		"any.yml":     fmt.Sprintf(rule, "any", "product: linux"),
		"benign-chains/check.yml": `id: fixture-chain
title: 日常巡检
description: 巡检服务每天生成报表
sample: 巡检服务启动报表任务
rules: [process]
conditions:
  - {field: process.file.path, op: equals, value: /fixture/report}
  - {field: process.parent_process.file.path, op: equals, value: /fixture/scheduler}
`,
	})
	mixed := setup(map[string]string{
		"ok.yml": fmt.Sprintf(rule, "process", "category: process_creation"),
		"a.yml":  "title: a", "b.yml": "title: b", "c.yml": "title: c", "broken.yaml": "bad: [",
	})
	badChain := setup(map[string]string{"ok.yml": fmt.Sprintf(rule, "proc", "category: process_creation"), "benign-chains/invalid.yml": "unknownField: value"})
	for _, tc := range []struct {
		name         string
		args         []string
		status       int
		want, absent []string
	}{
		{"缺少规则目录", nil, 2, []string{"用法: sigmacheck"}, nil},
		{"无规则", []string{setup(nil)}, 0, []string{"规则总数 0，成功加载 0，兼容率 0.0%", "其中 0 条有现成数据源可命中"}, nil},
		{"严格模式与遥测分类", []string{valid, "--strict"}, 0, []string{"规则总数 3，成功加载 3，兼容率 100.0%", "不限 class", "1007 进程活动", "4002 待接入该类遥测", "其中 1 条有现成数据源可命中", "内置已知良性链: 1 条校验通过", "命中 2 次"}, nil},
		{"失败原因各取一个样本", []string{mixed, "1"}, 0, []string{"成功加载 1，兼容率 20.0%", "3  缺少 detection 段", "1  YAML 解析失败", "a.yml", "broken.yaml"}, []string{"b.yml", "c.yml"}},
		{"零样本保留失败计数", []string{mixed, "0"}, 0, []string{"3  缺少 detection 段", "1  YAML 解析失败"}, []string{"a.yml", "broken.yaml"}},
		{"无效样本数回退", []string{mixed, "bad"}, 0, []string{"a.yml", "b.yml", "c.yml"}, nil},
		{"严格模式拒绝不兼容规则", []string{"--strict", mixed}, 1, []string{"strict: 4 条规则未能加载"}, nil},
		{"良性链错误仍输出报告", []string{badChain}, 0, []string{"兼容率 100.0%", "内置良性链加载失败", "invalid.yml"}, nil},
		{"严格模式拒绝无效良性链", []string{badChain, "--strict"}, 1, []string{"内置良性链加载失败"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), os.Args[0], append([]string{"--sigmacheck-child"}, tc.args...)...)
			raw, err := cmd.CombinedOutput()
			var code int
			if err != nil {
				var exit *exec.ExitError
				if !errors.As(err, &exit) {
					t.Fatal(err)
				}
				code = exit.ExitCode()
			}
			if code != tc.status {
				t.Fatalf("退出码 %d，预期 %d：\n%s", code, tc.status, raw)
			}
			for _, s := range tc.want {
				if !strings.Contains(string(raw), s) {
					t.Errorf("报告缺少 %q：\n%s", s, raw)
				}
			}
			for _, s := range tc.absent {
				if strings.Contains(string(raw), s) {
					t.Errorf("报告意外包含 %q：\n%s", s, raw)
				}
			}
		})
	}
}
