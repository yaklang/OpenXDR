package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"openxdr/server/internal/sigma"
	"openxdr/server/internal/suppress"
)

const reportRules = "testdata/report"

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "--backtest-child" {
		os.Args = os.Args[1:]
		main()
		return
	}
	os.Exit(m.Run())
}

func backtestCommand(t *testing.T, code int, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], append([]string{"--backtest-child"}, args...)...)
	out, err := cmd.Output()
	if err == nil && code == 0 {
		return string(out)
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		if exit.ExitCode() == code {
			return string(exit.Stderr)
		}
		t.Fatalf("期望退出码 %d，实际 %d：%s", code, exit.ExitCode(), exit.Stderr)
	}
	t.Fatalf("期望退出码 %d，实际 %v，输出 %s", code, err, out)
	return ""
}

func reportScan(t *testing.T, samples int) *backtest {
	t.Helper()
	engine := sigma.LoadDir(reportRules)
	chains, err := suppress.LoadBuiltinDir(filepath.Join(reportRules, "benign-chains"), engine)
	if err != nil {
		t.Fatal(err)
	}
	return newBacktest(engine, engine.Rules(), chains, samples)
}

func candidateFile(t *testing.T, rows ...eventRow) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "events.ndjson")
	var data bytes.Buffer
	enc := json.NewEncoder(&data)
	for _, row := range rows {
		if err := enc.Encode(row); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, data.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCandidateReport(t *testing.T) {
	t.Setenv("DATABASE_URL", "")
	t.Setenv("TEMPORAL_RULES_PATH", "")
	row := eventRow{Class: 1007, OS: "linux", Host: "zone-b", Raw: json.RawMessage(`{"process":{"file":{"path":"/fixture/report"},"cmd_line":"report|daily","parent_process":{"file":{"path":"/fixture/scheduler"}}}}`)}
	manual := row
	manual.Host = ""
	manual.Raw = json.RawMessage(`{"process":{"file":{"path":"/fixture/report"},"cmd_line":"manual"}}`)
	other := manual
	other.Host = "zone-a"
	other.Raw = json.RawMessage(`{"process":{"file":{"path":"/fixture/report"},"cmd_line":"weekly"}}`)
	platform := manual
	platform.Raw = json.RawMessage(`{"platform_command":{"uid":"0196a1f0-0000-7000-8000-000000000001"},"process":{"file":{"path":"/fixture/report"}}}`)
	windows := manual
	windows.OS = "windows"
	path := candidateFile(t, row, row, manual, manual, other, platform, windows)
	out := backtestCommand(t, 0, "-candidates", path, "-days", "2", "-samples", "2", reportRules)
	for _, want := range []string{
		"回测 2 天：7 条事件（平台指令拉起的 1 条不计，内置良性链吸收 2 次规则命中），2 条规则",
		"| 1.0 | 2 | zone-b(2) | 定时报表 `scheduled-report` | report\\|daily |",
		"| 2.5 | ?(2) zone-a(1) zone-b(2) |", "[信号，不告警] 报表观测 `report-signal` | report\\|daily<br>manual |",
		"| 1.5 | ?(2) zone-a(1) |", "报表生成 `report` | manual<br>weekly |", "0 条规则在回测期内没有命中",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("报告缺少 %q\n%s", want, out)
		}
	}
	if strings.Index(out, "`report-signal`") > strings.Index(out, "`report`") {
		t.Error("信号命中次数较高，应排在前面")
	}
}

func TestEmptyCandidateReport(t *testing.T) {
	t.Setenv("DATABASE_URL", "")
	t.Setenv("TEMPORAL_RULES_PATH", "")
	out := backtestCommand(t, 0, "-candidates", candidateFile(t), reportRules)
	for _, want := range []string{"0 条事件", "| 0.0 | 0 | - | 定时报表 `scheduled-report` | - |", "2 条规则在回测期内没有命中"} {
		if !strings.Contains(out, want) {
			t.Errorf("空报告缺少 %q：%s", want, out)
		}
	}
	if strings.Contains(out, "`report`") || strings.Contains(out, "`report-signal`") {
		t.Error("空报告列出了未命中的规则")
	}
}

func TestCandidateFileAtomicRetry(t *testing.T) {
	b := reportScan(t, 1)
	row := eventRow{Class: 1007, OS: "linux", Host: "host", Raw: json.RawMessage(`{"process":{"file":{"path":"/fixture/report"},"cmd_line":"report"}}`)}
	path := candidateFile(t, row)
	if err := b.scanFile(path); err != nil {
		t.Fatal(err)
	}
	valid, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(valid, []byte("{broken")...), 0600); err != nil {
		t.Fatal(err)
	}
	if err := b.scanFile(path); err == nil || !strings.Contains(err.Error(), "第 2 条") {
		t.Fatalf("错误记录定位 %v", err)
	}
	if b.events != 1 || b.stats["report"].hits != 1 || b.stats["report-signal"].hits != 1 {
		t.Fatalf("失败批次计入了统计：%+v", b)
	}
	if err := os.WriteFile(path, valid, 0600); err != nil {
		t.Fatal(err)
	}
	if err := b.scanFile(path); err != nil {
		t.Fatal(err)
	}
	stats := b.stats["report"]
	if b.events != 2 || stats.hosts["host"] != 2 || len(stats.samples) != 1 || stats.samples[0] != "report" {
		t.Fatalf("重试后计数或样本错误：%+v", stats)
	}
}

func TestBacktestCommandErrors(t *testing.T) {
	empty := t.TempDir()
	missing := filepath.Join(empty, "missing.ndjson")
	for _, tc := range []struct {
		name, temporal, want string
		code                 int
		args                 []string
	}{
		{"未提供数据源", "", "用法", 2, []string{reportRules}},
		{"缺少规则目录", "", "用法", 2, []string{"-candidates", missing}},
		{"混用时序与离线", "unused", "-candidates 不支持时序回测", 2, []string{"-candidates", missing, reportRules}},
		{"普通回测传入起点", "", "-from/-to", 2, []string{"-from", "2026-01-01T00:00:00Z", "-candidates", missing, reportRules}},
		{"普通回测传入终点", "", "-from/-to", 2, []string{"-to", "2026-01-01T00:00:00Z", "-candidates", missing, reportRules}},
		{"规则目录为空", "", "没有可加载的规则", 1, []string{"-candidates", missing, empty}},
		{"候选文件缺失", "", missing, 1, []string{"-candidates", missing, reportRules}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("DATABASE_URL", "")
			t.Setenv("TEMPORAL_RULES_PATH", tc.temporal)
			if out := backtestCommand(t, tc.code, tc.args...); !strings.Contains(out, tc.want) {
				t.Fatalf("诊断 %q，期望 %q", out, tc.want)
			}
		})
	}
}

func TestBacktestSummary(t *testing.T) {
	long := strings.Repeat("界", 159)
	for _, tc := range []struct{ name, raw, want string }{
		{"命令行优先", `{"process":{"cmd_line":"one|two"},"file":{"path":"file"}}`, "one\\|two"},
		{"文件优先于域名", `{"file":{"path":"file"},"query":{"hostname":"host"}}`, "file"},
		{"域名优先于连接", `{"query":{"hostname":"host"},"dst_endpoint":{"ip":"192.0.2.1"}}`, "host"},
		{"连接含数值端口", `{"dst_endpoint":{"ip":"192.0.2.1","port":443}}`, "192.0.2.1:443"},
		{"只有端口", `{"dst_endpoint":{"port":443}}`, "443"},
		{"只有地址", `{"dst_endpoint":{"ip":"192.0.2.1"}}`, "192.0.2.1"},
		{"字段类型错误", `{"process":true,"file":12,"query":null}`, ""},
		{"保留第一百六十个字符", `{"process":{"cmd_line":"` + long + `猫"}}`, long + "猫"},
		{"截断后转义竖线", `{"process":{"cmd_line":"` + long + `|猫"}}`, long + "\\|…"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var doc map[string]any
			if err := json.Unmarshal([]byte(tc.raw), &doc); err != nil {
				t.Fatal(err)
			}
			if got := summary(doc); got != tc.want {
				t.Errorf("摘要 %q，期望 %q", got, tc.want)
			}
		})
	}
}
