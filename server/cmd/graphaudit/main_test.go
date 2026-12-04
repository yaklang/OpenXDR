package main

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "--graphaudit-child" {
		os.Args = os.Args[1:]
		main()
		return
	}
	os.Exit(m.Run())
}

func graphAuditCommand(t *testing.T, args ...string) ([]byte, int) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], append([]string{"--graphaudit-child"}, args...)...)
	// stdout 是运维脚本读取的 JSON；诊断写在 stderr。
	out, err := cmd.Output()
	if err == nil {
		return out, 0
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return exit.Stderr, exit.ExitCode()
}

func TestGraphAuditArguments(t *testing.T) {
	const since = "2026-01-01T00:00:00Z"
	const until = "2026-01-01T01:00:00Z"
	for _, tc := range []struct {
		name, dsn, want string
		args            []string
	}{
		{"缺少起点", "", "-since", nil},
		{"无效起点", "", "-since", []string{"-since", "bad"}},
		{"缺少终点", "", "-until", []string{"-since", since}},
		{"无效终点", "", "-until", []string{"-since", since, "-until", "bad"}},
		{"缺少连接串", "", "DATABASE_URL", []string{"-since", since, "-until", until}},
		{"时间窗倒置", "postgres://localhost/unused", "无效的图谱核对窗口", []string{"-since", until, "-until", since}},
		{"零事件上限", "postgres://localhost/unused", "事件上限", []string{"-since", since, "-until", until, "-max-events", "0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("DATABASE_URL", tc.dsn)
			msg, code := graphAuditCommand(t, tc.args...)
			if code != 1 || !strings.Contains(string(msg), tc.want) {
				t.Fatalf("退出 %d，诊断 %s", code, msg)
			}
		})
	}
}
