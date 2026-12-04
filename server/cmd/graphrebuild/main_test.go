package main

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "--graphrebuild-child" {
		os.Args = os.Args[1:]
		main()
		return
	}
	os.Exit(m.Run())
}

func rebuildCommand(t *testing.T, wantErr string, args ...string) []byte {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], append([]string{"--graphrebuild-child"}, args...)...)
	out, err := cmd.Output()
	if wantErr == "" {
		if err != nil {
			t.Fatalf("重建失败：%v，%s", err, cmd.ProcessState)
		}
		return out
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Fatalf("期望重建失败，实际 %v：%s", err, out)
	}
	if len(out) != 0 || !strings.Contains(string(exit.Stderr), wantErr) {
		t.Fatalf("stdout %q，stderr %q", out, exit.Stderr)
	}
	return nil
}

func TestGraphRebuildArguments(t *testing.T) {
	const since = "2026-01-01T00:00:00Z"
	t.Setenv("DATABASE_URL", "")
	for _, tc := range []struct {
		name, reason string
		args         []string
	}{
		{"未确认", "显式指定 -apply", []string{"-since", since}},
		{"确认但缺起点", "有效的 -since", []string{"-apply"}},
		{"无效时间", "有效的 -since", []string{"-apply", "-since", "bad"}},
		{"未配数据库", "DATABASE_URL", []string{"-apply", "-since", since}},
	} {
		t.Run(tc.name, func(t *testing.T) { rebuildCommand(t, tc.reason, tc.args...) })
	}
}
