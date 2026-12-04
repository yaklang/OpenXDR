package main

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "--archive-child" {
		os.Args = os.Args[1:]
		main()
		return
	}
	os.Exit(m.Run())
}

func archiveCommand(t *testing.T, status int, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], append([]string{"--archive-child"}, args...)...)
	out, err := cmd.CombinedOutput()
	if err == nil && status == 0 {
		return string(out)
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == status {
		return string(out)
	}
	t.Fatalf("退出码预期 %d，得到 %v：%s", status, err, out)
	return ""
}

func TestArchiveCLIExitStatus(t *testing.T) {
	for _, tc := range []struct {
		name, dsn string
		args      []string
		code      int
		want      string
	}{
		{"未指定子命令", "", nil, 2, "用法: DATABASE_URL="},
		{"缺少连接串", "", []string{"report"}, 2, "缺少 DATABASE_URL"},
		{"未知子命令", "postgres://localhost/unused", []string{"unknown"}, 2, "用法: DATABASE_URL="},
		{"不合法的运行标识", "postgres://localhost/unused", []string{"verify", "-run", "bad"}, 1, "失败: "},
		{"不认识的选项", "postgres://localhost/unused", []string{"report", "-unknown"}, 2, "flag provided but not defined"},
		{"未确认写入", "postgres://localhost/unused", []string{"restore", "-run", "01911111-1111-7000-8000-000000000001", "-day", "2026-01-01"}, 1, "必须显式确认"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("DATABASE_URL", tc.dsn)
			if out := archiveCommand(t, tc.code, tc.args...); !strings.Contains(out, tc.want) {
				t.Errorf("诊断缺少 %q：%s", tc.want, out)
			}
		})
	}
}
