package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "--eventpartition-child" {
		os.Args = os.Args[1:]
		main()
		return
	}
	os.Exit(m.Run())
}

func partitionCommand(t *testing.T, code int, want string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], append([]string{"--eventpartition-child"}, args...)...)
	raw, err := cmd.CombinedOutput()
	got := 0
	if err != nil {
		var e *exec.ExitError
		if !errors.As(err, &e) {
			t.Fatal(err)
		}
		got = e.ExitCode()
	}
	if got != code || !strings.Contains(string(raw), want) {
		t.Fatalf("%v 退出 %d，期望 %d 和 %q：%s", args, got, code, want, raw)
	}
	return string(raw)
}

func TestEventPartitionCLIValidation(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://localhost/unused")
	for _, step := range []string{"prepare", "copy", "index", "repair", "switch", "rollback", "finish", "abort"} {
		t.Run(step, func(t *testing.T) { partitionCommand(t, 1, step+" 会改动数据库", step) })
	}
	t.Run("未知步骤", func(t *testing.T) { partitionCommand(t, 1, "未知步骤", "-confirm", "other") })
	t.Run("缺少步骤", func(t *testing.T) { partitionCommand(t, 2, "用法:") })
	t.Run("多余步骤", func(t *testing.T) { partitionCommand(t, 2, "用法:", "check", "verify") })
	t.Run("缺少连接串", func(t *testing.T) { t.Setenv("DATABASE_URL", ""); partitionCommand(t, 2, "DATABASE_URL", "check") })
}

func TestEventPartitionFreeSpace(t *testing.T) {
	dir := t.TempDir()
	if _, err := freeBytes(dir); err != nil {
		t.Fatalf("读取测试目录余量：%v", err)
	}
	missing := filepath.Join(dir, "missing")
	if _, err := freeBytes(missing); !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), missing) {
		t.Fatalf("缺少目录时错误应包含路径：%v", err)
	}
}
