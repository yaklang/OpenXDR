package main

import (
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

type childInvocation struct {
	Args                     []string
	Directory, Tag, Database string
}

func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "--integrationexec-test":
			os.Args = os.Args[1:]
			main()
			return
		case "--child-invocation":
			dir, err := os.Getwd()
			if err != nil {
				os.Exit(1)
			}
			dsn, err := url.Parse(os.Getenv("INTEGRATION_DATABASE_URL"))
			if err != nil {
				os.Exit(1)
			}
			if err := json.NewEncoder(os.Stdout).Encode(childInvocation{os.Args[2:], dir, os.Getenv("OPENXDR_TEST_TAG"), dsn.Path}); err != nil {
				os.Exit(1)
			}
			return
		case "--child-exit":
			os.Exit(19)
		}
	}
	os.Exit(m.Run())
}

func wrapperCommand(t *testing.T, dir string, args ...string) ([]byte, int) {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), binary, append([]string{"--integrationexec-test"}, args...)...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err == nil {
		return out, 0
	}
	var e *exec.ExitError
	if !errors.As(err, &e) {
		t.Fatal(err)
	}
	return out, e.ExitCode()
}

func TestIntegrationExecForwarding(t *testing.T) {
	t.Setenv("INTEGRATION_DATABASE_URL", "")
	t.Setenv("OPENXDR_TEST_TAG", "fixture")
	dir := t.TempDir()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"-test.run=TestOne", "argument with spaces", "", "引号\""}
	out, code := wrapperCommand(t, dir, append([]string{binary, "--child-invocation"}, args...)...)
	var child childInvocation
	if err := json.Unmarshal(out, &child); err != nil || code != 0 || !slices.Equal(child.Args, args) || child.Directory != dir || child.Tag != "fixture" || child.Database != "" {
		t.Fatalf("参数、工作目录或环境丢失：%d %s", code, out)
	}
	if _, code = wrapperCommand(t, dir, binary, "--child-exit"); code != 19 {
		t.Fatalf("子进程退出码变成 %d", code)
	}
}

func TestIntegrationExecRejectsInvalidLaunch(t *testing.T) {
	for _, tc := range []struct {
		name, base string
		args       []string
		code       int
		want       string
	}{
		{"缺少测试程序", "", nil, 2, "用法"},
		{"找不到测试程序", "", []string{"openxdr-nonexistent-test-binary"}, 1, "executable file not found"},
		{"连接串转义错误", "postgres://localhost/%zz", []string{"unused"}, 1, "invalid URL escape"},
		{"未指定库名", "postgres://localhost/", []string{"unused"}, 1, "缺库名"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("INTEGRATION_DATABASE_URL", tc.base)
			out, code := wrapperCommand(t, t.TempDir(), tc.args...)
			if code != tc.code || !strings.Contains(string(out), tc.want) {
				t.Fatalf("退出 %d：%s", code, out)
			}
		})
	}
}
