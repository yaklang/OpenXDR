package main

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "--decoyunit-test" {
		os.Args = os.Args[1:]
		main()
		return
	}
	os.Exit(m.Run())
}

func TestDecoyUnitCommand(t *testing.T) {
	const id = "13f65bab-d12e-4982-a9c1-0df5b3e27d30"
	for _, tc := range []struct {
		name  string
		args  []string
		want  []string
		valid bool
	}{
		{"HTTP默认监听", []string{"-kind", "http"}, []string{"DynamicUser=yes", "-expected-kind http", "-listen-host 127.0.0.1"}, true},
		{"SSH专用钥匙", []string{"-kind", "ssh", "-listen-host", "::1"}, []string{"LoadCredential=host-key:/etc/aidr-decoy/" + id + "/host-key", "-listen-host ::1 -host-key %d/host-key"}, true},
		{"文件目录授权", []string{"-kind", "file", "-file-root", "/srv/fixture"}, []string{"ReadWritePaths=/srv/fixture", "-file-root /srv/fixture"}, true},
		{"无登记ID", []string{"-deployment", ""}, []string{"规范 UUID"}, false},
		{"平台带查询参数", []string{"-platform", "https://example.test/?test=1"}, []string{"HTTPS origin"}, false},
		{"无效监听地址", []string{"-kind", "http", "-listen-host", "localhost"}, []string{"必须为 IP"}, false},
		{"文件目录非绝对路径", []string{"-kind", "file", "-file-root", "relative"}, []string{"绝对路径"}, false},
		{"系统目录", []string{"-kind", "file", "-file-root", "/etc/fixture"}, []string{"不放在系统目录"}, false},
		{"不支持常驻终端", []string{"-kind", "shell"}, []string{"常驻服务仅支持"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"--decoyunit-test", "-deployment", id, "-platform", "https://example.test/"}, tc.args...)
			cmd := exec.CommandContext(t.Context(), os.Args[0], args...)
			out, err := cmd.Output()
			if tc.valid {
				if err != nil {
					t.Fatal(err)
				}
				for _, line := range []string{"LoadCredential=token:/etc/aidr-decoy/" + id + "/token", "-token-file %d/token", "RestartForceExitStatus=75", "NoNewPrivileges=yes"} {
					if !strings.Contains(string(out), line) {
						t.Errorf("unit 缺少 %q", line)
					}
				}
			} else {
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 1 || len(out) != 0 {
					t.Fatalf("失败时输出了 unit 或退出码错误：%v %s", err, out)
				}
				out = exit.Stderr
			}
			for _, line := range tc.want {
				if !strings.Contains(string(out), line) {
					t.Errorf("输出中缺少 %q：%s", line, out)
				}
			}
		})
	}
}
