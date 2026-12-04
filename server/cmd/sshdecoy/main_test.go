package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"
	"openxdr/server/deception/contract"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "--sshdecoy-test" {
		os.Args = os.Args[1:]
		main()
		return
	}
	os.Exit(m.Run())
}

func sshCommand(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	return exec.CommandContext(ctx, os.Args[0], append([]string{"--sshdecoy-test"}, args...)...)
}

func sshFixture(t *testing.T) (args []string, events string) {
	t.Helper()
	dir := t.TempDir()
	key := filepath.Join(dir, "fixture-key")
	_, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(private, "test")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(key, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
	events = filepath.Join(dir, "events.jsonl")
	return []string{"-listen", "127.0.0.1:0", "-host-key", key, "-events", events, "-deployment", uuid.NewString(), "-group", uuid.NewString(), "-asset", uuid.NewString()}, events
}

func TestSSHDecoyProfileCatalog(t *testing.T) {
	out, err := sshCommand(t, "-list-profiles").Output()
	if err != nil {
		t.Fatal(err)
	}
	var profiles []contract.Profile
	if err = json.Unmarshal(out, &profiles); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, p := range profiles {
		if p.ID == "" || p.Name == "" || p.Template == "" || seen[p.ID] {
			t.Fatalf("策略条目错误：%+v", p)
		}
		seen[p.ID] = true
	}
	for _, id := range []string{"decoy", "padding", "pause"} {
		if !seen[id] {
			t.Errorf("缺少策略 %s", id)
		}
	}
}

func TestSSHDecoyStartupGuards(t *testing.T) {
	invalid := filepath.Join(t.TempDir(), "invalid-key")
	if err := os.WriteFile(invalid, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		flags []string
		want  string
	}{
		{"无密钥", []string{"-host-key", ""}, "必须提供"},
		{"缺事件路径", []string{"-events", ""}, "必须提供"},
		{"密钥不存在", []string{"-host-key", invalid + ".absent"}, "读取诱饵主机密钥失败"},
		{"不是私钥", []string{"-host-key", invalid}, "主机密钥无效"},
		{"登记ID无效", []string{"-deployment", "invalid"}, "非零 UUID"},
		{"零组ID", []string{"-group", uuid.Nil.String()}, "非零 UUID"},
		{"资产ID无效", []string{"-asset", "invalid"}, "非零 UUID"},
		{"未知策略", []string{"-profile", "other"}, "未知诱饵运行策略"},
		{"模板与策略互斥", []string{"-profile", "decoy", "-template", "fixture"}, "不能同时选择"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args, events := sshFixture(t)
			out, err := sshCommand(t, append(args, tc.flags...)...).CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(string(out), tc.want) {
				t.Fatalf("拒绝启动：%v %s", err, out)
			}
			if _, err := os.Stat(events); !os.IsNotExist(err) {
				t.Fatal("验证失败后创建了事件文件")
			}
		})
	}
}

func TestSSHDecoyPreservesExistingEvents(t *testing.T) {
	args, events := sshFixture(t)
	const content = "原有事件\n"
	if err := os.WriteFile(events, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	out, err := sshCommand(t, args...).CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(string(out), "无法新建事件文件") {
		t.Fatalf("已有文件的启动结果：%v %s", err, out)
	}
	if raw, err := os.ReadFile(events); err != nil || string(raw) != content {
		t.Fatal("旧事件文件被覆盖")
	}
}

func TestSSHDecoyListenerLifecycle(t *testing.T) {
	t.Run("端口已占用", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		args, _ := sshFixture(t)
		out, err := sshCommand(t, append(args, "-listen", listener.Addr().String())...).CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(string(out), "无法绑定") {
			t.Fatalf("绑定失败：%v %s", err, out)
		}
	})
	t.Run("空闲时正常停止", func(t *testing.T) {
		args, events := sshFixture(t)
		cmd := sshCommand(t, args...)
		stderr, err := cmd.StderrPipe()
		if err != nil {
			t.Fatal(err)
		}
		var stdout bytes.Buffer
		cmd.Stdout = &stdout
		if err = cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if cmd.ProcessState == nil {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			}
		}()
		line, err := bufio.NewReader(stderr).ReadString('\n')
		if err != nil || !strings.Contains(line, "已启动") {
			t.Fatalf("启动失败：%s %v", line, err)
		}
		if err = cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		if err = cmd.Wait(); err != nil {
			t.Fatalf("停止失败：%v", err)
		}
		stat, err := os.Stat(events)
		if err != nil {
			t.Fatal(err)
		}
		if stat.Mode().Perm()&0077 != 0 || stat.Size() != 0 || stdout.Len() != 0 {
			t.Fatal("空闲运行应保留私有的空事件文件")
		}
	})
}
