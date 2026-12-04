package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	"openxdr/server/deception/contract"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "--decoyhost-test" {
		os.Args = os.Args[1:]
		main()
		return
	}
	os.Exit(m.Run())
}

func runHost(t *testing.T, input string, args ...string) (int, string, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"--decoyhost-test"}, args...)...)
	cmd.Stdin = strings.NewReader(input)
	var out, diag bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &diag
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) || ctx.Err() != nil {
			t.Fatalf("运行端未正常退出：%v", err)
		}
		return exit.ExitCode(), out.String(), diag.String()
	}
	return 0, out.String(), diag.String()
}

func TestHostStartupValidation(t *testing.T) {
	id := uuid.NewString()
	keyFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(keyFile, []byte("not-a-token"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, token, want string
		args              []string
	}{
		{"平台不是origin", "", "平台地址", []string{"-platform", "https://example.test/path"}},
		{"非回环明文", "", "HTTPS", []string{"-platform", "http://192.0.2.1"}},
		{"登记ID无效", "", "布放 ID", []string{"-platform", "http://127.0.0.1", "-deployment", "bad"}},
		{"未配置令牌", "", "布放令牌", []string{"-platform", "http://127.0.0.1", "-deployment", id}},
		{"两种令牌来源", "fixture", "不能同时设置", []string{"-token-file", keyFile}},
		{"缺少凭据文件", "", "令牌", []string{"-token-file", filepath.Join(t.TempDir(), "absent")}},
		{"凭据文件内容错误", "", "令牌", []string{"-token-file", keyFile}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("DECOY_RUNTIME_TOKEN", tc.token)
			code, _, diag := runHost(t, "", tc.args...)
			if code != 1 || !strings.Contains(diag, tc.want) {
				t.Fatalf("退出 %d，诊断 %s", code, diag)
			}
		})
	}
}

func TestHostLeaseLifecycle(t *testing.T) {
	const input = "help\npwd\nexit\n"
	token := strings.Repeat("b", 64)
	t.Setenv("DECOY_RUNTIME_TOKEN", token)
	for _, tc := range []struct {
		name, kind   string
		args         []string
		reject       string
		status, exit int
		want         []string
	}{
		{"交互正常结束且重复动作采样", "shell", nil, "", 0, 0, []string{"config", "starting", "running", "shell_started", "shell_action", "stopped"}},
		{"平台已撤销", "shell", nil, "config", 403, 1, []string{"config"}},
		{"平台暂不可用", "shell", nil, "config", 503, 75, []string{"config"}},
		{"平台限流", "shell", nil, "config", 429, 75, []string{"config"}},
		{"本地载体不符", "shell", []string{"-expected-kind", "file"}, "", 0, 1, []string{"config"}},
		{"租约被拒", "shell", nil, "starting", 409, 1, []string{"config", "starting", "starting"}},
		{"就绪被拒", "shell", nil, "running", 403, 1, []string{"config", "starting", "running", "running", "failed"}},
		{"事件提交失败", "shell", nil, "shell_action", 503, 75, []string{"config", "starting", "running", "shell_started", "shell_action", "shell_action", "failed"}},
		{"停止状态提交失败", "shell", nil, "stopped", 503, 75, []string{"config", "starting", "running", "shell_started", "shell_action", "stopped", "stopped"}},
		{"HTTP监听参数无效", "http", []string{"-listen-host", "localhost"}, "", 0, 1, []string{"config", "starting", "failed"}},
		{"SSH缺少专用钥匙", "ssh", nil, "", 0, 1, []string{"config", "starting", "failed"}},
		{"SSH钥匙文件缺失", "ssh", []string{"-host-key", filepath.Join(t.TempDir(), "absent")}, "", 0, 1, []string{"config", "starting", "failed"}},
		{"配置错误优先于清理错误", "ssh", nil, "failed", 503, 1, []string{"config", "starting", "failed", "failed"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := uuid.NewString()
			profile, err := contract.Lookup(tc.kind, "decoy")
			if err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			var calls, eventIDs []string
			var instance string
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				current := r.Header.Get("X-Decoy-Instance")
				if _, err := uuid.Parse(current); err != nil || (instance != "" && instance != current) || r.Header.Get("Authorization") != "Bearer "+token {
					t.Error("运行实例或认证头错误")
				}
				instance = current
				var action string
				switch r.Method + " " + r.URL.Path {
				case "GET /api/decoy-runtime/" + id + "/config":
					action = "config"
				case "POST /api/decoy-runtime/" + id + "/lease":
					var lease struct{ State, Instance string }
					if err := json.NewDecoder(r.Body).Decode(&lease); err != nil || lease.Instance != current {
						t.Error("租约请求无效")
					}
					action = lease.State
				case "POST /api/decoy-runtime/" + id + "/events":
					var ev contract.Observation
					if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
						t.Error(err)
					}
					action = ev.Kind
					if _, err := uuid.Parse(ev.ID); err != nil {
						t.Error("事件 ID 无效")
					}
					eventIDs = append(eventIDs, ev.ID)
				default:
					t.Errorf("未预期的请求 %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
					return
				}
				calls = append(calls, action)
				if action == tc.reject {
					w.WriteHeader(tc.status)
					return
				}
				if action == "config" {
					_ = json.NewEncoder(w).Encode(contract.Manifest{ID: id, Kind: tc.kind, Profile: "decoy", Template: profile.Template, Marker: strings.Repeat("a", 64)})
					return
				}
				w.WriteHeader(204)
			}))
			defer s.Close()
			args := append([]string{"-platform", s.URL, "-deployment", id}, tc.args...)
			code, out, diag := runHost(t, input, args...)
			mu.Lock()
			defer mu.Unlock()
			if code != tc.exit || !slices.Equal(calls, tc.want) {
				t.Fatalf("退出 %d，平台调用 %v，期望 %d %v，诊断 %s", code, calls, tc.exit, tc.want, diag)
			}
			if code == 0 && !strings.Contains(out, "/maintenance") {
				t.Fatalf("终端未返回虚拟目录：%s", out)
			}
			if tc.reject == "shell_action" && eventIDs[1] != eventIDs[2] {
				t.Error("重试使用了新的事件 ID")
			}
		})
	}
}

func TestHostManagedConfiguration(t *testing.T) {
	t.Setenv("DECOY_RUNTIME_TOKEN", strings.Repeat("f", 64))
	code, out, diag := runHost(t, "", "-print-release")
	var release contract.Release
	if err := json.Unmarshal([]byte(out), &release); err != nil || code != 0 || release.Validate() != nil || release.Engine != "native" {
		t.Fatalf("产物信息无效：%s %s", out, diag)
	}
	for _, tc := range []struct {
		name    string
		change  func(*contract.RuntimeConfig)
		message string
	}{
		{"平台已请求停止", func(c *contract.RuntimeConfig) { c.StopRequested = true }, "已请求停止"},
		{"平台产物不符", func(c *contract.RuntimeConfig) { c.Release.Version = "other" }, "版本不一致"},
		{"修订无效", func(c *contract.RuntimeConfig) { c.Revision = "bad" }, "修订 ID 无效"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := uuid.NewString()
			config := contract.RuntimeConfig{Release: release, Revision: uuid.NewString(), Manifest: contract.Manifest{ID: id, Kind: "shell", Profile: "decoy", Template: "shell-decoy-v1", Marker: strings.Repeat("a", 64)}}
			tc.change(&config)
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Path != "/api/deception-runtime/v1/deployments/"+id+"/config" {
					t.Errorf("拒绝配置时不应发起 %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
					return
				}
				_ = json.NewEncoder(w).Encode(config)
			}))
			defer s.Close()
			code, _, diag := runHost(t, "", "-managed", "-platform", s.URL, "-deployment", id)
			if code != 1 || !strings.Contains(diag, tc.message) {
				t.Fatalf("退出 %d：%s", code, diag)
			}
		})
	}
}

func TestHostHTTPGracefulStop(t *testing.T) {
	id := uuid.NewString()
	t.Setenv("DECOY_RUNTIME_TOKEN", strings.Repeat("c", 64))
	var mu sync.Mutex
	var calls []string
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method + " " + r.URL.Path {
		case "GET /api/decoy-runtime/" + id + "/config":
			calls = append(calls, "config")
			_ = json.NewEncoder(w).Encode(contract.Manifest{ID: id, Kind: "http", Profile: "decoy", Template: "http-decoy-v1", Marker: strings.Repeat("a", 64)})
		case "POST /api/decoy-runtime/" + id + "/lease":
			var lease struct{ State string }
			if err := json.NewDecoder(r.Body).Decode(&lease); err != nil {
				t.Error(err)
			}
			calls = append(calls, lease.State)
			w.WriteHeader(204)
		case "POST /api/decoy-runtime/" + id + "/events":
			var obs contract.Observation
			if err := json.NewDecoder(r.Body).Decode(&obs); err != nil {
				t.Error(err)
			}
			calls = append(calls, obs.Kind)
			w.WriteHeader(204)
		default:
			t.Errorf("未预期的请求 %v", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer platform.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "--decoyhost-test", "-platform", platform.URL, "-deployment", id)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	line, err := bufio.NewReader(stderr).ReadString('\n')
	if err != nil {
		t.Fatalf("监听未就绪：%s %v", line, err)
	}
	addr, _, ok := strings.Cut(strings.TrimPrefix(line, "HTTP 诱饵监听 "), "，")
	host, _, err := net.SplitHostPort(addr)
	if !ok || err != nil || !net.ParseIP(host).IsLoopback() {
		t.Fatalf("测试监听地址异常：%q", line)
	}
	client := platform.Client()
	for _, method := range []string{"HEAD", "GET", "GET"} {
		req, err := http.NewRequestWithContext(ctx, method, "http://"+addr+"/decoy/"+id, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || res.StatusCode != 200 || (method == "HEAD" && len(body) != 0) || (method == "GET" && !bytes.Contains(body, []byte("维护资料"))) {
			t.Fatalf("%s 返回 %d，正文长度 %d，错误 %v", method, res.StatusCode, len(body), err)
		}
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(calls, []string{"config", "starting", "running", "http_page", "stopped"}) {
		t.Fatalf("访问采样或退出回写错误：%v", calls)
	}
}
