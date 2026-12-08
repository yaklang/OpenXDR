package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const key = "0123456789abcdef0123456789abcdef"

func TestLoadValidates(t *testing.T) {
	for _, env := range []map[string]string{
		{"SANDBOXD_KEY": "short"},
		{"SANDBOXD_KEY": key, "SANDBOXD_TLS_CERT": "/a.pem"},
		{"SANDBOXD_KEY": key, "SANDBOX_MAX_RUNS": "0"},
		{"SANDBOXD_KEY": key, "SANDBOX_MAX_MINUTES": "0"},
	} {
		for _, k := range []string{"SANDBOXD_KEY", "SANDBOXD_TLS_CERT", "SANDBOXD_TLS_KEY", "SANDBOX_MAX_RUNS", "SANDBOX_MAX_MINUTES"} {
			t.Setenv(k, env[k])
		}
		if _, err := load(); err == nil {
			t.Errorf("应拒绝配置 %v", env)
		}
	}
}

func TestExecArgsHardeningAndHandler(t *testing.T) {
	c := config{key: key, image: "img", memory: "1g", cpus: "1.5", pids: "256", tmpfs: "512m", maxRuns: 2, maxRun: time.Minute}
	got := c.execArgs("openxdr-sbx-exec-1", "echo hi", "")
	netIdx := slices.Index(got, "--network")
	if netIdx < 0 || netIdx+1 >= len(got) || got[netIdx+1] != "none" {
		t.Fatalf("execArgs 必须强制 --network none，实际: %v", got)
	}
	if !slices.Contains(got, "--read-only") || !slices.Contains(got, "no-new-privileges") {
		t.Fatalf("execArgs 缺少只读与禁止提权加固参数: %v", got)
	}
	var tmpfs []string
	for i := 0; i < len(got)-1; i++ {
		if got[i] == "--tmpfs" {
			tmpfs = append(tmpfs, got[i+1])
		}
	}
	wantTmpfs := []string{"/tmp:size=256m,noexec,nosuid,nodev", "/home/agent:size=512m,uid=10010,gid=10010,noexec,nosuid,nodev"}
	if !slices.Equal(tmpfs, wantTmpfs) {
		t.Fatalf("tmpfs 挂载参数不符: got=%v want=%v", tmpfs, wantTmpfs)
	}

	// 路径穿越必须被拒绝
	if _, err := packExecFiles(map[string]string{"../escape": "bad"}); err == nil {
		t.Fatal("packExecFiles 应拒绝上级目录穿越路径")
	}

	dir := t.TempDir()
	fakeExecDocker := filepath.Join(dir, "docker")
	script := `#!/bin/sh
if [ "$1" = rm ]; then exit 0; fi
printf '%s' "$*" > "` + dir + `/args"
cat
echo "from-sandbox"
`
	if err := os.WriteFile(fakeExecDocker, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	c.docker = fakeExecDocker
	srv := httptest.NewServer(execHandler(c, make(chan struct{}, 2)))
	defer srv.Close()

	// 缺少 Bearer 前缀或错误密钥必须 401
	for _, auth := range []string{"", key, "Bearer " + strings.Repeat("x", 32)} {
		req, _ := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader(`{"cmd":"echo hi"}`))
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("auth=%q 期望 401，实际 %d", auth, resp.StatusCode)
		}
	}

	req, _ := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader(`{"cmd":"cat","stdin":"hello-","timeout_seconds":10}`))
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("期望 200，实际 %d", resp.StatusCode)
	}
	var res execResponse
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || !strings.Contains(res.Stdout, "hello-from-sandbox") {
		t.Fatalf("execResponse 不符: %+v", res)
	}
	rawArgs, _ := os.ReadFile(filepath.Join(dir, "args"))
	if !strings.Contains(string(rawArgs), "--network none") {
		t.Fatalf("实际 docker 参数未包含 --network none: %s", rawArgs)
	}
}

func TestExecConcurrencyAndCancelCleanup(t *testing.T) {
	dir := t.TempDir()
	fakeDocker := filepath.Join(dir, "docker")
	script := `#!/bin/sh
if [ "$1" = rm ]; then
  echo "$3" >> "` + dir + `/removed"
  kill "$(cat ` + dir + `/pid)" 2>/dev/null
  exit 0
fi
echo $$ > "` + dir + `/pid"
exec sleep 30
`
	if err := os.WriteFile(fakeDocker, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	c := config{key: key, docker: fakeDocker, image: "img", memory: "1g", cpus: "1", pids: "64", tmpfs: "64m", maxRuns: 1, maxRun: time.Minute}
	srv := httptest.NewServer(execHandler(c, nil))
	defer srv.Close()

	reqCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		req, _ := http.NewRequestWithContext(reqCtx, http.MethodPost, srv.URL, strings.NewReader(`{"cmd":"sleep 30","timeout_seconds":30}`))
		req.Header.Set("Authorization", "Bearer "+key)
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			resp.Body.Close()
		}
	}()

	// 等待首个容器启动占位
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(filepath.Join(dir, "pid")); err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	// 并发满应返回 503
	busyReq, _ := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader(`{"cmd":"echo hi"}`))
	busyReq.Header.Set("Authorization", "Bearer "+key)
	busyResp, err := http.DefaultClient.Do(busyReq)
	if err != nil {
		t.Fatal(err)
	}
	busyResp.Body.Close()
	if busyResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("并发满应 503，实际 %d", busyResp.StatusCode)
	}

	// 取消请求必须触发 docker rm -f 回收容器
	cancel()
	<-done
	rmDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(rmDeadline) {
		if b, _ := os.ReadFile(filepath.Join(dir, "removed")); strings.HasPrefix(string(b), "openxdr-sbx-exec-") {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("请求取消后应 docker rm -f 容器")
}
