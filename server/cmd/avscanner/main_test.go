package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// testConfig 构造隔离的测试配置，全部路径落在临时目录。
func testConfig(t *testing.T, platformURL string) config {
	t.Helper()
	dir := t.TempDir()
	bin := t.TempDir()
	return config{
		openxdrURL:           strings.TrimRight(platformURL, "/"),
		token:                "oxi_test_token",
		listen:               ":0",
		key:                  "0123456789abcdef",
		rulesDir:             filepath.Join(dir, "av-platform"),
		cacheDir:             filepath.Join(dir, "av-cache"),
		clamavDBDir:          filepath.Join(dir, "av-platform", "clamav"),
		maxConcurrentScans:   2,
		clamdscan:            "clamdscan",
		clamscan:             writeScript(t, bin, "clamscan", "grep -q BROKEN_RULE \"$3\" && exit 2; exit 0"),
		yara:                 "yara",
		yaraRulesDir:         filepath.Join(dir, "yara-upstream"),
		scanTimeout:          5 * time.Second,
		rulesPoll:            time.Hour,
		yaraUpstreamInterval: time.Hour,
		eventIDPrefix:        "testhost",
	}
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// writeScript 写可执行 shell 脚本并返回路径。
func writeScript(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadValidates(t *testing.T) {
	base := map[string]string{
		"OPENXDR_TOKEN":                  "oxi_abc",
		"AV_KEY":                         "0123456789abcdef",
		"OPENXDR_URL":                    "http://127.0.0.1:8080",
		"AV_RULES_DIR":                   t.TempDir(),
		"AV_CACHE_DIR":                   t.TempDir(),
		"YARA_RULES_DIR":                 t.TempDir(),
		"RULES_POLL_SECONDS":             "60",
		"SCAN_TIMEOUT_SECONDS":           "60",
		"YARA_UPSTREAM_INTERVAL_SECONDS": "21600",
		"YARA_UPSTREAM_URLS":             "",
		"AV_EVENT_ID_PREFIX":             "",
		"CLAMAV_DB_DIR":                  "",
		"AV_MAX_CONCURRENT_SCANS":        "2",
	}
	keys := []string{"OPENXDR_TOKEN", "AV_KEY", "OPENXDR_URL", "AV_RULES_DIR", "AV_CACHE_DIR", "YARA_RULES_DIR", "RULES_POLL_SECONDS", "SCAN_TIMEOUT_SECONDS", "YARA_UPSTREAM_INTERVAL_SECONDS", "YARA_UPSTREAM_URLS", "AV_EVENT_ID_PREFIX", "CLAMAV_DB_DIR", "AV_MAX_CONCURRENT_SCANS"}
	set := func(m map[string]string) {
		for _, k := range keys {
			t.Setenv(k, m[k])
		}
	}
	set(base)
	c, err := load()
	if err != nil {
		t.Fatalf("合法配置应通过: %v", err)
	}
	if c.openxdrURL != "http://127.0.0.1:8080" || c.key != base["AV_KEY"] || c.clamavDBDir != filepath.Join(c.rulesDir, "clamav") || c.maxConcurrentScans != 2 {
		t.Fatalf("配置读取错误: %+v", c)
	}

	bad := map[string]map[string]string{
		"缺 OPENXDR_TOKEN":    {"OPENXDR_TOKEN": ""},
		"AV_KEY 过短":          {"AV_KEY": "short"},
		"OPENXDR_URL 非 http": {"OPENXDR_URL": "ftp://x"},
		"SCAN_TIMEOUT 非正整数":  {"SCAN_TIMEOUT_SECONDS": "0"},
		"RULES_POLL 非法":      {"RULES_POLL_SECONDS": "abc"},
		"上游 URL 非法":          {"YARA_UPSTREAM_URLS": "file:///etc/passwd"},
	}
	for name, override := range bad {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		for k, v := range override {
			m[k] = v
		}
		set(m)
		if _, err := load(); err == nil {
			t.Errorf("%s: 应拒绝配置", name)
		}
	}
}

// fakeYara 脚本：退出码与真实 yara 一致——跑成了恒为 0，规则或文件出错才非 0；命中只体现在 stdout。
// 规则文件含 "BROKEN_RULE" 时编译失败；被扫描文件含 "MATCH_RULE" 时输出一行命中。
func fakeYara(t *testing.T, dir string) string {
	return writeScript(t, dir, "yara", `
shift # -w
while [ $# -gt 1 ]; do
  rule="${1#r[0-9]*:}"
  if [ ! -f "$rule" ]; then
    echo "$rule(1): error: input in flex scanner failed" >&2
    exit 1
  fi
  if grep -q "BROKEN_RULE" "$rule"; then
    echo "$rule(1): error: undefined identifier" >&2
    exit 1
  fi
  shift
done
if [ -f "$1" ] && grep -q "MATCH_RULE" "$1"; then
  echo "TestRule $1"
fi
exit 0
`)
}

// 用真实 yara 核对退出码与规则文件传法；本机没装就跳过，CI 装了
func TestRealYara(t *testing.T) {
	bin, err := exec.LookPath("yara")
	if err != nil {
		t.Skip("未安装 yara")
	}
	dir := t.TempDir()
	cfg := testConfig(t, "http://platform.invalid")
	cfg.yara = bin
	a, err := newApp(cfg)
	if err != nil {
		t.Fatal(err)
	}
	write := func(p, body string) string {
		t.Helper()
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// 平台与上游各有一条同名规则，命名空间隔开后不冲突
	rule := `rule Evil { strings: $a = "EVILMARK" condition: $a }`
	write(filepath.Join(cfg.rulesDir, "yara", "a.yar"), rule)
	write(filepath.Join(cfg.yaraRulesDir, "b.yar"), rule)
	ctx := context.Background()
	scan := func(p string) engineResult { return a.runYara(ctx, openTest(t, p)) }
	if r := scan(write(filepath.Join(dir, "evil"), "xxEVILMARKxx")); r.verdict != "malicious" || r.signature != "Evil" {
		t.Fatalf("命中应判恶意：%+v", r)
	}
	if r := scan(write(filepath.Join(dir, "clean"), "hello")); r.verdict != "clean" || r.signature != "" {
		t.Fatalf("未命中应判干净：%+v", r)
	}
	if err := a.validateYaraFile(ctx, write(filepath.Join(dir, "ok.yar"), rule)); err != nil {
		t.Fatalf("正常规则应通过校验：%v", err)
	}
	broken := write(filepath.Join(dir, "bad.yar"), `rule Bad { condition: $nope }`)
	if err := a.validateYaraFile(ctx, broken); err == nil {
		t.Fatal("坏规则不应通过校验")
	}
	write(filepath.Join(cfg.yaraRulesDir, "bad.yar"), `rule Bad { condition: $nope }`)
	if r := scan(filepath.Join(dir, "clean")); r.verdict != "error" {
		t.Fatalf("规则编译失败应报错，不能判干净：%+v", r)
	}
}

func openTest(t *testing.T, p string) *os.File {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// fakeClamdscan 脚本：--reload 记一行日志并成功；标准输入里的文件含 "MALWARE" 输出签名并退出 1，否则退出 0。
func fakeClamdscan(t *testing.T, dir string) string {
	return writeScript(t, dir, "clamdscan", `
if [ "$1" = "--reload" ]; then
  echo "reload" >> "`+dir+`/reload.log"
  exit 0
fi
# clamdscan --no-summary --fdpass -
if grep -q "MALWARE"; then
  echo "fd[9]: Eicar-Test-Signature FOUND"
  exit 1
fi
echo "fd[9]: OK"
exit 0
`)
}

func TestPlatformSyncAndHealth(t *testing.T) {
	dir := t.TempDir()
	cfg := testConfig(t, "http://platform.invalid")
	cfg.yara = fakeYara(t, dir)
	cfg.clamdscan = fakeClamdscan(t, dir)

	rules := []platformRule{
		{Engine: "clamav", Name: "custom.ndb", Version: 1, SHA256: sha256Hex("sig1"), Content: "Eicar;756dcc"},
		{Engine: "clamav", Name: "logic.ldb", Version: 2, SHA256: sha256Hex("sig2"), Content: "Logic;Target:0;0&1;4142"},
		{Engine: "yara", Name: "good", Version: 3, SHA256: sha256Hex("rule-good"), Content: "rule Good { condition: true }"},
		{Engine: "yara", Name: "suffixed.yar", Version: 3, SHA256: sha256Hex("rule-suffixed"), Content: "rule Suffixed { condition: true }"},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/integration/v1/av/rules" || r.Method != http.MethodGet {
			t.Errorf("意外请求 %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer oxi_test_token" {
			http.Error(w, "bad token", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"rules": rules, "generatedAt": time.Now().UTC().Format(time.RFC3339)})
	}))
	defer srv.Close()
	cfg.openxdrURL = srv.URL

	a, err := newApp(cfg)
	if err != nil {
		t.Fatal(err)
	}
	a.syncPlatform(context.Background())

	clamPath := filepath.Join(cfg.rulesDir, "clamav", "custom.ndb")
	if b, err := os.ReadFile(clamPath); err != nil || string(b) != "Eicar;756dcc" {
		t.Fatalf("clamav ndb 写入不符: %v %q", err, string(b))
	}
	if _, err := os.Stat(filepath.Join(cfg.rulesDir, "clamav", "logic.ldb")); err != nil {
		t.Fatalf("clamav ldb 应保留 .ldb 扩展名: %v", err)
	}
	yaraPath := filepath.Join(cfg.rulesDir, "yara", "good.yar")
	if b, err := os.ReadFile(yaraPath); err != nil || !strings.Contains(string(b), "Good") {
		t.Fatalf("yara 规则写入不符: %v %q", err, string(b))
	}
	if b, err := os.ReadFile(filepath.Join(cfg.rulesDir, "yara", "suffixed.yar")); err != nil || !strings.Contains(string(b), "Suffixed") {
		t.Fatalf("已带 .yar 后缀的平台规则不应重复追加: %v %q", err, string(b))
	}
	if logb, err := os.ReadFile(filepath.Join(dir, "reload.log")); err != nil || !strings.Contains(string(logb), "reload") {
		t.Fatalf("应执行 clamdscan --reload: %v %q", err, string(logb))
	}

	// healthz
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	w := httptest.NewRecorder()
	a.healthzHandler(w, req)
	if w.Code != 200 {
		t.Fatalf("healthz 状态码 %d", w.Code)
	}
	var h healthResponse
	if err := json.Unmarshal(w.Body.Bytes(), &h); err != nil {
		t.Fatal(err)
	}
	if !h.OK || h.Clamav.Version != 2 || h.Clamav.SHA256 == "" || h.Yara.Version != 3 || h.LastSyncAt == nil {
		t.Fatalf("healthz 状态不符: %+v", h)
	}

	// 第二轮：yara 规则变为编译失败，应保留旧文件并记录 error
	rules[2] = platformRule{Engine: "yara", Name: "good", Version: 4, SHA256: sha256Hex("broken"), Content: "rule Broken { condition: BROKEN_RULE }"}
	rules[0] = platformRule{Engine: "clamav", Name: "custom.ndb", Version: 1, SHA256: sha256Hex("sig1"), Content: "Eicar;756dcc"} // 未变化
	// 删除 logic.ldb 规则，旧文件应被清理
	rules = []platformRule{rules[0], rules[2]}
	a.syncPlatform(context.Background())
	if b, _ := os.ReadFile(yaraPath); !strings.Contains(string(b), "Good") {
		t.Fatalf("编译失败后应保留旧 yara 文件，实际: %q", string(b))
	}
	if _, err := os.Stat(filepath.Join(cfg.rulesDir, "clamav", "logic.ldb")); !os.IsNotExist(err) {
		t.Fatalf("平台删除的旧 clamav 文件应清理: %v", err)
	}
	a.mu.Lock()
	ys := a.yaraState
	a.mu.Unlock()
	if ys.Error == "" || ys.Version != 3 {
		t.Fatalf("编译失败应记录 error 且保留旧版本: %+v", ys)
	}
	// healthz 带 syncError
	a.mu.Lock()
	a.syncError = "测试同步错误"
	a.mu.Unlock()
	w = httptest.NewRecorder()
	a.healthzHandler(w, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	h = healthResponse{}
	if err := json.Unmarshal(w.Body.Bytes(), &h); err != nil || h.SyncError != "测试同步错误" {
		t.Fatalf("healthz 应暴露 syncError: %v %+v", err, h)
	}

	// 第三轮：yara 恢复有效，版本推进
	rules[1] = platformRule{Engine: "yara", Name: "good", Version: 5, SHA256: sha256Hex("rule-good-v2"), Content: "rule GoodV2 { condition: true }"}
	a.syncPlatform(context.Background())
	if b, _ := os.ReadFile(yaraPath); !strings.Contains(string(b), "GoodV2") {
		t.Fatalf("编译通过后应替换为新版本: %q", string(b))
	}
	a.mu.Lock()
	ys = a.yaraState
	a.mu.Unlock()
	if ys.Version != 5 || ys.Error != "" {
		t.Fatalf("新版本状态不符: %+v", ys)
	}
}

func TestUpstreamSync(t *testing.T) {
	dir := t.TempDir()
	cfg := testConfig(t, "http://platform.invalid")
	cfg.yaraRulesDir = filepath.Join(dir, "upstream")
	cfg.yara = fakeYara(t, dir)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok.yar":
			if r.Header.Get("If-None-Match") == `"v1"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"v1"`)
			_, _ = w.Write([]byte("rule Up { condition: true }"))
		case "/bad.yar":
			http.Error(w, "boom", http.StatusInternalServerError)
		case "/broken.yar":
			w.Header().Set("ETag", `"broken"`)
			_, _ = w.Write([]byte("rule Broken { condition: BROKEN_RULE }"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	cfg.yaraUpstreamURLs = []string{srv.URL + "/ok.yar", srv.URL + "/bad.yar", srv.URL + "/broken.yar"}
	a, err := newApp(cfg)
	if err != nil {
		t.Fatal(err)
	}
	a.syncUpstream(context.Background())
	okFile := filepath.Join(cfg.yaraRulesDir, "ok.yar")
	if b, err := os.ReadFile(okFile); err != nil || !strings.Contains(string(b), "rule Up") {
		t.Fatalf("上游规则应写入: %v %q", err, string(b))
	}
	a.mu.Lock()
	st := append([]upstreamSourceState(nil), a.upstream...)
	a.mu.Unlock()
	if len(st) != 3 || st[0].SHA256 == "" || st[0].Error != "" || st[1].Error == "" || st[2].Error == "" {
		t.Fatalf("上游状态不符: %+v", st)
	}
	if _, err := os.Stat(filepath.Join(cfg.yaraRulesDir, "broken.yar")); !os.IsNotExist(err) {
		t.Fatalf("编译失败的上游规则不应落盘: %v", err)
	}
	// 304 保留旧文件且无错误
	a.syncUpstream(context.Background())
	if b, _ := os.ReadFile(okFile); !strings.Contains(string(b), "rule Up") {
		t.Fatalf("304 后旧文件应保留: %q", string(b))
	}
}

func TestScanHandlerAndReport(t *testing.T) {
	dir := t.TempDir()
	cfg := testConfig(t, "http://platform.invalid")
	cfg.clamdscan = fakeClamdscan(t, dir)
	cfg.yara = fakeYara(t, dir)
	a, err := newApp(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// 准备 YARA 规则目录（非空才运行）
	if err := os.WriteFile(filepath.Join(cfg.rulesDir, "yara", "r.yar"), []byte("rule T { condition: true }"), 0o644); err != nil {
		t.Fatal(err)
	}

	var reports []scanEvent
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/integration/v1/av/events" && r.Method == http.MethodPost {
			if r.Header.Get("Authorization") != "Bearer oxi_test_token" {
				http.Error(w, "bad token", http.StatusUnauthorized)
				return
			}
			var ev scanEvent
			if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			reports = append(reports, ev)
			w.WriteHeader(http.StatusAccepted)
			return
		}
		http.NotFound(w, r)
	}))
	defer platform.Close()
	cfg.openxdrURL = platform.URL
	a, err = newApp(cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	a.lastSyncAt = &now
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/scan" && r.Method == http.MethodPost:
			a.scanHandler(w, r)
		case r.URL.Path == "/healthz" && r.Method == http.MethodGet:
			a.healthzHandler(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// 构造含 MALWARE 与 MATCH_RULE 的文件（≥50 字节以便 TLSH 有值）
	content := strings.Repeat("MALWARE MATCH_RULE padding data 1234567890\n", 10)
	malPath := filepath.Join(dir, "mal.bin")
	if err := os.WriteFile(malPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"path": malPath, "asset": map[string]string{"hostname": "host-1", "ip": "10.0.0.1"}})
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/scan", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+cfg.key)
	w := httptest.NewRecorder()
	a.scanHandler(w, req)
	if w.Code != 200 {
		t.Fatalf("scan 状态码 %d: %s", w.Code, w.Body.String())
	}
	var resp scanResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Event.Verdict != "malicious" || resp.Event.Engine != "clamav" || resp.Event.Signature != "Eicar-Test-Signature" {
		t.Fatalf("malicious 结果不符: %+v", resp.Event)
	}
	if resp.Event.File.SHA256 != sha256Hex(content) || resp.Event.File.Size != int64(len(content)) {
		t.Fatalf("哈希/大小不符: %+v", resp.Event.File)
	}
	if len(resp.Event.File.TLSH) != 70 || strings.ToLower(resp.Event.File.TLSH) != resp.Event.File.TLSH {
		t.Fatalf("TLSH 应为 70 位小写 hex，实际 %q", resp.Event.File.TLSH)
	}
	if !resp.Reported || resp.ReportStatus != "accepted" || len(reports) != 1 || reports[0].EventID != resp.Event.EventID {
		t.Fatalf("上报结果不符: resp=%+v reports=%d", resp, len(reports))
	}
	ts, _ := time.Parse(time.RFC3339Nano, resp.Event.Timestamp)
	if want := buildEventID("testhost", sha256Hex(content), malPath, "malicious", "Eicar-Test-Signature", ts); resp.Event.EventID != want {
		t.Fatalf("eventId 不符: got=%s want=%s", resp.Event.EventID, want)
	}
	if !strings.HasPrefix(resp.Event.EventID, "testhost:"+sha256Hex(content)+":malicious:") || !strings.Contains(resp.Event.EventID, ":"+malPath) {
		t.Fatalf("eventId 应含哈希/结论/时间戳/路径: %s", resp.Event.EventID)
	}
	if resp.Event.Asset == nil || resp.Event.Asset.Hostname != "host-1" || resp.Event.Asset.IP != "10.0.0.1" {
		t.Fatalf("asset 不符: %+v", resp.Event.Asset)
	}
	if !strings.Contains(resp.Event.Detail, "clamav") || !strings.Contains(resp.Event.Detail, "yara") {
		t.Fatalf("detail 应列出全部引擎: %q", resp.Event.Detail)
	}

	// clean 文件（无 MALWARE/MATCH_RULE），report=false 不上报
	cleanPath := filepath.Join(dir, "clean.txt")
	cleanContent := "just some clean text for tlsh calculation and hashing purposes, over fifty bytes long\n"
	if err := os.WriteFile(cleanPath, []byte(cleanContent), 0o644); err != nil {
		t.Fatal(err)
	}
	body, _ = json.Marshal(map[string]any{"path": cleanPath, "report": false})
	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/scan", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+cfg.key)
	w = httptest.NewRecorder()
	a.scanHandler(w, req)
	if w.Code != 200 {
		t.Fatalf("clean scan 状态码 %d: %s", w.Code, w.Body.String())
	}
	resp = scanResponse{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if resp.Event.Verdict != "clean" || resp.Event.Engine != "clamav" || resp.Reported || resp.ReportStatus != "skipped" {
		t.Fatalf("clean 结果不符: %+v", resp)
	}
	if len(reports) != 1 {
		t.Fatalf("report=false 不应上报: %d", len(reports))
	}

	// 小文件（<50 字节）：TLSH 为空
	smallPath := filepath.Join(dir, "small.txt")
	_ = os.WriteFile(smallPath, []byte("tiny"), 0o644)
	body, _ = json.Marshal(map[string]any{"path": smallPath, "report": false})
	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/scan", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+cfg.key)
	w = httptest.NewRecorder()
	a.scanHandler(w, req)
	resp = scanResponse{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if resp.Event.File.TLSH != "" || resp.Event.File.SHA256 == "" {
		t.Fatalf("小文件 TLSH 应为空、sha256 应有值: %+v", resp.Event.File)
	}

	// 上报失败：返回 200 且 reported=false、reportError 非空
	platform.Close()
	body, _ = json.Marshal(map[string]any{"path": cleanPath})
	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/scan", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+cfg.key)
	w = httptest.NewRecorder()
	a.scanHandler(w, req)
	resp = scanResponse{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if w.Code != 200 || resp.Reported || resp.ReportError == "" || resp.ReportStatus != "failed" {
		t.Fatalf("上报失败应返回 200 且 reported=false: code=%d %+v", w.Code, resp)
	}
}

func TestScanPathValidationAndAuth(t *testing.T) {
	dir := t.TempDir()
	cfg := testConfig(t, "http://platform.invalid")
	cfg.clamdscan = "/nonexistent/clamdscan"
	cfg.yara = "/nonexistent/yara"
	a, err := newApp(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.scanHandler(w, r)
	}))
	defer srv.Close()

	do := func(path, auth string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(map[string]any{"path": path, "report": false})
		req, _ := http.NewRequest(http.MethodPost, srv.URL, bytes.NewReader(b))
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		w := httptest.NewRecorder()
		a.scanHandler(w, req)
		return w
	}
	// 鉴权
	for _, auth := range []string{"", "Bearer wrong", cfg.key} {
		if w := do("/tmp/x", auth); w.Code != 401 {
			t.Errorf("auth %q 应 401，实际 %d", auth, w.Code)
		}
	}
	// 路径校验
	file := filepath.Join(dir, "f.txt")
	_ = os.WriteFile(file, []byte("hello"), 0o644)
	link := filepath.Join(dir, "link.txt")
	_ = os.Symlink(file, link)
	bad := []string{"", "relative/path", file + "/", dir + "/../x", "/tmp//a", "/proc/self/status", "/sys/x", "/dev/null", "/run/x", "/tmp/a\nb", "/tmp/a\x00b"}
	for _, p := range bad {
		if w := do(p, "Bearer "+cfg.key); w.Code != 400 {
			t.Errorf("路径 %q 应 400，实际 %d", p, w.Code)
		}
	}
	if w := do(dir, "Bearer "+cfg.key); w.Code != 400 {
		t.Errorf("目录应 400，实际 %d", w.Code)
	}
	if w := do(link, "Bearer "+cfg.key); w.Code != 400 {
		t.Errorf("符号链接应 400，实际 %d", w.Code)
	}
	if w := do(filepath.Join(dir, "missing.txt"), "Bearer "+cfg.key); w.Code != 400 {
		t.Errorf("不存在文件应 400，实际 %d", w.Code)
	}
	// 两个扫描器都缺失：仍返回 200，verdict unknown，detail 注明降级
	w := do(file, "Bearer "+cfg.key)
	if w.Code != 200 {
		t.Fatalf("缺扫描器应 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var resp scanResponse
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if resp.Event.Verdict != "unknown" || !strings.Contains(resp.Event.Detail, "clamdscan") || !strings.Contains(resp.Event.Detail, "yara") {
		t.Fatalf("缺扫描器降级结果不符: %+v", resp.Event)
	}
	if resp.Event.File.SHA256 != sha256Hex("hello") {
		t.Fatalf("缺扫描器仍应计算 sha256: %+v", resp.Event.File)
	}
	// unknown 结论即使 report=true 也不上报（平台只接受三值判定）
	b, _ := json.Marshal(map[string]any{"path": file, "report": true})
	req, _ := http.NewRequest(http.MethodPost, "/scan", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+cfg.key)
	w = httptest.NewRecorder()
	a.scanHandler(w, req)
	var unknownResp scanResponse
	_ = json.Unmarshal(w.Body.Bytes(), &unknownResp)
	if w.Code != 200 || unknownResp.Reported || unknownResp.ReportStatus != "skipped" || unknownResp.ReportError == "" {
		t.Fatalf("unknown 结论不应上报: code=%d %+v", w.Code, unknownResp)
	}

	// AV_KEY 为空时 /scan 返回 503
	a.cfg.key = ""
	if w := do(file, "Bearer anything"); w.Code != 503 {
		t.Errorf("AV_KEY 为空应 503，实际 %d", w.Code)
	}
}

func TestBuildEventID(t *testing.T) {
	ts := time.Date(2026, 10, 21, 10, 20, 30, 123456789, time.UTC)
	short := buildEventID("host", "abc", "/tmp/x", "clean", "", ts)
	if !strings.HasPrefix(short, "host:abc:clean:nosig:"+ts.Format(time.RFC3339Nano)+":/tmp/x") {
		t.Fatalf("短路径 eventId 不符: %s", short)
	}
	noHash := buildEventID("host", "", "/tmp/x", "unknown", "", ts)
	if !strings.HasPrefix(noHash, "host:nohash:unknown:nosig:") {
		t.Fatalf("无哈希 eventId 不符: %s", noHash)
	}
	// 同一文件同一结论不同时间 → 不同 ID；同一事件重传 → 同 ID
	same := buildEventID("host", "abc", "/tmp/x", "clean", "", ts)
	later := buildEventID("host", "abc", "/tmp/x", "clean", "", ts.Add(time.Second))
	if short != same || short == later {
		t.Fatalf("时间戳语义错误: %s %s %s", short, same, later)
	}
	// 结论/签名变化 → 不同 ID
	if buildEventID("host", "abc", "/tmp/x", "malicious", "Sig", ts) == short {
		t.Fatal("结论变化应产生不同 eventId")
	}
	longPath := "/data/" + strings.Repeat("a", 300)
	long := buildEventID("host", strings.Repeat("b", 64), longPath, "malicious", "Sig", ts)
	if len(long) > maxEventIDBytes || !strings.HasPrefix(long, "host:"+strings.Repeat("b", 64)+":malicious:") {
		t.Fatalf("长路径 eventId 应截断到 256 字节内且保持前缀: len=%d %s", len(long), long)
	}
	if again := buildEventID("host", strings.Repeat("b", 64), longPath, "malicious", "Sig", ts); again != long {
		t.Fatalf("长路径 eventId 应稳定: %s vs %s", long, again)
	}
}

func TestCombineUnknownEngineAndHostnameCap(t *testing.T) {
	engine, verdict, _, _ := combine([]engineResult{
		{engine: "clamav", ran: false, detail: "未找到 clamdscan"},
		{engine: "yara", ran: true, verdict: "error", detail: "yara 错误"},
	})
	if verdict != "unknown" || engine != "none" {
		t.Fatalf("无可用扫描器应 unknown/none: %s/%s", verdict, engine)
	}
	engine, verdict, sig, _ := combine([]engineResult{
		{engine: "yara", ran: true, verdict: "malicious", signature: "RuleA"},
		{engine: "clamav", ran: true, verdict: "clean"},
	})
	if verdict != "malicious" || engine != "yara" || sig != "RuleA" {
		t.Fatalf("恶意优先且记录引擎/签名: %s/%s/%s", verdict, engine, sig)
	}
	// 主机名按平台上限 253 截断
	dir := t.TempDir()
	cfg := testConfig(t, "http://platform.invalid")
	cfg.clamdscan = "/nonexistent/clamdscan"
	cfg.yara = "/nonexistent/yara"
	a, err := newApp(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "f.bin")
	_ = os.WriteFile(p, []byte("hello"), 0o644)
	body, _ := json.Marshal(map[string]any{"path": p, "report": false, "asset": map[string]string{"hostname": strings.Repeat("a", 300)}})
	req, _ := http.NewRequest(http.MethodPost, "/scan", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+cfg.key)
	w := httptest.NewRecorder()
	a.scanHandler(w, req)
	var resp scanResponse
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if w.Code != 200 || resp.Event.Asset == nil || len(resp.Event.Asset.Hostname) != 253 {
		t.Fatalf("hostname 应截断到 253: code=%d %+v", w.Code, resp.Event.Asset)
	}
	if resp.ReportStatus != "skipped" {
		t.Fatalf("unknown 不上报: %+v", resp)
	}
}

// 两个规则目录里的规则文件都要传给 yara。
func TestYaraMultiDir(t *testing.T) {
	dir := t.TempDir()
	cfg := testConfig(t, "http://platform.invalid")
	cfg.yara = fakeYara(t, dir)
	cfg.clamdscan = "/nonexistent/clamdscan"
	a, err := newApp(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.rulesDir, "yara", "p.yar"), []byte("rule P { condition: true }"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.yaraRulesDir, "u.yar"), []byte("rule U { condition: true }"), 0o644); err != nil {
		t.Fatal(err)
	}
	if files := a.yaraRuleFiles(); len(files) != 2 {
		t.Fatalf("应列出两个目录里的规则文件: %v", files)
	}
	target := filepath.Join(dir, "match.bin")
	if err := os.WriteFile(target, []byte("MATCH_RULE data"), 0o644); err != nil {
		t.Fatal(err)
	}
	res := a.runYara(context.Background(), openTest(t, target))
	if res.verdict != "malicious" || res.signature != "TestRule" {
		t.Fatalf("多目录 yara 扫描结果不符: %+v", res)
	}
}

// 用真实 clamscan 核对规则校验；本机没装就跳过
func TestRealClamavRuleValidation(t *testing.T) {
	bin, err := exec.LookPath("clamscan")
	if err != nil {
		t.Skip("未安装 clamscan")
	}
	cfg := testConfig(t, "http://platform.invalid")
	cfg.clamscan = bin
	a, err := newApp(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		dst, content string
		ok           bool
	}{
		{"a.ndb", "Kei.Evil:0:*:4556494c", true},
		{"a.ldb", "Kei.Logic;Target:0;0&1;4556494c;4d41524b", true},
		{"a.ndb", "Bad.Rule:0:*:ZZNOTHEX", false},
		{"a.ldb", "Kei.L;Target:0;(0;41", false},
	} {
		if err := a.validateClamavRule(context.Background(), c.dst, []byte(c.content)); (err == nil) != c.ok {
			t.Errorf("%s %q 校验结果不符：%v", c.dst, c.content, err)
		}
	}
}

// 坏的 ClamAV 规则不落盘、旧版本保留；别人的临时文件不碰；同名冲突只下发一条；YARA 规则删光后状态跟着清空。
func TestPlatformRulesKeepClamavLoadable(t *testing.T) {
	dir := t.TempDir()
	cfg := testConfig(t, "http://platform.invalid")
	cfg.yara, cfg.clamdscan = fakeYara(t, dir), fakeClamdscan(t, dir)
	a, err := newApp(cfg)
	if err != nil {
		t.Fatal(err)
	}
	rule := func(engine, name string, version int, content string) platformRule {
		return platformRule{Engine: engine, Name: name, Version: version, SHA256: sha256Hex(content), Content: content}
	}
	freshclam := filepath.Join(cfg.clamavDBDir, "daily.cvd.tmp")
	if err := os.WriteFile(freshclam, []byte("downloading"), 0o644); err != nil {
		t.Fatal(err)
	}
	apply := func(rules ...platformRule) { a.applyPlatformRules(context.Background(), rules, time.Now()) }
	read := func(p string) string { b, _ := os.ReadFile(p); return string(b) }
	custom, foo := filepath.Join(cfg.clamavDBDir, "custom.ndb"), filepath.Join(cfg.rulesDir, "yara", "foo.yar")

	apply(rule("clamav", "custom.ndb", 1, "good"), rule("yara", "foo.yar", 1, "second"), rule("yara", "foo", 1, "first"))
	if read(custom) != "good" || read(foo) != "first" || !strings.Contains(a.yaraState.Error, "foo.yar") {
		t.Fatalf("首次下发不符：%q %q %+v", read(custom), read(foo), a.yaraState)
	}
	apply(rule("clamav", "custom.ndb", 2, "BROKEN_RULE"))
	if read(custom) != "good" || !strings.Contains(a.clamavState.Error, "custom.ndb") {
		t.Fatalf("坏规则应保留旧版本并报错：%q %+v", read(custom), a.clamavState)
	}
	if read(freshclam) != "downloading" {
		t.Fatal("不应删除 freshclam 的临时文件")
	}
	if reason := a.rulesPending(); reason == "" {
		t.Fatal("没同步过或规则没生效时应给出原因")
	}
	if a.yaraState.Version != 0 || a.yaraState.Error != "" || read(foo) != "" {
		t.Fatalf("YARA 规则删光后状态应清空：%+v", a.yaraState)
	}
}

// clamd 重载失败时错误一直保留、每轮重试，成功后才算规则生效。
func TestClamdReloadIsRetried(t *testing.T) {
	dir := t.TempDir()
	cfg := testConfig(t, "http://platform.invalid")
	cfg.rulesDir += "/"
	up := filepath.Join(dir, "up")
	cfg.clamdscan, cfg.yara = writeScript(t, dir, "clamdscan", "[ -f '"+up+"' ]"), fakeYara(t, dir)
	a, err := newApp(cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	a.lastSyncAt = &now
	rules := []platformRule{
		{Engine: "clamav", Name: "a.ndb", Version: 1, SHA256: "x", Content: "good"},
		{Engine: "yara", Name: "y", Version: 1, SHA256: "y", Content: "rule Y { condition: true }"},
	}
	for range 2 {
		a.applyPlatformRules(context.Background(), rules, now)
		if reason := a.rulesPending(); !strings.Contains(reason, "--reload") {
			t.Fatalf("重载没成功前应一直报错：%q", reason)
		}
	}
	if len(a.applied) != 2 {
		t.Fatalf("规则目录带末尾斜杠时不应反复清掉已下发记录：%v", a.applied)
	}
	if err := os.WriteFile(up, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	a.applyPlatformRules(context.Background(), rules, now)
	if reason := a.rulesPending(); reason != "" {
		t.Fatalf("重载成功后应恢复：%q", reason)
	}
}

// 没扫完整就不能说干净，也不上报。
func TestScanIncompleteIsNotClean(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "f.bin")
	scan := func(clam, yara string, prepare func(*app)) (scanResponse, int) {
		t.Helper()
		if err := os.WriteFile(target, []byte("hello"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := testConfig(t, "http://platform.invalid")
		cfg.clamdscan, cfg.yara = writeScript(t, dir, "clam", clam), writeScript(t, dir, "yara", yara)
		cfg.scanTimeout = time.Second
		a, err := newApp(cfg)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		a.lastSyncAt = &now
		if err := os.WriteFile(filepath.Join(cfg.rulesDir, "yara", "r.yar"), []byte("rule T { condition: true }"), 0o644); err != nil {
			t.Fatal(err)
		}
		if prepare != nil {
			prepare(a)
		}
		body, _ := json.Marshal(map[string]any{"path": target, "report": false})
		req := httptest.NewRequest(http.MethodPost, "/scan", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+cfg.key)
		w := httptest.NewRecorder()
		a.scanHandler(w, req)
		var resp scanResponse
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
		return resp, w.Code
	}
	for _, c := range []struct {
		name, clam, yara, verdict, detail string
		prepare                           func(*app)
	}{
		{"都干净", "exit 0", "exit 0", "clean", "", nil},
		{"ClamAV 出错", "exit 2", "exit 0", "unknown", "", nil},
		{"YARA 出错", "exit 0", "exit 1", "unknown", "", nil},
		{"出错但另一个命中", "exit 2", "echo Evil x", "malicious", "", nil},
		{"超时", "exec sleep 20", "exit 0", "unknown", "超时", nil},
		{"平台规则没同步过", "exit 0", "exit 0", "unknown", "尚未同步", func(a *app) { a.lastSyncAt = nil }},
		{"有规则没生效", "exit 0", "exit 0", "unknown", "没有全部生效", func(a *app) { a.yaraState.Error = "规则 x 编译校验失败" }},
		{"扫描期间被替换", "echo x > '" + target + ".n'; mv '" + target + ".n' '" + target + "'", "exit 0", "unknown", "替换", nil},
	} {
		if resp, code := scan(c.clam, c.yara, c.prepare); code != 200 || resp.Event.Verdict != c.verdict || !strings.Contains(resp.Event.Detail, c.detail) {
			t.Errorf("%s：code=%d %+v", c.name, code, resp.Event)
		}
	}
}

// 上层目录是指向伪文件系统的符号链接、命名管道都拒绝，且不会卡住。
func TestOpenTargetRejectsIndirectPaths(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink("/proc/self", filepath.Join(dir, "p")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"p/environ", "p", "fifo", "missing", "."} {
		if f, _, err := openTarget(filepath.Join(dir, name)); err == nil {
			f.Close()
			t.Errorf("%s 应被拒绝", name)
		}
	}
}
