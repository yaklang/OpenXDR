package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"openxdr/server/internal/telemetry/payload"
)

func testPayload() payload.Payload {
	return payload.Payload{
		SchemaVersion: payload.SchemaVersion,
		BatchID:       "6d1e4a2c-1b2c-4d5e-8f90-123456789abc",
		InstallID:     "11111111-2222-4333-8444-555555555555",
		SentAt:        time.Date(2026, 12, 17, 0, 5, 0, 0, time.UTC),
		Window:        payload.Window{From: "2026-12-16", To: "2026-12-16"},
		Server: payload.Server{
			Version: "v0.7.0", Build: "release", Commit: "abc1234", GoVersion: "go1.27", OS: "linux", Arch: "amd64",
			Deployment: payload.Deployment{Mode: "standalone", QueueShards: 32},
		},
		Consent:   payload.Consent{Version: 1, Tiers: []string{payload.TierProfile}, GrantedAt: "2026-12-01T08:00:00Z", GrantedByRole: "admin"},
		Pseudonym: payload.Pseudonym{SaltVersion: 1},
		Tiers:     payload.TiersPayload{Profile: &payload.ProfileTier{}},
		Stats:     payload.Stats{Bytes: 100},
	}
}

func newTestServer(t *testing.T, token string) (*server, http.Handler, string) {
	t.Helper()
	dir := t.TempDir()
	s := &server{dir: dir, token: token, maxBytes: defaultMaxBytes}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/batches", s.handleBatch)
	mux.HandleFunc("DELETE /v1/install/{installId}", s.handleDelete)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.HandleFunc("GET /v1/stats", s.handleStats)
	return s, s.auth(mux), dir
}

func do(t *testing.T, h http.Handler, method, path, token string, body []byte, gzipped bool) *httptest.ResponseRecorder {
	t.Helper()
	var rdr *bytes.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rdr)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if gzipped {
		req.Header.Set("Content-Encoding", "gzip")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestReceiveJSONAndIdempotent(t *testing.T) {
	_, h, dir := newTestServer(t, "")
	p := testPayload()
	raw, _ := json.Marshal(p)
	w := do(t, h, http.MethodPost, "/v1/batches", "", raw, false)
	if w.Code != http.StatusAccepted {
		t.Fatalf("首次接收应 202，得到 %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if resp["accepted"] != true || resp["batchId"] != p.BatchID {
		t.Fatalf("响应不对: %v", resp)
	}
	path := filepath.Join(dir, p.InstallID, p.BatchID+".json")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("批次文件应落盘: %v", err)
	}
	// 幂等：重复接收返回 200
	w2 := do(t, h, http.MethodPost, "/v1/batches", "", raw, false)
	if w2.Code != http.StatusOK {
		t.Fatalf("重复接收应 200，得到 %d", w2.Code)
	}
	if got := strings.TrimSpace(w2.Body.String()); !strings.Contains(got, `"accepted":true`) {
		t.Fatalf("重复接收响应不对: %s", got)
	}
}

func TestReceiveGzip(t *testing.T) {
	_, h, dir := newTestServer(t, "")
	p := testPayload()
	raw, _ := json.Marshal(p)
	w := do(t, h, http.MethodPost, "/v1/batches", "", gzipBytes(t, raw), true)
	if w.Code != http.StatusAccepted {
		t.Fatalf("gzip 接收应 202，得到 %d: %s", w.Code, w.Body.String())
	}
	if _, err := os.Stat(filepath.Join(dir, p.InstallID, p.BatchID+".json")); err != nil {
		t.Fatalf("gzip 批次应落盘: %v", err)
	}
	// 坏 gzip 应 413/400
	w2 := do(t, h, http.MethodPost, "/v1/batches", "", []byte("not-gzip"), true)
	if w2.Code != http.StatusRequestEntityTooLarge && w2.Code != http.StatusBadRequest {
		t.Fatalf("坏 gzip 应报错，得到 %d", w2.Code)
	}
}

func TestValidationFailure(t *testing.T) {
	_, h, dir := newTestServer(t, "")
	// 结构不合法（缺 server.version / batchId 非 UUID）
	p := testPayload()
	p.BatchID = "not-a-uuid"
	p.Server.Version = ""
	raw, _ := json.Marshal(p)
	w := do(t, h, http.MethodPost, "/v1/batches", "", raw, false)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("校验失败应 400，得到 %d", w.Code)
	}
	var resp struct {
		Errors []string `json:"errors"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || len(resp.Errors) < 2 {
		t.Fatalf("应返回错误列表: %s", w.Body.String())
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatalf("校验失败不应落盘: %v", entries)
	}
	// 非法 JSON
	w2 := do(t, h, http.MethodPost, "/v1/batches", "", []byte("{"), false)
	if w2.Code != http.StatusBadRequest {
		t.Fatalf("非法 JSON 应 400，得到 %d", w2.Code)
	}
}

func TestDeleteAndTraversalGuard(t *testing.T) {
	_, h, dir := newTestServer(t, "")
	p := testPayload()
	raw, _ := json.Marshal(p)
	if w := do(t, h, http.MethodPost, "/v1/batches", "", raw, false); w.Code != http.StatusAccepted {
		t.Fatalf("准备数据失败: %d", w.Code)
	}
	// 另一个安装的数据不能被连带删除
	other := testPayload()
	other.InstallID = "22222222-3333-4444-8555-666666666666"
	otherRaw, _ := json.Marshal(other)
	if w := do(t, h, http.MethodPost, "/v1/batches", "", otherRaw, false); w.Code != http.StatusAccepted {
		t.Fatalf("准备另一安装失败: %d", w.Code)
	}
	// 路径穿越 / 非 UUID 应被拒（ServeMux 可能先对 ../ 做 307 清理，同样不会删除任何数据）
	for _, bad := range []string{"../etc", "not-a-uuid", "..%2F..%2Fetc", "11111111-2222-4333-8444-555555555555/../x"} {
		w := do(t, h, http.MethodDelete, "/v1/install/"+bad, "", nil, false)
		if w.Code != http.StatusBadRequest && w.Code != http.StatusMovedPermanently && w.Code != http.StatusTemporaryRedirect {
			t.Errorf("非法 installId %q 应 400 或被清理，得到 %d", bad, w.Code)
		}
	}
	// 直接调用 handler（绕过 ServeMux 清理）验证 UUID 守卫本身
	req := httptest.NewRequest(http.MethodDelete, "/v1/install/..%2Fetc", nil)
	req.SetPathValue("installId", "../etc")
	rec := httptest.NewRecorder()
	s := &server{dir: dir, maxBytes: defaultMaxBytes}
	s.handleDelete(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("handler 对 ../etc 应 400，得到 %d", rec.Code)
	}
	w := do(t, h, http.MethodDelete, "/v1/install/"+p.InstallID, "", nil, false)
	if w.Code != http.StatusOK {
		t.Fatalf("删除应 200，得到 %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if resp["deleted"] != float64(1) {
		t.Fatalf("应删除 1 个批次: %v", resp)
	}
	if _, err := os.Stat(filepath.Join(dir, p.InstallID)); !os.IsNotExist(err) {
		t.Fatalf("安装目录应已删除: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, other.InstallID, other.BatchID+".json")); err != nil {
		t.Fatalf("其他安装数据应保留: %v", err)
	}
	// 删除不存在的安装返回 deleted=0
	w2 := do(t, h, http.MethodDelete, "/v1/install/33333333-4444-4555-8666-777777777777", "", nil, false)
	if w2.Code != http.StatusOK {
		t.Fatalf("删除不存在的安装应 200，得到 %d", w2.Code)
	}
}

func TestTokenAuth(t *testing.T) {
	_, h, _ := newTestServer(t, "secret-token")
	p := testPayload()
	raw, _ := json.Marshal(p)
	// 无 token 应 401
	if w := do(t, h, http.MethodPost, "/v1/batches", "", raw, false); w.Code != http.StatusUnauthorized {
		t.Fatalf("无 token 应 401，得到 %d", w.Code)
	}
	// 错 token 应 401
	if w := do(t, h, http.MethodPost, "/v1/batches", "wrong", raw, false); w.Code != http.StatusUnauthorized {
		t.Fatalf("错 token 应 401，得到 %d", w.Code)
	}
	// 正确 token 应 202
	if w := do(t, h, http.MethodPost, "/v1/batches", "secret-token", raw, false); w.Code != http.StatusAccepted {
		t.Fatalf("正确 token 应 202，得到 %d", w.Code)
	}
	// healthz 不要求 token
	if w := do(t, h, http.MethodGet, "/healthz", "", nil, false); w.Code != http.StatusOK || w.Body.String() != "ok" {
		t.Fatalf("healthz 应 200 ok，得到 %d %q", w.Code, w.Body.String())
	}
}

func TestStats(t *testing.T) {
	_, h, _ := newTestServer(t, "")
	w := do(t, h, http.MethodGet, "/v1/stats", "", nil, false)
	if w.Code != http.StatusOK {
		t.Fatalf("stats 应 200，得到 %d", w.Code)
	}
	var resp map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if resp["batches"] != float64(0) || resp["installs"] != float64(0) || resp["lastReceivedAt"] != "" {
		t.Fatalf("空目录统计不对: %v", resp)
	}
	p := testPayload()
	raw, _ := json.Marshal(p)
	do(t, h, http.MethodPost, "/v1/batches", "", raw, false)
	w = do(t, h, http.MethodGet, "/v1/stats", "", nil, false)
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if resp["batches"] != float64(1) || resp["installs"] != float64(1) || resp["lastReceivedAt"] == "" {
		t.Fatalf("统计不对: %v", resp)
	}
}

func TestMaxBytesLimit(t *testing.T) {
	dir := t.TempDir()
	s := &server{dir: dir, maxBytes: 100}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/batches", s.handleBatch)
	h := s.auth(mux)
	p := testPayload()
	raw, _ := json.Marshal(p)
	if len(raw) <= 100 {
		t.Fatalf("测试载荷应大于 100 字节: %d", len(raw))
	}
	w := do(t, h, http.MethodPost, "/v1/batches", "", raw, false)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("超限应 413，得到 %d", w.Code)
	}
}
