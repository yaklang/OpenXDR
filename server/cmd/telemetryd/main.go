// Command telemetryd 是 OpenXDR 匿名遥测的自建接收端：无外部依赖（文件存储），
// 接收 gzip/JSON 批次、校验载荷、按 installId/batchId 幂等落盘、按安装删除。
package main

import (
	"compress/gzip"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/telemetry/payload"
)

const defaultMaxBytes = 5242880

type server struct {
	dir      string
	token    string
	maxBytes int64
	mu       sync.Mutex
}

// main 入口：-addr / -dir / -token，对应 TELEMETRYD_ADDR / TELEMETRYD_DIR / TELEMETRYD_TOKEN。
func main() {
	addr := flag.String("addr", envOr("TELEMETRYD_ADDR", ":8090"), "监听地址")
	dir := flag.String("dir", envOr("TELEMETRYD_DIR", "./telemetry-data"), "数据目录")
	token := flag.String("token", os.Getenv("TELEMETRYD_TOKEN"), "Bearer 令牌；空表示开放接收")
	flag.Parse()

	maxBytes := int64(defaultMaxBytes)
	if v, err := strconv.ParseInt(strings.TrimSpace(os.Getenv("TELEMETRYD_MAX_BYTES")), 10, 64); err == nil && v > 0 {
		maxBytes = v
	}
	if err := os.MkdirAll(*dir, 0o755); err != nil {
		slog.Error("创建数据目录失败", "dir", *dir, "err", err)
		os.Exit(1)
	}
	s := &server{dir: *dir, token: *token, maxBytes: maxBytes}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/batches", s.handleBatch)
	mux.HandleFunc("DELETE /v1/install/{installId}", s.handleDelete)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("GET /v1/stats", s.handleStats)

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           s.auth(mux),
		ReadHeaderTimeout: 10 * time.Second,
	}
	slog.Info("遥测接收端启动", "addr", *addr, "dir", *dir, "tokenRequired", *token != "")
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("遥测接收端退出", "err", err)
		os.Exit(1)
	}
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

// auth 非空 token 时要求 Authorization: Bearer <token>（常量时间比较）。
func (s *server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.token != "" && r.URL.Path != "/healthz" {
			got := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
			if subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
				http.Error(w, "未授权", http.StatusUnauthorized)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// handleBatch 接收批次：读 body（支持 gzip）→ 解析 → Validate → 落盘（幂等）。
func (s *server) handleBatch(w http.ResponseWriter, r *http.Request) {
	body, err := s.readBody(r)
	if err != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"errors": []string{err.Error()}})
		return
	}
	var p payload.Payload
	if err := json.Unmarshal(body, &p); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []string{"JSON 解析失败: " + err.Error()}})
		return
	}
	if errs := payload.Validate(&p, nil); len(errs) > 0 {
		slog.Info("遥测批次校验失败", "install", p.InstallID, "batch", p.BatchID, "errors", len(errs))
		writeJSON(w, http.StatusBadRequest, map[string]any{"errors": errs})
		return
	}
	installID := strings.ToLower(p.InstallID)
	batchID := strings.ToLower(p.BatchID)
	installDir := filepath.Join(s.dir, installID)
	path := filepath.Join(installDir, batchID+".json")

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := os.Stat(path); err == nil {
		// 已存在：幂等返回 200
		slog.Info("遥测批次重复接收", "install", installID, "batch", batchID)
		writeJSON(w, http.StatusOK, map[string]any{"accepted": true, "batchId": p.BatchID})
		return
	}
	if err := os.MkdirAll(installDir, 0o755); err != nil {
		slog.Error("创建安装目录失败", "install", installID, "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"errors": []string{"落盘失败"}})
		return
	}
	if err := writeAtomic(path, body); err != nil {
		slog.Error("遥测批次落盘失败", "install", installID, "batch", batchID, "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"errors": []string{"落盘失败"}})
		return
	}
	slog.Info("遥测批次已接收", "install", installID, "batch", batchID, "bytes", len(body), "tiers", p.Consent.Tiers)
	writeJSON(w, http.StatusAccepted, map[string]any{"accepted": true, "batchId": p.BatchID})
}

// readBody 读取请求体；Content-Encoding: gzip 时解压，解压后与原始 body 都限制 maxBytes。
func (s *server) readBody(r *http.Request) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, s.maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("读取请求体失败: %w", err)
	}
	if int64(len(raw)) > s.maxBytes {
		return nil, fmt.Errorf("请求体超过上限 %d 字节", s.maxBytes)
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Content-Encoding")), "gzip") {
		zr, err := gzip.NewReader(strings.NewReader(string(raw)))
		if err != nil {
			return nil, fmt.Errorf("gzip 解压失败: %w", err)
		}
		defer zr.Close()
		out, err := io.ReadAll(io.LimitReader(zr, s.maxBytes+1))
		if err != nil {
			return nil, fmt.Errorf("gzip 解压失败: %w", err)
		}
		if int64(len(out)) > s.maxBytes {
			return nil, fmt.Errorf("解压后超过上限 %d 字节", s.maxBytes)
		}
		return out, nil
	}
	return raw, nil
}

// writeAtomic 写临时文件后 rename，避免半截文件。
func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	return os.Rename(name, path)
}

// handleDelete 删除某安装的全部数据；installId 必须是 UUID（防路径穿越）。
func (s *server) handleDelete(w http.ResponseWriter, r *http.Request) {
	installID := r.PathValue("installId")
	if _, err := uuid.Parse(installID); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []string{"installId 不是合法 UUID"}})
		return
	}
	installID = strings.ToLower(installID)
	dir := filepath.Join(s.dir, installID)
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"errors": []string{"读取目录失败"}})
		return
	}
	n := 0
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			n++
		}
	}
	if err := os.RemoveAll(dir); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"errors": []string{"删除失败"}})
		return
	}
	slog.Info("已删除安装遥测数据", "install", installID, "deleted", n)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": n})
}

// handleStats 统计批次数、安装数与最近接收时间（不含载荷内容）。
func (s *server) handleStats(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	batches, installs := 0, 0
	var last time.Time
	dirs, err := os.ReadDir(s.dir)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"errors": []string{"读取目录失败"}})
		return
	}
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		files, err := os.ReadDir(filepath.Join(s.dir, d.Name()))
		if err != nil {
			continue
		}
		has := false
		for _, f := range files {
			if f.IsDir() || !strings.HasSuffix(f.Name(), ".json") {
				continue
			}
			has = true
			batches++
			if info, err := f.Info(); err == nil && info.ModTime().After(last) {
				last = info.ModTime()
			}
		}
		if has {
			installs++
		}
	}
	resp := map[string]any{"batches": batches, "installs": installs}
	if !last.IsZero() {
		resp["lastReceivedAt"] = last.UTC().Format(time.RFC3339)
	} else {
		resp["lastReceivedAt"] = ""
	}
	writeJSON(w, http.StatusOK, resp)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
