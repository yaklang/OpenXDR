// avscanner 集中扫描节点适配器：定时从平台拉取 ClamAV / YARA 自定义规则，
// 接收平台或运维侧 POST /scan 请求，调用本机 clamdscan 与 yara 扫描文件，
// 计算 SHA-256 与 TLSH 后把结果作为 AV 事件上报平台 /api/integration/v1/av/events。
// 不保存样本文件，只在节点本地读取被扫描文件；平台凭据只来自环境变量。
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// config 扫描节点全部配置来自环境变量，均有默认值（OPENXDR_TOKEN 必填）。
type config struct {
	openxdrURL           string
	token                string
	listen               string
	key                  string
	rulesDir             string
	cacheDir             string
	clamavDBDir          string
	clamdscan            string
	clamscan             string
	yara                 string
	yaraRulesDir         string
	scanTimeout          time.Duration
	rulesPoll            time.Duration
	yaraUpstreamURLs     []string
	yaraUpstreamInterval time.Duration
	eventIDPrefix        string
	maxConcurrentScans   int
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// envInt 读取正整数环境变量，格式错误或非正数时返回错误（不静默降级）。
func envInt(k string, def int) (int, error) {
	raw := os.Getenv(k)
	if raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%s 必须是正整数，当前 %q", k, raw)
	}
	return n, nil
}

func load() (config, error) {
	c := config{
		openxdrURL:   strings.TrimRight(getenv("OPENXDR_URL", "http://127.0.0.1:8080"), "/"),
		token:        strings.TrimSpace(os.Getenv("OPENXDR_TOKEN")),
		listen:       getenv("AV_LISTEN", ":8095"),
		key:          os.Getenv("AV_KEY"),
		rulesDir:     getenv("AV_RULES_DIR", "/var/lib/openxdr/av-platform"),
		cacheDir:     getenv("AV_CACHE_DIR", "/var/lib/openxdr/av-cache"),
		clamavDBDir:  strings.TrimSpace(os.Getenv("CLAMAV_DB_DIR")),
		clamdscan:    getenv("CLAMDSCAN", "clamdscan"),
		clamscan:     getenv("CLAMSCAN", "clamscan"),
		yara:         getenv("YARA", "yara"),
		yaraRulesDir: getenv("YARA_RULES_DIR", "/var/lib/openxdr/yara/rules"),
	}
	if c.token == "" {
		return c, errors.New("OPENXDR_TOKEN 必填（控制台签发的 oxi_ Token，需 av:write scope）")
	}
	if c.clamavDBDir == "" {
		c.clamavDBDir = filepath.Join(c.rulesDir, "clamav")
	}
	u, err := url.Parse(c.openxdrURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return c, fmt.Errorf("OPENXDR_URL 必须是 http(s) 地址，当前 %q", c.openxdrURL)
	}
	if c.key != "" && len(c.key) < 16 {
		return c, errors.New("AV_KEY 至少 16 个字符")
	}
	scanSec, err := envInt("SCAN_TIMEOUT_SECONDS", 60)
	if err != nil {
		return c, err
	}
	pollSec, err := envInt("RULES_POLL_SECONDS", 60)
	if err != nil {
		return c, err
	}
	upSec, err := envInt("YARA_UPSTREAM_INTERVAL_SECONDS", 21600)
	if err != nil {
		return c, err
	}
	conc, err := envInt("AV_MAX_CONCURRENT_SCANS", 2)
	if err != nil {
		return c, err
	}
	c.maxConcurrentScans = conc
	c.scanTimeout = time.Duration(scanSec) * time.Second
	c.rulesPoll = time.Duration(pollSec) * time.Second
	c.yaraUpstreamInterval = time.Duration(upSec) * time.Second

	for _, raw := range strings.Split(os.Getenv("YARA_UPSTREAM_URLS"), ",") {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		pu, err := url.Parse(s)
		if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" {
			return c, fmt.Errorf("YARA_UPSTREAM_URLS 含非法地址 %q", s)
		}
		c.yaraUpstreamURLs = append(c.yaraUpstreamURLs, s)
	}

	prefix := strings.TrimSpace(os.Getenv("AV_EVENT_ID_PREFIX"))
	if prefix == "" {
		host, err := os.Hostname()
		if err != nil || strings.TrimSpace(host) == "" {
			host = "avscanner"
		}
		prefix = host
	}
	// eventId 由前缀、哈希与路径拼接，前缀去掉控制字符与冒号分隔符，避免歧义
	prefix = strings.Map(func(r rune) rune {
		switch r {
		case '\x00', '\n', '\r', ':':
			return '-'
		}
		return r
	}, prefix)
	c.eventIDPrefix = prefix
	return c, nil
}

func main() {
	c, err := load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "avscanner 配置错误:", err)
		os.Exit(1)
	}
	a, err := newApp(c)
	if err != nil {
		fmt.Fprintln(os.Stderr, "avscanner 初始化失败:", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go a.platformLoop(ctx)
	go a.upstreamLoop(ctx)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", a.healthzHandler)
	mux.HandleFunc("POST /scan", a.scanHandler)
	srv := &http.Server{Addr: c.listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	slog.Info("avscanner 启动", "addr", c.listen, "platform", c.openxdrURL,
		"rules_dir", c.rulesDir, "yara_rules_dir", c.yaraRulesDir, "scan_key", c.key != "")
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("avscanner 退出", "err", err)
		os.Exit(1)
	}
	slog.Info("avscanner 已停止")
}

// writeJSON 输出 JSON 响应并设置状态码。
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeError 输出统一的 {"error":"..."} 错误响应。
func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// healthzHandler 返回规则同步与上游拉取状态；进程存活即 200。
func (a *app) healthzHandler(w http.ResponseWriter, _ *http.Request) {
	a.mu.Lock()
	resp := healthResponse{
		OK:         true,
		Clamav:     a.clamavState,
		Yara:       a.yaraState,
		LastSyncAt: a.lastSyncAt,
		SyncError:  a.syncError,
		Upstream: upstreamHealth{
			Sources:    append([]upstreamSourceState(nil), a.upstream...),
			LastSyncAt: a.upstreamLastSyncAt,
		},
	}
	a.mu.Unlock()
	if resp.Upstream.Sources == nil {
		resp.Upstream.Sources = []upstreamSourceState{}
	}
	writeJSON(w, http.StatusOK, resp)
}
