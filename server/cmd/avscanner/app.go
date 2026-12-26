package main

import (
	"cmp"
	"context"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// engineState 单个扫描引擎的规则同步状态，供 /healthz 展示。
type engineState struct {
	Version   int        `json:"version"`
	SHA256    string     `json:"sha256"`
	UpdatedAt *time.Time `json:"updatedAt"`
	Error     string     `json:"error"`
}

// upstreamSourceState 单个 YARA 上游规则源的拉取状态。
type upstreamSourceState struct {
	URL       string     `json:"url"`
	Name      string     `json:"name"`
	SHA256    string     `json:"sha256"`
	UpdatedAt *time.Time `json:"updatedAt"`
	Error     string     `json:"error"`
}

type upstreamHealth struct {
	Sources    []upstreamSourceState `json:"sources"`
	LastSyncAt *time.Time            `json:"lastSyncAt"`
}

type healthResponse struct {
	OK         bool           `json:"ok"`
	Clamav     engineState    `json:"clamav"`
	Yara       engineState    `json:"yara"`
	LastSyncAt *time.Time     `json:"lastSyncAt"`
	SyncError  string         `json:"syncError,omitempty"`
	Upstream   upstreamHealth `json:"upstream"`
}

// appliedRule 记录已成功落盘的平台规则，用于比较版本/摘要、判断是否需要重写。
type appliedRule struct {
	version int
	sha256  string
	file    string
}

// app 扫描节点运行时状态。文件操作与规则同步串行在 platformLoop 内，扫描并发执行。
type app struct {
	cfg config

	// 平台 API 客户端：规则拉取与事件上报
	client *http.Client
	// 上游规则拉取客户端（允许稍长的读取时间）
	upstreamClient *http.Client

	mu                 sync.Mutex
	clamavState        engineState
	yaraState          engineState
	lastSyncAt         *time.Time
	syncError          string
	upstream           []upstreamSourceState
	upstreamLastSyncAt *time.Time

	// 以下仅由 platformLoop 访问
	applied map[string]appliedRule
	// clamd 还没加载到目录里的最新规则，重载成功前每轮重试
	clamavReload bool
	// 上游 ETag 仅由 upstreamLoop 访问
	upstreamETags map[string]string

	// scanSem 限制同时进行的 /scan，避免并发大文件哈希与外部扫描器拖垮节点
	scanSem chan struct{}
}

func newApp(c config) (*app, error) {
	for _, dir := range []string{
		c.clamavDBDir,
		filepath.Join(c.rulesDir, "yara"),
		c.cacheDir,
		c.yaraRulesDir,
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}
	conc := c.maxConcurrentScans
	if conc <= 0 {
		conc = 2
	}
	a := &app{
		cfg:            c,
		client:         &http.Client{Timeout: 15 * time.Second},
		upstreamClient: &http.Client{Timeout: 30 * time.Second},
		applied:        map[string]appliedRule{},
		upstreamETags:  map[string]string{},
		scanSem:        make(chan struct{}, conc),
	}
	a.upstream = make([]upstreamSourceState, len(c.yaraUpstreamURLs))
	for i, u := range c.yaraUpstreamURLs {
		a.upstream[i] = upstreamSourceState{URL: u, Name: upstreamName(u)}
	}
	return a, nil
}

// platformLoop 按 RULES_POLL_SECONDS 轮询平台规则；启动即同步一次。
func (a *app) platformLoop(ctx context.Context) {
	a.syncPlatform(ctx)
	t := time.NewTicker(a.cfg.rulesPoll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.syncPlatform(ctx)
		}
	}
}

// rulesPending 平台规则还没全部生效的原因，空串表示都已生效：没同步过、有规则没通过校验或没写进去、
// clamd 没重载成功。这时扫不出这些规则能认出的文件，不能说干净。
func (a *app) rulesPending() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.lastSyncAt == nil {
		return "平台规则尚未同步成功"
	}
	if err := cmp.Or(a.clamavState.Error, a.yaraState.Error); err != "" {
		return "平台规则没有全部生效（" + truncate(err, 300) + "）"
	}
	return ""
}

// upstreamLoop 按 YARA_UPSTREAM_INTERVAL_SECONDS 拉取上游 YARA 规则；未配置时直接返回。
func (a *app) upstreamLoop(ctx context.Context) {
	if len(a.cfg.yaraUpstreamURLs) == 0 {
		return
	}
	a.syncUpstream(ctx)
	t := time.NewTicker(a.cfg.yaraUpstreamInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.syncUpstream(ctx)
		}
	}
}

// syncPlatform 拉取平台规则并下发到本地目录；错误只记录不退出，下一轮重试。
func (a *app) syncPlatform(ctx context.Context) {
	rules, err := a.fetchPlatformRules(ctx)
	if err != nil {
		slog.Warn("拉取平台 AV 规则失败", "err", err)
		a.mu.Lock()
		a.syncError = "拉取平台规则失败: " + err.Error()
		a.mu.Unlock()
		return
	}
	now := time.Now().UTC()
	a.applyPlatformRules(ctx, rules, now)
	a.mu.Lock()
	a.lastSyncAt = &now
	a.syncError = ""
	a.mu.Unlock()
	slog.Info("平台 AV 规则同步完成", "rules", len(rules), "at", now.Format(time.RFC3339))
}
