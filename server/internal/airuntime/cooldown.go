package airuntime

import (
	"cmp"
	"fmt"
	"slices"
	"sync"
	"time"
)

const (
	minRateLimitCooldown = 5 * time.Second
	defRateLimitCooldown = 30 * time.Second
	maxRateLimitCooldown = 5 * time.Minute
	upstreamCooldown     = 60 * time.Second
	quotaAuthCooldown    = 5 * time.Minute
)

// FailureKind 表示一次 Solaris turn_failed 事件在宿主路由层的分类。
type FailureKind string

const (
	// FailureNonFailover 业务校验、主动取消、配额步数耗尽等非上游故障，不应切换模型。
	FailureNonFailover FailureKind = "non_failover"
	// FailureRateLimit 上游 429 限流，应触发短冷却并切换备用模型。
	FailureRateLimit FailureKind = "rate_limit"
	// FailureQuotaOrAuth 上游 401/402/403 鉴权或余额耗尽，应触发较长冷却并切换备用模型。
	FailureQuotaOrAuth FailureKind = "quota_or_auth"
	// FailureUpstream 上游 5xx、网络传输、连接/流空闲超时、无效流或模型端点 404，应冷却并切换备用模型。
	FailureUpstream FailureKind = "upstream"
)

// FailureInfo 从 Solaris WatchEventTypeTurnFailed 中提取的脱敏结构化诊断与回退决策。
type FailureInfo struct {
	Code            string
	Status          int
	Source          string
	RetryAfterMS    int64
	UpstreamMessage string
	Kind            FailureKind
	Cooldown        time.Duration
}

// FailoverEligible 报告该错误是否适合切换到下一个候选模型。
func (f FailureInfo) FailoverEligible() bool {
	return f.Kind != "" && f.Kind != FailureNonFailover
}

// Error 返回简洁可读的中文错误摘要（不附带任何密钥）。
func (f FailureInfo) Error() string {
	if f.Status > 0 {
		if f.UpstreamMessage != "" {
			return fmt.Sprintf("模型调用失败（%s，HTTP %d：%s）", f.Code, f.Status, f.UpstreamMessage)
		}
		return fmt.Sprintf("模型调用失败（%s，HTTP %d）", f.Code, f.Status)
	}
	if f.UpstreamMessage != "" {
		return fmt.Sprintf("模型调用失败（%s：%s）", f.Code, f.UpstreamMessage)
	}
	return fmt.Sprintf("模型调用失败（%s）", cmp.Or(f.Code, "unknown"))
}

// ClassifyTurnFailure 基于 Solaris v1.1.0+ 的 turn_failed 结构化错误码与 details.status 决定是否回退及冷却时长。
func ClassifyTurnFailure(code string, details map[string]any) FailureInfo {
	// Solaris PublicDiagnostics 的结构：status / retryAfterMs 在顶层，transport 错误的来源与状态码在 transport 下，
	// 上游原文在 upstream.message（SDK 不脱敏，这里先脱敏再进错误摘要）。
	transport, _ := details["transport"].(map[string]any)
	upstream, _ := details["upstream"].(map[string]any)
	info := FailureInfo{
		Code:            code,
		Status:          cmp.Or(intField(details, "status"), intField(transport, "status")),
		Source:          strField(transport, "source"),
		RetryAfterMS:    int64Field(details, "retryAfterMs"),
		UpstreamMessage: RedactSecretText(strField(upstream, "message")),
		Kind:            FailureNonFailover,
	}

	// 优先识别上游显式配额/余额耗尽（常见于 HTTP 429 携带 insufficient_quota），
	// 直接走较长冷却并切备用服务商，避免 30s 后反复打回欠费端点。
	if IsQuotaExhaustedToken(code, strField(upstream, "code"), strField(upstream, "type")) {
		info.Kind = FailureQuotaOrAuth
		info.Cooldown = quotaAuthCooldown
		return info
	}

	// 优先检查 HTTP 状态码（v1.1.0 有界结构化诊断）
	switch {
	case info.Status == 429:
		info.Kind = FailureRateLimit
		info.Cooldown = clampRetryAfter(info.RetryAfterMS, defRateLimitCooldown)
		return info
	case info.Status == 401 || info.Status == 402 || info.Status == 403:
		info.Kind = FailureQuotaOrAuth
		info.Cooldown = quotaAuthCooldown
		return info
	case info.Status == 404 || info.Status >= 500:
		info.Kind = FailureUpstream
		info.Cooldown = clampRetryAfter(info.RetryAfterMS, upstreamCooldown)
		return info
	}

	// 其次按 Solaris 冻结的 ModelError / ServiceError 错误码归类
	switch code {
	case "rate-limit":
		info.Kind = FailureRateLimit
		info.Cooldown = clampRetryAfter(info.RetryAfterMS, defRateLimitCooldown)
	case "model-auth", "invalid-credential":
		info.Kind = FailureQuotaOrAuth
		info.Cooldown = quotaAuthCooldown
	case "transport", "timeout", "stream-idle-timeout", "invalid-stream", "overloaded", "model-unavailable", "model-error":
		info.Kind = FailureUpstream
		info.Cooldown = clampRetryAfter(info.RetryAfterMS, upstreamCooldown)
	case "invalid-request":
		// 400 invalid-request 仅在明确来自上游 HTTP 状态异常（如某家不兼容参数/余额 400）且非本地契约错时才允许回退；
		// 其余按非回退处理，防止坏输入被无意义地反复重发。
		if info.Status == 400 && upstream != nil {
			info.Kind = FailureUpstream
			info.Cooldown = upstreamCooldown
		}
	}
	return info
}

func clampRetryAfter(ms int64, fallback time.Duration) time.Duration {
	if ms <= 0 {
		return fallback
	}
	d := time.Duration(ms) * time.Millisecond
	return min(max(d, minRateLimitCooldown), maxRateLimitCooldown)
}

// CooldownTracker 维护宿主层的模型冷却表，避免故障模型在冷却窗口内被反复命中。
// 若所有候选均在冷却期，仍按到期最早顺序保留尝试机会，绝不静默放弃。
type CooldownTracker struct {
	mu    sync.Mutex
	now   func() time.Time
	until map[string]time.Time
}

// NewCooldownTracker 创建冷却跟踪器；now 为空时使用 time.Now。
func NewCooldownTracker(now func() time.Time) *CooldownTracker {
	if now == nil {
		now = time.Now
	}
	return &CooldownTracker{
		now:   now,
		until: make(map[string]time.Time),
	}
}

// RecordFailure 记录模型失败并设置冷却截止时刻（若已有更长冷却则保留更长值）。
func (c *CooldownTracker) RecordFailure(modelKey string, d time.Duration) {
	if c == nil || modelKey == "" || d <= 0 {
		return
	}
	deadline := c.now().Add(d)
	c.mu.Lock()
	defer c.mu.Unlock()
	if cur, ok := c.until[modelKey]; !ok || deadline.After(cur) {
		c.until[modelKey] = deadline
	}
}

// RecordSuccess 成功后立即解除该模型的冷却状态。
func (c *CooldownTracker) RecordSuccess(modelKey string) {
	if c == nil || modelKey == "" {
		return
	}
	c.mu.Lock()
	delete(c.until, modelKey)
	c.mu.Unlock()
}

// IsCooling 判断模型当前是否处于冷却窗口内。
func (c *CooldownTracker) IsCooling(modelKey string) bool {
	if c == nil || modelKey == "" {
		return false
	}
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	deadline, ok := c.until[modelKey]
	if !ok {
		return false
	}
	if !deadline.After(now) {
		delete(c.until, modelKey)
		return false
	}
	return true
}

// OrderCandidates 将候选模型按「健康优先（保持配置顺序）→ 冷却中（按最早到期优先）」重排。
func (c *CooldownTracker) OrderCandidates(candidates []string) []string {
	if len(candidates) <= 1 || c == nil {
		return slices.Clone(candidates)
	}
	now := c.now()
	c.mu.Lock()
	healthy := make([]string, 0, len(candidates))
	type cooled struct {
		key      string
		deadline time.Time
		idx      int
	}
	var cooling []cooled
	for i, key := range candidates {
		deadline, ok := c.until[key]
		if ok && deadline.After(now) {
			cooling = append(cooling, cooled{key: key, deadline: deadline, idx: i})
			continue
		}
		if ok {
			delete(c.until, key)
		}
		healthy = append(healthy, key)
	}
	c.mu.Unlock()

	slices.SortFunc(cooling, func(a, b cooled) int {
		if d := a.deadline.Compare(b.deadline); d != 0 {
			return d
		}
		return cmp.Compare(a.idx, b.idx)
	})
	for _, item := range cooling {
		healthy = append(healthy, item.key)
	}
	return healthy
}

func strField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	s, _ := m[key].(string)
	return s
}

func intField(m map[string]any, key string) int {
	return int(int64Field(m, key))
}

func int64Field(m map[string]any, key string) int64 {
	if m == nil {
		return 0
	}
	switch v := m[key].(type) {
	case int:
		return int64(v)
	case int64:
		return v
	case uint64:
		return int64(v)
	case float64:
		return int64(v)
	default:
		return 0
	}
}
