package airuntime

import (
	"cmp"
	"sync"
	"sync/atomic"
	"time"

	solarisagent "github.com/LordCasser/solaris-agent/go/v2"
)

// UsageTotals 五维 Token 聚合统计（对齐 Solaris usage-statistics@1.0.0）。
type UsageTotals struct {
	Input      int64 `json:"input"`
	Output     int64 `json:"output"`
	CacheRead  int64 `json:"cacheRead"`
	CacheWrite int64 `json:"cacheWrite"`
	Reasoning  int64 `json:"reasoning"`
	Calls      int64 `json:"calls"`
}

// Add 累加另一份用量统计。
func (u *UsageTotals) Add(other UsageTotals) {
	u.Input += other.Input
	u.Output += other.Output
	u.CacheRead += other.CacheRead
	u.CacheWrite += other.CacheWrite
	u.Reasoning += other.Reasoning
	u.Calls += other.Calls
}

// CacheHitRate 返回前缀缓存命中率。Solaris 已将各协议的 input 统一归一化为总输入（含 cacheRead / cacheWrite），
// 因此分母取 max(input, cacheRead)，避免跨协议重复计入缓存导致命中率偏低或超 100%。
func (u UsageTotals) CacheHitRate() float64 {
	denom := max(u.Input, u.CacheRead)
	if denom <= 0 || u.CacheRead <= 0 {
		return 0
	}
	return float64(u.CacheRead) / float64(denom)
}

// UsageEvent 单次模型调用终态的五维用量记录，由 WatchEventTypeUsage 投影产生。
type UsageEvent struct {
	// Feature OpenXDR 业务功能标识：command_review / suppress_review / finding_review /
	// closure_review / containment_review / annotate / explain / host_import / triage / chat / task。
	Feature string
	// Purpose Solaris 原生调用用途：turn / compaction / sideband / probe。
	Purpose        string
	Model          string
	CatalogModel   string
	SessionID      string
	ConversationID string
	TurnID         string
	Status         string
	// Calls 本条记录涵盖的模型调用次数：流上单次调用为 1，对账补记按模型聚合为缺口内的调用数。
	Calls      int64
	Input      int64
	Output     int64
	CacheRead  int64
	CacheWrite int64
	Reasoning  int64
}

// UsageSink 用量观察回调（落库或上报指标）。
type UsageSink func(UsageEvent)

// ParseWatchUsageEvent 从 Solaris WatchEvent(type="usage") 解析五维用量事件。
func ParseWatchUsageEvent(ev solarisagent.WatchEvent, feature, sessionID string) (UsageEvent, bool) {
	if strField(ev, "type") != solarisagent.WatchEventTypeUsage {
		return UsageEvent{}, false
	}
	usageMap, ok := ev["usage"].(map[string]any)
	if !ok || len(usageMap) == 0 {
		return UsageEvent{}, false
	}
	catalogModel := strField(ev, "model")
	ue := UsageEvent{
		Feature:        feature,
		Purpose:        cmp.Or(strField(ev, "purpose"), "turn"),
		Model:          DisplayModel(catalogModel),
		CatalogModel:   catalogModel,
		SessionID:      sessionID,
		ConversationID: strField(ev, "conversationId"),
		TurnID:         strField(ev, "turnId"),
		Status:         strField(ev, "status"),
		Calls:          1,
		Input:          int64Field(usageMap, "input"),
		Output:         int64Field(usageMap, "output"),
		CacheRead:      int64Field(usageMap, "cacheRead"),
		CacheWrite:     int64Field(usageMap, "cacheWrite"),
		Reasoning:      int64Field(usageMap, "reasoning"),
	}
	if ue.Input == 0 && ue.Output == 0 && ue.CacheRead == 0 && ue.CacheWrite == 0 && ue.Reasoning == 0 {
		return UsageEvent{}, false
	}
	return ue, true
}

// probeClaimTTL 探针用量归属的保留时长，远长于单次探针请求，过期即清理。
const probeClaimTTL = 30 * time.Minute

// probeUsageClaims 按 (会话, requestRef) 记录探针用量由谁记账。
// 外部 RunSafeProbe 与同一会话上正在跑的 RunTurn 都能看到同一次探针的用量（前者拿返回值，后者从事件流），
// 谁先认领谁记，另一方跳过，保证只记一次；轮次内部的结束自检探针没人抢，照旧由 RunTurn 记。
type probeUsageClaims struct {
	mu     sync.Mutex
	seq    atomic.Uint64
	claims map[string]probeClaim
}

type probeClaim struct {
	owner uint64
	at    time.Time
}

// newOwner 分配一个认领方标识（每次 RunTurn / RunSafeProbe 调用一个）。
func (c *probeUsageClaims) newOwner() uint64 {
	return c.seq.Add(1)
}

// claim 认领一次探针请求的用量；未被认领或已归 owner 时返回 true。requestRef 为空无法去重，按可记处理。
func (c *probeUsageClaims) claim(sessionID, requestRef string, owner uint64) bool {
	if requestRef == "" {
		return true
	}
	key := sessionID + "\x00" + requestRef
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if cur, ok := c.claims[key]; ok {
		return cur.owner == owner
	}
	if c.claims == nil {
		c.claims = map[string]probeClaim{}
	}
	for k, v := range c.claims {
		if now.Sub(v.at) > probeClaimTTL {
			delete(c.claims, k)
		}
	}
	c.claims[key] = probeClaim{owner: owner, at: now}
	return true
}
