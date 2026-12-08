package airuntime

import (
	"cmp"

	solarisagent "github.com/LordCasser/solaris-agent/go"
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
	Input          int64
	Output         int64
	CacheRead      int64
	CacheWrite     int64
	Reasoning      int64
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
