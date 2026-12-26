//go:build integration

package triage

// 只在跨包联测中暴露真实的降级逻辑，不给生产代码增加入口。
var DowngradeHighImpactVerdict = downgradeHighImpactVerdict

var (
	TriageOne          = (*Engine).triageOne
	NewTestRuntime     = newTestTriageRuntime
	WriteToolCalls     = writeTriageToolCallsSSE
	WriteText          = writeTextSSE
	TriageSessionID    = triageSessionID
	EnrichmentFinished = func(sid string) bool { _, running := activeEnrichRuns.Load(sid); return !running }
	EnrichmentSession  = enrichmentSessionID
)

type ScriptedCall = sseToolCall
