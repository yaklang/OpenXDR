//go:build integration

package triage

// 只在跨包联测中暴露真实的降级逻辑，不给生产代码增加入口。
var DowngradeHighImpactVerdict = downgradeHighImpactVerdict
