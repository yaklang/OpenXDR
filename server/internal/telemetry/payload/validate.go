package payload

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Validate 校验载荷结构、枚举、封顶与整包残留；返回错误列表，空表示通过。
// 接收端与发送端共用：发送端在序列化前校验，接收端在落盘前校验。
func Validate(p *Payload, salt []byte) []string {
	if p == nil {
		return []string{"payload 为空"}
	}
	var errs []string
	add := func(format string, args ...any) { errs = append(errs, fmt.Sprintf(format, args...)) }

	if p.SchemaVersion != SchemaVersion {
		add("schemaVersion 应为 %d，得到 %d", SchemaVersion, p.SchemaVersion)
	}
	if !isUUID(p.BatchID) {
		add("batchId 不是合法 UUID")
	}
	if !isUUID(p.InstallID) {
		add("installId 不是合法 UUID")
	}
	if p.SentAt.IsZero() {
		add("sentAt 为空")
	}
	if !isDate(p.Window.From) || !isDate(p.Window.To) {
		add("window.from/to 须为 YYYY-MM-DD")
	} else if p.Window.From > p.Window.To {
		add("window.from 晚于 window.to")
	}
	if p.Server.Version == "" {
		add("server.version 为空")
	}
	if p.Server.Build != "release" && p.Server.Build != "dev" {
		add("server.build 只能是 release 或 dev")
	}
	if p.Server.Deployment.Mode != "standalone" && p.Server.Deployment.Mode != "cluster" {
		add("server.deployment.mode 只能是 standalone 或 cluster")
	}
	if p.Consent.Version < 1 {
		add("consent.version 须 ≥1")
	}
	if p.Consent.GrantedByRole != "admin" {
		add("consent.grantedByRole 须为 admin")
	}
	if _, err := time.Parse(time.RFC3339, p.Consent.GrantedAt); err != nil {
		add("consent.grantedAt 不是 RFC3339")
	}
	if p.Pseudonym.SaltVersion < 1 {
		add("pseudonym.saltVersion 须 ≥1")
	}

	// 层集合：必须 ⊆ 七层、无重复、与 tiers 内容一致
	seen := map[string]bool{}
	for _, t := range p.Consent.Tiers {
		if !validTier(t) {
			add("未知层 %q", t)
		}
		if seen[t] {
			add("层 %q 重复", t)
		}
		seen[t] = true
	}
	if len(seen) == 0 {
		add("consent.tiers 为空")
	}
	if p.Tiers.Profile != nil && !seen[TierProfile] {
		add("tiers.profile 出现但未在 consent.tiers 中")
	}
	if p.Tiers.Detection != nil && !seen[TierDetection] {
		add("tiers.detection 出现但未在 consent.tiers 中")
	}
	if p.Tiers.Response != nil && !seen[TierResponse] {
		add("tiers.response 出现但未在 consent.tiers 中")
	}
	if p.Tiers.Collection != nil && !seen[TierCollection] {
		add("tiers.collection 出现但未在 consent.tiers 中")
	}
	if len(p.Tiers.AIUsage) > 0 && !seen[TierAIUsage] {
		add("tiers.ai_usage 出现但未在 consent.tiers 中")
	}
	if p.Tiers.StructuredSamples != nil && !seen[TierStructuredSamples] {
		add("tiers.structured_samples 出现但未在 consent.tiers 中")
	}
	if p.Tiers.TextSamples != nil && !seen[TierTextSamples] {
		add("tiers.text_samples 出现但未在 consent.tiers 中")
	}

	// 样本封顶：按分组键统计，每组 ≤ SampleCap；数组总数 ≤ 上限
	if s := p.Tiers.StructuredSamples; s != nil {
		checkCap(add, "alertFeatures", groupCount(s.AlertFeatures, func(a AlertFeature) string { return a.RuleID }), SampleCap)
		checkCap(add, "verdictSamples", groupCount(s.VerdictSamples, func(a VerdictSample) string { return a.Model }), SampleCap)
		checkCap(add, "commandSamples", groupCount(s.CommandSamples, func(a CommandSample) string { return a.Kind }), SampleCap)
		if len(s.AlertFeatures) > SampleTotalCap {
			add("alertFeatures 总数 %d 超过 %d", len(s.AlertFeatures), SampleTotalCap)
		}
		if len(s.VerdictSamples) > SampleTotalCap {
			add("verdictSamples 总数 %d 超过 %d", len(s.VerdictSamples), SampleTotalCap)
		}
		if len(s.CommandSamples) > SampleTotalCap {
			add("commandSamples 总数 %d 超过 %d", len(s.CommandSamples), SampleTotalCap)
		}
	}
	if t := p.Tiers.TextSamples; t != nil {
		checkCap(add, "alertText", groupCount(t.AlertText, func(a AlertText) string { return a.RuleID }), SampleCap)
		checkCap(add, "verdictText", groupCount(t.VerdictText, func(a VerdictText) string { return a.Model }), SampleCap)
		checkCap(add, "commandText", groupCount(t.CommandText, func(a CommandText) string { return a.Kind }), SampleCap)
		checkCap(add, "eventRaw", groupCount(t.EventRaw, func(a EventRaw) string { return itoa(a.ClassUID) }), SampleCap)
		checkCap(add, "findingText", groupCount(t.FindingText, func(a FindingText) string { return a.Status }), SampleCap)
		checkCap(add, "suppressionText", groupCount(t.SuppressionText, func(a SuppressionText) string { return a.RuleID }), SampleCap)
		checkCap(add, "questionText", groupCount(t.QuestionText, func(a QuestionText) string { return a.Kind }), SampleCap)
		for name, n := range map[string]int{
			"alertText": len(t.AlertText), "verdictText": len(t.VerdictText), "commandText": len(t.CommandText),
			"eventRaw": len(t.EventRaw), "findingText": len(t.FindingText), "suppressionText": len(t.SuppressionText),
			"questionText": len(t.QuestionText),
		} {
			if n > TextTotalCap {
				add("%s 总数 %d 超过 %d", name, n, TextTotalCap)
			}
		}
	}

	// 整包残留检查：不含盐、证书
	raw, err := json.Marshal(p)
	if err == nil {
		body := string(raw)
		if strings.Contains(body, "BEGIN CERTIFICATE") {
			add("载荷含证书块")
		}
		if len(salt) > 0 {
			if strings.Contains(body, base64.StdEncoding.EncodeToString(salt)) || strings.Contains(body, hex.EncodeToString(salt)) {
				add("载荷含安装盐")
			}
		}
	}
	return errs
}

func validTier(t string) bool {
	for _, d := range Tiers {
		if d.Key == t {
			return true
		}
	}
	return false
}

func checkCap(add func(string, ...any), name string, counts map[string]int, cap int) {
	for k, n := range counts {
		if n > cap {
			add("%s 分组 %q 有 %d 条，超过封顶 %d", name, k, n, cap)
		}
	}
}

func groupCount[T any](items []T, key func(T) string) map[string]int {
	out := map[string]int{}
	for _, it := range items {
		out[key(it)]++
	}
	return out
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
	}
	return true
}

func isDate(s string) bool {
	if len(s) != 10 {
		return false
	}
	_, err := time.Parse("2006-01-02", s)
	return err == nil
}
