package payload

import (
	"net/netip"
	"regexp"
	"strings"
)

// 自检：对清洗后的字符串扫描残留敏感模式。命中任意一条即应丢弃该条样本（整条丢弃，不带病上传）。
// 模式与 ScrubText 的替换结果相容：令牌形如 <kind#hex>、***、[REDACTED] 不命中。

var (
	ssPrivateKey = regexp.MustCompile(`BEGIN [A-Z0-9 ]*PRIVATE KEY`)
	ssTokenPref  = regexp.MustCompile(`\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{8,}|glpat-[A-Za-z0-9_-]{8,}|xox[abprs]-[A-Za-z0-9_-]{8,}|oxe_[A-Za-z0-9_-]{8,}|sk-(?:ant-)?[A-Za-z0-9_-]{8,}|eyJ[A-Za-z0-9_-]{6,}\.)`)
	ssIPv4       = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	ssIPv6       = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{0,4}:){2,8}[0-9a-f]{0,4}\b`)
	ssEmail      = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?)+\b`)
	ssHomePath   = regexp.MustCompile(`(?:/home/[^/\s]+|/Users/[^/\s]+|[A-Za-z]:\\Users\\[^\\\s]+)`)
	ssKVSecret   = regexp.MustCompile(`(?i)(?:password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key|authorization|cookie|private[_-]?key)\s*[:=]\s*["']?\S+`)
	ssUserAtHost = regexp.MustCompile(`\b[A-Za-z0-9_.\-]+@[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?)*\b`)
	ssFQDN       = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|cn|ru|xyz|top|info|dev|local|internal|lan|corp|cloud|app|co|uk|de|jp|fr|us|edu|gov|mil|arpa|biz|me|tv|cc|site|online|store|tech|ai|sh|intra|intranet|localdomain|home|svc|test|lab|private|priv|int|office|example|invalid|xn--[a-z0-9]+)\b`)
	ssSID        = regexp.MustCompile(`\bS-1-\d+(?:-\d+)+\b`)
	ssUUID       = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	ssMAC        = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b`)
	ssCrypt      = regexp.MustCompile(`\$(?:1|2[abxy]|5|6|7|y|gy)\$[^\s:]{8,}`)
	ssUNC        = regexp.MustCompile(`(?:^|[\s"'=(,\[])(?:\\\\){1,2}[^\s\\"'<>|#]+\\`)
)

// hasResidualLooseSecret 没有分隔符的口令值仍是明文。
func hasResidualLooseSecret(s string) bool {
	for _, sub := range looseSecretRE.FindAllStringSubmatch(s, -1) {
		if looseSecretValue(sub[1], sub[2]) {
			return true
		}
	}
	return false
}

// SelfScan 扫描一条已清洗文本，返回命中的模式名列表；空列表表示通过。
// 返回值用于计数与调试（只记模式名，不记文本）。
func SelfScan(s string) []string {
	if s == "" {
		return nil
	}
	var hits []string
	if ssPrivateKey.MatchString(s) {
		hits = append(hits, "private_key")
	}
	if ssTokenPref.MatchString(s) {
		hits = append(hits, "token_prefix")
	}
	if ssCrypt.MatchString(s) {
		hits = append(hits, "crypt_hash")
	}
	if hasPlainIPv4(s) {
		hits = append(hits, "ipv4")
	}
	if hasPlainIPv6(s) {
		hits = append(hits, "ipv6")
	}
	if ssEmail.MatchString(s) {
		hits = append(hits, "email")
	}
	if ssHomePath.MatchString(s) {
		hits = append(hits, "home_path")
	}
	if hasResidualKVSecret(s) {
		hits = append(hits, "kv_secret")
	}
	if hasResidualLooseSecret(s) {
		hits = append(hits, "loose_secret")
	}
	if idCardRE.MatchString(s) {
		hits = append(hits, "idcard")
	}
	if phoneRE.MatchString(s) {
		hits = append(hits, "phone")
	}
	if ssUNC.MatchString(s) {
		hits = append(hits, "unc_path")
	}
	if ssUserAtHost.MatchString(s) {
		hits = append(hits, "user_at_host")
	}
	if ssFQDN.MatchString(s) {
		hits = append(hits, "fqdn")
	}
	if ssSID.MatchString(s) {
		hits = append(hits, "sid")
	}
	if ssUUID.MatchString(s) {
		hits = append(hits, "uuid")
	}
	if ssMAC.MatchString(s) {
		hits = append(hits, "mac")
	}
	return hits
}

// hasPlainIPv4 检查是否存在未令牌化的合法 IPv4；跳过 v 前缀与后随点的版本号写法。
func hasPlainIPv4(s string) bool {
	locs := ssIPv4.FindAllStringIndex(s, -1)
	for _, loc := range locs {
		if isVersionIPv4(s, loc[0], loc[1]) {
			continue
		}
		if loc[1] < len(s) && s[loc[1]] == '.' {
			continue
		}
		if _, err := netip.ParseAddr(s[loc[0]:loc[1]]); err == nil {
			return true
		}
	}
	return false
}

// hasPlainIPv6 检查未令牌化的合法 IPv6。
func hasPlainIPv6(s string) bool {
	for _, m := range ssIPv6.FindAllString(s, -1) {
		if addr, err := netip.ParseAddr(m); err == nil && addr.Is6() {
			return true
		}
	}
	return false
}

// hasResidualKVSecret 键值敏感项的值仍是明文（不是 ***、[REDACTED]、<...> 或占位）。
func hasResidualKVSecret(s string) bool {
	for _, m := range ssKVSecret.FindAllString(s, -1) {
		i := strings.IndexAny(m, ":=")
		if i < 0 || i+1 >= len(m) {
			continue
		}
		v := strings.TrimSpace(m[i+1:])
		v = strings.Trim(v, `"'`)
		switch {
		case v == "" || v == "***" || v == "[REDACTED]":
			continue
		case strings.HasPrefix(v, "<") && strings.HasSuffix(v, ">"):
			continue
		default:
			return true
		}
	}
	return false
}
