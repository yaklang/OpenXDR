package connector

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// 比任何被替换的片段都短，脱敏后的路径不会超过长度上限；重复脱敏结果不变
const redactedSegment = "***"

var longToken = regexp.MustCompile(`[A-Za-z0-9_-]{20,}`)

var secretPathPrefixes = map[string]bool{
	"reset":          true,
	"reset-password": true,
	"verify":         true,
	"activate":       true,
	"token":          true,
	"secret":         true,
	"magic":          true,
	"invite":         true,
	"share":          true,
	"hook":           true,
	"webhook":        true,
	"webhooks":       true,
}

// HTTPRequests 提取事件里去重后的请求方法与脱敏后的去参路径（如 "GET /.env" 或 "/.env"）；
// 审批、研判与地址详情页共用这一个出口。原文不可信，解析不了或路径不合格的忽略。
func HTTPRequests(raw json.RawMessage) []string {
	var ev struct {
		Evidences []struct {
			HTTP struct {
				Method string `json:"http_method"`
				URL    struct {
					Path string `json:"path"`
				} `json:"url"`
			} `json:"http_request"`
		} `json:"evidences"`
	}
	if json.Unmarshal(raw, &ev) != nil {
		return nil
	}
	var out []string
	for _, item := range ev.Evidences {
		p := item.HTTP.URL.Path
		if !validURLPath(p) {
			continue
		}
		p = sanitizeURLPath(p)
		s := p
		if validHTTPMethod(item.HTTP.Method) {
			s = strings.ToUpper(item.HTTP.Method) + " " + p
		}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// sanitizeURLPath 剥离矩阵参数并遮掉路径里像令牌的片段，保留攻击特征与纯数字 ID；不在敏感词后面的 UUID 也保留。
func sanitizeURLPath(p string) string {
	parts := strings.Split(p, "/")
	out := parts[:1:1]
	afterSecret := false
	for _, seg := range parts[1:] {
		// 「..;」这种空参数是绕过写法，原样留下
		if name, param, ok := strings.Cut(seg, ";"); ok && param != "" {
			if name == "" {
				continue
			}
			seg = name
		}
		switch {
		case isDigits(seg):
		case isJWT(seg), afterSecret && len(seg) >= 8 && !isLowerWord(seg):
			seg = redactedSegment
		case !isUUID(seg):
			seg = longToken.ReplaceAllStringFunc(seg, func(t string) string {
				if looksRandom(t) {
					return redactedSegment
				}
				return t
			})
		}
		out = append(out, seg)
		afterSecret = afterSecret || secretPathPrefixes[strings.ToLower(seg)]
	}
	if len(out) == 1 {
		out = append(out, "")
	}
	return strings.Join(out, "/")
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isHexByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := range 36 {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !isHexByte(c) {
			return false
		}
	}
	return true
}

// isJWT 头部是 base64url 的 JSON 对象，固定以 eyJ 开头
func isJWT(s string) bool {
	return strings.HasPrefix(s, "eyJ") && strings.Count(s, ".") >= 2
}

// isLowerWord 小写单词或 wp-login.php 这样的文件名
func isLowerWord(s string) bool {
	if s == "" {
		return false
	}
	letters := 0
	for i := range len(s) {
		c := s[i]
		if c >= 'a' && c <= 'z' {
			letters++
			continue
		}
		if c == '-' || c == '_' || c == '.' {
			continue
		}
		return false
	}
	return letters > 0
}

func looksRandom(s string) bool {
	// 带明显单词分隔（如多个纯字母词由 - 或 _ 拼接）的不当随机串
	if strings.ContainsAny(s, "-_") {
		words, total := 0, 0
		for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == '-' || r == '_' }) {
			total++
			if len(part) >= 3 && isAlphaOnly(part) {
				words++
			}
		}
		if words >= 2 && words*2 >= total {
			return false
		}
	}
	var digits, lower, upper, hexChars, transitions int
	prevKind := -1
	for i := range len(s) {
		c := s[i]
		if isHexByte(c) {
			hexChars++
		}
		kind := 0
		switch {
		case c >= '0' && c <= '9':
			digits++
			kind = 1
		case c >= 'a' && c <= 'z':
			lower++
			kind = 2
		case c >= 'A' && c <= 'Z':
			upper++
			kind = 3
		}
		if prevKind != -1 && kind != prevKind && kind != 0 && prevKind != 0 {
			transitions++
		}
		prevKind = kind
	}
	// 长十六进制（≥20 位，既有数字又有十六进制字母）
	if hexChars == len(s) && digits > 0 && (lower > 0 || upper > 0) {
		return true
	}
	// 字母数字混合随机串：含数字且（同时含大小写，或字母数字频繁交错）
	if digits > 0 && (lower > 0 || upper > 0) {
		if lower > 0 && upper > 0 {
			return true
		}
		if transitions >= 4 {
			return true
		}
	}
	return false
}

func isAlphaOnly(s string) bool {
	for i := range len(s) {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return s != ""
}

// AnalyticName 告警事件里的规则名（finding_info.analytic.name）；取不到或为空返回空。
func AnalyticName(raw json.RawMessage) string {
	var ev struct {
		Finding struct {
			Analytic struct {
				Name string `json:"name"`
			} `json:"analytic"`
		} `json:"finding_info"`
	}
	if json.Unmarshal(raw, &ev) != nil {
		return ""
	}
	return strings.TrimSpace(ev.Finding.Analytic.Name)
}

// HitCount 告警事件里外部产品报告的命中次数（顶层 count）；无或非正返回 0。
func HitCount(raw json.RawMessage) int {
	var ev struct {
		Count int `json:"count"`
	}
	if json.Unmarshal(raw, &ev) != nil || ev.Count <= 0 {
		return 0
	}
	return ev.Count
}

func validHTTPMethod(s string) bool {
	if len(s) == 0 || len(s) > 16 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		letter := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
		if i == 0 && !letter {
			return false
		}
		if !letter && c != '-' {
			return false
		}
	}
	return true
}

func validURLPath(s string) bool {
	if len(s) == 0 || len(s) > 512 || s[0] != '/' {
		return false
	}
	if strings.ContainsAny(s, "?#") {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) })
}
