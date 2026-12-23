package redact

import "strings"

// 递归遍历解码后的 JSON 值，逐个清洗字符串。
func Clean(v any) any {
	switch t := v.(type) {
	case string:
		return String(strings.ReplaceAll(t, "\x00", ""))
	case map[string]any:
		for k, val := range t {
			t[k] = Clean(val)
		}
		return t
	case []any:
		for i, val := range t {
			t[i] = Clean(val)
		}
		return t
	default:
		return v
	}
}
