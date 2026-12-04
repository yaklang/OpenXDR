package agentchat

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestHandoffEvidenceSelection(t *testing.T) {
	limit := strings.Repeat("界", 199) + "猫"
	for _, tc := range []struct{ name, raw, want string }{
		{"命令行优先", `{"process":{"cmd_line":"report daily"},"file":{"path":"/fixture/report"},"dst_endpoint":{"ip":"192.0.2.1"}}`, "report daily"},
		{"文件路径优先于网络", `{"process":{"cmd_line":""},"file":{"path":"/fixture/report"},"dst_endpoint":{"ip":"192.0.2.1"}}`, "/fixture/report"},
		{"连接包含端口", `{"dst_endpoint":{"ip":"192.0.2.1","port":443}}`, "→ 192.0.2.1:443"},
		{"连接不含端口", `{"dst_endpoint":{"ip":"2001:db8::a"}}`, "→ 2001:db8::a"},
		{"只有端口", `{"dst_endpoint":{"port":80}}`, ""},
		{"无证据字段", `{"activity_id":1}`, ""},
		{"原文截断", `{"process":`, ""},
		{"字段类型异常", `{"file":{"path":["fixture"]}}`, ""},
		{"恰好二百字符", `{"file":{"path":"` + limit + `"}}`, limit},
		{"按字符截断", `{"file":{"path":"` + limit + `甲"}}`, limit + "…"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := evidence(json.RawMessage(tc.raw)); got != tc.want {
				t.Errorf("证据摘要 %q，期望 %q", got, tc.want)
			}
		})
	}
}
