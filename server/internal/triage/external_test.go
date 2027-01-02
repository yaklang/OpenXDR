package triage

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestWriteConnectorEvidenceSanitizesAndBounds(t *testing.T) {
	evidences := make([]map[string]any, 0, 14)
	for i := range 14 {
		path := fmt.Sprintf("/p/%d", i)
		if i == 0 {
			path = "/reset-password/Abc123456;jsessionid=SECRET"
		}
		if i == 13 {
			path = "/.env"
		}
		evidences = append(evidences, map[string]any{
			"http_request": map[string]any{"http_method": "GET", "url": map[string]any{"path": path}},
		})
	}
	raw, _ := json.Marshal(map[string]any{
		"count": 7,
		"finding_info": map[string]any{
			"analytic": map[string]any{"name": "rule\u202e\u200bname\n" + strings.Repeat("x", 200)},
		},
		"evidences": evidences,
	})
	var sb strings.Builder
	writeConnectorEvidence(&sb, raw)
	out := sb.String()
	if strings.Contains(out, "\u202e") || strings.Contains(out, "\u200b") || strings.Contains(out, "Abc123456") || strings.Contains(out, "SECRET") {
		t.Fatalf("未清理控制符或路径令牌：%q", out)
	}
	if !strings.Contains(out, "/reset-password/***") || !strings.Contains(out, "GET /.env") || !strings.Contains(out, "另省略 4 条") || !strings.Contains(out, "外部命中次数：7") {
		t.Fatalf("输出不完整或未保留两头：%q", out)
	}
	// 规则名按 120 rune 截断
	if strings.Contains(out, strings.Repeat("x", 130)) {
		t.Fatalf("规则名未截断：%q", out)
	}
}
