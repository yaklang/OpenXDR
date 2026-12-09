package api

import (
	"openxdr/server/internal/aiconf"
	"strings"
	"testing"
)

func TestAbuseCHKeyAuditRedaction(t *testing.T) {
	key := "abuse-secret-12345678"
	got := changedFields(aiconf.Patch{AbuseCHKey: &key})
	if got != "abuseCHKey（设置）" || strings.Contains(got, key) {
		t.Fatalf("审计只能记录设置动作: %q", got)
	}
	key = ""
	if got := changedFields(aiconf.Patch{AbuseCHKey: &key}); got != "abuseCHKey（清空）" {
		t.Fatalf("清空审计不正确: %q", got)
	}
	gotTuning := changedFields(aiconf.Patch{
		ContextWindow:         new(200_000),
		MaxOutputTokens:       new(16_384),
		RequestTimeoutSeconds: new(180),
		MaxRetries:            new(3),
		TaskMaxRunning:        new(2),
	})
	for _, field := range []string{"contextWindow", "maxOutputTokens", "requestTimeoutSeconds", "maxRetries", "taskMaxRunning"} {
		if !strings.Contains(gotTuning, field) {
			t.Fatalf("审计记录缺少字段 %s: %q", field, gotTuning)
		}
	}
}
