package api

import (
	"openxdr/server/internal/aiconf"
	"strings"
	"testing"
)

func TestSecretAuditRedaction(t *testing.T) {
	key := "vt-secret-12345678"
	got := changedFields(aiconf.Patch{VTKey: &key})
	if got != "vtKey（设置）" || strings.Contains(got, key) {
		t.Fatalf("审计只能记录设置动作: %q", got)
	}
	key = ""
	if got := changedFields(aiconf.Patch{VTKey: &key}); got != "vtKey（清空）" {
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

func TestHeadersAuditRedaction(t *testing.T) {
	value := "header-secret-value"
	p := aiconf.Patch{Headers: &[]aiconf.HeaderPatch{{Name: "X-Secret", Value: &value}}}
	got := changedFields(p)
	if !strings.Contains(got, "headers") || strings.Contains(got, value) {
		t.Fatalf("审计不应泄露请求头值: %q", got)
	}
}

func TestAIConfigSecretsRedacted(t *testing.T) {
	c := aiconf.Config{APIKey: "key-123456", Headers: aiconf.HeaderSet{{Name: "X-Tenant", Value: "tenant-abcdef"}}}
	got := redact("key-123456 rejected with tenant-abcdef", aiConfigSecrets(c)...)
	if strings.Contains(got, "key-123456") || strings.Contains(got, "tenant-abcdef") {
		t.Fatalf("错误信息应隐藏密钥与请求头值: %q", got)
	}
}
