package main

import (
	"maps"
	"slices"
	"testing"
	"time"

	"openxdr/server/internal/aiconf"
	"openxdr/server/internal/authentik"
)

func TestAuthentikResponseConfiguration(t *testing.T) {
	const secure = "https://sso.example.test"
	for _, tc := range []struct {
		name, url, token string
		enabled          bool
	}{
		{"未配置", "", "", false},
		{"缺少地址", "", "test-token", false},
		{"缺少令牌", secure, "", false},
		{"明文地址", "http://sso.example.test", "test-token", false},
		{"启用HTTPS", secure, "test-token", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("AUTHENTIK_URL", tc.url)
			t.Setenv("AUTHENTIK_RESPONSE_TOKEN", tc.token)
			t.Setenv("AUTHENTIK_PROTECTED", " admin, ,automation,admin ")
			accounts := authentikAccounts()
			if !tc.enabled {
				if accounts != nil {
					t.Fatal("配置不完整时启用了账户处置")
				}
				return
			}
			actual, ok := accounts.(*authentik.Accounts)
			if !ok || actual.API.BaseURL != tc.url || actual.API.Token != tc.token || !maps.Equal(actual.Protected, map[string]bool{"admin": true, "automation": true}) {
				t.Fatal("账户处置客户端或受保护账户与配置不符")
			}
		})
	}
}

func TestIsolationAllowlistConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		want        []string
	}{
		{"未配置", "", nil},
		{"仅分隔符", " , , ", nil},
		{"单地址", "10.0.0.1", []string{"10.0.0.1"}},
		{"含空项", " 10.0.0.1 , , 2001:db8::2, ", []string{"10.0.0.1", "2001:db8::2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ISOLATION_ALLOW", tc.value)
			if got := isolationAllowlist(); !slices.Equal(got, tc.want) {
				t.Errorf("放行地址 %v，预期 %v", got, tc.want)
			}
		})
	}
}

func TestRuntimeDurationConfiguration(t *testing.T) {
	const fallback = 5 * time.Minute
	for _, tc := range []struct {
		name, value string
		want        time.Duration
	}{
		{"未配置", "", fallback},
		{"无单位", "30", fallback},
		{"零", "0s", fallback},
		{"负数", "-1s", fallback},
		{"复合时长", " 1m30s ", 90 * time.Second},
		{"不足一秒", "250ms", 250 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const key = "OPENXDR_TEST_INTERVAL"
			t.Setenv(key, tc.value)
			if got := envDuration(key, fallback); got != tc.want {
				t.Errorf("时长 %v，预期 %v", got, tc.want)
			}
		})
	}
}

func TestImportModelConfiguration(t *testing.T) {
	for _, tc := range []struct{ name, override, model, pi, want string }{
		{"视觉模型优先", "vision", "triage", "pi", "vision"},
		{"回退研判模型", "", "triage", "pi", "triage"},
		{"回退会话模型", "", "", "pi", "pi"},
		{"模型均未设置", "", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := aiconf.Config{BaseURL: "https://old.example.test", Model: "old", APIKey: "old-key"}
			llm := newImportLLM(func() aiconf.Config { return cfg }, tc.override)
			cfg = aiconf.Config{BaseURL: "https://new.example.test", Model: tc.model, PiModel: tc.pi, APIKey: "new-key"}
			url, model, key := llm.Endpoint()
			if url != cfg.BaseURL || model != tc.want || key != cfg.APIKey || !llm.NoThinking || llm.MaxTokens != 16384 {
				t.Fatalf("导入模型配置异常，地址 %q，模型 %q", url, model)
			}
		})
	}
}
