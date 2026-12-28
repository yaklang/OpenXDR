package main

import (
	"context"
	"maps"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"openxdr/server/internal/agentchat"
	"openxdr/server/internal/aiconf"
	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/authentik"
	"openxdr/server/internal/triage"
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

func TestUsageQueueCloseAndWaitCancelsInFlightAndIsIdempotent(t *testing.T) {
	started := make(chan struct{})
	var finished atomic.Bool
	q := newUsageQueue(func(ctx context.Context, _ airuntime.UsageEvent) {
		close(started)
		<-ctx.Done()
		time.Sleep(20 * time.Millisecond)
		finished.Store(true)
	})
	q.push(airuntime.UsageEvent{Feature: "triage", Model: "m1", Input: 10}, "triage")
	<-started
	q.closeAndWait(20 * time.Millisecond)
	if !finished.Load() {
		t.Fatal("closeAndWait 返回时在途落库协程尚未退出，可能与 client.Close 并发")
	}
	// 重复调用必须幂等、不能二次关闭 channel panic
	q.closeAndWait(10 * time.Millisecond)
}

func TestTriageAndAgentChatShareRuntimeWithoutAskControllerCollision(t *testing.T) {
	orders := []struct {
		name  string
		first func(*airuntime.Runtime) error
		then  func(*airuntime.Runtime) error
	}{
		{"triage_then_agentchat", triage.EnsureSolarisSurface, agentchat.EnsureSolarisSurface},
		{"agentchat_then_triage", agentchat.EnsureSolarisSurface, triage.EnsureSolarisSurface},
	}
	for _, tc := range orders {
		t.Run(tc.name, func(t *testing.T) {
			rt, err := airuntime.New(airuntime.Options{
				DataDir: t.TempDir(),
				Config: func(context.Context) airuntime.Config {
					return airuntime.Config{
						BaseURL: "http://127.0.0.1:11434/v1",
						Model:   "triage-model",
						PiModel: "pi-model",
					}
				},
			})
			if err != nil {
				t.Fatalf("airuntime.New: %v", err)
			}
			defer func() { _ = rt.Close(context.Background()) }()

			// 无论先后注册顺序，triage 与 agentchat 都能和平共存在同一 Runtime 上，ask_controller 走共享会话路由器
			if err := tc.first(rt); err != nil {
				t.Fatalf("first surface: %v", err)
			}
			if err := tc.then(rt); err != nil {
				t.Fatalf("second surface: %v", err)
			}
			if _, err := rt.SyncConfig(t.Context()); err != nil {
				t.Fatalf("SyncConfig after both surfaces: %v", err)
			}
		})
	}
}

func TestUnprotectedAllowEntries(t *testing.T) {
	got := unprotected([]string{"203.0.113.10:8081", "xdr.example.com:8081", "203.0.113.10", "203.0.113.0/24", "[2001:db8::2]:8081"})
	if !slices.Equal(got, []string{"xdr.example.com:8081", "203.0.113.0/24"}) {
		t.Fatalf("认不出的条目不对：%v", got)
	}
}
