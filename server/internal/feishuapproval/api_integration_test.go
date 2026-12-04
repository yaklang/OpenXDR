//go:build integration

package feishuapproval

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"openxdr/server/ent"
	"openxdr/server/ent/auditlog"
	"openxdr/server/internal/auth"
)

func approvalRequest(t *testing.T, s *Service, u *ent.User, method, path, body string, status int) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	s.Register(mux)
	r := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
	if u != nil {
		r = r.WithContext(auth.WithUser(r.Context(), u))
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("%s %s 返回 %d，期望 %d: %s", method, path, w.Code, status, w.Body.String())
	}
	return w
}

func TestApprovalSettingsPersistence(t *testing.T) {
	const path = "/api/settings/feishu-approval"
	t.Run("same_app_retains_secret_and_updates_revision", func(t *testing.T) {
		f := setup(t)
		approvalRequest(t, f.s, f.u, "PUT", path, `{"app_id":"cli_test00001","enabled":true}`, 204)
		cfg, err := readConfig(f.ctx, f.s.SQL, false)
		if err != nil || !validConfig(cfg) || !bytes.Equal(cfg.Sealed, f.c.Sealed) || cfg.Revision == f.c.Revision {
			t.Fatalf("同应用配置更新有误: %v", err)
		}
		if n := f.s.DB.AuditLog.Query().Where(auditlog.ActionEQ("feishu_configured"), auditlog.TargetEQ(f.c.AppID), auditlog.UsernameEQ(f.u.Username)).CountX(f.ctx); n != 1 {
			t.Fatalf("保存配置后有 %d 条审计", n)
		}
	})
	t.Run("enabled_new_app_requires_own_secret", func(t *testing.T) {
		f := setup(t)
		approvalRequest(t, f.s, f.u, "PUT", path, `{"app_id":"cli_other0001","enabled":true}`, 400)
		cfg, err := readConfig(f.ctx, f.s.SQL, false)
		if err != nil || cfg.AppID != f.c.AppID || cfg.Revision != f.c.Revision || !bytes.Equal(cfg.Sealed, f.c.Sealed) {
			t.Fatalf("被拒绝的配置修改了旧应用: %v", err)
		}
	})
	t.Run("disabled_new_app_drops_previous_secret", func(t *testing.T) {
		f := setup(t)
		approvalRequest(t, f.s, f.u, "PUT", path, `{"app_id":"cli_other0001","enabled":false}`, 204)
		cfg, err := readConfig(f.ctx, f.s.SQL, false)
		if err != nil || cfg.AppID != "cli_other0001" || cfg.Enabled || len(cfg.Sealed) != 0 {
			t.Fatalf("已停用的新应用沿用了旧配置: %v", err)
		}
	})
	t.Run("replacement_secret_is_bound_to_new_app", func(t *testing.T) {
		f := setup(t)
		approvalRequest(t, f.s, f.u, "PUT", path, `{"app_id":"cli_other0001","app_secret":"local-fixture","enabled":true}`, 204)
		cfg, err := readConfig(f.ctx, f.s.SQL, false)
		if err != nil || !validConfig(cfg) || cfg.AppID != "cli_other0001" {
			t.Fatal("无法读回新应用", err)
		}
		secret, err := f.s.Vault.Open(cfg.Sealed, "feishu-approval:"+cfg.AppID)
		if err != nil || secret.Password != "local-fixture" {
			t.Fatal("新应用无法解密自身配置")
		}
		if _, err := f.s.Vault.Open(cfg.Sealed, "feishu-approval:"+f.c.AppID); err == nil {
			t.Fatal("旧应用可解密新应用配置")
		}
	})
	t.Run("unavailable_vault_preserves_saved_config", func(t *testing.T) {
		f := setup(t)
		f.s.Vault = nil
		approvalRequest(t, f.s, f.u, "PUT", path, `{"app_id":"cli_test00001","app_secret":"local-fixture","enabled":true}`, 500)
		cfg, err := readConfig(f.ctx, f.s.SQL, false)
		if err != nil || !bytes.Equal(cfg.Sealed, f.c.Sealed) || cfg.Revision != f.c.Revision {
			t.Fatalf("加密失败后原配置发生变化: %v", err)
		}
	})
	for _, tc := range []struct{ name, body string }{
		{"invalid_app_identifier", `{"app_id":"bad"}`},
		{"overlong_secret", `{"app_id":"cli_test00001","app_secret":"` + strings.Repeat("a", 513) + `"}`},
		{"oversized_body", `{"pad":"` + strings.Repeat("x", 8192) + `","app_id":"cli_test00001"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			approvalRequest(t, f.s, f.u, "PUT", path, tc.body, 400)
			cfg, err := readConfig(f.ctx, f.s.SQL, false)
			if err != nil || cfg.Revision != f.c.Revision {
				t.Fatal("格式错误的请求修改了配置", err)
			}
		})
	}
}

func TestApprovalHTTPBinding(t *testing.T) {
	const base = "/api/approvals/feishu"
	t.Run("bind_test_throttle_and_unbind", func(t *testing.T) {
		f := setup(t)
		approvalRequest(t, f.s, f.u, "POST", base+"/test", "", 409)
		w := approvalRequest(t, f.s, f.u, "POST", base+"/bind", "", 200)
		var issued struct {
			Code      string
			ExpiresIn int `json:"expires_in"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &issued); err != nil || issued.ExpiresIn != 600 || issued.Code == "" || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("绑定码响应不完整", err)
		}
		if err := f.s.bind(f.ctx, f.c, "tenant", "open-1", issued.Code); err != nil {
			t.Fatal(err)
		}
		approvalRequest(t, f.s, f.u, "POST", base+"/test", "", 202)
		approvalRequest(t, f.s, f.u, "POST", base+"/test", "", 429)
		var deliveries int
		if err := f.s.SQL.QueryRow(`SELECT count(*) FROM feishu_approval_deliveries WHERE user_id=$1 AND app_id=$2 AND revision=$3 AND tenant='tenant' AND open_id='open-1'`, f.u.ID, f.c.AppID, f.c.Revision).Scan(&deliveries); err != nil || deliveries != 1 {
			t.Fatal(deliveries, err)
		}
		if n := f.s.DB.AuditLog.Query().Where(auditlog.ActionEQ("feishu_private_test_requested"), auditlog.TargetEQ(f.u.ID.String())).CountX(f.ctx); n != 1 {
			t.Fatalf("测试请求有 %d 条审计", n)
		}
		approvalRequest(t, f.s, f.u, "DELETE", base+"/bind", "", 204)
		approvalRequest(t, f.s, f.u, "POST", base+"/test", "", 409)
		if err := f.s.SQL.QueryRow(`SELECT count(*) FROM feishu_approval_deliveries WHERE user_id=$1`, f.u.ID).Scan(&deliveries); err != nil || deliveries != 0 {
			t.Fatal(deliveries, err)
		}
	})
	t.Run("disabled_app_declines_binding_and_test", func(t *testing.T) {
		f := setup(t)
		approvalRequest(t, f.s, f.u, "PUT", "/api/settings/feishu-approval", `{"app_id":"cli_test00001","enabled":false}`, 204)
		approvalRequest(t, f.s, f.u, "POST", base+"/bind", "", 409)
		approvalRequest(t, f.s, f.u, "POST", base+"/test", "", 409)
	})
}
