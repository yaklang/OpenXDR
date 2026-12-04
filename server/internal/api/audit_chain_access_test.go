package api

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"openxdr/server/ent"
	"openxdr/server/internal/auth"
)

func TestAuditChainAccess(t *testing.T) {
	for _, tc := range []struct {
		name, role string
		key        []byte
		status     int
	}{
		{"未登录", "", nil, 403}, {"只读用户", "viewer", []byte("fixture"), 403}, {"分析员", "analyst", nil, 403}, {"未启用审计链", "admin", nil, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/api/audit/chain", nil)
			if tc.role != "" {
				req = req.WithContext(auth.WithUser(req.Context(), &ent.User{Role: tc.role}))
			}
			w := httptest.NewRecorder()
			AuditChain(nil, tc.key).ServeHTTP(w, req)
			if w.Code != tc.status {
				t.Fatalf("HTTP %d，预期 %d", w.Code, tc.status)
			}
			if tc.status == 200 {
				var body map[string]any
				if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || len(body) != 1 || body["enabled"] != false {
					t.Fatalf("停用状态异常：%s", w.Body.String())
				}
			}
		})
	}
}
