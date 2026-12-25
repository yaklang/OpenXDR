package api

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"openxdr/server/ent"
	"openxdr/server/internal/auth"
	"openxdr/server/internal/vtlookup"
)

func TestVTFileLookupRequestGate(t *testing.T) {
	for _, test := range []struct {
		role, body string
		status     int
	}{
		{"viewer", `{"hash":"` + strings.Repeat("a", 64) + `"}`, 403},
		{"analyst", `{"hash":"abc"}`, 400},
		{"admin", `invalid`, 400},
		{"analyst", `{"hash":"` + strings.Repeat("A", 64) + `"}`, 503}, // 未配置 key
	} {
		r := httptest.NewRequest("POST", "/api/intel/vt/lookup", strings.NewReader(test.body))
		r = r.WithContext(auth.WithUser(r.Context(), &ent.User{Role: test.role}))
		w := httptest.NewRecorder()
		VTFileLookup(nil, &vtlookup.Service{Key: func(ctx context.Context) string { return "" }}).ServeHTTP(w, r)
		if w.Code != test.status {
			t.Fatalf("%+v: status=%d body=%s", test, w.Code, w.Body.String())
		}
	}
}
