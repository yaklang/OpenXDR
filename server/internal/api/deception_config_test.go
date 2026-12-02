package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"openxdr/server/internal/decoy"
)

func TestGateDeception(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	// nil store 视为开启（兼容旧测试构造）
	rec := httptest.NewRecorder()
	GateDeception(nil, http.StatusNotFound, inner).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/decoys", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("nil store: got %d, want 204", rec.Code)
	}

	// 关闭时按指定状态码拦截
	off := &decoy.Store{EnvOn: "false"}
	rec = httptest.NewRecorder()
	GateDeception(off, http.StatusNotFound, inner).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/decoys", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("disabled 404: got %d, want 404", rec.Code)
	}

	rec = httptest.NewRecorder()
	GateDeception(off, http.StatusForbidden, inner).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/decoy-runtime/events", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("disabled 403: got %d, want 403", rec.Code)
	}

	// 开启时放行
	on := &decoy.Store{EnvOn: "true"}
	rec = httptest.NewRecorder()
	GateDeception(on, http.StatusNotFound, inner).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/decoys", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("enabled: got %d, want 204", rec.Code)
	}
}

func TestDeceptionConfigHandlerEnvLocked(t *testing.T) {
	store := &decoy.Store{EnvOn: "false"}
	h := DeceptionConfig(nil, store)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/deception/config", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status = %d, want 200", rec.Code)
	}
	var cfg struct {
		Enabled bool `json:"enabled"`
		Locked  bool `json:"locked"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &cfg); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if cfg.Enabled || !cfg.Locked {
		t.Fatalf("GET = %+v, want enabled=false locked=true", cfg)
	}

	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/api/deception/config", strings.NewReader(`{"enabled":true}`))
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("PUT locked status = %d, want 409", rec.Code)
	}
}
