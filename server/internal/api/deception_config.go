package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"openxdr/server/ent"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/decoy"
)

// DeceptionManagementPaths 受全局诱饵开关管控的管理面路由（不含 /api/deception/config 本身）。
var DeceptionManagementPaths = []string{
	"/api/decoys",
	"/api/decoys/",
	"/api/ssh-decoys",
	"/api/ssh-decoys/",
	"/api/decoy-profiles",
	"/api/ssh-decoy-profiles",
	"/api/deception/",
}

// GateDeception 在全局诱饵开关关闭时拦截请求；store 为 nil 时视为启用。
func GateDeception(store *decoy.Store, status int, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if store != nil && !store.Enabled(r.Context()) {
			http.Error(w, "诱饵功能未启用", status)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// DeceptionConfig 读取与修改全局诱饵功能开关（GET 对所有已登录用户可读，PUT 仅全局 admin）。
func DeceptionConfig(db *ent.Client, store *decoy.Store) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/deception/config", func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			writeJSON(w, decoy.View{Config: decoy.Config{Enabled: true}})
			return
		}
		view, err := store.Load(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, view)
	})
	mux.HandleFunc("PUT /api/deception/config", func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			http.Error(w, "未配置诱饵开关存储", http.StatusServiceUnavailable)
			return
		}
		var body struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&body); err != nil {
			http.Error(w, "请求体不是有效 JSON", http.StatusBadRequest)
			return
		}
		if err := store.Save(r.Context(), body.Enabled); err != nil {
			if errors.Is(err, decoy.ErrLocked) {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		audit.Log(r.Context(), db, r, "deception_config_updated", "deception", fmt.Sprintf("enabled=%v", body.Enabled))
		view, err := store.Load(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, view)
	})
	return mux
}
