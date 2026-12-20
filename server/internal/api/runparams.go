package api

import (
	"encoding/json"
	"errors"
	"net/http"

	"openxdr/server/ent"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/runparam"
)

// RunParams 控制台「系统设置 → 运行参数」：列出登记参数的生效值与来源，全局 admin 批量修改或恢复默认。
// 权限按 /api/settings 前缀；每项改动单独落审计
func RunParams(db *ent.Client, params *runparam.Store) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/settings/runparams", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, params.List())
	})
	mux.HandleFunc("PUT /api/settings/runparams", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Changes []struct {
				Key   string `json:"key"`
				Value string `json:"value"`
				Reset bool   `json:"reset"`
			} `json:"changes"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&body); err != nil || len(body.Changes) == 0 {
			http.Error(w, "changes 必填", http.StatusBadRequest)
			return
		}
		before := map[string]string{}
		changes := make([]runparam.Change, len(body.Changes))
		for i, c := range body.Changes {
			changes[i] = runparam.Change{Key: c.Key, Value: c.Value, Reset: c.Reset}
		}
		for _, e := range params.List() {
			before[e.Key] = e.Value
		}
		saved, err := params.Save(r.Context(), changes)
		switch {
		case errors.Is(err, runparam.ErrLocked):
			http.Error(w, err.Error(), http.StatusConflict)
			return
		case errors.Is(err, runparam.ErrInvalid):
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		case err != nil:
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		for _, c := range saved {
			after := params.Get(c.Key)
			audit.Log(r.Context(), db, r, "runparam_updated", c.Key, before[c.Key]+" → "+after)
		}
		writeJSON(w, params.List())
	})
	return mux
}
