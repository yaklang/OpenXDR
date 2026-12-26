package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"openxdr/server/ent"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/auth"
	"openxdr/server/internal/vtlookup"
)

// VTFileLookup VirusTotal 文件报告查询：analyst 可发起，结果只读，不自动写 IOC。
func VTFileLookup(db *ent.Client, service *vtlookup.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := auth.From(r.Context())
		if u == nil || !auth.Allowed(u.Role, "analyst") {
			http.Error(w, "需要分析员权限", http.StatusForbidden)
			return
		}
		var body struct {
			Hash string `json:"hash"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body) != nil {
			http.Error(w, "需要 hash 参数", http.StatusBadRequest)
			return
		}
		hash, err := vtlookup.NormalizeHash(body.Hash)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if service == nil {
			http.Error(w, "尚未配置 VirusTotal API Key", http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		result, err := service.Lookup(ctx, hash)
		if err != nil {
			status := http.StatusBadGateway
			if errors.Is(err, vtlookup.ErrDisabled) {
				status = http.StatusServiceUnavailable
			}
			if errors.Is(err, vtlookup.ErrQuota) {
				status = http.StatusTooManyRequests
				w.Header().Set("Retry-After", "60")
			}
			if db != nil {
				audit.Log(r.Context(), db, r, "intel.vt_file.lookup_failed", hash, err.Error())
			}
			http.Error(w, err.Error(), status)
			return
		}
		if db != nil {
			audit.Log(r.Context(), db, r, "intel.vt_file.lookup", hash, "virustotal")
		}
		writeJSON(w, result)
	})
}
