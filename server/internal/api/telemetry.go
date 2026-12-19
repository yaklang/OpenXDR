package api

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"openxdr/server/ent"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/telemetry/payload"
	"openxdr/server/internal/telemetry/upload"
)

// Telemetry 匿名使用遥测的设置、预览、立即上传与撤销接口（admin，挂在 /api/settings 下）。
// 同意状态整装级保存，默认关闭；写操作一律落审计，detail 只记开关与层名，不记 endpoint 查询串。
func Telemetry(db *ent.Client, store *upload.Store, svc *upload.Service) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/settings/telemetry", func(w http.ResponseWriter, r *http.Request) {
		v, err := store.View(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, v)
	})

	mux.HandleFunc("PUT /api/settings/telemetry", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Enabled  bool     `json:"enabled"`
			Tiers    []string `json:"tiers"`
			Endpoint string   `json:"endpoint"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768)).Decode(&body) != nil {
			http.Error(w, "请求体不是合法 JSON", http.StatusBadRequest)
			return
		}
		tiers, err := normalizeTelemetryTiers(body.Tiers)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if body.Enabled && len(tiers) == 0 {
			http.Error(w, "开启遥测至少勾选一层", http.StatusBadRequest)
			return
		}
		endpoint := strings.TrimSpace(body.Endpoint)
		if err := validateTelemetryEndpoint(endpoint); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		// 旧状态决定审计动作：关→开记同意，开着改层记更新，开→关记撤销
		old, err := store.View(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		action := "telemetry_consent_updated"
		switch {
		case !old.Enabled && body.Enabled:
			action = "telemetry_consent_granted"
		case old.Enabled && !body.Enabled:
			action = "telemetry_consent_revoked"
		}
		v, err := store.Save(r.Context(), upload.Update{
			Enabled: body.Enabled, Tiers: tiers, Endpoint: endpoint, Actor: audit.Actor(r.Context()),
		})
		if err != nil {
			code := http.StatusInternalServerError
			msg := err.Error()
			if errors.Is(err, upload.ErrNoVault) || errors.Is(err, upload.ErrLocked) ||
				strings.HasPrefix(msg, "未知遥测层") || strings.HasPrefix(msg, "接收地址") ||
				strings.HasPrefix(msg, "禁止配置云元数据") || strings.HasPrefix(msg, "开启遥测") {
				code = http.StatusBadRequest
			}
			http.Error(w, msg, code)
			return
		}
		detail, _ := json.Marshal(map[string]any{"enabled": body.Enabled, "tiers": tiers})
		audit.Log(r.Context(), db, r, action, "telemetry", string(detail))
		writeJSON(w, v)
	})

	mux.HandleFunc("POST /api/settings/telemetry/preview", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Tiers []string `json:"tiers"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			http.Error(w, "请求体不是合法 JSON", http.StatusBadRequest)
			return
		}
		tiers, err := normalizeTelemetryTiers(body.Tiers)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if len(tiers) == 0 {
			// 没传层时用已保存的层
			v, err := store.View(r.Context())
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			if tiers, err = normalizeTelemetryTiers(v.Tiers); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		}
		if len(tiers) == 0 {
			http.Error(w, "未选择任何层", http.StatusBadRequest)
			return
		}
		p, err := svc.Preview(r.Context(), tiers)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		raw, err := json.Marshal(p)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"payload": p, "bytes": len(raw), "stats": p.Stats})
	})

	mux.HandleFunc("POST /api/settings/telemetry/upload-now", func(w http.ResponseWriter, r *http.Request) {
		rec, err := svc.UploadNow(r.Context())
		if errors.Is(err, upload.ErrDisabled) {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if rec == nil {
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			http.Error(w, "上传未返回记录", http.StatusBadGateway)
			return
		}
		// 失败也落库并返回记录，界面据 status/error 展示；成功与失败都留审计
		detail, _ := json.Marshal(map[string]any{"batchId": rec.BatchID, "status": rec.Status, "bytes": rec.Bytes})
		audit.Log(r.Context(), db, r, "telemetry_uploaded", "telemetry", string(detail))
		writeJSON(w, rec)
	})

	mux.HandleFunc("POST /api/settings/telemetry/forget", func(w http.ResponseWriter, r *http.Request) {
		oldInstallID, endpoint, view, err := store.Forget(r.Context(), audit.Actor(r.Context()))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		// 尽力通知接收端删除旧安装的数据，失败只记日志，不影响撤销结果
		if err := svc.ForgetRemote(r.Context(), endpoint, oldInstallID); err != nil {
			slog.Warn("通知遥测接收端删除旧安装失败", "err", err)
		}
		audit.Log(r.Context(), db, r, "telemetry_consent_revoked", "telemetry", "forget=true")
		writeJSON(w, view)
	})

	return mux
}

// normalizeTelemetryTiers 校验层集合必须是七层子集，去重并按固定顺序输出。
func normalizeTelemetryTiers(in []string) ([]string, error) {
	known := make(map[string]bool, len(payload.Tiers))
	for _, d := range payload.Tiers {
		known[d.Key] = true
	}
	seen := make(map[string]bool, len(in))
	for _, t := range in {
		if !known[t] {
			return nil, errors.New("未知遥测层：" + t)
		}
		seen[t] = true
	}
	out := make([]string, 0, len(seen))
	for _, d := range payload.Tiers {
		if seen[d.Key] {
			out = append(out, d.Key)
		}
	}
	return out, nil
}

// validateTelemetryEndpoint 校验接收地址：空表示用默认地址；非空须为 http(s) 且禁云元数据地址（同 decodeTarget 口径）。
func validateTelemetryEndpoint(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("接收地址必须是 http(s) 链接：" + raw)
	}
	host := strings.ToLower(u.Hostname())
	if host == "169.254.169.254" || host == "100.100.100.200" || host == "metadata.google.internal" {
		return errors.New("禁止配置云元数据地址：" + raw)
	}
	return nil
}
