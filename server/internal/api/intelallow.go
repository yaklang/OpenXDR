package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/intelallow"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/intel"
)

type intelAllowRow struct {
	ID            uuid.UUID  `json:"id"`
	CreatedAt     time.Time  `json:"createdAt"`
	CreatedBy     string     `json:"createdBy"`
	Kind          string     `json:"kind"`
	Value         string     `json:"value"`
	Reason        string     `json:"reason"`
	ExpiresAt     *time.Time `json:"expiresAt"`
	MatchedCount  int        `json:"matchedCount"`
	LastMatchedAt *time.Time `json:"lastMatchedAt"`
}

func toIntelAllowRow(r *ent.IntelAllow) intelAllowRow {
	return intelAllowRow{
		ID: r.ID, CreatedAt: r.CreatedAt, CreatedBy: r.CreatedBy, Kind: string(r.Kind), Value: r.Value,
		Reason: r.Reason, ExpiresAt: r.ExpiresAt, MatchedCount: r.MatchedCount, LastMatchedAt: r.LastMatchedAt,
	}
}

// mapIntelAllow 情报白名单：不论哪个情报源列了这些 IP、网段、域名、文件哈希或 TLSH 模糊哈希都不出情报告警。
// 精确哈希与 TLSH 模糊哈希（按相似度阈值）同样放行；写删与情报同为全局 admin（auth 按 /api/intel/ 前缀），每条必须写原因，增删落审计
func mapIntelAllow(api *http.ServeMux, db *ent.Client, store *intel.Store) {
	api.HandleFunc("GET /api/intel/allowlist", func(w http.ResponseWriter, r *http.Request) {
		rows, err := db.IntelAllow.Query().Order(ent.Desc(intelallow.FieldCreatedAt)).All(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		out := make([]intelAllowRow, len(rows))
		for i, row := range rows {
			out[i] = toIntelAllowRow(row)
		}
		writeJSON(w, out)
	})

	api.HandleFunc("POST /api/intel/allowlist", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Value  string `json:"value"`
			Reason string `json:"reason"`
			// 有效期天数，0 表示长期有效
			ExpiresInDays int `json:"expiresInDays"`
		}
		if err := decodeIntelBody(w, r, maxIntelBodyBytes, &body); err != nil {
			writeBodyError(w, err, "value 与 reason 必填")
			return
		}
		reason := strings.TrimSpace(body.Reason)
		if reason == "" || len(reason) > 2000 {
			http.Error(w, "reason 必填，不超过 2000 字节", http.StatusBadRequest)
			return
		}
		if body.ExpiresInDays < 0 || body.ExpiresInDays > 3650 {
			http.Error(w, "expiresInDays 取 0 到 3650", http.StatusBadRequest)
			return
		}
		kind, value, err := intel.ParseAllow(body.Value)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		create := db.IntelAllow.Create().SetKind(intelallow.Kind(kind)).SetValue(value).
			SetReason(reason).SetCreatedBy(audit.Actor(r.Context()))
		if body.ExpiresInDays > 0 {
			create.SetExpiresAt(time.Now().AddDate(0, 0, body.ExpiresInDays))
		}
		row, err := create.Save(r.Context())
		if ent.IsConstraintError(err) {
			http.Error(w, "白名单里已有该条目", http.StatusConflict)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		store.Reload(r.Context())
		audit.Log(r.Context(), db, r, "intel_allow_created", row.ID.String(), kind+":"+value+" "+reason)
		w.WriteHeader(http.StatusCreated)
		writeJSON(w, toIntelAllowRow(row))
	})

	api.HandleFunc("DELETE /api/intel/allowlist/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, err := uuid.Parse(r.PathValue("id"))
		if err != nil {
			http.Error(w, "无效的 id", http.StatusBadRequest)
			return
		}
		row, err := db.IntelAllow.Get(r.Context(), id)
		if ent.IsNotFound(err) {
			http.NotFound(w, r)
			return
		}
		if err == nil {
			err = db.IntelAllow.DeleteOneID(id).Exec(r.Context())
		}
		if err != nil && !ent.IsNotFound(err) {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		store.Reload(r.Context())
		audit.Log(r.Context(), db, r, "intel_allow_deleted", id.String(), string(row.Kind)+":"+row.Value)
		w.WriteHeader(http.StatusNoContent)
	})
}
