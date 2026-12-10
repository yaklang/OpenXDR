package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"entgo.io/ent/dialect/sql"
	"github.com/google/uuid"

	"openxdr/server/ent"
	entasset "openxdr/server/ent/asset"
	"openxdr/server/ent/finding"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/auth"
	"openxdr/server/internal/findings"
)

type findingRow struct {
	ID              uuid.UUID       `json:"id"`
	GroupID         uuid.UUID       `json:"groupId"`
	AssetID         uuid.UUID       `json:"assetId"`
	Hostname        string          `json:"hostname"`
	Key             string          `json:"key"`
	Title           string          `json:"title"`
	Detail          string          `json:"detail"`
	Severity        string          `json:"severity"`
	Status          string          `json:"status"`
	FirstSeen       time.Time       `json:"firstSeen"`
	LastSeen        time.Time       `json:"lastSeen"`
	SessionID       *uuid.UUID      `json:"sessionId"`
	ResolvedAt      *time.Time      `json:"resolvedAt"`
	ResolvedBy      *string         `json:"resolvedBy"`
	Note            *string         `json:"note"`
	WorkOwner       string          `json:"workOwner"`
	WorkNextCheckAt *time.Time      `json:"workNextCheckAt,omitempty"`
	WorkAttempts    int             `json:"workAttempts"`
	WorkSessionID   *uuid.UUID      `json:"workSessionId,omitempty"`
	WorkLeaseUntil  *time.Time      `json:"workLeaseUntil,omitempty"`
	Work            json.RawMessage `json:"work,omitempty"`
}

// mapFindings 运维待办：巡检 AI 登记与复查，人在这里标记已处理或忽略。忽略的 AI 不再登记。
func mapFindings(mux *http.ServeMux, db *ent.Client) {
	mux.HandleFunc("GET /api/findings", func(w http.ResponseWriter, r *http.Request) {
		s, ok := requireScope(w, r, db, "viewer")
		if !ok {
			return
		}
		q := db.Finding.Query()
		if !s.all {
			q = q.Where(finding.GroupIDIn(s.groups...))
		}
		if v := r.URL.Query().Get("assetId"); v != "" {
			id, err := uuid.Parse(v)
			if err != nil {
				http.Error(w, "无效的 assetId", http.StatusBadRequest)
				return
			}
			q = q.Where(finding.AssetIDEQ(id))
		}
		if status := r.URL.Query().Get("status"); status != "" {
			q = q.Where(finding.StatusEQ(status))
		}
		if owner := r.URL.Query().Get("workOwner"); owner != "" {
			if owner != "ai" && owner != "human" {
				http.Error(w, "无效的 workOwner", http.StatusBadRequest)
				return
			}
			q = q.Where(finding.WorkOwnerEQ(owner))
		}
		if values, present := r.URL.Query()["ids"]; present {
			parts := strings.Split(strings.Join(values, ","), ",")
			if len(parts) > 10 {
				http.Error(w, "一次最多查询 10 条待办", http.StatusBadRequest)
				return
			}
			ids := make([]uuid.UUID, len(parts))
			for i, part := range parts {
				id, err := uuid.Parse(part)
				if err != nil {
					http.Error(w, "无效的待办 ID", http.StatusBadRequest)
					return
				}
				ids[i] = id
			}
			q = q.Where(finding.IDIn(ids...))
		}
		limit, offset := 500, 0
		if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil {
			limit = min(max(n, 1), 500)
		}
		if n, err := strconv.Atoi(r.URL.Query().Get("offset")); err == nil && n > 0 {
			offset = n
		}
		total, err := q.Clone().Count(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		rows, err := q.Order(ent.Desc(finding.FieldLastSeen), ent.Desc(finding.FieldID)).Limit(limit).Offset(offset).All(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		ids := make([]uuid.UUID, len(rows))
		for i, f := range rows {
			ids[i] = f.AssetID
		}
		assets, err := db.Asset.Query().Where(entasset.IDIn(ids...)).All(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		names := map[uuid.UUID]string{}
		for _, a := range assets {
			names[a.ID] = a.Hostname
		}
		out := make([]findingRow, len(rows))
		for i, f := range rows {
			out[i] = findingRow{f.ID, f.GroupID, f.AssetID, names[f.AssetID], f.Key, f.Title, f.Detail, f.Severity,
				f.Status, f.FirstSeen, f.LastSeen, f.SessionID, f.ResolvedAt, f.ResolvedBy, f.Note, f.WorkOwner, f.WorkNextCheckAt, f.WorkAttempts, f.WorkSessionID, f.WorkLeaseUntil, f.Work}
		}
		w.Header().Set("X-Total-Count", strconv.Itoa(total))
		if len(rows) < total-offset {
			w.Header().Set("X-Truncated", "1")
		}
		writeJSON(w, out)
	})

	// 已处理与忽略必须写原因（findings.Clean）；对话里代人忽略也走 findings.Set，口径一致
	mux.HandleFunc("POST /api/findings/{id}/status", func(w http.ResponseWriter, r *http.Request) {
		id, err := uuid.Parse(r.PathValue("id"))
		if err != nil {
			http.Error(w, "无效的待办 id", http.StatusBadRequest)
			return
		}
		var body struct {
			Status string `json:"status"`
			Note   string `json:"note"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			http.Error(w, "请求格式错误", http.StatusBadRequest)
			return
		}
		note, err := findings.Clean(body.Status, body.Note)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f, err := db.Finding.Get(r.Context(), id)
		if ent.IsNotFound(err) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if !requireGroup(w, r, db, f.GroupID, "analyst") {
			return
		}
		if err := findings.Set(r.Context(), db, f, body.Status, note, auth.From(r.Context()).Username, audit.RemoteAddr(r), ""); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	// 批量变更运维待办状态：与单条共用 findings.Clean / findings.Set 口径，先核对全部涉及组权限再写入
	mux.HandleFunc("POST /api/findings/batch-status", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			IDs    []string `json:"ids"`
			Status string   `json:"status"`
			Note   string   `json:"note"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&body) != nil {
			http.Error(w, "请求格式错误", http.StatusBadRequest)
			return
		}
		if len(body.IDs) == 0 || len(body.IDs) > 200 {
			http.Error(w, "ids 数量须在 1 到 200 之间", http.StatusBadRequest)
			return
		}
		note, err := findings.Clean(body.Status, body.Note)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		ids := make([]uuid.UUID, 0, len(body.IDs))
		seen := make(map[uuid.UUID]bool, len(body.IDs))
		for _, raw := range body.IDs {
			id, err := uuid.Parse(raw)
			if err != nil {
				http.Error(w, "无效的待办 id", http.StatusBadRequest)
				return
			}
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
		list, err := db.Finding.Query().Where(finding.IDIn(ids...)).All(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if len(list) != len(ids) {
			http.Error(w, "部分待办不存在或已删除，请刷新后重试", http.StatusNotFound)
			return
		}
		checkedGroups := make(map[uuid.UUID]bool)
		for _, f := range list {
			if checkedGroups[f.GroupID] {
				continue
			}
			if !requireGroup(w, r, db, f.GroupID, "analyst") {
				return
			}
			checkedGroups[f.GroupID] = true
		}
		actor := auth.From(r.Context()).Username
		remote := audit.RemoteAddr(r)
		// 整批一个事务：按 ID 升序加行锁防止与计划写入/租约释放互锁；中途失败全部回滚，
		// 不留下改了一半的状态；已处在目标状态的跳过，不重写结案人或抢走跟进租约
		tx, err := db.Tx(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer func() { _ = tx.Rollback() }()
		locked, err := tx.Finding.Query().
			Where(finding.IDIn(ids...)).
			Order(ent.Asc(finding.FieldID)).
			Where(func(s *sql.Selector) { s.ForUpdate() }).
			All(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if len(locked) != len(ids) {
			http.Error(w, "部分待办不存在或已删除，请刷新后重试", http.StatusNotFound)
			return
		}
		affected := 0
		for _, f := range locked {
			if f.Status == body.Status {
				continue
			}
			if err := findings.SetTx(r.Context(), tx, f, body.Status, note, actor, remote, ""); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			affected++
		}
		if err := tx.Commit(); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]int{"affected": affected})
	})
}
