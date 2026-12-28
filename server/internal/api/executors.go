package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"
	"unicode/utf8"

	"entgo.io/ent/dialect/sql"
	"github.com/google/uuid"

	"openxdr/server/ent"
	entasset "openxdr/server/ent/asset"
	entexecutor "openxdr/server/ent/executor"
	"openxdr/server/ent/integration"
	"openxdr/server/ent/integrationgroup"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/auth"
	"openxdr/server/internal/containment"
	integrationapi "openxdr/server/internal/integration"
	"openxdr/server/internal/response"
)

type executorRow struct {
	ID            uuid.UUID `json:"id"`
	IntegrationID uuid.UUID `json:"integrationId"`
	GroupID       uuid.UUID `json:"groupId"`
	AssetID       uuid.UUID `json:"assetId"`
	AssetHostname string    `json:"assetHostname"`
	// AlertIntegrationID 同一台 WAF 用来报告警的集成
	AlertIntegrationID *uuid.UUID `json:"alertIntegrationId"`
	Label              string     `json:"label"`
	Enabled            bool       `json:"enabled"`
	AIApprove          bool       `json:"aiApprove"`
	Online             bool       `json:"online"`
	LastSeenAt         *time.Time `json:"lastSeenAt"`
}

// Executors 外部执行器（WAF）配置：每个集成至多一个，保护一台主机。只有全局管理员能看能改
func Executors(db *ent.Client, hub *response.Hub, engine *containment.Engine) http.Handler {
	mux := http.NewServeMux()
	row := func(r *http.Request, x *ent.Executor) (executorRow, error) {
		out := executorRow{ID: x.ID, IntegrationID: x.IntegrationID, GroupID: x.GroupID, AssetID: x.AssetID, AlertIntegrationID: x.AlertIntegrationID, Label: x.Label,
			Enabled: x.Enabled, AIApprove: x.AiApprove, Online: containment.ExecutorOnline(x), LastSeenAt: x.LastSeenAt}
		a, err := db.Asset.Query().Where(entasset.IDEQ(x.AssetID)).Only(r.Context())
		if err != nil && !ent.IsNotFound(err) {
			return out, err
		}
		if a != nil {
			out.AssetHostname = a.Hostname
		}
		return out, nil
	}
	mux.HandleFunc("GET /api/executors", func(w http.ResponseWriter, r *http.Request) {
		rows, err := db.Executor.Query().Order(ent.Asc(entexecutor.FieldCreatedAt)).All(r.Context())
		if integrationFailure(w, err) {
			return
		}
		items := make([]executorRow, 0, len(rows))
		for _, x := range rows {
			item, err := row(r, x)
			if integrationFailure(w, err) {
				return
			}
			items = append(items, item)
		}
		// 公钥由管理员抄进执行器的配置：执行器不做首次信任
		integrationapi.JSON(w, 200, map[string]any{"enabled": engine != nil && engine.ExecutorsEnabled,
			"publicKey": base64.StdEncoding.EncodeToString(hub.SignerPublic()), "items": items})
	})
	mux.HandleFunc("PUT /api/executors/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, ok := integrationID(w, r)
		if !ok {
			return
		}
		var body struct {
			AssetID            uuid.UUID  `json:"assetId"`
			AlertIntegrationID *uuid.UUID `json:"alertIntegrationId"`
			Label              string     `json:"label"`
			Enabled            bool       `json:"enabled"`
			AIApprove          bool       `json:"aiApprove"`
		}
		if !integrationDecode(w, r, &body) {
			return
		}
		body.Label = containment.OneLine(body.Label)
		if n := utf8.RuneCountInString(body.Label); n == 0 || n > 100 {
			integrationapi.Error(w, 400, "invalid_argument", "请填写网站名，最多 100 字")
			return
		}
		tx, err := db.Tx(r.Context())
		if integrationFailure(w, err) {
			return
		}
		defer tx.Rollback()
		// 与集成的保存共用行锁：授权组不会在检查之后变掉
		i, err := tx.Integration.Query().Where(integration.IDEQ(id)).Where(func(s *sql.Selector) { s.ForUpdate() }).Only(r.Context())
		if integrationFailure(w, err) {
			return
		}
		grants, err := tx.IntegrationGroup.Query().Where(integrationgroup.IntegrationIDEQ(id)).All(r.Context())
		if integrationFailure(w, err) {
			return
		}
		if !slices.Contains(i.Scopes, integrationapi.ScopeActions) || len(grants) != 1 {
			integrationapi.Error(w, 400, "invalid_argument", "集成须授权 actions:execute 且恰好一个组")
			return
		}
		x, err := containment.SaveExecutor(r.Context(), tx, id, grants[0].GroupID, body.AssetID, body.AlertIntegrationID, body.Label, body.Enabled, body.AIApprove)
		switch {
		case errors.Is(err, containment.ErrExecutorBusy):
			integrationapi.Error(w, 409, "conflict", err.Error())
			return
		case errors.Is(err, containment.ErrExecutorAsset), errors.Is(err, containment.ErrExecutorSource):
			integrationapi.Error(w, 400, "invalid_argument", err.Error())
			return
		case ent.IsConstraintError(err):
			integrationapi.Error(w, 409, "conflict", "这个组已经有执行器")
			return
		case integrationFailure(w, err):
			return
		}
		details, _ := json.Marshal(body)
		if integrationFailure(w, audit.Checked(r.Context(), tx.AuditLog.Create(), audit.Actor(r.Context()), audit.RemoteAddr(r), "executor_saved", id.String(), string(details))) ||
			integrationFailure(w, tx.Commit()) {
			return
		}
		out, err := row(r, x)
		if integrationFailure(w, err) {
			return
		}
		integrationapi.JSON(w, 200, out)
	})
	mux.HandleFunc("DELETE /api/executors/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, ok := integrationID(w, r)
		if !ok {
			return
		}
		tx, err := db.Tx(r.Context())
		if integrationFailure(w, err) {
			return
		}
		defer tx.Rollback()
		err = containment.DeleteExecutor(r.Context(), tx, id)
		if errors.Is(err, containment.ErrExecutorBusy) {
			integrationapi.Error(w, 409, "conflict", err.Error())
			return
		}
		if integrationFailure(w, err) ||
			integrationFailure(w, audit.Checked(r.Context(), tx.AuditLog.Create(), audit.Actor(r.Context()), audit.RemoteAddr(r), "executor_deleted", id.String(), "")) ||
			integrationFailure(w, tx.Commit()) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if u := auth.From(r.Context()); u == nil || u.Role != "admin" {
			integrationapi.Error(w, 403, "forbidden", "仅全局管理员可管理执行器")
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// blockOptions 事件页手动封锁的候选：管理员所在组里已启用的执行器，以及本事件里出现过的公网地址
func blockOptions(db *ent.Client, engine *containment.Engine) http.HandlerFunc {
	type option struct {
		ID         uuid.UUID                    `json:"id"`
		Label      string                       `json:"label"`
		Online     bool                         `json:"online"`
		Candidates []containment.BlockCandidate `json:"candidates"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		incidentID, err := uuid.Parse(r.URL.Query().Get("incidentId"))
		if err != nil {
			http.Error(w, "无效的 incidentId", http.StatusBadRequest)
			return
		}
		if !incidentVisible(w, r, db, incidentID, "admin") {
			return
		}
		out := []option{}
		if engine != nil && engine.ExecutorsEnabled {
			s, ok := requireScope(w, r, db, "admin")
			if !ok {
				return
			}
			q := db.Executor.Query().Where(entexecutor.EnabledEQ(true))
			if !s.all {
				q.Where(entexecutor.GroupIDIn(s.groups...))
			}
			rows, err := q.Order(ent.Asc(entexecutor.FieldCreatedAt)).All(r.Context())
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			owners, err := containment.LoadAddressOwners(r.Context(), db)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			for _, x := range rows {
				candidates, err := engine.BlockCandidates(r.Context(), x, incidentID, owners)
				if err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				if len(candidates) > 0 {
					out = append(out, option{x.ID, x.Label, containment.ExecutorOnline(x), candidates})
				}
			}
		}
		writeJSON(w, map[string]any{"executors": out, "hours": containment.BlockHours, "defaultHours": containment.DefaultBlockHours})
	}
}

// proposeBlock 组管理员手动提出封锁，之后照样要在自主响应页批准
func proposeBlock(db *ent.Client, engine *containment.Engine) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			IncidentID uuid.UUID `json:"incidentId"`
			ExecutorID uuid.UUID `json:"executorId"`
			Address    string    `json:"address"`
			Hours      int       `json:"hours"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body) != nil {
			http.Error(w, "请求无效", http.StatusBadRequest)
			return
		}
		if !incidentVisible(w, r, db, body.IncidentID, "admin") {
			return
		}
		if engine == nil {
			http.Error(w, "未开启 RESPONSE_ENABLED，不能执行处置", http.StatusConflict)
			return
		}
		x, err := db.Executor.Get(r.Context(), body.ExecutorID)
		if ent.IsNotFound(err) {
			http.Error(w, "执行器不存在", http.StatusNotFound)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if !requireGroup(w, r, db, x.GroupID, "admin") {
			return
		}
		c, err := engine.ProposeBlock(r.Context(), x.ID, body.IncidentID, body.Address, body.Hours, auth.From(r.Context()).Username)
		if errors.Is(err, containment.ErrBlockRejected) || errors.Is(err, containment.ErrExecutorOff) {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		audit.Log(r.Context(), db, r, "containment_block_requested", c.ID.String(), c.Kind+" "+c.Target)
		s, _ := scopeOf(r.Context(), db, "viewer")
		rows, err := containmentRows(r, db, engine, s, []*ent.Containment{c})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, rows[0])
	}
}
