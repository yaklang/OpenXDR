package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"unicode/utf8"

	"github.com/google/uuid"

	"openxdr/server/ent"
	entasset "openxdr/server/ent/asset"
	entgateway "openxdr/server/ent/gateway"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/auth"
	"openxdr/server/internal/containment"
	integrationapi "openxdr/server/internal/integration"
)

type gatewayRow struct {
	ID                  uuid.UUID   `json:"id"`
	GroupID             uuid.UUID   `json:"groupId"`
	AssetID             uuid.UUID   `json:"assetId"`
	AssetHostname       string      `json:"assetHostname"`
	Label               string      `json:"label"`
	AlertIntegrationIDs []uuid.UUID `json:"alertIntegrationIds"`
	Enabled             bool        `json:"enabled"`
	AIApprove           bool        `json:"aiApprove"`
	TrustForwarded      bool        `json:"trustForwarded"`
	Online              bool        `json:"online"`
	// Unavailable 现在不能封的原因码：off / disabled / offline / removed / no_lease，能封为空
	Unavailable string `json:"unavailable,omitempty"`
}

// Gateways 公网入口上的封锁点。只有全局管理员能看能改
func Gateways(db *ent.Client, engine *containment.Engine) http.Handler {
	mux := http.NewServeMux()
	row := func(r *http.Request, g *ent.Gateway) (gatewayRow, error) {
		out := gatewayRow{ID: g.ID, GroupID: g.GroupID, AssetID: g.AssetID, Label: g.Label, AlertIntegrationIDs: g.AlertIntegrationIds,
			Enabled: g.Enabled, AIApprove: g.AiApprove, TrustForwarded: g.TrustForwarded}
		a, err := db.Asset.Query().Where(entasset.IDEQ(g.AssetID)).Only(r.Context())
		if err != nil && !ent.IsNotFound(err) {
			return out, err
		}
		if a != nil {
			out.AssetHostname = a.Hostname
		}
		if out.Online, err = engine.GatewayOnline(r.Context(), g); err != nil {
			return out, err
		}
		out.Unavailable, err = engine.GatewayReady(r.Context(), g)
		return out, err
	}
	mux.HandleFunc("GET /api/gateways", func(w http.ResponseWriter, r *http.Request) {
		rows, err := db.Gateway.Query().Order(ent.Asc(entgateway.FieldCreatedAt)).All(r.Context())
		if integrationFailure(w, err) {
			return
		}
		items := make([]gatewayRow, 0, len(rows))
		for _, g := range rows {
			item, err := row(r, g)
			if integrationFailure(w, err) {
				return
			}
			items = append(items, item)
		}
		integrationapi.JSON(w, 200, map[string]any{"items": items})
	})
	save := func(w http.ResponseWriter, r *http.Request, id *uuid.UUID) {
		var body containment.GatewayInput
		if !integrationDecode(w, r, &body) {
			return
		}
		body.Label = containment.OneLine(body.Label)
		if n := utf8.RuneCountInString(body.Label); n == 0 || n > 100 || len(body.AlertIntegrationIDs) > 10 {
			integrationapi.Error(w, 400, "invalid_argument", "请填写名称（最多 100 字），证据来源最多 10 个")
			return
		}
		tx, err := db.Tx(r.Context())
		if integrationFailure(w, err) {
			return
		}
		defer tx.Rollback()
		g, err := containment.SaveGateway(r.Context(), tx, id, body)
		switch {
		case errors.Is(err, containment.ErrGatewayBusy):
			integrationapi.Error(w, 409, "conflict", err.Error())
			return
		case errors.Is(err, containment.ErrGatewayAsset), errors.Is(err, containment.ErrGatewaySource):
			integrationapi.Error(w, 400, "invalid_argument", err.Error())
			return
		case ent.IsConstraintError(err):
			integrationapi.Error(w, 409, "conflict", "这台主机已经是封锁点")
			return
		case integrationFailure(w, err):
			return
		}
		details, _ := json.Marshal(body)
		if integrationFailure(w, audit.Checked(r.Context(), tx.AuditLog.Create(), audit.Actor(r.Context()), audit.RemoteAddr(r), "gateway_saved", g.ID.String(), string(details))) ||
			integrationFailure(w, tx.Commit()) {
			return
		}
		out, err := row(r, g)
		if integrationFailure(w, err) {
			return
		}
		integrationapi.JSON(w, 200, out)
	}
	mux.HandleFunc("POST /api/gateways", func(w http.ResponseWriter, r *http.Request) { save(w, r, nil) })
	mux.HandleFunc("PUT /api/gateways/{id}", func(w http.ResponseWriter, r *http.Request) {
		if id, ok := integrationID(w, r); ok {
			save(w, r, &id)
		}
	})
	mux.HandleFunc("DELETE /api/gateways/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, ok := integrationID(w, r)
		if !ok {
			return
		}
		tx, err := db.Tx(r.Context())
		if integrationFailure(w, err) {
			return
		}
		defer tx.Rollback()
		err = containment.DeleteGateway(r.Context(), tx, id)
		if errors.Is(err, containment.ErrGatewayBusy) {
			integrationapi.Error(w, 409, "conflict", err.Error())
			return
		}
		if integrationFailure(w, err) ||
			integrationFailure(w, audit.Checked(r.Context(), tx.AuditLog.Create(), audit.Actor(r.Context()), audit.RemoteAddr(r), "gateway_deleted", id.String(), "")) ||
			integrationFailure(w, tx.Commit()) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if u := auth.From(r.Context()); u == nil || u.Role != "admin" {
			integrationapi.Error(w, 403, "forbidden", "仅全局管理员可管理网关封锁点")
			return
		}
		mux.ServeHTTP(w, r)
	})
}
