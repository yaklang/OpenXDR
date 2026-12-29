package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"entgo.io/ent/dialect/sql"
	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/asset"
	"openxdr/server/ent/executor"
	"openxdr/server/ent/group"
	"openxdr/server/ent/integration"
	"openxdr/server/ent/integrationgroup"
	"openxdr/server/ent/linkcode"
	"openxdr/server/ent/productlink"
	"openxdr/server/ent/trafficsource"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/auth"
	"openxdr/server/internal/containment"
	iapi "openxdr/server/internal/integration"
)

// Links 管理端使用浏览器身份。兑换入口单独挂在公开路由下，不能继承会话权限。
type Links struct {
	Traffic          *Traffic
	Origin           func(context.Context) string
	PublicKey        []byte
	Engine           *containment.Engine
	ConnectorEnabled func() bool
	mu               sync.Mutex
	attempts         map[string]linkWindow
}
type linkWindow struct {
	until time.Time
	count int
}

func (l *Links) MapPublic(mux *http.ServeMux, svc *iapi.Service) {
	mux.HandleFunc("POST /api/integration/v1/link", l.Exchange)
	svc.PlatformOrigin = l.Origin
	if l.Engine != nil {
		svc.Actions = l.Engine
	}
}

func (l *Links) MapAdmin(routes *http.ServeMux) {
	admin := l.Admin()
	routes.Handle("/api/links", admin)
	routes.Handle("/api/links/", admin)
	integrations := Integrations(l.Traffic.DB, l.Traffic.Vault, l.Traffic.Allow)
	routes.Handle("/api/system-integrations", integrations)
	routes.Handle("/api/system-integrations/", integrations)
}

func (l *Links) Admin() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/links", l.list)
	mux.HandleFunc("POST /api/links", l.register)
	mux.HandleFunc("DELETE /api/links/{id}", l.remove)
	mux.HandleFunc("POST /api/links/codes", l.issue)
	mux.HandleFunc("DELETE /api/links/codes/{id}", l.remove)
	mux.HandleFunc("POST /api/links/{id}/check", l.check)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Request-ID", uuid.NewString())
		if u := auth.From(r.Context()); u == nil || u.Role != "admin" {
			iapi.Error(w, 403, "forbidden", "仅全局管理员可管理产品对接")
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// PlatformOrigin 只接受管理员设置的控制台 HTTPS 源，不信任请求的 Host。
func PlatformOrigin(raw string) string {
	raw = strings.TrimSpace(raw)
	u, err := iapi.ValidateTarget(raw)
	if err != nil || u.ForceQuery || strings.Contains(raw, "#") || (u.Path != "" && u.EscapedPath() != "/") {
		return ""
	}
	return "https://" + u.Host
}

var (
	errLinkInput       = errors.New("对接参数无效")
	errLinkConflict    = errors.New("已有同类对接或配置已改变")
	errLinkUnavailable = errors.New("接入服务不可用")
	errLinkCode        = errors.New("接入码无效")
)

func linkError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errLinkInput), errors.Is(err, containment.ErrExecutorAsset), errors.Is(err, containment.ErrExecutorSource):
		iapi.Error(w, 400, "invalid_argument", "请检查产品、能力、资产组和授权")
	case errors.Is(err, errLinkCode):
		iapi.Error(w, 401, "invalid_code", "接入码无效")
	case errors.Is(err, errLinkConflict), ent.IsConstraintError(err), errors.Is(err, containment.ErrExecutorBusy):
		iapi.Error(w, 409, "conflict", errLinkConflict.Error())
	case ent.IsNotFound(err):
		iapi.Error(w, 400, "invalid_argument", "对接资源不可用")
	default:
		iapi.Error(w, 503, "unavailable", errLinkUnavailable.Error())
	}
}

func linkBody(w http.ResponseWriter, r *http.Request, out any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	if dec.Decode(out) != nil || dec.Decode(new(any)) != io.EOF {
		linkError(w, errLinkInput)
		return false
	}
	return true
}
func linkLock(s *sql.Selector) { s.ForUpdate() }

func linkCommit(r *http.Request, tx *ent.Tx, action string, id uuid.UUID, detail string) error {
	if err := audit.Checked(r.Context(), tx.AuditLog.Create(), audit.Actor(r.Context()), audit.RemoteAddr(r), action, id.String(), detail); err != nil {
		return err
	}
	return tx.Commit()
}

func validCapabilities(product string, caps []string) bool {
	allowed := map[string][]string{"waf": {"alerts", "actions"}, "ndr": {"alerts", "intel", "lookup"}}[product]
	if len(caps) == 0 || len(caps) > len(allowed) {
		return false
	}
	for i, c := range caps {
		if !slices.Contains(allowed, c) || slices.Contains(caps[:i], c) {
			return false
		}
	}
	return true
}
func linkName(s string) string {
	if utf8.RuneCountInString(s) > 100 {
		return ""
	}
	return containment.OneLine(s)
}

// 同时锁住身份，防止高级设置在授权检查与登记之间改组或改权限。
func linkIdentity(ctx context.Context, tx *ent.Tx, id, gid uuid.UUID, actions bool) (*ent.Integration, error) {
	i, err := tx.Integration.Query().Where(integration.IDEQ(id), linkLock).Only(ctx)
	if err != nil {
		return nil, err
	}
	grants, err := tx.IntegrationGroup.Query().Where(integrationgroup.IntegrationIDEQ(id)).All(ctx)
	if err != nil {
		return nil, err
	}
	if len(grants) != 1 || grants[0].GroupID != gid || !iapi.ValidScopes(i.Scopes) || iapi.ActionsConflict(i.Scopes) || slices.Contains(i.Scopes, iapi.ScopeActions) != actions {
		return nil, errLinkInput
	}
	return i, nil
}
func (l *Links) register(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Product, Name                                   string
		GroupID                                         uuid.UUID
		AlertIntegrationID, ExecutorID, TrafficSourceID *uuid.UUID
	}
	if !linkBody(w, r, &b) {
		return
	}
	b.Name = linkName(b.Name)
	if b.Name == "" || b.Product != "ndr" && b.Product != "waf" || b.AlertIntegrationID == nil && b.ExecutorID == nil && b.TrafficSourceID == nil ||
		b.Product == "ndr" && b.ExecutorID != nil || b.Product == "waf" && b.TrafficSourceID != nil {
		linkError(w, errLinkInput)
		return
	}
	ctx := r.Context()
	tx, err := l.Traffic.DB.Tx(ctx)
	if err != nil {
		linkError(w, err)
		return
	}
	defer tx.Rollback()
	if _, err = tx.Group.Query().Where(group.IDEQ(b.GroupID), linkLock).Only(ctx); err != nil {
		linkError(w, err)
		return
	}
	if b.AlertIntegrationID != nil {
		i, err := linkIdentity(ctx, tx, *b.AlertIntegrationID, b.GroupID, false)
		if err != nil {
			linkError(w, err)
			return
		}
		if !slices.Contains(i.Scopes, "events:write") && !(b.Product == "ndr" && slices.Contains(i.Scopes, "intel:read")) {
			linkError(w, errLinkInput)
			return
		}
	}
	if b.ExecutorID != nil {
		if _, err = linkIdentity(ctx, tx, *b.ExecutorID, b.GroupID, true); err != nil {
			linkError(w, err)
			return
		}
		if _, err = tx.Executor.Query().Where(executor.IntegrationIDEQ(*b.ExecutorID), executor.GroupIDEQ(b.GroupID), linkLock).Only(ctx); err != nil {
			linkError(w, err)
			return
		}
	}
	if b.TrafficSourceID != nil {
		if _, err = tx.TrafficSource.Query().Where(trafficsource.IDEQ(*b.TrafficSourceID), trafficsource.GroupIDEQ(b.GroupID), linkLock).Only(ctx); err != nil {
			linkError(w, err)
			return
		}
	}
	row, err := tx.ProductLink.Create().SetName(b.Name).SetProduct(b.Product).SetGroupID(b.GroupID).SetNillableAlertIntegrationID(b.AlertIntegrationID).SetNillableExecutorID(b.ExecutorID).SetNillableTrafficSourceID(b.TrafficSourceID).Save(ctx)
	if err == nil {
		err = linkCommit(r, tx, "link_registered", row.ID, b.Product)
	}
	if err != nil {
		linkError(w, err)
		return
	}
	iapi.JSON(w, 201, map[string]any{"id": row.ID})
}

func (l *Links) remove(w http.ResponseWriter, r *http.Request) {
	id, ok := integrationID(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	tx, err := l.Traffic.DB.Tx(ctx)
	if err != nil {
		linkError(w, err)
		return
	}
	defer tx.Rollback()
	action := "link_removed"
	if strings.HasPrefix(r.URL.Path, "/api/links/codes/") {
		action = "link_code_revoked"
		err = tx.LinkCode.UpdateOneID(id).Where(linkcode.UsedAtIsNil(), linkcode.RevokedAtIsNil()).SetRevokedAt(time.Now()).Exec(ctx)
	} else {
		err = tx.ProductLink.DeleteOneID(id).Exec(ctx)
	}
	if err == nil {
		err = linkCommit(r, tx, action, id, "")
	}
	if err != nil {
		linkError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type linkHeader struct {
	URL          string   `json:"u"`
	Product      string   `json:"p"`
	Capabilities []string `json:"c"`
}
type codeRequest struct {
	Product, Name   string
	GroupID         uuid.UUID
	Capabilities    []string
	AssetID, LinkID *uuid.UUID
}

func (l *Links) issue(w http.ResponseWriter, r *http.Request) {
	var b codeRequest
	if !linkBody(w, r, &b) {
		return
	}
	b.Name = linkName(b.Name)
	if b.Name == "" || !validCapabilities(b.Product, b.Capabilities) {
		linkError(w, errLinkInput)
		return
	}
	ctx := r.Context()
	origin := l.Origin(ctx)
	if origin == "" || l.Traffic.Vault == nil || slices.Contains(b.Capabilities, "actions") && len(l.PublicKey) == 0 {
		linkError(w, errLinkUnavailable)
		return
	}
	tx, err := l.Traffic.DB.Tx(ctx)
	if err != nil {
		linkError(w, err)
		return
	}
	defer tx.Rollback()
	if _, err = tx.Group.Query().Where(group.IDEQ(b.GroupID), linkLock).Only(ctx); err != nil {
		linkError(w, err)
		return
	}
	x, err := tx.ProductLink.Query().Where(productlink.ProductEQ(b.Product), productlink.GroupIDEQ(b.GroupID), linkLock).Only(ctx)
	if err != nil && !ent.IsNotFound(err) {
		linkError(w, err)
		return
	}
	if b.LinkID != nil && (x == nil || x.ID != *b.LinkID) {
		linkError(w, errLinkInput)
		return
	}
	if x != nil && b.LinkID == nil {
		linkError(w, errLinkConflict)
		return
	}
	needsHost := slices.Contains(b.Capabilities, "actions") && (x == nil || x.ExecutorID == nil)
	needsLookup := slices.Contains(b.Capabilities, "lookup") && (x == nil || x.TrafficSourceID == nil)
	if needsHost || needsLookup {
		var exists bool
		if needsHost {
			exists, err = tx.Executor.Query().Where(executor.GroupIDEQ(b.GroupID)).Exist(ctx)
		} else {
			exists, err = tx.TrafficSource.Query().Where(trafficsource.GroupIDEQ(b.GroupID)).Exist(ctx)
		}
		if err != nil {
			linkError(w, err)
			return
		}
		if exists {
			iapi.Error(w, 409, "conflict", "请先登记该组已有的执行器或回查源")
			return
		}
	}
	if needsHost != (b.AssetID != nil) {
		linkError(w, errLinkInput)
		return
	}
	if needsHost {
		if _, err = tx.Asset.Query().Where(asset.IDEQ(*b.AssetID), asset.GroupIDEQ(b.GroupID), asset.RetiredAtIsNil()).Only(ctx); err != nil {
			linkError(w, err)
			return
		}
	}
	secret := make([]byte, 32)
	if _, err = rand.Read(secret); err != nil {
		linkError(w, err)
		return
	}
	digest := sha256.Sum256(secret)
	c, err := tx.LinkCode.Create().SetName(b.Name).SetDigest(digest[:]).SetProduct(b.Product).SetCapabilities(b.Capabilities).
		SetGroupID(b.GroupID).SetIssuerID(auth.From(ctx).ID).SetExpiresAt(time.Now().UTC().Add(15 * time.Minute)).
		SetNillableAssetID(b.AssetID).SetNillableLinkID(b.LinkID).Save(ctx)
	if err == nil {
		err = linkCommit(r, tx, "link_code_issued", c.ID, b.Product+" "+b.GroupID.String()+" "+strings.Join(b.Capabilities, ","))
	}
	if err != nil {
		linkError(w, err)
		return
	}
	header, _ := json.Marshal(linkHeader{origin, b.Product, b.Capabilities})
	encode := base64.RawURLEncoding.EncodeToString
	iapi.JSON(w, 201, map[string]any{"id": c.ID, "code": "oxl1." + encode(header) + "." + c.ID.String() + "." + encode(secret), "expiresAt": c.ExpiresAt})
}

func deleteGroupLinks(r *http.Request, tx *ent.Tx, gid uuid.UUID) error {
	ctx := r.Context()
	if _, err := tx.ProductLink.Delete().Where(productlink.GroupIDEQ(gid)).Exec(ctx); err != nil {
		return err
	}
	ids, err := tx.LinkCode.Query().Where(linkcode.GroupIDEQ(gid), linkcode.UsedAtIsNil(), linkcode.RevokedAtIsNil(), linkLock).IDs(ctx)
	if err != nil {
		return err
	}
	if len(ids) > 0 {
		if err = tx.LinkCode.Update().Where(linkcode.IDIn(ids...)).SetRevokedAt(time.Now()).Exec(ctx); err != nil {
			return err
		}
		for _, id := range ids {
			if err = audit.Checked(ctx, tx.AuditLog.Create(), audit.Actor(ctx), audit.RemoteAddr(r), "link_code_revoked", id.String(), "group_deleted"); err != nil {
				return err
			}
		}
	}
	return deleteGroupTrafficSource(r, tx, gid)
}
