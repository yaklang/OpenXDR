package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/executor"
	"openxdr/server/ent/group"
	"openxdr/server/ent/integrationtoken"
	"openxdr/server/ent/linkcode"
	"openxdr/server/ent/productlink"
	"openxdr/server/ent/trafficsource"
	"openxdr/server/ent/user"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/containment"
	iapi "openxdr/server/internal/integration"
)

type lookupInput struct{ URL, Token, CA string }
type exchangeRequest struct {
	Code, Product, Name, Version string
	Lookup                       *lookupInput
}
type linkGrant struct {
	Capabilities  []string  `json:"capabilities"`
	IntegrationID uuid.UUID `json:"integrationId"`
	Token         string    `json:"token"`
	Scopes        []string  `json:"scopes"`
	ExpiresAt     time.Time `json:"expiresAt"`
}
type exchangeResult struct {
	PlatformURL string            `json:"platformUrl"`
	Group       map[string]any    `json:"group"`
	Grants      []linkGrant       `json:"grants"`
	Executor    map[string]any    `json:"executor,omitempty"`
	Lookup      map[string]string `json:"lookup,omitempty"`
}

// 来源取 realip 处理后的对端，不直接信任客户端传来的转发头。
func (l *Links) allowed(remote string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.attempts == nil {
		l.attempts = make(map[string]linkWindow)
	}
	a := l.attempts[remote]
	if !a.until.After(now) {
		if len(l.attempts) >= 4096 {
			for k, v := range l.attempts {
				if !v.until.After(now) {
					delete(l.attempts, k)
				}
			}
			if len(l.attempts) >= 4096 {
				return false
			}
		}
		a = linkWindow{until: now.Add(time.Minute)}
	}
	if a.count >= 20 {
		return false
	}
	a.count++
	l.attempts[remote] = a
	return true
}

func (l *Links) Exchange(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Request-ID", uuid.NewString())
	if !l.allowed(audit.RemoteAddr(r), time.Now()) {
		w.Header().Set("Retry-After", "60")
		iapi.Error(w, 429, "rate_limited", "请求过多")
		return
	}
	var b exchangeRequest
	if !linkBody(w, r, &b) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	parts := strings.SplitN(b.Code, ".", 4)
	var id uuid.UUID
	var secret string
	if len(parts) == 4 && parts[0] == "oxl1" && parts[1] != "" {
		id, _ = uuid.Parse(parts[2])
		secret = parts[3]
	}
	result, err := l.redeem(r.WithContext(ctx), id, secret, b)
	if err != nil {
		// 失败审计在业务事务回滚后写，绝不记录请求体、URL、令牌或底层错误详情。
		logCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		audit.Log(logCtx, l.Traffic.DB, r, "link_code_failed", id.String(), "")
		linkError(w, err)
		return
	}
	iapi.JSON(w, 200, result)
}

func (l *Links) redeem(r *http.Request, id uuid.UUID, secret string, b exchangeRequest) (*exchangeResult, error) {
	if id == uuid.Nil {
		return nil, errLinkCode
	}
	ctx := r.Context()
	origin := l.Origin(ctx)
	if l.Traffic.Vault == nil || origin == "" {
		return nil, errLinkUnavailable
	}
	tx, err := l.Traffic.DB.Tx(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	// 与删除资产组的锁顺序一致。预读只定位签发人与组，授权、次数和状态在锁住码后重新检查。
	meta, err := tx.LinkCode.Query().Where(linkcode.IDEQ(id)).Select(linkcode.FieldGroupID, linkcode.FieldIssuerID).Only(ctx)
	if ent.IsNotFound(err) {
		return nil, errLinkCode
	}
	if err != nil {
		return nil, err
	}
	if _, err = tx.User.Query().Where(user.IDEQ(meta.IssuerID), user.RoleEQ("admin"), linkLock).Only(ctx); err != nil {
		if ent.IsNotFound(err) {
			return nil, errLinkCode
		}
		return nil, err
	}
	g, err := tx.Group.Query().Where(group.IDEQ(meta.GroupID), linkLock).Only(ctx)
	if ent.IsNotFound(err) {
		return nil, errLinkCode
	}
	if err != nil {
		return nil, err
	}
	c, err := tx.LinkCode.Query().Where(linkcode.IDEQ(id), linkcode.GroupIDEQ(g.ID), linkcode.IssuerIDEQ(meta.IssuerID), linkLock).Only(ctx)
	if ent.IsNotFound(err) {
		return nil, errLinkCode
	}
	if err != nil {
		return nil, err
	}
	if c.Attempts >= 5 || c.UsedAt != nil || c.RevokedAt != nil || !c.ExpiresAt.After(time.Now()) {
		return nil, errLinkCode
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(secret)
	digest := sha256.Sum256(raw)
	if err != nil || len(secret) != 43 || len(raw) != 32 || subtle.ConstantTimeCompare(digest[:], c.Digest) != 1 {
		// 此时没有业务写入。仍持有码行锁，单独提交计数，避免回滚丢失或第六次抢先兑换。
		save, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		if err = tx.LinkCode.UpdateOne(c).AddAttempts(1).Exec(save); err != nil {
			return nil, err
		}
		if err = tx.Commit(); err != nil {
			return nil, err
		}
		return nil, errLinkCode
	}
	caps := c.Capabilities
	if !validCapabilities(c.Product, caps) || b.Product != c.Product || linkName(b.Name) == "" {
		return nil, errLinkInput
	}
	lookup := slices.Contains(caps, "lookup")
	if b.Lookup != nil && !lookup || lookup && len(caps) == 1 && b.Lookup == nil {
		return nil, errLinkInput
	}
	var link *ent.ProductLink
	if c.LinkID == nil {
		link, err = tx.ProductLink.Create().SetName(c.Name).SetGroupID(g.ID).SetProduct(c.Product).Save(ctx)
	} else {
		link, err = tx.ProductLink.Query().Where(productlink.IDEQ(*c.LinkID), productlink.ProductEQ(c.Product), productlink.GroupIDEQ(g.ID), linkLock).Only(ctx)
		if ent.IsNotFound(err) {
			return nil, errLinkConflict
		}
	}
	if err != nil {
		return nil, err
	}
	out := &exchangeResult{PlatformURL: origin, Group: map[string]any{"id": g.ID, "name": g.Name}, Grants: []linkGrant{}}
	var readCaps, scopes []string
	for _, capability := range caps {
		switch capability {
		case "alerts":
			readCaps = append(readCaps, capability)
			scopes = append(scopes, "events:write")
		case "intel":
			readCaps = append(readCaps, capability)
			scopes = append(scopes, "intel:read")
		}
	}
	if len(scopes) > 0 {
		grant, err := grantLink(ctx, tx, c, link.AlertIntegrationID, readCaps, scopes)
		if err != nil {
			return nil, err
		}
		link.AlertIntegrationID = &grant.IntegrationID
		out.Grants = append(out.Grants, grant)
	}
	if slices.Contains(caps, "actions") {
		if (link.ExecutorID == nil) != (c.AssetID != nil) {
			return nil, errLinkConflict
		}
		if len(l.PublicKey) == 0 {
			return nil, errLinkUnavailable
		}
		grant, err := grantLink(ctx, tx, c, link.ExecutorID, []string{"actions"}, []string{iapi.ScopeActions})
		if err != nil {
			return nil, err
		}
		link.ExecutorID = &grant.IntegrationID
		out.Grants = append(out.Grants, grant)
		out.Executor = map[string]any{"executorId": grant.IntegrationID, "groupId": g.ID, "publicKey": base64.StdEncoding.EncodeToString(l.PublicKey)}
	}
	if link.ExecutorID != nil {
		if err = bindLinkExecutor(ctx, tx, link, c); err != nil {
			return nil, err
		}
	}
	if lookup {
		status := "skipped"
		if b.Lookup != nil {
			link.TrafficSourceID, err = l.linkLookup(ctx, tx, link, *b.Lookup, c.IssuerID)
			if err != nil {
				return nil, err
			}
			status = "pending"
		}
		out.Lookup = map[string]string{"status": status}
	}
	if err = tx.ProductLink.UpdateOne(link).SetNillableAlertIntegrationID(link.AlertIntegrationID).SetNillableExecutorID(link.ExecutorID).SetNillableTrafficSourceID(link.TrafficSourceID).Exec(ctx); err != nil {
		return nil, err
	}
	now := time.Now()
	if !now.Before(c.ExpiresAt) {
		return nil, errLinkCode
	}
	if err = tx.LinkCode.UpdateOne(c).SetUsedAt(now).Exec(ctx); err != nil {
		return nil, err
	}
	return out, linkCommit(r, tx, "link_code_redeemed", c.ID, link.ID.String())
}

func grantLink(ctx context.Context, tx *ent.Tx, c *ent.LinkCode, existing *uuid.UUID, caps, scopes []string) (linkGrant, error) {
	grant := linkGrant{Capabilities: caps, Scopes: scopes}
	body := integrationInput{Name: c.Name, Purpose: c.Product, OwnerID: c.IssuerID, Enabled: true, GroupIDs: []uuid.UUID{c.GroupID}, Scopes: scopes}
	actions := slices.Contains(scopes, iapi.ScopeActions)
	var i *ent.Integration
	var err error
	if existing != nil {
		i, err = linkIdentity(ctx, tx, *existing, c.GroupID, actions)
		if err != nil {
			return grant, err
		}
		body.Scopes = slices.Clone(i.Scopes)
		for _, s := range scopes {
			if !slices.Contains(body.Scopes, s) {
				body.Scopes = append(body.Scopes, s)
			}
		}
	}
	if validateIntegration(&body) != "" {
		return grant, errLinkInput
	}
	if i == nil {
		i, err = tx.Integration.Create().SetName(body.Name).SetPurpose(body.Purpose).SetOwnerID(body.OwnerID).SetEnabled(true).SetScopes(body.Scopes).Save(ctx)
		if err != nil {
			return grant, err
		}
		if err = tx.IntegrationGroup.Create().SetIntegrationID(i.ID).SetGroupID(c.GroupID).Exec(ctx); err != nil {
			return grant, err
		}
	} else {
		if !slices.Equal(i.Scopes, body.Scopes) {
			if err = tx.Integration.UpdateOne(i).SetScopes(body.Scopes).AddPermissionVersion(1).Exec(ctx); err != nil {
				return grant, err
			}
		}
		if err = rotateScopes(ctx, tx, i.ID, scopes); err != nil {
			return grant, err
		}
	}
	row, plain, err := issueIntegrationToken(ctx, tx, i.ID, scopes, 365)
	if err != nil {
		return grant, err
	}
	grant.IntegrationID = i.ID
	grant.Token = plain
	grant.ExpiresAt = row.ExpiresAt.UTC()
	return grant, nil
}

// 旧令牌同时承载其他能力时只收回本次轮换的权限，其余能力继续使用原令牌。
func rotateScopes(ctx context.Context, tx *ent.Tx, id uuid.UUID, scopes []string) error {
	tokens, err := tx.IntegrationToken.Query().Where(integrationtoken.IntegrationIDEQ(id), integrationtoken.RevokedEQ(false), linkLock).All(ctx)
	if err != nil {
		return err
	}
	for _, tok := range tokens {
		left := slices.DeleteFunc(slices.Clone(tok.Scopes), func(s string) bool { return slices.Contains(scopes, s) })
		if len(left) == len(tok.Scopes) {
			continue
		}
		update := tx.IntegrationToken.UpdateOne(tok)
		if len(left) == 0 {
			update.SetRevoked(true)
		} else {
			update.SetScopes(left)
		}
		if err = update.Exec(ctx); err != nil {
			return err
		}
	}
	return nil
}

func (l *Links) linkLookup(ctx context.Context, tx *ent.Tx, link *ent.ProductLink, b lookupInput, issuer uuid.UUID) (*uuid.UUID, error) {
	b.URL = strings.TrimSpace(b.URL)
	b.Token = strings.TrimSpace(b.Token)
	if !validTrafficURL(b.URL) || !validTrafficCA(&b.CA) || !validTrafficToken(b.Token) {
		return nil, errLinkInput
	}
	var old *ent.TrafficSource
	var err error
	id := uuid.New()
	if link.TrafficSourceID != nil {
		id = *link.TrafficSourceID
		old, err = tx.TrafficSource.Query().Where(trafficsource.IDEQ(id), trafficsource.GroupIDEQ(link.GroupID), linkLock).Only(ctx)
		if err != nil {
			return nil, err
		}
	}
	sealed, hint, err := sealTrafficToken(l.Traffic.Vault, id, b.Token)
	if err != nil {
		return nil, err
	}
	if old == nil {
		err = tx.TrafficSource.Create().SetID(id).SetGroupID(link.GroupID).SetName(link.Name).SetURL(b.URL).SetCa(b.CA).SetSecret(sealed).SetTokenHint(hint).SetCreatedBy(issuer.String()).SetEnabled(false).Exec(ctx)
	} else {
		upd := tx.TrafficSource.UpdateOne(old).SetURL(b.URL).SetCa(b.CA).SetSecret(sealed).SetTokenHint(hint).
			SetActivityStatus("").ClearActivityCheckedAt().SetActivityError("")
		if old.URL != b.URL || old.Ca != b.CA {
			upd.SetEnabled(false).ClearLastSuccessAt().ClearLastErrorAt().SetLastError("")
		}
		err = upd.Exec(ctx)
	}
	return &id, err
}

// 分步接入时，等两个身份都存在再补告警来源。管理员另配的来源优先。
func bindLinkExecutor(ctx context.Context, tx *ent.Tx, link *ent.ProductLink, c *ent.LinkCode) error {
	id := *link.ExecutorID
	if c.AssetID != nil {
		_, err := containment.SaveExecutor(ctx, tx, id, link.GroupID, *c.AssetID, link.AlertIntegrationID, c.Name, true, false)
		return err
	}
	x, err := tx.Executor.Query().Where(executor.IntegrationIDEQ(id), executor.GroupIDEQ(link.GroupID), linkLock).Only(ctx)
	if err != nil {
		return err
	}
	if link.AlertIntegrationID == nil || x.AlertIntegrationID != nil {
		return nil
	}
	_, err = containment.SaveExecutor(ctx, tx, id, x.GroupID, x.AssetID, link.AlertIntegrationID, x.Label, x.Enabled, x.AiApprove)
	return err
}
