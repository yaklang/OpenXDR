//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"openxdr/server/ent"
	"openxdr/server/ent/auditlog"
	"openxdr/server/ent/hook"
	"openxdr/server/internal/facts"
	"openxdr/server/internal/testdb"
)

func TestIntentRegistrationEndpoint(t *testing.T) {
	ctx, db := testdb.New(t)
	owner := db.User.Create().SetUsername("owner").SetRole("admin").SetPasswordHash("unused").SaveX(ctx)
	group := db.Group.Create().SetName("ops").SaveX(ctx)
	foreignGroup := db.Group.Create().SetName("other").SaveX(ctx)
	host := db.Asset.Create().SetHostname("ops-node").SetGroupID(group.ID).SaveX(ctx)
	foreign := db.Asset.Create().SetHostname("other-node").SetGroupID(foreignGroup.ID).SaveX(ctx)
	scopes := []string{"intents:write"}
	integration := db.Integration.Create().SetName("ops").SetPurpose("维护登记").SetEnabled(true).SetOwnerID(owner.ID).SetScopes(scopes).SaveX(ctx)
	holder := "integration:" + integration.ID.String()
	db.IntegrationGroup.Create().SetIntegrationID(integration.ID).SetGroupID(group.ID).ExecX(ctx)
	token := "oxi_" + strings.Repeat("t", 43)
	db.IntegrationToken.Create().SetIntegrationID(integration.ID).SetPrefix("oxi_t").SetTokenHash(TokenHash(token)).SetScopes(scopes).SetExpiresAt(time.Now().Add(time.Hour)).ExecX(ctx)
	const fingerprint = "SHA256:test-fixture"
	db.Fact.Create().SetKind("key").SetSubject(fingerprint).SetHolder(holder).SetContent("巡检钥匙").SetCreatedBy("admin").ExecX(ctx)
	db.Fact.Create().SetKind("channel").SetSubject("192.0.2.0/24").SetHolder(holder).SetContent("巡检网段").SetCreatedBy("admin").ExecX(ctx)
	db.Intent.Use(func(next ent.Mutator) ent.Mutator {
		return hook.IntentFunc(func(ctx context.Context, m *ent.IntentMutation) (ent.Value, error) {
			if note, _ := m.Note(); note == "写入失败样例" {
				return nil, errors.New("测试写入失败")
			}
			return next.Mutate(ctx, m)
		})
	})
	base := facts.IntentBody{KeyFingerprint: fingerprint, SourceAddr: "192.0.2.7", AssetIDs: []uuid.UUID{host.ID}, Category: "deploy", DurationMinutes: 30}
	for _, tc := range []struct {
		name   string
		change func(*facts.IntentBody)
		status int
		code   string
	}{
		{"正常登记", func(b *facts.IntentBody) { b.AssetIDs = []uuid.UUID{host.ID, host.ID} }, 201, ""},
		{"补登", func(b *facts.IntentBody) {
			at := time.Now().Add(-10 * time.Minute).UTC().Truncate(time.Second)
			b.StartedAt = &at
		}, 201, ""},
		{"主机超出授权组", func(b *facts.IntentBody) { b.AssetIDs = []uuid.UUID{host.ID, foreign.ID} }, 403, "forbidden"},
		{"未知主机", func(b *facts.IntentBody) { b.AssetIDs = []uuid.UUID{uuid.New()} }, 403, "forbidden"},
		{"非名下钥匙", func(b *facts.IntentBody) { b.KeyFingerprint = "SHA256:other" }, 403, "forbidden"},
		{"非名下通道", func(b *facts.IntentBody) { b.SourceAddr = "198.51.100.1" }, 403, "forbidden"},
		{"缺少主机", func(b *facts.IntentBody) { b.AssetIDs = nil }, 400, "invalid_request"},
		{"周期为零", func(b *facts.IntentBody) { b.DurationMinutes = 0 }, 400, "invalid_request"},
		{"未知用途", func(b *facts.IntentBody) { b.Category = "other" }, 400, "invalid_request"},
		{"写入失败", func(b *facts.IntentBody) { b.Note = "写入失败样例" }, 503, "unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := base
			tc.change(&body)
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			before := db.Intent.Query().CountX(ctx)
			audits := db.AuditLog.Query().Where(auditlog.ActionEQ("intent_registered"))
			beforeAudit := audits.Clone().CountX(ctx)
			var notifications []string
			s := &Service{DB: db, CursorKey: make([]byte, 32), Notify: func(_ context.Context, _, body, path string) error {
				notifications = append(notifications, path+" "+body)
				return nil
			}}
			req := httptest.NewRequest("POST", "/api/integration/v1/intents", strings.NewReader(string(raw)))
			req.Header.Set("Authorization", "Bearer "+token)
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, req)
			if w.Code != tc.status {
				t.Fatalf("HTTP %d：%s", w.Code, w.Body.String())
			}
			if tc.status != 201 {
				var result struct{ Error struct{ Code string } }
				if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.Error.Code != tc.code {
					t.Fatalf("错误响应：%s", w.Body.String())
				}
				if db.Intent.Query().CountX(ctx) != before || audits.Clone().CountX(ctx) != beforeAudit || len(notifications) != 0 {
					t.Fatal("失败请求留下登记、审计或通知")
				}
				return
			}
			var result struct {
				ID                  uuid.UUID
				Ref                 string
				StartsAt, ExpiresAt time.Time
				Late                bool
			}
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			entry := db.Intent.GetX(ctx, result.ID)
			if entry.CreatedBy != holder || !slices.Equal(entry.AssetIds, []uuid.UUID{host.ID}) || result.Ref != facts.Ref("I", entry.ID) || result.Late != (body.StartedAt != nil) || result.ExpiresAt.Sub(result.StartsAt) != 30*time.Minute || (body.StartedAt != nil && !result.StartsAt.Equal(*body.StartedAt)) {
				t.Fatalf("登记身份、主机或窗口异常：%s", w.Body.String())
			}
			if !audits.Where(auditlog.UsernameEQ(holder), auditlog.TargetEQ(entry.ID.String())).ExistX(ctx) || len(notifications) != 1 || !strings.Contains(notifications[0], host.Hostname) {
				t.Fatal("登记缺少对应的审计或通知")
			}
		})
	}
	for _, raw := range []string{"{", `{"note":"` + strings.Repeat("x", 16384) + `"}`} {
		req := httptest.NewRequest("POST", "/api/integration/v1/intents", strings.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		(&Service{DB: db, CursorKey: make([]byte, 32)}).Handler().ServeHTTP(w, req)
		if w.Code != 400 {
			t.Fatalf("无效报文得到 HTTP %d", w.Code)
		}
	}
}
