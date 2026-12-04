//go:build integration

package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/schema"
	"openxdr/server/internal/hostimport"
	"openxdr/server/internal/incidentstate"
	integrationapi "openxdr/server/internal/integration"
	"openxdr/server/internal/testdb"
)

func adminRequest(t *testing.T, h http.Handler, method, path, body string, status int) []byte {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	w := httptest.NewRecorder()
	asAdmin(h).ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("%s %s 返回 %d，预期 %d：%s", method, path, w.Code, status, w.Body.String())
	}
	return w.Body.Bytes()
}

// 模拟尚无 configurations 历史的旧订阅，使用独立授权组。
func legacySubscription(ctx context.Context, db *ent.Client, name string) *ent.IntegrationSubscription {
	user := db.User.Create().SetUsername(name).SetPasswordHash("unused").SetRole("admin").SaveX(ctx)
	group := db.Group.Create().SetName(name).SaveX(ctx)
	i := db.Integration.Create().SetName(name).SetPurpose("投递测试").SetOwnerID(user.ID).SetScopes([]string{"incidents:read"}).SaveX(ctx)
	db.IntegrationGroup.Create().SetIntegrationID(i.ID).SetGroupID(group.ID).ExecX(ctx)
	return db.IntegrationSubscription.Create().SetIntegrationID(i.ID).SetName(name).SetURL("https://old.example.test/hook").SetGroupIds([]string{group.ID.String()}).SetKinds([]string{incidentstate.Created}).SetPeriods([]schema.SubscriptionPeriod{}).SetKeyID("original").SetSecret([]byte("fixture")).SaveX(ctx)
}

func seedDelivery(ctx context.Context, db *ent.Client, sub *ent.IntegrationSubscription, status string, at time.Time) *ent.IntegrationDelivery {
	return db.IntegrationDelivery.Create().SetSubscriptionID(sub.ID).SetStatus(status).SetCreatedAt(at).SetEventID(uuid.New()).SetKeyID(sub.KeyID).SetSecret(sub.Secret).SetTargetVersion(sub.Version).SetTargetURL(sub.URL).SaveX(ctx)
}

func deliveryTestHandler(t *testing.T, db *ent.Client) http.Handler {
	t.Helper()
	vault, err := hostimport.NewVault(base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return Integrations(db, vault, &integrationapi.OutboundAllow{DB: db})
}

func TestDeliveryQueriesAndScope(t *testing.T) {
	ctx, db := testdb.New(t)
	h := deliveryTestHandler(t, db)
	sub := legacySubscription(ctx, db, "ops")
	foreign := legacySubscription(ctx, db, "finance")
	list := "/api/system-integrations/" + sub.IntegrationID.String() + "/deliveries"
	otherList := "/api/system-integrations/" + foreign.IntegrationID.String() + "/deliveries"
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	pending := seedDelivery(ctx, db, sub, "pending", start)
	sending := seedDelivery(ctx, db, sub, "sending", start.Add(time.Hour))
	dead := seedDelivery(ctx, db, sub, "dead", start.Add(2*time.Hour))
	seedDelivery(ctx, db, foreign, "pending", start.Add(-time.Hour))
	for _, tc := range []struct {
		name, query string
		want        []uuid.UUID
		total       int
		truncated   bool
	}{
		{"全量有序", "", []uuid.UUID{dead.ID, sending.ID, pending.ID}, 3, false},
		{"半开时间窗", "?from=2026-01-01T00:00:00Z&to=2026-01-01T02:00:00Z", []uuid.UUID{sending.ID, pending.ID}, 2, false},
		{"按状态", "?status=pending", []uuid.UUID{pending.ID}, 1, false},
		{"首页", "?limit=1", []uuid.UUID{dead.ID}, 3, true},
		{"末页", "?limit=2&offset=2", []uuid.UUID{pending.ID}, 3, false},
		{"偏移越过末页", "?offset=3", nil, 3, false},
		{"订阅范围", "?subscriptionId=" + sub.ID.String(), []uuid.UUID{dead.ID, sending.ID, pending.ID}, 3, false},
		{"其他集成的订阅", "?subscriptionId=" + foreign.ID.String(), nil, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := adminRequest(t, h, "GET", list+tc.query, "", 200)
			var page struct {
				Items     []deliveryRow
				Total     int
				Truncated bool
				Summary   struct {
					Counts          map[string]int
					OldestPendingAt *time.Time
				}
			}
			if err := json.Unmarshal(raw, &page); err != nil {
				t.Fatal(err)
			}
			var ids []uuid.UUID
			for _, row := range page.Items {
				ids = append(ids, row.ID)
			}
			if !slices.Equal(ids, tc.want) || page.Items == nil || page.Total != tc.total || page.Truncated != tc.truncated {
				t.Fatalf("筛选或分页错误：%s", raw)
			}
			if !maps.Equal(page.Summary.Counts, map[string]int{"pending": 1, "sending": 1, "dead": 1}) || page.Summary.OldestPendingAt == nil || !page.Summary.OldestPendingAt.Equal(start) {
				t.Fatalf("集成范围内的汇总错误：%s", raw)
			}
		})
	}
	for _, q := range []string{"?extra=1", "?limit=1&limit=2", "?subscriptionId=invalid", "?from=2026-01-01T01:00:00Z&to=2026-01-01T01:00:00Z", "?offset=text", "?offset=100001"} {
		t.Run(q, func(t *testing.T) { adminRequest(t, h, "GET", list+q, "", 400) })
	}
	t.Run("尝试记录按时间倒序", func(t *testing.T) {
		for n, status := range []int{503, 204} {
			at := start.Add(time.Duration(n) * time.Minute)
			db.IntegrationAttempt.Create().SetDeliveryID(sending.ID).SetStartedAt(at).SetEndedAt(at.Add(time.Second)).SetHTTPStatus(status).SetLeaseGeneration(int64(n + 1)).SetResult(http.StatusText(status)).ExecX(ctx)
		}
		raw := adminRequest(t, h, "GET", list+"/"+sending.ID.String()+"/attempts", "", 200)
		var attempts []struct {
			HTTPStatus         int
			Result             string
			LeaseGeneration    int64
			StartedAt, EndedAt time.Time
		}
		if err := json.Unmarshal(raw, &attempts); err != nil {
			t.Fatal(err)
		}
		if len(attempts) != 2 || attempts[0].HTTPStatus != 204 || attempts[1].HTTPStatus != 503 || attempts[0].LeaseGeneration != 2 || attempts[0].Result != "No Content" || !attempts[0].EndedAt.Equal(start.Add(time.Minute+time.Second)) || !attempts[1].StartedAt.Equal(start) {
			t.Fatalf("尝试记录异常：%s", raw)
		}
	})
	for _, tc := range []struct {
		name, method, path string
		code               int
	}{
		{"其他集成的尝试", "GET", otherList + "/" + sending.ID.String() + "/attempts", 404},
		{"尝试ID格式错误", "GET", list + "/invalid/attempts", 404},
		{"尝试投递已不存在", "GET", list + "/" + uuid.NewString() + "/attempts", 404},
		{"其他集成的重放", "POST", otherList + "/" + dead.ID.String() + "/retry", 404},
		{"投递ID格式错误", "POST", list + "/invalid/retry", 404},
		{"投递已不存在", "POST", list + "/" + uuid.NewString() + "/retry", 404},
		{"投递还在等待", "POST", list + "/" + pending.ID.String() + "/retry", 409},
		{"原消息已清理", "POST", list + "/" + dead.ID.String() + "/retry", 409},
	} {
		t.Run(tc.name, func(t *testing.T) {
			adminRequest(t, h, tc.method, tc.path, "", tc.code)
			if db.IntegrationDelivery.GetX(ctx, dead.ID).Status != "dead" || db.IntegrationDelivery.GetX(ctx, pending.ID).Status != "pending" || db.AuditLog.Query().CountX(ctx) != 0 {
				t.Fatal("拒绝请求后投递或审计发生变化")
			}
		})
	}
}

func TestSubscriptionMoveAndLeases(t *testing.T) {
	ctx, db := testdb.New(t)
	h := deliveryTestHandler(t, db)
	sub := legacySubscription(ctx, db, "ops")
	path := "/api/system-integrations/" + sub.IntegrationID.String() + "/subscriptions/" + sub.ID.String()
	now := time.Now().UTC()
	items := map[string]*ent.IntegrationDelivery{}
	for _, status := range []string{"pending", "dead", "sending", "delivered", "cancelled_scope"} {
		items[status] = seedDelivery(ctx, db, sub, status, now)
	}
	other := seedDelivery(ctx, db, legacySubscription(ctx, db, "other"), "pending", now)
	adminRequest(t, h, "POST", path+"/test", "", 409)
	if db.IntegrationEvent.Query().CountX(ctx) != 0 {
		t.Fatal("暂停的订阅产生了测试事件")
	}
	db.IntegrationDelivery.UpdateOne(items["sending"]).SetLeaseUntil(now.Add(time.Hour)).ExecX(ctx)
	adminRequest(t, h, "POST", path+"/rotate", "", 409)
	if db.IntegrationSubscription.GetX(ctx, sub.ID).KeyID != sub.KeyID || db.IntegrationDelivery.GetX(ctx, items["sending"].ID).Status != "sending" {
		t.Fatal("在途租约期间不应轮换")
	}

	body := subscriptionInput{Name: sub.Name, URL: "https://new.example.test/hook", GroupIDs: sub.GroupIds, Kinds: sub.Kinds, MovePending: true, Enabled: true}
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	adminRequest(t, h, "PUT", path, string(data), 200)
	fresh := db.IntegrationSubscription.GetX(ctx, sub.ID)
	if len(fresh.Configurations) != 2 || !fresh.Configurations[0].From.Equal(fresh.CreatedAt) || fresh.Configurations[0].To == nil || !fresh.Configurations[0].To.Equal(fresh.Configurations[1].From) || fresh.Configurations[1].To != nil || len(fresh.Periods) != 1 || fresh.Periods[0].To != nil {
		t.Fatal("启用旧订阅时配置历史或有效区间不连续")
	}
	for _, cfg := range fresh.Configurations {
		if cfg.URL != body.URL || cfg.Version != sub.Version+1 {
			t.Fatal("显式迁移后历史目标或版本不符")
		}
	}
	for status, old := range items {
		got := db.IntegrationDelivery.GetX(ctx, old.ID)
		url, ver := old.TargetURL, old.TargetVersion
		if status == "pending" || status == "dead" {
			url, ver = body.URL, sub.Version+1
		}
		if got.TargetURL != url || got.TargetVersion != ver || got.Status != status {
			t.Errorf("迁移 %s 消息后目标或状态不符", status)
		}
	}

	body.Enabled, body.MovePending = false, false
	data, err = json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	adminRequest(t, h, "PUT", path, string(data), 200)
	db.IntegrationDelivery.UpdateOne(items["sending"]).SetLeaseUntil(now.Add(-time.Hour)).ExecX(ctx)
	adminRequest(t, h, "POST", path+"/rotate", "", 200)
	fresh = db.IntegrationSubscription.GetX(ctx, sub.ID)
	if fresh.KeyID == sub.KeyID || bytes.Equal(fresh.Secret, sub.Secret) {
		t.Fatal("过期租约阻止了密钥轮换")
	}
	for _, cfg := range fresh.Configurations {
		if cfg.KeyID != fresh.KeyID || !bytes.Equal(cfg.Secret, fresh.Secret) {
			t.Fatal("历史配置没有切换新密钥")
		}
	}
	for status, old := range items {
		got := db.IntegrationDelivery.GetX(ctx, old.ID)
		wantStatus, wantKey := status, sub.KeyID
		switch status {
		case "sending":
			wantStatus = "pending"
			fallthrough
		case "pending", "dead":
			wantKey = fresh.KeyID
		}
		if got.KeyID != wantKey || got.Status != wantStatus || got.LeaseUntil != nil {
			t.Errorf("轮换后 %s 消息密钥、状态或租约不符", status)
		}
	}
	kept := db.IntegrationDelivery.GetX(ctx, other.ID)
	if kept.TargetURL != other.TargetURL || kept.KeyID != other.KeyID || kept.TargetVersion != other.TargetVersion {
		t.Fatal("迁移或轮换影响了其他集成")
	}
}
