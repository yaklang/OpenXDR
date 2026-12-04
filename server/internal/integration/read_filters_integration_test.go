//go:build integration

package integration

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/internal/testdb"
)

func TestIntegrationReadFilters(t *testing.T) {
	ctx, db := testdb.New(t)
	user := db.User.Create().SetUsername("reader").SetRole("admin").SetPasswordHash("fixture").SaveX(ctx)
	group := db.Group.Create().SetName("visible").SaveX(ctx)
	private := db.Group.Create().SetName("private").SaveX(ctx)
	visible := db.Asset.Create().SetGroupID(group.ID).SetHostname("Finance-01").SetIPAddrs([]string{"192.0.2.17", "2001:db8::17"}).SaveX(ctx)
	second := db.Asset.Create().SetGroupID(group.ID).SetHostname("Finance-02").SetIPAddrs([]string{"192.0.2.70"}).SaveX(ctx)
	hidden := db.Asset.Create().SetGroupID(private.ID).SetHostname("Finance-03").SetIPAddrs([]string{"192.0.2.17"}).SaveX(ctx)
	identity := db.Integration.Create().SetName("inventory").SetPurpose("test").SetOwnerID(user.ID).SetEnabled(true).SetScopes(ReadScopes).SaveX(ctx)
	db.IntegrationGroup.Create().SetIntegrationID(identity.ID).SetGroupID(group.ID).ExecX(ctx)
	plain := "oxi_" + strings.Repeat("t", 43)
	db.IntegrationToken.Create().SetIntegrationID(identity.ID).SetPrefix("oxi_ttt").SetTokenHash(TokenHash(plain)).SetScopes(ReadScopes).SetExpiresAt(time.Now().Add(time.Hour)).ExecX(ctx)
	handler := func() http.Handler { return (&Service{DB: db, CursorKey: []byte(strings.Repeat("k", 32))}).Handler() }
	start := time.Date(2026, 1, 12, 12, 0, 0, 0, time.UTC)
	end := start.Add(time.Hour)
	addIncident := func(at time.Time, status string, assets ...*ent.Asset) uuid.UUID {
		id := db.Incident.Create().SetGraph(json.RawMessage(`{}`)).SetCreatedAt(at).SetStatus(status).SaveX(ctx).ID
		for _, a := range assets {
			db.Alert.Create().SetIncidentID(id).SetAssetID(a.ID).SetTs(at).SetRuleID("fixture").SetSeverity(3).ExecX(ctx)
		}
		return id
	}
	first := addIncident(start, "open", visible)
	middle := addIncident(start.Add(time.Minute), "triaged", visible, second)
	last := addIncident(end, "closed", second)
	addIncident(start, "open", visible, hidden)
	addIncident(start, "open")
	call := func(t *testing.T, h http.Handler, path string, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/api/integration/v1/"+path, nil)
		r.Header.Set("Authorization", "Bearer "+plain)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("GET %s 返回 %d：%s", path, w.Code, w.Body)
		}
		return w
	}
	type page struct {
		Items      []struct{ ID uuid.UUID }
		HasMore    bool
		NextCursor *string
		ObservedAt time.Time
	}
	readPage := func(t *testing.T, h http.Handler, path string) page {
		t.Helper()
		var p page
		if err := json.Unmarshal(call(t, h, path, 200).Body.Bytes(), &p); err != nil {
			t.Fatal(err)
		}
		if p.Items == nil || p.ObservedAt.IsZero() || p.HasMore != (p.NextCursor != nil) {
			t.Fatalf("分页元数据异常：%+v", p)
		}
		return p
	}
	from := url.QueryEscape(start.In(time.FixedZone("UTC+8", 8*3600)).Format(time.RFC3339))
	to := end.Format(time.RFC3339)
	for _, tc := range []struct {
		name, path string
		ids        []uuid.UUID
	}{
		{"主机名忽略大小写", "assets?q=FINANCE", []uuid.UUID{visible.ID, second.ID}},
		{"IPv4片段", "assets?q=.2.17", []uuid.UUID{visible.ID}},
		{"IPv6片段", "assets?q=db8%3A%3A", []uuid.UUID{visible.ID}},
		{"按本组过滤", "assets?groupId=" + group.ID.String(), []uuid.UUID{visible.ID, second.ID}},
		{"请求其他组", "assets?groupId=" + private.ID.String(), nil},
		{"资产无匹配", "assets?q=absent", nil},
		{"创建时间左闭右开", "incidents?createdFrom=" + from + "&createdTo=" + to, []uuid.UUID{first, middle}},
		{"只有起点", "incidents?createdFrom=" + to, []uuid.UUID{last}},
		{"只有终点", "incidents?createdTo=" + from, nil},
		{"事件状态和组范围", "incidents?status=open", []uuid.UUID{first}},
		{"时间叠加状态", "incidents?status=triaged&createdTo=" + to, []uuid.UUID{middle}},
		{"有效状态无匹配", "incidents?status=authorized", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := readPage(t, handler(), tc.path)
			var ids []string
			for _, item := range p.Items {
				ids = append(ids, item.ID.String())
			}
			var want []string
			for _, id := range tc.ids {
				want = append(want, id.String())
			}
			slices.Sort(want)
			if p.HasMore || !slices.Equal(ids, want) {
				t.Fatalf("返回 %v，期望 %v", ids, want)
			}
		})
	}
	for _, tc := range []struct {
		name, path, code string
		status           int
	}{
		{"非法组ID", "assets?groupId=z", "invalid_argument", 400},
		{"过长搜索", "assets?q=" + strings.Repeat("x", 1001), "invalid_argument", 400},
		{"重复条件", "incidents?status=open&status=open", "invalid_argument", 400},
		{"未知状态", "incidents?status=unknown", "invalid_argument", 400},
		{"起点无效", "incidents?createdFrom=no", "invalid_argument", 400},
		{"终点无效", "incidents?createdTo=no", "invalid_argument", 400},
		{"空时间窗", "incidents?createdFrom=" + to + "&createdTo=" + to, "invalid_argument", 400},
		{"倒置时间窗", "incidents?createdFrom=" + to + "&createdTo=" + from, "invalid_argument", 400},
		{"非法资产ID", "assets/bad", "not_found", 404},
		{"非法事件ID", "incidents/bad", "not_found", 404},
		{"不存在的事件", "incidents/" + uuid.NewString(), "not_found", 404},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := call(t, handler(), tc.path, tc.status)
			var body struct {
				Error struct{ Code, RequestID string }
			}
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body.Error.Code != tc.code || body.Error.RequestID == "" || body.Error.RequestID != w.Header().Get("X-Request-ID") {
				t.Fatalf("错误契约 %s", w.Body)
			}
		})
	}
	t.Run("游标跨页且绑定筛选条件", func(t *testing.T) {
		h := handler()
		p := readPage(t, h, "incidents?limit=2")
		if len(p.Items) != 2 || p.NextCursor == nil {
			t.Fatalf("首页 %+v", p)
		}
		cursor := url.QueryEscape(*p.NextCursor)
		next := readPage(t, h, "incidents?cursor="+cursor+"&limit=2")
		if len(next.Items) != 1 || next.HasMore {
			t.Fatalf("末页 %+v", next)
		}
		want := []string{first.String(), middle.String(), last.String()}
		slices.Sort(want)
		if got := []string{p.Items[0].ID.String(), p.Items[1].ID.String(), next.Items[0].ID.String()}; !slices.Equal(got, want) {
			t.Fatalf("跨页结果 %v，期望 %v", got, want)
		}
		for _, path := range []string{"incidents?status=open&limit=2&cursor=", "assets?limit=2&cursor="} {
			if w := call(t, h, path+cursor, 400); !strings.Contains(w.Body.String(), `"invalid_cursor"`) {
				t.Fatal(w.Body.String())
			}
		}
	})
}
