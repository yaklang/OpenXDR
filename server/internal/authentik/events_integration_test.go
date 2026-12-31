//go:build integration

package authentik

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"openxdr/server/ent/setting"
	"openxdr/server/internal/eventbus"
	"openxdr/server/internal/ingest"
	"openxdr/server/internal/testdb"
)

type countingBus struct {
	eventbus.Bus
	ok, failed int
}

func (b *countingBus) Publish(_ context.Context, e ingest.Envelope) error {
	var raw struct {
		StatusID int `json:"status_id"`
	}
	if err := json.Unmarshal(e.Raw, &raw); err != nil {
		return err
	}
	if raw.StatusID == 1 {
		b.ok++
	} else {
		b.failed++
	}
	return nil
}

// 失败登录积压超过上限时，更晚的成功登录留到下一轮才发：追上之前不能更新轮询时刻，否则自动结案会当作采集完整
func TestPolledAtWaitsForBacklog(t *testing.T) { testBacklog(t, "alice") }

// 拿不到用户名的事件不发，但同样推进游标：否则游标卡住，积压永远截断，轮询时刻永不更新
func TestCursorAdvancesPastUnnamedEvents(t *testing.T) { testBacklog(t, "") }

func testBacklog(t *testing.T, failedUser string) {
	ctx, client := testdb.New(t)
	db, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	client.Asset.Create().SetHostname("sso").SaveX(ctx)
	now := time.Now().UTC().Truncate(time.Second)
	total := maxPages*100 + 500
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		action := r.URL.Query().Get("action")
		add := func(res []map[string]any, i int, at time.Time, user string) []map[string]any {
			return append(res, map[string]any{"pk": action + itoa(i), "action": action, "created": at,
				"user": map[string]any{"username": user}, "context": map[string]any{"username": user}})
		}
		var res []map[string]any
		next := 0
		if action == "login" {
			res = add(res, 0, now.Add(-time.Second), "alice")
		} else {
			for i := (page - 1) * 100; i < min(page*100, total); i++ {
				res = add(res, i, now.Add(-time.Duration(i+2)*time.Second), failedUser)
			}
			if page*100 < total {
				next = page + 1
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"pagination": map[string]int{"next": next}, "results": res})
	}))
	t.Cleanup(srv.Close)
	bus := &countingBus{}
	p := &Poller{API: &Client{BaseURL: srv.URL, Token: "t"}, DB: client, SQL: db, Events: bus, Host: "sso"}
	for action := range actions {
		if err := p.saveFor(ctx, action, now.Add(-2*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	wantFailed := maxPages * 100
	if failedUser == "" {
		wantFailed = 0
	}
	polled := func() bool { return client.Setting.Query().Where(setting.IDEQ(PolledAtKey)).ExistX(ctx) }
	if _, err := p.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if bus.ok != 0 || bus.failed != wantFailed || polled() {
		t.Fatalf("没追上时不应更新轮询时刻：成功 %d 失败 %d polled=%v", bus.ok, bus.failed, polled())
	}
	if _, err := p.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if bus.ok != 1 || !polled() {
		t.Fatalf("追上后应发出成功登录并更新轮询时刻：成功 %d polled=%v", bus.ok, polled())
	}
}

// 仿真 Authentik 的事件接口：action 是包含匹配，actions 是精确匹配（旧版本忽略它）
func fakeEvents(t *testing.T, exact bool, events []map[string]any) (*httptest.Server, *int) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		q := r.URL.Query()
		page, _ := strconv.Atoi(q.Get("page"))
		var hit []map[string]any
		for _, ev := range events {
			name := ev["action"].(string)
			if strings.Contains(name, q.Get("action")) && (!exact || q.Get("actions") == "" || name == q.Get("actions")) {
				hit = append(hit, ev)
			}
		}
		from, to, next := min((page-1)*100, len(hit)), min(page*100, len(hit)), 0
		if to < len(hit) {
			next = page + 1
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"pagination": map[string]int{"next": next}, "results": hit[from:to]})
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

// 长期没有成功登录时，查成功登录带回来的失败事件不能反复重发，更不能攒满上限后把新的失败登录挡在外面
func TestFailuresAloneNeverStallPolling(t *testing.T) {
	for name, exact := range map[string]bool{"支持 actions": true, "旧版本忽略 actions": false} {
		t.Run(name, func(t *testing.T) {
			ctx, client := testdb.New(t)
			db, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { db.Close() })
			client.Asset.Create().SetHostname("sso").SaveX(ctx)
			now := time.Now().UTC().Truncate(time.Second)
			failure := func(i int, at time.Time) map[string]any {
				return map[string]any{"pk": "f" + itoa(i), "action": "login_failed", "created": at,
					"user": map[string]any{"username": "AnonymousUser"}, "context": map[string]any{"username": "alice"}}
			}
			// 成功登录的游标停在 30 天前，之后的失败已超过每轮上限，且都早已发过
			var events []map[string]any
			for i := range maxPages*100 + 50 {
				events = append(events, failure(i, now.Add(-48*time.Hour-time.Duration(i)*time.Minute)))
			}
			srv, calls := fakeEvents(t, exact, events)
			bus := &countingBus{}
			p := &Poller{API: &Client{BaseURL: srv.URL, Token: "t"}, DB: client, SQL: db, Events: bus, Host: "sso"}
			if err := p.saveFor(ctx, "login", now.Add(-30*24*time.Hour)); err != nil {
				t.Fatal(err)
			}
			if err := p.saveFor(ctx, "login_failed", now.Add(-48*time.Hour)); err != nil {
				t.Fatal(err)
			}
			if n, err := p.Poll(ctx); err != nil || n != 0 || bus.failed != 0 {
				t.Fatalf("已发过的失败登录不应重发：n=%d 失败 %d err=%v", n, bus.failed, err)
			}
			if !client.Setting.Query().Where(setting.IDEQ(PolledAtKey)).ExistX(ctx) {
				t.Fatal("没有积压时应更新轮询时刻")
			}
			*calls = 0
			if _, err := p.Poll(ctx); err != nil || *calls != len(actions) {
				t.Fatalf("没有新事件时每种只该查一页，实际请求 %d 次 err=%v", *calls, err)
			}
			// 新的失败与成功登录都要能进来
			events = append([]map[string]any{
				{"pk": "ok", "action": "login", "created": now, "user": map[string]any{"username": "alice"}},
				failure(-1, now.Add(-time.Second)),
			}, events...)
			srv2, _ := fakeEvents(t, exact, events)
			p.API.BaseURL = srv2.URL
			if _, err := p.Poll(ctx); err != nil || bus.failed != 1 || bus.ok != 1 {
				t.Fatalf("新登录应各发一条：成功 %d 失败 %d err=%v", bus.ok, bus.failed, err)
			}
		})
	}
}
