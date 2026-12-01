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
