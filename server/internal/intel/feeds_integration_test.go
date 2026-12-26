//go:build integration

package intel

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"openxdr/server/ent/intel"
	"openxdr/server/internal/testdb"
)

func TestFeedsRejectCorruptSettings(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{feedSettingsKey, `null`},
		{feedSettingsKey, `{}`},
		{feedSettingsKey, `{"enabled":null}`},
		{feedSettingsKey, `{"enabled":42}`},
		{customFeedsKey, `{}`},
		{customFeedsKey, `[{"id":"custom-1","format":"list"}]`},
		{feedStatusKey, `null`},
		{feedStatusKey, `{"feodo":42}`},
	} {
		t.Run(tc.key+tc.value, func(t *testing.T) {
			ctx, client := testdb.New(t)
			db, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { db.Close() })
			client.Setting.Create().SetID(tc.key).SetValue(json.RawMessage(tc.value)).SaveX(ctx)
			client.Intel.Create().SetKind("ip").SetValue("8.8.8.8").SetSource("feed:feodo").SaveX(ctx)
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.WriteHeader(http.StatusServiceUnavailable)
			}))
			t.Cleanup(srv.Close)
			saved := Catalog
			Catalog = []Feed{{ID: "feodo", URL: srv.URL, parse: parseList}}
			t.Cleanup(func() { Catalog = saved })
			f := &Feeds{DB: db, Client: client, Interval: time.Hour}
			defer func() {
				if p := recover(); p != nil {
					t.Errorf("配置损坏不能导致 panic: %v", p)
				}
			}()
			if err := f.Sync(ctx); err == nil {
				t.Error("配置损坏必须明确返回错误")
			}
			if calls.Load() != 0 {
				t.Error("不能把配置读取失败当成首次安装并下载全部源")
			}
			if !client.Intel.Query().Where(intel.SourceEQ("feed:feodo")).ExistX(ctx) {
				t.Error("配置损坏不能被当成全部关闭并删除既有情报")
			}
		})
	}
}

// 同步落库、手工情报不被覆盖、关掉的源立即清掉、拉取失败保留旧条目并记下原因。
func TestFeedsSync(t *testing.T) {
	ctx, client := testdb.New(t)
	db, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	var broken, truncated atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if truncated.Load() {
			w.Header().Set("Content-Length", "10000")
			_, _ = w.Write([]byte("8.8.8.8\n"))
			return
		}
		if broken.Load() {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		http.ServeFile(w, r, "testdata"+r.URL.Path)
	}))
	t.Cleanup(srv.Close)
	saved := Catalog
	t.Cleanup(func() { Catalog = saved })
	Catalog = []Feed{
		{ID: "feodo", URL: srv.URL + "/feodo.txt", Severity: 5, parse: parseList},
		{ID: "threatfox", URL: srv.URL + "/threatfox.csv", Severity: 4, parse: parseThreatFox},
	}

	// 手工录入的同值情报优先
	client.Intel.Create().SetKind("ip").SetValue("162.243.103.246").SetSource("manual").SetSeverity(2).SaveX(ctx)

	f := &Feeds{DB: db, Client: client, Interval: time.Hour}
	if err := f.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	feodo := client.Intel.Query().Where(intel.SourceEQ("feed:feodo")).CountX(ctx)
	if feodo != 4 {
		t.Errorf("Feodo 5 条里 1 条已有手工情报，应落库 4 条，实际 %d", feodo)
	}
	manual := client.Intel.Query().Where(intel.ValueEQ("162.243.103.246")).OnlyX(ctx)
	if manual.Source != "manual" || manual.Severity != 2 {
		t.Errorf("手工情报不应被订阅覆盖：%+v", manual)
	}
	row := client.Intel.Query().Where(intel.ValueEQ("152.42.212.170")).OnlyX(ctx)
	if row.Source != "feed:threatfox" || row.Note == nil || *row.Note != "ThreatFox：Jackskid" || row.ExpiresAt == nil {
		t.Errorf("订阅条目应带来源、备注与有效期：%+v", row)
	}
	st := readFeedStatus(t, ctx, f)
	if st["feodo"].Count != 5 || st["feodo"].SyncedAt == nil || st["feodo"].Error != "" {
		t.Errorf("应记录同步结果：%+v", st["feodo"])
	}

	lastSuccess := *st["feodo"].SyncedAt
	if st["feodo"].AttemptedAt == nil || !st["feodo"].AttemptedAt.Equal(lastSuccess) {
		t.Fatal("首次成功的尝试与成功时间应一致")
	}

	// 拉取失败：旧条目保留，记下原因
	broken.Store(true)
	if err := f.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if n := client.Intel.Query().Where(intel.SourceEQ("feed:feodo")).CountX(ctx); n != 4 {
		t.Errorf("拉取失败不应丢旧条目，剩 %d", n)
	}
	if st := readFeedStatus(t, ctx, f)["feodo"]; st.Error == "" || st.Count != 5 {
		t.Errorf("应记下失败原因并保留上次条目数：%+v", st)
	}

	failed := readFeedStatus(t, ctx, f)["feodo"]
	if failed.SyncedAt == nil || !failed.SyncedAt.Equal(lastSuccess) || failed.AttemptedAt == nil || failed.AttemptedAt.Equal(lastSuccess) {
		t.Fatalf("失败只能刷新尝试时间，不得伪造成功时间：%+v", failed)
	}
	broken.Store(false)
	if err := f.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	recovered := readFeedStatus(t, ctx, f)["feodo"]
	if recovered.Error != "" || recovered.SyncedAt == nil || recovered.AttemptedAt == nil || !recovered.SyncedAt.Equal(*recovered.AttemptedAt) || recovered.SyncedAt.Equal(*failed.AttemptedAt) {
		t.Fatalf("恢复后必须清除错误并更新成功时间：%+v", recovered)
	}

	// 读到一条合法 IOC 后断流，也不能更新情报或续期旧记录。
	before := client.Intel.Query().Where(intel.ValueEQ("152.42.212.170")).OnlyX(ctx)
	truncated.Store(true)
	if err := f.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if client.Intel.Query().Where(intel.ValueEQ("8.8.8.8")).ExistX(ctx) {
		t.Fatal("断流响应的部分情报不应入库")
	}
	after := client.Intel.Query().Where(intel.ValueEQ("152.42.212.170")).OnlyX(ctx)
	if !after.ExpiresAt.Equal(*before.ExpiresAt) {
		t.Fatal("断流不应刷新旧情报有效期")
	}
	if st := readFeedStatus(t, ctx, f)["feodo"]; st.Error == "" || !st.SyncedAt.Equal(*recovered.SyncedAt) {
		t.Fatalf("断流不能标记成功：%+v", st)
	}
	truncated.Store(false)

	// 关掉 threatfox：立即清掉
	broken.Store(false)
	if err := f.SaveSettings(ctx, FeedSettings{Enabled: []string{"feodo"}}); err != nil {
		t.Fatal(err)
	}
	if err := f.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if n := client.Intel.Query().Where(intel.SourceEQ("feed:threatfox")).CountX(ctx); n != 0 {
		t.Errorf("关掉的源应清空，剩 %d", n)
	}
	if _, ok := readFeedStatus(t, ctx, f)["threatfox"]; ok {
		t.Error("关掉的源不应再有状态")
	}
	if err := f.SaveSettings(ctx, FeedSettings{Enabled: []string{"nope"}}); err == nil {
		t.Error("未知源 ID 应拒绝")
	}
}

func TestFeedsOversizedSourcePreservesStoredIntel(t *testing.T) {
	ctx, client := testdb.New(t)
	db, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	now := time.Now().UTC().Truncate(time.Microsecond)
	lastSuccess := now.Add(-time.Hour)
	before := client.Intel.Create().SetKind("ip").SetValue("8.8.8.8").SetSource("feed:feodo").
		SetSeverity(2).SetNote("原有备注").SetExpiresAt(now.Add(time.Hour)).SaveX(ctx)
	var body strings.Builder
	body.WriteString("8.8.8.8\n")
	for i := range maxFeedEntries {
		fmt.Fprintf(&body, "11.%d.%d.%d\n", i>>16, (i>>8)&255, i&255)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, body.String())
	}))
	t.Cleanup(srv.Close)
	saved := Catalog
	Catalog = []Feed{{ID: "feodo", URL: srv.URL, Severity: 5, parse: parseList}}
	t.Cleanup(func() { Catalog = saved })
	f := &Feeds{DB: db, Client: client, Interval: time.Hour}
	if err := f.putSetting(ctx, feedStatusKey, map[string]FeedStatus{
		"feodo": {SyncedAt: &lastSuccess, AttemptedAt: &lastSuccess, Count: 1},
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if n := client.Intel.Query().CountX(ctx); n != 1 {
		t.Fatalf("超限响应不能部分入库: count=%d", n)
	}
	after := client.Intel.GetX(ctx, before.ID)
	if after.Source != before.Source || after.Severity != before.Severity || after.Note == nil ||
		*after.Note != *before.Note || after.ExpiresAt == nil || !after.ExpiresAt.Equal(*before.ExpiresAt) {
		t.Fatalf("超限响应不得覆盖旧情报或刷新有效期: %+v", after)
	}
	status := readFeedStatus(t, ctx, f)["feodo"]
	if status.Error != errFeedEntryLimit.Error() || status.Count != 1 || status.SyncedAt == nil ||
		!status.SyncedAt.Equal(lastSuccess) || status.AttemptedAt == nil || !status.AttemptedAt.After(lastSuccess) {
		t.Fatalf("超限只能刷新失败原因与尝试时间: %+v", status)
	}
}

func TestFeedStatusLegacyTimes(t *testing.T) {
	ctx, client := testdb.New(t)
	f := &Feeds{Client: client}
	at := time.Now().UTC().Truncate(time.Second)
	for _, failed := range []bool{false, true} {
		st := FeedStatus{SyncedAt: &at, Count: 5}
		if failed {
			st.Error = "情报源返回 410"
		}
		if err := f.putSetting(ctx, feedStatusKey, map[string]FeedStatus{"feodo": st}); err != nil {
			t.Fatal(err)
		}
		got := readFeedStatus(t, ctx, f)["feodo"]
		if got.AttemptedAt == nil || !got.AttemptedAt.Equal(at) || got.Count != 5 {
			t.Fatalf("旧记录的尝试时间和计数必须保留：%+v", got)
		}
		if failed && got.SyncedAt != nil {
			t.Fatal("旧版失败时间不能当作成功时间")
		}
		if !failed && (got.SyncedAt == nil || !got.SyncedAt.Equal(at)) {
			t.Fatal("旧版成功时间必须保留")
		}
	}
}

func readFeedStatus(t *testing.T, ctx context.Context, f *Feeds) map[string]FeedStatus {
	t.Helper()
	status, err := f.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return status
}

// 从没保存过开关：可选源既不下载也不落库；管理员打开后才拉取。
func TestFeedsOptionalOffByDefault(t *testing.T) {
	ctx, client := testdb.New(t)
	db, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	var optionalCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/optional.txt" {
			optionalCalls.Add(1)
			_, _ = w.Write([]byte("8.8.4.4\n"))
			return
		}
		http.ServeFile(w, r, "testdata"+r.URL.Path)
	}))
	t.Cleanup(srv.Close)
	saved := Catalog
	t.Cleanup(func() { Catalog = saved })
	Catalog = []Feed{
		{ID: "feodo", URL: srv.URL + "/feodo.txt", Severity: 5, parse: parseList},
		{ID: "netapi", URL: srv.URL + "/optional.txt", Severity: 3, Optional: true, parse: parseList},
	}
	f := &Feeds{DB: db, Client: client, Interval: time.Hour}
	_, settings, err := f.Config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(settings.Enabled) != "[feodo]" {
		t.Fatalf("未保存过时只应开启非可选源：%v", settings.Enabled)
	}
	if err := f.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if optionalCalls.Load() != 0 || client.Intel.Query().Where(intel.SourceEQ("feed:netapi")).ExistX(ctx) {
		t.Fatal("未打开的可选源不应下载或落库")
	}
	if !client.Intel.Query().Where(intel.SourceEQ("feed:feodo")).ExistX(ctx) {
		t.Fatal("非可选源应照常同步")
	}
	if err := f.SaveSettings(ctx, FeedSettings{Enabled: []string{"feodo", "netapi"}}); err != nil {
		t.Fatal(err)
	}
	if err := f.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if optionalCalls.Load() != 1 || !client.Intel.Query().Where(intel.SourceEQ("feed:netapi"), intel.ValueEQ("8.8.4.4")).ExistX(ctx) {
		t.Fatal("管理员打开后可选源应下载并落库")
	}
}

// 同一个 IP 被多个源列出：低级别源不能降级高级别源的条目，也不能在高级别条目过期后带着高级别接管
func TestFeedsOverlapKeepsWinningSourceWhole(t *testing.T) {
	ctx, client := testdb.New(t)
	db, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	f := &Feeds{DB: db, Client: client, Interval: time.Hour}
	feodo, netapi := Feed{ID: "feodo", Severity: 5}, Feed{ID: "netapi", Severity: 3}
	ip := []Entry{{Kind: "ip", Value: "203.0.113.7", Note: "c2"}}
	later := time.Now().Add(48 * time.Hour)
	if err := f.store(ctx, feodo, ip, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := f.store(ctx, netapi, ip, later); err != nil {
		t.Fatal(err)
	}
	row := client.Intel.Query().OnlyX(ctx)
	if row.Source != "feed:feodo" || row.Severity != 5 || row.ExpiresAt == nil || row.ExpiresAt.After(time.Now().Add(2*time.Hour)) {
		t.Fatalf("低级别源不能降级或续期高级别条目：%s %d %v", row.Source, row.Severity, row.ExpiresAt)
	}
	client.Intel.UpdateOne(row).SetExpiresAt(time.Now().Add(-time.Minute)).ExecX(ctx)
	if err := f.store(ctx, netapi, ip, later); err != nil {
		t.Fatal(err)
	}
	row = client.Intel.Query().OnlyX(ctx)
	if row.Source != "feed:netapi" || row.Severity != 3 {
		t.Fatalf("高级别过期后由低级别源接管，级别要跟着换：%s %d", row.Source, row.Severity)
	}
	if err := f.store(ctx, feodo, ip, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if row = client.Intel.Query().OnlyX(ctx); row.Source != "feed:feodo" || row.Severity != 5 {
		t.Fatalf("高级别源重新列出时收回：%s %d", row.Source, row.Severity)
	}
}

// 停止内置的源（ThreatFox、URLhaus 改为自由接入）在老库开关里残留：视为关闭，条目与状态清掉。
// 自定义源新建即开启、地址不明文落库，删除后条目清掉。
func TestCustomFeedLifecycle(t *testing.T) {
	ctx, client := testdb.New(t)
	db, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/feodo.txt" {
			http.ServeFile(w, r, "testdata/feodo.txt")
			return
		}
		_, _ = w.Write([]byte("evil.example.com\n9.9.9.9\n"))
	}))
	t.Cleanup(srv.Close)
	saved := Catalog
	t.Cleanup(func() { Catalog = saved })
	Catalog = []Feed{{ID: "feodo", URL: srv.URL + "/feodo.txt", Severity: 5, parse: parseList}}
	client.Setting.Create().SetID(feedSettingsKey).SetValue(json.RawMessage(`{"enabled":["feodo","threatfox","urlhaus"]}`)).SaveX(ctx)
	client.Setting.Create().SetID(feedStatusKey).SetValue(json.RawMessage(`{"threatfox":{"count":0,"error":"请配置 Auth-Key"}}`)).SaveX(ctx)
	client.Intel.Create().SetKind("ip").SetValue("3.3.3.3").SetSource("feed:threatfox").SaveX(ctx)

	f := &Feeds{DB: db, Client: client, HTTP: srv.Client(), Interval: time.Hour, Vault: testVault(t),
		Outbound: func(context.Context) (*http.Transport, error) {
			return srv.Client().Transport.(*http.Transport).Clone(), nil
		}}
	id, err := f.AddCustom(ctx, CustomFeedInput{Name: "自家清单", URL: srv.URL + "/k/secret-path-key/list.txt", Format: "list", Severity: 4})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	_, settings, err := f.Config(ctx)
	if err != nil || fmt.Sprint(settings.Enabled) != fmt.Sprintf("[feodo %s]", id) {
		t.Fatalf("开关应去掉停止内置的源并开启新源：%v %v", settings.Enabled, err)
	}
	if client.Intel.Query().Where(intel.SourceEQ("feed:threatfox")).ExistX(ctx) {
		t.Error("停止内置的源的条目应清掉")
	}
	if _, ok := readFeedStatus(t, ctx, f)["threatfox"]; ok {
		t.Error("停止内置的源的状态应清掉")
	}
	if n := client.Intel.Query().Where(intel.SourceEQ("feed:" + id)).CountX(ctx); n != 2 {
		t.Errorf("自定义源应落库 2 条，实际 %d", n)
	}
	if raw := client.Setting.GetX(ctx, customFeedsKey).Value; strings.Contains(string(raw), "secret-path-key") {
		t.Fatal("自定义源地址不能明文落库")
	}
	if err := f.RemoveCustom(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := f.RemoveCustom(ctx, id); !errors.Is(err, ErrCustomFeedNotFound) {
		t.Fatalf("重复删除应报不存在：%v", err)
	}
	if err := f.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if client.Intel.Query().Where(intel.SourceEQ("feed:" + id)).ExistX(ctx) {
		t.Error("删除的自定义源条目应清掉")
	}
	if err := f.SaveSettings(ctx, FeedSettings{Enabled: []string{"feodo", id}}); err == nil {
		t.Error("已删除的源不能再打开")
	}
}

// 清理订阅时有人正按顺序锁 IOC（事件确认、撤销）：清理要等在第一条上，不能先占住后面的，否则互相死锁
func TestFeedPurgeLocksInOrder(t *testing.T) {
	ctx, client := testdb.New(t)
	db, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	first, second := strings.Repeat("a", 64), strings.Repeat("b", 64)
	for _, value := range []string{second, first} { // 物理顺序与加锁顺序相反
		client.Intel.Create().SetKind("hash").SetValue(value).SetSource("feed:gone").SaveX(ctx)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	lock := func(value string) error {
		_, err := tx.ExecContext(ctx, `SELECT 1 FROM intels WHERE value = $1 FOR UPDATE`, value)
		return err
	}
	if err := lock(first); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- (&Feeds{DB: db, Client: client}).purge(ctx, `source = $1`, "feed:gone") }()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		var waiting bool
		if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock')`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("清理没有等锁")
		}
	}
	if err := lock(second); err != nil {
		t.Fatalf("清理先占住了后面的条目：%v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if n := client.Intel.Query().CountX(ctx); n != 0 {
		t.Fatalf("应删光停用的订阅，还剩 %d", n)
	}
}
