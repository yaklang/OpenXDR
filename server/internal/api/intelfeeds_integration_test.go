//go:build integration

package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"openxdr/server/internal/hostimport"
	"openxdr/server/internal/intel"
	"openxdr/server/internal/response"
	"openxdr/server/internal/suppress"
	"openxdr/server/internal/testdb"
)

// 列表默认不含订阅条目；订阅接口给出各源状态，保存开关即时同步。
func TestIntelFeedsAPI(t *testing.T) {
	ctx, client := testdb.New(t)
	db, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	client.Intel.Create().SetKind("ip").SetValue("1.1.1.1").SetSource("feed:feodo").SaveX(ctx)
	client.Intel.Create().SetKind("ip").SetValue("2.2.2.2").SetSource("manual").SaveX(ctx)

	lastSuccess := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	lastAttempt := lastSuccess.Add(time.Minute)
	value, err := json.Marshal(map[string]intel.FeedStatus{"feodo": {
		SyncedAt: &lastSuccess, AttemptedAt: &lastAttempt, Count: 1, Error: "情报源返回 410",
	}})
	if err != nil {
		t.Fatal(err)
	}
	client.Setting.Create().SetID("intel_feed_status").SetValue(value).SaveX(ctx)
	feeds := &intel.Feeds{DB: db, Client: client, Interval: time.Hour, HTTP: &http.Client{Transport: failing{}}}
	ts := httptest.NewServer(asAdmin(IntelFeeds(client, feeds)))
	t.Cleanup(ts.Close)

	var got struct {
		Feeds []struct {
			ID          string
			Enabled     bool
			Optional    bool
			Attribution string
			Count       int
			Error       string
			SyncedAt    *time.Time
			AttemptedAt *time.Time
		}
		IntervalHours int
	}
	resp, err := http.Get(ts.URL + "/api/intel/feeds")
	if err != nil || json.NewDecoder(resp.Body).Decode(&got) != nil {
		t.Fatalf("读取订阅失败：%v", err)
	}
	if len(got.Feeds) != len(intel.Catalog) || !got.Feeds[0].Enabled || got.Feeds[0].Count != 1 || got.IntervalHours != 1 {
		t.Fatalf("未保存过时非可选内置源应全开并统计条目：%+v", got)
	}
	for _, f := range got.Feeds {
		if f.ID == "netapi" && (f.Enabled || !f.Optional || f.Attribution != "https://netapi.com/compromised-ips/") {
			t.Fatalf("可选源 NetAPI 未保存过时应关闭并返回署名说明页：%+v", f)
		}
	}

	if got.Feeds[0].SyncedAt == nil || !got.Feeds[0].SyncedAt.Equal(lastSuccess) || got.Feeds[0].AttemptedAt == nil || !got.Feeds[0].AttemptedAt.Equal(lastAttempt) {
		t.Fatalf("接口必须分别返回成功与尝试时间：%+v", got.Feeds[0])
	}

	req, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/intel/feeds", bytes.NewBufferString(`{"enabled":[]}`))
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("保存开关失败：%v %v", err, resp.Status)
	}
	if n := client.Intel.Query().CountX(ctx); n != 1 {
		t.Errorf("全部关掉后应只剩手工情报，实际 %d 条", n)
	}

	list := httptest.NewServer(asAdmin(Handler(client, nil, loadRules(t), response.NewHub(client, false), suppress.New(client, time.Hour), intel.New(client, time.Hour), nil)))
	t.Cleanup(list.Close)
	client.Intel.Create().SetKind("ip").SetValue("3.3.3.3").SetSource("feed:threatfox").SaveX(ctx)
	var rows []struct{ Value string }
	resp, _ = http.Get(list.URL + "/api/intel")
	_ = json.NewDecoder(resp.Body).Decode(&rows)
	if len(rows) != 1 || rows[0].Value != "2.2.2.2" {
		t.Errorf("情报列表不应包含订阅条目：%+v", rows)
	}
}

type failing struct{}

func TestIntelFeedsAPIRequiresExplicitEnabled(t *testing.T) {
	for _, body := range []string{`null`, `{}`, `{"enabled":null}`, `{"enabled":false}`, `{"enabled":["unknown-feed"]}`} {
		t.Run(body, func(t *testing.T) {
			ctx, client := testdb.New(t)
			db, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { db.Close() })
			original := json.RawMessage(`{"enabled":["feodo"]}`)
			client.Setting.Create().SetID("intel_feeds").SetValue(original).SaveX(ctx)
			client.Intel.Create().SetKind("ip").SetValue("8.8.8.8").SetSource("feed:feodo").SaveX(ctx)
			feeds := &intel.Feeds{DB: db, Client: client, Interval: time.Hour, HTTP: &http.Client{Transport: failing{}}}
			recorder := httptest.NewRecorder()
			asAdmin(IntelFeeds(client, feeds)).ServeHTTP(recorder, httptest.NewRequest(http.MethodPut, "/api/intel/feeds", bytes.NewBufferString(body)))
			if recorder.Code != http.StatusBadRequest {
				t.Errorf("缺失或无效 enabled 应返回 400: %d", recorder.Code)
			}
			_, settings, err := feeds.Config(ctx)
			if err != nil || len(settings.Enabled) != 1 || settings.Enabled[0] != "feodo" {
				t.Errorf("错误请求不能覆盖订阅配置: %+v err=%v", settings, err)
			}
			if count := client.Intel.Query().CountX(ctx); count != 1 {
				t.Errorf("错误请求不能删除订阅情报: count=%d", count)
			}
		})
	}
}

func TestIntelFeedsAPIRejectsCorruptSettings(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"intel_feeds", `null`},
		{"intel_feeds", `{}`},
		{"intel_feeds", `{"enabled":null}`},
		{"intel_custom_feeds", `[{"id":"custom-x","format":"bogus"}]`},
		{"intel_feed_status", `null`},
	} {
		t.Run(tc.key+tc.value, func(t *testing.T) {
			ctx, client := testdb.New(t)
			client.Setting.Create().SetID(tc.key).SetValue(json.RawMessage(tc.value)).SaveX(ctx)
			handler := IntelFeeds(client, &intel.Feeds{Client: client})
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/intel/feeds", nil))
			if recorder.Code != http.StatusInternalServerError {
				t.Fatalf("配置损坏应返回错误，而不是伪造正常状态: status=%d body=%s", recorder.Code, recorder.Body.String())
			}
		})
	}
}

func (failing) RoundTrip(*http.Request) (*http.Response, error) { return nil, http.ErrHandlerTimeout }

// 自定义源接口：新建即开启并同步，响应与审计只出现主机名，删除后条目清掉；坏输入 400，不存在 404。
func TestIntelFeedsCustomAPI(t *testing.T) {
	ctx, client := testdb.New(t)
	db, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	client.Setting.Create().SetID("intel_feeds").SetValue(json.RawMessage(`{"enabled":[]}`)).SaveX(ctx)
	src := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("9.9.9.9\n"))
	}))
	t.Cleanup(src.Close)
	vault, err := hostimport.NewVault(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	feeds := &intel.Feeds{DB: db, Client: client, Interval: time.Hour, Vault: vault,
		Outbound: func(context.Context) (*http.Transport, error) {
			return src.Client().Transport.(*http.Transport).Clone(), nil
		}}
	h := asAdmin(IntelFeeds(client, feeds))
	do := func(method, path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, bytes.NewBufferString(body)))
		return rec
	}
	if rec := do("POST", "/api/intel/feeds/custom", `{"name":"x","url":"http://plain.example/list","format":"list","severity":3}`); rec.Code != 400 {
		t.Fatalf("明文地址应 400：%d", rec.Code)
	}
	body := `{"name":"自家清单","url":"` + src.URL + `/k/top-secret/list","format":"list","severity":3,"headerName":"X-Key","headerValue":"hdr-secret"}`
	rec := do("POST", "/api/intel/feeds/custom", body)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "top-secret") || strings.Contains(rec.Body.String(), "hdr-secret") {
		t.Fatalf("新建失败或回显了密钥：%d %s", rec.Code, rec.Body)
	}
	var out struct {
		Feeds []struct {
			ID      string
			Enabled bool
			Count   int
			Custom  *intel.CustomFeedView
		}
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	var id string
	for _, f := range out.Feeds {
		if f.Custom != nil {
			id = f.ID
			if !f.Enabled || f.Count != 1 || f.Custom.Format != "list" || f.Custom.HeaderName != "X-Key" {
				t.Fatalf("新源应开启并已同步：%+v", f)
			}
		}
	}
	if id == "" {
		t.Fatal("列表里没有自定义源")
	}
	for _, a := range client.AuditLog.Query().AllX(ctx) {
		if strings.Contains(fmt.Sprint(a), "top-secret") {
			t.Fatal("审计不能记录完整地址")
		}
	}
	if rec := do("DELETE", "/api/intel/feeds/custom/"+id, ""); rec.Code != 200 {
		t.Fatalf("删除失败：%d", rec.Code)
	}
	if client.Intel.Query().CountX(ctx) != 0 {
		t.Error("删除后条目应清掉")
	}
	if rec := do("DELETE", "/api/intel/feeds/custom/"+id, ""); rec.Code != 404 {
		t.Errorf("重复删除应 404：%d", rec.Code)
	}
}
