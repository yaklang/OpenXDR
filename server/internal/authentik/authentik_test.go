package authentik

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

// 失败事件取尝试的用户名；口令字段绝不进事件；匿名与没有用户名的不发
func TestEnvelopeMapsLoginsWithoutSecrets(t *testing.T) {
	asset := uuid.New()
	var failed event
	_ = json.Unmarshal([]byte(`{"pk":"p1","action":"login_failed","user":{"username":"AnonymousUser"},
		"client_ip":"203.0.113.9","created":"2026-11-09T08:00:00Z",
		"context":{"username":"alice","password":"********************","geo":{"country":"CN","city":"Beijing"}}}`), &failed)
	env, ok := envelope(failed, asset, "linux")
	if !ok || env.Username != "alice" || env.ClassUID != 3002 || env.Source != "authentik" || *env.AssetID != asset {
		t.Fatalf("失败事件映射不对：%+v", env)
	}
	raw := string(env.Raw)
	if strings.Contains(raw, "password") || strings.Contains(raw, "****") {
		t.Fatalf("口令字段不能进事件：%s", raw)
	}
	for _, want := range []string{`"status_id":2`, `"ip":"203.0.113.9"`, `"country":"CN"`} {
		if !strings.Contains(raw, want) {
			t.Fatalf("缺少 %s：%s", want, raw)
		}
	}
	again, _ := envelope(failed, asset, "linux")
	if again.ID != env.ID {
		t.Fatal("同一事件重复拉取要得到同一个 ID，入库靠它去重")
	}
	failed.Context.Username = ""
	if _, ok := envelope(failed, asset, "linux"); ok {
		t.Fatal("说不清尝试哪个用户名的失败不发")
	}
	var ok2 event
	_ = json.Unmarshal([]byte(`{"pk":"p2","action":"login","user":{"username":"alice"},"client_ip":"198.51.100.1","created":"2026-11-09T08:00:05Z"}`), &ok2)
	if env, ok := envelope(ok2, asset, "linux"); !ok || !strings.Contains(string(env.Raw), `"status_id":1`) {
		t.Fatalf("成功事件：%s", env.Raw)
	}
}

type fakeAuthentik struct {
	mu       sync.Mutex
	users    map[int]*user
	patches  []string
	sessions map[string][]string
	deleted  []string
}

func (f *fakeAuthentik) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer t" {
		w.WriteHeader(403)
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/v3/core/users/":
		var out []user
		for _, u := range f.users {
			if u.Username == r.URL.Query().Get("username") {
				out = append(out, *u)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": out})
	case r.Method == http.MethodGet && r.URL.Path == "/api/v3/core/authenticated_sessions/":
		var out []map[string]string
		for _, s := range f.sessions[r.URL.Query().Get("user__username")] {
			out = append(out, map[string]string{"uuid": s})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": out})
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/v3/core/authenticated_sessions/"):
		f.deleted = append(f.deleted, strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v3/core/authenticated_sessions/"), "/"))
		w.WriteHeader(204)
	case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/api/v3/core/users/"):
		var body struct {
			IsActive bool `json:"is_active"`
		}
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
		for pk, u := range f.users {
			if r.URL.Path == "/api/v3/core/users/"+itoa(pk)+"/" {
				u.IsActive = body.IsActive
				f.patches = append(f.patches, u.Username)
			}
		}
		w.WriteHeader(200)
	default:
		w.WriteHeader(404)
	}
}

func itoa(i int) string { b, _ := json.Marshal(i); return string(b) }

// 停用只动普通账号：超级管理员、服务账号、保护名单一律拒绝，一次请求都不发
func TestAccountsNeverDisableAdminsOrServiceAccounts(t *testing.T) {
	f := &fakeAuthentik{users: map[int]*user{
		1: {PK: 1, Username: "alice", IsActive: true, Type: "internal"},
		2: {PK: 2, Username: "akadmin", IsActive: true, IsSuperuser: true, Type: "internal"},
		3: {PK: 3, Username: "openxdr-response", IsActive: true, Type: "service_account"},
		4: {PK: 4, Username: "boss", IsActive: true, Type: "internal"},
	}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	a := &Accounts{API: &Client{BaseURL: srv.URL, Token: "t"}, Protected: map[string]bool{"boss": true}}
	ctx := context.Background()
	for _, name := range []string{"akadmin", "openxdr-response", "boss", "nobody", "bad name"} {
		if _, err := a.Disable(ctx, name); err == nil {
			t.Fatalf("%s 不该被停用", name)
		}
	}
	if len(f.patches) != 0 {
		t.Fatalf("被拒绝的账号不能发修改请求：%v", f.patches)
	}
	f.sessions = map[string][]string{"alice": {"s1", "s2"}, "bob": {"s3"}}
	if msg, err := a.Disable(ctx, "alice"); err != nil || f.users[1].IsActive || !strings.Contains(msg, "作废 2 个") {
		t.Fatalf("普通账号应停用并作废会话：%v %s", err, msg)
	}
	if strings.Join(f.deleted, ",") != "s1,s2" {
		t.Fatalf("只作废这个账号的会话：%v", f.deleted)
	}
	if msg, err := a.Disable(ctx, "alice"); err != nil || !strings.Contains(msg, "原本就是停用") {
		t.Fatalf("重复停用算达成：%v %s", err, msg)
	}
	if _, err := a.Enable(ctx, "alice"); err != nil || !f.users[1].IsActive {
		t.Fatalf("应恢复：%v", err)
	}
}

// 拉取：倒序翻页，翻到早于游标的就停；正好在游标上的只在近期重取，老的不再取回来
func TestFetchStopsAtCursor(t *testing.T) {
	base := time.Now().UTC().Truncate(time.Second)
	pages := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pages++
		page := r.URL.Query().Get("page")
		var res []map[string]any
		start := map[string]int{"1": 0, "2": 100}[page]
		for i := start; i < start+100; i++ {
			res = append(res, map[string]any{"pk": itoa(i), "action": "login_failed", "created": base.Add(-time.Duration(i) * 10 * time.Second)})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"pagination": map[string]int{"next": 2}, "results": res})
	}))
	defer srv.Close()
	p := &Poller{API: &Client{BaseURL: srv.URL, Token: "t"}}
	got, truncated, err := p.fetch(context.Background(), "login_failed", base.Add(-1500*time.Second))
	if err != nil || len(got) != 151 || pages != 2 || truncated {
		t.Fatalf("应取到游标为止的 151 条、翻 2 页：%d 条 %d 页 %v %v", len(got), pages, truncated, err)
	}
	base, pages = base.Add(-24*time.Hour), 0
	got, truncated, err = p.fetch(context.Background(), "login_failed", base.Add(-1500*time.Second))
	if err != nil || len(got) != 150 || pages != 2 || truncated {
		t.Fatalf("游标上的老事件不应再取：%d 条 %d 页 %v %v", len(got), pages, truncated, err)
	}
}

// 积压超过上限：翻到游标为止，只留紧接游标的最旧 maxPages 页，不能留最新的而把中间丢掉
func TestFetchKeepsOldestWhenBacklogExceedsLimit(t *testing.T) {
	base := time.Date(2026, 11, 9, 8, 0, 0, 0, time.UTC)
	total := maxPages*100 + 250
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		var res []map[string]any
		for i := (page - 1) * 100; i < page*100 && i < total; i++ {
			res = append(res, map[string]any{"pk": itoa(i), "action": "login_failed", "created": base.Add(-time.Duration(i) * time.Second)})
		}
		next := page + 1
		if page*100 >= total {
			next = 0
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"pagination": map[string]int{"next": next}, "results": res})
	}))
	defer srv.Close()
	p := &Poller{API: &Client{BaseURL: srv.URL, Token: "t"}}
	got, truncated, err := p.fetch(context.Background(), "login_failed", base.Add(-time.Duration(total)*time.Second))
	if err != nil || !truncated || len(got) != maxPages*100 {
		t.Fatalf("应截断并保留 %d 条：%d 条 %v %v", maxPages*100, len(got), truncated, err)
	}
	if got[len(got)-1].PK != itoa(total-1) || got[0].PK != itoa(250) {
		t.Fatalf("应保留紧接游标的最旧部分：%s..%s", got[0].PK, got[len(got)-1].PK)
	}
}
