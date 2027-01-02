package traffic

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"openxdr/server/internal/containment"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"openxdr/server/ent"
)

func testQuery() Query {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	return Query{Version: 1, Limit: 50, Window: Window{Address: "192.0.2.1", From: start, To: start.Add(time.Minute)}, Filters: Filters{View: "records", Peer: "2001:db8::1", Protocol: "http", CommunityID: "1:abc"}}
}

const pair = `"id":"s","source":{"ip":"2001:db8::1","port":80},"destination":{"ip":"::ffff:192.0.2.1"},"protocol":"http","communityId":"1:abc"`
const record = `{` + pair + `,"time":"2026-01-01T00:01:00Z","fields":{"status":200,"host":"a\nb","path":"/ok?secret#bad","sql":"hidden","userAgent":"--password clear"},"summary":"hidden"}`
const records = `{"version":1,"truncated":false,"new":true,"records":[` + record + `]}`

func TestAnswer(t *testing.T) {
	q := testQuery()
	ans, reason := q.decode([]byte(records), "")
	if reason != "" || len(ans.Items) != 1 {
		t.Fatal(reason)
	}
	b, _ := json.Marshal(ans.Items)
	if strings.ContainsAny(string(b), "?#") || strings.Contains(string(b), "hidden") || strings.Contains(string(b), "clear") || !strings.Contains(string(b), `"host":"ab"`) || !strings.Contains(string(b), `"path":"/ok"`) {
		t.Fatal(string(b))
	}
	for _, bad := range []string{
		strings.Replace(records, "false", "null", 1),
		strings.Replace(records, "false", `"false"`, 1),
		strings.Replace(records, `"version":1`, `"version":2`, 1),
		strings.Replace(records, `"status":200`, `"status":{}`, 1),
		strings.Replace(records, `"port":80`, `"port":65536`, 1),
		strings.Replace(records, `"port":80`, `"port":null`, 1),
		strings.Replace(records, `"id":"s"`, `"id":1`, 1),
		strings.Replace(records, `"communityId":"1:abc"`, `"communityId":"`+strings.Repeat("x", 65)+`"`, 1),
		strings.Replace(records, record, strings.Repeat(record+",", 50)+record, 1),
		records + `{}`,
		`{"version":1,"truncated":false,"records":null}`,
		`{"version":1,"records":[]}`,
		`{"version":1,"truncated":false,"records":[],"sessions":[]}`,
	} {
		if _, r := q.decode([]byte(bad), ""); r != "invalid_answer" {
			t.Fatal("接受不合约的响应", bad[:min(len(bad), 100)])
		}
	}
	for old, repl := range map[string]string{"192.0.2.1": "192.0.2.2", "2001:db8::1": "2001:db8::2", "http": "dns", "1:abc": "1:def", "00:01:00": "00:01:01"} {
		bad := strings.Replace(records, record, record+","+strings.Replace(record, old, repl, 1), 1)
		if got, r := q.decode([]byte(bad), ""); r != "invalid_answer" || len(got.Items) > 0 {
			t.Fatal("未整批拒绝", old)
		}
	}
	q.View = "sessions"
	session := `{"version":1,"truncated":true,"sessions":[{` + pair + `,"transport":"tcp","start":"2025-12-31T23:00:00Z","end":"2026-01-01T00:00:00Z","bytesToSource":9007199254740993}]}`
	if got, r := q.decode([]byte(session), ""); r != "" || !got.Truncated || got.Items[0].(map[string]any)["bytesToSource"] != int64(9007199254740993) {
		t.Fatal(r, got)
	}
	if _, r := q.decode([]byte(strings.Replace(session, "2026-01-01T00:00:00", "2025-12-31T23:59:59", 1)), ""); r != "invalid_answer" {
		t.Fatal(r)
	}
}

func TestFields(t *testing.T) {
	q := testQuery()
	for proto, key := range map[string]string{"dns": "answers", "tls": "ja4", "ssh": "hostKeyFingerprint", "smb": "fileName", "kerberos": "service", "ntlm": "user", "sql": "statement"} {
		q.Protocol = proto
		data := strings.NewReplacer("http", proto, `"status":200`, fmt.Sprintf(`"%s":["test-secret","abc"]`, key)).Replace(records)
		got, r := q.decode([]byte(data), "test-secret")
		if r != "" {
			t.Fatal(r)
		}
		b, _ := json.Marshal(got.Items)
		if strings.Contains(string(b), "test-secret") || strings.Contains(string(b), "path") || strings.Contains(string(b), `"abc"`) != (proto != "sql") {
			t.Fatal(string(b))
		}
	}
	if s := clean("a\u202eb\u200bc", ""); s != "abc" {
		t.Fatal("方向与零宽控制符未去掉", s)
	}
	if v, _ := cleanField(slices.Repeat([]any{"a"}, 1000), false, ""); len(v.([]any)) != 50 {
		t.Fatal("数组未截断")
	}
	long := "ab" + strings.Repeat("字", 110)
	for _, s := range Shorten(map[string]any{"fields": []any{long}}).(map[string]any)["fields"].([]any) {
		if s != long[:299] {
			t.Fatal(s)
		}
	}
	if v, _ := cleanField("/p#q?x", true, ""); v != "/p" {
		t.Fatal(v)
	}
}

func TestResolve(t *testing.T) {
	id, gid, aid := uuid.New(), uuid.New(), uuid.New()
	start := time.Now().UTC().Truncate(time.Millisecond).Add(-2 * time.Hour)
	event := &ent.Event{Source: "connector", Ts: start, AssetID: &aid, Raw: json.RawMessage(fmt.Sprintf(`{"start_time":1,"metadata":{"asset_role":"destination"},"src_endpoint":{"ip":"192.0.2.1"},"dst_endpoint":{"ip":"::ffff:192.0.2.2"},"end_time":%d}`, start.Add(time.Hour).UnixMilli()))}
	a := &ent.Alert{IncidentID: &id, GroupID: &gid, AssetID: &aid, Edges: ent.AlertEdges{Event: event, Asset: &ent.Asset{ID: aid, GroupID: &gid}}}
	win, r := Resolve(id, a)
	if r != "" || !win.Clipped || win.Address != "192.0.2.2" || win.To.Sub(win.From) != time.Hour || !win.From.Equal(start.Add(-15*time.Minute)) {
		t.Fatal(win, r)
	}
	event.Ts = time.Now()
	event.Raw = json.RawMessage(`{"metadata":{"asset_role":"device"},"device":{"ip":"2001:db8::a"}}`)
	win, r = Resolve(id, a)
	if r != "" || win.To.After(time.Now()) || win.To.Before(event.Ts) || win.Address != "2001:db8::a" {
		t.Fatal(win, r)
	}
	event.Raw = json.RawMessage(`{"metadata":{"asset_role":"device","asset_by":"hostname"},"device":{"ip":"192.0.2.9","hostname":"h"}}`)
	if _, r = Resolve(id, a); r != "no_address" {
		t.Fatal("按主机名认出的资产不能用未核实的 IP", r)
	}
}

func TestLimits(t *testing.T) {
	c := new(Client)
	id := version{id: uuid.New(), updated: 1}
	now := time.Now()
	if c.enter(id, now) != "" || c.enter(id, now) != "" || c.enter(id, now) != "busy" {
		t.Fatal("并发限额")
	}
	c.leave(id, "timeout", now)
	c.leave(id, "", now)
	for _, reason := range []string{"timeout", "invalid_argument", "canceled", "source_error", "timeout", "invalid_answer", "timeout"} {
		if c.enter(id, now) != "" {
			t.Fatal("提前熔断")
		}
		c.leave(id, reason, now)
	}
	if c.enter(id, now.Add(299*time.Second)) != "circuit_open" || c.enter(version{id: id.id, updated: 2}, now) != "" || c.enter(id, now.Add(5*time.Minute)) != "" {
		t.Fatal("熔断或恢复时间错误")
	}
}

func TestActivity(t *testing.T) {
	q := testQuery()
	q.Filters, q.Limit, q.Via = Filters{View: "activity"}, 0, []string{"192.0.2.100"}
	if b, _ := json.Marshal(q); string(b) != `{"version":1,"address":"192.0.2.1","from":"2026-01-01T00:00:00Z","to":"2026-01-01T00:01:00Z","view":"activity","via":["192.0.2.100"]}` {
		t.Fatal(string(b))
	}
	const count = `{"requests":9,"paths":7,"sites":2,"status2xx":1,"status3xx":1,"status4xx":6,"status5xx":0,"first":"2026-01-01T00:00:00Z","last":"2026-01-01T00:01:00Z","sample":"/secret"}`
	const body = `{"version":1,"truncated":false,"activity":{"forwarded":` + count + `}}`
	got, reason := q.decode([]byte(body), "")
	want := containment.RequestCount{Requests: 9, Paths: 7, Sites: 2, Status2xx: 1, Status3xx: 1, Status4xx: 6, First: q.From, Last: q.To}
	if reason != "" || got.Requests.Direct != nil || got.Requests.ViaGateway == nil || *got.Requests.ViaGateway != want || got.Requests.Partial {
		t.Fatalf("%s %+v", reason, got.Requests)
	}
	if got, reason := q.decode([]byte(`{"version":1,"truncated":true,"activity":{}}`), ""); reason != "" || got.Requests != (containment.Requests{Partial: true}) {
		t.Fatalf("没有请求：%s %+v", reason, got.Requests)
	}
	for _, bad := range []string{
		strings.Replace(body, `"requests":9`, `"requests":7`, 1), // 各类应答加起来比请求还多
		strings.Replace(body, `"requests":9`, `"requests":-1`, 1),
		strings.Replace(body, `"paths":7,`, ``, 1),
		strings.Replace(body, `"sites":2`, `"sites":"2"`, 1),
		strings.Replace(body, `"status2xx":1`, `"status2xx":9223372036854775807`, 1),
		strings.Replace(body, `00:01:00Z`, `00:01:01Z`, 1), // 超出查询范围
		strings.Replace(body, count, `[]`, 1),
		strings.Replace(body, `"activity"`, `"sessions"`, 1),
		strings.Replace(body, `"truncated":false`, `"truncated":null`, 1),
	} {
		if _, reason := q.decode([]byte(bad), ""); reason != "invalid_answer" {
			t.Error("接受不合约的响应", bad)
		}
	}
	direct := q
	direct.Via = nil
	if _, reason := direct.decode([]byte(body), ""); reason != "invalid_answer" {
		t.Error("没说认哪个代理，不该有转发的计数")
	}
	if !q.valid() || !direct.valid() {
		t.Error("正常的查询")
	}
	for name, change := range map[string]func(*Query){
		"别的条件不起作用": func(q *Query) { q.Protocol = "http" },
		"条数":       func(q *Query) { q.Limit = 5 },
		"代理不是地址":   func(q *Query) { q.Via = []string{"proxy.example"} },
		"代理太多":     func(q *Query) { q.Via = slices.Repeat(q.Via, maxVia+1) },
		"超过一小时":    func(q *Query) { q.To = q.From.Add(time.Hour + 1) },
		"别的视图不认代理": func(q *Query) { q.View, q.Limit = "sessions", 50 },
	} {
		c := q
		if change(&c); c.valid() {
			t.Error("应拒绝：" + name)
		}
	}
	if q.Filters.Valid() {
		t.Error("控制台不能查 activity")
	}
	for reason, want := range map[string][2]string{
		"":                 {"ok", ""},
		"invalid_argument": {"unsupported", ""},
		"timeout":          {"error", "timeout"},
		"source_error":     {"error", "source_error"},
	} {
		st, code := ActivityStatus(reason)
		if st != want[0] || code != want[1] {
			t.Errorf("ActivityStatus(%q) = (%q, %q), want %v", reason, st, code, want)
		}
	}
}

// 数请求总量只作参考：它连着失败，不能把核对访客地址、封后验证用的查询也停掉
func TestActivityBreakerIsSeparate(t *testing.T) {
	c, now := &Client{}, time.Now()
	main := version{id: uuid.New()}
	optional := main
	optional.optional = true
	for range 2 {
		if r := c.enter(optional, now); r != "" {
			t.Fatal(r)
		}
		if r := c.enter(optional, now); r != "busy" {
			t.Fatal("同时只该有一个", r)
		}
		c.leave(optional, "timeout", now)
	}
	if r := c.enter(optional, now); r != "circuit_open" {
		t.Fatal(r)
	}
	for range 2 {
		if r := c.enter(main, now); r != "" {
			t.Fatal("受了牵连", r)
		}
	}
}

func TestClientFailures(t *testing.T) {
	const token = "test-secret"
	for code, want := range map[int]string{200: "invalid_answer", 400: "invalid_argument", 401: "source_error", 302: "source_error", 429: "busy", 504: "timeout"} {
		ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/query" || r.Header.Get("Authorization") != "Bearer "+token {
				t.Error("请求不符合合同")
			}
			w.Header().Set("Location", "/redirect")
			w.WriteHeader(code)
			if code == 200 {
				fmt.Fprint(w, records, strings.Repeat(" ", 1<<20))
				return
			}
			fmt.Fprint(w, "remote-message", token)
		}))
		ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}))
		_, reason := testQuery().send(t.Context(), new(http.Transport), ts.URL, ca, token)
		ts.Close()
		if reason != want {
			t.Fatal(code, reason)
		}
	}
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	if _, r := testQuery().send(ctx, new(http.Transport), "https://example.invalid", "", token); r != "timeout" {
		t.Fatal(r)
	}
	gone, leave := context.WithCancel(t.Context())
	leave()
	if _, r := testQuery().send(gone, new(http.Transport), "https://example.invalid", "", token); r != "canceled" {
		t.Fatal(r)
	}
}
