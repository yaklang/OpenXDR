//go:build integration

package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/internal/auth"
	"openxdr/server/internal/hostimport"
	integrationapi "openxdr/server/internal/integration"
	"openxdr/server/internal/runparam"
	"openxdr/server/internal/testdb"
	"openxdr/server/internal/traffic"
)

func TestTrafficActivityStatus(t *testing.T) {
	ctx, db := testdb.New(t)
	t.Setenv("TRAFFIC_LOOKUP_ENABLED", "true")
	params, err := runparam.New(db)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := hostimport.NewVault(base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	const token = "activity-status-secret"
	var activityMode atomic.Int32 // 400=unsupported, 200=ok, 503=error
	activityMode.Store(400)
	base, network, ca := trafficAdapter(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q traffic.Query
		if r.URL.Path != "/v1/query" || r.Method != "POST" || r.Header.Get("Authorization") != "Bearer "+token || json.NewDecoder(r.Body).Decode(&q) != nil {
			w.WriteHeader(401)
			return
		}
		if q.View == "activity" {
			switch activityMode.Load() {
			case 200:
				fmt.Fprint(w, `{"version":1,"truncated":false,"activity":{}}`)
			case 400:
				w.WriteHeader(400)
				fmt.Fprint(w, `{"error":{"code":"invalid_argument","message":"unsupported"}}`)
			default:
				w.WriteHeader(503)
				fmt.Fprint(w, `{"error":{"code":"unavailable","message":"down"}}`)
			}
			return
		}
		fmt.Fprint(w, `{"version":1,"truncated":false,"sessions":[]}`)
	}))

	mux := http.NewServeMux()
	allow := &integrationapi.OutboundAllow{DB: db, Locked: network}
	tr := MapTraffic(mux, NewTraffic(db, vault, allow, params))
	links := &Links{Traffic: tr, ConnectorEnabled: func() bool { return true }, Origin: func(context.Context) string { return "https://example.org" }}
	links.MapAdmin(mux)

	g := db.Group.Create().SetName("act-group").SaveX(ctx)
	admin := &ent.User{ID: uuid.New(), Role: "admin"}

	call := func(method, path string, body any) (int, []byte) {
		t.Helper()
		var r *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		} else {
			r = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, r).WithContext(auth.WithUser(ctx, admin))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w.Code, w.Body.Bytes()
	}

	code, _ := call("POST", trafficSources, map[string]any{
		"groupId": g.ID, "enabled": true, "name": "ndr-src", "url": base, "token": token, "ca": ca,
	})
	if code != 201 {
		t.Fatalf("create traffic source: %d", code)
	}
	src := db.TrafficSource.Query().OnlyX(ctx)
	link := db.ProductLink.Create().SetName("ndr-link").SetProduct("ndr").SetGroupID(g.ID).SetTrafficSourceID(src.ID).SaveX(ctx)

	readSource := func() map[string]any {
		t.Helper()
		st, body := call("GET", trafficSources, nil)
		if st != 200 {
			t.Fatalf("list sources: %d %s", st, body)
		}
		var resp struct {
			Items []map[string]any `json:"items"`
		}
		if err := json.Unmarshal(body, &resp); err != nil || len(resp.Items) != 1 {
			t.Fatalf("decode sources: %v %s", err, body)
		}
		return resp.Items[0]
	}

	readLookupCap := func() map[string]any {
		t.Helper()
		st, body := call("GET", "/api/links", nil)
		if st != 200 {
			t.Fatalf("list links: %d %s", st, body)
		}
		var resp struct {
			Items []struct {
				Capabilities []map[string]any `json:"capabilities"`
			} `json:"items"`
		}
		if err := json.Unmarshal(body, &resp); err != nil || len(resp.Items) != 1 || len(resp.Items[0].Capabilities) != 1 {
			t.Fatalf("decode links: %v %s", err, body)
		}
		return resp.Items[0].Capabilities[0]
	}

	// 1. 流量源不支持 activity（返回 400）：AI 审批查总量或测试连接后，应显示 unsupported，且主回查保持正常
	now := time.Now().UTC()
	if _, reason, err := tr.Requests(ctx, g.ID, "198.51.100.7", nil, now.Add(-time.Minute), now); err != nil || reason != "invalid_argument" {
		t.Fatalf("Requests unsupported: reason=%q err=%v", reason, err)
	}
	row := readSource()
	if row["activityStatus"] != "unsupported" || row["activityCheckedAt"] == nil || row["lastErrorAt"] != nil {
		t.Fatalf("期望流量源记录 activityStatus=unsupported 且不影响主状态，实际：%v", row)
	}
	capRow := readLookupCap()
	if capRow["activityStatus"] != "unsupported" || capRow["status"] == "error" {
		t.Fatalf("期望对接状态显示 activityStatus=unsupported 且主回查非 error，实际：%v", capRow)
	}

	// 2. 上游支持 activity 后，点对接检查（/check）立即可见 ok
	activityMode.Store(200)
	st, checkBody := call("POST", "/api/links/"+link.ID.String()+"/check", nil)
	if st != 200 {
		t.Fatalf("check link: %d %s", st, checkBody)
	}
	row = readSource()
	if row["activityStatus"] != "ok" || row["activityError"] != "" {
		t.Fatalf("期望 check 后 activityStatus=ok，实际：%v", row)
	}
	capRow = readLookupCap()
	if capRow["activityStatus"] != "ok" || capRow["status"] != "ok" {
		t.Fatalf("期望对接状态 activityStatus=ok，实际：%v", capRow)
	}

	// 3. activity 连续失败（503）触发 optional 熔断：显示 error + source_error，但主回查 Contacts 与 lookup 主状态不受影响
	activityMode.Store(503)
	for range 2 {
		if _, reason, err := tr.Requests(ctx, g.ID, "198.51.100.8", nil, now.Add(-time.Minute), now); err != nil || reason != "source_error" {
			t.Fatalf("Requests 503: reason=%q err=%v", reason, err)
		}
	}
	if _, reason, err := tr.Requests(ctx, g.ID, "198.51.100.8", nil, now.Add(-time.Minute), now); err != nil || reason != "circuit_open" {
		t.Fatalf("期望 activity 独立熔断，实际 reason=%q err=%v", reason, err)
	}
	if _, reason, err := tr.Contacts(ctx, g.ID, "198.51.100.8", "", now.Add(-time.Minute), now); err != nil || reason != "" {
		t.Fatalf("核对封锁用的 Contacts 不应受 activity 熔断影响：reason=%q err=%v", reason, err)
	}
	row = readSource()
	if row["activityStatus"] != "error" || row["activityError"] != "source_error" || row["lastErrorAt"] != nil {
		t.Fatalf("期望 activityStatus=error, activityError=source_error 且不影响主状态，实际：%v", row)
	}
	capRow = readLookupCap()
	if capRow["activityStatus"] != "error" || capRow["activityError"] != "source_error" || capRow["status"] != "ok" {
		t.Fatalf("期望对接状态显示 activityStatus=error 且 lookup 主状态仍 ok，实际：%v", capRow)
	}

	// 4. 修改流量源令牌后清空旧的 activity 状态并允许重新测试
	activityMode.Store(400)
	st, _ = call("PUT", trafficSources+"/"+src.ID.String(), map[string]any{
		"name": "ndr-src", "url": base, "token": token, "enabled": true,
	})
	if st != 200 {
		t.Fatalf("update source: %d", st)
	}
	row = readSource()
	if row["activityStatus"] != "" || row["activityCheckedAt"] != nil {
		t.Fatalf("更换令牌后应清空旧 activity 状态，实际：%v", row)
	}
	st, testBody := call("POST", trafficSources+"/"+src.ID.String()+"/test", nil)
	if st != 200 {
		t.Fatalf("test source: %d %s", st, testBody)
	}
	var testRes map[string]any
	if err := json.Unmarshal(testBody, &testRes); err != nil || testRes["ok"] != true || testRes["activityStatus"] != "unsupported" {
		t.Fatalf("期望测试连通 ok=true 且附带 activityStatus=unsupported，实际：%s", testBody)
	}
}
