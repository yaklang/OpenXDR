//go:build integration

package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/auditlog"
	"openxdr/server/internal/auth"
	"openxdr/server/internal/hostimport"
	integrationapi "openxdr/server/internal/integration"
	"openxdr/server/internal/runparam"
	"openxdr/server/internal/testdb"
	"openxdr/server/internal/traffic"
)

// 出站策略禁止回环，只监听本机一个私网地址，显式放行该地址。
func trafficAdapter(t *testing.T, handler http.Handler) (string, string, string) {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	var ip net.IP
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsPrivate() {
			ip = n.IP
			break
		}
	}
	if ip == nil {
		t.Skip("无本机私网地址")
	}
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: ip})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{ip}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(handler)
	ts.Listener.Close()
	ts.Listener = ln
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts.URL, ip.String() + "/32", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestTrafficLookup(t *testing.T) {
	ctx, db := testdb.New(t)
	t.Setenv("TRAFFIC_LOOKUP_ENABLED", "")
	params, err := runparam.New(db)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := hostimport.NewVault(base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	const token = "test-access-secret"
	base, network, ca := trafficAdapter(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q traffic.Query
		if r.URL.Path != "/v1/query" || r.Method != "POST" || r.Header.Get("Authorization") != "Bearer "+token || json.NewDecoder(r.Body).Decode(&q) != nil || q.Version != 1 {
			t.Error("请求错误")
			w.WriteHeader(401)
			return
		}
		if q.View == "sessions" {
			if q.Address != "192.0.2.1" || q.Limit != 1 || q.To.Sub(q.From) != time.Minute {
				t.Error("测试连接范围错误")
			}
			fmt.Fprint(w, `{"version":1,"truncated":false,"sessions":[]}`)
			return
		}
		if q.View == "activity" {
			w.WriteHeader(400)
			return
		}
		if q.Address != "192.0.2.7" || q.Protocol != "http" || q.Peer != "192.0.2.8" || q.CommunityID != "1:abc" {
			t.Error("错误的查询范围")
		}
		fmt.Fprintf(w, `{"version":1,"truncated":false,"records":[{"id":"row-secret","time":%q,"source":{"ip":"192.0.2.7"},"destination":{"ip":"192.0.2.8"},"communityId":"1:abc","protocol":"http","fields":{"path":"/ok?hidden","method":"GET","host":%q,"sql":"hidden"}}]}`, q.From.Format(time.RFC3339Nano), token)
	}))
	mux := http.NewServeMux()
	allow := &integrationapi.OutboundAllow{DB: db}
	lookup := MapTraffic(mux, NewTraffic(db, vault, allow, params))
	mux.Handle("/api/system-integrations/", Integrations(db, vault, allow))
	mux.Handle("/", HandlerWithTraffic(db, nil, loadRules(t), nil, nil, nil, nil, lookup))
	g := db.Group.Create().SetName("one").SaveX(ctx)
	other := db.Group.Create().SetName("two").SaveX(ctx)
	host := db.Asset.Create().SetHostname("test").SetGroupID(g.ID).SetIPAddrs([]string{"192.0.2.99"}).SaveX(ctx)
	admin := &ent.User{ID: uuid.New(), Role: "admin"}
	member := func(name string, groupID uuid.UUID, role string) *ent.User {
		u := db.User.Create().SetUsername(name).SetPasswordHash("x").SetRole("viewer").SaveX(ctx)
		db.GroupMember.Create().SetGroupID(groupID).SetUserID(u.ID).SetRole(role).SaveX(ctx)
		return u
	}
	analyst := member("analyst", g.ID, "analyst")
	viewer := member("viewer", g.ID, "viewer")
	foreign := member("foreign", other.ID, "analyst")
	call := func(u *ent.User, method, path string, body any, status int, contains string) string {
		t.Helper()
		data, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, bytes.NewReader(data)).WithContext(auth.WithUser(ctx, u))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		s := w.Body.String()
		if strings.Contains(s, token) || strings.Contains(s, "BEGIN CERTIFICATE") || strings.Contains(s, "hidden") {
			t.Fatal("泄露敏感数据")
		}
		if w.Code != status || !strings.Contains(s, contains) {
			t.Fatalf("%s %s 状态 %d，应为 %d 并含 %s，实际 %s", method, path, w.Code, status, contains, s)
		}
		return s
	}
	call(analyst, "GET", trafficSources, nil, 403, "forbidden")
	input := map[string]any{"groupId": g.ID, "enabled": true, "name": "test", "url": base, "token": token, "ca": "invalid"}
	call(admin, "POST", trafficSources, input, 400, "invalid_argument")
	input["ca"] = ca
	call(admin, "POST", trafficSources, input, 201, "••••cret")
	call(admin, "POST", trafficSources, input, 409, "conflict")
	call(admin, "GET", trafficSources, nil, 200, `"lookupEnabled":false`)
	src := db.TrafficSource.Query().OnlyX(ctx)
	if _, err := vault.Open(src.Secret, traffic.Binding(uuid.New())); err == nil {
		t.Fatal("令牌未绑定 ID")
	}
	path := trafficSources + "/" + src.ID.String()
	call(admin, "POST", path+"/test", nil, 200, "source_error")
	allow.Locked = network
	call(admin, "POST", path+"/test", nil, 200, `"ok":true`)
	update := map[string]any{"name": "test", "enabled": true, "url": base + "/new"}
	call(admin, "PUT", path, update, 400, "invalid_argument")
	update["url"] = base
	update["groupId"] = other.ID
	call(admin, "PUT", path, update, 400, "invalid_argument")
	delete(update, "groupId")
	call(admin, "PUT", path, update, 200, `"hasCa":true`)
	inc := db.Incident.Create().SetTitle("one").SetGraph(json.RawMessage(`{}`)).SaveX(ctx)
	second := db.Incident.Create().SetTitle("two").SetGraph(json.RawMessage(`{}`)).SaveX(ctx)
	makeAlert := func(i *ent.Incident, source, role string) *ent.Alert {
		now := time.Now().Add(-time.Hour)
		raw := json.RawMessage(fmt.Sprintf(`{"metadata":{"asset_role":%q},"device":{"hostname":"test"},"src_endpoint":{"ip":"192.0.2.7"}}`, role))
		e := db.Event.Create().SetSource(source).SetTs(now).SetAssetID(host.ID).SetClassUID(2004).SetRaw(raw).SaveX(ctx)
		return db.Alert.Create().SetIncidentID(i.ID).SetEventID(e.ID).SetGroupID(g.ID).SetAssetID(host.ID).SetTs(now).SetRuleID("ext:example").SetSeverity(3).SaveX(ctx)
	}
	a := makeAlert(inc, "connector", "source")
	detail := "/api/incidents/" + inc.ID.String()
	query := func(a *ent.Alert) string {
		return detail + "/alerts/" + a.ID.String() + "/traffic?view=records&protocol=http&peer=192.0.2.8&communityId=1:abc"
	}
	call(analyst, "GET", query(a), nil, 200, "disabled")
	if _, err := params.Save(ctx, []runparam.Change{{Key: "TRAFFIC_LOOKUP_ENABLED", Value: "true"}}); err != nil {
		t.Fatal(err)
	}
	call(viewer, "GET", query(a), nil, 404, "")
	call(foreign, "GET", query(a), nil, 404, "")
	call(analyst, "GET", query(makeAlert(second, "connector", "source")), nil, 404, "")
	call(analyst, "GET", query(a)+"&address=192.0.2.9", nil, 400, "")
	call(analyst, "GET", query(makeAlert(inc, "connector", "device")), nil, 200, "no_address")
	call(analyst, "GET", query(makeAlert(inc, "av", "source")), nil, 200, "not_connector")
	update["enabled"] = false
	call(admin, "PUT", path, update, 200, `"enabled":false`)
	call(analyst, "GET", query(a), nil, 200, "no_source")
	if strings.Contains(call(analyst, "GET", detail, nil, 200, `"traffic":false`), `"traffic":true`) {
		t.Fatal("停用流量源后仍显示可查")
	}
	update["enabled"] = true
	call(admin, "PUT", path, update, 200, `"enabled":true`)
	call(analyst, "GET", detail, nil, 200, `"traffic":true`)
	call(analyst, "GET", query(a), nil, 200, `"path":"/ok"`)
	update["ca"] = ""
	call(admin, "PUT", path, update, 200, `"hasCa":false`)
	call(admin, "POST", path+"/test", nil, 200, "source_error")
	src = db.TrafficSource.GetX(ctx, src.ID)
	if src.LastSuccessAt == nil || src.LastErrorAt == nil || src.LastError != "source_error" {
		t.Fatal("未记录测试结果")
	}
	host.Update().SetGroupID(other.ID).ExecX(ctx)
	call(admin, "GET", query(a), nil, 200, "asset_moved")
	call(analyst, "GET", query(a), nil, 404, "")
	host.Update().SetGroupID(g.ID).ExecX(ctx)
	db.Alert.Create().SetGroupID(other.ID).SetIncidentID(inc.ID).SetTs(time.Now()).SetRuleID("ext:other").SetSeverity(3).SaveX(ctx)
	call(admin, "GET", query(a), nil, 200, "multi_group")
	call(analyst, "GET", query(a), nil, 404, "")
	if strings.Contains(call(admin, "GET", detail, nil, 200, `"traffic":false`), `"traffic":true`) {
		t.Fatal("跨组详情仍显示可查")
	}
	call(admin, "DELETE", path, nil, 204, "")
	call(admin, "POST", trafficSources, input, 201, "••••cret")
	call(admin, "DELETE", "/api/groups/"+g.ID.String(), nil, 204, "")
	if db.TrafficSource.Query().ExistX(ctx) {
		t.Fatal("删组后仍保留流量源")
	}
	logs := db.AuditLog.Query().AllX(ctx)
	data, _ := json.Marshal(logs)
	if bytes.Contains(data, []byte(token)) || bytes.Contains(data, []byte("row-secret")) || !bytes.Contains(data, []byte("1:abc")) || db.AuditLog.Query().Where(auditlog.ActionEQ("traffic_query")).CountX(ctx) != 8 {
		t.Fatal("审计缺失或含返回内容")
	}
}
