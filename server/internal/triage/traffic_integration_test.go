//go:build integration

package triage_test

import (
	"bytes"
	"context"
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
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/verdictrevision"
	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/hostimport"
	"openxdr/server/internal/incidentwork"
	"openxdr/server/internal/integration"
	"openxdr/server/internal/review"
	"openxdr/server/internal/testdb"
	"openxdr/server/internal/traffic"
	"openxdr/server/internal/triage"
)

const trafficToken = "leak-access-token"

// trafficBench 真实的回查客户端 + 假适配器 + 脚本化模型，跑完整的一轮研判
type trafficBench struct {
	*testing.T
	ctx    context.Context
	db     *ent.Client
	client *traffic.Client
	engine *triage.Engine
	group  *ent.Group
	host   *ent.Asset
	src    *ent.TrafficSource
	inc    *ent.Incident
	on     bool

	mu         sync.Mutex
	adapter    func(w http.ResponseWriter, q traffic.Query)
	queries    []traffic.Query
	model      func(n int, body string) []triage.ScriptedCall // 主研判第 n 次调用（从 1 起）
	deny       map[string]int                                 // 模型名 → 从第几次主研判调用起返回 402
	calls      int
	main       []modelRequest
	audits     []string // 对抗复核收到的
	gates      []string // 出厂门控收到的
	enrich     []modelRequest
	everything bytes.Buffer // 所有发给模型的内容
	logs       lockedBuffer
}

type modelRequest struct {
	Model    string           `json:"model"`
	Messages []map[string]any `json:"messages"`
	Tools    []struct {
		Function struct{ Name string } `json:"function"`
	} `json:"tools"`
	raw string
}

func (r modelRequest) last() string {
	s, _ := r.Messages[len(r.Messages)-1]["content"].(string)
	return s
}

func (r modelRequest) tools() []string {
	var out []string
	for _, t := range r.Tools {
		out = append(out, t.Function.Name)
	}
	return out
}

type lockedBuffer struct {
	mu sync.Mutex
	bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.Buffer.Write(p)
}

func yes() bool { return true }

func newTrafficBench(t *testing.T) *trafficBench {
	t.Helper()
	ctx, db := testdb.New(t)
	vault, err := hostimport.NewVault(base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	b := &trafficBench{T: t, ctx: ctx, db: db, on: true}
	base, network, ca := b.listen()
	b.client = &traffic.Client{DB: db, Vault: vault, Allow: &integration.OutboundAllow{DB: db, Locked: network}}
	b.group = db.Group.Create().SetName("one").SaveX(ctx)
	b.host = db.Asset.Create().SetHostname("web-01").SetOs("linux").SetGroupID(b.group.ID).SetIPAddrs([]string{"192.0.2.99"}).SaveX(ctx)
	id := uuid.New()
	sealed, err := vault.Seal(hostimport.Secret{Password: trafficToken}, traffic.Binding(id))
	if err != nil {
		t.Fatal(err)
	}
	b.src = db.TrafficSource.Create().SetID(id).SetGroupID(b.group.ID).SetName("源一").SetURL(base).SetCa(ca).SetSecret(sealed).SetTokenHint("oken").SetCreatedBy("t").SetEnabled(true).SaveX(ctx)
	llm := httptest.NewServer(http.HandlerFunc(b.serve))
	t.Cleanup(llm.Close)
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&b.logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })
	b.engine = &triage.Engine{DB: db, AdversarialCheckEnabled: yes, EvidenceGateEnabled: yes,
		Traffic: &traffic.Investigator{Client: b.client, Enabled: func() bool { return b.on }},
		Runtime: triage.NewTestRuntime(t, airuntime.Config{BaseURL: llm.URL, Model: "m", FallbackModels: "backup", APIKey: "k", Protocol: airuntime.ProtocolChatCompletions}, nil)}
	b.inc = b.incident()
	b.adapter = func(w http.ResponseWriter, q traffic.Query) { fmt.Fprint(w, sessions(q, 1)) }
	return b
}

// listen 出站策略禁止回环，只监听本机一个私网地址
func (b *trafficBench) listen() (url, network, ca string) {
	b.Helper()
	addrs, _ := net.InterfaceAddrs()
	i := slices.IndexFunc(addrs, func(a net.Addr) bool {
		n, ok := a.(*net.IPNet)
		return ok && n.IP.To4() != nil && n.IP.IsPrivate()
	})
	if i < 0 {
		b.Skip("无本机私网地址")
	}
	ip := addrs[i].(*net.IPNet).IP
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: ip})
	if err != nil {
		b.Fatal(err)
	}
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{ip}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		b.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q traffic.Query
		if json.NewDecoder(r.Body).Decode(&q) != nil || r.Header.Get("Authorization") != "Bearer "+trafficToken {
			w.WriteHeader(401)
			return
		}
		b.mu.Lock()
		b.queries = append(b.queries, q)
		handle := b.adapter
		b.mu.Unlock()
		handle(w, q)
	}))
	ts.Listener.Close()
	ts.Listener = ln
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	ts.StartTLS()
	b.Cleanup(ts.Close)
	return ts.URL, ip.String() + "/32", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func (b *trafficBench) serve(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	req := modelRequest{raw: string(raw)}
	_ = json.Unmarshal(raw, &req)
	system, _ := req.Messages[0]["content"].(string)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.everything.Write(raw)
	submit := func(args string) {
		triage.WriteToolCalls(w, []triage.ScriptedCall{{ID: "s", Name: "submit_turn_output", Args: args}}, 100, 30, 0, 0)
	}
	switch {
	case strings.Contains(system, "对抗复核员"):
		b.audits = append(b.audits, string(raw))
		submit(`{"confirmed":true,"risk_flags":[],"reason":"证据充分"}`)
	case strings.Contains(system, "异步深度增强狩猎员"):
		b.enrich = append(b.enrich, req)
		submit(`{"verdict_changed":false,"blast_radius":[],"persistence_findings":[],"revised_verdict":"suspicious","revised_confidence":80,"counter_evidence":[],"summary_addendum":"未见扩散","evidence_ids":[]}`)
	case strings.Contains(req.last(), "研判出厂证据质检员"):
		b.gates = append(b.gates, string(raw))
		triage.WriteText(w, `{"pass":true,"severity":"none","findings":[],"reason":"一致"}`)
	default:
		b.calls++
		if at, ok := b.deny[req.Model]; ok && b.calls >= at {
			w.WriteHeader(http.StatusPaymentRequired)
			fmt.Fprint(w, `{"error":{"message":"insufficient balance"}}`)
			return
		}
		b.main = append(b.main, req)
		calls := b.model(b.calls, string(raw))
		triage.WriteToolCalls(w, calls, 100, 30, 0, 0)
	}
}

func (b *trafficBench) incident() *ent.Incident {
	return b.db.Incident.Create().SetTitle("外部告警").SetGraph(json.RawMessage(`{}`)).SaveX(b.ctx)
}

// alert source 为 connector 时带接入来源与端点；host 为 nil 表示没认出主机
func (b *trafficBench) alert(inc *ent.Incident, source string, sev int16, host *ent.Asset) *ent.Alert {
	ts := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	raw := `{"process":{"pid":7,"cmd_line":"id"}}`
	if source != "agent" {
		raw = `{"metadata":{"asset_role":"source"},"device":{"hostname":"web-01"},"src_endpoint":{"ip":"192.0.2.7"},"message":"外部检测"}`
	}
	ev := b.db.Event.Create().SetSource(source).SetTs(ts).SetClassUID(2004).SetRaw(json.RawMessage(raw))
	al := b.db.Alert.Create().SetIncidentID(inc.ID).SetTs(ts).SetRuleID("r:" + source).SetSeverity(sev)
	if host != nil {
		ev.SetAssetID(host.ID)
		al.SetAssetID(host.ID)
	}
	if source == "connector" {
		al.SetIntegrationID(uuid.New()).SetGroupID(b.group.ID)
	} else if host != nil {
		al.SetNillableGroupID(host.GroupID)
	}
	return al.SetEventID(ev.SaveX(b.ctx).ID).SaveX(b.ctx)
}

func (b *trafficBench) reset(model func(n int, body string) []triage.ScriptedCall) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.model, b.calls, b.main, b.audits, b.gates, b.enrich, b.queries = model, 0, nil, nil, nil, nil, nil
}

func (b *trafficBench) run(inc *ent.Incident) map[string]any {
	b.Helper()
	if err := triage.TriageOne(b.engine, b.ctx, b.db.Incident.GetX(b.ctx, inc.ID)); err != nil {
		b.Fatalf("研判没能完成：%v\n%s", err, b.logs.String())
	}
	return b.verdict(inc)
}

func (b *trafficBench) verdict(inc *ent.Incident) map[string]any {
	var v map[string]any
	_ = json.Unmarshal(b.db.Incident.GetX(b.ctx, inc.ID).AiVerdict, &v)
	return v
}

func ask(n int, alert *ent.Alert, extra string) []triage.ScriptedCall {
	return []triage.ScriptedCall{{ID: fmt.Sprintf("q%d", n), Name: "query_traffic", Args: fmt.Sprintf(`{"alert_id":%q,"view":"sessions"%s}`, alert.ID, extra)}}
}

func conclude(verdict, claims string) []triage.ScriptedCall {
	return []triage.ScriptedCall{{ID: "end", Name: "submit_turn_output", Args: fmt.Sprintf(
		`{"verdict":%q,"confidence":80,"summary":"结论已定","kill_chain":[],"action_codes":["monitor"],"evidence_claims":[%s]}`, verdict, claims)}}
}

func claim(id, field, value string) string {
	return fmt.Sprintf(`{"evidence_id":%q,"field":%q,"value":%s}`, id, field, value)
}

func sessions(q traffic.Query, n int) string {
	var rows []string
	for i := range n {
		rows = append(rows, fmt.Sprintf(`{"id":"s%d","start":%q,"end":%q,"source":{"ip":%q,"port":%d},"destination":{"ip":"198.51.100.5","port":443},"transport":"tcp","protocol":"tls","communityId":"1:c%d","bytesToDestination":%d,"bytesToSource":20}`,
			i, q.From.Format(time.RFC3339Nano), q.To.Format(time.RFC3339Nano), q.Address, 40000+i, i, 1000+i))
	}
	return fmt.Sprintf(`{"version":1,"truncated":false,%q:[%s]}`, q.View, strings.Join(rows, ","))
}

func lastRun(b *trafficBench) *ent.TriageRun {
	return b.db.TriageRun.Query().Order(ent.Desc("started_at")).FirstX(b.ctx)
}

// evidence 台账里第 n 次流量回查的状态
func evidence(b *trafficBench, v map[string]any, n int) map[string]any {
	b.Helper()
	list, _ := v["query_evidence"].([]any)
	if n >= len(list) {
		b.Fatalf("台账只有 %d 条：%v", len(list), v)
	}
	return list[n].(map[string]any)["facts"].(map[string]any)
}

// 取回的会话与流量源一致、结论能引用、对抗复核看得到；带外部证据标记，敏感内容哪里都没有
func TestTrafficToolEndToEnd(t *testing.T) {
	b := newTrafficBench(t)
	a := b.alert(b.inc, "connector", 4, b.host)
	b.db.TrafficSource.UpdateOne(b.src).SetName("源一 password=leak-name").ExecX(b.ctx)
	b.adapter = func(w http.ResponseWriter, q traffic.Query) {
		if q.View == "sessions" {
			fmt.Fprint(w, sessions(q, 3))
			return
		}
		fmt.Fprintf(w, `{"version":1,"truncated":false,"records":[{"id":"r1","time":%q,"source":{"ip":%q},"destination":{"ip":"198.51.100.5"},"protocol":"http","fields":{"method":"POST","host":"u:leak-pw@c2.example","path":"/gate?leak-q=1","status":200,"userAgent":"x token=%s","sql":"leak-sql","cookie":"leak-cookie"}},`+
			`{"id":"r2","time":%q,"source":{"ip":%q},"destination":{"ip":"198.51.100.5"},"protocol":"mysql","fields":{"query":"leak-sql","summary":"leak-sql"}},`+
			`{"id":"r3","time":%q,"source":{"ip":%q},"destination":{"ip":"198.51.100.5"},"protocol":"http","fields":{"userAgent":%q}}]}`,
			q.From.Format(time.RFC3339Nano), q.Address, trafficToken, q.From.Format(time.RFC3339Nano), q.Address,
			// 口令跨过 300 字节：先截断就认不出来了
			q.From.Format(time.RFC3339Nano), q.Address, strings.Repeat("x", 285)+" Bearer leak-bearer-0123456789")
	}
	b.reset(func(n int, body string) []triage.ScriptedCall {
		switch n {
		case 1:
			return ask(n, a, "")
		case 2:
			return []triage.ScriptedCall{{ID: "q2", Name: "query_traffic", Args: fmt.Sprintf(`{"alert_id":%q,"view":"records","peer":"198.51.100.5"}`, a.ID)}}
		}
		return conclude("malicious", claim("query-1/items-3", "bytes_to_destination", "1002")+","+claim("query-2/items-1", "http_host", `"c2.example"`)+","+claim("query-1", "returned", "3"))
	})
	v := b.run(b.inc)
	if v["verdict"] != "malicious" || !review.ExternalVerdict(b.db.Incident.GetX(b.ctx, b.inc.ID).AiVerdict) {
		t.Fatalf("结论不对或没有外部证据标记：%v", v)
	}
	if len(b.queries) != 2 || b.queries[0].Address != "192.0.2.7" || b.queries[1].Peer != "198.51.100.5" || !b.queries[0].From.Equal(a.Ts.Add(-15*time.Minute)) {
		t.Fatalf("查询范围应由平台按告警定：%+v", b.queries)
	}
	if len(b.audits) != 1 || !strings.Contains(b.audits[0], `http_host=\"c2.example\"`) || !strings.Contains(b.audits[0], "第三方流量源自报") || !strings.Contains(b.audits[0], "bytes_to_destination=1002") {
		t.Fatalf("对抗复核看不到流量证据：%v", b.audits)
	}
	if first := b.main[0]; !strings.Contains(first.raw, a.ID.String()) || !slices.Contains(first.tools(), "query_traffic") {
		t.Fatal("应给出工具与可回查的告警")
	}
	if d := lastRun(b).ToolDetails[1]; d["alert_id"] != a.ID.String() || d["view"] != "records" || d["result"] != "found" || d["reason"] != nil || strings.Contains(fmt.Sprint(d), "198.51.100.5") {
		t.Errorf("执行记录应写明查了什么、不带筛选值：%v", d)
	}
	dump := func(rows any) string { s, _ := json.Marshal(rows); return string(s) }
	for name, text := range map[string]string{
		"模型输入": b.everything.String(), "日志": b.logs.String(), "结论": dump(v),
		"修订": dump(b.db.VerdictRevision.Query().AllX(b.ctx)), "研判记录": dump(b.db.TriageRun.Query().AllX(b.ctx)), "审计": dump(b.db.AuditLog.Query().AllX(b.ctx)),
	} {
		if i := strings.Index(text, "leak-"); i >= 0 {
			t.Errorf("%s泄露：%s", name, text[max(0, i-80):min(len(text), i+80)])
		}
	}
}

// 每个模型的会话各 6 次：主模型查满后失败，备用模型看不到那些结果，要能重新查并引用；用完给出明确拒绝，研判照常完成
func TestTrafficQuotaPerModel(t *testing.T) {
	b := newTrafficBench(t)
	a := b.alert(b.inc, "connector", 3, b.host)
	b.reset(func(n int, body string) []triage.ScriptedCall {
		if strings.Contains(body, "次数已用完") {
			return conclude("suspicious", claim("query-6/items-1", "destination_ip", `"198.51.100.5"`))
		}
		return ask(n, a, "")
	})
	b.deny = map[string]int{"m": 7}
	v := b.run(b.inc)
	models := map[string]int{}
	for _, r := range b.main {
		models[r.Model]++
	}
	if len(b.queries) != 12 || models["m"] != 6 || models["backup"] != 8 {
		t.Fatalf("查询 %d 次，模型调用 %v", len(b.queries), models)
	}
	if list, _ := v["query_evidence"].([]any); len(list) != 6 || !strings.Contains(fmt.Sprint(v["evidence_claims"]), "query-6/items-1") {
		t.Fatalf("结论应引用备用模型自己查到的证据：%v", v)
	}
}

// 候选告警再多，没认出资产的也不能把可回查的挤掉
func TestTrafficOfferSkipsAlertsWithoutAsset(t *testing.T) {
	b := newTrafficBench(t)
	for range 100 {
		b.alert(b.inc, "connector", 5, nil)
	}
	a := b.alert(b.inc, "connector", 2, b.host)
	b.reset(func(int, string) []triage.ScriptedCall { return conclude("suspicious", "") })
	b.run(b.inc)
	if !slices.Contains(b.main[0].tools(), "query_traffic") || !strings.Contains(b.main[0].raw, "alert_id="+a.ID.String()) {
		t.Fatal("可回查的告警被没有资产的挤掉了")
	}
}

func TestTrafficRejections(t *testing.T) {
	b := newTrafficBench(t)
	good := b.alert(b.inc, "connector", 3, b.host)
	otherInc := b.incident()
	foreign := b.alert(otherInc, "connector", 3, b.host)
	own := b.alert(b.inc, "agent", 3, b.host)
	noHost := b.alert(b.inc, "connector", 3, nil)
	big := func(w http.ResponseWriter, q traffic.Query) { fmt.Fprint(w, strings.Repeat(" ", 1<<20+1)) }
	outside := func(w http.ResponseWriter, q traffic.Query) {
		q.Address = "203.0.113.9"
		fmt.Fprint(w, sessions(q, 1))
	}
	late := func(w http.ResponseWriter, q traffic.Query) {
		q.From, q.To = q.To.Add(time.Hour), q.To.Add(2*time.Hour)
		fmt.Fprint(w, sessions(q, 1))
	}
	flood := func(w http.ResponseWriter, q traffic.Query) { fmt.Fprint(w, sessions(q, 51)) }
	normal := b.adapter
	for _, tc := range []struct {
		name, reason string
		alert        *ent.Alert
		extra        string
		adapter      func(http.ResponseWriter, traffic.Query)
		sent         int
	}{
		{"别的事件的告警", "unknown_alert", foreign, "", normal, 0},
		{"主机告警", "unknown_alert", own, "", normal, 0},
		{"没认出资产", "no_asset", noHost, "", normal, 0},
		{"模型自己指定地址", "invalid_argument", good, `,"address":"192.0.2.200"`, normal, 0},
		{"模型自己指定时间", "invalid_argument", good, `,"from":"2020-01-01T00:00:00Z"`, normal, 0},
		{"对端不是地址", "invalid_argument", good, `,"peer":"leak-peer"`, normal, 0},
		{"越界地址", "invalid_answer", good, "", outside, 1},
		{"越界时间", "invalid_answer", good, "", late, 1},
		{"条数超限", "invalid_answer", good, "", flood, 1},
		{"响应超大", "invalid_answer", good, "", big, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b.T = t
			b.mu.Lock()
			b.adapter = tc.adapter
			b.mu.Unlock()
			b.db.TrafficSource.UpdateOne(b.src).SetUpdatedAt(time.Now()).ExecX(b.ctx) // 换一版配置，不受上一例熔断计数影响
			b.reset(func(n int, body string) []triage.ScriptedCall {
				// SDK 按工具参数契约拦下的不会进台账
				if n == 1 {
					return ask(n, tc.alert, tc.extra)
				}
				if strings.Contains(b.main[n-1].last(), `"evidence_id":"query-1"`) {
					return conclude("suspicious", claim("query-1", "result", `"error"`))
				}
				return conclude("suspicious", "")
			})
			v := b.run(b.inc)
			if len(b.queries) != tc.sent {
				t.Fatalf("发出 %d 次查询，应为 %d", len(b.queries), tc.sent)
			}
			if list, _ := v["query_evidence"].([]any); len(list) > 0 {
				if f := evidence(b, v, 0); f["reason"] != tc.reason || f["result"] != "error" {
					t.Fatalf("应为 %s：%v", tc.reason, f)
				}
			} else if tc.reason != "invalid_argument" {
				t.Fatalf("没有留下状态：%v", v)
			}
			if strings.Contains(fmt.Sprint(v), "203.0.113.9") {
				t.Fatal("越界内容进了台账")
			}
		})
	}
	b.T = t
	// 研判期间资产换组：已经列给模型的告警也不能再查
	other := b.db.Group.Create().SetName("two").SaveX(b.ctx)
	moved := b.incident()
	a := b.alert(moved, "connector", 3, b.host)
	b.reset(func(n int, body string) []triage.ScriptedCall {
		if n == 1 {
			b.db.Asset.UpdateOne(b.host).SetGroupID(other.ID).ExecX(b.ctx)
			return ask(n, a, "")
		}
		return conclude("suspicious", claim("query-1", "result", `"error"`))
	})
	err := triage.TriageOne(b.engine, b.ctx, b.db.Incident.GetX(b.ctx, moved.ID))
	if len(b.queries) != 0 || err == nil {
		t.Fatalf("资产换组后应按现有门禁中断，不得查询：%d 次，%v", len(b.queries), err)
	}
	// 换组之后再研判：一开始就没有工具
	b.reset(func(int, string) []triage.ScriptedCall { return conclude("suspicious", "") })
	b.run(moved)
	if slices.Contains(b.main[0].tools(), "query_traffic") {
		t.Fatal("资产已换组仍给了工具")
	}
	// 事件跨组
	b.db.Asset.UpdateOne(b.host).SetGroupID(b.group.ID).ExecX(b.ctx)
	mixed := b.incident()
	b.alert(mixed, "connector", 3, b.host)
	b.db.Alert.Create().SetGroupID(other.ID).SetIncidentID(mixed.ID).SetTs(time.Now()).SetRuleID("r").SetSeverity(3).ExecX(b.ctx)
	b.reset(func(int, string) []triage.ScriptedCall { return conclude("suspicious", "") })
	b.run(mixed)
	if slices.Contains(b.main[0].tools(), "query_traffic") {
		t.Fatal("跨组事件给了工具")
	}
}

// 停机、熔断与恢复、并发打满、变慢：研判都能完成，状态如实
func TestTrafficSourceFailures(t *testing.T) {
	b := newTrafficBench(t)
	a := b.alert(b.inc, "connector", 3, b.host)
	reasons := func(v map[string]any) (out []string) {
		for i := range v["query_evidence"].([]any) {
			r, _ := evidence(b, v, i)["reason"].(string)
			out = append(out, r)
		}
		return out
	}
	times := func(k int, result string) func(int, string) []triage.ScriptedCall {
		return func(n int, _ string) []triage.ScriptedCall {
			if n <= k {
				return ask(n, a, "")
			}
			return conclude("suspicious", claim("query-1", "result", fmt.Sprintf("%q", result)))
		}
	}
	healthy := b.adapter
	timed := func(name string) map[string]any {
		start := time.Now()
		v := b.run(b.inc)
		t.Logf("%s：研判耗时 %s", name, time.Since(start).Round(time.Millisecond))
		return v
	}
	b.reset(times(0, ""))
	b.model = func(int, string) []triage.ScriptedCall { return conclude("suspicious", "") }
	timed("不查")
	b.reset(times(1, "found"))
	timed("查一次、正常")

	b.adapter = func(w http.ResponseWriter, _ traffic.Query) { panic(http.ErrAbortHandler) }
	b.reset(times(6, "error"))
	if got := reasons(timed("停机、连查六次")); !slices.Equal(got, []string{"source_error", "source_error", "source_error", "source_error", "source_error", "circuit_open"}) {
		t.Fatalf("停机与熔断：%v", got)
	}
	b.adapter = healthy
	b.reset(times(1, "error"))
	if got := reasons(timed("熔断中")); got[0] != "circuit_open" || len(b.queries) != 0 || lastRun(b).ToolDetails[0]["reason"] != "circuit_open" || lastRun(b).ToolDetails[0]["result"] != "error" {
		t.Fatalf("熔断期内不该再发请求：%v", got)
	}
	b.db.TrafficSource.UpdateOne(b.src).SetUpdatedAt(time.Now()).ExecX(b.ctx)
	b.reset(times(1, "found"))
	timed("恢复后")

	hold, entered := make(chan struct{}), make(chan struct{}, 2)
	b.adapter = func(w http.ResponseWriter, q traffic.Query) { entered <- struct{}{}; <-hold; healthy(w, q) }
	src := b.db.TrafficSource.GetX(b.ctx, b.src.ID)
	win, _ := traffic.Resolve(b.inc.ID, b.db.Alert.Query().WithEvent().WithAsset().Where().FirstX(b.ctx))
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			b.client.Lookup(b.ctx, src, traffic.Query{Window: win, Filters: traffic.Filters{View: "sessions"}, Limit: 50})
		})
		<-entered
	}
	b.reset(times(1, "error"))
	if got := reasons(timed("并发打满")); got[0] != "busy" {
		t.Fatalf("并发打满：%v", got)
	}
	close(hold)
	wg.Wait()

	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	b.adapter = func(http.ResponseWriter, traffic.Query) { <-stop }
	b.reset(times(1, "error"))
	if got := reasons(timed("不响应")); got[0] != "timeout" {
		t.Fatalf("不响应：%v", got)
	}
}

var volatile = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f-]{27}|\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(\.\d+)?|\d+ ?(秒|分钟)`)

// 五类事件对比开关前后。只有可回查的外部告警多出工具与说明；其余的模型输入逐字相同，落库结果也相同
func TestTrafficSwitchLeavesOtherIncidentsAlone(t *testing.T) {
	b := newTrafficBench(t)
	noHost := b.incident()
	b.alert(noHost, "connector", 4, nil)
	pure := b.incident()
	b.alert(pure, "agent", 4, b.host)
	av := b.incident()
	b.alert(av, "av", 4, b.host)
	marked := b.db.Incident.Create().SetTitle("旧标记").SetGraph(json.RawMessage(`{}`)).
		SetAiVerdict(json.RawMessage(`{"verdict":"suspicious","summary":"旧结论","external_evidence":true}`)).SaveX(b.ctx)
	b.alert(marked, "agent", 4, b.host)
	external := b.incident()
	b.alert(external, "connector", 4, b.host)
	mixed := b.incident()
	b.alert(mixed, "agent", 4, b.host)
	b.alert(mixed, "connector", 3, b.host)
	composite := b.incident()
	second := b.db.Asset.Create().SetHostname("web-02").SetGroupID(b.group.ID).SaveX(b.ctx)
	b.alert(composite, "agent", 4, second)
	b.alert(composite, "connector", 4, b.host)

	type outcome struct {
		requests []string
		stored   string
		hook     string
	}
	run := func(inc *ent.Incident, on bool, reader triage.TrafficReader) outcome {
		t.Helper()
		before := b.db.Incident.GetX(b.ctx, inc.ID)
		b.on, b.engine.Traffic = on, reader
		var out outcome
		b.engine.OnVerdict = func(_ context.Context, _ uuid.UUID, v json.RawMessage) { out.hook = string(v) }
		b.reset(func(int, string) []triage.ScriptedCall { return conclude("benign", "") })
		b.run(inc)
		got := b.db.Incident.GetX(b.ctx, inc.ID)
		runRow := lastRun(b)
		s, _ := json.Marshal([]any{got.Status, got.AiVerdict, got.ResolvedBy, got.Resolution, got.ClosureProposal, got.NotifiedAt, got.Work, got.TriageCount, runRow.Trigger, runRow.ToolDetails})
		out.stored = volatile.ReplaceAllString(string(s), "·")
		out.hook = volatile.ReplaceAllString(out.hook, "·")
		for _, r := range b.main {
			out.requests = append(out.requests, volatile.ReplaceAllString(r.raw, "·"))
		}
		for _, r := range slices.Concat(b.gates, b.audits) {
			out.requests = append(out.requests, volatile.ReplaceAllString(r, "·"))
		}
		// 复原成没研判过的样子，下一次跑同一起事件
		upd := b.db.Incident.UpdateOne(got).SetStatus(before.Status).ClearTriagedAt().SetTriageCount(0).ClearWork().ClearWorkNextCheckAt().ClearClosureProposal().ClearTriageStartedAt().ClearTriageHeartbeatAt()
		if before.AiVerdict != nil {
			upd.SetAiVerdict(before.AiVerdict)
		} else {
			upd.ClearAiVerdict()
		}
		upd.ExecX(b.ctx)
		b.db.VerdictRevision.Delete().ExecX(b.ctx)
		return out
	}
	live := b.engine.Traffic
	for name, tc := range map[string]struct {
		inc   *ent.Incident
		offer bool
	}{"纯主机": {pure, false}, "外部、没认出主机": {noHost, false}, "AV": {av, false}, "带历史标记": {marked, false}, "纯外部": {external, true}, "混合": {mixed, true}, "多主机": {composite, true}} {
		none := run(tc.inc, false, nil)
		off := run(tc.inc, false, live)
		on := run(tc.inc, true, live)
		if !reflect.DeepEqual(none, off) {
			t.Errorf("%s：开关关着时应与没有这个功能完全一样\n%v\n%v", name, none, off)
		}
		if none.stored != on.stored || none.hook != on.hook {
			t.Errorf("%s：结论相同时落库、处置钩子应相同\n%s\n%s", name, none.stored, on.stored)
		}
		offered := strings.Contains(strings.Join(on.requests, ""), "query_traffic")
		if offered != tc.offer || !tc.offer && !reflect.DeepEqual(none, on) {
			t.Errorf("%s：给工具 %v，应为 %v；不给时模型输入须逐字相同", name, offered, tc.offer)
		}
		if strings.Contains(strings.Join(none.requests, ""), "query_traffic") {
			t.Errorf("%s：关着时模型不该看到这个工具", name)
		}
	}
}

// 续用初判带过回查的会话：不给工具，硬调也只得到拒绝，研判照常完成；台账里有流量证据，标记就一直在
func TestTrafficFollowupsKeepMarkWithoutTool(t *testing.T) {
	b := newTrafficBench(t)
	a := b.alert(b.inc, "connector", 3, b.host)
	b.reset(func(n int, _ string) []triage.ScriptedCall {
		if n == 1 {
			return ask(n, a, "")
		}
		return []triage.ScriptedCall{{ID: "end", Name: "submit_turn_output", Args: `{"verdict":"suspicious","confidence":60,"summary":"初判标记 UNIQUE_FIRST","kill_chain":[],"action_codes":["collect_original_records"],"evidence_claims":[` + claim("query-1", "result", `"found"`) + `]}`}}
	})
	b.run(b.inc)
	// 去掉其他会打标记的来源，只剩台账里的流量证据
	strip := func() {
		v := b.verdict(b.inc)
		delete(v, "external_evidence")
		raw, _ := json.Marshal(v)
		b.db.Incident.UpdateOneID(b.inc.ID).SetAiVerdict(raw).ExecX(b.ctx)
	}
	b.db.Alert.UpdateOne(a).ClearIntegrationID().ExecX(b.ctx)
	b.db.Event.UpdateOneID(*a.EventID).SetSource("agent").ExecX(b.ctx)
	check := func(name string) {
		t.Helper()
		body := b.main[0].raw
		if !strings.Contains(body, "UNIQUE_FIRST") {
			t.Fatalf("%s：没有续用旧会话", name)
		}
		if slices.Contains(b.main[0].tools(), "query_traffic") {
			t.Errorf("%s：不该再给工具", name)
		}
		if len(b.queries) != 0 || len(b.main) < 2 {
			t.Fatalf("%s：硬调不能执行：查询 %d 次，模型 %d 次", name, len(b.queries), len(b.main))
		}
		last := b.main[1].Messages[len(b.main[1].Messages)-1]
		t.Logf("%s 硬调的回执：%v", name, last["content"])
		if last["role"] != "tool" {
			t.Errorf("%s：应给模型一条明确的拒绝：%v", name, last)
		}
		if !review.ExternalVerdict(b.db.Incident.GetX(b.ctx, b.inc.ID).AiVerdict) {
			t.Errorf("%s：恢复的台账里有流量证据，标记不能丢", name)
		}
	}
	again := func(n int, _ string) []triage.ScriptedCall {
		if n == 1 {
			return ask(n+100, a, "")
		}
		return conclude("suspicious", claim("query-1", "result", `"found"`))
	}
	strip()
	b.reset(again)
	if _, err := b.engine.FollowupIncident(b.ctx, b.inc.ID, "", "请复核来源", "analyst", false); err != nil {
		t.Fatal(err)
	}
	check("Copilot 复核")

	// 自治跟进
	strip()
	v := b.verdict(b.inc)
	v["action_codes"] = []string{"collect_original_records"}
	raw, _ := json.Marshal(v)
	past := time.Now().Add(-24 * time.Hour)
	inc := b.db.Incident.UpdateOneID(b.inc.ID).SetAiVerdict(raw).SetTriagedAt(past).ClearWork().SaveX(b.ctx)
	if err := incidentwork.Refresh(b.ctx, b.db, inc, past.Add(-incidentwork.FollowupDelay)); err != nil {
		t.Fatal(err)
	}
	b.reset(again)
	b.run(b.inc)
	if r := lastRun(b); r.Trigger != "autonomy_followup" {
		t.Fatalf("触发原因 %s", r.Trigger)
	}
	check("自治跟进")
}

// 深度增强没有工具，用的是同一份台账，标记也续上。前后任一版用过流量证据就重跑，都没有才沿用
func TestTrafficEnrichment(t *testing.T) {
	b := newTrafficBench(t)
	b.engine.EnrichmentEnabled = yes
	a := b.alert(b.inc, "connector", 5, b.host)
	peer := "198.51.100.5"
	b.adapter = func(w http.ResponseWriter, q traffic.Query) {
		fmt.Fprint(w, strings.ReplaceAll(sessions(q, 1), "198.51.100.5", peer))
	}
	look := func(n int, _ string) []triage.ScriptedCall {
		if n == 1 {
			return ask(n, a, "")
		}
		return conclude("suspicious", claim("query-1", "result", `"found"`))
	}
	skip := func(int, string) []triage.ScriptedCall { return conclude("suspicious", "") }
	round := func(name string, model func(int, string) []triage.ScriptedCall, rerun bool, revisions int) {
		t.Helper()
		b.reset(model)
		b.run(b.inc)
		sid := triage.EnrichmentSession(b.db.Incident.GetX(b.ctx, b.inc.ID))
		for deadline := time.Now().Add(20 * time.Second); !triage.EnrichmentFinished(sid); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s：深度增强没有结束", name)
			}
		}
		b.mu.Lock()
		defer b.mu.Unlock()
		if (len(b.enrich) > 0) != rerun {
			t.Fatalf("%s：重跑应为 %v，增强调用 %d 次", name, rerun, len(b.enrich))
		}
		v := b.verdict(b.inc)
		meta, _ := v["enrichment"].(map[string]any)
		if meta["summary_addendum"] != "未见扩散" || (meta["reused"] == true) == rerun || v["external_evidence"] != true {
			t.Fatalf("%s：增强没有落库或标记丢失：%v", name, v)
		}
		if n := b.db.VerdictRevision.Query().Where(verdictrevision.SourceEQ(verdictrevision.SourceEnrichment)).CountX(b.ctx); n != revisions {
			t.Fatalf("%s：增强修订 %d 条，应为 %d", name, n, revisions)
		}
	}
	round("首轮", look, true, 1)
	if slices.Contains(b.enrich[0].tools(), "query_traffic") || !strings.Contains(b.enrich[0].raw, peer) {
		t.Fatal("深度增强应没有工具、但看得到台账里的流量证据")
	}
	peer = "198.51.100.6"
	round("对端变了", look, true, 2)
	if !strings.Contains(b.enrich[0].raw, peer) {
		t.Fatal("新对端没有交给深度增强")
	}
	round("上一版有、这一版没有", skip, true, 3)
	round("两版都没有", skip, false, 3)
	round("这一版才有", look, true, 4)
}
