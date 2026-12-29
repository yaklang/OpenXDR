//go:build integration

package integration

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"

	"openxdr/server/internal/connector"
	"openxdr/server/internal/eventbus"
	"openxdr/server/internal/ingest"
	"openxdr/server/internal/intel"
	"openxdr/server/internal/sigma"
	"openxdr/server/internal/suppress"
	"openxdr/server/internal/testdb"
)

type noopBusMetrics struct{}

func (noopBusMetrics) Published(string)                        {}
func (noopBusMetrics) PublishFailed()                          {}
func (noopBusMetrics) Failed(string)                           {}
func (noopBusMetrics) SetQueuePending(string, uint64)          {}
func (noopBusMetrics) SetQueueReplicasUnhealthy(int)           {}
func (noopBusMetrics) SetQueueSampleTimestamp(string, float64) {}

func TestConnectorEventsEndpointAuthAndStatusLookup(t *testing.T) {
	ctx, db := testdb.New(t)
	sqlDB, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sqlDB.Close() })
	if err := ingest.EnsureSchema(ctx, sqlDB); err != nil {
		t.Fatal(err)
	}

	owner := db.User.Create().SetUsername("owner").SetPasswordHash("x").SetRole("admin").SaveX(ctx)
	gA := db.Group.Create().SetName("A").SaveX(ctx)
	gB := db.Group.Create().SetName("B").SaveX(ctx)

	intA := db.Integration.Create().SetName("conn-a").SetPurpose("test").SetOwnerID(owner.ID).SetEnabled(true).SetScopes([]string{"events:write", "assets:read"}).SaveX(ctx)
	db.IntegrationGroup.Create().SetIntegrationID(intA.ID).SetGroupID(gA.ID).SaveX(ctx)

	intB := db.Integration.Create().SetName("conn-b").SetPurpose("test").SetOwnerID(owner.ID).SetEnabled(true).SetScopes([]string{"events:write"}).SaveX(ctx)
	db.IntegrationGroup.Create().SetIntegrationID(intB.ID).SetGroupID(gA.ID).SaveX(ctx)

	assetRow := db.Asset.Create().SetHostname("web-01").SetIPAddrs([]string{"10.0.0.10"}).SetGroupID(gA.ID).
		SetFirstSeen(time.Now().Add(-time.Hour)).SetLastSeen(time.Unix(0, 0)).SaveX(ctx)

	issue := func(integrationID uuid.UUID, name string, scopes ...string) string {
		plain := "oxi_" + name + strings.Repeat("z", 40)
		db.IntegrationToken.Create().SetIntegrationID(integrationID).SetPrefix("oxi_" + name).SetTokenHash(TokenHash(plain)).SetScopes(scopes).SetExpiresAt(time.Now().Add(time.Hour)).SaveX(ctx)
		return plain
	}
	tokA := issue(intA.ID, "evA", "events:write")
	tokAReadOnly := issue(intA.ID, "rdA", "assets:read")
	tokB := issue(intB.ID, "evB", "events:write")

	enabled := false
	processor := &ingest.Processor{
		DB:          sqlDB,
		Rules:       sigma.LoadDir(t.TempDir()),
		Suppress:    suppress.New(db, 0),
		Intel:       intel.New(db, 0),
		DedupWindow: 5 * time.Minute,
	}
	bus := eventbus.NewDirect(processor, noopBusMetrics{})
	svc := &Service{
		DB:               db,
		CursorKey:        []byte(strings.Repeat("k", 32)),
		ConnectorEnabled: func() bool { return enabled },
		Events: func(ctx context.Context, origin connector.Origin, batch []connector.Event) error {
			return PublishConnectorEvents(ctx, bus, ingest.ConnectorEnvelope, origin, batch)
		},
	}
	h := svc.Handler()

	now := time.Now().UTC().Truncate(time.Millisecond)
	nowMs := now.UnixMilli()
	validNDJSON := strings.Join([]string{
		// 行 1：4001 网络流，源 IP 归属到 web-01 (assetRole=source)，并含未知字段进入 unmapped
		fmt.Sprintf(`{"metadata":{"uid":"zeek-1","version":"1.10.0","product":{"name":"Zeek"}},"class_uid":4001,"category_uid":4,"activity_id":1,"type_uid":400101,"severity_id":1,"time":%d,"src_endpoint":{"ip":"10.0.0.10","port":50000},"dst_endpoint":{"ip":"198.51.100.7","port":443},"extra_vendor":"ignored"}`, nowMs),
		// 行 2：2004 告警，device 归属到 web-01 (assetRole=device)，产出 ext 告警
		fmt.Sprintf(`{"metadata":{"uid":"falco-1","version":"1.10.0","product":{"name":"Falco"}},"class_uid":2004,"category_uid":2,"activity_id":1,"type_uid":200401,"severity_id":4,"time":%d,"is_alert":true,"device":{"hostname":"web-01","ip":"10.0.0.10"},"finding_info":{"uid":"f-1","title":"Shell spawned","analytic":{"uid":"falco-shell"}}}`, nowMs),
		// 行 3：2004 同规则同设备再次命中，经真实 Processor 去重折叠进同一条告警并写入 connector_event_alerts
		fmt.Sprintf(`{"metadata":{"uid":"falco-2","version":"1.10.0","product":{"name":"Falco"}},"class_uid":2004,"category_uid":2,"activity_id":1,"type_uid":200401,"severity_id":4,"time":%d,"is_alert":true,"device":{"hostname":"web-01","ip":"10.0.0.10"},"finding_info":{"uid":"f-2","title":"Shell spawned","analytic":{"uid":"falco-shell"}}}`, nowMs+1000),
	}, "\n") + "\n"

	doReq := func(method, path, token, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// 1. 鉴权：无令牌 401，缺 scope 403
	if w := doReq("POST", "/api/integration/v1/events", "", validNDJSON); w.Code != 401 {
		t.Fatalf("无令牌应 401: %d", w.Code)
	}
	if w := doReq("POST", "/api/integration/v1/events", tokAReadOnly, validNDJSON); w.Code != 403 {
		t.Fatalf("缺 events:write 应 403: %d", w.Code)
	}
	if w := doReq("GET", "/api/integration/v1/events/"+uuid.NewString(), tokAReadOnly, ""); w.Code != 403 {
		t.Fatalf("缺 events:write 查询事件应 403: %d", w.Code)
	}

	// 2. 未启用开关 -> 503 not_enabled
	if w := doReq("POST", "/api/integration/v1/events", tokA, validNDJSON); w.Code != 503 || !strings.Contains(w.Body.String(), `"not_enabled"`) {
		t.Fatalf("开关关闭应 503 not_enabled: %d %s", w.Code, w.Body.String())
	}

	// 3. 开启后提交含真实坏行（过期 / 超前 / 缺必填字段）的批次 -> 400 + 真实 LineError.Code，一条不入库
	enabled = true
	expiredMs := now.Add(-8 * 24 * time.Hour).UnixMilli()
	aheadMs := now.Add(10 * time.Minute).UnixMilli()
	badNDJSON := strings.Join([]string{
		fmt.Sprintf(`{"metadata":{"uid":"ok-1","version":"1.10.0","product":{"name":"Zeek"}},"class_uid":4001,"category_uid":4,"activity_id":1,"type_uid":400101,"severity_id":1,"time":%d,"src_endpoint":{"ip":"10.0.0.10"}}`, nowMs),
		fmt.Sprintf(`{"metadata":{"uid":"old-1","version":"1.10.0","product":{"name":"Zeek"}},"class_uid":4001,"category_uid":4,"activity_id":1,"type_uid":400101,"severity_id":1,"time":%d,"src_endpoint":{"ip":"10.0.0.10"}}`, expiredMs),
		fmt.Sprintf(`{"metadata":{"uid":"fut-1","version":"1.10.0","product":{"name":"Zeek"}},"class_uid":4001,"category_uid":4,"activity_id":1,"type_uid":400101,"severity_id":1,"time":%d,"src_endpoint":{"ip":"10.0.0.10"}}`, aheadMs),
		`{"metadata":{"uid":"bad-1","version":"1.10.0","product":{"name":"Zeek"}},"class_uid":9999}`,
	}, "\n") + "\n"
	w := doReq("POST", "/api/integration/v1/events", tokA, badNDJSON)
	if w.Code != 400 || db.Event.Query().CountX(ctx) != 0 {
		t.Fatalf("含坏行应 400 且一条不入库: code=%d events=%d body=%s", w.Code, db.Event.Query().CountX(ctx), w.Body.String())
	}
	var badResp struct {
		Error struct {
			Code  string                `json:"code"`
			Lines []connector.LineError `json:"lines"`
		} `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &badResp); err != nil {
		t.Fatal(err)
	}
	if len(badResp.Error.Lines) != 3 ||
		badResp.Error.Lines[0].Line != 2 || badResp.Error.Lines[0].Code != "expired" ||
		badResp.Error.Lines[1].Line != 3 || badResp.Error.Lines[1].Code != "clock_ahead" ||
		badResp.Error.Lines[2].Line != 4 || badResp.Error.Lines[2].Code != "invalid" {
		t.Fatalf("真实 ParseBatch 错误码透出不符: %+v", badResp.Error.Lines)
	}

	// 4. 合法批次经真实 ParseBatch -> ConnectorEnvelope -> Processor 落库并去重折叠
	w = doReq("POST", "/api/integration/v1/events", tokA, validNDJSON)
	if w.Code != 202 {
		t.Fatalf("合法批次应 202: %d %s", w.Code, w.Body.String())
	}
	var batchResp struct {
		Events []connectorEventAck `json:"events"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &batchResp); err != nil {
		t.Fatal(err)
	}
	if len(batchResp.Events) != 3 || batchResp.Events[0].Line != 1 || batchResp.Events[1].Line != 2 || batchResp.Events[2].Line != 3 {
		t.Fatalf("202 返回异常: %+v", batchResp.Events)
	}
	if len(batchResp.Events[0].Unmapped) == 0 || len(batchResp.Events[1].Unmapped) != 0 {
		t.Fatalf("unmapped 列表异常: %+v", batchResp.Events)
	}
	ev1ID := uuid.MustParse(batchResp.Events[0].ID)
	ev2ID := uuid.MustParse(batchResp.Events[1].ID)
	ev3ID := uuid.MustParse(batchResp.Events[2].ID)

	// 5. 原样重发幂等：ID 一致，事件与告警数不变
	w = doReq("POST", "/api/integration/v1/events", tokA, validNDJSON)
	if w.Code != 202 {
		t.Fatalf("原样重发应 202: %d %s", w.Code, w.Body.String())
	}
	var replayResp struct {
		Events []connectorEventAck `json:"events"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &replayResp); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if replayResp.Events[i].ID != batchResp.Events[i].ID {
			t.Fatalf("重发第 %d 行 ID 不稳定: %s vs %s", i+1, replayResp.Events[i].ID, batchResp.Events[i].ID)
		}
	}
	if db.Event.Query().CountX(ctx) != 3 || db.Alert.Query().CountX(ctx) != 1 {
		t.Fatalf("重发或折叠计数错误: events=%d alerts=%d", db.Event.Query().CountX(ctx), db.Alert.Query().CountX(ctx))
	}

	// 挂上一个真实 incident 验证回查的 incidentId
	inc := db.Incident.Create().SetStatus("open").SetGraph(json.RawMessage("{}")).SaveX(ctx)
	onlyAlert := db.Alert.Query().OnlyX(ctx)
	db.Alert.UpdateOneID(onlyAlert.ID).SetIncidentID(inc.ID).ExecX(ctx)

	// 6. GET /events/{id} 回查三条真实落库事件：普通 4001、首条 2004 告警、被折叠的 2004 告警
	getStatus := func(id uuid.UUID) connectorEventStatus {
		t.Helper()
		resp := doReq("GET", "/api/integration/v1/events/"+id.String(), tokA, "")
		if resp.Code != 200 {
			t.Fatalf("查询 %s 应 200: %d %s", id, resp.Code, resp.Body.String())
		}
		var st connectorEventStatus
		if err := json.Unmarshal(resp.Body.Bytes(), &st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	st1 := getStatus(ev1ID)
	if st1.Status != "stored" || st1.ClassUID != 4001 || st1.AssetID == nil || *st1.AssetID != assetRow.ID ||
		st1.AssetRole == nil || *st1.AssetRole != "source" || len(st1.Alerts) != 0 {
		t.Fatalf("4001 事件状态不符: %+v", st1)
	}
	wantRule := connector.RuleID(intA.ID, "falco-shell")
	for _, id := range []uuid.UUID{ev2ID, ev3ID} {
		st := getStatus(id)
		if st.Status != "stored" || st.ClassUID != 2004 || st.AssetID == nil || *st.AssetID != assetRow.ID ||
			st.AssetRole == nil || *st.AssetRole != "device" || len(st.Alerts) != 1 ||
			st.Alerts[0].ID != onlyAlert.ID || st.Alerts[0].RuleID != wantRule ||
			st.Alerts[0].IncidentID == nil || *st.Alerts[0].IncidentID != inc.ID {
			t.Fatalf("2004 事件（含折叠）状态不符 (%s): %+v", id, st)
		}
	}

	// 7. 未落库事件、别的集成（同组）、非法 UUID 与非 connector 源事件均返回 404
	if w := doReq("GET", "/api/integration/v1/events/"+uuid.NewString(), tokA, ""); w.Code != 404 {
		t.Fatalf("不存在的事件应 404: %d", w.Code)
	}
	if w := doReq("GET", "/api/integration/v1/events/"+ev2ID.String(), tokB, ""); w.Code != 404 {
		t.Fatalf("别的集成查本集成事件应 404: %d %s", w.Code, w.Body.String())
	}
	if w := doReq("GET", "/api/integration/v1/events/not-a-uuid", tokA, ""); w.Code != 404 {
		t.Fatalf("非法 UUID 应 404: %d", w.Code)
	}
	agentEvID := uuid.New()
	rawSpoof, _ := json.Marshal(map[string]any{"metadata": map[string]any{"observer": intA.ID.String(), "group_id": gA.ID.String()}})
	db.Event.Create().SetID(agentEvID).SetTs(now).SetClassUID(1007).SetSource("agent").SetRaw(rawSpoof).SaveX(ctx)
	if w := doReq("GET", "/api/integration/v1/events/"+agentEvID.String(), tokA, ""); w.Code != 404 {
		t.Fatalf("非连接器事件应 404: %d", w.Code)
	}

	// 批量处置按请求顺序返回，折叠的事件也能找到告警。别的身份与组不能借此读到内容。
	const lookup = "/api/integration/v1/events/dispositions"
	svc.PlatformOrigin = func(context.Context) string { return "https://example.org" }
	const addr = "203.0.113.47"
	if _, err := db.ExecContext(ctx, `UPDATE events SET raw=raw||jsonb_build_object('src_endpoint',jsonb_build_object('ip',$1::text)) WHERE id=$2`, addr, ev2ID); err != nil {
		t.Fatal(err)
	}
	db.Containment.Create().SetGroupID(gA.ID).SetAssetID(assetRow.ID).SetKind("block_network").SetTarget(addr).SetKey("a").SetAlertID(onlyAlert.ID).SetSignal("test").SetRole("victim").SetState("active").SetReason("hidden-detail").SetDecidedBy("hidden-actor").SaveX(ctx)
	db.Containment.Create().SetGroupID(gB.ID).SetAssetID(assetRow.ID).SetKind("block_network").SetTarget(addr).SetKey("b").SetAlertID(onlyAlert.ID).SetSignal("test").SetRole("victim").SetState("active").SetVerify("elsewhere").SetReason("hidden-group").SaveX(ctx)
	ids := []uuid.UUID{ev1ID, ev2ID, ev3ID, agentEvID, uuid.New()}
	for len(ids) < 200 {
		ids = append(ids, uuid.New())
	}
	request := func(token string, want int) []disposition {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"ids": ids, "future": true})
		resp := doReq("POST", lookup, token, string(b))
		if resp.Code != want || strings.Contains(resp.Body.String(), "hidden-") || strings.Contains(resp.Body.String(), "elsewhere") {
			t.Fatalf("批查失败或泄漏：%d", resp.Code)
		}
		if want != 200 {
			return nil
		}
		var data struct{ Items []disposition }
		if err := json.Unmarshal(resp.Body.Bytes(), &data); err != nil || len(data.Items) != len(ids) {
			t.Fatal("处置响应不完整")
		}
		return data.Items
	}
	items := request(tokA, 200)
	if items[0].Alerted || items[0].Status != "stored" || items[1].Incident == nil || items[1].Incident.ID != inc.ID || items[1].Block.State != "active" || items[1].Block.Approver != "person" || items[1].Block.URL == "" || items[2].Incident == nil || items[2].Block.State != "none" || items[3].Status != "not_found" {
		t.Fatalf("处置不符：%+v", items[:4])
	}
	for _, x := range request(tokB, 200) {
		if x.Status != "not_found" || x.Alerted || x.Incident != nil || x.Block.State != "none" {
			t.Fatal("别的集成可见")
		}
	}
	request(tokAReadOnly, 403)
	for _, status := range []string{"false_positive", "authorized"} {
		db.Incident.UpdateOne(inc).SetStatus(status).SetAiVerdict(json.RawMessage(`{"verdict":"malicious"}`)).ExecX(ctx)
		if x := request(tokA, 200)[1].Incident; x == nil || x.Verdict != "benign" {
			t.Fatal("人工结论优先")
		}
	}
	db.Alert.Create().SetTs(now).SetSeverity(2).SetRuleID("other").SetGroupID(gB.ID).SetIncidentID(inc.ID).SaveX(ctx)
	if request(tokA, 200)[1].Incident != nil {
		t.Fatal("跨组事件泄漏")
	}
	ids = append(ids, uuid.New())
	request(tokA, 400)
	ids = nil
	request(tokA, 400)

	// 8. 异常多组授权 -> 403
	db.IntegrationGroup.Create().SetIntegrationID(intA.ID).SetGroupID(gB.ID).SaveX(ctx)
	if w := doReq("POST", "/api/integration/v1/events", tokA, validNDJSON); w.Code != 403 {
		t.Fatalf("多组授权写事件应 403: %d", w.Code)
	}
	if w := doReq("GET", "/api/integration/v1/events/"+ev2ID.String(), tokA, ""); w.Code != 403 {
		t.Fatalf("多组授权查事件应 403: %d", w.Code)
	}
}
