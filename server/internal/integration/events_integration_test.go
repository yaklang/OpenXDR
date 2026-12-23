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
	"openxdr/server/internal/ingest"
	"openxdr/server/internal/testdb"
)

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

	issue := func(integrationID uuid.UUID, name string, scopes ...string) string {
		plain := "oxi_" + name + strings.Repeat("z", 40)
		db.IntegrationToken.Create().SetIntegrationID(integrationID).SetPrefix("oxi_" + name).SetTokenHash(TokenHash(plain)).SetScopes(scopes).SetExpiresAt(time.Now().Add(time.Hour)).SaveX(ctx)
		return plain
	}
	tokA := issue(intA.ID, "evA", "events:write")
	tokAReadOnly := issue(intA.ID, "rdA", "assets:read")
	tokB := issue(intB.ID, "evB", "events:write")

	enabled := false
	bus := &captureBatchBus{}
	svc := &Service{
		DB:               db,
		CursorKey:        []byte(strings.Repeat("k", 32)),
		ConnectorEnabled: func() bool { return enabled },
		Events: func(ctx context.Context, origin connector.Origin, batch []connector.Event) error {
			return PublishConnectorEvents(ctx, bus, ingest.ConnectorEnvelope, origin, batch)
		},
	}
	h := svc.Handler()

	nowMs := time.Now().UTC().UnixMilli()
	validNDJSON := strings.Join([]string{
		fmt.Sprintf(`{"metadata":{"uid":"zeek-1","version":"1.10.0","product":{"name":"Zeek"}},"class_uid":4001,"category_uid":4,"activity_id":1,"type_uid":400101,"severity_id":1,"time":%d,"src_endpoint":{"ip":"10.0.0.10","port":50000},"dst_endpoint":{"ip":"198.51.100.7","port":443},"extra_vendor":"ignored"}`, nowMs),
		fmt.Sprintf(`{"metadata":{"uid":"falco-1","version":"1.10.0","product":{"name":"Falco"}},"class_uid":2004,"category_uid":2,"activity_id":1,"type_uid":200401,"severity_id":4,"time":%d,"is_alert":true,"device":{"hostname":"web-01","ip":"10.0.0.10"},"finding_info":{"uid":"f-1","title":"Shell spawned","analytic":{"uid":"falco-shell"}}}`, nowMs),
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

	// 3. 开启后走真实 connector.ParseBatch -> 202 并返回两行确定性 ID
	enabled = true
	w := doReq("POST", "/api/integration/v1/events", tokA, validNDJSON)
	if w.Code != 202 {
		t.Fatalf("合法批次应 202: %d %s", w.Code, w.Body.String())
	}
	var batchResp struct {
		Events []connectorEventAck `json:"events"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &batchResp); err != nil {
		t.Fatal(err)
	}
	if len(batchResp.Events) != 2 || batchResp.Events[0].Line != 1 || batchResp.Events[1].Line != 2 {
		t.Fatalf("202 返回异常: %+v", batchResp.Events)
	}
	if len(batchResp.Events[0].Unmapped) == 0 {
		t.Fatalf("应返回 unmapped 字段路径: %+v", batchResp.Events[0])
	}
	evID := uuid.MustParse(batchResp.Events[1].ID)

	// 4. 尚未落库时查询返回 404
	if w := doReq("GET", "/api/integration/v1/events/"+evID.String(), tokA, ""); w.Code != 404 {
		t.Fatalf("未落库事件应 404: %d %s", w.Code, w.Body.String())
	}

	// 5. 模拟消费落库：事件归属到资产（asset_role=device），并产生一条直接告警和一条经 connector_event_alerts 折叠的告警
	assetRow := db.Asset.Create().SetHostname("web-01").SetGroupID(gA.ID).SetFirstSeen(time.Now().Add(-time.Hour)).SetLastSeen(time.Now()).SaveX(ctx)
	inc := db.Incident.Create().SetStatus("open").SetGraph(json.RawMessage("{}")).SaveX(ctx)
	evTime := time.UnixMilli(nowMs).UTC()
	rawStored, _ := json.Marshal(map[string]any{
		"class_uid": 2004,
		"metadata": map[string]any{
			"observer":   intA.ID.String(),
			"group_id":   gA.ID.String(),
			"asset_role": "device",
		},
	})
	db.Event.Create().SetID(evID).SetTs(evTime).SetClassUID(2004).SetSource(connector.Source).SetAssetID(assetRow.ID).SetRaw(rawStored).SaveX(ctx)
	firstEvID := uuid.New()
	db.Event.Create().SetID(firstEvID).SetTs(evTime.Add(-time.Minute)).SetClassUID(2004).SetSource(connector.Source).SetAssetID(assetRow.ID).SetRaw(rawStored).SaveX(ctx)

	directAlert := db.Alert.Create().SetTs(evTime).SetRuleID(connector.RuleID(intA.ID, "falco-shell")).SetSeverity(4).
		SetEventID(evID).SetAssetID(assetRow.ID).SetIncidentID(inc.ID).SetIntegrationID(intA.ID).SetGroupID(gA.ID).SaveX(ctx)
	foldedAlert := db.Alert.Create().SetTs(evTime.Add(-time.Minute)).SetRuleID("sigma-folded").SetSeverity(3).
		SetEventID(firstEvID).SetAssetID(assetRow.ID).SetIntegrationID(intA.ID).SetGroupID(gA.ID).SaveX(ctx)
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO connector_event_alerts (event_id, alert_id, ts) VALUES ($1, $2, $3), ($1, $4, $3)`,
		evID, directAlert.ID, evTime, foldedAlert.ID); err != nil {
		t.Fatal(err)
	}

	// 本集成查到完整状态、资产角色、直接告警与折叠告警
	w = doReq("GET", "/api/integration/v1/events/"+evID.String(), tokA, "")
	if w.Code != 200 {
		t.Fatalf("已落库事件应 200: %d %s", w.Code, w.Body.String())
	}
	var status connectorEventStatus
	if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status.ID != evID || status.Status != "stored" || status.ClassUID != 2004 ||
		status.AssetID == nil || *status.AssetID != assetRow.ID ||
		status.AssetRole == nil || *status.AssetRole != "device" {
		t.Fatalf("事件状态字段不符: %+v", status)
	}
	if len(status.Alerts) != 2 {
		t.Fatalf("应返回直接+折叠共 2 条告警: %+v", status.Alerts)
	}
	if status.Alerts[0].ID != foldedAlert.ID || status.Alerts[0].RuleID != "sigma-folded" || status.Alerts[0].IncidentID != nil {
		t.Fatalf("折叠告警字段不符: %+v", status.Alerts[0])
	}
	if status.Alerts[1].ID != directAlert.ID || status.Alerts[1].RuleID != connector.RuleID(intA.ID, "falco-shell") ||
		status.Alerts[1].IncidentID == nil || *status.Alerts[1].IncidentID != inc.ID {
		t.Fatalf("直接告警字段不符: %+v", status.Alerts[1])
	}

	// 6. 别的集成（即使同组）查该事件 -> 404
	if w := doReq("GET", "/api/integration/v1/events/"+evID.String(), tokB, ""); w.Code != 404 {
		t.Fatalf("别的集成查本集成事件应 404: %d %s", w.Code, w.Body.String())
	}

	// 7. 非法 UUID 与非 connector 源事件 -> 404
	if w := doReq("GET", "/api/integration/v1/events/not-a-uuid", tokA, ""); w.Code != 404 {
		t.Fatalf("非法 UUID 应 404: %d", w.Code)
	}
	agentEvID := uuid.New()
	db.Event.Create().SetID(agentEvID).SetTs(evTime).SetClassUID(1007).SetSource("agent").SetRaw(rawStored).SaveX(ctx)
	if w := doReq("GET", "/api/integration/v1/events/"+agentEvID.String(), tokA, ""); w.Code != 404 {
		t.Fatalf("非连接器事件应 404: %d", w.Code)
	}

	// 8. 异常多组授权 -> 403
	db.IntegrationGroup.Create().SetIntegrationID(intA.ID).SetGroupID(gB.ID).SaveX(ctx)
	if w := doReq("POST", "/api/integration/v1/events", tokA, validNDJSON); w.Code != 403 {
		t.Fatalf("多组授权写事件应 403: %d", w.Code)
	}
	if w := doReq("GET", "/api/integration/v1/events/"+evID.String(), tokA, ""); w.Code != 403 {
		t.Fatalf("多组授权查事件应 403: %d", w.Code)
	}
}
