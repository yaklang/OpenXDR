//go:build integration

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/auth"
	"openxdr/server/internal/intel"
	"openxdr/server/internal/response"
	"openxdr/server/internal/sigma"
	"openxdr/server/internal/suppress"
	"openxdr/server/internal/testdb"
)

// 集成列表只给能写事件的集成带近况，窗口外与别的集成的告警不计
func TestIntegrationListConnectorActivity(t *testing.T) {
	ctx, db := testdb.New(t)
	admin := db.User.Create().SetUsername("admin").SetPasswordHash("x").SetRole("admin").SaveX(ctx)
	g := db.Group.Create().SetName("ops").SaveX(ctx)
	now := time.Now().UTC().Truncate(time.Millisecond)
	create := func(name, scope string) uuid.UUID {
		i := db.Integration.Create().SetName(name).SetPurpose("").SetOwnerID(admin.ID).SetEnabled(true).SetScopes([]string{scope}).SaveX(ctx)
		db.IntegrationGroup.Create().SetIntegrationID(i.ID).SetGroupID(g.ID).ExecX(ctx)
		db.IntegrationToken.Create().SetIntegrationID(i.ID).SetTokenHash(name).SetPrefix(name).SetScopes([]string{scope}).
			SetExpiresAt(now.Add(time.Hour)).SetLastUsedAt(now.Add(-time.Minute)).ExecX(ctx)
		return i.ID
	}
	busy, idle, reader := create("busy", "events:write"), create("idle", "events:write"), create("reader", "assets:read")
	seed := func(ts time.Time) {
		db.Alert.Create().SetTs(ts).SetLastTs(ts.Add(time.Minute)).SetRuleID("ext:x:1").SetSeverity(4).SetGroupID(g.ID).SetIntegrationID(busy).ExecX(ctx)
	}
	seed(now.Add(-25 * time.Hour))
	seed(now.Add(-3 * time.Hour))
	seed(now.Add(-2 * time.Hour))

	r := httptest.NewRequest("GET", "/api/system-integrations", nil)
	w := httptest.NewRecorder()
	Integrations(db, nil, nil).ServeHTTP(w, r.WithContext(auth.WithUser(r.Context(), admin)))
	var rows []integrationRow
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil || w.Code != http.StatusOK || len(rows) != 3 {
		t.Fatalf("列表异常：%d %v %s", w.Code, err, w.Body)
	}
	by := map[uuid.UUID]*connectorActivity{}
	for _, row := range rows {
		by[row.ID] = row.Connector
	}
	if a := by[busy]; a == nil || a.Alerts24h != 2 || a.LastAlertAt == nil || !a.LastAlertAt.Equal(now.Add(-119*time.Minute)) || a.LastUsedAt == nil {
		t.Fatalf("近况不对：%+v", a)
	}
	if a := by[idle]; a == nil || a.Alerts24h != 0 || a.LastAlertAt != nil || a.LastUsedAt == nil {
		t.Fatalf("没有告警的连接器应给零值近况：%+v", a)
	}
	if by[reader] != nil {
		t.Fatal("不能写事件的集成不应带近况")
	}
}

// 事件详情里每条第三方告警都带来源；集成查不到时仍标第三方，第一方告警不带
func TestIncidentDetailMarksIntegrationAlerts(t *testing.T) {
	ctx, db := testdb.New(t)
	admin := db.User.Create().SetUsername("admin").SetPasswordHash("x").SetRole("admin").SaveX(ctx)
	known := db.Integration.Create().SetName("edge-ids").SetPurpose("").SetOwnerID(admin.ID).SetEnabled(true).SetScopes([]string{"events:write"}).SaveX(ctx).ID
	gone := uuid.New()
	inc := db.Incident.Create().SetTitle("mixed").SetStatus("open").SetGraph(json.RawMessage(`{}`)).SaveX(ctx)
	seed := func(rule string, from *uuid.UUID) {
		db.Alert.Create().SetTs(time.Now()).SetRuleID(rule).SetSeverity(3).SetIncidentID(inc.ID).SetNillableIntegrationID(from).ExecX(ctx)
	}
	seed("own", nil)
	seed("ext:known:1", &known)
	seed("ext:gone:1", &gone)

	h := Handler(db, nil, &sigma.Engine{}, response.NewHub(db, false), suppress.New(db, 0), intel.New(db, 0), nil)
	r := httptest.NewRequest("GET", "/api/incidents/"+inc.ID.String(), nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r.WithContext(auth.WithUser(r.Context(), admin)))
	var detail incidentDetail
	if err := json.Unmarshal(w.Body.Bytes(), &detail); err != nil || len(detail.Alerts) != 3 {
		t.Fatalf("详情异常：%d %v %s", w.Code, err, w.Body)
	}
	got := map[string]*integrationRef{}
	for _, a := range detail.Alerts {
		got[a.RuleID] = a.Integration
	}
	if got["own"] != nil {
		t.Fatalf("第一方告警被标成第三方：%+v", got["own"])
	}
	if ref := got["ext:known:1"]; ref == nil || ref.ID != known || ref.Name != "edge-ids" {
		t.Fatalf("来源不对：%+v", ref)
	}
	if ref := got["ext:gone:1"]; ref == nil || ref.ID != gone || ref.Name != "" {
		t.Fatalf("集成不在时应仍标来源：%+v", ref)
	}
}
