//go:build integration

package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/internal/intel"
	"openxdr/server/internal/response"
	"openxdr/server/internal/suppress"
	"openxdr/server/internal/testdb"
)

// 没认出主机的连接器事件：本组成员在控制台看得到，组外看不到；会话可以绑定，且归在告警的组
func TestUnownedConnectorIncidentVisibleToItsGroup(t *testing.T) {
	ctx, db := testdb.New(t)
	gA := db.Group.Create().SetName("A").SaveX(ctx)
	gB := db.Group.Create().SetName("B").SaveX(ctx)
	inc := db.Incident.Create().SetTitle("connector-incident").SetGraph(json.RawMessage(`{}`)).SaveX(ctx)
	db.Alert.Create().SetTs(time.Now()).SetRuleID("ext:a:1").SetDetail("外部标题").SetSeverity(3).
		SetIntegrationID(uuid.New()).SetGroupID(gA.ID).SetIncidentID(inc.ID).SaveX(ctx)

	h := Handler(db, nil, loadRules(t), response.NewHub(db, false), suppress.New(db, time.Hour), intel.New(db, time.Hour), nil)
	for _, tc := range []struct {
		name    string
		group   *ent.Group
		visible bool
	}{{"alice", gA, true}, {"bob", gB, false}} {
		u := db.User.Create().SetUsername(tc.name).SetPasswordHash("x").SetRole("analyst").SaveX(ctx)
		db.GroupMember.Create().SetGroupID(tc.group.ID).SetUserID(u.ID).SetRole("viewer").SaveX(ctx)
		ts := httptest.NewServer(as(u, h))
		t.Cleanup(ts.Close)
		resp, raw := get(t, ts, "/api/incidents")
		if resp.StatusCode != 200 || strings.Contains(string(raw), "connector-incident") != tc.visible {
			t.Errorf("%s 列表 %d 可见性应为 %v：%s", tc.name, resp.StatusCode, tc.visible, raw)
		}
		resp, raw = get(t, ts, "/api/incidents/"+inc.ID.String())
		if (resp.StatusCode == 200) != tc.visible || tc.visible && !strings.Contains(string(raw), "外部标题") {
			t.Errorf("%s 详情 %d：%s", tc.name, resp.StatusCode, raw)
		}
		if err := checkSubjects(ctx, db, tc.group.ID, []string{"incident:" + inc.ID.String()}); (err == nil) != tc.visible {
			t.Errorf("%s 会话绑定：%v", tc.name, err)
		}
	}
	groups, err := incidentGroups(ctx, db, []uuid.UUID{inc.ID})
	if err != nil || groups[inc.ID] == nil || *groups[inc.ID] != gA.ID {
		t.Fatalf("归组应取告警的组：%v %v", groups, err)
	}
}
