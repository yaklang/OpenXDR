//go:build integration

package agentchat

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/commandgate"
	"openxdr/server/internal/testdb"
	"openxdr/server/internal/triage"
)

// 连接器命中不能给抑制提议当依据，也不能把没有第一方告警的主机带进取证范围；交给助手的外部标题要标明来源
func TestConnectorAlertsGrantNothing(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("g").SaveX(ctx)
	host := db.Asset.Create().SetHostname("web").SetGroupID(g.ID).SaveX(ctx)
	inc := db.Incident.Create().SetTitle("外部标题 @ web").SetStatus("open").SetGraph(json.RawMessage(`{}`)).SaveX(ctx)
	ev := db.Event.Create().SetTs(time.Now()).SetClassUID(4003).SetSource("connector").SetAssetID(host.ID).
		SetRaw(json.RawMessage(`{"query":{"hostname":"a.example.org"}}`)).SaveX(ctx)
	db.Alert.Create().SetTs(time.Now()).SetRuleID("probe").SetSeverity(2).SetAssetID(host.ID).SetEventID(ev.ID).SetIncidentID(inc.ID).
		SetGroupID(g.ID).SetIntegrationID(uuid.New()).ExecX(ctx)
	session := db.AgentSession.Create().SetKind("chat").SetGroupID(g.ID).SetInitiator("a").SetModel("m").SetStatus("running").
		SetSubjects([]string{"incident:" + inc.ID.String()}).SaveX(ctx)
	s := &Service{DB: db}
	if _, err := s.tool(ctx, session, commandgate.Request{}, "suppress", json.RawMessage(`{"host":"`+host.ID.String()+
		`","rule_id":"probe","reason":"例行业务解析，每天固定时间出现","days":30,"conditions":[{"field":"query.hostname","op":"equals","value":"a.example.org"}]}`)); err == nil {
		t.Error("只有连接器命中过的规则不应能提抑制")
	}
	if _, err := s.verifyEndpointEvidenceScope(ctx, triage.EndpointEvidenceRequest{IncidentID: inc.ID, AssetID: host.ID, GroupID: g.ID}); err == nil {
		t.Error("只有连接器告警的主机不应能取证")
	}
	subjects, err := s.subjectsFor(ctx, session, map[uuid.UUID]string{host.ID: "web"})
	if err != nil || len(subjects) != 1 {
		t.Fatal(subjects, err)
	}
	if got := roster(subjects); !strings.Contains(got, "第三方") {
		t.Errorf("外部标题没标来源：%s", got)
	}
}
