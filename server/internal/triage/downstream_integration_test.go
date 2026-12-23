//go:build integration

package triage

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/internal/testdb"
)

// externalIncident 只含一条连接器告警的事件
func externalIncident(t *testing.T, db *ent.Client, host uuid.UUID, title string, at time.Time) *ent.Incident {
	inc := db.Incident.Create().SetStatus("open").SetTitle(title).SetCreatedAt(at).SetGraph([]byte(`{}`)).SaveX(t.Context())
	db.Alert.Create().SetTs(at).SetRuleID("ext:a:1").SetSeverity(5).SetAssetID(host).SetIncidentID(inc.ID).SetIntegrationID(uuid.New()).ExecX(t.Context())
	return inc
}

// 连接器事件再多再高危，每轮也至多占一个名额，挤不掉第一方
func TestQueueKeepsOwnSlots(t *testing.T) {
	ctx, db := testdb.New(t)
	now := time.Now()
	host := db.Asset.Create().SetHostname("web").SaveX(ctx)
	for i := range 2 * batchSize {
		externalIncident(t, db, host.ID, fmt.Sprint("ext-", i), now.Add(-time.Hour))
	}
	own := map[uuid.UUID]bool{}
	for range batchSize {
		inc := db.Incident.Create().SetStatus("open").SetCreatedAt(now.Add(-time.Minute)).SetGraph([]byte(`{}`)).SaveX(ctx)
		db.Alert.Create().SetTs(now).SetRuleID("own").SetSeverity(2).SetAssetID(host.ID).SetIncidentID(inc.ID).ExecX(ctx)
		own[inc.ID] = true
	}
	got, err := (&Engine{DB: db, Cooldown: every(30 * time.Minute)}).queue(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, inc := range got {
		if own[inc.ID] {
			n++
		}
	}
	if n != batchSize || len(got) != batchSize+1 {
		t.Fatalf("第一方应占满 %d 个名额、连接器另占 1 个：第一方 %d，共 %d", batchSize, n, len(got))
	}
}

// 取证只认第一方告警：连接器告警带进来的主机不能取证，也不能撑大认证日志的时间窗
func TestEndpointEvidenceIgnoresConnectorAlerts(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("g").SaveX(ctx)
	asset := func(name string) *ent.Asset {
		return db.Asset.Create().SetHostname(name).SetGroupID(g.ID).SetOs("linux").SetAgentID(uuid.New()).SaveX(ctx)
	}
	own, other := asset("own"), asset("other")
	inc := db.Incident.Create().SetTitle("t").SetStatus("open").SetGraph(json.RawMessage(`{}`)).SaveX(ctx)
	ts := time.Date(2026, 11, 5, 6, 0, 0, 0, time.UTC)
	db.Alert.Create().SetIncidentID(inc.ID).SetAssetID(own.ID).SetRuleID("ssh.login").SetSeverity(3).SetTs(ts).ExecX(ctx)
	for _, a := range []*ent.Asset{own, other} {
		db.Alert.Create().SetIncidentID(inc.ID).SetAssetID(a.ID).SetRuleID("ext:a:1").SetSeverity(3).SetTs(ts.Add(-4 * time.Hour)).SetIntegrationID(uuid.New()).ExecX(ctx)
	}
	var commands []string
	e := &Engine{DB: db, investigationID: inc.ID, EndpointEvidence: func(_ context.Context, r EndpointEvidenceRequest) (*EndpointEvidenceResult, error) {
		commands = append(commands, r.Command)
		return &EndpointEvidenceResult{Status: "succeeded"}, nil
	}}
	args := `{"asset_id":%q,"template":"linux_auth_journal"}`
	if out := e.execTool(ctx, "collect_endpoint_evidence", fmt.Sprintf(args, other.ID)); !strings.Contains(out, `"status":"error"`) || len(commands) != 0 {
		t.Fatalf("没有第一方告警的主机不应取证：%s", out)
	}
	e.execTool(ctx, "collect_endpoint_evidence", fmt.Sprintf(args, own.ID))
	if len(commands) != 1 || !strings.Contains(commands[0], "--since '2026-11-05 05:45:00 UTC'") {
		t.Fatalf("时间窗应只按第一方告警算：%v", commands)
	}
}

// 外部标题进提示词要标明是第三方提供的；第一方事件的抬头不变
func TestPromptMarksExternalTitle(t *testing.T) {
	ctx, db := testdb.New(t)
	host := db.Asset.Create().SetHostname("web").SaveX(ctx)
	head := func(inc *ent.Incident) string {
		p, _, err := (&Engine{DB: db}).buildContextParts(ctx, inc, false)
		if err != nil {
			t.Fatal(err)
		}
		return p.head
	}
	ext := externalIncident(t, db, host.ID, "外部标题", time.Now())
	if got := head(ext); !strings.Contains(got, "外部标题") || !strings.Contains(got, "未经平台核实") {
		t.Errorf("没标明来源：%s", got)
	}
	own := db.Incident.Create().SetStatus("open").SetTitle("规则标题").SetGraph([]byte(`{}`)).SaveX(ctx)
	if got := head(own); !strings.HasPrefix(got, "# 事件: 规则标题\n") || strings.Contains(got, "第三方") {
		t.Errorf("第一方抬头变了：%s", got)
	}
}
