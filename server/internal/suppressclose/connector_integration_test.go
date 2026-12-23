//go:build integration

package suppressclose

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/fpstats"
	"openxdr/server/internal/suppress"
	"openxdr/server/internal/testdb"
)

// 含连接器告警、或结论看过连接器内容的事件，告警全被抑制覆盖也不自动结案
func TestSweepSkipsExternalIncidents(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("g").SaveX(ctx)
	host := db.Asset.Create().SetHostname("runner").SetGroupID(g.ID).SaveX(ctx)
	now := time.Now().UTC().Truncate(time.Microsecond)
	incident := func(verdict string, integration *uuid.UUID) uuid.UUID {
		inc := db.Incident.Create().SetStatus("triaged").SetGraph(json.RawMessage(`{}`)).SetCreatedAt(now.Add(-time.Hour)).
			SetTriagedAt(now.Add(-30 * time.Minute)).SetAiVerdict(json.RawMessage(verdict)).SaveX(ctx)
		ev := db.Event.Create().SetTs(now.Add(-time.Hour)).SetClassUID(1007).SetSource("agent").SetAssetID(host.ID).
			SetRaw(json.RawMessage(`{"process":{"file":{"path":"/tmp/go-build1/x.test"}}}`)).SaveX(ctx)
		db.Alert.Create().SetTs(ev.Ts).SetRuleID("tmp-exec").SetSeverity(3).SetAssetID(host.ID).SetIncidentID(inc.ID).SetEventID(ev.ID).
			SetNillableIntegrationID(integration).ExecX(ctx)
		return inc.ID
	}
	integration := uuid.New()
	ids := []uuid.UUID{incident(`{"verdict":"benign"}`, &integration), incident(`{"verdict":"benign","external_evidence":true}`, nil)}
	db.Suppression.Create().SetRuleID("tmp-exec").SetAssetID(host.ID).SetStatus("active").SetCreatedBy(fpstats.CreatedByAI).
		SetConditions([]suppress.Condition{{Field: "process.file.path", Op: "contains", Value: "/tmp/go-build"}}).ExecX(ctx)
	store := suppress.New(db, time.Minute)
	store.Reload(ctx)
	if n, err := (&Closer{DB: db, Store: store}).Sweep(ctx, now); err != nil || n != 0 {
		t.Fatalf("不应结案：%d %v", n, err)
	}
	for _, id := range ids {
		if s := db.Incident.GetX(ctx, id).Status; s != "triaged" {
			t.Errorf("%s 不该结案：%s", id, s)
		}
	}
}
