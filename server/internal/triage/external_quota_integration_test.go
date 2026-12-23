//go:build integration

package triage

import (
	"testing"
	"time"

	"openxdr/server/internal/testdb"
)

// 纯连接器事件按最近一小时的研判次数限额：0 不研判，超额留在原状态不记失败，过了一小时恢复；第一方的研判不占次数
func TestExternalTriageQuota(t *testing.T) {
	ctx, db := testdb.New(t)
	now := time.Now()
	host := db.Asset.Create().SetHostname("web").SaveX(ctx)
	limit := 0
	e := &Engine{DB: db, Cooldown: every(30 * time.Minute), ExternalPerHour: func() int { return limit }}
	waiting := externalIncident(t, db, host.ID, "waiting", now.Add(-time.Minute))
	done := externalIncident(t, db, host.ID, "done", now.Add(-time.Hour))
	db.Incident.UpdateOne(done).SetStatus("closed").ExecX(ctx)
	own := db.Incident.Create().SetStatus("closed").SetGraph([]byte(`{}`)).SaveX(ctx)
	db.Alert.Create().SetTs(now).SetRuleID("own").SetSeverity(2).SetAssetID(host.ID).SetIncidentID(own.ID).ExecX(ctx)
	expect := func(when time.Time, want int) {
		t.Helper()
		got, err := e.queue(ctx, when)
		if err != nil || len(got) != want {
			t.Fatalf("limit=%d 应取 %d 个：%d %v", limit, want, len(got), err)
		}
	}
	expect(now, 0)
	limit = 1
	expect(now, 1)
	db.TriageRun.Create().SetTrigger("auto").SetIncidentID(own.ID).SetStartedAt(now.Add(-time.Minute)).SetStatus("succeeded").ExecX(ctx)
	expect(now, 1)
	db.TriageRun.Create().SetTrigger("auto").SetIncidentID(done.ID).SetStartedAt(now.Add(-time.Minute)).SetStatus("failed").ExecX(ctx)
	expect(now, 0)
	if inc := db.Incident.GetX(ctx, waiting.ID); inc.Status != "open" || inc.TriageFailures != 0 || inc.TriageRetryAt != nil {
		t.Fatalf("超额不应改动事件：%+v", inc)
	}
	expect(now.Add(time.Hour), 1)
}
