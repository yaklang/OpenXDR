//go:build integration

package agentchat

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/internal/testdb"
)

func TestIncidentHandoffLinkedEvidence(t *testing.T) {
	ctx, db := testdb.New(t)
	group := db.Group.Create().SetName("ops").SaveX(ctx)
	host := db.Asset.Create().SetHostname("ops-report").SetGroupID(group.ID).SaveX(ctx)
	inc := db.Incident.Create().SetGraph(json.RawMessage(`{}`)).SaveX(ctx)
	other := db.Incident.Create().SetGraph(json.RawMessage(`{}`)).SaveX(ctx)
	ts := time.Now().UTC().Truncate(time.Microsecond)
	for _, r := range []struct {
		id       uuid.UUID
		raw      string
		severity int16
		rule     string
	}{
		{inc.ID, `{"file":{"path":"/fixture/daily.csv"}}`, 2, "file"},
		{other.ID, `{"file":{"path":"/fixture/other.csv"}}`, 5, "unrelated"},
		{inc.ID, `{"process":{"cmd_line":"report daily"}}`, 4, "process"},
	} {
		ev := db.Event.Create().SetAssetID(host.ID).SetSource("agent").SetTs(ts).SetClassUID(1007).SetRaw(json.RawMessage(r.raw)).SaveX(ctx)
		db.Alert.Create().SetAssetID(host.ID).SetIncidentID(r.id).SetEventID(ev.ID).SetTs(ts).SetRuleID(r.rule).SetSeverity(r.severity).ExecX(ctx)
	}
	s := Service{DB: db}
	session := &ent.AgentSession{GroupID: group.ID, Subjects: []string{"incident:" + inc.ID.String()}}
	rows, err := s.subjectsFor(ctx, session, map[uuid.UUID]string{host.ID: host.Hostname})
	if err != nil || len(rows) != 1 {
		t.Fatalf("会话交接返回 %v：%v", rows, err)
	}
	alerts := rows[0]["alerts"].([]subjectAlert)
	if len(alerts) != 2 || rows[0]["alert_count"] != 2 || rows[0]["alerts_truncated"] != false {
		t.Fatalf("交接范围错误：%v", rows)
	}
	for i, want := range []struct{ rule, evidence string }{{"process", "report daily"}, {"file", "/fixture/daily.csv"}} {
		got := alerts[i]
		if got.Rule != want.rule || got.Evidence != want.evidence || got.Host != host.Hostname {
			t.Fatalf("第 %d 条证据 %+v", i+1, got)
		}
	}
}

func TestRecoveryFirstSweepPreservesLegacyGrace(t *testing.T) {
	ctx, db := testdb.New(t)
	group := db.Group.Create().SetName("recovery").SaveX(ctx)
	now := time.Now()
	newSession := func() *ent.AgentSessionCreate {
		return db.AgentSession.Create().SetGroupID(group.ID).SetKind("chat").SetModel("fixture").SetInitiator("operator").SetCreatedAt(now.Add(-24 * time.Hour))
	}
	expired := newSession().SetRunExpiresAt(now.Add(-time.Hour)).SaveX(ctx)
	live := newSession().SetRunExpiresAt(now.Add(time.Hour)).SaveX(ctx)
	legacy := newSession().SaveX(ctx)
	runCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	done := make(chan struct{})
	go func() { defer close(done); (&Service{DB: db}).Recover(runCtx) }()
	defer func() { cancel(); <-done }()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for db.AgentSession.GetX(ctx, expired.ID).Status == "running" {
		select {
		case <-runCtx.Done():
			t.Fatal("启动后未回收过期会话")
		case <-tick.C:
		}
	}
	cancel()
	<-done
	got := db.AgentSession.GetX(ctx, expired.ID)
	if got.Status != "failed" || got.Error == nil || *got.Error != expiredSessionReason || got.RunExpiresAt != nil || got.FinishedAt == nil {
		t.Fatalf("过期会话收尾错误 %v", got)
	}
	for _, id := range []uuid.UUID{live.ID, legacy.ID} {
		if got := db.AgentSession.GetX(ctx, id); got.Status != "running" || got.FinishedAt != nil {
			t.Fatalf("首次扫描误收回仍有租约或宽限期的会话 %s", id)
		}
	}
}
