//go:build integration

package triage

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/incidentwork"
	"openxdr/server/internal/testdb"
)

func TestOutageKeepsTriagePending(t *testing.T) {
	ctx, db := testdb.New(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(402)
		_, _ = w.Write([]byte(`{"error":{"type":"insufficient_balance_error"}}`))
	}))
	defer srv.Close()
	rt := newTestTriageRuntime(t, airuntime.Config{BaseURL: srv.URL, Model: "primary", APIKey: "test", Protocol: airuntime.ProtocolChatCompletions}, nil)
	e := &Engine{Runtime: rt, DB: db, Cooldown: every(time.Minute)}
	now := time.Now().UTC().Truncate(time.Microsecond)
	initial := db.Incident.Create().SetGraph([]byte("{}")).SetStatus("open").SaveX(ctx)
	follow := capabilityBudgetWork(t, ctx, db, now, evidenceCapabilityVersion, -8*time.Hour)
	follow.Work.Attempts = incidentwork.MaxAttempts - 1
	db.Incident.UpdateOneID(follow.ID).SetWork(follow.Work).ExecX(ctx)
	upgrade := capabilityBudgetWork(t, ctx, db, now, evidenceCapabilityVersion-1, -8*time.Hour)
	for range capabilityMaxAttempts {
		if err := e.batch(ctx); err != nil {
			t.Fatal(err)
		}
		i := db.Incident.GetX(ctx, initial.ID)
		f := db.Incident.GetX(ctx, follow.ID)
		if i.Status != "open" || i.TriageFailures != 0 || i.TriageRetryAt == nil || len(i.AiVerdict) > 0 || f.Work.Attempts != follow.Work.Attempts || f.Work.Stage != "followup" || db.VerdictRevision.Query().CountX(ctx) > 0 {
			t.Fatalf("断服不应写结论、降级或消耗跟进次数: %v %v", i, f.Work)
		}
		db.Incident.Update().ClearTriageRetryAt().ExecX(ctx)
	}
	queue, err := e.queue(ctx, now.Add(time.Hour))
	if err != nil || len(queue) != 3 || queue[1].ID != upgrade.ID {
		t.Fatalf("恢复后首判、升级和跟进应可继续: %v %v", queue, err)
	}
}
