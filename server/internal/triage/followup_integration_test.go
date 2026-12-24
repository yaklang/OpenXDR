//go:build integration

package triage

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/review"
	"openxdr/server/internal/testdb"
)

func followupRuntime(t *testing.T, duringInference func()) *airuntime.Runtime {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		duringInference()
		writeTriageToolCallsSSE(w, []sseToolCall{{
			ID: "followup", Name: "submit_turn_output",
			Args: `{"verdict":"suspicious","confidence":70,"summary":"来源待核实","kill_chain":[],"action_codes":["monitor"]}`,
		}}, 100, 30, 0, 0)
	}))
	t.Cleanup(srv.Close)
	return newTestTriageRuntime(t, airuntime.Config{
		BaseURL: srv.URL, Model: "m", APIKey: "k", Protocol: airuntime.ProtocolChatCompletions,
	}, nil)
}

func TestFollowupKeepsEvidenceArrivingDuringInference(t *testing.T) {
	ctx, db := testdb.New(t)
	inc := db.Incident.Create().SetStatus("triaged").SetTitle("追问").SetGraph([]byte("{}")).
		SetTriagedAt(time.Now().Add(-time.Hour)).SaveX(ctx)

	rt := followupRuntime(t, func() {
		// 模型已经收到上下文，此时并入的新证据仍需重研判。
		now := time.Now()
		if err := db.Incident.UpdateOneID(inc.ID).SetEvidenceAt(now).SetUrgentAt(now).Exec(ctx); err != nil {
			t.Error(err)
		}
	})
	e := &Engine{DB: db, Runtime: rt}
	if _, err := e.FollowupIncident(ctx, inc.ID, "", "请复核来源", "analyst", false); err != nil {
		t.Fatal(err)
	}
	got := db.Incident.GetX(ctx, inc.ID)
	if !review.IsRetriage(got) || !review.IsUrgent(got) {
		t.Fatalf("追问期间的新证据应保留重研判标记，证据时间 %v，研判时间 %v", got.EvidenceAt, got.TriagedAt)
	}
}

// 追问改判得更严重才清推送标记
func TestFollowupRearmsNotification(t *testing.T) {
	ctx, db := testdb.New(t)
	for prev, rearm := range map[string]bool{"benign": true, "suspicious": false, "malicious": false} {
		inc := db.Incident.Create().SetStatus("triaged").SetTitle("追问").SetGraph([]byte("{}")).
			SetAiVerdict([]byte(`{"verdict":"` + prev + `"}`)).SetTriagedAt(time.Now().Add(-time.Hour)).SetNotifiedAt(time.Now()).SaveX(ctx)
		e := &Engine{DB: db, Runtime: followupRuntime(t, func() {})}
		if _, err := e.FollowupIncident(ctx, inc.ID, "", "请复核来源", "analyst", false); err != nil {
			t.Fatal(err)
		}
		if got := db.Incident.GetX(ctx, inc.ID); (got.NotifiedAt == nil) != rearm {
			t.Errorf("%s→suspicious：推送标记=%v，应清标记=%v", prev, got.NotifiedAt, rearm)
		}
	}
}

func TestConcurrentVerdictKeepsFirstCommit(t *testing.T) {
	for _, path := range []string{"triage", "followup"} {
		t.Run(path, func(t *testing.T) {
			ctx, db := testdb.New(t)
			inc := db.Incident.Create().SetStatus("triaged").SetTitle("并发研判").SetGraph([]byte("{}")).
				SetTriagedAt(time.Now().Add(-time.Hour)).SetTriageCount(1).SaveX(ctx)
			rt := followupRuntime(t, func() {
				if err := db.Incident.UpdateOneID(inc.ID).SetTriagedAt(time.Now()).AddTriageCount(1).
					SetAiVerdict([]byte(`{"verdict":"malicious"}`)).Exec(ctx); err != nil {
					t.Error(err)
				}
			})
			e := &Engine{DB: db, Runtime: rt}
			var err error
			if path == "triage" {
				err = e.triageOne(ctx, inc)
			} else {
				_, err = e.FollowupIncident(ctx, inc.ID, "", "请复核来源", "analyst", false)
			}
			got := db.Incident.GetX(ctx, inc.ID)
			if err == nil || got.TriageCount != 2 || verdictLabel(got.AiVerdict) != "malicious" || db.VerdictRevision.Query().CountX(ctx) != 0 {
				t.Fatalf("迟到的研判不能覆盖已提交的新一轮结论: err=%v 轮次=%d 结论=%s", err, got.TriageCount, got.AiVerdict)
			}
		})
	}
}

func TestStaleRoundCannotClaimOrDelayNewVerdict(t *testing.T) {
	ctx, db := testdb.New(t)
	old := db.Incident.Create().SetStatus("triaged").SetGraph([]byte("{}")).SetTriageCount(1).SaveX(ctx)
	now := time.Now()
	db.Incident.UpdateOneID(old.ID).AddTriageCount(1).SetTriagedAt(now).ExecX(ctx)
	e := &Engine{DB: db}
	if run, err := e.beginRun(ctx, old, now, "m"); err != nil || run != nil {
		t.Fatalf("排队时的旧轮次不应再次领取: %v %v", run, err)
	}
	if err := e.retryLater(ctx, old, now); err != nil {
		t.Fatal(err)
	}
	if err := e.backoff(ctx, old, now); err != nil {
		t.Fatal(err)
	}
	got := db.Incident.GetX(ctx, old.ID)
	if got.TriageRetryAt != nil || got.TriageFailures != 0 {
		t.Fatalf("旧轮次的失败不应影响新结论: %v %d", got.TriageRetryAt, got.TriageFailures)
	}
}
