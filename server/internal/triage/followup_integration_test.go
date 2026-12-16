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

func TestFollowupKeepsEvidenceArrivingDuringInference(t *testing.T) {
	ctx, db := testdb.New(t)
	inc := db.Incident.Create().SetStatus("triaged").SetTitle("追问").SetGraph([]byte("{}")).
		SetTriagedAt(time.Now().Add(-time.Hour)).SaveX(ctx)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 模型已经收到上下文，此时并入的新证据仍需重研判。
		now := time.Now()
		if err := db.Incident.UpdateOneID(inc.ID).SetEvidenceAt(now).SetUrgentAt(now).Exec(ctx); err != nil {
			t.Error(err)
		}
		writeTriageToolCallsSSE(w, []sseToolCall{{
			ID: "followup", Name: "submit_turn_output",
			Args: `{"verdict":"suspicious","confidence":70,"summary":"来源待核实","kill_chain":[],"action_codes":["monitor"]}`,
		}}, 100, 30, 0, 0)
	}))
	defer srv.Close()
	rt := newTestTriageRuntime(t, airuntime.Config{
		BaseURL: srv.URL, Model: "m", APIKey: "k", Protocol: airuntime.ProtocolChatCompletions,
	}, nil)
	e := &Engine{DB: db, Runtime: rt}
	if _, err := e.FollowupIncident(ctx, inc.ID, "", "请复核来源", "analyst", false); err != nil {
		t.Fatal(err)
	}
	got := db.Incident.GetX(ctx, inc.ID)
	if !review.IsRetriage(got) || !review.IsUrgent(got) {
		t.Fatalf("追问期间的新证据应保留重研判标记，证据时间 %v，研判时间 %v", got.EvidenceAt, got.TriagedAt)
	}
}
