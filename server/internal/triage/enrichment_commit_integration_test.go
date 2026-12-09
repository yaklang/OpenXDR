//go:build integration

package triage

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/testdb"
)

// 增强落库只改结论，triaged_at 保留主研判取上下文的时刻：增强期间新到的证据仍算没看过。
func TestCommitEnrichmentKeepsTriagedAt(t *testing.T) {
	ctx, db := testdb.New(t)
	rt, err := airuntime.New(airuntime.Options{
		DataDir: t.TempDir(),
		NodeID:  "node-a",
		Config: func(context.Context) airuntime.Config {
			return airuntime.Config{BaseURL: "http://127.0.0.1:1", Model: "m", APIKey: "k", Protocol: airuntime.ProtocolChatCompletions}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = rt.Close(cctx)
	})
	triagedAt := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Microsecond)
	inc := db.Incident.Create().SetStatus("triaged").SetTitle("t").SetGraph(json.RawMessage(`{}`)).
		SetAiVerdict(json.RawMessage(`{"verdict":"suspicious","summary":"s"}`)).SetTriagedAt(triagedAt).SaveX(ctx)

	e := &Engine{DB: db, Runtime: rt}
	if err := e.commitEnrichmentOutcome(ctx, nil, inc.ID, nil, "enrich-x", "ev", "m", map[string]any{"summary_addendum": "补充"}); err != nil {
		t.Fatal(err)
	}
	got := db.Incident.GetX(ctx, inc.ID)
	if got.TriagedAt == nil || !got.TriagedAt.Equal(triagedAt) {
		t.Fatalf("triaged_at 不应被增强改写：期望 %v，实际 %v", triagedAt, got.TriagedAt)
	}
	var v map[string]any
	_ = json.Unmarshal(got.AiVerdict, &v)
	if _, ok := v["enrichment"]; !ok {
		t.Fatal("增强结果应合入结论")
	}
}
