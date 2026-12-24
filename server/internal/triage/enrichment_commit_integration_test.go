//go:build integration

package triage

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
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

	e := &Engine{investigationID: inc.ID, DB: db, Runtime: rt}
	if err := e.commitEnrichmentOutcome(ctx, inc.TriageCount, nil, "enrich-x", "ev", "m", map[string]any{"summary_addendum": "补充"}); err != nil {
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

// 深度增强改判得更严重才清推送标记；升级证据待重研判时，没改判的增强不能把已推过的又推一遍
func TestCommitEnrichmentRearmsNotification(t *testing.T) {
	ctx, db := testdb.New(t)
	rt := newTestTriageRuntime(t, airuntime.Config{BaseURL: "http://127.0.0.1:1", Model: "m", APIKey: "k", Protocol: airuntime.ProtocolChatCompletions}, nil)
	now := time.Now()
	for _, tc := range []struct {
		prev, next string
		rearm      bool
	}{{"suspicious", "malicious", true}, {"benign", "malicious", true}, {"benign", "suspicious", false}, {"malicious", "suspicious", false}, {"malicious", "malicious", false}} {
		inc := db.Incident.Create().SetStatus("triaged").SetGraph(json.RawMessage(`{}`)).SetAiVerdict(json.RawMessage(`{"verdict":"` + tc.prev + `"}`)).
			SetTriagedAt(now.Add(-time.Hour)).SetUrgentAt(now.Add(-30 * time.Minute)).SetNotifiedAt(now).SaveX(ctx)
		e := &Engine{investigationID: inc.ID, DB: db, Runtime: rt}
		out := map[string]any{"verdict_changed": tc.prev != tc.next, "revised_verdict": tc.next}
		if err := e.commitEnrichmentOutcome(ctx, inc.TriageCount, nil, "enrich-x", "ev", "m", out); err != nil {
			t.Fatal(err)
		}
		got := db.Incident.GetX(ctx, inc.ID)
		if verdictLabel(got.AiVerdict) != tc.next || (got.NotifiedAt == nil) != tc.rearm {
			t.Errorf("%s→%s：结论=%s 推送标记=%v", tc.prev, tc.next, got.AiVerdict, got.NotifiedAt)
		}
	}
}

// 增强改判被对抗复核拦下或复核调用失败：撤销改判、不改置信度，复核结果记进增强元数据。
func TestEnrichmentRevisionBlockedByAdversarialKeepsConfidence(t *testing.T) {
	ctx, db := testdb.New(t)
	var fail atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			http.Error(w, "upstream down", http.StatusBadGateway)
			return
		}
		writeTriageToolCallsSSE(w, []sseToolCall{{
			ID:   "adv_reject",
			Name: "submit_turn_output",
			Args: `{"confirmed":false,"risk_flags":["no_authoritative_fact"],"reason":"缺少权威事实支撑良性改判"}`,
		}}, 100, 20, 0, 0)
	}))
	defer srv.Close()
	zero := 0
	rt, err := airuntime.New(airuntime.Options{
		DataDir: t.TempDir(),
		NodeID:  "node-a",
		Config: func(context.Context) airuntime.Config {
			return airuntime.Config{BaseURL: srv.URL, Model: "m", APIKey: "k", Protocol: airuntime.ProtocolChatCompletions, MaxRetries: &zero}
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

	host := db.Asset.Create().SetHostname("web-01").SetOs("linux").SaveX(ctx)
	inc := db.Incident.Create().SetStatus("triaged").SetTitle("t").SetGraph(json.RawMessage(`{}`)).
		SetAiVerdict(json.RawMessage(`{"verdict":"suspicious","confidence":60,"summary":"s"}`)).SaveX(ctx)
	db.Alert.Create().SetTs(time.Now()).SetRuleID("r-shell").SetSeverity(5).SetAssetID(host.ID).SetIncidentID(inc.ID).SaveX(ctx)

	e := &Engine{investigationID: inc.ID, DB: db, Runtime: rt, AdversarialCheckEnabled: yes}
	ledger := []queryEvidence{{ID: "query-1", Tool: "query_events", Facts: map[string]any{"rows": 1.0}}}
	revision := map[string]any{
		"verdict_changed":    true,
		"revised_verdict":    "benign",
		"revised_confidence": 95.0,
		"evidence_ids":       []any{"query-1"},
		"summary_addendum":   "命令来自运维脚本",
	}

	for _, tc := range []struct {
		name   string
		fail   bool
		status string
	}{{"rejected", false, "downgraded"}, {"call_error", true, "error"}} {
		t.Run(tc.name, func(t *testing.T) {
			fail.Store(tc.fail)
			got := e.reviewEnrichmentRevision(ctx, inc, nil, revision, ledger, true)
			if got["verdict_changed"] != false {
				t.Fatalf("改判应被撤销: %+v", got)
			}
			if _, ok := got["revised_confidence"]; ok {
				t.Fatalf("撤销改判时应删除 revised_confidence: %+v", got)
			}
			if audit, _ := got["adversarial_audit"].(*airuntime.TraceGateAudit); audit == nil || audit.Status != tc.status {
				t.Fatalf("复核结果应为 %s: %+v", tc.status, got["adversarial_audit"])
			}
			if err := e.commitEnrichmentOutcome(ctx, inc.TriageCount, nil, "enrich-x", "ev", "m", got); err != nil {
				t.Fatal(err)
			}
			var v map[string]any
			_ = json.Unmarshal(db.Incident.GetX(ctx, inc.ID).AiVerdict, &v)
			if v["verdict"] != "suspicious" || v["confidence"] != 60.0 {
				t.Fatalf("原结论与置信度应保留: verdict=%v confidence=%v", v["verdict"], v["confidence"])
			}
			meta, _ := v["enrichment"].(map[string]any)
			audit, _ := meta["adversarial_audit"].(map[string]any)
			if audit["status"] != tc.status {
				t.Fatalf("增强元数据应记录复核结果 %s: %+v", tc.status, meta)
			}
		})
	}
}

// 同一份证据也能多次追问，旧增强只能合入它启动时的研判轮次。
func TestCommitEnrichmentSkipsSupersededVerdict(t *testing.T) {
	ctx, db := testdb.New(t)
	inc := db.Incident.Create().SetStatus("triaged").SetGraph([]byte("{}")).SetTriageCount(1).
		SetAiVerdict([]byte(`{"verdict":"suspicious"}`)).SaveX(ctx)
	db.Incident.UpdateOneID(inc.ID).AddTriageCount(1).
		SetAiVerdict([]byte(`{"verdict":"malicious","confidence":97}`)).ExecX(ctx)

	e := &Engine{investigationID: inc.ID, DB: db}
	out := map[string]any{"summary_addendum": "旧增强", "revised_confidence": 65.0}
	if err := e.commitEnrichmentOutcome(ctx, inc.TriageCount, nil, "enrich-old", IncidentEvidenceKey(inc), "m", out); err != nil {
		t.Fatal(err)
	}
	got := normalizeJSONMap(db.Incident.GetX(ctx, inc.ID).AiVerdict)
	if got["confidence"] != 97.0 || got["enrichment"] != nil || db.VerdictRevision.Query().CountX(ctx) != 0 {
		t.Fatalf("过期增强污染了新结论或修订历史: %v", got)
	}
}
