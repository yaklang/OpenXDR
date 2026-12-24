//go:build integration

package triage_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"openxdr/server/internal/notify"
	"openxdr/server/internal/testdb"
	"openxdr/server/internal/triage"
)

// 普通中危可疑不会即时推送。用真实降级结果验证原判恶意能穿过 JSON 落库、分档和消息生成。
func TestDowngradedMaliciousNotifiesImmediately(t *testing.T) {
	ctx, db := testdb.New(t)
	got := make(chan notify.Message, 1)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var msg notify.Message
		if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
			t.Error(err)
		}
		got <- msg
	}))
	defer hook.Close()
	settings := &notify.Settings{DB: db}
	if err := settings.Save(ctx, notify.Target{URL: hook.URL, Format: "generic"}); err != nil {
		t.Fatal(err)
	}

	down := triage.DowngradeHighImpactVerdict(map[string]any{"verdict": "malicious", "summary": "初判恶意", "response_tier": "isolate"}, "对抗复核", "证据不足", "adversarial_downgraded")
	raw, err := json.Marshal(down)
	if err != nil {
		t.Fatal(err)
	}
	inc := db.Incident.Create().SetGraph(json.RawMessage(`{}`)).SetStatus("triaged").SetTriagedAt(time.Now()).SetAiVerdict(raw).SaveX(ctx)
	db.Alert.Create().SetIncidentID(inc.ID).SetRuleID("test").SetSeverity(3).SetTs(time.Now()).ExecX(ctx)

	n := &notify.Notifier{DB: db, Settings: settings, Client: hook.Client(), Interval: 20 * time.Millisecond}
	run, cancel := context.WithTimeout(ctx, 5*time.Second)
	done := make(chan struct{})
	go func() { defer close(done); n.Run(run) }()
	defer func() { cancel(); <-done }()
	select {
	case msg := <-got:
		if msg.IncidentID != inc.ID.String() || msg.Verdict != "suspicious" || msg.DowngradedFrom != "malicious" || msg.DowngradeReason != "证据不足" {
			t.Fatalf("降级字段未传到即时通知：%+v", msg)
		}
	case <-run.Done():
		t.Fatal("原判恶意的中危可疑事件没有即时推送")
	}
}
