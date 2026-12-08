package airuntime

import (
	"testing"
	"time"

	solarisagent "github.com/LordCasser/solaris-agent/go"
	"github.com/google/uuid"
)

func TestTelemetryHubGroupIsolationAndEvents(t *testing.T) {
	hub := NewTelemetryHub()
	g1 := uuid.New()
	g2 := uuid.New()

	snapAdmin, chAdmin, unsubAdmin := hub.Subscribe(true, nil)
	defer unsubAdmin()
	snapG1, chG1, unsubG1 := hub.Subscribe(false, []uuid.UUID{g1})
	defer unsubG1()

	if snapAdmin.ActiveCount != 0 || snapG1.ActiveCount != 0 {
		t.Fatalf("初始应无在跑任务: admin=%d g1=%d", snapAdmin.ActiveCount, snapG1.ActiveCount)
	}

	tr1 := hub.BeginRun(TelemetryMeta{
		SessionID:  "triage-g1",
		Kind:       "triage",
		Stage:      "triage",
		EntityKind: "incident",
		EntityID:   uuid.NewString(),
		GroupID:    &g1,
		Title:      "g1-incident",
		Model:      "glm-test",
	})
	tr2 := hub.BeginRun(TelemetryMeta{
		SessionID:  "triage-g2",
		Kind:       "triage",
		Stage:      "triage",
		EntityKind: "incident",
		EntityID:   uuid.NewString(),
		GroupID:    &g2,
		Title:      "g2-incident",
		Model:      "glm-test",
	})
	trAdminOnly := hub.BeginRun(TelemetryMeta{
		SessionID:  "triage-ungrouped",
		Kind:       "triage",
		Stage:      "triage",
		EntityKind: "incident",
		EntityID:   uuid.NewString(),
		GroupID:    nil,
		Title:      "ungrouped-incident",
	})

	if got := hub.Snapshot(true, nil).ActiveCount; got != 3 {
		t.Fatalf("全局 admin 应看到 3 个任务，实际 %d", got)
	}
	g1Snap := hub.Snapshot(false, []uuid.UUID{g1})
	if g1Snap.ActiveCount != 1 || g1Snap.Runs[0].SessionID != "triage-g1" {
		t.Fatalf("组 g1 只能看到自己的任务，实际 %+v", g1Snap.Runs)
	}

	// 模拟 WatchStream 工具调用与子专家事件
	tr1.IngestWatchEvent(map[string]any{
		"type":         solarisagent.WatchEventTypeTool,
		"callRef":      "call-1",
		"name":         "query_events",
		"status":       "running",
		"rawArguments": `{"keyword":"curl"}`,
	})
	tr1.IngestWatchEvent(map[string]any{
		"type":           solarisagent.WatchEventTypeTurnStarted,
		"conversationId": "sub-1",
		"profileKey":     "xdr-triage-specialist",
	})

	g1After := hub.Snapshot(false, []uuid.UUID{g1})
	if len(g1After.Runs[0].Steps) != 1 || g1After.Runs[0].Steps[0].Tool != "query_events" {
		t.Fatalf("工具步骤未更新: %+v", g1After.Runs[0].Steps)
	}
	if len(g1After.Runs[0].ActiveChildren) != 1 || g1After.Runs[0].ActiveChildren[0].ConversationID != "sub-1" {
		t.Fatalf("子专家未更新: %+v", g1After.Runs[0].ActiveChildren)
	}

	// 领域事件按组隔离推送
	hub.Publish(TelemetryEvent{
		Type:    "incident.updated",
		GroupID: &g2,
		Data:    map[string]any{"incidentId": "inc-g2"},
	})

	// 清理已有 agents.update 帧后确认 g1 不会收到 g2 的 incident.updated
	drain := func(ch <-chan TelemetryEvent) []TelemetryEvent {
		var out []TelemetryEvent
		deadline := time.After(150 * time.Millisecond)
		for {
			select {
			case ev := <-ch:
				out = append(out, ev)
			case <-deadline:
				return out
			}
		}
	}
	adminEvs := drain(chAdmin)
	g1Evs := drain(chG1)
	sawAdminG2 := false
	for _, ev := range adminEvs {
		if ev.Type == "incident.updated" {
			sawAdminG2 = true
		}
	}
	if !sawAdminG2 {
		t.Fatal("全局 admin 未收到 g2 的 incident.updated")
	}
	for _, ev := range g1Evs {
		if ev.Type == "incident.updated" {
			t.Fatalf("g1 越权收到了 g2 的 incident.updated: %+v", ev)
		}
	}

	tr1.End()
	tr2.End()
	trAdminOnly.End()
	if got := hub.Snapshot(true, nil).ActiveCount; got != 0 {
		t.Fatalf("全部结束后应归零，实际 %d", got)
	}
}

func TestRedactSensitive(t *testing.T) {
	in := map[string]any{
		"keyword":       "curl",
		"authorization": "Bearer supersecret123456",
		"note":          "Authorization: Bearer abcdef1234567890 api_key=sk_live_987654321",
	}
	out := redactSensitiveMap(in)
	if out["authorization"] != "[REDACTED]" {
		t.Fatalf("authorization 未脱敏: %v", out["authorization"])
	}
	if note, _ := out["note"].(string); note == in["note"] {
		t.Fatalf("正文凭据未脱敏: %s", note)
	}
	if out["keyword"] != "curl" {
		t.Fatalf("普通字段被误改: %v", out["keyword"])
	}
}
