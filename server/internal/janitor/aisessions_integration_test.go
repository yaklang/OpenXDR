//go:build integration

package janitor

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent/aisessionbinding"
	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/testdb"
)

// 对话会话的绑定（entity_kind=session）到期后照常回收，未到期的保留。
func TestSweepAISessionsPrunesExpiredChatBinding(t *testing.T) {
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
	group := db.Group.Create().SetName("chat-sweep").SaveX(ctx)
	sess := db.AgentSession.Create().SetKind("chat").SetGroupID(group.ID).SetInitiator("analyst").SetModel("m").SaveX(ctx)
	other := db.AgentSession.Create().SetKind("chat").SetGroupID(group.ID).SetInitiator("analyst").SetModel("m").SaveX(ctx)
	now := time.Now().UTC()

	mk := func(id string, entityID uuid.UUID, exp time.Time) uuid.UUID {
		return db.AISessionBinding.Create().
			SetEntityKind("session").SetEntityID(entityID).SetGroupID(group.ID).SetStage("copilot").
			SetSolarisSessionID(id).SetNodeID("node-a").SetProfileID("p").SetModel("m").
			SetStatus(aisessionbinding.StatusArchived).SetUpdatedAt(now).SetExpiresAt(exp).
			SaveX(ctx).ID
	}
	expiredID := mk("chat-"+sess.ID.String(), sess.ID, now.Add(-time.Hour))
	freshID := mk("chat-"+other.ID.String(), other.ID, now.Add(time.Hour))

	j := &Janitor{DB: db, AIRuntime: rt}
	if _, err := j.sweepAISessions(ctx, now); err != nil {
		t.Fatal(err)
	}
	if st := db.AISessionBinding.GetX(ctx, expiredID).Status; st != aisessionbinding.StatusPruned {
		t.Fatalf("到期的对话会话绑定应被回收，实际 %s", st)
	}
	if st := db.AISessionBinding.GetX(ctx, freshID).Status; st != aisessionbinding.StatusArchived {
		t.Fatalf("未到期的对话会话绑定应保留，实际 %s", st)
	}
}

// 查出待回收名单之后会话又被打开（绑定被改写成 active），抢占落空，不删目录也不改状态。
func TestPruneOneBindingSkipsReopenedSession(t *testing.T) {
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
	group := db.Group.Create().SetName("chat-race").SaveX(ctx)
	sess := db.AgentSession.Create().SetKind("chat").SetGroupID(group.ID).SetInitiator("analyst").SetModel("m").SaveX(ctx)
	now := time.Now().UTC()
	id := db.AISessionBinding.Create().
		SetEntityKind("session").SetEntityID(sess.ID).SetGroupID(group.ID).SetStage("copilot").
		SetSolarisSessionID("chat-" + sess.ID.String()).SetNodeID("node-a").SetProfileID("p").SetModel("m").
		SetStatus(aisessionbinding.StatusArchived).SetUpdatedAt(now).SetExpiresAt(now.Add(-time.Hour)).
		SaveX(ctx).ID

	stale := db.AISessionBinding.GetX(ctx, id)
	db.AISessionBinding.UpdateOneID(id).SetStatus(aisessionbinding.StatusActive).SetUpdatedAt(now.Add(time.Second)).ExecX(ctx)

	j := &Janitor{DB: db, AIRuntime: rt}
	if j.pruneOneBinding(ctx, stale) {
		t.Fatal("会话已被重新打开，不应回收")
	}
	if st := db.AISessionBinding.GetX(ctx, id).Status; st != aisessionbinding.StatusActive {
		t.Fatalf("绑定状态应保持 active，实际 %s", st)
	}
}

// 最旧的一整批（超过单页 200 条）都属于未结案事件、被豁免时，后面到期的会话照样要回收，不能每轮卡在同一批上。
func TestSweepAISessionsPagesPastExemptBatch(t *testing.T) {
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
	now := time.Now().UTC().Truncate(time.Microsecond)
	open := db.Incident.Create().SetStatus("open").SetGraph(json.RawMessage(`{}`)).SaveX(ctx)
	mk := func(sid, kind string, entityID uuid.UUID, updated time.Time) uuid.UUID {
		return db.AISessionBinding.Create().
			SetEntityKind(kind).SetEntityID(entityID).SetStage("triage").
			SetSolarisSessionID(sid).SetNodeID("node-a").SetProfileID("p").SetModel("m").
			SetStatus(aisessionbinding.StatusArchived).SetUpdatedAt(updated).SetExpiresAt(now.Add(-time.Hour)).
			SaveX(ctx).ID
	}
	var exempt []uuid.UUID
	for i := range aiSessionPruneBatch + 5 {
		exempt = append(exempt, mk(fmt.Sprintf("triage-%03d", i), "incident", open.ID, now.Add(-2*time.Hour)))
	}
	expired := mk("chat-late", "session", uuid.New(), now.Add(-time.Minute))

	j := &Janitor{DB: db, AIRuntime: rt}
	if _, err := j.sweepAISessions(ctx, now); err != nil {
		t.Fatal(err)
	}
	if st := db.AISessionBinding.GetX(ctx, expired).Status; st != aisessionbinding.StatusPruned {
		t.Fatalf("排在整批豁免会话之后的到期会话应被回收，实际 %s", st)
	}
	for _, id := range exempt {
		if st := db.AISessionBinding.GetX(ctx, id).Status; st != aisessionbinding.StatusArchived {
			t.Fatalf("未结案事件的会话应保留，实际 %s", st)
		}
	}
}
