//go:build integration

package agentchat

import (
	"testing"
	"time"

	"openxdr/server/ent/aisessionbinding"
	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/testdb"
)

// 对话会话也要登记绑定，janitor 才能按 TTL 与磁盘水位回收它的目录。
func TestChatSessionRegistersBinding(t *testing.T) {
	ctx, db := testdb.New(t)
	group := db.Group.Create().SetName("chat-binding").SaveX(ctx)
	session := db.AgentSession.Create().SetKind("chat").SetGroupID(group.ID).SetInitiator("analyst").SetModel("m").SaveX(ctx)
	s := &Service{DB: db, AIRuntime: newTestChatRuntime(t, "node-a", airuntime.Config{}, nil)}

	sid := solarisChatSessionID(session.ID)
	s.upsertSessionBinding(ctx, session, sid, profileChatAssistant, "m", aisessionbinding.StatusActive)
	s.upsertSessionBinding(ctx, session, sid, profileChatAssistant, "m", aisessionbinding.StatusArchived)

	rows := db.AISessionBinding.Query().Where(aisessionbinding.SolarisSessionIDEQ(sid)).AllX(ctx)
	if len(rows) != 1 {
		t.Fatalf("应只有一条绑定，实际 %d", len(rows))
	}
	b := rows[0]
	if b.EntityKind != "session" || b.EntityID != session.ID || b.Stage != "copilot" || b.Status != aisessionbinding.StatusArchived {
		t.Fatalf("绑定内容不对: %+v", b)
	}
	if b.GroupID == nil || *b.GroupID != group.ID || b.NodeID != "node-a" {
		t.Fatalf("绑定应记录组与节点: %+v", b)
	}
	if b.ExpiresAt == nil || b.ExpiresAt.Before(time.Now().Add(defaultTaskSessionTTL-time.Hour)) {
		t.Fatalf("绑定应带 TTL: %v", b.ExpiresAt)
	}
}
