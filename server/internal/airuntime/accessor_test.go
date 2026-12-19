package airuntime

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	solarisagent "github.com/LordCasser/solaris-agent/go/v2"
)

// 同一会话被两处打开时，先归还的一方不能关掉另一方仍在用的句柄。
func TestReleaseSessionClosesOnLastHolder(t *testing.T) {
	f := newProbeFixture(t, "")
	acc := f.rt.Accessor()

	runner, err := acc.OpenSession(t.Context(), "probe-sess-1", solarisagent.OpenSessionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	probe, err := acc.OpenSession(t.Context(), "probe-sess-1", solarisagent.OpenSessionOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if err := acc.ReleaseSession(t.Context(), probe); err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Conversation(solarisagent.RootConversationID); err != nil {
		t.Fatalf("追问归还后运行方的会话被关掉了: %v", err)
	}

	if err := acc.ReleaseSession(t.Context(), runner); err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Conversation(solarisagent.RootConversationID); err == nil {
		t.Fatal("最后一个持有者归还后会话应已关闭")
	}
}

func TestNodeIDPersistsAcrossRestartsWhenUnset(t *testing.T) {
	dir := t.TempDir()
	cfg := func(context.Context) Config { return Config{} }
	first, err := New(Options{DataDir: dir, Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	id := first.Accessor().NodeID()
	if id == "" {
		t.Fatal("未配置 NODE_ID 时应生成节点标识")
	}
	// 模拟容器重建后主机名变化：标识以数据卷里的文件为准
	if err := os.WriteFile(filepath.Join(dir, nodeIDFile), []byte("node-from-volume\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	again, err := New(Options{DataDir: dir, Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	if got := again.Accessor().NodeID(); got != "node-from-volume" {
		t.Fatalf("重启后节点标识 = %q，应读数据卷里的文件", got)
	}
	explicit, err := New(Options{DataDir: dir, NodeID: "node-a", Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	if got := explicit.Accessor().NodeID(); got != "node-a" {
		t.Fatalf("显式 NODE_ID 应优先，得到 %q", got)
	}
}

func TestDeleteSessionPurgesLegacySchemaV7Dir(t *testing.T) {
	f := newProbeFixture(t, "")
	acc := f.rt.Accessor()

	const legacySID = "chat-legacy-v7-session"
	legacyDir := filepath.Join(f.rt.DataDir(), "sessions", legacySID)
	if err := os.MkdirAll(legacyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	v7Line := `{"seq":1,"changes":[{"id":"session:meta","value":{"sessionId":"` + legacySID + `","schemaVersion":7,"rootConversationId":"main","foregroundConversationId":"main","createdAt":"2026-12-10T00:00:00Z"}}]}` + "\n"
	if err := os.WriteFile(filepath.Join(legacyDir, "journal.jsonl"), []byte(v7Line), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := acc.OpenSession(t.Context(), legacySID, solarisagent.OpenSessionOptions{}); !IsUnsupportedSessionSchemaError(err) {
		t.Fatalf("OpenSession 应拒绝 Schema v7 并命中 IsUnsupportedSessionSchemaError，got=%v", err)
	}
	if _, err := acc.InspectSession(t.Context(), legacySID); !IsUnsupportedSessionSchemaError(err) {
		t.Fatalf("InspectSession 应拒绝 Schema v7 并命中 IsUnsupportedSessionSchemaError，got=%v", err)
	}
	if err := acc.DeleteSession(t.Context(), legacySID); err != nil {
		t.Fatalf("DeleteSession 应安全清理旧版 Schema v7 目录，实际报错: %v", err)
	}
	if _, err := os.Stat(legacyDir); !os.IsNotExist(err) {
		t.Fatalf("旧版 Schema v7 目录应已彻底删除，stat err=%v", err)
	}

	recreated, err := acc.CreateSession(t.Context(), solarisagent.CreateSessionOptions{
		SessionID: legacySID,
		ProfileID: DefaultProfileID,
	})
	if err != nil {
		t.Fatalf("清理 v7 后重建同名 Schema v8 会话失败: %v", err)
	}
	defer func() { _ = acc.ReleaseSession(t.Context(), recreated) }()
	view, err := recreated.View()
	if err != nil {
		t.Fatalf("读取新建会话 View 失败: %v", err)
	}
	if view.SchemaVersion != solarisagent.SessionSchemaVersion {
		t.Fatalf("新建会话 SchemaVersion=%d，期望 %d", view.SchemaVersion, solarisagent.SessionSchemaVersion)
	}
}
