package airuntime

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	solarisagent "github.com/LordCasser/solaris-agent/go"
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
