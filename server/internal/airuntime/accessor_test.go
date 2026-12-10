package airuntime

import (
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
