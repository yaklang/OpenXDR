package agentchat

import "testing"

func TestSessionBindingTarget(t *testing.T) {
	cases := []struct{ kind, entityKind, stage string }{
		{"task", "task_run", "task"},
		{"chat", "session", "copilot"},
	}
	for _, c := range cases {
		if k, s := sessionBindingTarget(c.kind); k != c.entityKind || s != c.stage {
			t.Fatalf("%s 会话登记为 %s/%s，期望 %s/%s", c.kind, k, s, c.entityKind, c.stage)
		}
	}
}
