package api

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestSplitCmdArgs(t *testing.T) {
	got := splitCmdArgs(`docker logs --since "10m" 'kibana'`)
	want := []string{"docker", "logs", "--since", "10m", "kibana"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
	if got := splitCmdArgs("   "); got != nil {
		t.Fatalf("空串应返回 nil，实际 %#v", got)
	}
}

func TestIsProcExitRaw(t *testing.T) {
	if !isProcExitRaw(json.RawMessage(`{"activity_id":2}`)) {
		t.Fatal("activity_id=2 应识别为退出事件")
	}
	if isProcExitRaw(json.RawMessage(`{"activity_id":1}`)) {
		t.Fatal("activity_id=1 不应识别为退出事件")
	}
}
