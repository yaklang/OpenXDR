package api

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"openxdr/server/internal/containment"
	"openxdr/server/internal/sigma"
)

// 不能禁用的规则按 ID 认：清单里的每个 ID 都要真的在 rules/ 里，规则改了 ID 这里要跟着改
func TestLockedRulesExist(t *testing.T) {
	var all strings.Builder
	err := filepath.WalkDir("../../../rules", func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".yml") {
			return err
		}
		data, err := os.ReadFile(path)
		all.Write(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range slices.Concat(agentTamperRules, containment.SignalRules()) {
		if !strings.Contains(all.String(), "\nid: "+id+"\n") {
			t.Errorf("规则目录里没有 %s", id)
		}
		if ruleLocked(&sigma.Rule{ID: id}) == "" {
			t.Errorf("%s 应锁定", id)
		}
	}
	if ruleLocked(&sigma.Rule{ID: "anything-else"}) != "" || ruleLocked(&sigma.Rule{ID: "x", Signal: true}) == "" || ruleLocked(&sigma.Rule{ID: "x", Kind: "temporal"}) == "" {
		t.Error("普通规则可开关，信号与时序规则锁定")
	}
}
