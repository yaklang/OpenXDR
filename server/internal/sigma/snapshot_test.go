package sigma

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func snapshotDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, src := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(src), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestStrictSnapshot(t *testing.T) {
	for _, tc := range []struct {
		name    string
		files   map[string]string
		wantErr bool
	}{
		{"duplicate_id_in_subdirectory", map[string]string{"a.yml": reloadRuleA, "nested/b.yaml": strings.ReplaceAll(reloadRuleB, "r-b", "r-a")}, true},
		{"malformed_sibling_discards_batch", map[string]string{"a.yml": reloadRuleA, "b.yml": "detection: ["}, true},
		{"ignores_unrelated_documents", map[string]string{"a.yaml": reloadRuleA, "notes.md": "not YAML ["}, false},
		{"excludes_benign_chain_rules", map[string]string{"a.yml": reloadRuleA, "benign-chains/other.yml": reloadRuleB}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			engine, err := LoadDirStrict(snapshotDir(t, tc.files))
			if tc.wantErr {
				if err == nil || engine != nil {
					t.Fatalf("应拒绝整批规则，得到 %v，错误 %v", engine, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !maps.Equal(engine.Sources(), map[string]string{"r-a": reloadRuleA}) {
				t.Fatalf("快照原文有误: %v", engine.Sources())
			}
		})
	}
}

func TestSnapshotArchive(t *testing.T) {
	load := func(t *testing.T, files map[string]string) *Engine {
		t.Helper()
		engine, err := LoadDirStrict(snapshotDir(t, files))
		if err != nil {
			t.Fatal(err)
		}
		return engine
	}
	both := map[string]string{"a.yml": reloadRuleA, "b.yml": reloadRuleB}
	original := load(t, both)
	t.Run("revision_independent_of_location_and_order", func(t *testing.T) {
		moved := load(t, map[string]string{"first.yaml": reloadRuleB, "nested/last.yml": reloadRuleA})
		if moved.Revision() != original.Revision() {
			t.Fatal("移动和重排相同规则改变了版本")
		}
	})
	t.Run("revision_tracks_condition_changes", func(t *testing.T) {
		changed := load(t, map[string]string{"a.yml": strings.ReplaceAll(reloadRuleA, "aaa", "ccc"), "b.yml": reloadRuleB})
		if changed.Revision() == original.Revision() {
			t.Fatal("选择条件变化后版本未变")
		}
	})
	t.Run("revision_tracks_removed_rules", func(t *testing.T) {
		if load(t, map[string]string{"a.yml": reloadRuleA}).Revision() == original.Revision() {
			t.Fatal("移除规则后版本未变")
		}
	})
	t.Run("exported_sources_are_independent", func(t *testing.T) {
		exported := original.Sources()
		delete(exported, "r-b")
		exported["r-a"] = "changed"
		if !maps.Equal(original.Sources(), map[string]string{"r-a": reloadRuleA, "r-b": reloadRuleB}) {
			t.Fatal("修改导出副本影响了原快照")
		}
	})
	t.Run("restore_rebuilds_detection_index", func(t *testing.T) {
		restored, err := CompileSources(original.Sources())
		if err != nil {
			t.Fatal(err)
		}
		raw := map[string]any{"process": map[string]any{"cmd_line": "run bbb"}}
		hits := restored.Evaluate(1007, "linux", raw)
		if len(hits) != 1 || hits[0].ID != "r-b" || restored.Revision() != original.Revision() {
			t.Fatalf("归档恢复后的命中或版本不符: %v", hits)
		}
	})
	t.Run("mismatched_archive_id_discards_batch", func(t *testing.T) {
		restored, err := CompileSources(map[string]string{"r-a": reloadRuleA, "r-c": reloadRuleB})
		if err == nil || restored != nil {
			t.Fatalf("接受了键与规则 ID 不符的归档: %v", err)
		}
	})
}
