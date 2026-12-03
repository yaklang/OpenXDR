package api

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

func buildTestZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestReadZipRuleDocs(t *testing.T) {
	raw := buildTestZip(t, map[string]string{
		"rules/linux/a.yml":              "title: A\nid: 1\n---\ntitle: B\nid: 2\n",
		"rules/windows/c.yaml":           "title: C\nid: 3\n",
		"__MACOSX/rules/._a.yml":         "garbage",
		"rules/.hidden.yml":              "garbage",
		"README.md":                      "ignored",
		"rules/too_large_rule_entry.yml": strings.Repeat("x", maxImportRuleBytes+10),
	})
	var docs []ruleDoc
	var total int64
	var fails []string
	err := readZipRuleDocs(raw, &docs, &total, func(source, reason string) {
		fails = append(fails, source+": "+reason)
	})
	if err != nil {
		t.Fatalf("readZipRuleDocs 失败: %v", err)
	}
	if len(docs) != 3 {
		t.Fatalf("期望 3 条规则文档，实际 %d: %+v", len(docs), docs)
	}
	if len(fails) != 1 || !strings.Contains(fails[0], "too_large_rule_entry.yml") {
		t.Fatalf("超限文件应记入失败: %v", fails)
	}
}
