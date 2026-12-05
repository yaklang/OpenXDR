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

// 多个压缩包共用解压字节数和文档数，恰好到上限仍应接收。
func TestReadZipRuleDocsCumulativeLimits(t *testing.T) {
	raw := buildTestZip(t, map[string]string{"last.yml": "x"})
	for _, tt := range []struct {
		name       string
		priorBytes int64
		priorDocs  int
	}{
		{"解压字节", maxImportUnzipBytes - 1, 0},
		{"规则数量", 0, maxImportDocs - 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			total := tt.priorBytes
			docs := make([]ruleDoc, tt.priorDocs)
			fail := func(source, reason string) { t.Fatalf("%s 意外失败: %s", source, reason) }
			if err := readZipRuleDocs(raw, &docs, &total, fail); err != nil || len(docs) != tt.priorDocs+1 || total != tt.priorBytes+1 {
				t.Fatalf("达到上限时应接收: 字节 %d，规则 %d，错误 %v", total, len(docs), err)
			}
			if err := readZipRuleDocs(raw, &docs, &total, fail); err == nil {
				t.Fatal("下一个压缩包超出累计上限，应拒绝")
			}
		})
	}
}

func TestReadZipRuleDocsOversizedEntryCountsTowardUnzipLimit(t *testing.T) {
	raw := buildTestZip(t, map[string]string{
		"oversized.yml": strings.Repeat("x", maxImportRuleBytes+10),
	})
	var docs []ruleDoc
	total := int64(maxImportUnzipBytes - maxImportRuleBytes)
	err := readZipRuleDocs(raw, &docs, &total, func(string, string) {})
	if err == nil {
		t.Fatal("超过单文件上限的条目也必须计入总解压字节上限，不能绕过 64 MiB 限制")
	}
}
