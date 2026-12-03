package main

import (
	"os"
	"path/filepath"
	"testing"

	"openxdr/server/internal/sigma"
)

// 离线候选与查库同口径：规则命中计数、平台指令拉起的不计、坏行报错带行号。
func TestScanFileCountsCandidates(t *testing.T) {
	engine := sigma.LoadDir(filepath.Join("..", "..", "..", "rules"))
	b := newBacktest(engine, engine.Rules(), nil, 2)
	path := filepath.Join(t.TempDir(), "c.ndjson")
	lines := `{"class_uid":1007,"ts":"2026-12-01T10:00:00.123+00:00","asset_id":null,"raw":{"process":{"name":"auditctl","file":{"path":"/usr/sbin/auditctl"},"cmd_line":"auditctl -D"}},"username":"root","os":"linux","hostname":"h1"}
{"class_uid":1007,"ts":"2026-12-01T10:00:01+00:00","raw":{"process":{"file":{"path":"/usr/sbin/auditctl"},"cmd_line":"auditctl -D"},"platform_command":{"uid":"0196a1f0-0000-7000-8000-000000000001"}},"os":"linux","hostname":"h1"}
`
	if err := os.WriteFile(path, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := b.scanFile(path); err != nil {
		t.Fatal(err)
	}
	if b.events != 2 || b.commanded != 1 {
		t.Fatalf("事件 %d、平台指令 %d", b.events, b.commanded)
	}
	if s := b.stats["bed26dea-4525-47f4-b24a-76e30e44ffb0"]; s == nil || s.hits != 1 || s.hosts["h1"] != 1 {
		t.Fatalf("auditctl -D 未按候选计数: %+v", s)
	}

	if err := os.WriteFile(path, []byte(lines+"{bad\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := newBacktest(engine, engine.Rules(), nil, 2).scanFile(path); err == nil {
		t.Fatal("坏行应报错")
	}
}
