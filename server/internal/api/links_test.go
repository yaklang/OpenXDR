package api

import (
	"testing"
	"time"
)

func TestLinkPolicy(t *testing.T) {
	for _, bad := range []string{"http://example.org", "https://example.org/path", "https://example.org?x", "https://example.org#", "https://name@example.org", "not a url"} {
		if PlatformOrigin(bad) != "" {
			t.Error("不应接受", bad)
		}
	}
	if PlatformOrigin("https://example.org:8443/") != "https://example.org:8443" {
		t.Error("源解析失败")
	}
	for product, items := range map[string][][]string{"waf": {{"intel"}, {"lookup"}, {"actions", "actions"}}, "ndr": {{"actions"}, {"alerts", "actions"}, {}, {"other"}}, "unknown": {{"alerts"}}} {
		for _, caps := range items {
			if validCapabilities(product, caps) {
				t.Error("越权能力", product, caps)
			}
		}
	}
	l := &Links{}
	now := time.Now()
	for range 20 {
		if !l.allowed("a", now) {
			t.Fatal("过早限流")
		}
	}
	if l.allowed("a", now) || !l.allowed("b", now) || !l.allowed("a", now.Add(time.Minute)) {
		t.Fatal("限流未按来源隔离或未恢复")
	}
}
