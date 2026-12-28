package facts

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
)

func TestValidateShared(t *testing.T) {
	if err := ValidateShared("key", true); err != nil {
		t.Fatalf("key 事实应允许标记 shared: %v", err)
	}
	if err := ValidateShared("key", false); err != nil {
		t.Fatalf("key 事实不标记 shared 应通过: %v", err)
	}
	for _, kind := range []string{"channel", "asset_role", "decision", "change"} {
		if err := ValidateShared(kind, true); err == nil {
			t.Fatalf("%s 事实不应允许标记 shared=true", kind)
		}
		if err := ValidateShared(kind, false); err != nil {
			t.Fatalf("%s 事实 shared=false 应通过: %v", kind, err)
		}
	}
}

func TestRenderSharedKeyFact(t *testing.T) {
	const fp = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
	dedicated := &ent.Fact{
		ID:      uuid.MustParse("01930000-0000-7000-8000-000000000001"),
		Kind:    "key",
		Subject: fp,
		Holder:  "user:alice",
		Shared:  false,
		Content: "workstation WSL 专用钥匙",
	}
	shared := &ent.Fact{
		ID:      uuid.MustParse("01930000-0000-7000-8000-000000000002"),
		Kind:    "key",
		Subject: fp,
		Holder:  "user:alice",
		Shared:  true,
		Content: "过渡期管理钥匙",
	}
	outDedicated := Render(&Brief{Facts: []*ent.Fact{dedicated}}, nil)
	if strings.Contains(outDedicated, "共享钥匙") {
		t.Fatalf("非共享钥匙不应渲染共享标记: %s", outDedicated)
	}
	outShared := Render(&Brief{Facts: []*ent.Fact{shared}}, nil)
	if !strings.Contains(outShared, "（共享钥匙）") {
		t.Fatalf("共享钥匙应渲染共享标记: %s", outShared)
	}
}

func TestHostCoverageSQLExcludesSingleChange(t *testing.T) {
	got := HostCoverageSQL("f")
	want := "f.kind IN ('asset_role', 'change') AND f.subject NOT LIKE 'authorization:change:%' AND f.subject NOT LIKE 'permission:change:%'"
	if got != want {
		t.Fatalf("手写 SQL 与 HostCoverage 口径一致：\n%s\n%s", got, want)
	}
}

func TestCovers(t *testing.T) {
	cases := []struct {
		cidr   string
		target string
		want   bool
	}{
		{"10.66.1.0/24", "10.66.1.36", true},
		{"10.66.1.0/24", "10.66.2.1", false},
		{"10.66.1.0/24", "10.66.1.0/24", true},
		{"10.66.0.0/16", "10.66.1.0/24", true},
		{"10.66.0.0/16", "10.66.1.5/24", true},
		{"10.66.1.0/24", "10.66.0.0/16", false},
		{"10.66.1.0/24", "10.66.2.0/24", false},
		{"10.66.1.36", "10.66.1.36", true},
		{"10.66.1.36", "10.66.1.36/32", true},
		{"10.66.1.36", "10.66.1.0/24", false},
		{"fd00:1::/32", "fd00:1:2::/64", true},
		{"fd00:1:2::/64", "fd00:1::/32", false},
		{"10.66.0.0/16", "fd00:1::/64", false},
		{"10.66.0.0/16", "not-an-ip", false},
		// IPv4 映射写法就是那个 IPv4 地址或网段
		{"::ffff:203.0.113.10", "203.0.113.10", true},
		{"::ffff:203.0.113.0/120", "203.0.113.10", true},
		{"::ffff:203.0.113.0/120", "203.0.114.10", false},
		{"203.0.113.0/24", "::ffff:203.0.113.10", true},
		{"203.0.113.0/24", "::ffff:203.0.113.0/121", true},
		{"::ffff:0:0/95", "203.0.113.10", false},
		{"fe80::1%eth0", "fe80::1", false},
	}
	for _, tc := range cases {
		if got := Covers(tc.cidr, tc.target); got != tc.want {
			t.Errorf("Covers(%q, %q) = %v, want %v", tc.cidr, tc.target, got, tc.want)
		}
	}
}

// 意图来源与登录来源按规范地址比较：IPv4 映射、IPv6 大小写与压缩写法不同也是同一个地址
func TestCoveringCanonicalSource(t *testing.T) {
	host := uuid.New()
	start := time.Now()
	in := &ent.Intent{KeyFingerprint: "fp", SourceAddr: "::ffff:10.66.1.3", AssetIds: []uuid.UUID{host}, StartsAt: start, ExpiresAt: start.Add(time.Hour)}
	if !covering(in, Login{KeyFP: "fp", SrcIP: "10.66.1.3", AssetID: host, At: start.Add(time.Minute)}) {
		t.Fatal("IPv4 映射地址应与 IPv4 相同")
	}
	in.SourceAddr = "FD00:0:0::1"
	if !covering(in, Login{KeyFP: "fp", SrcIP: "fd00::1", AssetID: host, At: start.Add(time.Minute)}) {
		t.Fatal("IPv6 不同写法应相同")
	}
	if covering(in, Login{KeyFP: "fp", SrcIP: "fd00::2", AssetID: host, At: start.Add(time.Minute)}) {
		t.Fatal("不同地址不能覆盖")
	}
}

func TestClassifyIntentNovelty(t *testing.T) {
	h1, h2, h3 := uuid.New(), uuid.New(), uuid.New()
	names := map[uuid.UUID]string{h1: "web1", h2: "web2", h3: "db1"}
	baseReq := IntentRequest{KeyFingerprint: "SHA256:key1", SourceAddr: "10.0.0.1", Assets: []uuid.UUID{h1, h2}, Category: "deploy"}

	// 1. 近 30 天无历史 → 首次登记
	if ok, why := classifyIntentNovelty(nil, baseReq, names, false); !ok || !strings.Contains(why, "首次登记") {
		t.Fatalf("无历史应判首次登记：ok=%v why=%q", ok, why)
	}

	// 2. 跨多条历史合并覆盖全部主机且用途类别一致 → 熟悉不推
	hist := []*ent.Intent{
		{KeyFingerprint: "SHA256:key1", SourceAddr: "10.0.0.1", AssetIds: []uuid.UUID{h1}, Category: "deploy"},
		{KeyFingerprint: "SHA256:key1", SourceAddr: "::ffff:10.0.0.1", AssetIds: []uuid.UUID{h2}, Category: "deploy"},
	}
	if ok, why := classifyIntentNovelty(hist, baseReq, names, false); ok || why != "" {
		t.Fatalf("熟悉组合不应推：ok=%v why=%q", ok, why)
	}

	// 3. 熟悉但事后补登 → 推
	if ok, why := classifyIntentNovelty(hist, baseReq, names, true); !ok || why != "事后补登" {
		t.Fatalf("事后补登应推：ok=%v why=%q", ok, why)
	}

	// 4. 新用途类别 → 推，原因写「首次用于「xx」」
	reqNewCat := baseReq
	reqNewCat.Category = "troubleshoot"
	if ok, why := classifyIntentNovelty(hist, reqNewCat, names, false); !ok || why != "首次用于「排障」" {
		t.Fatalf("新用途类别应推：ok=%v why=%q", ok, why)
	}

	// 5. 新主机
	reqNewHost := baseReq
	reqNewHost.Assets = []uuid.UUID{h1, h3}
	if ok, why := classifyIntentNovelty(hist, reqNewHost, names, false); !ok || why != "首次出现主机 db1" {
		t.Fatalf("新主机应推并列出新主机：ok=%v why=%q", ok, why)
	}

	// 6. 新钥匙
	reqNewKey := baseReq
	reqNewKey.KeyFingerprint = "SHA256:key2"
	if ok, why := classifyIntentNovelty(hist, reqNewKey, names, false); !ok || why != "首次出现该钥匙" {
		t.Fatalf("新钥匙应推：ok=%v why=%q", ok, why)
	}

	// 7. 新来源
	reqNewSrc := baseReq
	reqNewSrc.SourceAddr = "10.0.0.2"
	if ok, why := classifyIntentNovelty(hist, reqNewSrc, names, false); !ok || why != "首次出现该来源地址" {
		t.Fatalf("新来源应推：ok=%v why=%q", ok, why)
	}

	// 8. 旧钥匙与旧来源首次组合
	histBoth := append(hist, &ent.Intent{KeyFingerprint: "SHA256:key2", SourceAddr: "10.0.0.2", AssetIds: []uuid.UUID{h1}, Category: "deploy"})
	reqCombo := IntentRequest{KeyFingerprint: "SHA256:key1", SourceAddr: "10.0.0.2", Assets: []uuid.UUID{h1}, Category: "deploy"}
	if ok, why := classifyIntentNovelty(histBoth, reqCombo, names, false); !ok || !strings.Contains(why, "组合") {
		t.Fatalf("新组合应推：ok=%v why=%q", ok, why)
	}
}

func TestFormatDisplayTime(t *testing.T) {
	shanghai, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	prev := DisplayLocation
	t.Cleanup(func() { DisplayLocation = prev })

	ts := time.Date(2026, 12, 24, 2, 30, 0, 0, time.UTC)
	DisplayLocation = shanghai
	if got := formatDisplayTime(ts); got != "12-24 10:30 (UTC+08:00)" {
		t.Fatalf("北京时间格式化错误：%q", got)
	}
	DisplayLocation = nil
	if got := formatDisplayTime(ts); got != "12-24 02:30 (UTC+00:00)" {
		t.Fatalf("nil 应兜底 UTC：%q", got)
	}
}
