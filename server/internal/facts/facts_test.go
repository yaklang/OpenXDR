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
