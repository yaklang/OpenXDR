package intel

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// 对方遇到一行坏数据会拒收整份：库里什么都可能有，只放行能确定合规的取值。
func TestExportable(t *testing.T) {
	now := time.Now()
	past := now.Add(-time.Hour)
	on, off := entry{id: uuid.New()}, entry{id: uuid.New(), expires: &past}
	s := &Store{
		allowNets: []allowNet{{netip.MustParsePrefix("203.0.113.8/32"), on}, {netip.MustParsePrefix("198.51.100.0/24"), off}},
		allowDomains: map[string]entry{
			"good.test": on, "old.test": off,
		},
		allowHashes: map[string]entry{strings.Repeat("a", 64): on},
	}
	for _, tc := range []struct{ kind, value, typ, want string }{
		{"ip", "8.8.8.8", "ip", "8.8.8.8"},
		{"ip", "::ffff:8.8.8.8", "ip", "8.8.8.8"},
		{"ip", "2001:DB8::1", "ip", "2001:db8::1"},
		{"ip", "8.8.8.8/32", "ip", "8.8.8.8"},
		{"ip", "8.8.8.77/24", "cidr", "8.8.8.0/24"},
		{"ip", "2001:db8:1::5/48", "cidr", "2001:db8:1::/48"},
		{"ip", "198.51.100.7", "ip", "198.51.100.7"}, // 白名单已到期
		{"ip", "203.0.113.8", "", ""},
		{"ip", "203.0.113.0/24", "", ""}, // 网段里有一个地址在白名单
		{"ip", "10.0.0.1", "", ""},
		{"ip", "100.64.0.1", "", ""},
		{"ip", "169.254.1.1", "", ""},
		{"ip", "240.0.0.1", "", ""},
		{"ip", "0.0.0.0/0", "", ""},
		{"ip", "172.0.0.0/8", "", ""}, // 含私网
		{"ip", "::1", "", ""},
		{"ip", "fd00::1", "", ""},
		{"ip", "fe80::1%eth0", "", ""},
		{"ip", "::/0", "", ""},
		{"ip", "c2.test", "", ""}, // 封锁目标可以是域名
		{"ip", "", "", ""},
		{"domain", "c2.evil.test", "domain", "c2.evil.test"},
		{"domain", "_dmarc.evil.test", "domain", "_dmarc.evil.test"},
		{"domain", "xn--fiq228c.xn--fiqs8s", "domain", "xn--fiq228c.xn--fiqs8s"},
		{"domain", "a.old.test", "domain", "a.old.test"},
		{"domain", "good.test", "", ""},
		{"domain", "a.good.test", "", ""},
		{"domain", "com", "", ""},
		{"domain", "*.evil.test", "", ""},
		{"domain", "http://evil.test/x", "", ""},
		{"domain", "1.2.3.0/24", "", ""},
		{"domain", "1.2.3.4", "", ""},
		{"domain", "=cmd.test", "", ""},
		{"domain", "-cmd.test", "", ""},
		{"domain", "evil.test\nip,8.8.8.8", "", ""},
		{"domain", "evil.test\n", "", ""},
		{"domain", "evil..test", "", ""},
		{"domain", strings.Repeat("a.", 130) + "test", "", ""},
		{"hash", strings.Repeat("b", 32), "md5", strings.Repeat("b", 32)},
		{"hash", strings.Repeat("b", 40), "sha1", strings.Repeat("b", 40)},
		{"hash", strings.Repeat("b", 64), "sha256", strings.Repeat("b", 64)},
		{"hash", strings.Repeat("a", 64), "", ""},
		{"hash", strings.Repeat("z", 64), "", ""},
		{"hash", "abc", "", ""},
		{"fuzzy", strings.Repeat("b", 70), "", ""},
	} {
		typ, value, ok := s.exportable(tc.kind, tc.value, now)
		if typ != tc.typ || value != tc.want || ok != (tc.typ != "") {
			t.Errorf("%s %q: 得到 %q %q %v", tc.kind, tc.value, typ, value, ok)
		}
	}
}
