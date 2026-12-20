package intel

import (
	"net/netip"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/sigma"
)

func storeWith(keys map[string]entry) *Store {
	return &Store{byKey: keys, counters: map[uuid.UUID]*counter{}, allowDomains: map[string]entry{}, allowCounters: map[uuid.UUID]*counter{}}
}

func e(sev int16, expires *time.Time) entry {
	return entry{id: uuid.Must(uuid.NewV7()), severity: sev, expires: expires}
}

func TestMatchIPAndDomainAndHash(t *testing.T) {
	s := storeWith(map[string]entry{
		"ip:6.6.6.6":       e(5, nil),
		"domain:evil.com":  e(4, nil),
		"hash:" + sha256of: e(5, nil),
	})
	raw := map[string]any{
		"dst_endpoint": map[string]any{"ip": "6.6.6.6", "port": 443},
		"query":        map[string]any{"hostname": "C2.Evil.com."},
		"file":         map[string]any{"sha256": sha256of},
	}
	hits := s.Match(raw, time.Now())
	if len(hits) != 3 {
		t.Fatalf("期望 3 次命中，得到 %d：%v", len(hits), hits)
	}
	want := map[string]bool{
		"intel:ip:6.6.6.6":       true,
		"intel:domain:evil.com":  true, // 子域命中根域情报，大小写与尾点已归一
		"intel:hash:" + sha256of: true,
	}
	for _, h := range hits {
		if !want[h.RuleID] {
			t.Errorf("意外命中 %s", h.RuleID)
		}
	}
}

const sha256of = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func TestMatchJA3(t *testing.T) {
	const ja3 = "e7d705a3286e19ea42f587b344ee6865"
	s := storeWith(map[string]entry{"hash:" + ja3: e(4, nil)})
	raw := map[string]any{"tls": map[string]any{"ja3_hash": ja3, "sni": "ok.example.com"}}
	hits := s.Match(raw, time.Now())
	if len(hits) != 1 || hits[0].RuleID != "intel:hash:"+ja3 {
		t.Fatalf("JA3 指纹应作为 hash 情报命中：%v", hits)
	}
}

func TestMatchJA3S(t *testing.T) {
	const ja3s = "a4e5f0e0b0a4e5f0e0b0a4e5f0e0b0a4"
	s := storeWith(map[string]entry{"hash:" + ja3s: e(4, nil)})
	raw := map[string]any{"tls": map[string]any{"ja3s_hash": ja3s}}
	hits := s.Match(raw, time.Now())
	if len(hits) != 1 || hits[0].RuleID != "intel:hash:"+ja3s {
		t.Fatalf("JA3S 服务端指纹应作为 hash 情报命中：%v", hits)
	}
}

func TestMatchDNSAnswerIP(t *testing.T) {
	// sensor 的 DNS 应答写成 "answers":[{"ip":...}]，靠键名 ip 撞上情报
	s := storeWith(map[string]entry{"ip:93.184.216.34": e(5, nil)})
	raw := map[string]any{
		"query":   map[string]any{"hostname": "cdn.example.com", "rcode_id": 0},
		"answers": []any{map[string]any{"ip": "93.184.216.34"}},
	}
	hits := s.Match(raw, time.Now())
	if len(hits) != 1 || hits[0].RuleID != "intel:ip:93.184.216.34" {
		t.Fatalf("DNS 应答 IP 应命中 IP 情报：%v", hits)
	}
}

func TestMatchExpiredAndMiss(t *testing.T) {
	past := time.Now().Add(-time.Hour)
	s := storeWith(map[string]entry{
		"ip:6.6.6.6": e(5, &past),
	})
	raw := map[string]any{
		"src_endpoint": map[string]any{"ip": "10.0.0.1"},
		"dst_endpoint": map[string]any{"ip": "6.6.6.6"},
	}
	if hits := s.Match(raw, time.Now()); len(hits) != 0 {
		t.Fatalf("过期情报不该命中：%v", hits)
	}
}

func TestMatchDedupWithinEvent(t *testing.T) {
	s := storeWith(map[string]entry{"ip:6.6.6.6": e(5, nil)})
	raw := map[string]any{
		"src_endpoint": map[string]any{"ip": "6.6.6.6"},
		"dst_endpoint": map[string]any{"ip": "6.6.6.6"},
	}
	if hits := s.Match(raw, time.Now()); len(hits) != 1 {
		t.Fatalf("同一事件里重复出现的值只算一次：%v", hits)
	}
}

func TestMatchEmptyIndexSkipsWalk(t *testing.T) {
	s := storeWith(map[string]entry{})
	if hits := s.Match(map[string]any{"dst_endpoint": map[string]any{"ip": "6.6.6.6"}}, time.Now()); hits != nil {
		t.Fatalf("空情报库不该有命中：%v", hits)
	}
}

func TestDetectionsMerge(t *testing.T) {
	rules := []*sigma.Rule{{ID: "r1", Severity: 3}}
	iocs := []Hit{{RuleID: "intel:ip:6.6.6.6", Severity: 5}}
	got := Detections(rules, iocs)
	if len(got) != 2 || got[0].RuleID != "r1" || got[1].RuleID != "intel:ip:6.6.6.6" {
		t.Fatalf("合并结果不对：%v", got)
	}
}

func TestMatchIPCanonical(t *testing.T) {
	// 入库侧解映射、小写；事件侧要同一口径
	s := storeWith(map[string]entry{
		"ip:6.6.6.6":        e(5, nil),
		"ip:2001:db8::abcd": e(5, nil),
	})
	for _, ip := range []string{"::ffff:6.6.6.6", "2001:DB8:0:0::ABCD"} {
		hits := s.Match(map[string]any{"dst_endpoint": map[string]any{"ip": ip}}, time.Now())
		if len(hits) != 1 {
			t.Errorf("%s 应规范化后命中：%v", ip, hits)
		}
	}
}

// 白名单挡掉的命中不出告警、记在白名单条目上；没被挡的照常命中
func TestMatchAllowlist(t *testing.T) {
	s := storeWith(map[string]entry{
		"ip:6.6.6.6":      e(5, nil),
		"ip:7.7.7.7":      e(5, nil),
		"domain:evil.com": e(4, nil),
	})
	past := time.Now().Add(-time.Hour)
	cdn, expired, partner := e(0, nil), e(0, &past), e(0, nil)
	s.allowNets = []allowNet{
		{netip.MustParsePrefix("6.6.6.0/24"), cdn},
		{netip.MustParsePrefix("7.7.7.7/32"), expired},
	}
	s.allowDomains["partner.evil.com"] = partner

	raw := map[string]any{
		"dst_endpoint": map[string]any{"ip": "6.6.6.6"},
		"src_endpoint": map[string]any{"ip": "7.7.7.7"},
		"query":        map[string]any{"hostname": "api.partner.evil.com"},
	}
	hits := s.Match(raw, time.Now())
	if len(hits) != 1 || hits[0].RuleID != "intel:ip:7.7.7.7" {
		t.Fatalf("网段内地址与白名单子域应被放行、到期白名单不再放行，得到 %v", hits)
	}
	if s.allowCounters[cdn.id] == nil || s.allowCounters[partner.id] == nil || s.allowCounters[expired.id] != nil {
		t.Fatalf("挡掉的命中应记到对应白名单条目上：%v", s.allowCounters)
	}

	// 同一事件里一个子域被放行、另一个没有，根域情报仍要出告警
	raw = map[string]any{
		"query": map[string]any{"hostname": "api.partner.evil.com"},
		"tls":   map[string]any{"sni": "c2.evil.com"},
	}
	if hits := s.Match(raw, time.Now()); len(hits) != 1 || hits[0].RuleID != "intel:domain:evil.com" {
		t.Fatalf("未放行的子域应照常命中根域情报，得到 %v", hits)
	}

	// 白名单里有、情报里没有的值不计数：只记真正挡掉的
	before := s.allowCounters[cdn.id].hits
	s.Match(map[string]any{"ip": "6.6.6.9"}, time.Now())
	if s.allowCounters[cdn.id].hits != before {
		t.Fatal("没撞上情报的不应计入白名单命中")
	}
}

func TestParseAllow(t *testing.T) {
	for _, c := range []struct{ in, kind, value string }{
		{"1.2.3.4", "ip", "1.2.3.4/32"},
		{"::ffff:1.2.3.4", "ip", "1.2.3.4/32"},
		{"10.1.2.3/16", "ip", "10.1.0.0/16"},
		{"2001:db8::1", "ip", "2001:db8::1/128"},
		{" *.CDN.Example.com. ", "domain", "cdn.example.com"},
	} {
		kind, value, err := ParseAllow(c.in)
		if err != nil || kind != c.kind || value != c.value {
			t.Errorf("ParseAllow(%q) = %s %s %v，期望 %s %s", c.in, kind, value, err, c.kind, c.value)
		}
	}
	for _, bad := range []string{"", "com", "0.0.0.0/0", "1.0.0.0/7", "::/15", "a..b.com", ".example.com", "evil.com/path", "exa mple.com"} {
		if _, _, err := ParseAllow(bad); err == nil {
			t.Errorf("ParseAllow(%q) 应拒绝", bad)
		}
	}
}
