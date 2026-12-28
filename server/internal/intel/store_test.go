package intel

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/glaslos/tlsh"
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

// WAF 告警里的网站名取自访客写的 Host 头，不能碰情报；探针看到的外联主机名照常匹配
func TestMatchSkipsVisitedSite(t *testing.T) {
	s := storeWith(map[string]entry{"domain:evil.com": e(4, nil)})
	site := map[string]any{"evidences": []any{map[string]any{"http_request": map[string]any{"url": map[string]any{"hostname": "evil.com"}}}}}
	if hits := s.Match(site, time.Now()); len(hits) != 0 {
		t.Fatalf("网站名不该命中情报：%v", hits)
	}
	if hits := s.Match(map[string]any{"http_request": map[string]any{"hostname": "evil.com"}}, time.Now()); len(hits) != 1 {
		t.Fatalf("外联主机名应命中情报：%v", hits)
	}
}

const tlshBase = fuzzyBase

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
		{"::ffff:203.0.113.9/120", "ip", "203.0.113.0/24"},
		{"::ffff:203.0.113.8/128", "ip", "203.0.113.8/32"},
		{"2001:db8::1", "ip", "2001:db8::1/128"},
		{" *.CDN.Example.com. ", "domain", "cdn.example.com"},
	} {
		kind, value, err := ParseAllow(c.in)
		if err != nil || kind != c.kind || value != c.value {
			t.Errorf("ParseAllow(%q) = %s %s %v，期望 %s %s", c.in, kind, value, err, c.kind, c.value)
		}
	}
	for _, bad := range []string{"", "com", "0.0.0.0/0", "1.0.0.0/7", "::/15", "::ffff:0.0.0.0/96", "::ffff:1.0.0.0/103", "::ffff:1.2.3.4/95", "a..b.com", ".example.com", "evil.com/path", "exa mple.com"} {
		if _, _, err := ParseAllow(bad); err == nil {
			t.Errorf("ParseAllow(%q) 应拒绝", bad)
		}
	}
}

const (
	fuzzyBase  = "85612457711447441447344c33ccdc7fdfdcc73011110011107051034404110dcccdc0"
	fuzzyNear  = "4a611257712447441447384c33ccdc7fdfdcc73011110011107051034414110dcccdc0" // 与 fuzzyBase 差 17
	fuzzyNear2 = "22612457711447d41447344c73ccdc7fdfdcc77011110011107051034444110dccddc0" // 差 8
	fuzzyFar   = "64e0000cb033cc08c000003000abc0c832333c0cc23083330c000cff80000c2030000c" // 差 452
)

func fuzzyStore(keys map[string]entry, fuzzy map[string]entry, threshold int) *Store {
	s := storeWith(keys)
	s.allowHashes = map[string]entry{}
	for v, en := range fuzzy {
		h, _ := tlsh.ParseStringToTlsh(v)
		s.fuzzy = append(s.fuzzy, fuzzyEntry{value: v, hash: h, entry: en})
	}
	s.FuzzyThreshold = func() int { return threshold }
	return s
}

func TestMatchFuzzy(t *testing.T) {
	ioc := e(4, nil)
	s := fuzzyStore(map[string]entry{}, map[string]entry{fuzzyBase: ioc}, 30)
	hits := s.Match(map[string]any{"file": map[string]any{"tlsh": "T1" + strings.ToUpper(fuzzyNear)}}, time.Now())
	if len(hits) != 1 || hits[0].RuleID != "intel:fuzzy:"+fuzzyBase || hits[0].Severity != 4 {
		t.Fatalf("相似 TLSH 应命中（带 T1 前缀大写也要归一）: %v", hits)
	}
	if s.counters[ioc.id] == nil || s.counters[ioc.id].hits != 1 {
		t.Fatal("模糊命中应计数")
	}
	// 同一事件同一 IOC 只报一次（文件与进程各带一次）
	hits = s.Match(map[string]any{
		"file":    map[string]any{"tlsh": fuzzyNear},
		"process": map[string]any{"file": map[string]any{"tlsh": fuzzyNear2}},
	}, time.Now())
	if len(hits) != 1 {
		t.Fatalf("同一事件同一 IOC 应只报一次: %v", hits)
	}
	// 阈值边界：差 17，阈值 16 不命中，17 命中
	if hits := fuzzyStore(map[string]entry{}, map[string]entry{fuzzyBase: e(4, nil)}, 16).
		Match(map[string]any{"file": map[string]any{"tlsh": fuzzyNear}}, time.Now()); len(hits) != 0 {
		t.Fatalf("超过阈值不应命中: %v", hits)
	}
	if hits := fuzzyStore(map[string]entry{}, map[string]entry{fuzzyBase: e(4, nil)}, 17).
		Match(map[string]any{"file": map[string]any{"tlsh": fuzzyNear}}, time.Now()); len(hits) != 1 {
		t.Fatalf("阈值边界应命中: %v", hits)
	}
	// 不相似不命中
	if hits := fuzzyStore(map[string]entry{}, map[string]entry{fuzzyBase: e(4, nil)}, 30).
		Match(map[string]any{"file": map[string]any{"tlsh": fuzzyFar}}, time.Now()); len(hits) != 0 {
		t.Fatalf("不相似不应命中: %v", hits)
	}
	// 过期不命中
	past := time.Now().Add(-time.Hour)
	if hits := fuzzyStore(map[string]entry{}, map[string]entry{fuzzyBase: e(4, &past)}, 30).
		Match(map[string]any{"file": map[string]any{"tlsh": fuzzyNear}}, time.Now()); len(hits) != 0 {
		t.Fatalf("过期 fuzzy IOC 不应命中: %v", hits)
	}
	// 白名单放行：不出告警但计白名单命中
	allow := e(0, nil)
	s = fuzzyStore(map[string]entry{}, map[string]entry{fuzzyBase: e(4, nil)}, 30)
	h, _ := tlsh.ParseStringToTlsh(fuzzyNear2)
	s.allowFuzzy = []fuzzyAllow{{hash: h, entry: allow}}
	if hits := s.Match(map[string]any{"file": map[string]any{"tlsh": fuzzyNear}}, time.Now()); len(hits) != 0 {
		t.Fatalf("白名单内 fuzzy 应放行: %v", hits)
	}
	if s.allowCounters[allow.id] == nil || s.allowCounters[allow.id].hits != 1 {
		t.Fatal("放行的 fuzzy 应计白名单命中")
	}
	// 文件与进程两处都放行，同一事件只计一次
	s.Match(map[string]any{
		"file":    map[string]any{"tlsh": fuzzyNear},
		"process": map[string]any{"file": map[string]any{"tlsh": fuzzyNear2}},
	}, time.Now())
	if got := s.allowCounters[allow.id].hits; got != 2 {
		t.Fatalf("同一事件白名单命中只应计一次，累计 %d", got)
	}
	// 白名单到期不再放行
	allow.expires = &past
	s.allowFuzzy[0].entry = allow
	if hits := s.Match(map[string]any{"file": map[string]any{"tlsh": fuzzyNear}}, time.Now()); len(hits) != 1 {
		t.Fatalf("过期白名单不应放行: %v", hits)
	}
	// 白名单里有但没撞上 IOC 的值不计数
	before := s.allowCounters[allow.id].hits
	s.Match(map[string]any{"file": map[string]any{"tlsh": fuzzyFar}}, time.Now())
	if s.allowCounters[allow.id].hits != before {
		t.Fatal("没撞上 IOC 的不应计入白名单命中")
	}
}

func TestMatchHashAllowlist(t *testing.T) {
	s := storeWith(map[string]entry{"hash:" + sha256of: e(5, nil)})
	allow := e(0, nil)
	s.allowHashes = map[string]entry{sha256of: allow}
	if hits := s.Match(map[string]any{"file": map[string]any{"sha256": sha256of}}, time.Now()); len(hits) != 0 {
		t.Fatalf("精确哈希白名单应放行: %v", hits)
	}
	if s.allowCounters[allow.id] == nil || s.allowCounters[allow.id].hits != 1 {
		t.Fatal("放行的哈希应计白名单命中")
	}
}

func TestParseAllowHashAndFuzzy(t *testing.T) {
	for _, c := range []struct{ in, kind, value string }{
		{strings.Repeat("A", 32), "hash", strings.Repeat("a", 32)},
		{strings.Repeat("B", 40), "hash", strings.Repeat("b", 40)},
		{strings.Repeat("C", 64), "hash", strings.Repeat("c", 64)},
		{tlshBase, "fuzzy", tlshBase},
		{"T1" + strings.ToUpper(tlshBase), "fuzzy", tlshBase},
	} {
		kind, value, err := ParseAllow(c.in)
		if err != nil || kind != c.kind || value != c.value {
			t.Errorf("ParseAllow(%q) = %s %s %v，期望 %s %s", c.in, kind, value, err, c.kind, c.value)
		}
	}
	if _, _, err := ParseAllow(strings.Repeat("z", 64)); err == nil || !strings.Contains(err.Error(), "文件哈希") {
		t.Errorf("错误文案应包含新类型: %v", err)
	}
}
