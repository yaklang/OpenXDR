// Package intel 威胁情报碰撞：事件里的 IP / 域名 / 文件哈希撞上 IOC 库即产生告警。
//
// 与 suppress 同一套模式：内存索引 + 周期 reload，热路径不查库；
// 命中计数攒批回写，界面上看得见每条情报撞上了多少事件。
// 提取不枚举字段路径，而是按键名递归收集——agent / sensor / syslog
// 三路事件结构各异，键名约定（ip、hostname、sha256……）却是统一的。
package intel

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/glaslos/tlsh"
	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/intelallow"
	"openxdr/server/internal/facts"
	"openxdr/server/internal/sigma"
)

// Detections 规则命中与情报命中并成同一序列，三条接入路径共用抑制、去重与建告警逻辑。
func Detections(rules []*sigma.Rule, iocs []Hit) []Hit {
	hits := make([]Hit, 0, len(rules)+len(iocs))
	for _, r := range rules {
		hits = append(hits, Hit{RuleID: r.ID, Severity: r.Severity})
	}
	return append(hits, iocs...)
}

// Hit 一次规则、情报或外部检测命中，共用去重、抑制与关联链路。
// Detail 保留外部签名及版本等依据，不依赖本地规则目录。
type Hit struct {
	RuleID   string
	Severity int16
	Detail   string
}

type entry struct {
	id       uuid.UUID
	severity int16
	expires  *time.Time
}

// allowNet 情报白名单里的一个网段
type allowNet struct {
	prefix netip.Prefix
	entry
}

// fuzzyAllow 白名单里的 TLSH 模糊哈希：与事件 TLSH 距离在阈值内即放行
type fuzzyAllow struct {
	hash *tlsh.TLSH
	entry
}

// fuzzyEntry IOC 库里的 TLSH 模糊哈希，与事件 TLSH 比相似度
type fuzzyEntry struct {
	value string
	hash  *tlsh.TLSH
	entry
}

// DefaultFuzzyThreshold TLSH 距离阈值默认值（越小越相似）
const DefaultFuzzyThreshold = 30

type Store struct {
	db       *ent.Client
	reload   time.Duration
	mu       sync.RWMutex
	byKey    map[string]entry // kind + ":" + value
	counters map[uuid.UUID]*counter
	// 情报白名单：网段、域名（含子域）、精确哈希与 TLSH 模糊哈希；挡掉的命中单独计数，回写到白名单条目上
	allowNets     []allowNet
	allowDomains  map[string]entry
	allowHashes   map[string]entry
	allowFuzzy    []fuzzyAllow
	allowCounters map[uuid.UUID]*counter
	// 模糊哈希 IOC 与相似度阈值；FuzzyThreshold 为 nil 时用 DefaultFuzzyThreshold
	fuzzy          []fuzzyEntry
	FuzzyThreshold func() int
}

type counter struct {
	hits int
	last time.Time
}

func New(db *ent.Client, reload time.Duration) *Store {
	return &Store{
		db:            db,
		reload:        reload,
		byKey:         map[string]entry{},
		counters:      map[uuid.UUID]*counter{},
		allowDomains:  map[string]entry{},
		allowHashes:   map[string]entry{},
		allowCounters: map[uuid.UUID]*counter{},
	}
}

// Run 周期性重载情报库并回写命中计数。
func (s *Store) Run(ctx context.Context) {
	s.Reload(ctx)
	ticker := time.NewTicker(s.reload)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			// ctx 已取消，回写要用不带取消的副本，否则关停时丢计数
			s.flush(context.WithoutCancel(ctx))
			return
		case <-ticker.C:
			s.flush(ctx)
			s.Reload(ctx)
		}
	}
}

// Reload 从库里重建索引。导入或删除情报后立即生效不必等下个周期。
func (s *Store) Reload(ctx context.Context) {
	rows, err := s.db.Intel.Query().All(ctx)
	if err != nil {
		slog.Error("加载威胁情报失败", "err", err)
		return
	}
	allow, err := loadAllows(ctx, s.db)
	if err != nil {
		slog.Error("加载情报白名单失败", "err", err)
		return
	}
	index := make(map[string]entry, len(rows))
	var fuzzies []fuzzyEntry
	for _, r := range rows {
		key := string(r.Kind) + ":" + strings.ToLower(r.Value)
		index[key] = entry{
			id:       r.ID,
			severity: r.Severity,
			expires:  r.ExpiresAt,
		}
		if r.Kind == "fuzzy" {
			if h, err := tlsh.ParseStringToTlsh(strings.ToLower(r.Value)); err == nil {
				fuzzies = append(fuzzies, fuzzyEntry{value: r.Value, hash: h, entry: index[key]})
			} else {
				slog.Warn("忽略无法解析的模糊哈希情报", "id", r.ID, "err", err)
			}
		}
	}
	s.mu.Lock()
	s.byKey = index
	s.allowNets, s.allowDomains, s.allowHashes, s.allowFuzzy = allow.allowNets, allow.allowDomains, allow.allowHashes, allow.allowFuzzy
	s.fuzzy = fuzzies
	s.mu.Unlock()
}

// loadAllows 读情报白名单，返回只带白名单索引的 Store。
func loadAllows(ctx context.Context, db *ent.Client) (*Store, error) {
	rows, err := db.IntelAllow.Query().All(ctx)
	if err != nil {
		return nil, err
	}
	s := &Store{allowDomains: map[string]entry{}, allowHashes: map[string]entry{}}
	for _, a := range rows {
		e := entry{id: a.ID, expires: a.ExpiresAt}
		switch a.Kind {
		case intelallow.KindDomain:
			s.allowDomains[a.Value] = e
		case intelallow.KindHash:
			s.allowHashes[strings.ToLower(a.Value)] = e
		case intelallow.KindFuzzy:
			if h, err := tlsh.ParseStringToTlsh(a.Value); err == nil {
				s.allowFuzzy = append(s.allowFuzzy, fuzzyAllow{h, e})
			} else {
				slog.Warn("忽略无法解析的模糊哈希白名单", "id", a.ID, "err", err)
			}
		default:
			if p, err := facts.ParseCIDR(a.Value); err == nil {
				s.allowNets = append(s.allowNets, allowNet{p, e})
			}
		}
	}
	return s, nil
}

// Match 把事件体里的候选值与情报库碰撞。同一事件里重复出现的值只算一次命中。
func (s *Store) Match(raw map[string]any, now time.Time) []Hit {
	s.mu.RLock()
	empty := len(s.byKey) == 0 && len(s.fuzzy) == 0
	s.mu.RUnlock()
	if empty {
		return nil
	}

	c := collector{}
	c.walk("", raw)

	var hits []Hit
	// 放行与命中分开去重：同一事件里 a.evil.com 在白名单、b.evil.com 不在，evil.com 的情报仍要出告警
	seen, allowed := map[string]bool{}, map[string]bool{}
	// allow 非空表示这个值在白名单里：撞上情报也不出告警，记到白名单条目上
	try := func(kind, value string, allow uuid.UUID) {
		key := kind + ":" + value
		if seen[key] || (allow != uuid.Nil && allowed[key]) {
			return
		}
		s.mu.RLock()
		e, ok := s.byKey[key]
		s.mu.RUnlock()
		if !ok || e.expired(now) {
			return
		}
		if allow != uuid.Nil {
			allowed[key] = true
			s.bump(s.allowCounters, allow, now)
			return
		}
		seen[key] = true
		s.bump(s.counters, e.id, now)
		hits = append(hits, Hit{RuleID: "intel:" + key, Severity: e.severity})
	}

	for _, v := range c.ips {
		try("ip", v, s.allowedIP(v, now))
	}
	for _, v := range c.domains {
		allow := s.allowedDomain(v, now)
		// 情报常给根域，事件里是子域：evil.com 要能撞上 a.b.evil.com
		for d := range suffixes(v) {
			try("domain", d, allow)
		}
	}
	for _, v := range c.hashes {
		try("hash", v, s.allowedHash(v, now))
	}
	// 模糊哈希：同一事件同一 IOC 只报一次；白名单阈值内放行同样计数不出告警
	threshold := s.fuzzyThreshold()
	seenFuzzy, allowedFuzzy := map[uuid.UUID]bool{}, map[uuid.UUID]bool{}
	for _, v := range c.fuzzies {
		ev, err := tlsh.ParseStringToTlsh(v)
		if err != nil {
			continue
		}
		s.mu.RLock()
		var matched []fuzzyEntry
		for _, f := range s.fuzzy {
			if f.expired(now) {
				continue
			}
			if ev.Diff(f.hash) <= threshold {
				matched = append(matched, f)
			}
		}
		allow := uuid.Nil
		for _, f := range s.allowFuzzy {
			if !f.expired(now) && ev.Diff(f.hash) <= threshold {
				allow = f.id
				break
			}
		}
		s.mu.RUnlock()
		if len(matched) == 0 {
			continue
		}
		if allow != uuid.Nil {
			// 只有确实撞上未过期 fuzzy IOC 才计白名单命中，同一事件同一条目只计一次
			if !allowedFuzzy[allow] {
				allowedFuzzy[allow] = true
				s.bump(s.allowCounters, allow, now)
			}
			continue
		}
		for _, f := range matched {
			if seenFuzzy[f.id] {
				continue
			}
			seenFuzzy[f.id] = true
			s.bump(s.counters, f.id, now)
			hits = append(hits, Hit{RuleID: "intel:fuzzy:" + f.value, Severity: f.severity})
		}
	}
	return hits
}

func (s *Store) fuzzyThreshold() int {
	if s.FuzzyThreshold != nil {
		return s.FuzzyThreshold()
	}
	return DefaultFuzzyThreshold
}

// allowedHash 精确哈希是否在白名单里（未到期）
func (s *Store) allowedHash(v string, now time.Time) uuid.UUID {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if e, ok := s.allowHashes[strings.ToLower(v)]; ok && !e.expired(now) {
		return e.id
	}
	return uuid.Nil
}

func (e entry) expired(now time.Time) bool { return e.expires != nil && now.After(*e.expires) }

// suffixes 域名自身及各级父域：a.b.evil.com → a.b.evil.com、b.evil.com、evil.com、com
func suffixes(d string) func(func(string) bool) {
	return func(yield func(string) bool) {
		for d != "" {
			if !yield(d) {
				return
			}
			i := strings.IndexByte(d, '.')
			if i < 0 {
				return
			}
			d = d[i+1:]
		}
	}
}

// allowedIP 地址落在哪条未到期的白名单网段里；不在返回零值
func (s *Store) allowedIP(v string, now time.Time) uuid.UUID {
	addr, err := netip.ParseAddr(v)
	if err != nil {
		return uuid.Nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, n := range s.allowNets {
		if n.prefix.Contains(addr) && !n.expired(now) {
			return n.id
		}
	}
	return uuid.Nil
}

// allowedDomain 域名本身或某级父域在白名单里（未到期）；不在返回零值
func (s *Store) allowedDomain(v string, now time.Time) uuid.UUID {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for d := range suffixes(v) {
		if e, ok := s.allowDomains[d]; ok && !e.expired(now) {
			return e.id
		}
	}
	return uuid.Nil
}

func (s *Store) bump(m map[uuid.UUID]*counter, id uuid.UUID, now time.Time) {
	s.mu.Lock()
	c, ok := m[id]
	if !ok {
		c = &counter{}
		m[id] = c
	}
	c.hits++
	c.last = now
	s.mu.Unlock()
}

func (s *Store) flush(ctx context.Context) {
	s.mu.Lock()
	pending, allowed := s.counters, s.allowCounters
	s.counters, s.allowCounters = map[uuid.UUID]*counter{}, map[uuid.UUID]*counter{}
	s.mu.Unlock()

	for id, c := range pending {
		if err := s.db.Intel.UpdateOneID(id).
			AddMatchedCount(c.hits).
			SetLastMatchedAt(c.last).
			Exec(ctx); err != nil {
			slog.Warn("回写情报命中数失败", "intel", id, "err", err)
		}
	}
	// 白名单条目可能刚被删掉，找不到不算错
	for id, c := range allowed {
		err := s.db.IntelAllow.UpdateOneID(id).AddMatchedCount(c.hits).SetLastMatchedAt(c.last).Exec(ctx)
		if err != nil && !ent.IsNotFound(err) {
			slog.Warn("回写情报白名单命中数失败", "allow", id, "err", err)
		}
	}
}

// ParseAllow 规范化白名单取值：IP 与网段存成网段（单个地址 /32、/128），域名小写、去尾点和开头的 *.，
// 文件哈希统一小写，TLSH 模糊哈希统一 70 位小写不带 T1。
// 放得太宽等于关掉整类情报，拒绝：IPv4 网段短于 /8、IPv6 短于 /16、只有一级的域名。
func ParseAllow(raw string) (kind, value string, err error) {
	v := strings.TrimSpace(raw)
	// 先认精确哈希与 TLSH，再走 IP / 域名
	lower := strings.ToLower(v)
	if isHexString(lower) && (len(lower) == 32 || len(lower) == 40 || len(lower) == 64) {
		return "hash", lower, nil
	}
	if t, terr := NormalizeTLSH(v); terr == nil {
		return "fuzzy", t, nil
	}
	if p, perr := facts.ParseCIDR(v); perr == nil {
		least := 16
		if p.Addr().Is4() {
			least = 8
		}
		if p.Bits() < least {
			return "", "", errors.New("网段太宽：IPv4 至少 /8，IPv6 至少 /16")
		}
		return "ip", p.Masked().String(), nil
	}
	if a, aerr := netip.ParseAddr(v); aerr == nil {
		a = a.Unmap()
		return "ip", netip.PrefixFrom(a, a.BitLen()).String(), nil
	}
	d := strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(v), "."), "*.")
	if len(d) > 253 || !strings.Contains(d, ".") || strings.Trim(d, "abcdefghijklmnopqrstuvwxyz0123456789-.") != "" || strings.Contains(d, "..") || strings.HasPrefix(d, ".") {
		return "", "", errors.New("只接受 IP、网段（CIDR）、域名、文件哈希或 TLSH 模糊哈希")
	}
	return "domain", d, nil
}

// collector 递归收集事件体里可与情报碰撞的值，按键名分类。
type collector struct {
	ips     []string
	domains []string
	hashes  []string
	fuzzies []string
}

func (c *collector) walk(key string, v any) {
	switch val := v.(type) {
	case map[string]any:
		for k, child := range val {
			// http_request.url.hostname 是被访问的网站，取自访客写的 Host 头：拿它匹配，攻击者写个恶意域名就能造出情报告警
			if k == "unmapped" || key == "http_request" && k == "url" {
				continue
			}
			c.walk(k, child)
		}
	case []any:
		for _, child := range val {
			c.walk(key, child)
		}
	case string:
		if val == "" {
			return
		}
		switch key {
		case "ip":
			c.ips = append(c.ips, canonicalIP(val))
		case "hostname", "sni":
			c.domains = append(c.domains, strings.ToLower(strings.TrimSuffix(val, ".")))
		case "sha256", "sha1", "md5", "hashes", "hash", "ja3_hash", "ja3s_hash":
			c.hashes = append(c.hashes, strings.ToLower(val))
		case "tlsh":
			if t, err := NormalizeTLSH(val); err == nil {
				c.fuzzies = append(c.fuzzies, t)
			}
		}
	}
}

// canonicalIP 与入库同一口径（解映射、小写压缩形式）：::ffff:1.2.3.4、大写 IPv6 才撞得上；
// 解析不了的原样保留，库里不会有这种值，自然撞不上。
func canonicalIP(v string) string {
	addr, err := netip.ParseAddr(v)
	if err != nil {
		return v
	}
	return addr.Unmap().String()
}

// NormalizeTLSH 接受 70 位十六进制或带 T1 前缀的 TLSH，统一为 70 位小写、不带 T1。
func NormalizeTLSH(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if strings.HasPrefix(v, "t1") && len(v) == 72 {
		v = v[2:]
	}
	if len(v) != 70 || !isHexString(v) {
		return "", errors.New("TLSH 必须是 70 位十六进制")
	}
	return v, nil
}

func isHexString(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
