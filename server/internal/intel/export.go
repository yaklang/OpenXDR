package intel

import (
	"cmp"
	"context"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"entgo.io/ent/dialect/sql"
	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/asset"
	"openxdr/server/ent/containment"
	entintel "openxdr/server/ent/intel"
	"openxdr/server/ent/predicate"
)

// SourceBlocked 导出里正在生效的封锁；不在 intels 里，来自 containments
const SourceBlocked = "blocked"

// MaxExport 一次导出的条数上限
const MaxExport = 100_000

// ErrTooMany 命中筛选条件的条目超过 MaxExport；截断会让对方以为没列出的都安全，所以整份不给
var ErrTooMany = errors.New("情报条目超过导出上限")

// blockKinds 目标是网络地址、按租约到期解除的处置
var blockKinds = []string{"block_network"}

// Indicator 导出给外部系统的一条情报。备注可能写着事件细节，不在其中；封锁没有级别
type Indicator struct {
	Type     string     `json:"type"`
	Value    string     `json:"value"`
	Source   string     `json:"source"`
	Severity *int16     `json:"severity"`
	Expires  *time.Time `json:"expires"`
}

// ExportQuery 导出范围。Groups 只限制 blocked，情报库本身是全局的
type ExportQuery struct {
	Kinds, Sources []string
	Groups         []uuid.UUID
}

// Export 列出未过期、不在白名单里的情报，顺序固定。直接查库而不用内存索引：多个节点要给出同一份内容。
// 库里的取值不全可信（手工添加的域名只做了小写），对方遇到一行坏数据会拒收整份，这里逐条校验，不合规的不导出。
func Export(ctx context.Context, db *ent.Client, q ExportQuery, now time.Time) ([]Indicator, error) {
	allow, err := loadAllows(ctx, db)
	if err != nil {
		return nil, err
	}
	kinds := make([]entintel.Kind, len(q.Kinds))
	for i, k := range q.Kinds {
		kinds[i] = entintel.Kind(k)
	}
	stored := slices.DeleteFunc(slices.Clone(q.Sources), func(s string) bool { return s == SourceBlocked })
	rows, err := db.Intel.Query().
		Where(entintel.KindIn(kinds...), entintel.SourceIn(stored...),
			entintel.Or(entintel.ExpiresAtIsNil(), entintel.ExpiresAtGT(now))).
		Select(entintel.FieldKind, entintel.FieldValue, entintel.FieldSource, entintel.FieldSeverity, entintel.FieldExpiresAt).
		Limit(MaxExport + 1).All(ctx)
	if err != nil {
		return nil, err
	}
	if len(rows) > MaxExport {
		return nil, ErrTooMany
	}
	out := make([]Indicator, 0, len(rows))
	for _, r := range rows {
		if typ, value, ok := allow.exportable(string(r.Kind), r.Value, now); ok {
			out = append(out, Indicator{typ, value, "openxdr:" + r.Source, &r.Severity, wholeSecond(r.ExpiresAt)})
		}
	}
	if slices.Contains(q.Sources, SourceBlocked) && slices.Contains(q.Kinds, "ip") {
		blocks, err := db.Containment.Query().
			Where(containment.KindIn(blockKinds...), containment.StateEQ(containment.StateActive),
				containment.ExpiresAtGT(now), onAssetsOf(q.Groups)).
			Select(containment.FieldTarget, containment.FieldExpiresAt).
			Limit(MaxExport + 1).All(ctx)
		if err != nil {
			return nil, err
		}
		if len(rows)+len(blocks) > MaxExport {
			return nil, ErrTooMany
		}
		// 同一地址常在几台主机上各封一次，只列一条，到期取最晚的
		latest := map[[2]string]*time.Time{}
		for _, b := range blocks {
			typ, value, ok := allow.exportable("ip", b.Target, now)
			if key := [2]string{typ, value}; ok && (latest[key] == nil || b.ExpiresAt.After(*latest[key])) {
				latest[key] = b.ExpiresAt
			}
		}
		for key, expires := range latest {
			out = append(out, Indicator{key[0], key[1], "openxdr:" + SourceBlocked, nil, wholeSecond(expires)})
		}
	}
	return inOrder(out), nil
}

// inOrder 排成固定顺序并去掉完全重复的。同一个值在库里可能有两种写法，规范化后比到最后一个字段才分得出先后。
func inOrder(list []Indicator) []Indicator {
	compare := func(a, b Indicator) int {
		return cmp.Or(strings.Compare(a.Type, b.Type), strings.Compare(a.Value, b.Value), strings.Compare(a.Source, b.Source),
			cmp.Compare(orZero(a.Severity), orZero(b.Severity)), orZero(a.Expires).Compare(orZero(b.Expires)))
	}
	slices.SortFunc(list, compare)
	return slices.CompactFunc(list, func(a, b Indicator) bool { return compare(a, b) == 0 })
}

func orZero[T any](p *T) T {
	if p == nil {
		return *new(T)
	}
	return *p
}

// onAssetsOf 处置落在这些组现有的资产上；资产移走后原来的组就看不到了，与控制台的处置列表同一口径
func onAssetsOf(groups []uuid.UUID) predicate.Containment {
	return func(s *sql.Selector) {
		ids := make([]any, len(groups))
		for i, g := range groups {
			ids[i] = g
		}
		t := sql.Table(asset.Table)
		s.Where(sql.In(s.C(containment.FieldAssetID), sql.Select(t.C(asset.FieldID)).From(t).Where(sql.In(t.C(asset.FieldGroupID), ids...))))
	}
}

func wholeSecond(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	s := t.UTC().Truncate(time.Second)
	return &s
}

// exportDomain 至少两级，顶级域不以数字开头（那是写坏的 IP）
var exportDomain = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])$`)

var digestTypes = map[int]string{32: "md5", 40: "sha1", 64: "sha256"}

// exportable 把库里的取值换成导出的类型与规范写法；取值不合规、不是公网地址或在白名单里的不导出。
func (s *Store) exportable(kind, value string, now time.Time) (string, string, bool) {
	switch kind {
	case "ip":
		p, err := parseNetwork(value)
		if err != nil || !publicNetwork(p) {
			return "", "", false
		}
		// 网段里只要有一部分在白名单就不给：导出格式没法把那部分挖掉
		for _, n := range s.allowNets {
			if n.prefix.Overlaps(p) && !n.expired(now) {
				return "", "", false
			}
		}
		if p.IsSingleIP() {
			return "ip", p.Addr().String(), true
		}
		return "cidr", p.String(), true
	case "domain":
		if len(value) > 253 || !exportDomain.MatchString(value) || s.allowedDomain(value, now) != uuid.Nil {
			return "", "", false
		}
		return "domain", value, true
	case "hash":
		typ := digestTypes[len(value)]
		if typ == "" || !isHexString(value) || s.allowedHash(value, now) != uuid.Nil {
			return "", "", false
		}
		return typ, value, true
	}
	return "", "", false
}

func parseNetwork(value string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(value); err == nil {
		a = a.Unmap()
		return a.Prefix(a.BitLen())
	}
	return parsePrefix(value)
}

// parsePrefix 解析网段。::ffff:a.b.c.0/120 就是那个 IPv4 网段，还原后才能与 IPv4 地址比较；
// 不足 96 位的映射写法对应不上任何 IPv4 网段，不收。
func parsePrefix(value string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(value)
	if err != nil {
		return p, err
	}
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return netip.Prefix{}, errors.New("IPv4 映射网段不足 96 位")
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked(), nil
}

var (
	globalV6    = netip.MustParsePrefix("2000::/3")
	nonPublicV4 = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("224.0.0.0/3"),
	}
)

// publicNetwork 整个网段都是公网地址
func publicNetwork(p netip.Prefix) bool {
	if p.Addr().Is6() {
		return p.Bits() >= globalV6.Bits() && globalV6.Contains(p.Addr())
	}
	return !slices.ContainsFunc(nonPublicV4, p.Overlaps)
}
