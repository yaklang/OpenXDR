package intel

import (
	"bufio"
	"cmp"
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/setting"
	"openxdr/server/internal/cluster"
	"openxdr/server/internal/hostimport"
)

// 情报订阅：内置几个免费、无需密钥的公开源，加上管理员自定义的订阅地址，在控制台开关，集群单活定时拉取。
// 需要账号或密钥的源（如 abuse.ch ThreatFox、URLhaus）不内置，由管理员按自定义订阅自行接入。
//
// 订阅条目以 source=feed:<id> 落库，每次同步刷新有效期：源里撤下的条目到期自然失效，
// 拉取暂时失败也不会马上丢情报；关掉的源立即清掉。手工录入的同值情报优先，订阅不覆盖。
// 外部数据不可信：内网与保留地址剔除，域名、哈希逐条校验，下载大小与条目数都有上限。

// Feed 一个情报源：内置源，或由管理员自定义（custom 非空）。
type Feed struct {
	ID       string
	Name     string
	URL      string
	Severity int16
	// Optional 可选源：从没保存过开关时不开启，管理员在控制台打开后才拉取。
	Optional bool
	// Attribution 许可要求署名的源，在控制台源旁边显示的说明页。
	Attribution string
	parse       func(io.Reader) ([]Entry, error)
	custom      *customFeed
}

// Custom 自定义源的展示信息；内置源返回 nil。
func (f Feed) Custom() *CustomFeedView {
	if f.custom == nil {
		return nil
	}
	return &CustomFeedView{Format: f.custom.Format, HeaderName: f.custom.HeaderName}
}

// CustomFeedView 自定义源可公开的配置：地址与认证头的值加密保存，从不回显。
type CustomFeedView struct {
	Format     string `json:"format"`
	HeaderName string `json:"headerName,omitempty"`
}

// Entry 源里解析出的一条 IOC。
type Entry struct {
	Kind, Value, Note string
}

// Catalog 内置情报源。只收能直接撞上本平台事件字段的 IOC：IP、域名、文件哈希。
var Catalog = []Feed{
	{ID: "feodo", Name: "abuse.ch Feodo Tracker：僵尸网络 C2 服务器 IP",
		URL: "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", Severity: 5, parse: parseList},
	{ID: "et-compromised", Name: "Emerging Threats：已知失陷主机 IP",
		URL: "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", Severity: 3, parse: parseList},
	// 以 SSH 等口令猜解为主：开放公网端口的主机会持续命中互联网背景噪声，所以默认关闭。
	{ID: "netapi", Name: "NetAPI：近 48 小时攻击蜜罐传感器的 IP",
		URL: "https://netapi.com/api2/netapi-compromised-ips.txt", Severity: 3, Optional: true,
		Attribution: "https://netapi.com/compromised-ips/", parse: parseList},
}

const (
	feedSettingsKey = "intel_feeds"
	feedStatusKey   = "intel_feed_status"
	customFeedsKey  = "intel_custom_feeds"
	feedConfigLock  = "intel-feeds-config"
	// 单个源的下载与条目上限：超限拒绝本次更新，保留原有情报。
	maxFeedBytes   = 50 << 20
	maxFeedEntries = 100_000
)

var errFeedEntryLimit = errors.New("情报源超过 10 万条上限")

// FeedSettings 控制台保存的开关。从没保存过时开启除可选源外的全部内置源——没有情报等于没开碰撞。
type FeedSettings struct {
	Enabled []string `json:"enabled"`
}

// FeedStatus 每个源最近一次同步的结果。
type FeedStatus struct {
	SyncedAt    *time.Time `json:"syncedAt"`
	AttemptedAt *time.Time `json:"attemptedAt"`
	Count       int        `json:"count"`
	Error       string     `json:"error,omitempty"`
}

type Feeds struct {
	DB     *sql.DB
	Client *ent.Client
	// HTTP 拉内置源；自定义源走 Outbound（出站放行清单校验），地址与认证头用 Vault 解密
	HTTP     *http.Client
	Vault    *hostimport.Vault
	Outbound func(context.Context) (*http.Transport, error)
	// 同步周期；条目有效期取它的 8 倍，连续几次拉不到也不会断情报
	Interval time.Duration
}

func (f *Feeds) ttl() time.Duration { return 8 * f.Interval }

// Run 集群单活：启动即同步一次，之后按周期同步。
func (f *Feeds) Run(ctx context.Context) {
	ticker := time.NewTicker(f.Interval)
	defer ticker.Stop()
	for {
		if err := f.Sync(ctx); err != nil {
			slog.Error("情报订阅同步失败", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Config 全部情报源（内置在前）与开关。开关里已不存在的源——停止内置的源、删掉的自定义源——视为关闭。
func (f *Feeds) Config(ctx context.Context) ([]Feed, FeedSettings, error) {
	custom, err := f.customFeeds(ctx)
	if err != nil {
		return nil, FeedSettings{}, err
	}
	feeds := slices.Clone(Catalog)
	for _, c := range custom {
		feeds = append(feeds, c.feed())
	}
	var s FeedSettings
	err = f.getSetting(ctx, feedSettingsKey, &s)
	switch {
	case ent.IsNotFound(err):
		s = defaultSettings()
	case err != nil:
		return nil, s, err
	case s.Enabled == nil:
		return nil, s, errors.New("情报订阅配置缺少 enabled 数组")
	}
	s.Enabled = slices.DeleteFunc(s.Enabled, func(id string) bool { return !hasFeed(feeds, id) })
	return feeds, s, nil
}

func hasFeed(feeds []Feed, id string) bool {
	return slices.ContainsFunc(feeds, func(feed Feed) bool { return feed.ID == id })
}

// defaultSettings 从没保存过开关时的配置：可选源不在其中。
func defaultSettings() FeedSettings {
	s := FeedSettings{Enabled: []string{}}
	for _, feed := range Catalog {
		if !feed.Optional {
			s.Enabled = append(s.Enabled, feed.ID)
		}
	}
	return s
}

// SaveSettings 保存开关，只认现有源的 ID。
func (f *Feeds) SaveSettings(ctx context.Context, s FeedSettings) error {
	if s.Enabled == nil {
		return errors.New("情报订阅配置缺少 enabled 数组")
	}
	return cluster.WithLock(ctx, f.DB, feedConfigLock, func() error {
		feeds, _, err := f.Config(ctx)
		if err != nil {
			return err
		}
		for _, id := range s.Enabled {
			if !hasFeed(feeds, id) {
				return fmt.Errorf("未知情报源：%s", id)
			}
		}
		return f.putSetting(ctx, feedSettingsKey, s)
	})
}

func (f *Feeds) Status(ctx context.Context) (map[string]FeedStatus, error) {
	status := map[string]FeedStatus{}
	if err := f.getSetting(ctx, feedStatusKey, &status); err != nil && !ent.IsNotFound(err) {
		return nil, err
	}
	// 旧版本把失败时间也写入 syncedAt；无法还原成功时间时明确留空。
	for id, st := range status {
		if st.AttemptedAt == nil {
			st.AttemptedAt = st.SyncedAt
			if st.Error != "" {
				st.SyncedAt = nil
			}
			status[id] = st
		}
	}
	return status, nil
}

// Sync 拉取开启的源并落库，清掉关闭的源与过期条目。集群内串行，控制台「立即同步」与定时任务不会撞车。
func (f *Feeds) Sync(ctx context.Context) error {
	return cluster.WithLock(ctx, f.DB, "intel-feeds-sync", func() error {
		feeds, settings, err := f.Config(ctx)
		if err != nil {
			return err
		}
		enabled := settings.Enabled
		status, err := f.Status(ctx)
		if err != nil {
			return err
		}
		// 关掉、停止内置或已删除的源，条目立即清掉
		sources := make([]string, len(enabled))
		for i, id := range enabled {
			sources[i] = "feed:" + id
		}
		if err := f.purge(ctx, `NOT (source = ANY($1))`, sources); err != nil {
			return err
		}
		maps.DeleteFunc(status, func(id string, _ FeedStatus) bool { return !slices.Contains(enabled, id) })
		for _, feed := range feeds {
			if !slices.Contains(enabled, feed.ID) {
				continue
			}
			now := time.Now()
			st := status[feed.ID]
			st.AttemptedAt = &now
			entries, err := f.fetch(ctx, feed)
			if err == nil {
				err = f.store(ctx, feed, entries, now.Add(f.ttl()))
			}
			if err != nil {
				// 失败保留上次的条目数，旧条目在有效期内照常生效
				st.Error = err.Error()
				slog.Warn("情报源同步失败", "feed", feed.ID, "err", err)
			} else {
				st.Count, st.Error, st.SyncedAt = len(entries), "", &now
				slog.Info("情报源已同步", "feed", feed.ID, "count", len(entries))
			}
			status[feed.ID] = st
		}
		if err := f.purge(ctx, `expires_at < now()`); err != nil {
			return err
		}
		return f.putSetting(ctx, feedStatusKey, status)
	})
}

// purge 删除符合条件的订阅条目。先按类型、值的顺序锁住再删，与 store 和事件确认、撤销同一加锁顺序，否则会互相死锁。
func (f *Feeds) purge(ctx context.Context, where string, args ...any) error {
	_, err := f.DB.ExecContext(ctx, `
WITH doomed AS (
	SELECT id FROM intels WHERE source LIKE 'feed:%' AND `+where+` ORDER BY kind, value FOR UPDATE
)
DELETE FROM intels USING doomed WHERE intels.id = doomed.id`, args...)
	return err
}

func (f *Feeds) fetch(ctx context.Context, feed Feed) ([]Entry, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	address, header, client := feed.URL, "", f.HTTP
	if client == nil {
		client = http.DefaultClient
	}
	if feed.custom != nil {
		var err error
		if address, header, client, err = f.customRequest(ctx, feed.custom); err != nil {
			return nil, err
		}
		defer client.CloseIdleConnections()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, errors.New("情报源请求地址无效")
	}
	req.Header.Set("User-Agent", "OpenXDR-intel-feeds")
	if header != "" {
		req.Header.Set(feed.custom.HeaderName, header)
	}
	resp, err := client.Do(req)
	if err != nil {
		// url.Error 包含请求地址，自定义源的地址里可能带密钥，不能直接写日志或回显。
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("情报源连接失败，请检查网络或代理配置")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("情报源返回 %d", resp.StatusCode)
	}
	limited := &io.LimitedReader{R: resp.Body, N: maxFeedBytes + 1}
	entries, err := feed.parse(limited)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, errFeedEntryLimit) {
			return nil, errFeedEntryLimit
		}
		return nil, errors.New("情报源解析失败：数据不完整或格式错误")
	}
	if limited.N == 0 {
		return nil, errors.New("情报源超过 50 MiB 下载上限")
	}
	if len(entries) == 0 {
		// 空源多半是格式变了或被限流，不能当成"情报全部撤销"
		return nil, errors.New("情报源没有解析出任何条目")
	}
	if len(entries) > maxFeedEntries {
		return nil, errFeedEntryLimit
	}
	return entries, nil
}

// store 一条 SQL 批量写入：已有的订阅条目刷新有效期，手工情报不碰。同一条目被多个源列出时整条归胜出的源：
// 本源自己刷新、级别更高、或原条目已过期才覆盖，来源、级别、备注、有效期一起换——低级别源既不能把高级别源的条目降级，
// 也不能借着刷新把它的高级别和有效期一直续下去（级别达到自主响应门槛就会自动封锁）。事件确认的条目过期后也由订阅接管
func (f *Feeds) store(ctx context.Context, feed Feed, entries []Entry, expires time.Time) error {
	// 与事件确认、撤销同一加锁顺序（类型、值），否则两边会互相死锁
	slices.SortFunc(entries, func(a, b Entry) int {
		return cmp.Or(strings.Compare(a.Kind, b.Kind), strings.Compare(a.Value, b.Value))
	})
	ids, kinds, values, notes := make([]string, len(entries)), make([]string, len(entries)), make([]string, len(entries)), make([]string, len(entries))
	for i, e := range entries {
		ids[i], kinds[i], values[i], notes[i] = uuid.Must(uuid.NewV7()).String(), e.Kind, e.Value, e.Note
	}
	_, err := f.DB.ExecContext(ctx, `
INSERT INTO intels (id, created_at, kind, value, source, severity, note, expires_at, matched_count)
SELECT i, now(), k, v, $5, $6, NULLIF(n, ''), $7, 0
FROM unnest($1::uuid[], $2::text[], $3::text[], $4::text[]) AS t(i, k, v, n)
ON CONFLICT (kind, value) DO UPDATE
SET source = EXCLUDED.source, severity = EXCLUDED.severity, note = EXCLUDED.note, expires_at = EXCLUDED.expires_at
WHERE (intels.source LIKE 'feed:%' AND (intels.source = EXCLUDED.source OR EXCLUDED.severity > intels.severity))
   OR ((intels.source LIKE 'feed:%' OR intels.source = 'confirmed') AND intels.expires_at < now())`,
		ids, kinds, values, notes, "feed:"+feed.ID, feed.Severity, expires)
	return err
}

func (f *Feeds) getSetting(ctx context.Context, key string, v any) error {
	row, err := f.Client.Setting.Get(ctx, key)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(row.Value)) == "null" {
		return fmt.Errorf("情报订阅配置 %s 不能为 null", key)
	}
	if err := json.Unmarshal(row.Value, v); err != nil {
		return fmt.Errorf("情报订阅配置 %s 格式错误", key)
	}
	return nil
}

func (f *Feeds) putSetting(ctx context.Context, key string, v any) error {
	value, err := json.Marshal(v)
	if err != nil {
		return err
	}
	n, err := f.Client.Setting.Update().Where(setting.IDEQ(key)).SetValue(value).Save(ctx)
	if err != nil || n > 0 {
		return err
	}
	return f.Client.Setting.Create().SetID(key).SetValue(value).Exec(ctx)
}

// --- 解析与校验 ---

var (
	domainRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$`)
	hashRe   = regexp.MustCompile(`^([0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$`)
	// RFC 6598 共享地址不属于 IsPrivate 覆盖的 RFC 1918 私网。
	cgnat = netip.MustParsePrefix("100.64.0.0/10")
)

// normalize 校验并规范化一条 IOC，不合格返回 false。
func normalize(kind, value string) (Entry, bool) {
	value = strings.ToLower(strings.TrimSpace(value))
	switch kind {
	case "ip":
		addr, err := netip.ParseAddr(value)
		if err != nil {
			return Entry{}, false
		}
		addr = addr.Unmap()
		// 内网与保留地址出现在公开情报里只会误伤自己人
		if !addr.IsGlobalUnicast() || addr.IsPrivate() || cgnat.Contains(addr) {
			return Entry{}, false
		}
		return Entry{Kind: "ip", Value: addr.String()}, true
	case "domain":
		value = strings.TrimSuffix(value, ".")
		if len(value) > 253 || !domainRe.MatchString(value) {
			return Entry{}, false
		}
		return Entry{Kind: "domain", Value: value}, true
	case "hash":
		if !hashRe.MatchString(value) {
			return Entry{}, false
		}
		return Entry{Kind: "hash", Value: value}, true
	}
	return Entry{}, false
}

// 解析时去重并限制唯一条目数，避免先积累整份重复数据再分配去重表。
type feedEntries struct {
	entries []Entry
	seen    map[[2]string]bool
}

func (out *feedEntries) add(e Entry) error {
	key := [2]string{e.Kind, e.Value}
	if out.seen[key] {
		return nil
	}
	if len(out.entries) >= maxFeedEntries {
		return errFeedEntryLimit
	}
	if out.seen == nil {
		out.seen = make(map[[2]string]bool)
	}
	out.seen[key] = true
	out.entries = append(out.entries, e)
	return nil
}

func lines(r io.Reader, each func(string) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			if err := each(line); err != nil {
				return err
			}
		}
	}
	return sc.Err()
}

// parseAuto 自定义源的通用清单：一行一条，取首个字段（空白、逗号、分号分隔），IP、域名、哈希按形态识别；
// IP 可带端口（ip:port、[v6]:port）。认不出的行跳过。
func parseAuto(r io.Reader) ([]Entry, error) {
	var out feedEntries
	err := lines(r, func(line string) error {
		v := strings.FieldsFunc(line, func(c rune) bool { return unicode.IsSpace(c) || c == ',' || c == ';' })
		if len(v) == 0 {
			return nil
		}
		value := v[0]
		if ap, err := netip.ParseAddrPort(value); err == nil {
			value = ap.Addr().String()
		}
		kind := "domain"
		if _, err := netip.ParseAddr(value); err == nil {
			kind = "ip"
		} else if hashRe.MatchString(strings.ToLower(value)) {
			kind = "hash"
		}
		if e, ok := normalize(kind, value); ok {
			return out.add(e)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out.entries, nil
}

// parseList 每行一个 IP。
func parseList(r io.Reader) ([]Entry, error) {
	var out feedEntries
	err := lines(r, func(line string) error {
		if e, ok := normalize("ip", strings.Fields(line)[0]); ok {
			return out.add(e)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out.entries, nil
}

// parseHostsFile hosts 格式：127.0.0.1<空白>域名。
func parseHostsFile(r io.Reader) ([]Entry, error) {
	var out feedEntries
	err := lines(r, func(line string) error {
		if fields := strings.Fields(line); len(fields) >= 2 {
			if e, ok := normalize("domain", fields[1]); ok {
				return out.add(e)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out.entries, nil
}

// ThreatFox 认证导出只有半年全量，远超条目上限；只取导出里最新一条往前 14 天内首次出现的，
// 以导出自身而非本机时钟为基准，同一份数据结果可复现。
const threatFoxWindow = 14 * 24 * time.Hour

type threatFoxRow struct {
	seen                time.Time
	value, typ, malware string
}

// parseThreatFox ThreatFox CSV 导出。URL 只取主机为 IP 的：挂在公共平台上的恶意 URL
// 若按主机名入库，访问正常的 GitHub、Google 也会报警。
func parseThreatFox(r io.Reader) ([]Entry, error) {
	rows, err := readThreatFox(r)
	if err != nil {
		return nil, err
	}
	var newest time.Time
	for _, row := range rows {
		if row.seen.After(newest) {
			newest = row.seen
		}
	}
	cutoff := newest.Add(-threatFoxWindow)
	var out feedEntries
	for _, row := range rows {
		e, ok := threatFoxEntry(row.value, row.typ)
		if !ok || row.seen.Before(cutoff) {
			continue
		}
		if row.malware != "" && row.malware != "None" {
			e.Note = "ThreatFox：" + row.malware
		}
		if err := out.add(e); err != nil {
			return nil, err
		}
	}
	return out.entries, nil
}

func readThreatFox(r io.Reader) ([]threatFoxRow, error) {
	var body strings.Builder
	err := lines(r, func(line string) error {
		body.WriteString(line + "\n")
		return nil
	})
	if err != nil {
		return nil, err
	}
	rd := csv.NewReader(strings.NewReader(body.String()))
	rd.TrimLeadingSpace = true
	rd.FieldsPerRecord = -1
	var rows []threatFoxRow
	for {
		rec, err := rd.Read()
		if err == io.EOF {
			return rows, nil
		}
		if err != nil {
			return nil, errors.New("ThreatFox CSV 格式损坏")
		}
		if len(rec) < 8 {
			return nil, errors.New("ThreatFox CSV 字段不足")
		}
		seen, err := time.Parse(time.DateTime, rec[0])
		if err != nil {
			return nil, errors.New("ThreatFox CSV 首次出现时间格式错误")
		}
		rows = append(rows, threatFoxRow{seen: seen, value: rec[2], typ: rec[3], malware: rec[7]})
	}
}

func threatFoxEntry(value, typ string) (Entry, bool) {
	switch {
	case typ == "ip:port":
		host, _, err := net.SplitHostPort(value)
		if err != nil {
			host, _, _ = strings.Cut(value, ":")
		}
		return normalize("ip", host)
	case typ == "domain":
		return normalize("domain", value)
	case strings.HasSuffix(typ, "_hash"):
		return normalize("hash", value)
	case typ == "url":
		if u, err := url.Parse(value); err == nil {
			return normalize("ip", u.Hostname())
		}
	}
	return Entry{}, false
}
