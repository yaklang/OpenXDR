// Package authentik 对接 Authentik（SSO）：把登录成功与失败转成认证事件进检测管线，
// 爆破得手、横向喷洒、研判就能看到 SSO 上的攻击；处置侧可停用被攻破的账号（见 account.go）。
//
// 只用一个最小权限的服务账号令牌：查看事件、查看用户、修改用户。事件只取用户名、来源地址、时间与地理位置，
// 失败事件 context 里的口令字段（Authentik 自己打码）一律不取。
package authentik

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/asset"
	"openxdr/server/internal/eventbus"
	"openxdr/server/internal/ingest"
)

// Client Authentik API 客户端：固定实例根地址（HTTPS），Bearer 令牌，不跟随跳转
type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

func (c *Client) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var reader *strings.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		reader = strings.NewReader(string(b))
	} else {
		reader = strings.NewReader("")
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(c.BaseURL, "/")+"/api/v3/"+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return errors.New("连接 Authentik 失败")
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("Authentik 返回 HTTP %d", resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(out); err != nil {
		return errors.New("Authentik 响应格式无效")
	}
	return nil
}

// event Authentik 事件里用得到的字段
type event struct {
	PK     string `json:"pk"`
	Action string `json:"action"`
	User   struct {
		Username string `json:"username"`
	} `json:"user"`
	ClientIP string    `json:"client_ip"`
	Created  time.Time `json:"created"`
	Context  struct {
		Username string `json:"username"`
		Geo      struct {
			Country string `json:"country"`
			City    string `json:"city"`
		} `json:"geo"`
	} `json:"context"`
}

// 登录成功与失败；OCSF Authentication 的 status_id：1 成功、2 失败
var actions = map[string]int{"login": 1, "login_failed": 2}

// 每轮每种事件最多发这么多页（每页 100 条）：从游标往后取最旧的，积压再多也分几轮补
const maxPages = 20

const (
	cursorKey   = "authentik.events.cursor"
	PolledAtKey = "authentik.events.polled_at"
)

// 首次启动只回看这么久：更早的登录失败早已过了爆破判定窗口，补进来只会造出过期的告警
const firstLookback = time.Hour

// 游标时刻上的事件每轮都会再取到一次，只在这段时间内重发（靠稳定 ID 去重）：
// 长期没有新登录时，更老的事件可能已过保留期，再发会被当成新事件重新告警
const boundaryReplay = time.Hour

// Poller 定时拉 Authentik 的登录事件，挂到运行 Authentik 的资产上发进事件总线
type Poller struct {
	API             *Client
	DB              *ent.Client
	SQL             *sql.DB
	Events          eventbus.Bus
	Host            string // 运行 Authentik 的资产主机名
	Interval        time.Duration
	lastPolledSaved time.Time
}

func (p *Poller) Run(ctx context.Context) {
	t := time.NewTicker(p.Interval)
	defer t.Stop()
	for {
		if n, err := p.Poll(ctx); err != nil && ctx.Err() == nil {
			slog.Error("拉取 Authentik 登录事件失败", "err", err)
		} else if n > 0 {
			slog.Info("Authentik 登录事件", "count", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Poll 拉一轮：按时间倒序翻页，翻到不晚于游标的就停；按时间正序发出，游标推进到发出的最新一条（积压超限时只发到连续的位置）。
// 同一时刻的事件靠事件 pk 生成的稳定 ID 去重，游标取「不早于」不会漏
func (p *Poller) Poll(ctx context.Context) (int, error) {
	a, err := p.DB.Asset.Query().Where(asset.HostnameEQ(p.Host), asset.RetiredAtIsNil()).Only(ctx)
	if err != nil {
		return 0, fmt.Errorf("找不到运行 Authentik 的资产 %s：%w", p.Host, err)
	}
	var batch []event
	polledFrom := time.Now().UTC()
	latestByAction := map[string]time.Time{}
	var cutoff time.Time // 有截断时只发到各截断动作留下的最新一条中最早的那个时刻，游标停在这里
	for action := range actions {
		since, err := p.cursorFor(ctx, action)
		if err != nil {
			return 0, err
		}
		got, truncated, err := p.fetch(ctx, action, since)
		if err != nil {
			return 0, err
		}
		if truncated && (cutoff.IsZero() || got[0].Created.Before(cutoff)) {
			cutoff = got[0].Created
		}
		if idle := polledFrom.Add(-firstLookback); len(got) == 0 && since.Before(idle) {
			// 这种事件一直没有也推进游标，否则每轮都从很久以前翻起；留出回看时长，容忍时钟偏差与晚到的事件
			latestByAction[action] = idle
		}
		batch = append(batch, got...)
	}
	sort.Slice(batch, func(i, j int) bool { return batch[i].Created.Before(batch[j].Created) })
	if !cutoff.IsZero() {
		batch = batch[:sort.Search(len(batch), func(i int) bool { return batch[i].Created.After(cutoff) })]
	}
	os := ""
	if a.Os != nil {
		os = *a.Os
	}
	for _, ev := range batch {
		env, ok := envelope(ev, a.ID, os)
		if ok {
			if err := p.Events.Publish(ctx, env); err != nil {
				return 0, err
			}
		}
		// 不发的（拿不到用户名）也推进游标：否则游标卡在它前面，积压一直截断、轮询时刻永不更新
		if ev.Created.After(latestByAction[ev.Action]) {
			latestByAction[ev.Action] = ev.Created
		}
	}
	// 各动作独立推进游标：避免串行拉取期间先查动作的新事件被后查动作更晚的时间戳跳过
	for action, ts := range latestByAction {
		if err := p.saveFor(ctx, action, ts); err != nil {
			return 0, err
		}
	}
	// 积压没追上时不更新轮询时刻：自动结案靠它判断采集完整，而更晚的成功登录可能还没发出
	if now := time.Now().UTC(); cutoff.IsZero() && (p.lastPolledSaved.IsZero() || now.Sub(p.lastPolledSaved) >= 2*time.Minute) {
		if err := p.savePolledAt(ctx, now); err == nil {
			p.lastPolledSaved = now
		}
	}
	return len(batch), nil
}

// fetch 倒序翻到早于游标为止，只留最旧的 maxPages 页（仍是倒序）：倒序只有翻到游标才连续，
// 积压超过上限时 truncated 为真，调用方只处理到留下的最新一条，更新的下轮再取，中间不丢。
// Authentik 的 action 是包含匹配，查 login 会带回 login_failed；actions 才是精确匹配，但旧版本不认、会忽略它。
// 两个都带上，再按动作名自己筛一遍：混进来的事件不发、不算积压，也不影响游标
func (p *Poller) fetch(ctx context.Context, action string, since time.Time) (out []event, truncated bool, err error) {
	for page := 1; ; page++ {
		var resp struct {
			Pagination struct {
				Next int `json:"next"`
			} `json:"pagination"`
			Results []event `json:"results"`
		}
		q := url.Values{"action": {action}, "actions": {action}, "ordering": {"-created"}, "page_size": {"100"}, "page": {fmt.Sprint(page)}}
		if err := p.API.do(ctx, http.MethodGet, "events/events/?"+q.Encode(), nil, &resp); err != nil {
			return nil, false, err
		}
		for _, ev := range resp.Results {
			if ev.Created.Before(since) {
				return out, truncated, nil
			}
			if ev.Action != action || ev.Created.Equal(since) && time.Since(since) > boundaryReplay {
				continue
			}
			out = append(out, ev)
			if len(out) > maxPages*100 {
				out, truncated = out[1:], true
			}
		}
		if resp.Pagination.Next == 0 {
			return out, truncated, nil
		}
	}
}

// envelope 一条 Authentik 登录事件转成认证事件（OCSF 3002）。拿不到用户名的不发：爆破判定按用户名关联
func envelope(ev event, assetID uuid.UUID, assetOS string) (ingest.Envelope, bool) {
	status, ok := actions[ev.Action]
	if !ok || ev.PK == "" {
		return ingest.Envelope{}, false
	}
	user := ev.User.Username
	if status == 2 && ev.Context.Username != "" {
		user = ev.Context.Username // 失败时 user 是 AnonymousUser，尝试的用户名在 context 里
	}
	if user == "" || user == "AnonymousUser" || len(user) > 150 {
		return ingest.Envelope{}, false
	}
	src := map[string]any{}
	if ip, err := netip.ParseAddr(ev.ClientIP); err == nil {
		src["ip"] = ip.Unmap().String()
	}
	if ev.Context.Geo.Country != "" {
		src["location"] = map[string]any{"country": ev.Context.Geo.Country, "city": ev.Context.Geo.City}
	}
	statusName := map[int]string{1: "Success", 2: "Failure"}[status]
	raw, _ := json.Marshal(map[string]any{
		"activity_id": 1, "status_id": status, "status": statusName,
		"user":          map[string]any{"name": user},
		"src_endpoint":  src,
		"service":       map[string]any{"name": "authentik"},
		"auth_protocol": "SSO",
		"metadata":      map[string]any{"product": map[string]any{"name": "Authentik"}, "uid": ev.PK},
	})
	return ingest.Envelope{
		Version: ingest.EnvelopeVersion, ID: ingest.StableID("authentik", ev.PK), PartitionKey: assetID.String(),
		Timestamp: ev.Created, ClassUID: 3002, Source: "authentik",
		AssetID: &assetID, AssetOS: assetOS, Username: user, Raw: raw,
	}, true
}

func (p *Poller) cursorFor(ctx context.Context, action string) (time.Time, error) {
	if t, ok, err := p.loadTimeSetting(ctx, cursorKey+"."+action); err != nil || ok {
		return t, err
	}
	if t, ok, err := p.loadTimeSetting(ctx, cursorKey); err != nil || ok {
		return t, err
	}
	return time.Now().Add(-firstLookback), nil
}

func (p *Poller) loadTimeSetting(ctx context.Context, key string) (time.Time, bool, error) {
	var raw []byte
	err := p.SQL.QueryRowContext(ctx, `SELECT value FROM settings WHERE id=$1`, key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	var t time.Time
	if err := json.Unmarshal(raw, &t); err != nil {
		return time.Time{}, false, nil
	}
	return t, true, nil
}

func (p *Poller) saveFor(ctx context.Context, action string, t time.Time) error {
	b, _ := json.Marshal(t)
	_, err := p.SQL.ExecContext(ctx, `INSERT INTO settings (id, value, updated_at) VALUES ($1, $2::jsonb, now())
ON CONFLICT (id) DO UPDATE SET value=EXCLUDED.value, updated_at=now()`, cursorKey+"."+action, string(b))
	return err
}

func (p *Poller) savePolledAt(ctx context.Context, t time.Time) error {
	if p.SQL == nil {
		return nil
	}
	b, _ := json.Marshal(t)
	_, err := p.SQL.ExecContext(ctx, `INSERT INTO settings (id, value, updated_at) VALUES ($1, $2::jsonb, now())
ON CONFLICT (id) DO UPDATE SET value=EXCLUDED.value, updated_at=now()`, PolledAtKey, string(b))
	return err
}
