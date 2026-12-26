// Package traffic 按连接器告警的原始归属与时间窗回查流量。
package traffic

import (
	"context"
	"encoding/json"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"openxdr/server/ent"
	"openxdr/server/ent/incident"
	"openxdr/server/ent/trafficsource"
	"openxdr/server/internal/alertscope"
	"openxdr/server/internal/connector"
)

type Filters struct {
	View        string `json:"view"`
	Peer        string `json:"peer,omitempty"`
	Protocol    string `json:"protocol,omitempty"`
	CommunityID string `json:"communityId,omitempty"`
}

var protocolName = regexp.MustCompile("^[a-z0-9_-]{1,32}$")

func (f Filters) Valid() bool {
	return (f.View == "sessions" || f.View == "records") &&
		(f.Peer == "" || address(f.Peer).IsValid()) &&
		(f.Protocol == "" || protocolName.MatchString(f.Protocol)) &&
		utf8.ValidString(f.CommunityID) && utf8.RuneCountInString(f.CommunityID) <= 64 && strings.IndexFunc(f.CommunityID, unicode.IsControl) < 0
}

func address(s string) netip.Addr {
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Zone() != "" {
		return netip.Addr{}
	}
	return ip.Unmap()
}

type Window struct {
	Address string    `json:"address"`
	From    time.Time `json:"from"`
	To      time.Time `json:"to"`
	Clipped bool      `json:"-"`
}

// Resolve 只读预加载的 Event、Asset，2004 的首组端点已由连接器投影到顶层。
func Resolve(incident uuid.UUID, a *ent.Alert) (Window, string) {
	e, asset := a.Edges.Event, a.Edges.Asset
	if a.IncidentID == nil || *a.IncidentID != incident || e == nil || e.Source != connector.Source {
		return Window{}, "not_connector"
	}
	if a.AssetID == nil || asset == nil || asset.ID != *a.AssetID || e.AssetID == nil || *e.AssetID != asset.ID {
		return Window{}, "no_asset"
	}
	if a.GroupID == nil || asset.GroupID == nil || *a.GroupID != *asset.GroupID {
		return Window{}, "asset_moved"
	}
	type endpoint struct{ IP string }
	var raw struct {
		Metadata struct {
			Role string `json:"asset_role"`
			By   string `json:"asset_by"`
		}
		Device endpoint
		Src    endpoint `json:"src_endpoint"`
		Dst    endpoint `json:"dst_endpoint"`
		End    *int64   `json:"end_time"`
	}
	if json.Unmarshal(e.Raw, &raw) != nil || raw.Metadata.By == "hostname" {
		return Window{}, "no_address"
	}
	ip := address(map[string]string{"device": raw.Device.IP, "source": raw.Src.IP, "destination": raw.Dst.IP}[raw.Metadata.Role])
	if !ip.IsValid() {
		return Window{}, "no_address"
	}
	// 归属依据是连接器校验过的 time；可选 start_time 只校验类型，不能用来移动查询窗口。
	start, end := e.Ts.UTC(), e.Ts.UTC()
	if raw.End != nil {
		end = time.UnixMilli(*raw.End).UTC()
	}
	now := time.Now().UTC()
	if start.After(end) || start.After(now.Add(15*time.Minute)) || start.Year() < 1 {
		return Window{}, "not_connector"
	}
	w := Window{Address: ip.String(), From: start.Add(-15 * time.Minute), To: end.Add(15 * time.Minute)}
	if w.To.Sub(w.From) > time.Hour {
		w.To = w.From.Add(time.Hour)
		w.Clipped = true
	}
	if w.To.After(now) {
		w.To = now
	}
	return w, ""
}

// Source 全事件判定不受详情前 500 条的显示限制。
func (c *Client) Source(ctx context.Context, id, gid uuid.UUID) (*ent.TrafficSource, string, error) {
	single, err := c.DB.Incident.Query().Where(incident.IDEQ(id), alertscope.Incident(gid)).Exist(ctx)
	if err != nil || !single {
		return nil, "multi_group", err
	}
	src, err := c.DB.TrafficSource.Query().Where(trafficsource.GroupIDEQ(gid), trafficsource.Enabled(true)).Only(ctx)
	if ent.IsNotFound(err) {
		return nil, "no_source", nil
	}
	return src, "", err
}
