package traffic

import (
	"context"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/internal/triage"
)

// Result 一次回查的结果。查不到时 Window 照样给出已经定下的地址与时间窗
type Result struct {
	Source string
	Window
	Answer
}

// Query 按告警定地址与时间窗、找到组内流量源并取回。人工查询与研判工具共用；a 须预加载 Event 与 Asset
func (c *Client) Query(ctx context.Context, incident uuid.UUID, a *ent.Alert, f Filters) (Result, string, error) {
	win, reason := Resolve(incident, a)
	if reason != "" {
		return Result{}, reason, nil
	}
	res := Result{Window: win}
	src, reason, err := c.Source(ctx, incident, *a.GroupID)
	if err != nil || reason != "" {
		return res, reason, err
	}
	res.Source = src.Name
	res.Answer, reason = c.Lookup(ctx, src, Query{Window: win, Filters: f, Limit: 50})
	return res, reason, nil
}

// Queryable 这些告警里可以回查的，以及各自的地址与时间窗；整起事件跨组或组内没有流量源时为空
func (c *Client) Queryable(ctx context.Context, incident uuid.UUID, alerts []*ent.Alert) (map[uuid.UUID]Window, error) {
	var src *ent.TrafficSource
	out := map[uuid.UUID]Window{}
	for _, a := range alerts {
		win, reason := Resolve(incident, a)
		if reason != "" {
			continue
		}
		if src == nil {
			var err error
			if src, _, err = c.Source(ctx, incident, *a.GroupID); err != nil || src == nil {
				return nil, err
			}
		}
		if src.GroupID == *a.GroupID {
			out[a.ID] = win
		}
	}
	return out, nil
}

// Investigator 注入给研判引擎的回查入口。triage 被本包间接依赖，只能由这边去实现它的接口
type Investigator struct {
	*Client
	Enabled func() bool
}

func (i *Investigator) TrafficEnabled() bool { return i.Enabled() }

func (i *Investigator) QueryableTraffic(ctx context.Context, incident uuid.UUID, alerts []*ent.Alert) (map[uuid.UUID]triage.TrafficWindow, error) {
	windows, err := i.Queryable(ctx, incident, alerts)
	out := make(map[uuid.UUID]triage.TrafficWindow, len(windows))
	for id, w := range windows {
		out[id] = triage.TrafficWindow(w)
	}
	return out, err
}

func (i *Investigator) QueryTraffic(ctx context.Context, incident uuid.UUID, a *ent.Alert, f triage.TrafficFilters) (triage.TrafficResult, string, error) {
	if !i.Enabled() {
		return triage.TrafficResult{}, "disabled", nil
	}
	res, reason, err := i.Query(ctx, incident, a, Filters(f))
	return triage.TrafficResult{Source: res.Source, Window: triage.TrafficWindow(res.Window), Truncated: res.Truncated, Items: res.Items}, reason, err
}
