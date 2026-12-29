package traffic

import (
	"context"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/trafficsource"
	"openxdr/server/internal/containment"
)

// Contacts 一个外部地址在这段时间里与本组的连接，供核对网关封锁有没有生效。最多看最近 50 条
func (i *Investigator) Contacts(ctx context.Context, group uuid.UUID, target string, from, to time.Time) ([]containment.Contact, string, error) {
	if !i.Enabled() {
		return nil, "disabled", nil
	}
	src, err := i.DB.TrafficSource.Query().Where(trafficsource.GroupIDEQ(group), trafficsource.Enabled(true)).Only(ctx)
	if ent.IsNotFound(err) {
		return nil, "no_source", nil
	}
	if err != nil {
		return nil, "", err
	}
	answer, reason := i.Lookup(ctx, src, Query{Window: Window{Address: target, From: from.UTC(), To: to.UTC()}, Filters: Filters{View: "sessions"}, Limit: 50})
	if reason != "" {
		return nil, reason, nil
	}
	var out []containment.Contact
	for _, item := range answer.Items {
		out = append(out, contact(item.(map[string]any), target))
	}
	return out, "", nil
}

// contact 从一条会话里取出我们这一端，以及它有没有应答
func contact(s map[string]any, target string) containment.Contact {
	ours, theirs := s["destination"].(map[string]any), s["source"].(map[string]any)
	if address(theirs["ip"].(string)) != address(target) {
		ours = theirs
	}
	c := containment.Contact{Host: ours["ip"].(string), Start: s["start"].(time.Time)}
	c.Port, _ = ours["port"].(int64)
	for _, unit := range []string{"packets", "bytes"} {
		out, ok := s[unit+"ToDestination"].(int64)
		back, ok2 := s[unit+"ToSource"].(int64)
		if ok && ok2 {
			c.Counted, c.Answered = true, out > 0 && back > 0
			break
		}
	}
	return c
}
