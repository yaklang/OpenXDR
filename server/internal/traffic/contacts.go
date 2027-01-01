package traffic

import (
	"context"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/trafficsource"
	"openxdr/server/internal/containment"
)

// Contacts 一个外部地址在这段时间里与本组的连接，供核对网关封锁有没有生效、网关写的访客地址是真是假。最多看最近 50 条，peer 非空只看与它之间的
func (i *Investigator) Contacts(ctx context.Context, group uuid.UUID, target, peer string, from, to time.Time) (containment.Contacts, string, error) {
	src, reason, err := i.source(ctx, group)
	if err != nil || reason != "" {
		return containment.Contacts{}, reason, err
	}
	answer, reason := i.Lookup(ctx, src, Query{Window: Window{Address: target, From: from.UTC(), To: to.UTC()}, Filters: Filters{View: "sessions", Peer: peer}, Limit: 50})
	if reason != "" {
		return containment.Contacts{}, reason, nil
	}
	out := containment.Contacts{Partial: answer.Truncated}
	for _, item := range answer.Items {
		out.Items = append(out.Items, contact(item.(map[string]any), target))
	}
	return out, "", nil
}

// Requests 数一个外部地址在这段时间里的网站请求，供 AI 审批封锁参考。gateways 是认哪些网关地址写的转发头，只用前几个
func (i *Investigator) Requests(ctx context.Context, group uuid.UUID, target string, gateways []string, from, to time.Time) (containment.Requests, string, error) {
	src, reason, err := i.source(ctx, group)
	if err != nil || reason != "" {
		return containment.Requests{}, reason, err
	}
	answer, reason := i.Lookup(ctx, src, Query{Window: Window{Address: target, From: from.UTC(), To: to.UTC()}, Filters: Filters{View: "activity"}, Via: gateways[:min(len(gateways), maxVia)]})
	return answer.Requests, reason, nil
}

// source 这个组在用的流量源，没有时返回原因码
func (i *Investigator) source(ctx context.Context, group uuid.UUID) (*ent.TrafficSource, string, error) {
	if !i.Enabled() {
		return nil, "disabled", nil
	}
	src, err := i.DB.TrafficSource.Query().Where(trafficsource.GroupIDEQ(group), trafficsource.Enabled(true)).Only(ctx)
	if ent.IsNotFound(err) {
		return nil, "no_source", nil
	}
	return src, "", err
}

// contact 从一条会话里取出我们这一端，以及它有没有应答
func contact(s map[string]any, target string) containment.Contact {
	ours, sent, back := s["destination"].(map[string]any), "ToDestination", "ToSource"
	if src := s["source"].(map[string]any); address(src["ip"].(string)) != address(target) {
		ours, sent, back = src, back, sent
	}
	c := containment.Contact{Host: ours["ip"].(string), Start: s["start"].(time.Time), TCP: s["transport"] == "tcp"}
	c.Port, _ = ours["port"].(int64)
	c.End, _ = s["end"].(time.Time)
	for _, unit := range []string{"packets", "bytes"} {
		in, ok := s[unit+sent].(int64)
		out, ok2 := s[unit+back].(int64)
		if ok && ok2 {
			c.Counted, c.Sent, c.Answered = true, in > 0, in > 0 && out > 0
			break
		}
	}
	return c
}
