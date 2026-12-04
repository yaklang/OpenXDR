package eventarchive

import (
	"strings"
	"testing"
	"time"
)

func TestChunkOrderContract(t *testing.T) {
	day := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	a, b := Event{Ts: day, ClassUID: 4001, Source: "sensor"}, Event{Ts: day.Add(time.Second), ClassUID: 4001, Source: "sensor"}
	for _, tc := range []struct {
		name   string
		count  int
		events []Event
		want   string
	}{
		{"无事件", 0, nil, "空块"},
		{"计数大于内容", 2, []Event{a}, "event_count 记 2 条"},
		{"顺序倒置", 2, []Event{b, a}, "第 2 条事件 ts 早于上一条"},
		{"相同时间允许", 2, []Event{a, a}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ch := Chunk{Day: day, FirstTs: day, LastTs: day, ClassUID: 4001, Source: "sensor", EventCount: tc.count}
			err := ch.check(tc.events)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("块校验结果 %v，期望 %q", err, tc.want)
			}
		})
	}
}
