//go:build integration

package eventpart_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/eventpart"
)

func TestMaintainerRecoversDailyPartitions(t *testing.T) {
	ctx, client, db := open(t)
	makeGap := func(day time.Time) uuid.UUID {
		t.Helper()
		if _, err := db.ExecContext(ctx, "DROP TABLE "+eventpart.DailyName(day)); err != nil {
			t.Fatal(err)
		}
		return newEvent(t, ctx, client, day.Add(time.Hour)).ID
	}
	waitForDay := func(id uuid.UUID, day time.Time) {
		t.Helper()
		name := eventpart.DailyName(day)
		deadline := time.Now().Add(10 * time.Second)
		for partitionOf(t, db, id) != name {
			if time.Now().After(deadline) {
				t.Fatalf("事件 %s 未回到日分区 %s", id, name)
			}
			time.Sleep(10 * time.Millisecond)
		}
		if n := count(t, db, "SELECT count(*) FROM events WHERE id=$1", id); n != 1 {
			t.Fatalf("搬回日分区后的行数 %d", n)
		}
	}

	tomorrow := eventpart.Today().AddDate(0, 0, 1)
	first := makeGap(tomorrow)
	if got := partitionOf(t, db, first); got != eventpart.DefaultName {
		t.Fatalf("启动前的事件落入 %s", got)
	}
	runCtx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&eventpart.Maintainer{DB: db, Interval: 25 * time.Millisecond}).Run(runCtx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("取消维护后未及时退出")
		}
	})
	waitForDay(first, tomorrow)
	// 维护者启动后的新缺口也必须在下一轮补回。
	next := tomorrow.AddDate(0, 0, 1)
	waitForDay(makeGap(next), next)
}
