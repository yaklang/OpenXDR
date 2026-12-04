package worklimit

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func acquireSlot(t *testing.T, l *Limit) func() {
	t.Helper()
	release, err := l.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return release
}

func TestWorkAdmission(t *testing.T) {
	t.Run("zero_waiting_returns_busy_until_release", func(t *testing.T) {
		l := New(2, 0)
		first, second := acquireSlot(t, l), acquireSlot(t, l)
		defer second()
		if release, err := l.Acquire(t.Context()); !errors.Is(err, ErrBusy) || release != nil {
			t.Fatalf("满载时错误 %v", err)
		}
		first()
		acquireSlot(t, l)()
	})
	t.Run("pre_canceled_request_keeps_free_slot_available", func(t *testing.T) {
		l := New(1, 0)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if release, err := l.Acquire(ctx); err != context.Canceled || release != nil {
			t.Fatalf("取消请求错误 %v", err)
		}
		acquireSlot(t, l)()
	})
	t.Run("cancellation_precedes_queue_full_error", func(t *testing.T) {
		l := New(1, 0)
		release := acquireSlot(t, l)
		defer release()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if r, err := l.Acquire(ctx); err != context.Canceled || r != nil {
			t.Fatalf("满队列遮盖了取消原因: %v", err)
		}
	})
	t.Run("release_transfers_one_slot_to_one_waiter", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			l := New(1, 2)
			first := acquireSlot(t, l)
			grants := make(chan func(), 2)
			for range 2 {
				go func() {
					r, err := l.Acquire(t.Context())
					if err != nil {
						t.Error(err)
						return
					}
					grants <- r
				}()
			}
			synctest.Wait()
			if len(grants) != 0 {
				t.Fatal("占用期间提前授予了执行名额")
			}
			first()
			synctest.Wait()
			if len(grants) != 1 {
				t.Fatalf("释放一个名额后有 %d 个等待者获准", len(grants))
			}
			(<-grants)()
			synctest.Wait()
			if len(grants) != 1 {
				t.Fatalf("第二个等待者未获准: %d", len(grants))
			}
			(<-grants)()
		})
	})
	t.Run("waiter_deadline_reopens_queue_but_not_active_slot", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			l := New(1, 1)
			first := acquireSlot(t, l)
			wait := func() error {
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				release, err := l.Acquire(ctx)
				if release != nil {
					release()
					t.Fatal("已有任务运行时仍取得执行名额")
				}
				return err
			}
			for range 2 {
				if err := wait(); err != context.DeadlineExceeded {
					t.Fatalf("等待名额没有被正确回收: %v", err)
				}
			}
			first()
			acquireSlot(t, l)()
		})
	})
}
