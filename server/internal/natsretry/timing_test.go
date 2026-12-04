package natsretry

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func TestRetrySchedule(t *testing.T) {
	t.Run("doubles_delay_then_caps_it", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p := Policy{First: time.Second, Max: 3 * time.Second, Budget: 10 * time.Second}
			start := time.Now()
			var attempts []time.Duration
			err := p.Do(t.Context(), func() error {
				attempts = append(attempts, time.Since(start))
				return errGone
			}, undelivered)
			want := []time.Duration{0, time.Second, 3 * time.Second, 6 * time.Second, 9 * time.Second}
			if err != errGone || !slices.Equal(attempts, want) || time.Since(start) != 9*time.Second {
				t.Fatalf("尝试时刻 %v，总耗时 %v，错误 %v", attempts, time.Since(start), err)
			}
		})
	})
	t.Run("operation_time_counts_toward_budget", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p := Policy{First: 2 * time.Second, Max: 2 * time.Second, Budget: 5 * time.Second}
			calls := 0
			err := p.Do(t.Context(), func() error { calls++; time.Sleep(4 * time.Second); return errGone }, undelivered)
			if err != errGone || calls != 1 {
				t.Fatalf("慢操作耗尽剩余预算后仍重试: %d %v", calls, err)
			}
		})
	})
	t.Run("attempt_exactly_at_deadline_of_budget", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p := Policy{First: time.Second, Max: time.Second, Budget: time.Second}
			calls := 0
			start := time.Now()
			err := p.Do(t.Context(), func() error {
				calls++
				if calls == 1 {
					return errGone
				}
				return nil
			}, undelivered)
			if err != nil || calls != 2 || time.Since(start) != time.Second {
				t.Fatal(calls, time.Since(start), err)
			}
		})
	})
	t.Run("context_deadline_during_backoff_preserves_last_error", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p := Policy{First: time.Second, Max: time.Minute, Budget: time.Hour}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			first, last := errors.New("首次投递失败"), errors.New("第二次投递失败")
			calls := 0
			err := p.Do(ctx, func() error {
				calls++
				if calls == 1 {
					return first
				}
				return last
			}, func(error) bool { return true })
			if err != last || calls != 2 || ctx.Err() != context.DeadlineExceeded {
				t.Fatal(calls, ctx.Err(), err)
			}
		})
	})
	t.Run("success_bypasses_error_classifier", func(t *testing.T) {
		calls := 0
		err := Default.Do(t.Context(), func() error { calls++; return nil }, func(error) bool { t.Fatal("成功投递仍进入错误分类"); return false })
		if err != nil || calls != 1 {
			t.Fatal(calls, err)
		}
	})
}
