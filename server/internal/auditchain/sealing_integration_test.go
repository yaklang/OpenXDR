//go:build integration

package auditchain

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent/alert"
	"openxdr/server/internal/sigma"
)

func requireSealed(t *testing.T, s *Sealer, want int) {
	t.Helper()
	if n, err := s.Seal(t.Context()); err != nil || n != want {
		t.Fatalf("本轮封存 %d 条，期望 %d，错误 %v", n, want, err)
	}
}

func requireIntact(t *testing.T, s *Sealer, want int) {
	t.Helper()
	if seq, why, err := Verify(t.Context(), s.SQL, s.Key); err != nil || seq != 0 {
		t.Fatalf("断点 %d，原因 %s，错误 %v", seq, why, err)
	}
	if got := SealedSeq(t.Context(), s.SQL); got != float64(want) {
		t.Fatalf("最大序号 %v，期望 %d", got, want)
	}
}

func TestAuditSealingLifecycle(t *testing.T) {
	t.Run("unfinished_batch_resumes_from_last_seal", func(t *testing.T) {
		s, _ := setup(t)
		if _, err := s.SQL.Exec(`INSERT INTO audit_logs(id,ts,username,action,remote_addr) SELECT gen_random_uuid(),now(),'ops','view','local' FROM generate_series(1,$1::int)`, batch+1); err != nil {
			t.Fatal(err)
		}
		requireSealed(t, s, batch)
		requireIntact(t, s, batch)
		next := &Sealer{SQL: s.SQL, Key: s.Key}
		requireSealed(t, next, 1)
		requireSealed(t, next, 0)
		requireIntact(t, next, batch+1)
	})
	t.Run("same_timestamp_uses_uuid_order", func(t *testing.T) {
		s, _ := setup(t)
		if _, err := s.SQL.Exec(`INSERT INTO audit_logs(id,ts,username,action,remote_addr) VALUES ('00000000-0000-4000-8000-000000000002',now(),'ops','second','local'),('00000000-0000-4000-8000-000000000001',now(),'ops','first','local')`); err != nil {
			t.Fatal(err)
		}
		requireSealed(t, s, 2)
		var first string
		if err := s.SQL.QueryRow(`SELECT action FROM audit_logs WHERE seq=1`).Scan(&first); err != nil || first != "first" {
			t.Fatal(first, err)
		}
	})
	t.Run("late_row_appends_to_sealed_history", func(t *testing.T) {
		s, write := setup(t)
		write("initial")
		requireSealed(t, s, 1)
		if _, err := s.SQL.Exec(`INSERT INTO audit_logs(id,ts,username,action,remote_addr) VALUES($1,$2,'ops','late','local')`, uuid.New(), time.Unix(0, 0)); err != nil {
			t.Fatal(err)
		}
		requireSealed(t, s, 1)
		var late int
		if err := s.SQL.QueryRow(`SELECT seq FROM audit_logs WHERE action='late'`).Scan(&late); err != nil || late != 2 {
			t.Fatal(late, err)
		}
		requireIntact(t, s, 2)
	})
	t.Run("mid_batch_failure_rolls_back_and_retries", func(t *testing.T) {
		s, write := setup(t)
		write("one")
		write("two")
		if _, err := s.SQL.Exec(`ALTER TABLE audit_logs ADD CONSTRAINT test_reject_seq_two CHECK (seq <> 2)`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := s.SQL.Exec(`ALTER TABLE audit_logs DROP CONSTRAINT IF EXISTS test_reject_seq_two`); err != nil {
				t.Error(err)
			}
		})
		if _, err := s.Seal(t.Context()); err == nil {
			t.Fatal("封存应传播第二条更新失败")
		}
		requireIntact(t, s, 0)
		if _, err := s.SQL.Exec(`ALTER TABLE audit_logs DROP CONSTRAINT test_reject_seq_two`); err != nil {
			t.Fatal(err)
		}
		requireSealed(t, s, 2)
		requireIntact(t, s, 2)
	})
	t.Run("two_workers_share_one_sequence", func(t *testing.T) {
		s, write := setup(t)
		for range 8 {
			write("audit")
		}
		type result struct {
			n   int
			err error
		}
		start, done := make(chan struct{}), make(chan result, 2)
		for range 2 {
			go func() { <-start; n, err := s.Seal(t.Context()); done <- result{n, err} }()
		}
		close(start)
		a, b := <-done, <-done
		if a.err != nil || b.err != nil || a.n+b.n != 8 {
			t.Fatal(a, b)
		}
		requireIntact(t, s, 8)
	})
	t.Run("metric_distinguishes_empty_from_query_failure", func(t *testing.T) {
		s, _ := setup(t)
		if got := SealedSeq(t.Context(), s.SQL); got != 0 {
			t.Fatal(got)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if got := SealedSeq(ctx, s.SQL); got != -1 {
			t.Fatalf("查询失败时暴露的序号 %v", got)
		}
	})
	t.Run("numbered_row_without_seal_is_requeued_and_alarmed", func(t *testing.T) {
		s, write := setup(t)
		write("one")
		requireSealed(t, s, 1)
		if _, err := s.SQL.Exec(`INSERT INTO audit_logs(id,ts,username,action,remote_addr,seq) VALUES($1,now(),'ops','raw_sql','x',2)`, uuid.New()); err != nil {
			t.Fatal(err)
		}
		write("three")
		if seq, why, err := Verify(t.Context(), s.SQL, s.Key); err != nil || seq != 2 {
			t.Fatalf("没有 seal 的编号应报断开而不是出错：%d %s %v", seq, why, err)
		}
		requireSealed(t, s, 2)
		requireSealed(t, s, 0)
		requireIntact(t, s, 3)
		var raw int
		if err := s.SQL.QueryRow(`SELECT seq FROM audit_logs WHERE action='raw_sql'`).Scan(&raw); err != nil || raw != 2 {
			t.Fatal(raw, err)
		}
		if n := s.DB.Alert.Query().Where(alert.RuleIDEQ(sigma.RuleAuditTamper), alert.Severity(5)).CountX(t.Context()); n != 1 {
			t.Fatalf("绕过封存的编号应告警一次，实际 %d", n)
		}
	})
}
