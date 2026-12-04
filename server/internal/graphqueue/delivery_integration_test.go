//go:build integration

package graphqueue_test

import (
	"database/sql"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/graphqueue"
	"openxdr/server/internal/testdb"
)

func queueDB(t *testing.T) *sql.DB {
	t.Helper()
	testdb.New(t)
	db, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func putSetting(t *testing.T, db *sql.DB, id, value string) {
	t.Helper()
	_, err := db.ExecContext(t.Context(), `INSERT INTO settings(id,value,updated_at) VALUES($1,to_jsonb($2::text),now())`, id, value)
	if err != nil {
		t.Fatal(err)
	}
}

func TestQueueModeBootstrap(t *testing.T) {
	for _, tc := range []struct {
		name           string
		cursor         bool
		existing, want string
	}{
		{"fresh_install_requests_queue", false, "", graphqueue.Requested},
		{"existing_cursor_keeps_legacy_delivery", true, "", graphqueue.Legacy},
		{"schema_refresh_preserves_active_queue", true, graphqueue.Queued, graphqueue.Queued},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := queueDB(t)
			if tc.cursor {
				putSetting(t, db, "assetmap.cursor", "2026-01-02T00:00:00Z")
			}
			if tc.existing != "" {
				putSetting(t, db, graphqueue.ModeKey, tc.existing)
			}
			if err := graphqueue.EnsureSchema(t.Context(), db); err != nil {
				t.Fatal(err)
			}
			mode, err := graphqueue.Mode(t.Context(), db)
			if err != nil || mode != tc.want {
				t.Fatal(mode, err)
			}
		})
	}
	t.Run("unrequested_activation_preserves_legacy", func(t *testing.T) {
		db := queueDB(t)
		putSetting(t, db, graphqueue.ModeKey, graphqueue.Legacy)
		if err := graphqueue.Activate(t.Context(), db, time.Now()); err == nil {
			t.Fatal("未请求便切换了模式")
		}
		if mode, err := graphqueue.Mode(t.Context(), db); err != nil || mode != graphqueue.Legacy {
			t.Fatal(mode, err)
		}
	})
}

func queueTx(t *testing.T, db *sql.DB) *sql.Tx {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tx.Rollback() })
	return tx
}

func TestQueueDeliveryTransactions(t *testing.T) {
	t.Run("missing_setting_reads_legacy_but_capture_fails", func(t *testing.T) {
		db := queueDB(t)
		if mode, err := graphqueue.Mode(t.Context(), db); err != nil || mode != graphqueue.Legacy {
			t.Fatal(mode, err)
		}
		err := graphqueue.Capture(t.Context(), queueTx(t, db), uuid.New(), time.Now(), 5001)
		if !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("配置缺失时未传播登记失败: %v", err)
		}
	})
	t.Run("irrelevant_event_needs_no_mode", func(t *testing.T) {
		db := queueDB(t)
		tx := queueTx(t, db)
		if err := graphqueue.Capture(t.Context(), tx, uuid.New(), time.Now(), 1007); err != nil {
			t.Fatal(err)
		}
		var count int
		if err := tx.QueryRow(`SELECT count(*) FROM assetmap_queue`).Scan(&count); err != nil || count != 0 {
			t.Fatal(count, err)
		}
	})
	t.Run("repeat_capture_keeps_first_event_time", func(t *testing.T) {
		db := queueDB(t)
		putSetting(t, db, graphqueue.ModeKey, graphqueue.Requested)
		tx := queueTx(t, db)
		id, stamp := uuid.New(), time.Now().UTC().Truncate(time.Microsecond)
		for _, ts := range []time.Time{stamp, stamp.Add(time.Hour)} {
			if err := graphqueue.Capture(t.Context(), tx, id, ts, 5020); err != nil {
				t.Fatal(err)
			}
		}
		var got time.Time
		if err := tx.QueryRow(`SELECT event_ts FROM assetmap_queue WHERE event_id=$1`, id).Scan(&got); err != nil || !got.Equal(stamp) {
			t.Fatal(got, err)
		}
	})
	for _, tc := range []struct {
		name      string
		rollback  bool
		ack       bool
		wantFirst bool
	}{
		{"ack_ignores_duplicates_and_unknown_ids", false, true, false},
		{"rolled_back_ack_leaves_work_pending", true, true, true},
		{"empty_ack_preserves_pending_batch", false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := queueDB(t)
			first, other := uuid.New(), uuid.New()
			if _, err := db.Exec(`INSERT INTO assetmap_queue(event_id,event_ts) VALUES ($1,now()),($2,now())`, first, other); err != nil {
				t.Fatal(err)
			}
			tx := queueTx(t, db)
			var ids []string
			if tc.ack {
				ids = []string{first.String(), uuid.NewString(), first.String()}
			}
			if err := graphqueue.Ack(t.Context(), tx, ids); err != nil {
				t.Fatal(err)
			}
			var err error
			if tc.rollback {
				err = tx.Rollback()
			} else {
				err = tx.Commit()
			}
			if err != nil {
				t.Fatal(err)
			}
			var firstSeen, otherSeen bool
			err = db.QueryRow(`SELECT EXISTS(SELECT 1 FROM assetmap_queue WHERE event_id=$1),EXISTS(SELECT 1 FROM assetmap_queue WHERE event_id=$2)`, first, other).Scan(&firstSeen, &otherSeen)
			if err != nil || firstSeen != tc.wantFirst || !otherSeen {
				t.Fatal(firstSeen, otherSeen, err)
			}
		})
	}
}
