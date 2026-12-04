//go:build integration

package authevents_test

import (
	"database/sql"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/authevents"
	"openxdr/server/internal/testdb"
)

func authStore(t *testing.T) *sql.DB {
	t.Helper()
	testdb.New(t)
	db, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

const loginFailure = `{"status_id":2,"user":{"name":"ops"}}`

func recordLogin(t *testing.T, db authevents.Execer, id, asset uuid.UUID, ts time.Time, raw string) {
	t.Helper()
	if err := authevents.Record(t.Context(), db, id, asset, ts, 3002, "agent", "linux", "fallback", []byte(raw)); err != nil {
		t.Fatal(err)
	}
}

func TestAuthMaterialization(t *testing.T) {
	for _, tc := range []struct {
		name, source, os, raw      string
		account, ip, service, kind string
		success                    bool
	}{
		{"session_ip_and_column_account", "agent", "linux", `{"status_id":2,"login_session":{"src_ip":"::ffff:192.0.2.7"}}`, "fallback", "192.0.2.7", "linux-login", "agent", false},
		{"endpoint_ip_precedes_session_ip", "agent", "linux", `{"status_id":1,"src_endpoint":{"ip":"192.0.2.8"},"login_session":{"src_ip":"192.0.2.9"},"user":{"name":"alice"},"service":{"name":"sshd"}}`, "alice", "192.0.2.8", "ssh", "agent", true},
		{"authentik_product_identifies_forwarded_event", "syslog", "linux", `{"status":" success ","metadata":{"product":{"name":"Authentik"}}}`, "fallback", "", "authentik", "authentik", true},
		{"windows_explicit_login_with_other_activity", "agent", "windows", `{"event_id":4648,"activity_id":3,"status_id":1,"user":{"name":"bob"}}`, "bob", "", "windows-logon", "agent", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := authStore(t)
			id, assetID := uuid.New(), uuid.New()
			ts := time.Now().UTC().Truncate(time.Microsecond)
			if err := authevents.Record(t.Context(), db, id, assetID, ts, 3002, tc.source, tc.os, "fallback", []byte(tc.raw)); err != nil {
				t.Fatal(err)
			}
			var account, ip, service, kind string
			var success bool
			var asset uuid.UUID
			var stamp time.Time
			err := db.QueryRowContext(t.Context(), `SELECT account, src_ip, service, source_kind, success, asset_id, ts FROM auth_events WHERE event_id=$1`, id).Scan(&account, &ip, &service, &kind, &success, &asset, &stamp)
			if err != nil {
				t.Fatal(err)
			}
			if account != tc.account || ip != tc.ip || service != tc.service || kind != tc.kind || success != tc.success || asset != assetID || !stamp.Equal(ts) {
				t.Fatalf("认证行不符: %q %q %q %q %t %s %v", account, ip, service, kind, success, asset, stamp)
			}
		})
	}
	t.Run("duplicate_event_preserves_first_outcome", func(t *testing.T) {
		db := authStore(t)
		id, assetID := uuid.New(), uuid.New()
		recordLogin(t, db, id, assetID, time.Now(), loginFailure)
		recordLogin(t, db, id, uuid.New(), time.Now(), `{"status_id":1,"user":{"name":"other"}}`)
		var n int
		err := db.QueryRowContext(t.Context(), `SELECT count(*) FROM auth_events WHERE event_id=$1 AND asset_id=$2 AND NOT success AND account='ops'`, id, assetID).Scan(&n)
		if err != nil || n != 1 {
			t.Fatalf("重传改写了首次认证结果: %d %v", n, err)
		}
	})
	t.Run("record_rolls_back_with_ingestion", func(t *testing.T) {
		db := authStore(t)
		tx, err := db.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		id := uuid.New()
		recordLogin(t, tx, id, uuid.New(), time.Now(), loginFailure)
		var seen bool
		const lookup = `SELECT EXISTS (SELECT 1 FROM auth_events WHERE event_id=$1)`
		if err := tx.QueryRowContext(t.Context(), lookup, id).Scan(&seen); err != nil || !seen {
			t.Fatal(seen, err)
		}
		if err := tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRowContext(t.Context(), lookup, id).Scan(&seen); err != nil || seen {
			t.Fatal(seen, err)
		}
	})
	t.Run("unassigned_asset_is_not_materialized", func(t *testing.T) {
		db := authStore(t)
		id := uuid.New()
		recordLogin(t, db, id, uuid.Nil, time.Now(), loginFailure)
		var seen bool
		if err := db.QueryRowContext(t.Context(), `SELECT EXISTS (SELECT 1 FROM auth_events WHERE event_id=$1)`, id).Scan(&seen); err != nil || seen {
			t.Fatal(seen, err)
		}
	})
}

func TestAuthRetention(t *testing.T) {
	t.Run("event_at_cutoff_survives", func(t *testing.T) {
		db := authStore(t)
		cutoff := time.Now().UTC().Truncate(time.Microsecond)
		id := uuid.New()
		recordLogin(t, db, uuid.New(), uuid.New(), cutoff.Add(-time.Microsecond), loginFailure)
		recordLogin(t, db, id, uuid.New(), cutoff, loginFailure)
		n, err := authevents.Prune(t.Context(), db, cutoff)
		if err != nil || n != 1 {
			t.Fatal(n, err)
		}
		var kept uuid.UUID
		if err := db.QueryRowContext(t.Context(), `SELECT event_id FROM auth_events`).Scan(&kept); err != nil || kept != id {
			t.Fatal(kept, err)
		}
	})
	for _, tc := range []struct {
		name                          string
		retention, keepAge, expireAge int
	}{
		{"closure_has_eight_day_floor", 1, 7, 9},
		{"closure_uses_longer_configured_retention", 30, 29, 31},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := authStore(t)
			now := time.Now().UTC()
			const day = 24 * time.Hour
			keep, expire := uuid.New(), uuid.New()
			for id, age := range map[uuid.UUID]int{keep: tc.keepAge, expire: tc.expireAge} {
				ts := now.Add(-time.Duration(age) * day)
				_, err := db.ExecContext(t.Context(), `INSERT INTO auth_attempt_closures (incident_id,src_ip,asset_id,first_failure,resolved_at) VALUES ($1,'192.0.2.10',$2,$3,$3)`, id, uuid.New(), ts)
				if err != nil {
					t.Fatal(err)
				}
			}
			if _, err := authevents.Prune(t.Context(), db, now.Add(-time.Duration(tc.retention)*day)); err != nil {
				t.Fatal(err)
			}
			var kept, expired bool
			err := db.QueryRowContext(t.Context(), `SELECT EXISTS(SELECT 1 FROM auth_attempt_closures WHERE incident_id=$1), EXISTS(SELECT 1 FROM auth_attempt_closures WHERE incident_id=$2)`, keep, expire).Scan(&kept, &expired)
			if err != nil || !kept || expired {
				t.Fatalf("保留记录存在 %t，过期记录存在 %t，错误 %v", kept, expired, err)
			}
		})
	}
}
