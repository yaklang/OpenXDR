//go:build integration

package attemptoutcome

import (
	"database/sql"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/internal/testdb"
)

func TestSyslogCollectionWindow(t *testing.T) {
	ctx, _ := testdb.New(t)
	db, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name                   string
		offset                 time.Duration
		otherAsset, incomplete bool
	}{
		{"起点包含", -time.Hour, false, false}, {"终点包含", 0, false, false}, {"早于窗口", -time.Hour - time.Microsecond, false, true},
		{"晚于查询终点", time.Microsecond, false, true}, {"同窗其他资产", -time.Minute, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			id := uuid.New()
			eventAsset := id
			if tc.otherAsset {
				eventAsset = uuid.New()
			}
			_, err = tx.ExecContext(ctx, `INSERT INTO auth_events(event_id,asset_id,ts,src_ip,service,source_kind,account,success)
				VALUES($1,$2,$3,'192.0.2.4','ssh','syslog','operator',true)`, uuid.New(), eventAsset, now.Add(tc.offset))
			if err != nil {
				t.Fatal(err)
			}
			var reasons []string
			err = checkCollectionCompleteness(ctx, tx, map[uuid.UUID]*ent.Asset{id: {ID: id, Hostname: "syslog-host", LastSeen: now.Add(-2 * time.Hour)}},
				map[uuid.UUID]map[string]bool{id: {"syslog": true}}, false, now, now, func(s string) { reasons = append(reasons, s) })
			if err != nil {
				t.Fatal(err)
			}
			if tc.incomplete {
				if len(reasons) != 1 || !strings.Contains(reasons[0], "syslog-host") || !strings.Contains(reasons[0], "无活跃上报心跳或认证日志") {
					t.Fatalf("日志链路中断未定位资产：%v", reasons)
				}
			} else if len(reasons) != 0 {
				t.Fatalf("窗口内有本资产认证记录：%v", reasons)
			}
		})
	}
}
