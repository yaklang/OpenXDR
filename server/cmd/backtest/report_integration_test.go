//go:build integration

package main

import (
	"database/sql"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/testdb"
)

func TestBacktestDatabaseReport(t *testing.T) {
	ctx, client := testdb.New(t)
	t.Setenv("DATABASE_URL", os.Getenv("INTEGRATION_DATABASE_URL"))
	t.Setenv("TEMPORAL_RULES_PATH", "")
	db, err := sql.Open("pgx", os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	start := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	group := client.Group.Create().SetName("reports").SaveX(ctx)
	host := client.Asset.Create().SetHostname("scheduler").SetOs("linux").SetGroupID(group.ID).SaveX(ctx)
	other := client.Asset.Create().SetHostname("manual").SetOs("linux").SetGroupID(group.ID).SaveX(ctx)
	parent := uuid.New()
	client.Event.Create().SetTs(start.Add(-time.Minute)).SetSource("agent").SetAssetID(host.ID).SetClassUID(1007).SetProcessGUID(parent).
		SetRaw(json.RawMessage(`{"process":{"file":{"path":"/fixture/scheduler"}}}`)).SaveX(ctx)
	raw := json.RawMessage(`{"process":{"file":{"path":"/fixture/report"},"cmd_line":"report"}}`)
	for _, e := range []struct {
		asset uuid.UUID
		ts    time.Time
		class int
	}{
		{host.ID, start, 1007}, {other.ID, start.Add(time.Hour), 1007}, {host.ID, start, 3002},
	} {
		client.Event.Create().SetTs(e.ts).SetSource("agent").SetClassUID(e.class).SetAssetID(e.asset).SetParentProcessGUID(parent).SetRaw(raw).SaveX(ctx)
	}
	b := reportScan(t, 2)
	for i, want := range []struct{ events, suppressed, manual int }{{1, 1, 0}, {2, 1, 1}} {
		from := start.Add(time.Duration(i) * time.Hour)
		if err := b.scan(db, " AND e.class_uid IN (1007)", from, from.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if b.events != want.events || b.suppressed != want.suppressed || b.stats["report"].hosts["manual"] != want.manual {
			t.Fatalf("第 %d 段：扫描 %d，吸收 %d，普通命中 %v", i+1, b.events, b.suppressed, b.stats["report"].hosts)
		}
	}
	out := backtestCommand(t, 0, "-days", "1", reportRules)
	for _, want := range []string{"回测 1 天：3 条事件", "内置良性链吸收 1 次规则命中", "| 1.0 | 1 | scheduler(1) |", "| 2.0 | manual(1) scheduler(1) |", "| 1.0 | manual(1) |"} {
		if !strings.Contains(out, want) {
			t.Errorf("报告缺少 %q\n%s", want, out)
		}
	}
}
