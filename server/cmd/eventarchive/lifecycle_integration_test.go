//go:build integration

package main

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"openxdr/server/internal/eventpart"
	"openxdr/server/internal/ingest"
	"openxdr/server/internal/testdb"
)

// 从 CLI 输出取 run ID，后续步骤与运维人员使用同一个入口。
func archiveOutput(t *testing.T, db *sql.DB, cmd string, args ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "stdout")
	out, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = out
	defer func() { os.Stdout = old; out.Close() }()
	if err := run(t.Context(), db, cmd, args); err != nil {
		t.Fatalf("%s %v: %v", cmd, args, err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestArchiveCommandRoundTrip(t *testing.T) {
	ctx, client := testdb.New(t)
	db, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := ingest.EnsureSchema(ctx, db); err != nil {
		t.Fatal(err)
	}
	day := eventpart.Today().AddDate(0, 0, -30)
	date := day.Format(time.DateOnly)
	t.Setenv("EVENT_ARCHIVE_MIN_AGE_DAYS", "14")
	if _, err := eventpart.EnsureDays(ctx, db, eventpart.Parent, day, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec("DROP TABLE IF EXISTS " + eventpart.DailyName(day)); err != nil {
			t.Error(err)
		}
	})
	archiveOutput(t, db, "ensure-schema")
	asset := client.Asset.Create().SetHostname("archive-cli").SaveX(ctx)
	add := func(source string, n int) uuid.UUID {
		return client.Event.Create().SetTs(day.Add(time.Duration(n) * time.Hour)).SetAssetID(asset.ID).SetSource(source).SetClassUID(4003).SetRaw(json.RawMessage(`{"name":"测试.example"}`)).SaveX(ctx).ID
	}
	first, second, other := add("sensor", 1), add("sensor", 2), add("agent", 3)
	raw := archiveOutput(t, db, "shadow", "-from", date, "-to", date, "-classes", "4003", "-sources", " sensor, ", "-chunk-events", "1", "-confirm")
	fields := strings.Fields(raw)
	if len(fields) < 3 || fields[0] != "影子归档" || fields[1] != "run" {
		t.Fatalf("缺少 run ID: %s", raw)
	}
	id, err := uuid.Parse(fields[2])
	if err != nil {
		t.Fatal(err)
	}
	runID := id.String()
	contains := func(got string, wants ...string) {
		t.Helper()
		for _, want := range wants {
			if !strings.Contains(got, want) {
				t.Fatalf("输出缺少 %q: %s", want, got)
			}
		}
	}
	contains(raw, "归档 2 条（2 块）")
	contains(archiveOutput(t, db, "report", "-run", runID), "冷归档：2 块 / 2 条事件")
	contains(archiveOutput(t, db, "plan", "-run", runID, "-day", date), "将移出 2", "swap 会拒绝")
	if err := run(ctx, db, "swap", []string{"-run", runID, "-day", date, "-confirm"}); err == nil {
		t.Fatal("未通过对拍就切走了热数据")
	}
	archiveOutput(t, db, "verify", "-run", runID)
	contains(archiveOutput(t, db, "status", "-run", runID), "状态 verified", "2 块全部自洽")
	contains(archiveOutput(t, db, "plan", "-run", runID, "-day", date), "将移出 2", "其它类别/来源保留 1")
	if err := run(ctx, db, "backfill-locator", nil); err == nil || !strings.Contains(err.Error(), "-confirm") {
		t.Fatal(err)
	}
	archiveOutput(t, db, "backfill-locator", "-confirm")
	contains(archiveOutput(t, db, "swap", "-run", runID, "-day", date, "-confirm"), "移出 2 行")
	if client.Event.Query().CountX(ctx) != 1 || client.Event.GetX(ctx, other).Source != "agent" {
		t.Fatal("分区切换未按来源保留热数据")
	}
	contains(archiveOutput(t, db, "locate", "-id", first.String()), "冷层命中：是", asset.ID.String(), first.String())
	contains(archiveOutput(t, db, "locate", "-id", other.String()), "冷层命中：否")
	contains(archiveOutput(t, db, "materialize", "-id", other.String(), "-confirm"), "未插入任何行")
	contains(archiveOutput(t, db, "materialize", "-id", first.String(), "-confirm"), "插入 1 行")
	contains(archiveOutput(t, db, "materialize", "-id", first.String(), "-confirm"), "物化幂等")
	contains(archiveOutput(t, db, "restore", "-run", runID, "-day", date, "-confirm"), "插入 1 行")
	contains(archiveOutput(t, db, "restore", "-run", runID, "-day", date, "-confirm"), "插入 0 行")
	if client.Event.Query().CountX(ctx) != 3 || client.Alert.Query().CountX(ctx) != 0 {
		t.Fatal("恢复造成事件重复或产生新告警")
	}
	for i, id := range []uuid.UUID{first, second} {
		row := client.Event.GetX(ctx, id)
		var data map[string]string
		if err := json.Unmarshal(row.Raw, &data); err != nil {
			t.Fatal(err)
		}
		if row.AssetID == nil || *row.AssetID != asset.ID || row.Source != "sensor" || row.ClassUID != 4003 || !row.Ts.Equal(day.Add(time.Duration(i+1)*time.Hour)) || data["name"] != "测试.example" {
			t.Fatalf("冷事件往返丢失字段: %+v", row)
		}
	}
}
