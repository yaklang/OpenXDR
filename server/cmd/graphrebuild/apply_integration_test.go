//go:build integration

package main

import (
	"database/sql"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/assetmap"
	"openxdr/server/internal/graphqueue"
	"openxdr/server/internal/testdb"
)

func TestGraphRebuildApply(t *testing.T) {
	ctx, client := testdb.New(t)
	dsn := os.Getenv("INTEGRATION_DATABASE_URL")
	t.Setenv("DATABASE_URL", dsn)
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	since := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	old := client.AssetLink.Create().SetSrcIP("192.0.2.1").SetDstIP("203.0.113.8").SetDstPort(80).SetProto("tcp").SetProcess("previous").SetCount(9).SetFirstSeen(since).SetLastSeen(since).SaveX(ctx)
	host := client.Asset.Create().SetHostname("fixture-host").SetIPAddrs([]string{"192.0.2.1"}).SaveX(ctx)
	for i := range 2 {
		at := since.Add(time.Duration(i) * time.Second)
		ev := client.Event.Create().SetAssetID(host.ID).SetClassUID(4001).SetSource("agent").SetTs(at).
			SetRaw(json.RawMessage(`{"src_endpoint":{"ip":"192.0.2.1"},"dst_endpoint":{"ip":"198.51.100.12","port":443},"process":{"name":"reporter"}}`)).SaveX(ctx)
		if _, err := db.ExecContext(ctx, "INSERT INTO assetmap_queue(event_id,event_ts) VALUES ($1,$2)", ev.ID, at); err != nil {
			t.Fatal(err)
		}
	}
	setMode := func(mode string) {
		t.Helper()
		_, err := db.ExecContext(ctx, `INSERT INTO settings(id,value,updated_at) VALUES ($1,to_jsonb($2::text),now()) ON CONFLICT(id) DO UPDATE SET value=EXCLUDED.value`, graphqueue.ModeKey, mode)
		if err != nil {
			t.Fatal(err)
		}
	}
	pending := func() int {
		t.Helper()
		var n int
		if err := db.QueryRowContext(ctx, "SELECT count(*) FROM assetmap_queue").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	args := []string{"-since", since.Format(time.RFC3339)}
	setMode(graphqueue.Legacy)
	rebuildCommand(t, "显式指定 -apply", args...)
	args = append(args, "-apply")
	rebuildCommand(t, "重建需要队列模式", args...)
	setMode(graphqueue.Queued)
	rebuildCommand(t, "超过 1 条事件上限", append(args, "-max-events", "1")...)
	if l := client.AssetLink.Query().OnlyX(ctx); l.ID != old.ID || l.Count != 9 || pending() != 2 {
		t.Fatal("重建被拒后原图或队列发生变化")
	}
	raw := rebuildCommand(t, "", append(args, "-max-events", "2")...)
	var report assetmap.GraphRebuild
	if err := json.Unmarshal(raw, &report); err != nil || report.ID == uuid.Nil || !report.Since.Equal(since) || report.Events != 2 || report.Links != 1 || report.Acknowledged != 2 {
		t.Fatalf("重建报告异常：%s", raw)
	}
	l := client.AssetLink.Query().OnlyX(ctx)
	if l.DstIP != "198.51.100.12" || l.Count != 2 || pending() != 0 {
		t.Fatalf("重建后的链路或队列异常：%+v", l)
	}
	var backups []struct {
		ID    uuid.UUID
		Count int
	}
	var data []byte
	if err := db.QueryRowContext(ctx, "SELECT previous_links FROM assetmap_rebuilds WHERE id=$1", report.ID).Scan(&data); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &backups); err != nil || len(backups) != 1 || backups[0].ID != old.ID || backups[0].Count != 9 {
		t.Fatalf("报告对应的备份不含原图：%s", data)
	}
}
