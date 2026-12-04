//go:build integration

package main

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openxdr/server/internal/testdb"
)

func TestEventPartitionAlreadyPartitioned(t *testing.T) {
	ctx, _ := testdb.New(t)
	t.Setenv("DATABASE_URL", os.Getenv("INTEGRATION_DATABASE_URL"))
	dir := t.TempDir()
	raw := partitionCommand(t, 1, "events 是分区表", "-pgdata", dir, "check")
	if !strings.Contains(raw, "本机剩余") || !strings.Contains(raw, "不需要或不能迁移") {
		t.Fatalf("新库预检缺少状态或原因：%s", raw)
	}
	partitionCommand(t, 1, "无法读取剩余空间", "check")
	partitionCommand(t, 1, "读取 "+filepath.Join(dir, "absent")+" 的磁盘余量", "-pgdata", filepath.Join(dir, "absent"), "check")
	partitionCommand(t, 1, "还没有 prepare", "verify")
	db, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var pristine bool
	if err := db.QueryRowContext(ctx, `SELECT relkind='p' AND to_regclass('events_next') IS NULL AND to_regclass('event_partition_migration') IS NULL FROM pg_class WHERE oid='events'::regclass`).Scan(&pristine); err != nil || !pristine {
		t.Fatalf("预检后分区结构或迁移状态变化：%v", err)
	}
}
