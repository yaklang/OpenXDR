//go:build integration

package main

import (
	"database/sql"
	"os"
	"strings"
	"testing"

	"openxdr/server/internal/testdb"
)

func TestArchiveCLIInitializesSchema(t *testing.T) {
	ctx, _ := testdb.New(t)
	dsn := os.Getenv("INTEGRATION_DATABASE_URL")
	t.Setenv("DATABASE_URL", dsn)
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for range 2 {
		if out := archiveCommand(t, 0, "ensure-schema"); !strings.Contains(out, "已确保冷归档表存在") {
			t.Fatalf("初始化结果 %s", out)
		}
	}
	for _, name := range []string{"event_archive_runs", "event_archive_chunks", "event_archive_locator"} {
		var exists bool
		if err := db.QueryRowContext(ctx, "SELECT to_regclass($1) IS NOT NULL", name).Scan(&exists); err != nil || !exists {
			t.Fatalf("重复初始化后未找到 %s：%v", name, err)
		}
	}
	const missing = "01911111-1111-7000-8000-000000000001"
	if out := archiveCommand(t, 1, "verify", "-run", missing); !strings.Contains(out, missing+" 不存在") {
		t.Errorf("找不到归档时缺少 run ID：%s", out)
	}
}
