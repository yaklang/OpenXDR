//go:build integration

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/authevents"
	"openxdr/server/internal/eventarchive"
	"openxdr/server/internal/eventbus"
	"openxdr/server/internal/testdb"
)

func TestStoreMigrationSurvivesRestart(t *testing.T) {
	ctx, _ := testdb.New(t)
	t.Setenv("DB_MAX_OPEN_CONNS", "6")
	t.Setenv("DB_MAX_IDLE_CONNS", "19")
	t.Setenv("DB_CONN_MAX_LIFETIME", "45s")
	db, client := openStore(ctx, os.Getenv("INTEGRATION_DATABASE_URL"))
	defer client.Close()
	if got := db.Stats().MaxOpenConnections; got != 6 {
		t.Fatalf("连接池上限 %d", got)
	}
	rules := client.StandingRule.Query().AllX(ctx)
	if len(rules) == 0 {
		t.Fatal("未初始化内置规则")
	}
	for _, r := range rules {
		if r.Enabled {
			t.Fatalf("首次建库自动启用规则 %q", r.BuiltinKey)
		}
	}
	initial := client.Setting.GetX(ctx, authevents.RecordedSinceKey)
	var at time.Time
	if err := json.Unmarshal(initial.Value, &at); err != nil || at.IsZero() {
		t.Fatalf("认证记录启用时间 %s，%v", initial.Value, err)
	}
	r := rules[0]
	client.StandingRule.UpdateOneID(r.ID).SetName("保留运维调整").ExecX(ctx)
	if err := migrateSchema(ctx, db, client); err != nil {
		t.Fatal(err)
	}
	if client.StandingRule.Query().CountX(ctx) != len(rules) || client.StandingRule.GetX(ctx, r.ID).Name != "保留运维调整" {
		t.Fatal("重跑迁移重复建规则或覆盖了运维调整")
	}
	again := client.Setting.GetX(ctx, authevents.RecordedSinceKey)
	if string(initial.Value) != string(again.Value) {
		t.Fatalf("重跑迁移改变了认证记录起点：%s -> %s", initial.Value, again.Value)
	}
}

type readinessBus struct {
	eventbus.Bus
	ready  bool
	checks int
}

func (b *readinessBus) Ready() bool { b.checks++; return b.ready }

func TestReadinessRequiresStorageAndQueue(t *testing.T) {
	dsn := os.Getenv("INTEGRATION_DATABASE_URL")
	if dsn == "" {
		t.Skip("未配置测试库")
	}
	t.Setenv("HOST_CREDENTIAL_KEY", "")
	for _, tc := range []struct {
		name               string
		dbDown, queueReady bool
		code, checks       int
		want               string
	}{
		{"库和队列就绪", false, true, 200, 1, "ready\n"},
		{"队列未就绪", false, false, 503, 1, "not ready\n"},
		{"库不可用", true, true, 503, 0, "not ready\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, err := sql.Open("pgx", dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if tc.dbDown {
				if err := db.Close(); err != nil {
					t.Fatal(err)
				}
			}
			bus := &readinessBus{ready: tc.queueReady}
			w := httptest.NewRecorder()
			testPublicMux(t, db, bus).ServeHTTP(w, httptest.NewRequest("GET", "/readyz", nil))
			if w.Code != tc.code || w.Body.String() != tc.want || bus.checks != tc.checks {
				t.Fatalf("HTTP %d %q，队列检查 %d 次", w.Code, w.Body, bus.checks)
			}
		})
	}
}

func TestArchiveReadConfiguration(t *testing.T) {
	ctx, client := testdb.New(t)
	db, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	t.Setenv("EVENT_ARCHIVE_READ", "1")
	cold := archiveConn(ctx, db)
	if cold != db {
		t.Fatal("启用冷读后未返回可用连接")
	}
	dedup := archiveDedup{db: cold}
	if _, found, err := dedup.ArchiveBoundary(ctx); err != nil || found {
		t.Fatalf("空归档边界：%v %v", found, err)
	}
	day := time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC)
	ts := day.Add(8 * time.Hour)
	ev := client.Event.Create().SetTs(ts).SetClassUID(4001).SetSource("sensor").SetRaw(json.RawMessage(`{"activity_id":1}`)).SaveX(ctx)
	if _, err := eventarchive.Shadow(ctx, db, eventarchive.Options{From: day, To: day, Classes: []int{4001}, Confirm: true}); err != nil {
		t.Fatal(err)
	}
	if last, found, err := dedup.ArchiveBoundary(ctx); err != nil || !found || !last.Equal(ts) {
		t.Fatalf("归档边界 %v，存在 %v，错误 %v", last, found, err)
	}
	for _, tc := range []struct {
		id     uuid.UUID
		exists bool
	}{{ev.ID, true}, {uuid.New(), false}} {
		if got, err := dedup.Archived(ctx, tc.id); err != nil || got != tc.exists {
			t.Fatalf("归档索引 %s：%v %v", tc.id, got, err)
		}
	}
	for _, value := range []string{"", "0", "true"} {
		t.Setenv("EVENT_ARCHIVE_READ", value)
		if archiveConn(ctx, db) != nil {
			t.Errorf("开关 %q 意外启用历史查询", value)
		}
	}
	t.Setenv("EVENT_ARCHIVE_READ", "1")
	down, cancel := context.WithCancel(ctx)
	cancel()
	if archiveConn(down, db) != nil {
		t.Error("初始化失败时返回了冷层连接")
	}
}
