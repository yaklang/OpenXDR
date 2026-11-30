//go:build integration

package cluster

import (
	"context"
	"database/sql"
	"net/url"
	"os"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

// 只读实例（这里用 default_transaction_read_only 模拟备库）：普通连接照样能拿到 advisory lock，OpenDB 必须拒绝连接
func TestOpenDBRejectsReadOnly(t *testing.T) {
	dsn := os.Getenv("INTEGRATION_DATABASE_URL")
	if dsn == "" {
		t.Skip("未设置 INTEGRATION_DATABASE_URL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rw, err := OpenDB(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer rw.Close()
	if err := rw.PingContext(ctx); err != nil {
		t.Fatalf("可写库应能连接: %v", err)
	}

	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("default_transaction_read_only", "on")
	u.RawQuery = q.Encode()
	plain, err := sql.Open("pgx", u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	var got bool
	if err := plain.QueryRowContext(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended('openxdr:open-test', 0))`).Scan(&got); err != nil || !got {
		t.Fatalf("前提不成立：只读连接应能拿到锁 got=%v err=%v", got, err)
	}
	ro, err := OpenDB(u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if err := ro.PingContext(ctx); err == nil {
		t.Fatal("只读连接应被拒绝")
	}
}
