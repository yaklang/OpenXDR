//go:build integration

package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func TestIntegrationExecPackageIsolation(t *testing.T) {
	dsn := os.Getenv("INTEGRATION_DATABASE_URL")
	if dsn == "" {
		t.Skip("需要 PostgreSQL 测试库")
	}
	admin, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	// 临时基础库使用短名称，测试库的前缀由本次测试独占。
	base := "ix_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	quoted := func(name string) string { return pgx.Identifier{name}.Sanitize() }
	if _, err = admin.Exec(t.Context(), "CREATE DATABASE "+quoted(base)); err != nil {
		admin.Close(t.Context())
		t.Fatal(err)
	}
	firstDir, otherDir := t.TempDir(), t.TempDir()
	expected := func(dir string) string { sum := sha256.Sum256([]byte(dir)); return fmt.Sprintf("%s_%x", base, sum[:5]) }
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		defer admin.Close(ctx)
		for _, name := range []string{expected(firstDir), expected(otherDir), base} {
			if _, err := admin.Exec(ctx, "DROP DATABASE IF EXISTS "+quoted(name)); err != nil {
				t.Error(err)
			}
		}
	})
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + base
	q := u.Query()
	q.Set("application_name", "package-isolation")
	u.RawQuery = q.Encode()
	t.Setenv("INTEGRATION_DATABASE_URL", u.String())

	type result struct {
		dsn string
		err error
	}
	start := make(chan struct{})
	done := make(chan result, 2)
	for range 2 {
		go func() { <-start; dsn, err := packageDatabase(u.String(), firstDir); done <- result{dsn, err} }()
	}
	close(start)
	a, b := <-done, <-done
	if a.err != nil || b.err != nil || a.dsn != b.dsn {
		t.Fatalf("并发分配同一包数据库失败：%v / %v", a.err, b.err)
	}
	other, err := packageDatabase(u.String(), otherDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, dir, dsn string }{{"并发创建的库", firstDir, a.dsn}, {"另一包的独立库", otherDir, other}} {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := pgx.Connect(t.Context(), tc.dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close(t.Context())
			var db, app string
			if err := conn.QueryRow(t.Context(), "SELECT current_database(),current_setting('application_name')").Scan(&db, &app); err != nil || db != expected(tc.dir) || app != "package-isolation" {
				t.Fatalf("数据库名或连接参数错误：%q %q %v", db, app, err)
			}
			// 两个包中的同名表必须可以分别创建。
			if _, err := conn.Exec(t.Context(), "CREATE TABLE isolated_marker(id integer)"); err != nil {
				t.Fatal(err)
			}
		})
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	raw, code := wrapperCommand(t, firstDir, binary, "--child-invocation", "probe")
	var child childInvocation
	if err := json.Unmarshal(raw, &child); err != nil || code != 0 || child.Database != "/"+expected(firstDir) || child.Directory != firstDir {
		t.Fatalf("包装器未把包专属库传给测试进程：%d %s", code, raw)
	}
}
