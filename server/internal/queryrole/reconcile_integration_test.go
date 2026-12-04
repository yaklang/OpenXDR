//go:build integration

package queryrole

import (
	"database/sql"
	"errors"
	"os"
	"testing"

	"github.com/google/uuid"

	"openxdr/server/internal/identity"
	"openxdr/server/internal/testdb"
)

func TestStartupReconcilesGroupQueryRoles(t *testing.T) {
	ctx, client := testdb.New(t)
	dsn := os.Getenv("INTEGRATION_DATABASE_URL")
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := identity.EnsureSchema(ctx, db); err != nil {
		t.Fatal(err)
	}
	auto := client.Group.Create().SetName("auto").SaveX(ctx)
	manual := client.Group.Create().SetName("manual").SaveX(ctx)
	host := client.Asset.Create().SetHostname("visible").SetGroupID(auto.ID).SaveX(ctx)
	client.Asset.Create().SetHostname("manual-only").SetGroupID(manual.ID).ExecX(ctx)
	const external = "postgres://manual.example.test/readonly"
	p := &Provisioner{DB: db, Client: client, BaseDSN: dsn, Static: map[uuid.UUID]string{manual.ID: external}}
	t.Cleanup(func() {
		if err := p.Drop(ctx, auto.ID); err != nil {
			t.Error(err)
		}
	})
	p.Reconcile(ctx)
	uri := p.URL(ctx, auto.ID)
	if uri == "" || p.URL(ctx, manual.ID) != external || client.Group.GetX(ctx, manual.ID).QueryPassword != "" {
		t.Fatal("启动后自动与手工组的查询身份错误")
	}
	_, manualRole := names(manual.ID)
	var exists bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=$1)`, manualRole).Scan(&exists); err != nil || exists {
		t.Fatalf("手工组在本地建了角色：%t，%v", exists, err)
	}
	ro, err := sql.Open("pgx", uri)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	var hostname string
	if err := ro.QueryRowContext(ctx, `SELECT hostname FROM assets`).Scan(&hostname); err != nil || hostname != host.Hostname {
		t.Fatalf("自动身份查询首个主机：%q，%v", hostname, err)
	}
	// 模拟升级时缺了一张组视图；启动后应补回，并保留客户端已使用的密码。
	schema, _ := names(auto.ID)
	if _, err := db.ExecContext(ctx, "DROP VIEW "+schema+".reports"); err != nil {
		t.Fatal(err)
	}
	p.Reconcile(ctx)
	var count int
	if err := ro.QueryRowContext(ctx, `SELECT count(*) FROM reports`).Scan(&count); err != nil || count != 0 || p.URL(ctx, auto.ID) != uri {
		t.Fatalf("重启后旧身份未恢复报告视图：%v", err)
	}
	client.Asset.UpdateOneID(host.ID).SetGroupID(manual.ID).ExecX(ctx)
	if err := ro.QueryRowContext(ctx, `SELECT count(*) FROM assets`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("资产移组后旧查询身份仍可见：%d，%v", count, err)
	}
	// 使用无 CREATEROLE 的连接执行启动补齐，新组须留待人工开通。
	pending := client.Group.Create().SetName("pending").SaveX(ctx)
	limited := &Provisioner{DB: ro, Client: client, BaseDSN: dsn}
	limited.Reconcile(ctx)
	if err := limited.Ensure(ctx, pending.ID); !errors.Is(err, ErrNotAllowed) || limited.URL(ctx, pending.ID) != "" {
		t.Fatalf("无开通权限时组身份异常：%v", err)
	}
}
