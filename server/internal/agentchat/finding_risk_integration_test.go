//go:build integration

package agentchat

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"openxdr/server/ent"
	"openxdr/server/ent/auditlog"
	"openxdr/server/internal/findings"
	"openxdr/server/internal/notify"
	"openxdr/server/internal/testdb"
)

func TestFindingRiskScopeAndReceiptBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*ent.Client, *ent.AgentSession, *ent.Finding, *ent.Command)
		want   string
		bad    bool
	}{
		{"pressure", nil, "disk_pressure", false},
		{"unknown", func(db *ent.Client, _ *ent.AgentSession, _ *ent.Finding, c *ent.Command) {
			db.Command.UpdateOneID(c.ID).SetStatus("unknown").ExecX(t.Context())
		}, "", true},
		{"failed", func(db *ent.Client, _ *ent.AgentSession, _ *ent.Finding, c *ent.Command) {
			db.Command.UpdateOneID(c.ID).SetStatus("failed").ExecX(t.Context())
		}, "", true},
		{"exit_nonzero", func(db *ent.Client, _ *ent.AgentSession, _ *ent.Finding, c *ent.Command) {
			db.Command.UpdateOneID(c.ID).SetExitCode(1).ExecX(t.Context())
		}, "", true},
		{"truncated", func(db *ent.Client, _ *ent.AgentSession, _ *ent.Finding, c *ent.Command) {
			db.Command.UpdateOneID(c.ID).SetTruncated(true).ExecX(t.Context())
		}, "", true},
		{"stderr", func(db *ent.Client, _ *ent.AgentSession, _ *ent.Finding, c *ent.Command) {
			db.Command.UpdateOneID(c.ID).SetStderr("permission denied").ExecX(t.Context())
		}, "", true},
		{"empty", func(db *ent.Client, _ *ent.AgentSession, _ *ent.Finding, c *ent.Command) {
			db.Command.UpdateOneID(c.ID).SetStdout("").ExecX(t.Context())
		}, "", true},
		{"malformed", func(db *ent.Client, _ *ent.AgentSession, _ *ent.Finding, c *ent.Command) {
			db.Command.UpdateOneID(c.ID).SetStdout(findingDiskHeader + "/dev/root 1000 10 990 99% /\n").ExecX(t.Context())
		}, "", true},
		{"stale", func(db *ent.Client, s *ent.AgentSession, _ *ent.Finding, c *ent.Command) {
			s.CreatedAt = time.Now().Add(-time.Hour)
			db.Command.UpdateOneID(c.ID).SetCreatedAt(time.Now().Add(-12 * time.Minute)).SetCompletedAt(time.Now().Add(-11 * time.Minute)).ExecX(t.Context())
		}, "", true},
		{"before_session", func(db *ent.Client, s *ent.AgentSession, _ *ent.Finding, c *ent.Command) {
			db.Command.UpdateOneID(c.ID).SetCreatedAt(s.CreatedAt.Add(-time.Minute)).ExecX(t.Context())
		}, "", true},
		{"future_created", func(db *ent.Client, _ *ent.AgentSession, _ *ent.Finding, c *ent.Command) {
			db.Command.UpdateOneID(c.ID).SetCreatedAt(time.Now().Add(time.Minute)).ExecX(t.Context())
		}, "", true},
		{"future_completed", func(db *ent.Client, _ *ent.AgentSession, _ *ent.Finding, c *ent.Command) {
			db.Command.UpdateOneID(c.ID).SetCompletedAt(time.Now().Add(time.Minute)).ExecX(t.Context())
		}, "", true},
		{"completed_before_created", func(db *ent.Client, _ *ent.AgentSession, _ *ent.Finding, c *ent.Command) {
			db.Command.UpdateOneID(c.ID).SetCompletedAt(c.CreatedAt.Add(-time.Second)).ExecX(t.Context())
		}, "", true},
		{"asset_moved_group", func(db *ent.Client, _ *ent.AgentSession, f *ent.Finding, _ *ent.Command) {
			g := db.Group.Create().SetName("other").SaveX(t.Context())
			db.Asset.UpdateOneID(f.AssetID).SetGroupID(g.ID).ExecX(t.Context())
		}, "", true},
		{"wrong_finding_group", func(_ *ent.Client, _ *ent.AgentSession, f *ent.Finding, _ *ent.Command) { f.GroupID = uuid.New() }, "", true},
		{"wrong_target_asset", func(_ *ent.Client, _ *ent.AgentSession, f *ent.Finding, _ *ent.Command) {
			f.Work = json.RawMessage(`{"risk_target":{"kind":"disk_root","mount":"/","asset_id":"` + uuid.NewString() + `"}}`)
		}, "", true},
		{"wrong_target_mount", func(_ *ent.Client, _ *ent.AgentSession, f *ent.Finding, _ *ent.Command) {
			f.Work = json.RawMessage(`{"risk_target":{"kind":"disk_root","mount":"/var","asset_id":"` + f.AssetID.String() + `"}}`)
		}, "", true},
		{"missing_target", func(_ *ent.Client, _ *ent.AgentSession, f *ent.Finding, _ *ent.Command) {
			f.Work = json.RawMessage(`{}`)
		}, "", false},
		{"unrelated_probe", func(db *ent.Client, _ *ent.AgentSession, _ *ent.Finding, c *ent.Command) {
			db.Command.UpdateOneID(c.ID).SetCmd("df -P /var").ExecX(t.Context())
		}, "", false},
		{"shell_appended", func(db *ent.Client, _ *ent.AgentSession, _ *ent.Finding, c *ent.Command) {
			db.Command.UpdateOneID(c.ID).SetCmd("df -P /; true").ExecX(t.Context())
		}, "", false},
		{"whitespace_variant", func(db *ent.Client, _ *ent.AgentSession, _ *ent.Finding, c *ent.Command) {
			db.Command.UpdateOneID(c.ID).SetCmd(" df -P / ").ExecX(t.Context())
		}, "", false},
		{"wrong_asset_receipt", func(db *ent.Client, s *ent.AgentSession, _ *ent.Finding, c *ent.Command) {
			a := db.Asset.Create().SetHostname("other").SetGroupID(s.GroupID).SaveX(t.Context())
			db.Command.UpdateOneID(c.ID).SetAssetID(a.ID).ExecX(t.Context())
		}, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, db := testdb.New(t)
			now := time.Now().UTC().Truncate(time.Microsecond)
			g := db.Group.Create().SetName("risk").SaveX(ctx)
			a := db.Asset.Create().SetHostname("risk-host").SetGroupID(g.ID).SaveX(ctx)
			session := db.AgentSession.Create().SetKind("task").SetInitiator("system").SetModel("test").SetGroupID(g.ID).SetCreatedAt(now.Add(-5 * time.Minute)).SaveX(ctx)
			f := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("disk").SetTitle("磁盘").SetWork(json.RawMessage(`{"risk_target":{"kind":"disk_root","mount":"/","asset_id":"` + a.ID.String() + `"}}`)).SaveX(ctx)
			c := db.Command.Create().SetAssetID(a.ID).SetKind("exec").SetCmd("df -P /").SetStatus("succeeded").SetExitCode(0).SetCreatedAt(now.Add(-2 * time.Minute)).SetCompletedAt(now.Add(-time.Minute)).SetStdout(findingDiskHeader + "/dev/root 1000 950 50 95% /\n").SaveX(ctx)
			if tc.change != nil {
				tc.change(db, session, f, c)
			}
			kind, at, err := (&Service{DB: db}).findingRisk(ctx, session, f, []uuid.UUID{c.ID})
			if (err != nil) != tc.bad || kind != tc.want {
				t.Fatalf("kind=%q at=%v err=%v want=%q bad=%t", kind, at, err, tc.want, tc.bad)
			}
			if kind != "" && !at.Equal(*c.CompletedAt) {
				t.Fatalf("观测时间不是回执完成时间 %v", at)
			}
			if kind == "" && !at.IsZero() {
				t.Fatal("无风险结论不应伪造观测时刻")
			}
		})
	}
}

func TestFindingRiskUsesNewestExactProbe(t *testing.T) {
	ctx, db := testdb.New(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	g := db.Group.Create().SetName("risk").SaveX(ctx)
	a := db.Asset.Create().SetHostname("risk-host").SetGroupID(g.ID).SaveX(ctx)
	session := db.AgentSession.Create().SetKind("task").SetInitiator("system").SetModel("test").SetGroupID(g.ID).SetCreatedAt(now.Add(-5 * time.Minute)).SaveX(ctx)
	f := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("disk").SetTitle("磁盘").SetWork(json.RawMessage(`{"risk_target":{"kind":"disk_root","mount":"/","asset_id":"` + a.ID.String() + `"}}`)).SaveX(ctx)
	create := func(out string, at time.Time) *ent.Command {
		return db.Command.Create().SetAssetID(a.ID).SetKind("exec").SetCmd("df -P /").SetStatus("succeeded").SetExitCode(0).SetCreatedAt(now.Add(-2 * time.Minute)).SetCompletedAt(at).SetStdout(findingDiskHeader + out).SaveX(ctx)
	}
	old := create("/dev/root 1000 950 50 95% /\n", now.Add(-time.Minute))
	newer := create("/dev/root 1000 500 500 50% /\n", now.Add(-30*time.Second))
	svc := &Service{DB: db}
	for _, ids := range [][]uuid.UUID{{old.ID, newer.ID}, {newer.ID, old.ID}} {
		kind, at, err := svc.findingRisk(ctx, session, f, ids)
		if err != nil || kind != "disk_ok" || !at.Equal(*newer.CompletedAt) {
			t.Fatalf("未使用最新完整探针: %q %v %v", kind, at, err)
		}
	}
	if _, _, err := svc.findingRisk(ctx, session, f, []uuid.UUID{old.ID, old.ID}); err == nil {
		t.Fatal("重复引用应拒绝")
	}
	conflict := create("/dev/root 1000 950 50 95% /\n", *newer.CompletedAt)
	if _, _, err := svc.findingRisk(ctx, session, f, []uuid.UUID{newer.ID, conflict.ID}); err == nil {
		t.Fatal("同刻矛盾探针不能支持恢复")
	}
}

func TestFindingRiskMemoryReceipts(t *testing.T) {
	ctx, db := testdb.New(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	g := db.Group.Create().SetName("risk").SaveX(ctx)
	a := db.Asset.Create().SetHostname("memory-host").SetGroupID(g.ID).SaveX(ctx)
	session := db.AgentSession.Create().SetKind("task").SetInitiator("system").SetModel("test").SetGroupID(g.ID).SetCreatedAt(now.Add(-5 * time.Minute)).SaveX(ctx)
	f := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("memory").SetTitle("内存").SetWork(json.RawMessage(`{"risk_target":{"kind":"memory","asset_id":"` + a.ID.String() + `"}}`)).SaveX(ctx)
	for _, tc := range []struct{ name, out, want string }{
		{"pressure", findingMemoryHeader + "Mem: 1000 0 0 0 0 100\nSwap: 1000 950 50\n", "memory_pressure"},
		{"memory_recovered", findingMemoryHeader + "Mem: 1000 0 0 0 0 101\nSwap: 1000 950 50\n", "memory_ok"},
		{"swap_recovered", findingMemoryHeader + "Mem: 1000 0 0 0 0 100\nSwap: 1000 949 51\n", "memory_ok"},
		{"no_swap_not_recovered", findingMemoryHeader + "Mem: 1000 0 0 0 0 100\nSwap: 0 0 0\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := db.Command.Create().SetAssetID(a.ID).SetKind("exec").SetCmd("free -b").SetStatus("succeeded").SetExitCode(0).SetCreatedAt(now.Add(-2 * time.Minute)).SetCompletedAt(now.Add(-time.Minute)).SetStdout(tc.out).SaveX(ctx)
			got, at, err := (&Service{DB: db}).findingRisk(ctx, session, f, []uuid.UUID{c.ID})
			if err != nil || got != tc.want {
				t.Fatalf("kind=%q at=%v err=%v", got, at, err)
			}
			if got == "" && !at.IsZero() {
				t.Fatal("不可用不是恢复")
			}
		})
	}
}

func TestFindingRiskNewestUnavailableDoesNotRestore(t *testing.T) {
	ctx, db := testdb.New(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	g := db.Group.Create().SetName("risk").SaveX(ctx)
	a := db.Asset.Create().SetHostname("memory-host").SetGroupID(g.ID).SaveX(ctx)
	session := db.AgentSession.Create().SetKind("task").SetInitiator("system").SetModel("test").SetGroupID(g.ID).SetCreatedAt(now.Add(-5 * time.Minute)).SaveX(ctx)
	f := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("memory").SetTitle("内存").SetWork(json.RawMessage(`{"risk_target":{"kind":"memory","asset_id":"` + a.ID.String() + `"}}`)).SaveX(ctx)
	makeProbe := func(out string, at time.Time) *ent.Command {
		return db.Command.Create().SetAssetID(a.ID).SetKind("exec").SetCmd("free -b").SetStatus("succeeded").SetExitCode(0).SetCreatedAt(now.Add(-2 * time.Minute)).SetCompletedAt(at).SetStdout(out).SaveX(ctx)
	}
	old := makeProbe(findingMemoryHeader+"Mem: 1000 0 0 0 0 800\nSwap: 1000 100 900\n", now.Add(-time.Minute))
	newest := makeProbe(findingMemoryHeader+"Mem: 1000 0 0 0 0 1\nSwap: 0 0 0\n", now.Add(-30*time.Second))
	for _, ids := range [][]uuid.UUID{{old.ID, newest.ID}, {newest.ID, old.ID}} {
		kind, at, err := (&Service{DB: db}).findingRisk(ctx, session, f, ids)
		if err != nil || kind != "" || !at.IsZero() {
			t.Fatalf("旧健康回执不可遮盖最新不可用状态 %q %v %v", kind, at, err)
		}
	}
}

func TestFindingRiskCannotCherryPickOldCriticalProbe(t *testing.T) {
	for _, tc := range []struct {
		name, status, cmd string
		complete          bool
		bad               bool
	}{
		{"newer_healthy", "succeeded", "df -P /", true, true},
		{"newer_failed", "failed", "df -P /", true, true},
		{"newer_unknown", "unknown", "df -P /", false, true},
		{"newer_pending", "pending", "df -P /", false, true},
		{"newer_sent", "sent", "df -P /", false, true},
		{"other_probe_not_equivalent", "succeeded", "df -P /var", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, db := testdb.New(t)
			now := time.Now().UTC().Truncate(time.Microsecond)
			g := db.Group.Create().SetName("risk").SaveX(ctx)
			a := db.Asset.Create().SetHostname("disk-host").SetGroupID(g.ID).SaveX(ctx)
			session := db.AgentSession.Create().SetKind("task").SetInitiator("system").SetModel("test").SetGroupID(g.ID).SetCreatedAt(now.Add(-5 * time.Minute)).SaveX(ctx)
			f := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("disk").SetTitle("磁盘").SetWork(json.RawMessage(`{"risk_target":{"kind":"disk_root","mount":"/","asset_id":"` + a.ID.String() + `"}}`)).SaveX(ctx)
			old := db.Command.Create().SetAssetID(a.ID).SetKind("exec").SetCmd("df -P /").SetStatus("succeeded").SetExitCode(0).SetCreatedAt(now.Add(-2 * time.Minute)).SetCompletedAt(now.Add(-time.Minute)).SetStdout(findingDiskHeader + "/dev/root 1000 950 50 95% /\n").SaveX(ctx)
			next := db.Command.Create().SetAssetID(a.ID).SetKind("exec").SetCmd(tc.cmd).SetStatus(tc.status).SetCreatedAt(now.Add(-45 * time.Second))
			if tc.complete {
				next.SetCompletedAt(now.Add(-30 * time.Second)).SetExitCode(0).SetStdout(findingDiskHeader + "/dev/root 1000 500 500 50% /\n")
			}
			next.ExecX(ctx)
			kind, at, err := (&Service{DB: db}).findingRisk(ctx, session, f, []uuid.UUID{old.ID})
			if tc.bad {
				if err == nil || kind != "" || !at.IsZero() {
					t.Fatalf("不可选择旧危急回执制造紧急：kind=%q at=%v err=%v", kind, at, err)
				}
			} else if err != nil || kind != "disk_pressure" || !at.Equal(*old.CompletedAt) {
				t.Fatalf("无关探针不得影响目标：kind=%q at=%v err=%v", kind, at, err)
			}
		})
	}
}

func TestFindingRiskThinPoolReceiptsAndTargetInjection(t *testing.T) {
	const exactCmd = "lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data"
	for _, tc := range []struct {
		name   string
		change func(*ent.Client, *ent.AgentSession, *ent.Finding, *ent.Command)
		want   string
		bad    bool
	}{
		{"data_pressure", nil, "thin_pool_pressure", false},
		{"meta_pressure", func(db *ent.Client, _ *ent.AgentSession, _ *ent.Finding, c *ent.Command) {
			db.Command.UpdateOneID(c.ID).SetStdout("  twi-aotz-- 10.00 85.00\n").ExecX(t.Context())
		}, "thin_pool_pressure", false},
		{"recovered_below_85", func(db *ent.Client, _ *ent.AgentSession, _ *ent.Finding, c *ent.Command) {
			db.Command.UpdateOneID(c.ID).SetStdout("  twi-aotz-- 84.99 84.99\n").ExecX(t.Context())
		}, "thin_pool_ok", false},
		{"stderr_rejected", func(db *ent.Client, _ *ent.AgentSession, _ *ent.Finding, c *ent.Command) {
			db.Command.UpdateOneID(c.ID).SetStderr("LV not found").ExecX(t.Context())
		}, "", true},
		{"truncated_rejected", func(db *ent.Client, _ *ent.AgentSession, _ *ent.Finding, c *ent.Command) {
			db.Command.UpdateOneID(c.ID).SetTruncated(true).ExecX(t.Context())
		}, "", true},
		{"exit_nonzero_rejected", func(db *ent.Client, _ *ent.AgentSession, _ *ent.Finding, c *ent.Command) {
			db.Command.UpdateOneID(c.ID).SetExitCode(5).ExecX(t.Context())
		}, "", true},
		{"thin_volume_rejected", func(db *ent.Client, _ *ent.AgentSession, _ *ent.Finding, c *ent.Command) {
			db.Command.UpdateOneID(c.ID).SetStdout("  Vwi-aotz-- 95.92        \n").ExecX(t.Context())
		}, "", true},
		{"health_D_pressure_below_85", func(db *ent.Client, _ *ent.AgentSession, _ *ent.Finding, c *ent.Command) {
			db.Command.UpdateOneID(c.ID).SetStdout("  twi-aotzD- 20.00 10.00\n").ExecX(t.Context())
		}, "thin_pool_pressure", false},
		{"health_M_pressure_below_85", func(db *ent.Client, _ *ent.AgentSession, _ *ent.Finding, c *ent.Command) {
			db.Command.UpdateOneID(c.ID).SetStdout("  twi-aotzM- 20.00 10.00\n").ExecX(t.Context())
		}, "thin_pool_pressure", false},
		{"health_F_rejected", func(db *ent.Client, _ *ent.AgentSession, _ *ent.Finding, c *ent.Command) {
			db.Command.UpdateOneID(c.ID).SetStdout("  twi-aotzF- 20.00 10.00\n").ExecX(t.Context())
		}, "", true},
		{"other_pool_ignored", func(db *ent.Client, _ *ent.AgentSession, _ *ent.Finding, c *ent.Command) {
			db.Command.UpdateOneID(c.ID).SetCmd("lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/other").ExecX(t.Context())
		}, "", false},
		{"shell_appended_ignored", func(db *ent.Client, _ *ent.AgentSession, _ *ent.Finding, c *ent.Command) {
			db.Command.UpdateOneID(c.ID).SetCmd(exactCmd + "; true").ExecX(t.Context())
		}, "", false},
		{"target_injection_semicolon", func(_ *ent.Client, _ *ent.AgentSession, f *ent.Finding, _ *ent.Command) {
			f.Work = json.RawMessage(`{"risk_target":{"kind":"thin_pool","pool":"pve/data;id","asset_id":"` + f.AssetID.String() + `"}}`)
		}, "", true},
		{"target_injection_leading_dash", func(_ *ent.Client, _ *ent.AgentSession, f *ent.Finding, _ *ent.Command) {
			f.Work = json.RawMessage(`{"risk_target":{"kind":"thin_pool","pool":"-pve/data","asset_id":"` + f.AssetID.String() + `"}}`)
		}, "", true},
		{"target_injection_dotdot", func(_ *ent.Client, _ *ent.AgentSession, f *ent.Finding, _ *ent.Command) {
			f.Work = json.RawMessage(`{"risk_target":{"kind":"thin_pool","pool":"../data","asset_id":"` + f.AssetID.String() + `"}}`)
		}, "", true},
		{"target_with_mount_rejected", func(_ *ent.Client, _ *ent.AgentSession, f *ent.Finding, _ *ent.Command) {
			f.Work = json.RawMessage(`{"risk_target":{"kind":"thin_pool","pool":"pve/data","mount":"/","asset_id":"` + f.AssetID.String() + `"}}`)
		}, "", true},
		{"disk_root_with_pool_rejected", func(_ *ent.Client, _ *ent.AgentSession, f *ent.Finding, _ *ent.Command) {
			f.Work = json.RawMessage(`{"risk_target":{"kind":"disk_root","mount":"/","pool":"pve/data","asset_id":"` + f.AssetID.String() + `"}}`)
		}, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, db := testdb.New(t)
			now := time.Now().UTC().Truncate(time.Microsecond)
			g := db.Group.Create().SetName("risk").SaveX(ctx)
			a := db.Asset.Create().SetHostname("pve-host").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
			session := db.AgentSession.Create().SetKind("task").SetInitiator("system").SetModel("test").SetGroupID(g.ID).SetCreatedAt(now.Add(-5 * time.Minute)).SaveX(ctx)
			f := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("thinpool").SetTitle("thin 池").SetWork(json.RawMessage(`{"risk_target":{"kind":"thin_pool","pool":"pve/data","asset_id":"` + a.ID.String() + `"}}`)).SaveX(ctx)
			c := db.Command.Create().SetAssetID(a.ID).SetKind("exec").SetCmd(exactCmd).SetStatus("succeeded").SetExitCode(0).SetCreatedAt(now.Add(-2 * time.Minute)).SetCompletedAt(now.Add(-time.Minute)).SetStdout("  twi-aotz-- 85.75 6.90\n").SaveX(ctx)
			if tc.change != nil {
				tc.change(db, session, f, c)
			}
			kind, at, err := (&Service{DB: db}).findingRisk(ctx, session, f, []uuid.UUID{c.ID})
			if (err != nil) != tc.bad || kind != tc.want {
				t.Fatalf("kind=%q at=%v err=%v want=%q bad=%t", kind, at, err, tc.want, tc.bad)
			}
			if kind != "" && !at.Equal(*c.CompletedAt) {
				t.Fatalf("观测时间不是回执完成时间 %v", at)
			}
			if kind == "" && !at.IsZero() {
				t.Fatal("无风险结论不应伪造观测时刻")
			}
		})
	}
}

func TestFindingRiskThinPoolCannotCherryPickOldProbe(t *testing.T) {
	const exactCmd = "lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data"
	const otherCmd = "lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/other"
	for _, tc := range []struct {
		name, status, cmd string
		complete          bool
		bad               bool
	}{
		{"newer_healthy", "succeeded", exactCmd, true, true},
		{"newer_failed", "failed", exactCmd, true, true},
		{"newer_unknown", "unknown", exactCmd, false, true},
		{"newer_pending", "pending", exactCmd, false, true},
		{"newer_sent", "sent", exactCmd, false, true},
		{"other_pool_not_equivalent", "succeeded", otherCmd, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, db := testdb.New(t)
			now := time.Now().UTC().Truncate(time.Microsecond)
			g := db.Group.Create().SetName("risk").SaveX(ctx)
			a := db.Asset.Create().SetHostname("pve-host").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
			session := db.AgentSession.Create().SetKind("task").SetInitiator("system").SetModel("test").SetGroupID(g.ID).SetCreatedAt(now.Add(-5 * time.Minute)).SaveX(ctx)
			f := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("thinpool").SetTitle("thin 池").SetWork(json.RawMessage(`{"risk_target":{"kind":"thin_pool","pool":"pve/data","asset_id":"` + a.ID.String() + `"}}`)).SaveX(ctx)
			old := db.Command.Create().SetAssetID(a.ID).SetKind("exec").SetCmd(exactCmd).SetStatus("succeeded").SetExitCode(0).SetCreatedAt(now.Add(-2 * time.Minute)).SetCompletedAt(now.Add(-time.Minute)).SetStdout("  twi-aotz-- 85.75 6.90\n").SaveX(ctx)
			next := db.Command.Create().SetAssetID(a.ID).SetKind("exec").SetCmd(tc.cmd).SetStatus(tc.status).SetCreatedAt(now.Add(-45 * time.Second))
			if tc.complete {
				next.SetCompletedAt(now.Add(-30 * time.Second)).SetExitCode(0).SetStdout("  twi-aotz-- 50.00 5.00\n")
			}
			next.ExecX(ctx)
			kind, at, err := (&Service{DB: db}).findingRisk(ctx, session, f, []uuid.UUID{old.ID})
			if tc.bad {
				if err == nil || kind != "" || !at.IsZero() {
					t.Fatalf("不可选择旧危急回执制造紧急：kind=%q at=%v err=%v", kind, at, err)
				}
			} else if err != nil || kind != "thin_pool_pressure" || !at.Equal(*old.CompletedAt) {
				t.Fatalf("其他存储池探针不得干扰本池：kind=%q at=%v err=%v", kind, at, err)
			}
		})
	}
}

func TestFindingThinPoolTrackBindingAndLifecycle(t *testing.T) {
	ctx, db := testdb.New(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	g := db.Group.Create().SetName("risk").SaveX(ctx)
	a := db.Asset.Create().SetHostname("pve-host").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
	session := db.AgentSession.Create().SetKind("task").SetInitiator("system").SetModel("test").SetStatus("running").SetGroupID(g.ID).SetCreatedAt(now.Add(-15 * time.Minute)).SaveX(ctx)
	svc := &Service{DB: db}
	const exactCmd = "lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data"

	// 1. 注入型 pool 名称在 track 时即被拒绝，且不创建待办
	for _, badPool := range []string{"pve/data;id", "-pve/data", "../data", "pve/data$(id)", "pve"} {
		args := json.RawMessage(`{"host":"` + a.ID.String() + `","key":"thin-bad","title":"thin 池满","detail":"测试","severity":"high","status":"open","risk_target":{"kind":"thin_pool","pool":"` + badPool + `"}}`)
		if _, err := svc.track(ctx, session, args); err == nil {
			t.Fatalf("非法 pool %q 应被拒绝", badPool)
		}
	}
	if db.Finding.Query().CountX(ctx) != 0 {
		t.Fatal("被拒绝的 track 不应写入待办")
	}

	// 2. 首次有效观测：绑定 risk_target 到当前主机并记录 RiskSince（单次不升级）
	c1Fresh := db.Command.Create().SetAssetID(a.ID).SetKind("exec").SetCmd(exactCmd).SetStatus("succeeded").SetExitCode(0).SetCreatedAt(now.Add(-2 * time.Minute)).SetCompletedAt(now.Add(-90 * time.Second)).SetStdout("  twi-aotz-- 85.75 6.90\n").SaveX(ctx)
	args1 := json.RawMessage(`{"host":"` + a.ID.String() + `","key":"thin-pve-data","title":"thin 池容量压力","detail":"数据 85.75%","severity":"high","status":"open","next_step":"15 分钟后复查","risk_target":{"kind":"thin_pool","pool":"pve/data"},"evidence_commands":["` + c1Fresh.ID.String() + `"]}`)
	if _, err := svc.track(ctx, session, args1); err != nil {
		t.Fatalf("首次登记 thin_pool 待办失败: %v", err)
	}
	f := db.Finding.Query().OnlyX(ctx)
	w := readFindingWork(f)
	if w.RiskTarget == nil || w.RiskTarget.Kind != "thin_pool" || w.RiskTarget.Pool != "pve/data" || w.RiskTarget.AssetID != a.ID {
		t.Fatalf("risk_target 绑定错误: %+v", w.RiskTarget)
	}
	if w.RiskKind != "thin_pool_pressure" || w.RiskSince == nil || w.EscalatedAt != nil {
		t.Fatalf("首次压力观测状态错误: %+v", w)
	}

	// 3. 禁止变更已绑定的存储池目标（防止切换健康池伪造恢复）
	rebind := json.RawMessage(`{"host":"` + a.ID.String() + `","key":"thin-pve-data","title":"thin 池容量压力","detail":"改目标","severity":"high","status":"open","risk_target":{"kind":"thin_pool","pool":"pve/other"}}`)
	if _, err := svc.track(ctx, session, rebind); err == nil {
		t.Fatal("已绑定的 thin_pool 目标不允许变更")
	}

	// 4. 持续超过 10 分钟后的第二次压力回执触发升级并落审计
	prior := now.Add(-11 * time.Minute)
	w.RiskSince = &prior
	w.RiskObservedAt = &prior
	f = db.Finding.UpdateOneID(f.ID).SetWork(findings.EncodeWork(w)).SaveX(ctx)
	c2 := db.Command.Create().SetAssetID(a.ID).SetKind("exec").SetCmd(exactCmd).SetStatus("succeeded").SetExitCode(0).SetCreatedAt(now.Add(-40 * time.Second)).SetCompletedAt(now.Add(-30 * time.Second)).SetStdout("  twi-aotz-- 86.10 7.00\n").SaveX(ctx)
	args2 := json.RawMessage(`{"host":"` + a.ID.String() + `","key":"thin-pve-data","title":"thin 池持续压力","detail":"数据 86.10%","severity":"high","status":"open","next_step":"持续跟进","risk_target":{"kind":"thin_pool","pool":"pve/data"},"evidence_commands":["` + c2.ID.String() + `"]}`)
	if _, err := svc.track(ctx, session, args2); err != nil {
		t.Fatalf("持续压力升级失败: %v", err)
	}
	f = db.Finding.GetX(ctx, f.ID)
	w = readFindingWork(f)
	if w.EscalatedAt == nil || w.RiskKind != "thin_pool_pressure" || f.WorkOwner != "ai" {
		t.Fatalf("持续压力未升级或丢失 AI 归属: owner=%s work=%+v", f.WorkOwner, w)
	}
	if n := db.AuditLog.Query().Where(auditlog.ActionEQ("finding_risk_escalated")).CountX(ctx); n != 1 {
		t.Fatalf("应记录一次升级审计，实际 %d", n)
	}

	// 5. 低于 85%（84.99 / 6.80）回执触发恢复并清除升级状态
	c3 := db.Command.Create().SetAssetID(a.ID).SetKind("exec").SetCmd(exactCmd).SetStatus("succeeded").SetExitCode(0).SetCreatedAt(now.Add(-10 * time.Second)).SetCompletedAt(now.Add(-5 * time.Second)).SetStdout("  twi-aotz-- 84.99 6.80\n").SaveX(ctx)
	args3 := json.RawMessage(`{"host":"` + a.ID.String() + `","key":"thin-pve-data","title":"thin 池已恢复","detail":"数据 84.99%","severity":"medium","status":"open","next_step":"继续观察","evidence_commands":["` + c3.ID.String() + `"]}`)
	if _, err := svc.track(ctx, session, args3); err != nil {
		t.Fatalf("恢复观测更新失败: %v", err)
	}
	f = db.Finding.GetX(ctx, f.ID)
	w = readFindingWork(f)
	if w.RiskKind != "" || w.RiskSince != nil || w.EscalatedAt != nil || w.EscalationNotifiedAt != nil {
		t.Fatalf("恢复后未清除压力与升级状态: %+v", w)
	}
	if n := db.AuditLog.Query().Where(auditlog.ActionEQ("finding_risk_recovered")).CountX(ctx); n != 1 {
		t.Fatalf("应记录一次恢复审计，实际 %d", n)
	}
}

func TestFindingRiskV3PlanEscalationNotifyResolveAndRecur(t *testing.T) {
	for _, tc := range []struct {
		name           string
		riskTargetJSON string
		probeCmd       string
		pressureOut    string
		healthyOut     string
		wantNoticeSub  []string
	}{
		{
			name:           "disk_root",
			riskTargetJSON: `{"kind":"disk_root"}`,
			probeCmd:       "df -P /",
			pressureOut:    findingDiskHeader + "/dev/root 1000 960 40 96% /\n",
			healthyOut:     findingDiskHeader + "/dev/root 1000 500 500 50% /\n",
			wantNoticeSub:  []string{"根分区持续容量压力", "v3-host"},
		},
		{
			name:           "memory",
			riskTargetJSON: `{"kind":"memory"}`,
			probeCmd:       "free -b",
			pressureOut:    findingMemoryHeader + "Mem: 16000000000 15000000000 500000000 0 500000000 1000000000\nSwap: 16000000000 15500000000 500000000\n",
			healthyOut:     findingMemoryHeader + "Mem: 16000000000 4000000000 10000000000 0 2000000000 12000000000\nSwap: 16000000000 100000000 15900000000\n",
			wantNoticeSub:  []string{"内存与交换空间持续压力", "v3-host"},
		},
		{
			name:           "thin_pool",
			riskTargetJSON: `{"kind":"thin_pool","pool":"pve/data"}`,
			probeCmd:       "lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data",
			pressureOut:    "  twi-aotz-- 85.75 6.90\n",
			healthyOut:     "  twi-aotz-- 70.10 5.40\n",
			wantNoticeSub:  []string{"pve/data", "85.75%", "6.90%", "v3-host"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, db := testdb.New(t)
			now := time.Now().UTC().Truncate(time.Microsecond)
			g := db.Group.Create().SetName("v3-" + tc.name).SaveX(ctx)
			a := db.Asset.Create().SetHostname("v3-host").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
			session := db.AgentSession.Create().SetKind("task").SetInitiator("system").SetModel("test").SetStatus("running").SetGroupID(g.ID).SetCreatedAt(now.Add(-20 * time.Minute)).SaveX(ctx)

			svc := &Service{
				DB: db,
				// 注入能力求值，使 saveFindingPlanWith 产出生产同款的 Version=3 计划
				FindingPlanCapabilitiesTx: func(_ context.Context, _ *ent.Client, _ *ent.AgentSession, _ *ent.Finding, _, _ string, _ bool) (findings.RepairCapabilities, error) {
					return findings.RepairCapabilities{Status: "policy_required", Reason: "no grant"}, nil
				},
				ReviewFinding: func(_ context.Context, _ *ent.AgentSession, _ *ent.Finding, _ []*ent.Command, _ findings.Resolution) (bool, string, error) {
					return true, "ok", nil
				},
			}

			var sent atomic.Int64
			captured := make(chan notify.Text, 4)
			hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				sent.Add(1)
				var msg notify.Text
				if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
					t.Error(err)
				}
				captured <- msg
			}))
			defer hook.Close()
			settings := &notify.Settings{DB: db, Default: notify.Target{URL: hook.URL, Format: "generic", LinkBase: "https://console.invalid"}}
			if err := settings.Save(ctx, settings.Default); err != nil {
				t.Fatal(err)
			}
			db.Setting.UpdateOneID("notify").SetUpdatedAt(now.Add(-time.Hour)).ExecX(ctx)
			notifier := &notify.Notifier{DB: db, Settings: settings, Client: &http.Client{Timeout: time.Second}}

			makeCmd := func(cmd, out string, at time.Time) *ent.Command {
				return db.Command.Create().SetAssetID(a.ID).SetKind("exec").SetCmd(cmd).SetStatus("succeeded").SetExitCode(0).
					SetCreatedAt(at.Add(-time.Second)).SetCompletedAt(at).SetStdout(out).SaveX(ctx)
			}

			// 1. 首次登记写入 v3 计划
			c1 := makeCmd(tc.probeCmd, tc.pressureOut, now.Add(-3*time.Minute))
			args1 := json.RawMessage(`{"host":"` + a.ID.String() + `","key":"cap-` + tc.name + `","title":"容量压力","detail":"首测高压","severity":"high","status":"open","risk_target":` + tc.riskTargetJSON + `,"evidence_commands":["` + c1.ID.String() + `"]}`)
			if _, err := svc.track(ctx, session, args1); err != nil {
				t.Fatalf("首次 track 失败: %v", err)
			}
			f := db.Finding.Query().OnlyX(ctx)
			w := readFindingWork(f)
			if w.Version != 3 || w.RiskKind == "" || w.EscalatedAt != nil {
				t.Fatalf("应产出 v3 且未升级: %+v", w)
			}

			// 2. 持续 11 分钟后二次高压触发升级，SweepFindings 必须真正发出一条
			prior := now.Add(-12 * time.Minute)
			w.RiskSince = &prior
			w.RiskObservedAt = &prior
			db.Finding.UpdateOneID(f.ID).SetWork(findings.EncodeWork(w)).ExecX(ctx)
			c2 := makeCmd(tc.probeCmd, tc.pressureOut, now.Add(-2*time.Minute))
			args2 := json.RawMessage(`{"host":"` + a.ID.String() + `","key":"cap-` + tc.name + `","title":"容量压力","detail":"持续高压","severity":"high","status":"open","evidence_commands":["` + c2.ID.String() + `"]}`)
			if _, err := svc.track(ctx, session, args2); err != nil {
				t.Fatalf("升级 track 失败: %v", err)
			}
			w = readFindingWork(db.Finding.GetX(ctx, f.ID))
			if w.Version != 3 || w.EscalatedAt == nil {
				t.Fatalf("应为 v3 且已升级: %+v", w)
			}
			if err := notifier.SweepFindings(ctx); err != nil {
				t.Fatalf("SweepFindings 失败: %v", err)
			}
			if sent.Load() != 1 {
				t.Fatalf("v3 升级后应发出 1 条通知，实际 %d", sent.Load())
			}
			msg1 := <-captured
			for _, sub := range tc.wantNoticeSub {
				if !strings.Contains(msg1.Body, sub) {
					t.Fatalf("通知正文缺少 %q: %+v", sub, msg1)
				}
			}
			w = readFindingWork(db.Finding.GetX(ctx, f.ID))
			if w.EscalationNotifiedAt == nil || w.RiskNotifiedAt == nil {
				t.Fatalf("推送后应写入通知时刻: %+v", w)
			}

			// 3. 结案校验：缺少探针或仍高压均拒绝，并在报错中写明命令；带正常探针则结案并清风险标记
			unrelated := makeCmd("uptime", "up 10 days\n", now.Add(-90*time.Second))
			resolveMissing := json.RawMessage(`{"host":"` + a.ID.String() + `","key":"cap-` + tc.name + `","title":"已恢复","detail":"无探针","severity":"low","status":"resolved","evidence_commands":["` + unrelated.ID.String() + `"]}`)
			if _, err := svc.track(ctx, session, resolveMissing); err == nil || !strings.Contains(err.Error(), tc.probeCmd) {
				t.Fatalf("缺少目标探针应拒绝并写明命令 %q，实际: %v", tc.probeCmd, err)
			}
			stillHot := makeCmd(tc.probeCmd, tc.pressureOut, now.Add(-80*time.Second))
			resolveHot := json.RawMessage(`{"host":"` + a.ID.String() + `","key":"cap-` + tc.name + `","title":"已恢复","detail":"仍高压","severity":"low","status":"resolved","evidence_commands":["` + stillHot.ID.String() + `"]}`)
			if _, err := svc.track(ctx, session, resolveHot); err == nil || !strings.Contains(err.Error(), tc.probeCmd) {
				t.Fatalf("读数仍高压应拒绝并写明命令 %q，实际: %v", tc.probeCmd, err)
			}
			healthy := makeCmd(tc.probeCmd, tc.healthyOut, now.Add(-60*time.Second))
			resolveOK := json.RawMessage(`{"host":"` + a.ID.String() + `","key":"cap-` + tc.name + `","title":"已恢复","detail":"已恢复正常","severity":"low","status":"resolved","evidence_commands":["` + healthy.ID.String() + `"]}`)
			if _, err := svc.track(ctx, session, resolveOK); err != nil {
				t.Fatalf("带正常探针结案应成功: %v", err)
			}
			resolved := db.Finding.GetX(ctx, f.ID)
			w = readFindingWork(resolved)
			if resolved.Status != "resolved" || w.Version != 3 || w.RiskKind != "" || w.RiskSince != nil || w.EscalatedAt != nil || w.EscalationNotifiedAt != nil || w.RiskNotifiedAt != nil {
				t.Fatalf("结案未清风险/升级标记或降级版本: status=%s work=%+v", resolved.Status, w)
			}

			// 4. 结案后再复发：重开 → 持续高压 → 必须能再推一次
			c3 := makeCmd(tc.probeCmd, tc.pressureOut, now.Add(-40*time.Second))
			reopen1 := json.RawMessage(`{"host":"` + a.ID.String() + `","key":"cap-` + tc.name + `","title":"容量压力复发","detail":"复发首测","severity":"high","status":"open","evidence_commands":["` + c3.ID.String() + `"]}`)
			if _, err := svc.track(ctx, session, reopen1); err != nil {
				t.Fatalf("复发重开失败: %v", err)
			}
			f = db.Finding.GetX(ctx, f.ID)
			w = readFindingWork(f)
			prior2 := now.Add(-11 * time.Minute)
			w.RiskSince = &prior2
			w.RiskObservedAt = &prior2
			db.Finding.UpdateOneID(f.ID).SetWork(findings.EncodeWork(w)).ExecX(ctx)
			c4 := makeCmd(tc.probeCmd, tc.pressureOut, now.Add(-10*time.Second))
			reopen2 := json.RawMessage(`{"host":"` + a.ID.String() + `","key":"cap-` + tc.name + `","title":"容量压力复发","detail":"复发持续","severity":"high","status":"open","evidence_commands":["` + c4.ID.String() + `"]}`)
			if _, err := svc.track(ctx, session, reopen2); err != nil {
				t.Fatalf("复发升级失败: %v", err)
			}
			if err := notifier.SweepFindings(ctx); err != nil {
				t.Fatalf("复发后 SweepFindings 失败: %v", err)
			}
			if sent.Load() != 2 {
				t.Fatalf("已推过→结案→再复发应再推一次，实际 sent=%d", sent.Load())
			}
		})
	}
}

func TestFindingRiskGapResetAnd24hCooldown(t *testing.T) {
	const exactCmd = "lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data"
	const pressureOut = "  twi-aotz-- 86.50 7.10\n"
	const healthyOut = "  twi-aotz-- 70.00 5.00\n"

	newEnv := func(t *testing.T) (context.Context, *ent.Client, *ent.Asset, *ent.AgentSession, *Service, *notify.Notifier, *atomic.Int64, time.Time) {
		t.Helper()
		ctx, db := testdb.New(t)
		now := time.Now().UTC().Truncate(time.Microsecond)
		g := db.Group.Create().SetName("gap").SaveX(ctx)
		a := db.Asset.Create().SetHostname("gap-host").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
		session := db.AgentSession.Create().SetKind("task").SetInitiator("system").SetModel("test").SetStatus("running").SetGroupID(g.ID).SetCreatedAt(now.Add(-20 * time.Minute)).SaveX(ctx)
		var sent atomic.Int64
		hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { sent.Add(1) }))
		t.Cleanup(hook.Close)
		settings := &notify.Settings{DB: db, Default: notify.Target{URL: hook.URL, Format: "generic"}}
		if err := settings.Save(ctx, settings.Default); err != nil {
			t.Fatal(err)
		}
		db.Setting.UpdateOneID("notify").SetUpdatedAt(now.Add(-48 * time.Hour)).ExecX(ctx)
		return ctx, db, a, session, &Service{DB: db}, &notify.Notifier{DB: db, Settings: settings, Client: &http.Client{Timeout: time.Second}}, &sent, now
	}

	t.Run("unnotified_gap_clears_stale_escalation_and_renotifies", func(t *testing.T) {
		ctx, db, a, session, svc, notifier, sent, now := newEnv(t)
		oldSince := now.Add(-3*time.Hour - 15*time.Minute)
		oldObs := now.Add(-3 * time.Hour)
		w := findings.Work{
			Version: 2, RiskKind: "thin_pool_pressure",
			RiskTarget:     &findings.RiskTarget{Kind: "thin_pool", Pool: "pve/data", AssetID: a.ID},
			RiskSince:      &oldSince,
			RiskObservedAt: &oldObs,
			EscalatedAt:    &oldObs, // 旧升级未通知且观测断档超 2 小时
		}
		f := db.Finding.Create().SetGroupID(session.GroupID).SetAssetID(a.ID).SetKey("thin").SetTitle("thin").SetWork(findings.EncodeWork(w)).SaveX(ctx)
		c1 := db.Command.Create().SetAssetID(a.ID).SetKind("exec").SetCmd(exactCmd).SetStatus("succeeded").SetExitCode(0).
			SetCreatedAt(now.Add(-2 * time.Minute)).SetCompletedAt(now.Add(-90 * time.Second)).SetStdout(pressureOut).SaveX(ctx)
		if err := svc.saveFindingPlan(ctx, session, f, "继续观察", "", []uuid.UUID{c1.ID}); err != nil {
			t.Fatal(err)
		}
		f = db.Finding.GetX(ctx, f.ID)
		got := readFindingWork(f)
		if got.EscalatedAt != nil || got.EscalationNotifiedAt != nil || got.RiskSince == nil || !got.RiskSince.Equal(*c1.CompletedAt) {
			t.Fatalf("断档超 2 小时重起算 RiskSince 时须同步清旧 EscalatedAt: %+v", got)
		}
		if n := db.AuditLog.Query().Where(auditlog.ActionEQ("finding_risk_recovered")).CountX(ctx); n != 0 {
			t.Fatalf("高压断档重置不应误记恢复审计，实际 %d", n)
		}
		// 持续 11 分钟后可正常升级并通知
		prior := now.Add(-11 * time.Minute)
		got.RiskSince = &prior
		got.RiskObservedAt = &prior
		f = db.Finding.UpdateOneID(f.ID).SetWork(findings.EncodeWork(got)).SaveX(ctx)
		c2 := db.Command.Create().SetAssetID(a.ID).SetKind("exec").SetCmd(exactCmd).SetStatus("succeeded").SetExitCode(0).
			SetCreatedAt(now.Add(-20 * time.Second)).SetCompletedAt(now.Add(-10 * time.Second)).SetStdout(pressureOut).SaveX(ctx)
		if err := svc.saveFindingPlan(ctx, session, f, "确认持续", "", []uuid.UUID{c2.ID}); err != nil {
			t.Fatal(err)
		}
		if err := notifier.SweepFindings(ctx); err != nil {
			t.Fatal(err)
		}
		if sent.Load() != 1 {
			t.Fatalf("清除旧未发升级后新一轮持续压力应能通知，实际 sent=%d", sent.Load())
		}
	})

	t.Run("notified_unrecovered_gap_suppresses_within_24h_and_allows_after_recovery_or_24h", func(t *testing.T) {
		ctx, db, a, session, svc, notifier, sent, now := newEnv(t)
		oldSince := now.Add(-4*time.Hour - 15*time.Minute)
		oldObs := now.Add(-4 * time.Hour)
		w := findings.Work{
			Version: 2, RiskKind: "thin_pool_pressure",
			RiskTarget:           &findings.RiskTarget{Kind: "thin_pool", Pool: "pve/data", AssetID: a.ID},
			RiskSince:            &oldSince,
			RiskObservedAt:       &oldObs,
			EscalatedAt:          &oldObs,
			EscalationNotifiedAt: &oldObs, // 4 小时前已推送（兼容旧行未写 RiskNotifiedAt 的场景）
		}
		f := db.Finding.Create().SetGroupID(session.GroupID).SetAssetID(a.ID).SetKey("thin").SetTitle("thin").SetWork(findings.EncodeWork(w)).SaveX(ctx)

		// 1. 断档 4 小时仍高压：重置 RiskSince、清 EscalatedAt/EscalationNotifiedAt，保留 24h 冷却，不刷屏
		c1 := db.Command.Create().SetAssetID(a.ID).SetKind("exec").SetCmd(exactCmd).SetStatus("succeeded").SetExitCode(0).
			SetCreatedAt(now.Add(-2 * time.Minute)).SetCompletedAt(now.Add(-90 * time.Second)).SetStdout(pressureOut).SaveX(ctx)
		if err := svc.saveFindingPlan(ctx, session, f, "复查", "", []uuid.UUID{c1.ID}); err != nil {
			t.Fatal(err)
		}
		f = db.Finding.GetX(ctx, f.ID)
		got := readFindingWork(f)
		if got.EscalatedAt != nil || got.EscalationNotifiedAt != nil || got.RiskNotifiedAt == nil || !got.RiskNotifiedAt.Equal(oldObs) {
			t.Fatalf("已通知断档应清 EscalatedAt/EscalationNotifiedAt 并保留 RiskNotifiedAt: %+v", got)
		}
		if f.WorkNextCheckAt != nil && f.WorkNextCheckAt.Before(now.Add(30*time.Minute)) {
			t.Fatalf("24 小时冷却期内不应缩回 15 分钟轮询: %v", f.WorkNextCheckAt)
		}
		// 即使再持续 11 分钟，仍在 24 小时冷却期内，不应升级重推
		prior := now.Add(-11 * time.Minute)
		got.RiskSince = &prior
		got.RiskObservedAt = &prior
		f = db.Finding.UpdateOneID(f.ID).SetWork(findings.EncodeWork(got)).SaveX(ctx)
		c2 := db.Command.Create().SetAssetID(a.ID).SetKind("exec").SetCmd(exactCmd).SetStatus("succeeded").SetExitCode(0).
			SetCreatedAt(now.Add(-70 * time.Second)).SetCompletedAt(now.Add(-60 * time.Second)).SetStdout(pressureOut).SaveX(ctx)
		if err := svc.saveFindingPlan(ctx, session, f, "冷却内再查", "", []uuid.UUID{c2.ID}); err != nil {
			t.Fatal(err)
		}
		f = db.Finding.GetX(ctx, f.ID)
		got = readFindingWork(f)
		if got.EscalatedAt != nil {
			t.Fatalf("24 小时冷却期内未恢复不应重升: %+v", got)
		}
		if err := notifier.SweepFindings(ctx); err != nil {
			t.Fatal(err)
		}
		if sent.Load() != 0 {
			t.Fatalf("24 小时内不应重推，实际 sent=%d", sent.Load())
		}

		// 2. 读到恢复后清零 RiskNotifiedAt，随后即使仍在原 24 小时内再次高压也照常升级推送
		cHeal := db.Command.Create().SetAssetID(a.ID).SetKind("exec").SetCmd(exactCmd).SetStatus("succeeded").SetExitCode(0).
			SetCreatedAt(now.Add(-50 * time.Second)).SetCompletedAt(now.Add(-45 * time.Second)).SetStdout(healthyOut).SaveX(ctx)
		if err := svc.saveFindingPlan(ctx, session, f, "已恢复", "", []uuid.UUID{cHeal.ID}); err != nil {
			t.Fatal(err)
		}
		f = db.Finding.GetX(ctx, f.ID)
		got = readFindingWork(f)
		if got.RiskNotifiedAt != nil || got.RiskKind != "" {
			t.Fatalf("恢复后须清零 RiskNotifiedAt 与 RiskKind: %+v", got)
		}
		cAgain1 := db.Command.Create().SetAssetID(a.ID).SetKind("exec").SetCmd(exactCmd).SetStatus("succeeded").SetExitCode(0).
			SetCreatedAt(now.Add(-35 * time.Second)).SetCompletedAt(now.Add(-30 * time.Second)).SetStdout(pressureOut).SaveX(ctx)
		if err := svc.saveFindingPlan(ctx, session, f, "再次高压", "", []uuid.UUID{cAgain1.ID}); err != nil {
			t.Fatal(err)
		}
		f = db.Finding.GetX(ctx, f.ID)
		got = readFindingWork(f)
		prior2 := now.Add(-11 * time.Minute)
		got.RiskSince = &prior2
		got.RiskObservedAt = &prior2
		f = db.Finding.UpdateOneID(f.ID).SetWork(findings.EncodeWork(got)).SaveX(ctx)
		cAgain2 := db.Command.Create().SetAssetID(a.ID).SetKind("exec").SetCmd(exactCmd).SetStatus("succeeded").SetExitCode(0).
			SetCreatedAt(now.Add(-15 * time.Second)).SetCompletedAt(now.Add(-10 * time.Second)).SetStdout(pressureOut).SaveX(ctx)
		if err := svc.saveFindingPlan(ctx, session, f, "再次持续高压", "", []uuid.UUID{cAgain2.ID}); err != nil {
			t.Fatal(err)
		}
		if err := notifier.SweepFindings(ctx); err != nil {
			t.Fatal(err)
		}
		if sent.Load() != 1 {
			t.Fatalf("恢复后再次高压应立即照常推送，实际 sent=%d", sent.Load())
		}

		// 3. 未恢复但超过 24 小时冷却后，可再次升级提醒
		f = db.Finding.GetX(ctx, f.ID)
		got = readFindingWork(f)
		over24h := now.Add(-25 * time.Hour)
		got.RiskNotifiedAt = &over24h
		got.EscalatedAt = nil
		got.EscalationNotifiedAt = nil
		prior3 := now.Add(-11 * time.Minute)
		got.RiskSince = &prior3
		got.RiskObservedAt = &prior3
		f = db.Finding.UpdateOneID(f.ID).SetWork(findings.EncodeWork(got)).SaveX(ctx)
		cAfter24h := db.Command.Create().SetAssetID(a.ID).SetKind("exec").SetCmd(exactCmd).SetStatus("succeeded").SetExitCode(0).
			SetCreatedAt(now.Add(-5 * time.Second)).SetCompletedAt(now.Add(-2 * time.Second)).SetStdout(pressureOut).SaveX(ctx)
		if err := svc.saveFindingPlan(ctx, session, f, "超24h仍高压", "", []uuid.UUID{cAfter24h.ID}); err != nil {
			t.Fatal(err)
		}
		if err := notifier.SweepFindings(ctx); err != nil {
			t.Fatal(err)
		}
		if sent.Load() != 2 {
			t.Fatalf("超过 24 小时冷却仍高压应允许重推，实际 sent=%d", sent.Load())
		}
	})
}

func TestFindingRiskTargetDuplicatePrevention(t *testing.T) {
	for _, tc := range []struct {
		name           string
		firstKey       string
		secondKey      string
		riskTargetJSON string
		autoTitle      string
		probeCmd       string
		pressureOut    string
		healthyOut     string
	}{
		{
			name:           "disk_root",
			firstKey:       "capacity-host-root",
			secondKey:      "capacity-host-root-dup",
			riskTargetJSON: `{"kind":"disk_root"}`,
			autoTitle:      "根分区空间不足",
			probeCmd:       "df -P /",
			pressureOut:    findingDiskHeader + "/dev/root 1000 960 40 96% /\n",
			healthyOut:     findingDiskHeader + "/dev/root 1000 500 500 50% /\n",
		},
		{
			name:           "memory",
			firstKey:       "capacity-host-mem",
			secondKey:      "capacity-host-mem-dup",
			riskTargetJSON: `{"kind":"memory"}`,
			autoTitle:      "内存与 swap 压力",
			probeCmd:       "free -b",
			pressureOut:    findingMemoryHeader + "Mem: 16000000000 15000000000 500000000 0 500000000 1000000000\nSwap: 16000000000 15500000000 500000000\n",
			healthyOut:     findingMemoryHeader + "Mem: 16000000000 4000000000 10000000000 0 2000000000 12000000000\nSwap: 16000000000 100000000 15900000000\n",
		},
		{
			name:           "thin_pool",
			firstKey:       "capacity-host-pve-data",
			secondKey:      "capacity-host-pve-data-dup",
			riskTargetJSON: `{"kind":"thin_pool","pool":"pve/data"}`,
			probeCmd:       "lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data",
			pressureOut:    "  twi-aotz-- 85.75 6.90\n",
			healthyOut:     "  twi-aotz-- 70.10 5.40\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, db := testdb.New(t)
			now := time.Now().UTC().Truncate(time.Microsecond)
			g := db.Group.Create().SetName("dup-" + tc.name).SaveX(ctx)
			a := db.Asset.Create().SetHostname("dup-host").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
			session := db.AgentSession.Create().SetKind("task").SetInitiator("system").SetModel("test").SetStatus("running").SetGroupID(g.ID).SetCreatedAt(now.Add(-10 * time.Minute)).SaveX(ctx)
			svc := &Service{
				DB: db,
				ReviewFinding: func(_ context.Context, _ *ent.AgentSession, _ *ent.Finding, _ []*ent.Command, _ findings.Resolution) (bool, string, error) {
					return true, "ok", nil
				},
			}

			// 1. 第一条显式绑定成功
			firstArgs := json.RawMessage(`{"host":"` + a.ID.String() + `","key":"` + tc.firstKey + `","title":"首次登记","detail":"测试","severity":"high","status":"open","risk_target":` + tc.riskTargetJSON + `}`)
			if _, err := svc.track(ctx, session, firstArgs); err != nil {
				t.Fatalf("第一条登记失败: %v", err)
			}

			// 2. 第二条显式绑定同一目标被拒，且报错指出已有待办 key
			dupArgs := json.RawMessage(`{"host":"` + a.ID.String() + `","key":"` + tc.secondKey + `","title":"重复登记","detail":"测试","severity":"high","status":"open","risk_target":` + tc.riskTargetJSON + `}`)
			if _, err := svc.track(ctx, session, dupArgs); err == nil || !strings.Contains(err.Error(), tc.firstKey) {
				t.Fatalf("重复显式绑定应报错并包含已有 key %q，实际: %v", tc.firstKey, err)
			}

			// 3. 同一条幂等更新仍允许
			if _, err := svc.track(ctx, session, firstArgs); err != nil {
				t.Fatalf("同条幂等更新不应被误拒: %v", err)
			}

			// 4. thin_pool 的不同存储池互不冲突
			if tc.name == "thin_pool" {
				otherPoolArgs := json.RawMessage(`{"host":"` + a.ID.String() + `","key":"capacity-host-pve-other","title":"另一存储池","detail":"测试","severity":"high","status":"open","risk_target":{"kind":"thin_pool","pool":"pve/other"}}`)
				if _, err := svc.track(ctx, session, otherPoolArgs); err != nil {
					t.Fatalf("同主机不同存储池应允许登记: %v", err)
				}
			}

			// 5. 按标题自动绑定遇到已有未结同目标时静默不绑
			if tc.autoTitle != "" {
				c := db.Command.Create().SetAssetID(a.ID).SetKind("exec").SetCmd(tc.probeCmd).SetStatus("succeeded").SetExitCode(0).
					SetCreatedAt(now.Add(-2 * time.Minute)).SetCompletedAt(now.Add(-time.Minute)).SetStdout(tc.pressureOut).SaveX(ctx)
				autoArgs := json.RawMessage(`{"host":"` + a.ID.String() + `","key":"auto-dup","title":"` + tc.autoTitle + `","detail":"` + tc.autoTitle + `","severity":"high","status":"open","evidence_commands":["` + c.ID.String() + `"]}`)
				if _, err := svc.track(ctx, session, autoArgs); err != nil {
					t.Fatalf("按标题自动绑定遇冲突应静默不绑而非报错: %v", err)
				}
				rows := db.Finding.Query().AllX(ctx)
				for _, r := range rows {
					if r.Key == "auto-dup" {
						w := readFindingWork(r)
						if w.RiskTarget != nil || w.RiskKind != "" {
							t.Fatalf("重复标题待办不应绑定同目标: %+v", w)
						}
					}
				}
			}

			// 6. 第一条结案后，允许新建绑定同一目标的待办
			cHealthy := db.Command.Create().SetAssetID(a.ID).SetKind("exec").SetCmd(tc.probeCmd).SetStatus("succeeded").SetExitCode(0).
				SetCreatedAt(now.Add(-30 * time.Second)).SetCompletedAt(now.Add(-20 * time.Second)).SetStdout(tc.healthyOut).SaveX(ctx)
			resolveFirst := json.RawMessage(`{"host":"` + a.ID.String() + `","key":"` + tc.firstKey + `","title":"已恢复","detail":"恢复","severity":"low","status":"resolved","evidence_commands":["` + cHealthy.ID.String() + `"]}`)
			if _, err := svc.track(ctx, session, resolveFirst); err != nil {
				t.Fatalf("第一条结案失败: %v", err)
			}
			if _, err := svc.track(ctx, session, dupArgs); err != nil {
				t.Fatalf("旧待办结案后应允许新待办绑定同一目标: %v", err)
			}
		})
	}
}

func TestFindingRiskThinPoolHealthBitDEscalatesAndNotifies(t *testing.T) {
	const exactCmd = "lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data"
	for _, tc := range []struct {
		name     string
		out      string
		wantNote string
		wantPct  []string
	}{
		{"out_of_data_D", "  twi-aotzD- 80.00 10.00\n", "数据空间已耗尽", []string{"80.00%", "10.00%"}},
		{"metadata_ro_M", "  twi-aotzM- 50.00 60.00\n", "元数据异常", []string{"50.00%", "60.00%"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, db := testdb.New(t)
			now := time.Now().UTC().Truncate(time.Microsecond)
			g := db.Group.Create().SetName("health-" + tc.name).SaveX(ctx)
			a := db.Asset.Create().SetHostname("pve-health").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
			session := db.AgentSession.Create().SetKind("task").SetInitiator("system").SetModel("test").SetStatus("running").SetGroupID(g.ID).SetCreatedAt(now.Add(-20 * time.Minute)).SaveX(ctx)
			svc := &Service{
				DB: db,
				FindingPlanCapabilitiesTx: func(_ context.Context, _ *ent.Client, _ *ent.AgentSession, _ *ent.Finding, _, _ string, _ bool) (findings.RepairCapabilities, error) {
					return findings.RepairCapabilities{Status: "policy_required", Reason: "no grant"}, nil
				},
			}
			var sent atomic.Int64
			captured := make(chan notify.Text, 2)
			hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				sent.Add(1)
				var msg notify.Text
				if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
					t.Error(err)
				}
				captured <- msg
			}))
			defer hook.Close()
			settings := &notify.Settings{DB: db, Default: notify.Target{URL: hook.URL, Format: "generic"}}
			if err := settings.Save(ctx, settings.Default); err != nil {
				t.Fatal(err)
			}
			db.Setting.UpdateOneID("notify").SetUpdatedAt(now.Add(-time.Hour)).ExecX(ctx)
			notifier := &notify.Notifier{DB: db, Settings: settings, Client: &http.Client{Timeout: time.Second}}

			c1 := db.Command.Create().SetAssetID(a.ID).SetKind("exec").SetCmd(exactCmd).SetStatus("succeeded").SetExitCode(0).
				SetCreatedAt(now.Add(-2 * time.Minute)).SetCompletedAt(now.Add(-90 * time.Second)).SetStdout(tc.out).SaveX(ctx)
			args1 := json.RawMessage(`{"host":"` + a.ID.String() + `","key":"cap-thin-health","title":"thin 池健康异常","detail":"低于 85% 但健康位异常","severity":"high","status":"open","risk_target":{"kind":"thin_pool","pool":"pve/data"},"evidence_commands":["` + c1.ID.String() + `"]}`)
			if _, err := svc.track(ctx, session, args1); err != nil {
				t.Fatalf("首次登记失败: %v", err)
			}
			f := db.Finding.Query().OnlyX(ctx)
			w := readFindingWork(f)
			if w.RiskKind != "thin_pool_pressure" || w.RiskSince == nil {
				t.Fatalf("健康位 %s 应直接判为压力: %+v", tc.name, w)
			}
			prior := now.Add(-11 * time.Minute)
			w.RiskSince = &prior
			w.RiskObservedAt = &prior
			db.Finding.UpdateOneID(f.ID).SetWork(findings.EncodeWork(w)).ExecX(ctx)
			c2 := db.Command.Create().SetAssetID(a.ID).SetKind("exec").SetCmd(exactCmd).SetStatus("succeeded").SetExitCode(0).
				SetCreatedAt(now.Add(-20 * time.Second)).SetCompletedAt(now.Add(-10 * time.Second)).SetStdout(tc.out).SaveX(ctx)
			args2 := json.RawMessage(`{"host":"` + a.ID.String() + `","key":"cap-thin-health","title":"thin 池健康异常","detail":"持续异常","severity":"high","status":"open","evidence_commands":["` + c2.ID.String() + `"]}`)
			if _, err := svc.track(ctx, session, args2); err != nil {
				t.Fatalf("升级登记失败: %v", err)
			}
			if err := notifier.SweepFindings(ctx); err != nil {
				t.Fatalf("SweepFindings 失败: %v", err)
			}
			if sent.Load() != 1 {
				t.Fatalf("应推送 1 条通知，实际 %d", sent.Load())
			}
			msg := <-captured
			for _, want := range append([]string{"pve/data", tc.wantNote}, tc.wantPct...) {
				if !strings.Contains(msg.Body, want) {
					t.Fatalf("通知正文缺少 %q: %+v", want, msg)
				}
			}
		})
	}
}
