//go:build integration

package agentchat

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"

	"openxdr/server/ent"
	"openxdr/server/ent/finding"
	"openxdr/server/internal/auth"
	"openxdr/server/internal/commandgate"
	"openxdr/server/internal/findings"
	"openxdr/server/internal/repairpolicy"
	"openxdr/server/internal/testdb"
)

func openSecondEntClient(t *testing.T) *ent.Client {
	t.Helper()
	raw, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	client := ent.NewClient(ent.Driver(entsql.OpenDB(dialect.Postgres, raw)))
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// 覆盖 HANDOFF 缺陷 #1/#2/#3/#6 及草稿/已有/重开三类目标的计划状态机回归矩阵。
func TestTrackPlanBlockerStateMachineMatrix(t *testing.T) {
	t.Run("Bug1_上游恢复后省略blocker与depends_on拒绝沿用旧external_dependency并可转为policy_required", func(t *testing.T) {
		ctx, db := testdb.New(t)
		g := db.Group.Create().SetName("g").SaveX(ctx)
		a := db.Asset.Create().SetHostname("a").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
		session := db.AgentSession.Create().SetCreatedAt(time.Now().Add(-time.Minute)).SetKind("task").
			SetInitiator(commandgate.SystemActor).SetGroupID(g.ID).SetModel("m").SetStatus("running").SaveX(ctx)
		upstream := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("upstream").
			SetTitle("上游已恢复").SetStatus("resolved").SaveX(ctx)
		existing := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("disk-root-full").
			SetTitle("根盘使用率 96%").SetStatus("open").SetWorkOwner("ai").
			SetWork(findings.EncodeWork(findings.Work{
				Blocker:       "external_dependency",
				BlockerDetail: "已登记的上游依赖尚未确认恢复",
				RepairCommand: "apt-get clean",
				DependsOn:     []uuid.UUID{upstream.ID},
				Stage:         "blocked",
				Plan:          "等上游",
			})).SaveX(ctx)

		svc := productionTrackService(db)
		// 省略 blocker 和 depends_on：以前会静默落库旧 external_dependency + 空 BlockerDetail
		omitArgs := []byte(`{"host":"` + a.ID.String() + `","key":"disk-root-full","title":"根盘使用率 96%",` +
			`"detail":"df -P / 仍 96%","severity":"high","status":"open"}`)
		_, err := svc.tool(ctx, session, commandgate.Request{System: true}, "track", omitArgs)
		if err == nil || !strings.Contains(err.Error(), "policy_required") {
			t.Fatalf("省略 blocker 沿用已恢复依赖应拒绝并提示 policy_required，实际: %v", err)
		}

		// 按提示显式提交 policy_required：必须走通并与 Capabilities() 一致
		retryArgs := []byte(`{"host":"` + a.ID.String() + `","key":"disk-root-full","title":"根盘使用率 96%",` +
			`"detail":"df -P / 仍 96%","severity":"high","status":"open","blocker":"policy_required"}`)
		if _, err := svc.tool(ctx, session, commandgate.Request{System: true}, "track", retryArgs); err != nil {
			t.Fatalf("转为 policy_required 应成功: %v", err)
		}
		row := db.Finding.GetX(ctx, existing.ID)
		var w findings.Work
		if err := json.Unmarshal(row.Work, &w); err != nil {
			t.Fatal(err)
		}
		capState, err := (&repairpolicy.Store{DB: db}).Capabilities(ctx, g.ID, session.ID, row, "apt-get clean", "/")
		if err != nil {
			t.Fatal(err)
		}
		if w.Blocker != "policy_required" || w.BlockerDetail == "" || capState.Status != "policy_required" {
			t.Fatalf("落库与回查不一致: Work=%+v Capabilities=%+v", w, capState)
		}
	})

	t.Run("Bug2_省略blocker并提交空depends_on禁止删除最后一个依赖同时保留external_dependency", func(t *testing.T) {
		ctx, db := testdb.New(t)
		g := db.Group.Create().SetName("g").SaveX(ctx)
		a := db.Asset.Create().SetHostname("a").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
		session := db.AgentSession.Create().SetCreatedAt(time.Now().Add(-time.Minute)).SetKind("task").
			SetInitiator(commandgate.SystemActor).SetGroupID(g.ID).SetModel("m").SetStatus("running").SaveX(ctx)
		upstream := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("upstream").
			SetTitle("上游未恢复").SetStatus("open").SaveX(ctx)
		existing := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("disk-root-full").
			SetTitle("根盘使用率 96%").SetStatus("open").SetWorkOwner("ai").
			SetWork(findings.EncodeWork(findings.Work{
				Blocker:   "external_dependency",
				DependsOn: []uuid.UUID{upstream.ID},
				Stage:     "blocked",
				Plan:      "等上游",
			})).SaveX(ctx)

		svc := productionTrackService(db)
		clearArgs := []byte(`{"host":"` + a.ID.String() + `","key":"disk-root-full","title":"根盘使用率 96%",` +
			`"detail":"df -P / 仍 96%","severity":"high","status":"open","depends_on":[]}`)
		if _, err := svc.tool(ctx, session, commandgate.Request{System: true}, "track", clearArgs); err == nil {
			t.Fatal("清空 depends_on 却保留了 external_dependency")
		}
		// 同时验证上游未恢复时提交 depends_on: [] + policy_required 同样被拒
		bypassArgs := []byte(`{"host":"` + a.ID.String() + `","key":"disk-root-full","title":"根盘使用率 96%",` +
			`"detail":"df -P / 仍 96%","severity":"high","status":"open","depends_on":[],"blocker":"policy_required","repair_command":"apt-get clean"}`)
		if _, err := svc.tool(ctx, session, commandgate.Request{System: true}, "track", bypassArgs); err == nil {
			t.Fatal("上游未恢复时通过清空 depends_on 绕过了 external_dependency")
		}
		row := db.Finding.GetX(ctx, existing.ID)
		var w findings.Work
		_ = json.Unmarshal(row.Work, &w)
		if w.Blocker != "external_dependency" || len(w.DependsOn) != 1 || w.DependsOn[0] != upstream.ID {
			t.Fatalf("被拒后行状态被污染: %+v", w)
		}
	})

	t.Run("Bug3_无repair_command且结构化上游均已恢复时草稿与重开均拒绝external_dependency且不留脏状态", func(t *testing.T) {
		ctx, db := testdb.New(t)
		g := db.Group.Create().SetName("g").SaveX(ctx)
		a := db.Asset.Create().SetHostname("a").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
		session := db.AgentSession.Create().SetCreatedAt(time.Now().Add(-time.Minute)).SetKind("task").
			SetInitiator(commandgate.SystemActor).SetGroupID(g.ID).SetModel("m").SetStatus("running").SaveX(ctx)
		upstream := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("upstream").
			SetTitle("上游已恢复").SetStatus("resolved").SaveX(ctx)
		proof := db.Command.Create().SetAssetID(a.ID).SetKind("exec").
			SetCmd("systemctl is-active app").SetStatus("succeeded").SetExitCode(0).SetStdout("inactive").
			SetCreatedAt(time.Now().Add(-30 * time.Second)).SetCompletedAt(time.Now().Add(-29 * time.Second)).SaveX(ctx)
		resolvedAt := time.Now().Add(-time.Hour)
		resolvedTarget := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("reopen-target").
			SetTitle("旧待办").SetStatus("resolved").SetResolvedAt(resolvedAt).SetResolvedBy("admin").SetNote("人工结案备注").SaveX(ctx)

		svc := productionTrackService(db)
		// 1. 草稿（无 repair_command）
		draftArgs := []byte(`{"host":"` + a.ID.String() + `","key":"new-no-cmd","title":"新待办",` +
			`"detail":"现象","severity":"medium","status":"open","depends_on":["` + upstream.ID.String() + `"],` +
			`"blocker":"external_dependency","evidence_commands":["` + proof.ID.String() + `"]}`)
		if _, err := svc.tool(ctx, session, commandgate.Request{System: true}, "track", draftArgs); err == nil {
			t.Fatal("无 repair_command 的草稿在上游已恢复时接受了 external_dependency")
		} else if strings.Contains(err.Error(), "后续跟进") {
			t.Fatalf("草稿被拒错误文案仍在误导等后续跟进: %v", err)
		}
		if n := db.Finding.Query().Where(finding.KeyEQ("new-no-cmd")).CountX(ctx); n != 0 {
			t.Fatalf("被拒草稿残留了 %d 行", n)
		}

		// 2. 重开（无 repair_command）：拒绝后必须保持 resolved 与人工备注
		reopenArgs := []byte(`{"host":"` + a.ID.String() + `","key":"reopen-target","title":"旧待办复发",` +
			`"detail":"现象","severity":"medium","status":"open","depends_on":["` + upstream.ID.String() + `"],` +
			`"blocker":"external_dependency","evidence_commands":["` + proof.ID.String() + `"]}`)
		if _, err := svc.tool(ctx, session, commandgate.Request{System: true}, "track", reopenArgs); err == nil {
			t.Fatal("无 repair_command 的重开在上游已恢复时接受了 external_dependency")
		}
		got := db.Finding.GetX(ctx, resolvedTarget.ID)
		if got.Status != "resolved" || got.Note == nil || *got.Note != "人工结案备注" || got.ResolvedBy == nil || *got.ResolvedBy != "admin" {
			t.Fatalf("被拒重开破坏了原结案状态与备注: %+v", got)
		}
	})

	t.Run("Bug6_复用既有depends_on提交external_dependency绝不泄漏未来维护窗口RetryAt", func(t *testing.T) {
		ctx, db := testdb.New(t)
		now := time.Now()
		g := db.Group.Create().SetName("g").SaveX(ctx)
		a := db.Asset.Create().SetHostname("a").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
		session := db.AgentSession.Create().SetCreatedAt(now.Add(-time.Minute)).SetKind("task").
			SetInitiator(commandgate.SystemActor).SetGroupID(g.ID).SetModel("m").SetStatus("running").SaveX(ctx)
		upstream := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("upstream").
			SetTitle("上游未恢复").SetStatus("open").SaveX(ctx)
		window := now.Add(20 * time.Minute)
		admin := db.User.Create().SetUsername("admin").SetPasswordHash("h").SetRole("admin").SaveX(ctx)
		store := &repairpolicy.Store{DB: db}
		grant := repairpolicy.Grant{
			ID: uuid.New(), Action: repairpolicy.ReclaimDisk, GroupID: g.ID,
			AssetIDs: []uuid.UUID{a.ID}, Paths: []string{"/srv/cache"},
			NotBefore: &window, ExpiresAt: window.Add(time.Hour), CooldownMinutes: 60,
		}
		if err := store.Save(auth.WithUser(ctx, admin), repairpolicy.Policy{Grants: []repairpolicy.Grant{grant}}, "test"); err != nil {
			t.Fatal(err)
		}
		// 既有待办已经带有 DependsOn 与维护窗口旧状态；本次故意省略 depends_on 只提交 external_dependency
		existing := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("disk-full").
			SetTitle("磁盘空间不足").SetStatus("open").SetWorkOwner("ai").
			SetWork(findings.EncodeWork(findings.Work{
				Blocker:   "maintenance_window_required",
				DependsOn: []uuid.UUID{upstream.ID},
				RetryAt:   &window,
				Stage:     "blocked",
				Plan:      "等窗口",
			})).SaveX(ctx)
		proof := db.Command.Create().SetAssetID(a.ID).SetKind("exec").
			SetCmd("systemctl is-active app").SetStatus("succeeded").SetExitCode(0).SetStdout("inactive").
			SetCreatedAt(now.Add(-30 * time.Second)).SetCompletedAt(now.Add(-29 * time.Second)).SaveX(ctx)

		svc := productionTrackService(db)
		args := []byte(`{"host":"` + a.ID.String() + `","key":"disk-full","title":"磁盘空间不足",` +
			`"detail":"df -P / 96%","severity":"high","status":"open",` +
			`"repair_command":"apt-get clean","blocker":"external_dependency",` +
			`"evidence_commands":["` + proof.ID.String() + `"]}`)
		if _, err := svc.tool(ctx, session, commandgate.Request{System: true}, "track", args); err != nil {
			t.Fatalf("复用既有 depends_on 声明 external_dependency 失败: %v", err)
		}
		row := db.Finding.GetX(ctx, existing.ID)
		var w findings.Work
		if err := json.Unmarshal(row.Work, &w); err != nil {
			t.Fatal(err)
		}
		capState, err := store.Capabilities(ctx, g.ID, session.ID, row, "apt-get clean", "/")
		if err != nil {
			t.Fatal(err)
		}
		if w.Blocker != "external_dependency" || capState.Status != "external_dependency" {
			t.Fatalf("分类不一致: work=%q cap=%q", w.Blocker, capState.Status)
		}
		if w.RetryAt != nil || capState.RetryAt != nil {
			t.Fatalf("external_dependency 泄漏了维护窗口 RetryAt: work=%v cap=%v", w.RetryAt, capState.RetryAt)
		}
		if row.WorkNextCheckAt == nil || row.WorkNextCheckAt.Sub(now) < time.Hour {
			t.Fatalf("WorkNextCheckAt=%v 被维护窗口提前，应按 external_dependency 退避", row.WorkNextCheckAt)
		}
	})
}

// 两个真实数据库连接并发控制上游状态与计划写入顺序（覆盖 HANDOFF 缺陷 #4 与 #5）：
// 1) 上游事务先持锁并提交重开 -> 计划事务解除等待后按最新 open 事实拒绝 policy_required，零脏写；
// 2) 计划事务先持锁上游 -> 并发上游更新必须等待计划提交后才能继续，无中间窗。
func TestTrackPlanTwoConnectionUpstreamLockOrdering(t *testing.T) {
	t.Run("上游先提交重开_计划事务按新事实整笔拒绝", func(t *testing.T) {
		ctx, db1 := testdb.New(t)
		db2 := openSecondEntClient(t)

		g := db1.Group.Create().SetName("g").SaveX(ctx)
		a := db1.Asset.Create().SetHostname("a").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
		session := db1.AgentSession.Create().SetCreatedAt(time.Now().Add(-time.Minute)).SetKind("task").
			SetInitiator(commandgate.SystemActor).SetGroupID(g.ID).SetModel("m").SetStatus("running").SaveX(ctx)
		upstream := db1.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("upstream").
			SetTitle("上游已恢复").SetStatus("resolved").SaveX(ctx)

		// 连接 2 先开事务把上游重开为 open（尚未提交，持有 upstream 行锁）
		tx2, err := db2.Tx(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx2.Rollback() }()
		if err := tx2.Finding.UpdateOneID(upstream.ID).SetStatus("open").Exec(ctx); err != nil {
			t.Fatal(err)
		}

		// 连接 1 启动草稿登记（声明 policy_required + depends_on=[upstream]）：应阻塞在 upstream 行锁上
		svc := productionTrackService(db1)
		args := []byte(`{"host":"` + a.ID.String() + `","key":"disk-root-full","title":"根盘使用率 96%",` +
			`"detail":"df -P / 96%","severity":"high","status":"open",` +
			`"repair_command":"apt-get clean","depends_on":["` + upstream.ID.String() + `"],` +
			`"blocker":"policy_required"}`)
		done := make(chan error, 1)
		go func() {
			_, terr := svc.tool(ctx, session, commandgate.Request{System: true}, "track", args)
			done <- terr
		}()

		select {
		case err := <-done:
			t.Fatalf("计划事务未等待上游行锁即返回: %v", err)
		case <-time.After(100 * time.Millisecond):
		}

		// 连接 2 提交重开 -> 连接 1 拿到锁后读到 open，必须拒绝 policy_required 且草稿零新增
		if err := tx2.Commit(); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "external_dependency") {
				t.Fatalf("上游已重开，期望拒绝并指出 external_dependency，实际: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("等待计划事务完成超时")
		}
		if n := db1.Finding.Query().Where(finding.KeyEQ("disk-root-full")).CountX(ctx); n != 0 {
			t.Fatalf("并发重开后被拒草稿残留了 %d 行", n)
		}
	})

	t.Run("计划事务先锁上游_并发上游更新必须等待计划提交", func(t *testing.T) {
		ctx, db1 := testdb.New(t)
		db2 := openSecondEntClient(t)

		g := db1.Group.Create().SetName("g").SaveX(ctx)
		a := db1.Asset.Create().SetHostname("a").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
		session := db1.AgentSession.Create().SetCreatedAt(time.Now().Add(-time.Minute)).SetKind("task").
			SetInitiator(commandgate.SystemActor).SetGroupID(g.ID).SetModel("m").SetStatus("running").SaveX(ctx)
		upstream := db1.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("upstream").
			SetTitle("上游已恢复").SetStatus("resolved").SaveX(ctx)

		svc := productionTrackService(db1)
		basePlanCap := svc.FindingPlanCapabilitiesTx
		lockedCh := make(chan struct{})
		releaseCh := make(chan struct{})
		svc.FindingPlanCapabilitiesTx = func(hctx context.Context, txDB *ent.Client, s *ent.AgentSession, f *ent.Finding, cmd, mount string, draft bool) (findings.RepairCapabilities, error) {
			close(lockedCh)
			<-releaseCh
			return basePlanCap(hctx, txDB, s, f, cmd, mount, draft)
		}

		args := []byte(`{"host":"` + a.ID.String() + `","key":"disk-root-full","title":"根盘使用率 96%",` +
			`"detail":"df -P / 96%","severity":"high","status":"open",` +
			`"repair_command":"apt-get clean","depends_on":["` + upstream.ID.String() + `"],` +
			`"blocker":"policy_required"}`)
		planDone := make(chan error, 1)
		go func() {
			_, terr := svc.tool(ctx, session, commandgate.Request{System: true}, "track", args)
			planDone <- terr
		}()

		select {
		case <-lockedCh:
		case <-time.After(5 * time.Second):
			t.Fatal("等待计划事务加锁超时")
		}

		// 连接 2 尝试更新上游为 open：必须被计划事务的 FOR UPDATE 锁阻塞直至提交
		upDone := make(chan error, 1)
		go func() {
			upDone <- db2.Finding.UpdateOneID(upstream.ID).SetStatus("open").Exec(ctx)
		}()

		select {
		case err := <-upDone:
			t.Fatalf("计划事务持锁期间上游竟被并发改写（存在提交前窗口）: %v", err)
		case <-time.After(120 * time.Millisecond):
		}

		close(releaseCh)
		if err := <-planDone; err != nil {
			t.Fatalf("计划事务提交失败: %v", err)
		}
		select {
		case err := <-upDone:
			if err != nil {
				t.Fatalf("计划提交后上游更新失败: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("计划提交后上游更新未恢复执行")
		}

		row := db1.Finding.Query().Where(finding.KeyEQ("disk-root-full")).OnlyX(ctx)
		var w findings.Work
		if err := json.Unmarshal(row.Work, &w); err != nil {
			t.Fatal(err)
		}
		// 计划提交瞬间的指纹对应上游 resolved，之后上游才被连接 2 改成 open
		if w.Blocker != "policy_required" || len(w.DependsOn) != 1 || w.DependsOn[0] != upstream.ID {
			t.Fatalf("计划落库状态异常: %+v", w)
		}
		if db1.Finding.GetX(ctx, upstream.ID).Status != "open" {
			t.Fatal("上游未按预期在提交后更新为 open")
		}
	})
}
