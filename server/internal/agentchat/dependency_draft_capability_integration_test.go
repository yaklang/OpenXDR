//go:build integration

package agentchat

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"openxdr/server/ent"
	"openxdr/server/ent/finding"
	"openxdr/server/internal/commandgate"
	"openxdr/server/internal/findings"
	"openxdr/server/internal/repairpolicy"
	"openxdr/server/internal/testdb"
)

// 新登记同时提交 depends_on、repair_command 与 blocker 时，能力查询必须看到本次已校验的依赖，
// 否则会写入与自身依赖状态矛盾的阻塞分类：落库 Work.DependsOn 非空、Blocker=policy_required，
// 而已落库入口对着同一行查同一命令却给出 external_dependency。这种自相矛盾会误导跟进节奏与阻塞退避，
// 所以这里只认一条不变量：登记要么被拒绝且不留行，要么落库的 Blocker 与已落库入口结论一致。
func TestTrackDraftCapabilitySeesSubmittedDependencies(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("g").SaveX(ctx)
	a := db.Asset.Create().SetHostname("a").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
	session := db.AgentSession.Create().SetCreatedAt(time.Now().Add(-time.Minute)).SetKind("task").
		SetInitiator(commandgate.SystemActor).SetGroupID(g.ID).SetModel("m").SetStatus("running").SaveX(ctx)
	// 上游待办仍是 open：服务端对这条精确动作的真实结论应是 external_dependency。
	upstream := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("upstream").
		SetTitle("上游缓存服务未恢复").SetStatus("open").SaveX(ctx)

	svc := productionTrackService(db)
	args := []byte(`{"host":"` + a.ID.String() + `","key":"disk-root-full","title":"根盘使用率 96%",` +
		`"detail":"df -P / 显示 96%","severity":"high","status":"open",` +
		`"repair_command":"apt-get clean","depends_on":["` + upstream.ID.String() + `"],` +
		`"blocker":"policy_required"}`)

	out, err := svc.tool(ctx, session, commandgate.Request{System: true}, "track", args)
	if err != nil {
		// 被拒绝：服务端结论不是 policy_required，模型猜的分类不能落库，也不能留下半行。
		rows := db.Finding.Query().Where(finding.KeyEQ("disk-root-full")).CountX(ctx)
		if rows != 0 {
			t.Fatalf("登记被拒绝却留下了新行：%d", rows)
		}
		return
	}
	// 登记成功：落库的阻塞分类必须与已落库入口对同一行的结论一致。
	row := db.Finding.Query().Where(finding.KeyEQ("disk-root-full")).OnlyX(ctx)
	var w findings.Work
	if err := json.Unmarshal(row.Work, &w); err != nil {
		t.Fatal(err, out)
	}
	if len(w.DependsOn) != 1 || w.DependsOn[0] != upstream.ID {
		t.Fatalf("落库的依赖与提交的不一致：%+v", w.DependsOn)
	}
	persisted, err := (&repairpolicy.Store{DB: db}).Capabilities(ctx, session.GroupID, session.ID, row, "apt-get clean", "/")
	if err != nil {
		t.Fatal(err)
	}
	if w.Blocker != persisted.Status {
		t.Fatalf("落库 Blocker=%q 与已落库入口结论 %q 矛盾（登记 %s）", w.Blocker, persisted.Status, out)
	}
}

// 正向对照：上游 resolved 后同样的调用必须能登记成功，且落库 Blocker 与已落库入口一致。
// 这条证明修复不是靠「一律拒绝」蒙过去的。
func TestTrackDraftCapabilityFollowsResolvedDependency(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("g").SaveX(ctx)
	a := db.Asset.Create().SetHostname("a").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
	session := db.AgentSession.Create().SetCreatedAt(time.Now().Add(-time.Minute)).SetKind("task").
		SetInitiator(commandgate.SystemActor).SetGroupID(g.ID).SetModel("m").SetStatus("running").SaveX(ctx)
	upstream := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("upstream").
		SetTitle("上游缓存服务未恢复").SetStatus("resolved").SaveX(ctx)

	svc := productionTrackService(db)
	args := []byte(`{"host":"` + a.ID.String() + `","key":"disk-root-full","title":"根盘使用率 96%",` +
		`"detail":"df -P / 显示 96%","severity":"high","status":"open",` +
		`"repair_command":"apt-get clean","depends_on":["` + upstream.ID.String() + `"],` +
		`"blocker":"policy_required"}`)

	out, err := svc.tool(ctx, session, commandgate.Request{System: true}, "track", args)
	if err != nil {
		t.Fatalf("依赖已恢复仍登记失败：%v", err)
	}
	row := db.Finding.Query().Where(finding.KeyEQ("disk-root-full")).OnlyX(ctx)
	var w findings.Work
	if err := json.Unmarshal(row.Work, &w); err != nil {
		t.Fatal(err, out)
	}
	persisted, err := (&repairpolicy.Store{DB: db}).Capabilities(ctx, session.GroupID, session.ID, row, "apt-get clean", "/")
	if err != nil {
		t.Fatal(err)
	}
	if w.Blocker != "policy_required" || w.Blocker != persisted.Status {
		t.Fatalf("落库 Blocker=%q、已落库入口结论 %q，期望均为 policy_required（登记 %s）", w.Blocker, persisted.Status, out)
	}
	// 两条入口结论一致，且依赖确实写进了新登记的计划。
	if len(w.DependsOn) != 1 || w.DependsOn[0] != upstream.ID || w.DependencyFingerprint == "" {
		t.Fatalf("新登记计划缺少本次提交的依赖：%+v", w)
	}
}

// 已落库路径有同类窗口：能力查询按契约回库重读，读到的是本事务写入之前的旧 Work，
// 本次新提交的 depends_on 还没进库。同一条不变量必须对两条路径都成立。
func TestTrackPersistedCapabilitySeesSubmittedDependencies(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("g").SaveX(ctx)
	a := db.Asset.Create().SetHostname("a").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
	session := db.AgentSession.Create().SetCreatedAt(time.Now().Add(-time.Minute)).SetKind("task").
		SetInitiator(commandgate.SystemActor).SetGroupID(g.ID).SetModel("m").SetStatus("running").SaveX(ctx)
	upstream := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("upstream").
		SetTitle("上游缓存服务未恢复").SetStatus("open").SaveX(ctx)
	// 已存在的待办，自身 Work 里没有 depends_on，本次才提交。
	db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("disk-root-full").
		SetTitle("根盘使用率 96%").SetStatus("open").
		SetWork(findings.EncodeWork(findings.Work{Stage: "waiting", Plan: "p"})).SaveX(ctx)

	svc := productionTrackService(db)
	args := []byte(`{"host":"` + a.ID.String() + `","key":"disk-root-full","title":"根盘使用率 96%",` +
		`"detail":"df -P / 显示 96%","severity":"high","status":"open",` +
		`"repair_command":"apt-get clean","depends_on":["` + upstream.ID.String() + `"],` +
		`"blocker":"policy_required"}`)
	out, err := svc.tool(ctx, session, commandgate.Request{System: true}, "track", args)
	if err != nil {
		// 被拒绝也要不留矛盾：后续用已落库入口核对时不能出现 policy_required 之类的错判。
		return
	}
	row := db.Finding.Query().Where(finding.KeyEQ("disk-root-full")).OnlyX(ctx)
	var w findings.Work
	if err := json.Unmarshal(row.Work, &w); err != nil {
		t.Fatal(err, out)
	}
	if len(w.DependsOn) != 1 || w.DependsOn[0] != upstream.ID {
		t.Fatalf("落库的依赖与提交的不一致：%+v", w.DependsOn)
	}
	persisted, err := (&repairpolicy.Store{DB: db}).Capabilities(ctx, session.GroupID, session.ID, row, "apt-get clean", "/")
	if err != nil {
		t.Fatal(err)
	}
	if w.Blocker != persisted.Status {
		t.Fatalf("已落库路径矛盾：Blocker=%q vs 已落库入口结论 %q（登记 %s）", w.Blocker, persisted.Status, out)
	}
}

// 草稿能力查询必须看到本次已校验的依赖，而 f 本身要保持原状：
// saveFindingPlanWith 插入后用 findings.Snapshot(f) 做 CAS 更新，插入时写的是草稿自带的
// initWork（不含 DependsOn）。若为了喂能力查询而就地改写 f.Work，快照就与库内行不符，
// 那条更新会以「待办计划或修复预留已变化」失败——并发预留检测、人工备注保护都挂在这条 CAS 上。
// 所以「提交 depends_on 且登记成功」本身就是 f 未被就地改写的结构性证据。
func TestTrackDraftCapabilityKeepsOriginalFindingWork(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("g").SaveX(ctx)
	a := db.Asset.Create().SetHostname("a").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
	session := db.AgentSession.Create().SetCreatedAt(time.Now().Add(-time.Minute)).SetKind("task").
		SetInitiator(commandgate.SystemActor).SetGroupID(g.ID).SetModel("m").SetStatus("running").SaveX(ctx)
	upstream := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("upstream").
		SetTitle("上游缓存服务未恢复").SetStatus("resolved").SaveX(ctx)

	store := &repairpolicy.Store{DB: db}
	svc := &Service{DB: db}
	sawDependencies, sawFingerprint := -1, ""
	svc.FindingRepairCapabilities = func(hctx context.Context, s *ent.AgentSession, f *ent.Finding, cmd, mount string) (findings.RepairCapabilities, error) {
		return store.Capabilities(hctx, s.GroupID, s.ID, f, cmd, mount)
	}
	svc.FindingDraftRepairCapabilities = func(hctx context.Context, s *ent.AgentSession, f *ent.Finding, cmd, mount string) (findings.RepairCapabilities, error) {
		var w findings.Work
		if err := json.Unmarshal(f.Work, &w); err != nil {
			t.Errorf("草稿计划不可读：%v", err)
		}
		sawDependencies, sawFingerprint = len(w.DependsOn), w.DependencyFingerprint
		return store.DraftCapabilities(hctx, s.GroupID, s.ID, f, cmd, mount)
	}
	args := []byte(`{"host":"` + a.ID.String() + `","key":"disk-root-full","title":"根盘使用率 96%",` +
		`"detail":"df -P / 显示 96%","severity":"high","status":"open",` +
		`"repair_command":"apt-get clean","depends_on":["` + upstream.ID.String() + `"],` +
		`"blocker":"policy_required"}`)
	if _, err := svc.tool(ctx, session, commandgate.Request{System: true}, "track", args); err != nil {
		t.Fatalf("提交依赖并登记失败（f 被就地改写会让 CAS 失败）：%v", err)
	}
	if sawDependencies != 1 || sawFingerprint == "" {
		t.Fatalf("草稿能力查询看到的依赖为 %d 条、指纹 %q，应各为 1 条与非空", sawDependencies, sawFingerprint)
	}
	row := db.Finding.Query().Where(finding.KeyEQ("disk-root-full")).OnlyX(ctx)
	var w findings.Work
	if err := json.Unmarshal(row.Work, &w); err != nil {
		t.Fatal(err)
	}
	if len(w.DependsOn) != 1 || w.DependsOn[0] != upstream.ID || w.DependencyFingerprint == "" {
		t.Fatalf("落库计划缺少依赖：%+v", w)
	}
}
