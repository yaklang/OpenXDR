//go:build integration

package agentchat

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"openxdr/server/ent"
	"openxdr/server/ent/finding"
	"openxdr/server/ent/setting"
	"openxdr/server/internal/auth"
	"openxdr/server/internal/commandgate"
	"openxdr/server/internal/findings"
	"openxdr/server/internal/repairpolicy"
	"openxdr/server/internal/testdb"
)

// 人工业务阻塞与退役确认优先于依赖判断：同时提交未解决 depends_on 与 repair_command 时，
// 这两类阻塞不得被改写成 external_dependency。
//
// 守的是 repairpolicy.capabilities() 里「人工阻塞判定先于依赖判定」这一既有顺序。
// 本用例在 preparePlanConditions 的依赖收紧逻辑引入前后都应当通过——它防的是将来有人把
// 依赖判断挪到人工阻塞之前，或让收紧逻辑无条件覆盖结论。
func TestHumanBlockerOutranksDependencyTightening(t *testing.T) {
	for _, blocker := range []string{"manual_business_decision", "legacy_decommission_confirm"} {
		t.Run(blocker+"/前置校验拒绝路径", func(t *testing.T) {
			ctx, db := testdb.New(t)
			g := db.Group.Create().SetName("g").SaveX(ctx)
			a := db.Asset.Create().SetHostname("a").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
			session := db.AgentSession.Create().SetCreatedAt(time.Now().Add(-time.Minute)).SetKind("task").
				SetInitiator(commandgate.SystemActor).SetGroupID(g.ID).SetModel("m").SetStatus("running").SaveX(ctx)
			upstream := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("upstream").
				SetTitle("上游缓存服务未恢复").SetStatus("open").SaveX(ctx)
			existing := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("disk-root-full").
				SetTitle("根盘使用率 96%").SetStatus("open").SetWorkOwner("human").
				SetWork(findings.EncodeWork(findings.Work{Blocker: blocker, BlockerDetail: "等人决定后再动", Stage: "blocked", Plan: "等人决定"})).SaveX(ctx)

			svc := productionTrackService(db)
			args := []byte(`{"host":"` + a.ID.String() + `","key":"disk-root-full","title":"根盘使用率 96%",` +
				`"detail":"df -P / 显示 96%","severity":"high","status":"open",` +
				`"repair_command":"apt-get clean","depends_on":["` + upstream.ID.String() + `"],` +
				`"blocker":"` + blocker + `"}`)
			_, err := svc.tool(ctx, session, commandgate.Request{System: true}, "track", args)
			if err == nil {
				t.Fatalf("缺少前置条件时应当被拒绝，却登记成功")
			}
			// 两类阻塞的拒绝原因并不相同：manual_business_decision 先被 ask_controller
			// 前置校验拦下；legacy_decommission_confirm 不过那项校验，是被缺少复查回执拦下的
			// （findingEvidence 要求人工阻塞续标必须关联本轮只读证据）。这里如实断言，
			// 免得让人误以为两者走同一条前置校验。
			if blocker == "manual_business_decision" {
				if !strings.Contains(err.Error(), "ask_controller") {
					t.Fatalf("业务决定应先被 ask_controller 前置校验拒绝：%v", err)
				}
			} else if !strings.Contains(err.Error(), "复查") {
				t.Fatalf("退役确认应因缺少复查证据被拒绝：%v", err)
			}
			// 无论走哪条路径，落库阻塞都必须是原样的人工阻塞。
			assertHumanBlockerPreserved(t, ctx, db, session, existing.ID, blocker)
		})

		t.Run(blocker+"/依赖判断可达路径", func(t *testing.T) {
			ctx, db := testdb.New(t)
			g := db.Group.Create().SetName("g").SaveX(ctx)
			a := db.Asset.Create().SetHostname("a").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
			session := db.AgentSession.Create().SetCreatedAt(time.Now().Add(-time.Minute)).SetKind("task").
				SetInitiator(commandgate.SystemActor).SetGroupID(g.ID).SetModel("m").SetStatus("running").SaveX(ctx)
			upstream := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("upstream").
				SetTitle("上游缓存服务未恢复").SetStatus("open").SaveX(ctx)
			// 已挂着待答问题（Work.Question 非空且 OpenFor 能查到），前置校验跳过，
			// 执行流真正走到 preparePlanConditions 的依赖收紧逻辑。
			q := db.Question.Create().SetKind("policy").SetSubjectKind("asset").SetSubject(a.ID.String()).
				SetStatus("open").SetCreatedBy(commandgate.SystemActor).SaveX(ctx)
			db.Question.UpdateOneID(q.ID).SetFindingIds([]uuid.UUID{}).ExecX(ctx)
			existing := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("disk-root-full").
				SetTitle("根盘使用率 96%").SetStatus("open").SetWorkOwner("human").
				SetWork(findings.EncodeWork(findings.Work{Blocker: blocker, BlockerDetail: "等人决定后再动", Question: "Q-" + q.ID.String(), Stage: "blocked", Plan: "等人决定"})).SaveX(ctx)

			// 人工阻塞续标要求 1–5 条本轮真实只读复查指令；不给就会被 findingEvidence 拦下，
			// 那样执行流根本到不了 preparePlanConditions 的依赖判断，这个子用例也就失去意义。
			proof := db.Command.Create().SetAssetID(a.ID).SetKind("exec").
				SetCmd("systemctl is-active app").SetStatus("succeeded").SetExitCode(0).SetStdout("inactive").
				SetCreatedAt(time.Now().Add(-30 * time.Second)).SetCompletedAt(time.Now().Add(-29 * time.Second)).SaveX(ctx)

			svc := productionTrackService(db)
			args := []byte(`{"host":"` + a.ID.String() + `","key":"disk-root-full","title":"根盘使用率 96%",` +
				`"detail":"df -P / 显示 96%","severity":"high","status":"open",` +
				`"repair_command":"apt-get clean","depends_on":["` + upstream.ID.String() + `"],` +
				`"blocker":"` + blocker + `","evidence_commands":["` + proof.ID.String() + `"]}`)
			out, err := svc.tool(ctx, session, commandgate.Request{System: true}, "track", args)
			// 这条分支的意义就是「执行流真的走到了依赖判断」，所以必须登记成功；
			// 只记 err 会让前置校验提前返回等回归悄悄变成假绿。
			if err != nil {
				t.Fatalf("可达路径应当登记成功，实际被拒：%v", err)
			}
			row := db.Finding.GetX(ctx, existing.ID)
			var w findings.Work
			if err := json.Unmarshal(row.Work, &w); err != nil {
				t.Fatal(err)
			}
			// 本次提交的依赖必须真的落库，而不是被丢弃。
			if len(w.DependsOn) != 1 || w.DependsOn[0] != upstream.ID {
				t.Fatalf("本次提交的依赖没有落库：%v（登记 %s）", w.DependsOn, out)
			}
			assertHumanBlockerPreserved(t, ctx, db, session, existing.ID, blocker)
		})
	}
}

// 上游已恢复却仍声明依赖阻塞时，错误提示必须如实给出服务端当前结论与实际可达的过渡动作：
// 上游结构化依赖已全部 resolved 而精确动作缺授权时，提交 blocker=policy_required 必须真实可达，
// 且落库结果与 repairpolicy.Capabilities() 保持一致，避免陷入死胡同。
func TestTrackRecoveredDependencyBlockerHintIsActionable(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("g").SaveX(ctx)
	a := db.Asset.Create().SetHostname("a").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
	session := db.AgentSession.Create().SetCreatedAt(time.Now().Add(-time.Minute)).SetKind("task").
		SetInitiator(commandgate.SystemActor).SetGroupID(g.ID).SetModel("m").SetStatus("running").SaveX(ctx)
	upstream := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("upstream").
		SetTitle("上游缓存服务未恢复").SetStatus("resolved").SaveX(ctx)
	existing := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("disk-root-full").
		SetTitle("根盘使用率 96%").SetStatus("open").SetWorkOwner("ai").
		SetWork(findings.EncodeWork(findings.Work{
			Blocker: "external_dependency", Stage: "blocked", Plan: "等上游",
			DependsOn: []uuid.UUID{upstream.ID},
		})).SaveX(ctx)
	proof := db.Command.Create().SetAssetID(a.ID).SetKind("exec").
		SetCmd("systemctl is-active app").SetStatus("succeeded").SetExitCode(0).SetStdout("inactive").
		SetCreatedAt(time.Now().Add(-30 * time.Second)).SetCompletedAt(time.Now().Add(-29 * time.Second)).SaveX(ctx)

	svc := productionTrackService(db)
	// 省略 depends_on，仍声明依赖阻塞：必须被拒绝，并指向服务端当前真实结论 policy_required。
	args := []byte(`{"host":"` + a.ID.String() + `","key":"disk-root-full","title":"根盘使用率 96%",` +
		`"detail":"df -P / 显示 96%","severity":"high","status":"open",` +
		`"blocker":"external_dependency","repair_command":"apt-get clean",` +
		`"evidence_commands":["` + proof.ID.String() + `"]}`)
	_, err := svc.tool(ctx, session, commandgate.Request{System: true}, "track", args)
	if err == nil {
		t.Fatal("上游已恢复仍接受 external_dependency")
	}
	msg := err.Error()
	if !strings.Contains(msg, "policy_required") {
		t.Fatalf("提示未给出当前真实结论 policy_required：%v", err)
	}
	// 落库行不得被这次拒绝改动。
	row := db.Finding.GetX(ctx, existing.ID)
	var w findings.Work
	if err := json.Unmarshal(row.Work, &w); err != nil {
		t.Fatal(err)
	}
	if w.Blocker != "external_dependency" || len(w.DependsOn) != 1 || w.DependsOn[0] != upstream.ID {
		t.Fatalf("拒绝改动了落库行：Blocker=%q DependsOn=%v", w.Blocker, w.DependsOn)
	}
	// 按错误指引提交 blocker=policy_required 必须真正可达并落库一致。
	retryArgs := []byte(`{"host":"` + a.ID.String() + `","key":"disk-root-full","title":"根盘使用率 96%",` +
		`"detail":"df -P / 显示 96%","severity":"high","status":"open",` +
		`"blocker":"policy_required","repair_command":"apt-get clean"}`)
	if _, err := svc.tool(ctx, session, commandgate.Request{System: true}, "track", retryArgs); err != nil {
		t.Fatalf("按指引转为 policy_required 失败：%v", err)
	}
	row = db.Finding.GetX(ctx, existing.ID)
	w = findings.Work{}
	if err := json.Unmarshal(row.Work, &w); err != nil {
		t.Fatal(err)
	}
	state, err := (&repairpolicy.Store{DB: db}).Capabilities(ctx, session.GroupID, session.ID, row, "apt-get clean", "/")
	if err != nil {
		t.Fatal(err)
	}
	if w.Blocker != "policy_required" || state.Status != "policy_required" || w.BlockerDetail == "" {
		t.Fatalf("转换后落库与回查不一致：Work=%+v Capabilities=%+v", w, state)
	}
}

// 上面那条提示指向的出路必须真的可达：上游恢复后提交 blocker=none 能解除阻塞。
// 这条把关，是为了防止提示文案与真实行为再次脱节。
func TestTrackRecoveredDependencyCanBeClearedWithNone(t *testing.T) {
	ctx, db := testdb.New(t)
	now := time.Now()
	g := db.Group.Create().SetName("g").SaveX(ctx)
	a := db.Asset.Create().SetHostname("a").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
	owner := uuid.New()
	session := db.AgentSession.Create().SetCreatedAt(now.Add(-time.Minute)).SetKind("task").
		SetInitiator(commandgate.SystemActor).SetGroupID(g.ID).SetModel("m").SetStatus("running").
		SetRunOwner(owner).SetRunExpiresAt(now.Add(10 * time.Minute)).SetRunDeadlineAt(now.Add(20 * time.Minute)).SaveX(ctx)
	db.Task.Create().SetID(findings.FollowupTask).SetName("followup").SetSchedule("*/30 * * * *").SetPrompt("p").SaveX(ctx)
	db.TaskRun.Create().SetTaskID(findings.FollowupTask).SetSessionID(session.ID).SetGroupID(g.ID).
		SetScheduledAt(now.Add(-time.Minute)).SetStatus("running").SaveX(ctx)
	upstream := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("upstream").
		SetTitle("上游缓存服务未恢复").SetStatus("resolved").SaveX(ctx)
	f := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("disk-full").SetTitle("磁盘空间不足").
		SetStatus("open").SetWorkOwner("ai").SetWorkSessionID(session.ID).
		SetWorkLeaseUntil(now.Add(10 * time.Minute)).SetWork(findings.EncodeWork(findings.Work{
		Blocker: "external_dependency", Stage: "blocked", Plan: "等上游", DependsOn: []uuid.UUID{upstream.ID},
	})).SaveX(ctx)
	session.Update().SetSubjects([]string{"finding:" + f.ID.String()}).ExecX(ctx)
	admin := db.User.Create().SetUsername("admin").SetPasswordHash("h").SetRole("admin").SaveX(ctx)
	store := &repairpolicy.Store{DB: db}
	grant := repairpolicy.Grant{ID: uuid.New(), Action: repairpolicy.ReclaimDisk, GroupID: g.ID,
		AssetIDs: []uuid.UUID{a.ID}, Paths: []string{"/srv/cache"}, ExpiresAt: now.Add(time.Hour), CooldownMinutes: 60}
	if err := store.Save(auth.WithUser(ctx, admin), repairpolicy.Policy{Grants: []repairpolicy.Grant{grant}}, "test"); err != nil {
		t.Fatal(err)
	}
	probe := db.Command.Create().SetAssetID(a.ID).SetKind("exec").SetCmd("df -P /").SetStatus("succeeded").
		SetExitCode(0).SetStdout(agentchatDiskHeader + "/dev/root 1000 950 50 95% /\n").
		SetCreatedAt(now.Add(-3 * time.Second)).SetCompletedAt(now.Add(-2 * time.Second)).SaveX(ctx)
	if err := store.RecordProbe(ctx, session, probe); err != nil {
		t.Fatal(err)
	}
	leaseCtx := context.WithValue(ctx, taskOwnerKey{}, owner)
	svc := productionTrackService(db)
	args := []byte(`{"host":"` + a.ID.String() + `","key":"disk-full","title":"磁盘空间不足",` +
		`"detail":"df -P / 显示 96%","severity":"high","status":"open","blocker":"none","repair_command":"apt-get clean"}`)
	if out, err := svc.tool(leaseCtx, session, commandgate.Request{System: true}, "track", args); err != nil {
		t.Fatalf("上游已恢复时 blocker=none 应当可达（错误提示正是这样引导的）：%v", err)
	} else {
		_ = out
	}
	row := db.Finding.GetX(ctx, f.ID)
	var w findings.Work
	if err := json.Unmarshal(row.Work, &w); err != nil {
		t.Fatal(err)
	}
	if w.Blocker != "" || w.Stage != "waiting" {
		t.Fatalf("blocker=none 没有真正解除阻塞：Blocker=%q Stage=%q", w.Blocker, w.Stage)
	}
}

// assertHumanBlockerPreserved 落库行的阻塞与已落库入口的结论都必须是原人工阻塞。
//
// BlockerDetail 是关键判据：依赖收紧一旦错误地覆盖人工阻塞，Blocker 字段可能仍是原值
// （saveFindingPlanWith 最终用提交的 blocker 赋值），但 BlockerDetail 会因为
// 「state.Status == blocker」不成立而被清空——人工阻塞的解释文字就丢了。
// 只断言 Blocker 抓不到这种退化，所以这里同时要求解释文字非空。
func assertHumanBlockerPreserved(t *testing.T, ctx context.Context, db *ent.Client, session *ent.AgentSession, id uuid.UUID, blocker string) {
	t.Helper()
	row := db.Finding.Query().Where(finding.IDEQ(id)).OnlyX(ctx)
	var w findings.Work
	if err := json.Unmarshal(row.Work, &w); err != nil {
		t.Fatal(err)
	}
	if row.WorkOwner != "human" {
		t.Fatalf("人工责任被改动：%q", row.WorkOwner)
	}
	if w.Blocker != blocker {
		t.Fatalf("落库阻塞被改写成 %q，应保持 %q（依赖判断不得覆盖人工阻塞）", w.Blocker, blocker)
	}
	if w.BlockerDetail == "" {
		t.Fatalf("人工阻塞的解释文字被清空：依赖判断覆盖了 %q", blocker)
	}
	state, err := (&repairpolicy.Store{DB: db}).Capabilities(ctx, session.GroupID, session.ID, row, "apt-get clean", "/")
	if err != nil {
		t.Fatal(err)
	}
	if state.Status != blocker {
		t.Fatalf("已落库入口给出 %q，应为 %q", state.Status, blocker)
	}
}

// agentchatDiskHeader 与 repairpolicy 包测试里同一个 df -P 表头；跨包不可见，这里单独声明。
const agentchatDiskHeader = "Filesystem 1024-blocks Used Available Capacity Mounted on\n"

// findingRow 整张 findings 表的一行快照：只比数量发现不了「先建后删」或「等数量改写」，
// 所以连 Work 全文与 FirstSeen 一起比。
type findingRow struct {
	ID        string
	Key       string
	Status    string
	WorkOwner string
	Work      string
	FirstSeen string
}

func findingsTableSnapshot(t *testing.T, ctx context.Context, db *ent.Client) []findingRow {
	t.Helper()
	rows := db.Finding.Query().Order(ent.Asc(finding.FieldID)).AllX(ctx)
	out := make([]findingRow, 0, len(rows))
	for _, row := range rows {
		out = append(out, findingRow{
			ID: row.ID.String(), Key: row.Key, Status: row.Status, WorkOwner: row.WorkOwner,
			Work: string(row.Work), FirstSeen: row.FirstSeen.UTC().Format(time.RFC3339Nano),
		})
	}
	return out
}

func assertFindingsTableUnchanged(t *testing.T, before, after []findingRow, action string) {
	t.Helper()
	if len(before) != len(after) {
		t.Fatalf("%s 改动了 findings 行数：%d → %d", action, len(before), len(after))
	}
	for i := range before {
		if before[i] != after[i] {
			t.Fatalf("%s 改写了 findings 行：%+v → %+v", action, before[i], after[i])
		}
	}
}

// 依赖未恢复时登记必须被拒绝，而且不能留下任何痕迹：既不能先建后删，
// 也不能改写已有行（含上游那条）。
func TestTrackDependencyRejectionLeavesNoRow(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("g").SaveX(ctx)
	a := db.Asset.Create().SetHostname("a").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
	session := db.AgentSession.Create().SetCreatedAt(time.Now().Add(-time.Minute)).SetKind("task").
		SetInitiator(commandgate.SystemActor).SetGroupID(g.ID).SetModel("m").SetStatus("running").SaveX(ctx)
	upstream := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("upstream").
		SetTitle("上游缓存服务未恢复").SetStatus("open").SaveX(ctx)

	before := findingsTableSnapshot(t, ctx, db)
	svc := productionTrackService(db)
	args := []byte(`{"host":"` + a.ID.String() + `","key":"disk-root-full","title":"根盘使用率 96%",` +
		`"detail":"df -P / 显示 96%","severity":"high","status":"open",` +
		`"repair_command":"apt-get clean","depends_on":["` + upstream.ID.String() + `"],` +
		`"blocker":"policy_required"}`)
	out, err := svc.tool(ctx, session, commandgate.Request{System: true}, "track", args)
	if err == nil {
		t.Fatalf("上游未恢复时不应登记成功：%s", out)
	}
	// 错误必须指向依赖状态，而不是别的什么原因。
	if !strings.Contains(err.Error(), "external_dependency") {
		t.Fatalf("拒绝理由不是依赖状态：%v", err)
	}
	assertFindingsTableUnchanged(t, before, findingsTableSnapshot(t, ctx, db), "被拒绝的登记")
	if n := db.Finding.Query().Where(finding.KeyEQ("disk-root-full")).CountX(ctx); n != 0 {
		t.Fatalf("被拒绝的登记留下了行：%d", n)
	}
	// 上游待办原样保留。
	got := db.Finding.Query().Where(finding.IDEQ(upstream.ID)).OnlyX(ctx)
	if got.Status != "open" || got.Title != "上游缓存服务未恢复" || got.ID != upstream.ID {
		t.Fatalf("上游待办被改动：%+v", got)
	}
}

// repairSettingRowForTest 预留/探针行：id 与 value 全文。
type repairSettingRowForTest struct {
	ID    string
	Value string
}

// repairRowsSnapshot 参与修复预留与探针引用的行：按 id 排序取 id 与 value 全文。
// 注意两类前缀必须用 Or 组合，写成 Where(a, b) 会被 AND 成恒不成立的空集合。
func repairRowsSnapshot(t *testing.T, ctx context.Context, db *ent.Client) []repairSettingRowForTest {
	t.Helper()
	rows := db.Setting.Query().
		Where(setting.Or(
			setting.IDContainsFold("repair-use/"),
			setting.IDContainsFold("repair-probe/"),
		)).
		Order(ent.Asc(setting.FieldID)).AllX(ctx)
	out := make([]repairSettingRowForTest, 0, len(rows))
	for _, row := range rows {
		out = append(out, repairSettingRowForTest{ID: row.ID, Value: string(row.Value)})
	}
	return out
}

// 草稿能力查询只是只读快照：既不能写预留、也不能改探针引用与修复预算。
// 正对照（Authorize 真的落行并 +1 预算）证明这里的「无变化」不是因为整条路都不写库。
func TestTrackDraftCapabilityIssuesNoSideEffects(t *testing.T) {
	ctx, db := testdb.New(t)
	now := time.Now()
	g := db.Group.Create().SetName("g").SaveX(ctx)
	a := db.Asset.Create().SetHostname("a").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
	owner := uuid.New()
	session := db.AgentSession.Create().SetCreatedAt(now.Add(-time.Minute)).SetKind("task").
		SetInitiator(commandgate.SystemActor).SetGroupID(g.ID).SetModel("m").SetStatus("running").
		SetRunOwner(owner).SetRunExpiresAt(now.Add(10 * time.Minute)).SetRunDeadlineAt(now.Add(20 * time.Minute)).SaveX(ctx)
	db.Task.Create().SetID(findings.FollowupTask).SetName("followup").SetSchedule("*/30 * * * *").SetPrompt("p").SaveX(ctx)
	db.TaskRun.Create().SetTaskID(findings.FollowupTask).SetSessionID(session.ID).SetGroupID(g.ID).
		SetScheduledAt(now.Add(-time.Minute)).SetStatus("running").SaveX(ctx)
	f := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("disk-full").SetTitle("磁盘空间不足").
		SetStatus("open").SetWorkOwner("ai").SetWorkSessionID(session.ID).
		SetWorkLeaseUntil(now.Add(10 * time.Minute)).SaveX(ctx)
	session.Update().SetSubjects([]string{"finding:" + f.ID.String()}).ExecX(ctx)
	// 管理员回收授权：没有它就落不到 ready。
	grant := repairpolicy.Grant{ID: uuid.New(), Action: repairpolicy.ReclaimDisk, GroupID: g.ID,
		AssetIDs: []uuid.UUID{a.ID}, Paths: []string{"/srv/cache"}, ExpiresAt: now.Add(time.Hour), CooldownMinutes: 60}
	admin := db.User.Create().SetUsername("admin").SetPasswordHash("h").SetRole("admin").SaveX(ctx)
	store := &repairpolicy.Store{DB: db}
	if err := store.Save(auth.WithUser(ctx, admin), repairpolicy.Policy{Grants: []repairpolicy.Grant{grant}}, "test"); err != nil {
		t.Fatal(err)
	}
	// 真实探针回执经 RecordProbe 落成 repair-probe/ 引用。
	probe := db.Command.Create().SetAssetID(a.ID).SetKind("exec").SetCmd("df -P /").SetStatus("succeeded").
		SetExitCode(0).SetStdout(agentchatDiskHeader + "/dev/root 1000 950 50 95% /\n").
		SetCreatedAt(now.Add(-3 * time.Second)).SetCompletedAt(now.Add(-2 * time.Second)).SaveX(ctx)
	if err := store.RecordProbe(ctx, session, probe); err != nil {
		t.Fatal(err)
	}
	// 任务租约上下文：Authorize 与 TaskRun 领取路径都要求它。
	leaseCtx := context.WithValue(ctx, taskOwnerKey{}, owner)

	// 基线必须取在 Capabilities 校验之前：取在校验之后会把校验期间的副作用洗掉。
	beforeRows := repairRowsSnapshot(t, ctx, db)
	beforeFindings := findingsTableSnapshot(t, ctx, db)
	if len(beforeRows) == 0 {
		t.Fatal("基线快照为空，逐字段比较会退化成空比较")
	}

	// 先确认前置条件真的是 ready，否则后面的「无变化」毫无意义。
	if state, err := store.Capabilities(ctx, session.GroupID, session.ID, f, "apt-get clean", "/"); err != nil || state.Status != "ready" {
		t.Fatalf("前置条件不是 ready：%+v %v", state, err)
	}
	// 只读能力查询本身不改任何行。
	assertFindingsTableUnchanged(t, beforeFindings, findingsTableSnapshot(t, ctx, db), "只读能力查询")
	if after := repairRowsSnapshot(t, ctx, db); len(after) != len(beforeRows) {
		t.Fatalf("只读能力查询改动了预留/探针行数：%d → %d", len(beforeRows), len(after))
	}

	// track 登记一条全新待办，确保真的走草稿入口（登记已存在的行会走已落库入口，
	// 那样注入到 DraftCapabilities 的副作用永远碰不到，测试就成了假绿）。
	// 用独立会话登记：自治跟进会话受「只能更新本轮有效领取的待办」限制，会先被拦下，
	// 执行流就到不了草稿能力查询。
	creatorSession := db.AgentSession.Create().SetCreatedAt(time.Now().Add(-time.Minute)).SetKind("task").
		SetInitiator(commandgate.SystemActor).SetGroupID(g.ID).SetModel("m").SetStatus("running").SaveX(ctx)
	svc := productionTrackService(db)
	args := []byte(`{"host":"` + a.ID.String() + `","key":"disk-root-full","title":"根盘使用率 96%",` +
		`"detail":"df -P / 显示 96%","severity":"high","status":"open","repair_command":"apt-get clean"}`)
	out, err := svc.tool(ctx, creatorSession, commandgate.Request{System: true}, "track", args)
	if err != nil {
		t.Fatalf("新登记失败：%v", err)
	}
	// 预算断言必须查这次真正登记出来的那一行：读旧 f.ID 会漏掉新草稿被偷偷加预算的情况。
	var created struct {
		ID  string `json:"id"`
		New bool   `json:"new"`
	}
	if err := json.Unmarshal([]byte(out), &created); err != nil {
		t.Fatal(err, out)
	}
	if !created.New || created.ID == "" {
		t.Fatalf("新登记应返回 new=true 与真实 id：%s", out)
	}
	createdRow := db.Finding.Query().Where(finding.KeyEQ("disk-root-full")).OnlyX(ctx)
	if createdRow.ID.String() != created.ID {
		t.Fatalf("返回的 id %s 与落库行 %s 不一致", created.ID, createdRow.ID)
	}
	afterRows := repairRowsSnapshot(t, ctx, db)
	if len(afterRows) != len(beforeRows) {
		t.Fatalf("track 改动了预留/探针行数：%d → %d", len(beforeRows), len(afterRows))
	}
	for i := range beforeRows {
		if beforeRows[i] != afterRows[i] {
			t.Fatalf("track 改写了同一行：%+v → %+v", beforeRows[i], afterRows[i])
		}
	}
	// 新登记这一行也不该被消费预算。
	var createdWork findings.Work
	if len(createdRow.Work) > 0 {
		if err := json.Unmarshal(createdRow.Work, &createdWork); err != nil {
			t.Fatal(err)
		}
	}
	if createdWork.RepairAttempts != 0 || createdWork.RepairAt != nil {
		t.Fatalf("新登记消费了修复预算：attempts=%d at=%v", createdWork.RepairAttempts, createdWork.RepairAt)
	}
	// 原 followup 待办同样不被触碰。
	row := db.Finding.GetX(ctx, f.ID)
	var w findings.Work
	if len(row.Work) > 0 {
		if err := json.Unmarshal(row.Work, &w); err != nil {
			t.Fatal(err)
		}
	}
	if w.RepairAttempts != 0 || w.RepairAt != nil {
		t.Fatalf("track 消费了修复预算：attempts=%d at=%v", w.RepairAttempts, w.RepairAt)
	}

	// 正对照：执行期授权必须真的落出预留并 +1 预算。
	if err := store.Authorize(leaseCtx, session, f, "apt-get clean"); err != nil {
		t.Fatalf("执行期授权失败：%v", err)
	}
	if n := db.Setting.Query().Where(setting.IDContainsFold("repair-use/")).CountX(ctx); n != 1 {
		t.Fatalf("Authorize 没有落出预留行：%d", n)
	}
	row = db.Finding.GetX(ctx, f.ID)
	w = findings.Work{}
	if err := json.Unmarshal(row.Work, &w); err != nil {
		t.Fatal(err)
	}
	if w.RepairAttempts != 1 || w.RepairAt == nil {
		t.Fatalf("Authorize 没有消费预算：attempts=%d at=%v", w.RepairAttempts, w.RepairAt)
	}
}

// 省掉 blocker 时，一致性校验必须面对「本次实际要保存的阻塞」（继承来的旧值），
// 否则校验看到空值直接放行，落库留下与依赖状态矛盾的分类。
func TestTrackOmittedBlockerValidatesInheritedValue(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("g").SaveX(ctx)
	a := db.Asset.Create().SetHostname("a").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
	session := db.AgentSession.Create().SetCreatedAt(time.Now().Add(-time.Minute)).SetKind("task").
		SetInitiator(commandgate.SystemActor).SetGroupID(g.ID).SetModel("m").SetStatus("running").SaveX(ctx)
	upstream := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("upstream").
		SetTitle("上游缓存服务未恢复").SetStatus("open").SaveX(ctx)
	// 已有待办：旧分类是缺授权，本次新增未恢复的上游。
	existing := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("disk-root-full").
		SetTitle("根盘使用率 96%").SetStatus("open").SetWorkOwner("ai").
		SetWork(findings.EncodeWork(findings.Work{Blocker: "policy_required", Stage: "blocked", Plan: "等授权"})).SaveX(ctx)

	svc := productionTrackService(db)
	// 故意不提交 blocker。
	args := []byte(`{"host":"` + a.ID.String() + `","key":"disk-root-full","title":"根盘使用率 96%",` +
		`"detail":"df -P / 显示 96%","severity":"high","status":"open",` +
		`"repair_command":"apt-get clean","depends_on":["` + upstream.ID.String() + `"]}`)
	out, err := svc.tool(ctx, session, commandgate.Request{System: true}, "track", args)
	if err != nil {
		return // 明确拒绝也接受：不允许的只是「落库与回查矛盾」。
	}
	row := db.Finding.GetX(ctx, existing.ID)
	var w findings.Work
	if err := json.Unmarshal(row.Work, &w); err != nil {
		t.Fatal(err)
	}
	state, err := (&repairpolicy.Store{DB: db}).Capabilities(ctx, session.GroupID, session.ID, row, "apt-get clean", "/")
	if err != nil {
		t.Fatal(err)
	}
	if w.Blocker != state.Status {
		t.Fatalf("省略 blocker 时落库分类 %q 与回查 %q 矛盾（登记 %s）", w.Blocker, state.Status, out)
	}
}

// 显式声明 external_dependency 时，必须核对服务端依赖结论：上游其实已全部恢复就该拒绝，
// 不能把「已恢复」写成依赖阻塞——错误分类还会挡住后续自动修复。
func TestTrackExplicitDependencyBlockerChecksRealState(t *testing.T) {
	for _, resolved := range []bool{false, true} {
		name := "上游未恢复"
		if resolved {
			name = "上游已恢复"
		}
		t.Run(name, func(t *testing.T) {
			ctx, db := testdb.New(t)
			g := db.Group.Create().SetName("g").SaveX(ctx)
			a := db.Asset.Create().SetHostname("a").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
			session := db.AgentSession.Create().SetCreatedAt(time.Now().Add(-time.Minute)).SetKind("task").
				SetInitiator(commandgate.SystemActor).SetGroupID(g.ID).SetModel("m").SetStatus("running").SaveX(ctx)
			status := "open"
			if resolved {
				status = "resolved"
			}
			upstream := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("upstream").
				SetTitle("上游缓存服务未恢复").SetStatus(status).SaveX(ctx)
			proof := db.Command.Create().SetAssetID(a.ID).SetKind("exec").
				SetCmd("systemctl is-active app").SetStatus("succeeded").SetExitCode(0).SetStdout("inactive").
				SetCreatedAt(time.Now().Add(-30 * time.Second)).SetCompletedAt(time.Now().Add(-29 * time.Second)).SaveX(ctx)

			svc := productionTrackService(db)
			args := []byte(`{"host":"` + a.ID.String() + `","key":"disk-root-full","title":"根盘使用率 96%",` +
				`"detail":"df -P / 显示 96%","severity":"high","status":"open",` +
				`"repair_command":"apt-get clean","depends_on":["` + upstream.ID.String() + `"],` +
				`"blocker":"external_dependency","evidence_commands":["` + proof.ID.String() + `"]}`)
			out, err := svc.tool(ctx, session, commandgate.Request{System: true}, "track", args)
			if resolved {
				if err == nil {
					t.Fatalf("上游已恢复仍接受 external_dependency：%s", out)
				}
				return
			}
			if err != nil {
				t.Fatalf("上游未恢复就该能登记成依赖阻塞：%v", err)
			}
			row := db.Finding.Query().Where(finding.KeyEQ("disk-root-full")).OnlyX(ctx)
			var w findings.Work
			if err := json.Unmarshal(row.Work, &w); err != nil {
				t.Fatal(err)
			}
			state, err := (&repairpolicy.Store{DB: db}).Capabilities(ctx, session.GroupID, session.ID, row, "apt-get clean", "/")
			if err != nil {
				t.Fatal(err)
			}
			if w.Blocker != "external_dependency" || state.Status != w.Blocker {
				t.Fatalf("落库 %q 与回查 %q 不一致", w.Blocker, state.Status)
			}
		})
	}
}

// 事务内复核读到了新的依赖状态，就必须让它参与决策：分类依据在写事务边界上变了，
// 要整体回滚并报错，不能让「新指纹 + 旧分类」落库。
//
// 构造：事务外声明 external_dependency（此时上游 open，能过一致性校验）；
// 在 VerifyDependencyRecheck 这个可注入的钩子点让上游变成 resolved。
// 若没有这个钩子，就用「两次调用之间改状态」的方式逼近：
// 第一次 track 建立依赖，第二次 track 时上游已被改成 resolved。
func TestTrackTransactionRecheckRejectsChangedDependency(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("g").SaveX(ctx)
	a := db.Asset.Create().SetHostname("a").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
	session := db.AgentSession.Create().SetCreatedAt(time.Now().Add(-time.Minute)).SetKind("task").
		SetInitiator(commandgate.SystemActor).SetGroupID(g.ID).SetModel("m").SetStatus("running").SaveX(ctx)
	upstream := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("upstream").
		SetTitle("上游缓存服务未恢复").SetStatus("open").SaveX(ctx)
	existing := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("disk-root-full").
		SetTitle("根盘使用率 96%").SetStatus("open").SetWorkOwner("ai").
		SetWork(findings.EncodeWork(findings.Work{Stage: "waiting", Plan: "p"})).SaveX(ctx)
	proof := db.Command.Create().SetAssetID(a.ID).SetKind("exec").
		SetCmd("systemctl is-active app").SetStatus("succeeded").SetExitCode(0).SetStdout("inactive").
		SetCreatedAt(time.Now().Add(-30 * time.Second)).SetCompletedAt(time.Now().Add(-29 * time.Second)).SaveX(ctx)

	// 先登记一次，让这行带上 external_dependency 与依赖指纹。
	first := db.Finding.GetX(ctx, existing.ID)
	if err := (&Service{DB: db}).saveFindingPlan(ctx, session, first, "等上游", "external_dependency",
		[]uuid.UUID{proof.ID}, findingPlanOptions{RepairCommand: "apt-get clean", DependsOn: &[]uuid.UUID{upstream.ID}}); err != nil {
		t.Fatalf("建立依赖失败：%v", err)
	}
	// 现在把上游改成已恢复：分类依据与库内依赖状态分叉。
	upstream.Update().SetStatus("resolved").ExecX(ctx)

	// 再次提交同一分类：服务端必须发现上游其实已恢复并拒绝，而不是沿用旧分类。
	again := db.Finding.GetX(ctx, existing.ID)
	err := (&Service{DB: db}).saveFindingPlan(ctx, session, again, "仍等上游", "external_dependency",
		[]uuid.UUID{proof.ID}, findingPlanOptions{RepairCommand: "apt-get clean", DependsOn: &[]uuid.UUID{upstream.ID}})
	if err == nil {
		t.Fatal("上游已恢复仍接受 external_dependency")
	}
	// 拒绝后原分类与指纹保持原样，不能落半改状态。
	row := db.Finding.GetX(ctx, existing.ID)
	var w findings.Work
	if err := json.Unmarshal(row.Work, &w); err != nil {
		t.Fatal(err)
	}
	if w.Blocker != "external_dependency" {
		t.Fatalf("拒绝后分类被改动：%q", w.Blocker)
	}
}

// 覆盖成 external_dependency 时必须清掉 RetryAt：新分类不来自那个维护窗口，
// 否则 WorkNextCheckAt 会被提前到窗口开始时刻，退避节奏错乱。
func TestTrackDependencyOverrideClearsRetryAt(t *testing.T) {
	ctx, db := testdb.New(t)
	now := time.Now()
	g := db.Group.Create().SetName("g").SaveX(ctx)
	a := db.Asset.Create().SetHostname("a").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
	session := db.AgentSession.Create().SetCreatedAt(now.Add(-time.Minute)).SetKind("task").
		SetInitiator(commandgate.SystemActor).SetGroupID(g.ID).SetModel("m").SetStatus("running").SaveX(ctx)
	upstream := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("upstream").
		SetTitle("上游缓存服务未恢复").SetStatus("open").SaveX(ctx)
	// 管理员授权带一个 20 分钟后开始的维护窗口：能力查询会据此给出 RetryAt。
	window := now.Add(20 * time.Minute)
	admin := db.User.Create().SetUsername("admin").SetPasswordHash("h").SetRole("admin").SaveX(ctx)
	store := &repairpolicy.Store{DB: db}
	grant := repairpolicy.Grant{ID: uuid.New(), Action: repairpolicy.ReclaimDisk, GroupID: g.ID,
		AssetIDs: []uuid.UUID{a.ID}, Paths: []string{"/srv/cache"},
		NotBefore: &window, ExpiresAt: window.Add(time.Hour), CooldownMinutes: 60}
	if err := store.Save(auth.WithUser(ctx, admin), repairpolicy.Policy{Grants: []repairpolicy.Grant{grant}}, "test"); err != nil {
		t.Fatal(err)
	}
	existing := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("disk-full").
		SetTitle("磁盘空间不足").SetStatus("open").SetWorkOwner("ai").
		SetWork(findings.EncodeWork(findings.Work{Blocker: "maintenance_window_required", Stage: "blocked", Plan: "等窗口"})).SaveX(ctx)

	svc := productionTrackService(db)
	// 显式声明 external_dependency，确保真的走到 preparePlanConditions 里「覆盖分类」那条分支；
	// 省略 blocker 会被上面的一致性校验提前拒绝，测不到 RetryAt 清理。
	proof := db.Command.Create().SetAssetID(a.ID).SetKind("exec").
		SetCmd("systemctl is-active app").SetStatus("succeeded").SetExitCode(0).SetStdout("inactive").
		SetCreatedAt(now.Add(-30 * time.Second)).SetCompletedAt(now.Add(-29 * time.Second)).SaveX(ctx)
	args := []byte(`{"host":"` + a.ID.String() + `","key":"disk-full","title":"磁盘空间不足",` +
		`"detail":"df -P / 显示 96%","severity":"high","status":"open",` +
		`"repair_command":"apt-get clean","depends_on":["` + upstream.ID.String() + `"],` +
		`"blocker":"external_dependency","evidence_commands":["` + proof.ID.String() + `"]}`)
	if _, err := svc.tool(ctx, session, commandgate.Request{System: true}, "track", args); err != nil {
		t.Logf("登记被拒：%v", err)
	}
	row := db.Finding.GetX(ctx, existing.ID)
	var w findings.Work
	if err := json.Unmarshal(row.Work, &w); err != nil {
		t.Fatal(err)
	}
	state, err := store.Capabilities(ctx, session.GroupID, session.ID, row, "apt-get clean", "/")
	if err != nil {
		t.Fatal(err)
	}
	if w.Blocker != "external_dependency" || state.Status != w.Blocker {
		t.Fatalf("分类与回查不一致：落库 %q / 回查 %q", w.Blocker, state.Status)
	}
	// 三者必须一致：落库分类、落库 RetryAt、回查 RetryAt。
	if (w.RetryAt == nil) != (state.RetryAt == nil) {
		t.Fatalf("RetryAt 不一致：落库 %v / 回查 %v", w.RetryAt, state.RetryAt)
	}
	if w.RetryAt != nil && !w.RetryAt.Equal(*state.RetryAt) {
		t.Fatalf("RetryAt 不一致：落库 %v / 回查 %v", w.RetryAt, state.RetryAt)
	}
	// 依赖阻塞的退避不该是 20 分钟的维护窗口，而是按 external_dependency 计算（上限 12h）。
	if row.WorkNextCheckAt != nil && row.WorkNextCheckAt.Sub(now) < time.Hour {
		t.Fatalf("WorkNextCheckAt=%v 被提前到维护窗口时刻，应按依赖阻塞退避", row.WorkNextCheckAt.Sub(now))
	}
}
