//go:build integration

package agentchat

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"openxdr/server/ent"
	"openxdr/server/internal/commandgate"
	"openxdr/server/internal/findings"
	"openxdr/server/internal/repairpolicy"
	"openxdr/server/internal/testdb"
)

// productionTrackService 按 main.go 的装配接上真实 repairpolicy.Store：
// 能力快照不是测试桩，新登记必须在这套真实依赖下走通（两个入口都注入，缺一即装配不完整）。
func productionTrackService(db *ent.Client) *Service {
	store := &repairpolicy.Store{DB: db}
	svc := &Service{DB: db}
	svc.FindingRepairCapabilities = func(ctx context.Context, session *ent.AgentSession, f *ent.Finding, cmd, mount string) (findings.RepairCapabilities, error) {
		return store.Capabilities(ctx, session.GroupID, session.ID, f, cmd, mount)
	}
	svc.FindingDraftRepairCapabilities = func(ctx context.Context, session *ent.AgentSession, f *ent.Finding, cmd, mount string) (findings.RepairCapabilities, error) {
		return store.DraftCapabilities(ctx, session.GroupID, session.ID, f, cmd, mount)
	}
	svc.FindingPlanCapabilitiesTx = func(ctx context.Context, txDB *ent.Client, session *ent.AgentSession, f *ent.Finding, cmd, mount string, _ bool) (findings.RepairCapabilities, error) {
		return store.PlanCapabilities(ctx, txDB, session.GroupID, session.ID, f, cmd, mount)
	}
	return svc
}

// 真实装配下登记全新待办：草稿尚未插入，能力快照必须能在不回库按 ID 重读的前提下核对完
// 前置条件，否则新登记 100% 失败（生产环境实测 session_messages 里四次 track 全部报
// ent: finding not found，findings 表始终为空）。
func TestTrackNewFindingUsesRealRepairCapabilities(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("g").SaveX(ctx)
	a := db.Asset.Create().SetHostname("a").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
	session := db.AgentSession.Create().SetCreatedAt(time.Now().Add(-time.Minute)).SetKind("task").
		SetInitiator(commandgate.SystemActor).SetGroupID(g.ID).SetModel("m").SetStatus("running").SaveX(ctx)
	svc := productionTrackService(db)
	args := []byte(`{"host":"` + a.ID.String() + `","key":"disk-root-full","title":"根盘使用率 96%","detail":"df -P / 显示 96%，构建缓存持续增长","severity":"high","status":"open","next_step":"先只读复查增长来源，再在授权内回收"}`)

	out, err := svc.tool(ctx, session, commandgate.Request{System: true}, "track", args)
	if err != nil {
		t.Fatalf("真实装配下新登记失败：%v", err)
	}
	var got struct {
		ID     string `json:"id"`
		Status string `json:"status"`
		New    bool   `json:"new"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err, out)
	}
	if !got.New || got.ID == "" || got.Status != "open" {
		t.Fatalf("新登记应返回 new=true 与真实 id：%s", out)
	}
	row, err := db.Finding.Query().Only(ctx)
	if err != nil {
		t.Fatalf("新登记的待办没有落库：%v", err)
	}
	if row.ID.String() != got.ID || row.Status != "open" || row.SessionID == nil || *row.SessionID != session.ID {
		t.Fatalf("落库行与返回值不一致：%+v / %s", row, out)
	}
	// 两条路径共用同一份前置条件实现，计划字段必须照旧写全。
	var w findings.Work
	if err := json.Unmarshal(row.Work, &w); err != nil {
		t.Fatal(err)
	}
	if w.Version != 3 || w.Stage != "waiting" || w.Plan != "先只读复查增长来源，再在授权内回收" ||
		w.PolicyFingerprint == "" || w.OriginalTitle != "根盘使用率 96%" || fPtrString(row.WorkNextCheckAt) == "" {
		t.Fatalf("新登记计划未写全：%+v %s", w, row.Work)
	}

	// 第二次同 key：已落库路径接管，不得产生新行。
	out, err = svc.tool(ctx, session, commandgate.Request{System: true}, "track", []byte(
		`{"host":"`+a.ID.String()+`","key":"disk-root-full","title":"根盘使用率 96%","detail":"df -P / 仍为 96%","severity":"high","status":"open"}`))
	if err != nil || !strings.Contains(out, `"reopened":false`) {
		t.Fatalf("已落库待办应按相同 key 复查：%s %v", out, err)
	}
	if n := db.Finding.Query().CountX(ctx); n != 1 {
		t.Fatalf("同 key 复查产生了新行：%d", n)
	}
}

func fPtrString(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.Format(time.RFC3339Nano)
}

// 装配只给已落库入口、没给草稿入口：此刻拿不到草稿的前置条件，宁可拒绝登记，
// 也不能拿已落库入口去凑（它按 ID 回库必然 NotFound），更不能跳过核对就落行。
func TestTrackNewFindingRefusesIncompleteDraftAssembly(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("g").SaveX(ctx)
	a := db.Asset.Create().SetHostname("a").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
	session := db.AgentSession.Create().SetCreatedAt(time.Now().Add(-time.Minute)).SetKind("task").
		SetInitiator(commandgate.SystemActor).SetGroupID(g.ID).SetModel("m").SetStatus("running").SaveX(ctx)
	svc := &Service{DB: db}
	svc.FindingRepairCapabilities = func(context.Context, *ent.AgentSession, *ent.Finding, string, string) (findings.RepairCapabilities, error) {
		return findings.RepairCapabilities{Status: "ready"}, nil
	}
	args := []byte(`{"host":"` + a.ID.String() + `","key":"k","title":"t","detail":"d","severity":"low","status":"open"}`)
	if out, err := svc.tool(ctx, session, commandgate.Request{System: true}, "track", args); err == nil {
		t.Fatalf("草稿入口缺失仍登记成功：%s", out)
	}
	if n := db.Finding.Query().CountX(ctx); n != 0 {
		t.Fatal("装配不完整却留下了行", n)
	}
	// 两个入口都未注入（对话装配）时不受影响：没有可信能力查询就不核对，行为与改动前一致。
	if out, err := (&Service{DB: db}).tool(ctx, session, commandgate.Request{System: true}, "track", args); err != nil || !strings.Contains(out, `"new":true`) {
		t.Fatalf("未注入任何能力查询的装配被误伤：%s %v", out, err)
	}
}

// 草稿路径不能放宽服务端已有的阻塞核对：模型猜的分类与服务端结论不符就要拒绝，且不留行。
func TestTrackDraftPathKeepsServerSideBlockerChecks(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("g").SaveX(ctx)
	a := db.Asset.Create().SetHostname("a").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
	session := db.AgentSession.Create().SetCreatedAt(time.Now().Add(-time.Minute)).SetKind("task").
		SetInitiator(commandgate.SystemActor).SetGroupID(g.ID).SetModel("m").SetStatus("running").SaveX(ctx)
	svc := productionTrackService(db)
	register := func(blocker string) (string, error) {
		return svc.tool(ctx, session, commandgate.Request{System: true}, "track", []byte(
			`{"host":"`+a.ID.String()+`","key":"disk-root-full","title":"根盘使用率 96%","detail":"df -P / 显示 96%","severity":"high","status":"open","blocker":"`+blocker+`","repair_command":"apt-get clean"}`))
	}
	// 没有维护授权时服务端结论是 policy_required：猜成 probe_invalid 必须拒绝。
	if out, err := register("probe_invalid"); err == nil {
		t.Fatalf("草稿路径放过了与服务端结论不符的阻塞：%s", out)
	}
	if n := db.Finding.Query().CountX(ctx); n != 0 {
		t.Fatal("校验失败的登记留下了行", n)
	}
	out, err := register("policy_required")
	if err != nil || !strings.Contains(out, `"new":true`) {
		t.Fatalf("与服务端结论一致的阻塞应可登记：%s %v", out, err)
	}
	row := db.Finding.Query().OnlyX(ctx)
	var draftWork findings.Work
	if err := json.Unmarshal(row.Work, &draftWork); err != nil {
		t.Fatal(err)
	}
	if draftWork.Blocker != "policy_required" || draftWork.BlockerDetail == "" || draftWork.Stage != "blocked" || draftWork.RepairCommand != "apt-get clean" {
		t.Fatalf("草稿路径未按共用实现写入阻塞计划：%+v", draftWork)
	}

	// 同 key 第二次走已落库语义，计划字段应与草稿路径一致（两条路共用同一份实现）。
	if _, err := register("policy_required"); err != nil {
		t.Fatal(err)
	}
	var persistedWork findings.Work
	if err := json.Unmarshal(db.Finding.Query().OnlyX(ctx).Work, &persistedWork); err != nil {
		t.Fatal(err)
	}
	if persistedWork.Blocker != draftWork.Blocker || persistedWork.BlockerDetail != draftWork.BlockerDetail ||
		persistedWork.Stage != draftWork.Stage || persistedWork.PolicyFingerprint != draftWork.PolicyFingerprint ||
		persistedWork.RepairCommand != draftWork.RepairCommand || persistedWork.Version != draftWork.Version {
		t.Fatalf("两条入口写入的计划不一致：草稿 %+v / 已落库 %+v", draftWork, persistedWork)
	}
}
