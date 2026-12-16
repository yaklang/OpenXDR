//go:build integration

package agentchat

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/commandgate"
	"openxdr/server/internal/findings"
	"openxdr/server/internal/testdb"
)

// 上游待办被删（资产转组）后，下游计划照常写入：续标、补计划不报错，显式 depends_on=[] 能去掉失效的边，
// 但依赖仍按无法核实处理，模型不能借此解除阻塞
func TestTrackPlanToleratesDeletedUpstream(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("g").SaveX(ctx)
	a := db.Asset.Create().SetHostname("a").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
	session := db.AgentSession.Create().SetCreatedAt(time.Now().Add(-time.Minute)).SetKind("task").
		SetInitiator(commandgate.SystemActor).SetGroupID(g.ID).SetModel("m").SetStatus("running").SaveX(ctx)
	dead := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("dead").SetTitle("上游").SaveX(ctx)
	live := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("live").SetTitle("上游未恢复").SaveX(ctx)
	mk := func(key string, deps ...uuid.UUID) uuid.UUID {
		return db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey(key).SetTitle("根盘使用率 96%").SetWorkOwner("ai").
			SetWork(findings.EncodeWork(findings.Work{Blocker: "external_dependency", DependsOn: deps, Stage: "blocked", Plan: "等上游"})).SaveX(ctx).ID
	}
	only := mk("only-dead", dead.ID)
	mixed := mk("mixed", dead.ID, live.ID)
	db.Finding.DeleteOneID(dead.ID).ExecX(ctx)

	svc := productionTrackService(db)
	track := func(key, extra string) error {
		args := `{"host":"` + a.ID.String() + `","key":"` + key + `","title":"根盘使用率 96%","detail":"df -P / 仍 96%","severity":"high","status":"open"` + extra + `}`
		_, err := svc.tool(ctx, session, commandgate.Request{System: true}, "track", []byte(args))
		return err
	}
	work := func(id uuid.UUID) findings.Work {
		var w findings.Work
		if err := json.Unmarshal(db.Finding.GetX(ctx, id).Work, &w); err != nil {
			t.Fatal(err)
		}
		return w
	}

	if err := track("only-dead", `,"next_step":"继续等上游"`); err != nil {
		t.Fatalf("不传 depends_on 时失效上游应按未恢复处理并写入: %v", err)
	}
	if w := work(only); w.Blocker != "external_dependency" || w.Plan != "继续等上游" || len(w.DependsOn) != 1 {
		t.Fatalf("应保留旧阻塞与依赖并写入新计划: %+v", w)
	}
	if err := track("only-dead", `,"blocker":"none"`); err == nil {
		t.Fatal("上游失效不能当成恢复解除阻塞")
	}
	if err := track("only-dead", `,"depends_on":[]`); err != nil {
		t.Fatalf("显式 depends_on=[] 应能去掉失效的依赖边: %v", err)
	}
	if w := work(only); w.Blocker != "external_dependency" || len(w.DependsOn) != 0 {
		t.Fatalf("去掉失效边后仍保留 external_dependency: %+v", w)
	}
	if err := track("only-dead", `,"blocker":"none"`); err == nil {
		t.Fatal("去掉失效边后模型仍不能解除依赖阻塞")
	}
	if err := track("mixed", `,"depends_on":[]`); err == nil {
		t.Fatal("还有在组内未恢复的上游时不能清空 depends_on")
	}
	if err := track("mixed", `,"depends_on":["`+live.ID.String()+`"]`); err != nil {
		t.Fatalf("只去掉失效的边、保留未恢复上游应成功: %v", err)
	}
	if w := work(mixed); w.Blocker != "external_dependency" || len(w.DependsOn) != 1 || w.DependsOn[0] != live.ID {
		t.Fatalf("应只剩在组内的上游: %+v", w)
	}
	if err := track("mixed", `,"depends_on":["`+dead.ID.String()+`"]`); err == nil {
		t.Fatal("不能新登记已不存在的上游")
	}
}

// 写操作闸门按资产：同主机任一领取的待办在等人或等上游，写到哪条待办名下都拒绝；只读照常；冷却中的服务换个写法重启也拒绝
func TestFindingHostWriteGateCoversSiblings(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("g").SaveX(ctx)
	a := db.Asset.Create().SetHostname("a").SetGroupID(g.ID).SetOs("linux").SaveX(ctx)
	session := db.AgentSession.Create().SetKind("task").SetInitiator("system").SetGroupID(g.ID).SetModel("m").SetStatus("running").SaveX(ctx)
	db.Task.Create().SetID(findings.FollowupTask).SetName("followup").SetSchedule("*/30 * * * *").SetPrompt("p").ExecX(ctx)
	db.TaskRun.Create().SetTaskID(findings.FollowupTask).SetGroupID(g.ID).SetSessionID(session.ID).SetScheduledAt(time.Now()).SetStatus("running").ExecX(ctx)
	lease := time.Now().Add(time.Hour)
	free := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("free").SetTitle("t").SetWorkOwner("ai").
		SetWorkSessionID(session.ID).SetWorkLeaseUntil(lease).SetWork(findings.EncodeWork(findings.Work{Stage: "investigating"})).SaveX(ctx)
	sibling := db.Finding.Create().SetGroupID(g.ID).SetAssetID(a.ID).SetKey("sibling").SetTitle("t").SetWorkOwner("ai").
		SetWorkSessionID(session.ID).SetWorkLeaseUntil(lease).SaveX(ctx)
	setSibling := func(w findings.Work) {
		w.Stage = "blocked"
		db.Finding.UpdateOneID(sibling.ID).SetWork(findings.EncodeWork(w)).ExecX(ctx)
	}
	svc := &Service{DB: db}
	exec := func(cmd string) error {
		_, _, err := svc.findingExecTarget(ctx, session, a.ID, cmd, free.ID)
		return err
	}

	if err := exec("docker restart web"); err != nil {
		t.Fatalf("同主机没有人工阻塞时非模板写操作应交通用闸门: %v", err)
	}
	future := time.Now().Add(time.Hour)
	for _, w := range []findings.Work{
		{Blocker: "manual_business_decision", Question: "Q-1"},
		{Blocker: "legacy_decommission_confirm"},
		{Blocker: "permission"},
		{Blocker: "unsupported"},
		{Blocker: "external_dependency"},
	} {
		setSibling(w)
		if err := exec("docker restart web"); err == nil || !strings.Contains(err.Error(), sibling.ID.String()) {
			t.Fatalf("同主机待办处于 %s 时写操作应拒绝并指明原因: %v", w.Blocker, err)
		}
		if err := exec("systemctl status nginx"); err != nil {
			t.Fatalf("只读命令应照常放行 (%s): %v", w.Blocker, err)
		}
	}

	setSibling(findings.Work{Blocker: "cooldown", RetryAt: &future, RepairCommand: "systemctl restart -- nginx.service"})
	for _, cmd := range []string{"systemctl restart nginx", "sudo service nginx restart", "systemctl --no-block try-restart nginx.service", "true && systemctl reload-or-restart nginx",
		"sudo -u root systemctl restart nginx", "systemctl -H x restart nginx", "env systemctl restart nginx", "sh -c 'systemctl restart nginx'", "systemctl stop nginx; systemctl start nginx"} {
		if err := exec(cmd); err == nil || !strings.Contains(err.Error(), "冷却") {
			t.Fatalf("冷却期内换写法重启同一服务应拒绝: %s: %v", cmd, err)
		}
	}
	if err := exec("systemctl restart redis"); err != nil {
		t.Fatalf("冷却只管同一服务: %v", err)
	}
	past := time.Now().Add(-time.Minute)
	setSibling(findings.Work{Blocker: "cooldown", RetryAt: &past, RepairCommand: "systemctl restart -- nginx.service"})
	if err := exec("systemctl restart nginx"); err != nil {
		t.Fatalf("冷却已过不再拦截: %v", err)
	}

	setSibling(findings.Work{Blocker: "maintenance_window_required", RetryAt: &future, RepairCommand: "systemctl restart -- postgresql.service"})
	if err := exec("systemctl restart postgresql"); err == nil || !strings.Contains(err.Error(), "维护窗口") {
		t.Fatalf("借其他待办在窗口前动同主机待办登记的服务应拒绝: %v", err)
	}
	if err := exec("systemctl restart redis"); err != nil {
		t.Fatalf("维护窗口只管登记的服务: %v", err)
	}
	setSibling(findings.Work{Blocker: "maintenance_window_required", RetryAt: &past, RepairCommand: "systemctl restart -- postgresql.service"})
	if err := exec("systemctl restart postgresql"); err != nil {
		t.Fatalf("窗口已开始不再拦截: %v", err)
	}
}
