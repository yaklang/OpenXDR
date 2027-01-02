//go:build integration

package containment

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	entasset "openxdr/server/ent/asset"
	entcontainment "openxdr/server/ent/containment"
	"openxdr/server/pb"
)

// 等待期间涉事进程收到 agent 退出事件：自动收为 declined 并写明原因，不推送通知；无退出事件时保守保留提议
func TestKillProposalAutoClosesWhenProcessExitsWhileWaiting(t *testing.T) {
	f := setup(t)
	web := f.host(t, "web", "10.66.1.183", nil, "")
	alExit := f.alertOn(t, web, "rule-exit", 1007, "", `{"activity_id":1,"process":{"pid":4242,"name":"sh"}}`)
	alKeep := f.alertOn(t, web, "rule-keep", 1007, "", `{"activity_id":1,"process":{"pid":4243,"name":"nc"}}`)
	f.incidentWith(t, "malicious", 80, alExit)
	f.incidentWith(t, "suspicious", 75, alKeep)

	e := f.verdictEngine()
	var pushed []string
	e.Notify = func(_ context.Context, title, text, _ string) error {
		pushed = append(pushed, title+"\n"+text)
		return nil
	}
	if err := e.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	pExit := f.client.Containment.Query().Where(entcontainment.PidEQ(4242)).OnlyX(f.ctx)
	pKeep := f.client.Containment.Query().Where(entcontainment.PidEQ(4243)).OnlyX(f.ctx)
	if pExit.State != entcontainment.StateProposed || pKeep.State != entcontainment.StateProposed {
		t.Fatalf("初始均应为 proposed：%s %s", pExit.State, pKeep.State)
	}

	ev := f.client.Event.GetX(f.ctx, *alExit.EventID)
	f.client.Event.Create().SetTs(ev.Ts.Add(5 * time.Second)).SetClassUID(1007).SetSource("agent").SetAssetID(web.ID).
		SetProcessGUID(*ev.ProcessGUID).SetRaw(json.RawMessage(`{"activity_id":2,"process":{"pid":4242,"name":"sh"}}`)).SaveX(f.ctx)

	f.now = f.now.Add(10 * time.Second)
	if err := e.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	gotExit := f.client.Containment.GetX(f.ctx, pExit.ID)
	if gotExit.State != entcontainment.StateDeclined || gotExit.EndedAt == nil || gotExit.ExpiresAt != nil || !strings.Contains(gotExit.Reason, "涉事进程已退出，自动作废") {
		t.Fatalf("已退出进程提议应自动收为 declined 并写原因：state=%s ended=%v exp=%v reason=%q", gotExit.State, gotExit.EndedAt, gotExit.ExpiresAt, gotExit.Reason)
	}
	if gotKeep := f.client.Containment.GetX(f.ctx, pKeep.ID); gotKeep.State != entcontainment.StateProposed {
		t.Fatalf("无退出事件时必须保守保留提议：%s", gotKeep.State)
	}
}

// execHead 遇到本实例退出事件即停止，绝不跨过退出事件追到同父进程复用同 PID 的新进程
func TestExecHeadStopsAtExitOnPIDReuse(t *testing.T) {
	f := setup(t)
	host := f.host(t, "ci-runner", "10.66.1.185", nil, "")
	pguid := uuid.New()
	raw := func(act int, name string) string {
		if act == 2 {
			return `{"activity_id":2,"process":{"pid":6000,"name":"` + name + `"}}`
		}
		return `{"activity_id":1,"process":{"pid":6000,"name":"` + name + `","parent_process":{"pid":4000,"name":"rustc"}}}`
	}
	al := f.alertOn(t, host, "rule-x", 1007, "", raw(1, "cc"))
	origin := f.client.Event.GetX(f.ctx, *al.EventID)
	f.client.Event.UpdateOneID(origin.ID).SetParentProcessGUID(pguid).ExecX(f.ctx)

	// 原进程退出，随后同父进程复用 PID 6000 启动新进程
	f.client.Event.Create().SetTs(origin.Ts.Add(2 * time.Second)).SetClassUID(1007).SetSource("agent").SetAssetID(host.ID).
		SetProcessGUID(*origin.ProcessGUID).SetRaw(json.RawMessage(raw(2, "cc"))).SaveX(f.ctx)
	reused := f.client.Event.Create().SetTs(origin.Ts.Add(10 * time.Second)).SetClassUID(1007).SetSource("agent").SetAssetID(host.ID).
		SetProcessGUID(uuid.New()).SetParentProcessGUID(pguid).SetRaw(json.RawMessage(raw(1, "cargo"))).SaveX(f.ctx)

	f.incidentWith(t, "suspicious", 75, al)
	e := f.verdictEngine()
	f.now = origin.Ts.Add(15 * time.Second)
	head, err := e.execHead(f.ctx, host.ID, *origin.ProcessGUID, 6000, origin.Ts)
	if err != nil {
		t.Fatal(err)
	}
	if head == *reused.ProcessGUID || head != *origin.ProcessGUID {
		t.Fatalf("execHead 不得跨过退出事件追到复用 PID 的新进程：got=%s origin=%s reused=%s", head, origin.ProcessGUID, reused.ProcessGUID)
	}
	if err := e.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if n := f.client.Containment.Query().Where(entcontainment.KindEQ("kill_process")).CountX(f.ctx); n != 0 {
		t.Fatalf("原进程已退出不应再提 kill_process：%d", n)
	}
}

// 同一事件、同一主机最多一条待批准的结束进程提议：
// - 有祖先关系时优先选进程树最靠上的，理由写「另有 N 个相关进程」；
// - 无祖先关系时选最新的一个，理由写「另有 N 个相关进程」；
// - 已有开着的提议时再来新进程告警与新结论也不再新提。
func TestSingleKillProposalPerIncidentHostAndSelectionOrder(t *testing.T) {
	t.Run("优先进程树最靠上的祖先且已有开着的不重复提", func(t *testing.T) {
		f := setup(t)
		host := f.host(t, "ci-tree", "10.66.1.186", nil, "")
		alRoot := f.alertOn(t, host, "rule-1", 1007, "", `{"activity_id":1,"process":{"pid":7001,"name":"sh"}}`)
		alMid := f.alertOn(t, host, "rule-2", 1007, "", `{"activity_id":1,"process":{"pid":7002,"name":"bash"}}`)
		alLeaf := f.alertOn(t, host, "rule-3", 1007, "", `{"activity_id":1,"process":{"pid":7003,"name":"cc"}}`)

		evRoot := f.client.Event.GetX(f.ctx, *alRoot.EventID)
		evMid := f.client.Event.GetX(f.ctx, *alMid.EventID)
		evLeaf := f.client.Event.GetX(f.ctx, *alLeaf.EventID)
		f.client.Event.UpdateOneID(evRoot.ID).SetTs(f.now.Add(-3 * time.Minute)).ExecX(f.ctx)
		f.client.Event.UpdateOneID(evMid.ID).SetTs(f.now.Add(-2 * time.Minute)).SetParentProcessGUID(*evRoot.ProcessGUID).ExecX(f.ctx)
		f.client.Event.UpdateOneID(evLeaf.ID).SetTs(f.now.Add(-1 * time.Minute)).SetParentProcessGUID(*evMid.ProcessGUID).ExecX(f.ctx)
		inc := f.incidentWith(t, "suspicious", 75, alRoot, alMid, alLeaf)

		e := f.verdictEngine()
		if err := e.Tick(f.ctx); err != nil {
			t.Fatal(err)
		}
		rows := f.client.Containment.Query().Where(entcontainment.KindEQ("kill_process"), entcontainment.StateEQ(entcontainment.StateProposed)).AllX(f.ctx)
		if len(rows) != 1 || rows[0].Pid != 7001 || !strings.Contains(rows[0].Reason, "另有 2 个相关进程") {
			t.Fatalf("应仅提 1 条且选进程树最靠上的 7001：%+v", rows)
		}

		// 提议仍开着时，同一事件同主机再进新进程并重新研判：不得新增第二条
		f.now = f.now.Add(time.Minute)
		alNew := f.alertOn(t, host, "rule-4", 1007, "", `{"activity_id":1,"process":{"pid":7004,"name":"ld"}}`)
		f.client.Alert.UpdateOne(alNew).SetIncidentID(inc.ID).ExecX(f.ctx)
		f.client.Incident.UpdateOne(inc).SetTriagedAt(f.now).ExecX(f.ctx)
		if err := e.Tick(f.ctx); err != nil {
			t.Fatal(err)
		}
		if n := f.client.Containment.Query().Where(entcontainment.KindEQ("kill_process"), entcontainment.StateEQ(entcontainment.StateProposed)).CountX(f.ctx); n != 1 {
			t.Fatalf("已有待批准提议开着时不得再新提：%d", n)
		}
	})

	t.Run("无祖先关系时取最新的一个", func(t *testing.T) {
		f := setup(t)
		host := f.host(t, "ci-flat", "10.66.1.187", nil, "")
		alOld := f.alertOn(t, host, "rule-1", 1007, "", `{"activity_id":1,"process":{"pid":7101,"name":"p1"}}`)
		alNewest := f.alertOn(t, host, "rule-2", 1007, "", `{"activity_id":1,"process":{"pid":7102,"name":"p2"}}`)
		alMid := f.alertOn(t, host, "rule-3", 1007, "", `{"activity_id":1,"process":{"pid":7103,"name":"p3"}}`)
		f.client.Event.UpdateOneID(*alOld.EventID).SetTs(f.now.Add(-3 * time.Minute)).ExecX(f.ctx)
		f.client.Event.UpdateOneID(*alNewest.EventID).SetTs(f.now.Add(-10 * time.Second)).ExecX(f.ctx)
		f.client.Event.UpdateOneID(*alMid.EventID).SetTs(f.now.Add(-1 * time.Minute)).ExecX(f.ctx)
		f.incidentWith(t, "suspicious", 75, alOld, alNewest, alMid)

		if err := f.verdictEngine().Tick(f.ctx); err != nil {
			t.Fatal(err)
		}
		rows := f.client.Containment.Query().Where(entcontainment.KindEQ("kill_process"), entcontainment.StateEQ(entcontainment.StateProposed)).AllX(f.ctx)
		if len(rows) != 1 || rows[0].Pid != 7102 || !strings.Contains(rows[0].Reason, "另有 2 个相关进程") {
			t.Fatalf("无祖先关系应仅提 1 条且选最新的 7102：%+v", rows)
		}
	})
}

// 原提议执行、驳回、过期或自动收掉后，事件再有新结论时 reactVerdict 照常再次运行并重新提剩余进程
func TestKillProposalReproposesOnNewVerdictAfterResolution(t *testing.T) {
	cases := []struct {
		name    string
		resolve func(t *testing.T, f *fixture, e *Engine, first *ent.Containment, al1 *ent.Alert)
	}{
		{
			name: "批准执行后",
			resolve: func(t *testing.T, f *fixture, e *Engine, first *ent.Containment, _ *ent.Alert) {
				if _, err := e.Approve(f.ctx, first, "admin"); err != nil {
					t.Fatal(err)
				}
				if got := f.received("web"); len(got) != 1 || got[0].Pid != first.Pid {
					t.Fatalf("批准应下发 kill_process：%v", got)
				}
			},
		},
		{
			name: "人工驳回后",
			resolve: func(t *testing.T, f *fixture, e *Engine, first *ent.Containment, _ *ent.Alert) {
				if _, err := e.Decline(f.ctx, first, "admin", "先观察"); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "审批超时过期后",
			resolve: func(t *testing.T, f *fixture, e *Engine, first *ent.Containment, _ *ent.Alert) {
				f.now = f.now.Add(5 * time.Hour)
				if err := e.Tick(f.ctx); err != nil {
					t.Fatal(err)
				}
				if st := f.client.Containment.GetX(f.ctx, first.ID).State; st != entcontainment.StateDeclined {
					t.Fatalf("超时应作废：%s", st)
				}
			},
		},
		{
			name: "进程退出自动收掉后",
			resolve: func(t *testing.T, f *fixture, e *Engine, first *ent.Containment, al1 *ent.Alert) {
				ev1 := f.client.Event.GetX(f.ctx, *al1.EventID)
				f.client.Event.Create().SetTs(ev1.Ts.Add(5 * time.Second)).SetClassUID(1007).SetSource("agent").SetAssetID(first.AssetID).
					SetProcessGUID(*ev1.ProcessGUID).SetRaw(json.RawMessage(`{"activity_id":2,"process":{"pid":8001,"name":"sh"}}`)).SaveX(f.ctx)
				f.now = f.now.Add(10 * time.Second)
				if err := e.Tick(f.ctx); err != nil {
					t.Fatal(err)
				}
				if st := f.client.Containment.GetX(f.ctx, first.ID).State; st != entcontainment.StateDeclined {
					t.Fatalf("退出后应自动收掉：%s", st)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			web := f.host(t, "web", "10.66.1.188", nil, "")
			al1 := f.alertOn(t, web, "rule-1", 1007, "", `{"activity_id":1,"process":{"pid":8001,"name":"sh"}}`)
			al2 := f.alertOn(t, web, "rule-2", 1007, "", `{"activity_id":1,"process":{"pid":8002,"name":"nc"}}`)
			ev1 := f.client.Event.GetX(f.ctx, *al1.EventID)
			ev2 := f.client.Event.GetX(f.ctx, *al2.EventID)
			f.client.Event.UpdateOneID(ev1.ID).SetTs(f.now.Add(-2 * time.Minute)).ExecX(f.ctx)
			f.client.Event.UpdateOneID(ev2.ID).SetTs(f.now.Add(-1 * time.Minute)).SetParentProcessGUID(*ev1.ProcessGUID).ExecX(f.ctx)
			inc := f.incidentWith(t, "suspicious", 75, al1, al2)

			e := f.verdictEngine()
			if err := e.Tick(f.ctx); err != nil {
				t.Fatal(err)
			}
			first := f.client.Containment.Query().Where(entcontainment.KindEQ("kill_process"), entcontainment.StateEQ(entcontainment.StateProposed)).OnlyX(f.ctx)
			if first.Pid != 8001 {
				t.Fatalf("首轮应先提父进程 8001，实际 %d", first.Pid)
			}

			tc.resolve(t, f, e, first, al1)

			// 事件产生新结论（TriagedAt 更新）：reactVerdict 必须再次运行并提出剩余的 8002
			f.now = f.now.Add(time.Minute)
			f.client.Incident.UpdateOne(inc).SetTriagedAt(f.now).ExecX(f.ctx)
			if err := e.Tick(f.ctx); err != nil {
				t.Fatal(err)
			}
			open := f.client.Containment.Query().Where(entcontainment.KindEQ("kill_process"), entcontainment.StateEQ(entcontainment.StateProposed)).AllX(f.ctx)
			if len(open) != 1 || open[0].Pid != 8002 {
				t.Fatalf("%s 新结论后应重新提出剩余进程 8002：%+v", tc.name, open)
			}
		})
	}
}

// 只认出已退出的进程时，可疑结论不提隔离整机；高置信恶意的 lab 主机照常自动隔离，快路径不变
func TestExitedProcessSkipsHostIsolationWithoutWeakeningLabOrFastPath(t *testing.T) {
	f := setup(t)
	prod := f.host(t, "ci-prod", "10.66.1.190", nil, "")
	labMixed := f.host(t, "lab-mixed", "10.66.1.192", tierPtr(entasset.ResponseTierLab), "")
	labFast := f.host(t, "lab-fast", "10.66.1.193", tierPtr(entasset.ResponseTierLab), "")

	// 1. 可疑结论下只有已退出的进程：不提任何处置
	alProd := f.alertOn(t, prod, "rule-1", 1007, "", `{"activity_id":1,"process":{"pid":9001,"name":"cc"}}`)
	evProd := f.client.Event.GetX(f.ctx, *alProd.EventID)
	f.client.Event.Create().SetTs(evProd.Ts.Add(2 * time.Second)).SetClassUID(1007).SetSource("agent").SetAssetID(prod.ID).
		SetProcessGUID(*evProd.ProcessGUID).SetRaw(json.RawMessage(`{"activity_id":2,"process":{"pid":9001,"name":"cc"}}`)).SaveX(f.ctx)
	f.incidentWith(t, "suspicious", 75, alProd)

	// 2. lab 既有已退出进程、又有非进程认证告警（无法单独处置）：lab 照常自动隔离整机
	alMixProc := f.alertOn(t, labMixed, "rule-3", 1007, "", `{"activity_id":2,"process":{"pid":9003,"name":"sh"}}`)
	alMixLogin := f.alertOn(t, labMixed, "rule-4", 3002, "root", `{"src_endpoint":{"ip":"10.66.1.9"},"user":{"name":"root"}}`)
	f.incidentWith(t, "malicious", 95, alMixProc, alMixLogin)

	// 3. 快路径：反弹 shell（RuleShellStdio）照常秒级自动结束进程+封锁，不受慢路径改动影响
	f.alertOn(t, labFast, RuleShellStdio, 1007, "", `{"activity_id":1,"process":{"pid":9004,"name":"bash"},"dst_endpoint":{"ip":"198.51.100.44","port":4444}}`)

	if err := f.verdictEngine().Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if n := f.client.Containment.Query().Where(entcontainment.AssetIDEQ(prod.ID)).CountX(f.ctx); n != 0 {
		t.Fatalf("可疑且只有已退出进程时不该提处置：%d", n)
	}
	if got := f.received("lab-mixed"); len(got) != 1 || got[0].Kind != pb.CommandKind_ISOLATE_HOST {
		t.Fatalf("lab 含非进程证据时应照常自动隔离整机：%v", got)
	}
	if got := f.received("lab-fast"); len(got) != 2 || got[0].Kind != pb.CommandKind_KILL_PROCESS || got[1].Kind != pb.CommandKind_BLOCK_NETWORK {
		t.Fatalf("快路径反弹 shell 应照常秒级自动执行：%v", got)
	}
}

// 高置信恶意结论下，只认出已退出进程的 lab 主机照常自动隔离：木马跑完就退很常见
func TestMaliciousVerdictIsolatesLabHostWithOnlyExitedProcess(t *testing.T) {
	f := setup(t)
	h := f.host(t, "lab-exited", "10.66.1.191", tierPtr(entasset.ResponseTierLab), "")
	al := f.alertOn(t, h, "rule-2", 1007, "", `{"activity_id":2,"process":{"pid":9002,"name":"sh"}}`)
	f.incidentWith(t, "malicious", 95, al)
	if err := f.verdictEngine().Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if got := f.received("lab-exited"); len(got) != 1 || got[0].Kind != pb.CommandKind_ISOLATE_HOST {
		t.Fatalf("恶意结论下 lab 应照常自动隔离：%v", got)
	}
}
