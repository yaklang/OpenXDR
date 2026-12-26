//go:build integration

package closurereview

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/containment"
	"openxdr/server/ent/schema"
	"openxdr/server/internal/intel"
)

func setupContained(t *testing.T) (*fixture, *ent.Containment) {
	f := setup(t)
	old := time.Now().UTC().Truncate(time.Microsecond).Add(-8 * time.Hour)
	f.db.Event.UpdateOneID(f.ev.ID).SetTs(old).ExecX(f.ctx)
	f.db.Alert.UpdateOneID(f.al.ID).SetTs(old).ClearCommandID().ExecX(f.ctx)
	f.db.Incident.UpdateOneID(f.inc.ID).SetCreatedAt(old).SetTriagedAt(old.Add(time.Minute)).SetAiVerdict(json.RawMessage(`{"verdict":"malicious","response_tier":"contain","kill_chain":["execution"]}`)).ClearClosureProposal().SetWork(&schema.IncidentWork{Version: 1, Owner: "human", Stage: "escalated"}).ExecX(f.ctx)
	cmd := f.db.Command.Create().SetAssetID(f.asset.ID).SetKind("kill_process").SetStatus("succeeded").SetCompletedAt(old.Add(2 * time.Minute)).SaveX(f.ctx)
	c := f.db.Containment.Create().SetAssetID(f.asset.ID).SetAlertID(f.al.ID).SetIncidentID(f.inc.ID).SetCreatedAt(old.Add(time.Minute)).SetKind("kill_process").SetKey("test").SetSignal("rule").SetRole(containment.RoleHost).SetReason("已终止威胁进程").SetState(containment.StateExecuted).SetCommandID(cmd.ID).SaveX(f.ctx)
	return f, c
}
func TestContainedCloseAndReopen(t *testing.T) {
	f, c := setupContained(t)
	// 已遏制的自动结案不写 IOC，也不动先前的确认；新证据重开（open）撤销确认
	const sha = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	f.db.Event.UpdateOneID(f.ev.ID).SetClassUID(1001).SetRaw(json.RawMessage(`{"activity_id":1,"process":{"cmd_line":"uname -a","pid":12},"file":{"path":"/tmp/evil","sha256":"` + sha + `"}}`)).ExecX(f.ctx)
	prior := f.db.Intel.Create().SetKind("hash").SetValue(strings.Repeat("e", 64)).SetSource("confirmed").SaveX(f.ctx)
	f.db.IntelConfirmation.Create().SetIncidentID(f.inc.ID).SetIntelID(prior.ID).SetActor("ai").SaveX(f.ctx)
	f.r.Intel = intel.New(f.db, time.Minute)
	ok, err := f.r.Review(f.ctx, f.inc.ID)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	inc := f.db.Incident.GetX(f.ctx, f.inc.ID)
	if inc.Status != "closed" || inc.ResolutionSource == nil || *inc.ResolutionSource != "ai_review" {
		t.Fatal(inc)
	}
	if rows := f.db.Intel.Query().AllX(f.ctx); len(rows) != 1 || rows[0].ID != prior.ID {
		t.Fatalf("自动结案不应写入或撤销 IOC：%v", rows)
	}
	if f.db.Containment.GetX(f.ctx, c.ID).State != containment.StateExecuted {
		t.Fatal("结案修改了处置")
	}
	f.db.Event.Create().SetTs(time.Now()).SetSource("agent").SetClassUID(1007).SetAssetID(f.asset.ID).SetRaw(f.ev.Raw).ExecX(f.ctx)
	tx, err := f.db.Tx(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	revoked := false
	status := func(ctx context.Context, db *ent.Client, id uuid.UUID, status, actor string) (bool, error) {
		changed, err := intel.ApplyStatus(ctx, db, id, status, actor)
		revoked = revoked || changed
		return changed, err
	}
	if err := ReopenContained(f.ctx, tx, status); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if !revoked {
		t.Fatal("撤销了 IOC 应告知调用方，提交后立即重载")
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if f.db.Incident.GetX(f.ctx, f.inc.ID).Status != "open" {
		t.Fatal("新增实体证据未重开")
	}
	if n := f.db.Intel.Query().CountX(f.ctx); n != 0 {
		t.Fatalf("重开应撤销 IOC，实际 %d 条", n)
	}
}
func TestContainedDisqualifiers(t *testing.T) {
	tests := map[string]func(*fixture, *ent.Containment){
		"failed": func(f *fixture, c *ent.Containment) {
			f.db.Containment.UpdateOneID(c.ID).SetState(containment.StateFailed).ExecX(f.ctx)
		},
		"pending": func(f *fixture, c *ent.Containment) {
			f.db.Containment.UpdateOneID(c.ID).SetState(containment.StatePending).ExecX(f.ctx)
		},
		"skipped": func(f *fixture, c *ent.Containment) {
			f.db.Containment.UpdateOneID(c.ID).SetState(containment.StateSkipped).ExecX(f.ctx)
		},
		"held": func(f *fixture, c *ent.Containment) {
			f.db.Containment.UpdateOneID(c.ID).SetState(containment.StateHeld).ExecX(f.ctx)
		},
		"receipt": func(f *fixture, c *ent.Containment) {
			f.db.Command.UpdateOneID(*c.CommandID).SetStatus("failed").ExecX(f.ctx)
		},
		"missing_receipt": func(f *fixture, c *ent.Containment) { f.db.Containment.UpdateOneID(c.ID).ClearCommandID().ExecX(f.ctx) },
		"uncovered": func(f *fixture, c *ent.Containment) {
			f.db.Alert.Create().SetAssetID(f.asset.ID).SetIncidentID(f.inc.ID).SetEventID(f.ev.ID).SetTs(f.ev.Ts).SetRuleID("other").SetSeverity(4).ExecX(f.ctx)
		},
		"core": func(f *fixture, c *ent.Containment) {
			f.db.Asset.UpdateOneID(f.asset.ID).SetResponseTier("core").ExecX(f.ctx)
		},
		"recent": func(f *fixture, c *ent.Containment) {
			f.db.Containment.UpdateOneID(c.ID).SetCreatedAt(time.Now()).ExecX(f.ctx)
		},
		"new_alert": func(f *fixture, c *ent.Containment) {
			f.db.Alert.UpdateOneID(f.al.ID).SetLastTs(time.Now()).ExecX(f.ctx)
		},
		"new_evidence": func(f *fixture, c *ent.Containment) {
			f.db.Event.Create().SetTs(time.Now()).SetAssetID(f.asset.ID).SetSource("agent").SetClassUID(1007).SetRaw(f.ev.Raw).ExecX(f.ctx)
		},
		"stale_triage": func(f *fixture, c *ent.Containment) {
			f.db.Incident.UpdateOneID(f.inc.ID).SetEvidenceAt(time.Now()).ExecX(f.ctx)
		},
		"manual_owner": func(f *fixture, c *ent.Containment) {
			f.db.Incident.UpdateOneID(f.inc.ID).SetWork(&schema.IncidentWork{ManualOwner: "analyst", Owner: "human", Stage: "escalated"}).ExecX(f.ctx)
		},
		"manual_lock": func(f *fixture, c *ent.Containment) {
			f.db.Incident.UpdateOneID(f.inc.ID).SetWork(&schema.IncidentWork{ManualLock: true}).ExecX(f.ctx)
		},
	}
	for name, edit := range tests {
		t.Run(name, func(t *testing.T) {
			f, c := setupContained(t)
			edit(f, c)
			ok, err := f.r.Review(f.ctx, f.inc.ID)
			if ok || err != nil || f.calls != 0 {
				t.Fatal(ok, err, f.calls)
			}
		})
	}
}
func TestContainedAuditorFailClosed(t *testing.T) {
	for _, mode := range []string{"reject", "error", "invalid", "concurrent"} {
		t.Run(mode, func(t *testing.T) {
			f, _ := setupContained(t)
			f.r.Judge = func(context.Context, string, string) (Decision, error) {
				switch mode {
				case "error":
					return Decision{}, errors.New("模型不可用")
				case "invalid":
					return Decision{Approve: true}, nil
				case "concurrent":
					f.db.Incident.UpdateOneID(f.inc.ID).SetEvidenceAt(time.Now()).ExecX(f.ctx)
					return approved(f.ev.ID), nil
				}
				return Decision{Reason: "处置无法完整覆盖全部攻击链，保留人工复核"}, nil
			}
			ok, _ := f.r.Review(f.ctx, f.inc.ID)
			if ok || f.db.Incident.GetX(f.ctx, f.inc.ID).Status != "triaged" {
				t.Fatal("失败时结案")
			}
		})
	}
}

func TestContainedSuccessfulStates(t *testing.T) {
	for _, state := range []containment.State{containment.StateActive, containment.StateExecuted, containment.StateExpired, containment.StateLifted} {
		t.Run(string(state), func(t *testing.T) {
			f, c := setupContained(t)
			f.db.Containment.UpdateOneID(c.ID).SetState(state).SetExpiresAt(time.Now().Add(time.Hour)).ExecX(f.ctx)
			ok, err := f.r.Review(f.ctx, f.inc.ID)
			if !ok || err != nil {
				t.Fatal(ok, err)
			}
			if f.db.Containment.GetX(f.ctx, c.ID).State != state {
				t.Fatal("结案不应改变租约")
			}
		})
	}
}

func TestContainedEffectiveCoreTier(t *testing.T) {
	for _, role := range []string{"alert", "target", "source"} {
		for _, basis := range []string{"server", "zone", "annotation"} {
			t.Run(role+"/"+basis, func(t *testing.T) {
				f, c := setupContained(t)
				a := f.asset
				if role != "alert" {
					a = f.db.Asset.Create().SetHostname(role).SetGroupID(f.group.ID).SaveX(f.ctx)
					if role == "source" {
						f.db.Containment.UpdateOneID(c.ID).SetSourceAssetID(a.ID).ExecX(f.ctx)
					} else {
						f.db.Containment.UpdateOneID(c.ID).SetAssetID(a.ID).SetSourceAssetID(f.asset.ID).ExecX(f.ctx)
						f.db.Command.UpdateOneID(*c.CommandID).SetAssetID(a.ID).ExecX(f.ctx)
					}
				}
				switch basis {
				case "server":
					f.db.Asset.UpdateOneID(a.ID).SetListening(json.RawMessage(`[{"process":"openxdr-server"}]`)).SetResponseTier("lab").SetLockedFields([]string{"response_tier"}).ExecX(f.ctx)
				case "zone":
					z := f.db.Zone.Create().SetGroupID(f.group.ID).SetName("核心区").SetKind("internal").SetResponseTier("core").SaveX(f.ctx)
					f.db.Asset.UpdateOneID(a.ID).SetZoneID(z.ID).SetResponseTier("lab").ExecX(f.ctx)
				case "annotation":
					f.db.Asset.UpdateOneID(a.ID).SetResponseTier("core").SetResponseTierReason("核心业务节点").ExecX(f.ctx)
				}
				ok, err := f.r.Review(f.ctx, f.inc.ID)
				if ok || err != nil || f.calls != 0 {
					t.Fatal("有效核心等级必须在调用模型前拒绝结案", ok, err, f.calls)
				}
			})
		}
	}
}

// 验证结案后主机产生 >1001 条无关正常事件绝不误重开，只有出现匹配实体的新事件或新告警才重开；
// 且超过 7 天前结案的历史事件不在复核窗口内。
func TestReopenContainedIgnoresUnrelatedFloodAndWindow(t *testing.T) {
	f, _ := setupContained(t)
	ok, err := f.r.Review(f.ctx, f.inc.ID)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	// 制造 1005 条无关正常遥测事件
	builders := make([]*ent.EventCreate, 0, 1005)
	now := time.Now().UTC()
	for i := range 1005 {
		builders = append(builders, f.db.Event.Create().
			SetTs(now.Add(time.Duration(i)*time.Millisecond)).
			SetSource("agent").
			SetClassUID(1007).
			SetAssetID(f.asset.ID).
			SetRaw(json.RawMessage(`{"process":{"cmd_line":"/usr/bin/true --healthcheck","file":{"path":"/usr/bin/true"}}}`)))
	}
	if _, err := f.db.Event.CreateBulk(builders...).Save(f.ctx); err != nil {
		t.Fatal(err)
	}
	runReopen := func(at time.Time) {
		tx, err := f.db.Tx(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := reopenContainedAt(f.ctx, tx, intel.ApplyStatus, at); err != nil {
			tx.Rollback()
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	runReopen(now.Add(2 * time.Second))
	if got := f.db.Incident.GetX(f.ctx, f.inc.ID).Status; got != "closed" {
		t.Fatalf("结案后出现 >1001 条无关正常事件不应重开，实际状态=%s", got)
	}

	// 超过 7 天窗口后即使有匹配实体事件也不再全量扫表重开
	f.db.Event.Create().SetTs(now.Add(3 * time.Second)).SetSource("agent").SetClassUID(1007).SetAssetID(f.asset.ID).SetRaw(f.ev.Raw).ExecX(f.ctx)
	runReopen(now.Add(reopenWindow + time.Hour))
	if got := f.db.Incident.GetX(f.ctx, f.inc.ID).Status; got != "closed" {
		t.Fatalf("超过 7 天窗口的历史结案不应被扫描重开，实际状态=%s", got)
	}

	// 窗口内出现匹配实体的新事件，必须重开
	runReopen(now.Add(5 * time.Second))
	if got := f.db.Incident.GetX(f.ctx, f.inc.ID).Status; got != "open" {
		t.Fatalf("窗口内出现匹配实体的新事件必须重开，实际状态=%s", got)
	}
}
