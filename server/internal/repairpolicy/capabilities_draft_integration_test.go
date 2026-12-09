//go:build integration

package repairpolicy

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"openxdr/server/ent"
	"openxdr/server/ent/setting"
	"openxdr/server/internal/findings"
)

// draftCopy 从已落库行复制一份「尚未插入」的草稿：草稿入口正是为这种没有库内对应行的对象准备的。
func draftCopy(f *ent.Finding) *ent.Finding {
	copied := *f
	return &copied
}

func reservedCount(t *testing.T, x *fixture) int {
	t.Helper()
	return x.db.Setting.Query().Where(setting.IDContainsFold("repair-use/")).CountX(x.ctx)
}

// repairSettingRow 预留与探针引用行的完整内容。只比行数发现不了等数量的改写
// （换掉已有预留的内容、把探针引用改指向别的指令），所以这里连 value 一起比。
type repairSettingRow struct {
	ID    string
	Value string
}

// repairSettingSnapshot 取 repair-use/ 与 repair-probe/ 两类行的 id 与 value，按 id 排序后返回。
func repairSettingSnapshot(t *testing.T, x *fixture) []repairSettingRow {
	t.Helper()
	rows := x.db.Setting.Query().
		Where(setting.Or(
			setting.IDContainsFold("repair-use/"),
			setting.IDContainsFold("repair-probe/"),
		)).
		Order(ent.Asc(setting.FieldID)).AllX(x.ctx)
	out := make([]repairSettingRow, 0, len(rows))
	for _, row := range rows {
		out = append(out, repairSettingRow{ID: row.ID, Value: string(row.Value)})
	}
	return out
}

// repairState 待办的修复消费痕迹：预算次数与最近一次预留时间。
type repairState struct {
	Attempts int
	RepairAt string
}

func repairStateOf(t *testing.T, x *fixture) repairState {
	t.Helper()
	row := x.db.Finding.GetX(x.ctx, x.f.ID)
	var w findings.Work
	if len(row.Work) > 0 {
		if err := json.Unmarshal(row.Work, &w); err != nil {
			t.Fatalf("待办计划不可读：%v", err)
		}
	}
	at := ""
	if w.RepairAt != nil {
		at = w.RepairAt.UTC().Format(time.RFC3339Nano)
	}
	return repairState{Attempts: w.RepairAttempts, RepairAt: at}
}

func assertRepairStateUnchanged(t *testing.T, before []repairSettingRow, beforeWork repairState, after []repairSettingRow, afterWork repairState, action string) {
	t.Helper()
	if len(before) != len(after) {
		t.Fatalf("%s 改动了维护预留或探针引用的行数：%d → %d", action, len(before), len(after))
	}
	for i := range before {
		if before[i] != after[i] {
			t.Fatalf("%s 改写了同一行：id=%s（%q → %q）", action, before[i].ID, before[i].Value, after[i].Value)
		}
	}
	if beforeWork != afterWork {
		t.Fatalf("%s 改动了修复消费痕迹：%+v → %+v", action, beforeWork, afterWork)
	}
}

// 草稿入口只替代「按 ID 回库重读」这一步：组归属与资产归属仍必须先核对，拿不准就拒绝。
//
// 第二套 fixture 必须在同一次 testdb.New 之后手工建：testdb.New 会清空 public 下所有表，
// 再调一次 setup/setupDisk 会把第一套 fixture 连同它的 finding 与资产一起删掉，
// 那样「资产已转组」的拒绝理由就变成「资产不存在」，测试也就证明不了资产归属校验有效。
func TestDraftCapabilitiesKeepsGroupIsolation(t *testing.T) {
	x := setupDisk(t, "apt-get clean")
	x.save(t)
	x.bind(t)

	// 另建一套同库 fixture：另一个组、另一个资产、另一条待办。
	foreignGroup := x.db.Group.Create().SetName("foreign").SaveX(x.ctx)
	foreignAsset := x.db.Asset.Create().SetHostname("b").SetOs("linux").SetGroupID(foreignGroup.ID).SaveX(x.ctx)
	x.db.Finding.Create().SetGroupID(foreignGroup.ID).SetAssetID(foreignAsset.ID).SetKey("foreign").SetTitle("foreign").SaveX(x.ctx)

	// 正对照：完全合法的草稿必须通过。没有它，下面的拒绝无法区分「拒绝得对」与「什么都拒绝」。
	valid, err := x.store.DraftCapabilities(x.ctx, x.session.GroupID, x.session.ID, draftCopy(x.f), x.cmd, "/")
	if err != nil || valid.Status != "ready" {
		t.Fatalf("合法草稿被拒绝，后续拒绝断言失去意义：%+v %v", valid, err)
	}

	for _, tc := range []struct {
		name   string
		draft  func() *ent.Finding
		reason func(t *testing.T, err error)
	}{
		{
			name: "组与会话不一致",
			draft: func() *ent.Finding {
				d := draftCopy(x.f)
				d.GroupID = uuid.New()
				return d
			},
			reason: func(t *testing.T, err error) {
				t.Helper()
				if !strings.Contains(err.Error(), "待办不属于当前组") || ent.IsNotFound(err) {
					t.Fatalf("拒绝理由不是组隔离：%v", err)
				}
			},
		},
		{
			name: "资产已转组",
			draft: func() *ent.Finding {
				// 组字段还对得上会话，资产真实存在但归另一个组。
				d := draftCopy(x.f)
				d.AssetID = foreignAsset.ID
				return d
			},
			reason: func(t *testing.T, err error) {
				t.Helper()
				if !ent.IsNotFound(err) {
					t.Fatalf("拒绝理由不是资产归属核对：%v", err)
				}
				// 被拒的资产确实存在，只是不在本组——否则这条子用例又退回「资产不存在」。
				got := x.db.Asset.GetX(x.ctx, foreignAsset.ID)
				if got.GroupID == nil || *got.GroupID != foreignGroup.ID {
					t.Fatalf("用于转组子用例的资产不在别组：%+v", got)
				}
			},
		},
		{
			name:  "缺少草稿",
			draft: func() *ent.Finding { return nil },
			reason: func(t *testing.T, err error) {
				t.Helper()
				if !strings.Contains(err.Error(), "缺少待办草稿") {
					t.Fatalf("拒绝理由不是缺少草稿：%v", err)
				}
			},
		},
		{
			name: "空主键",
			draft: func() *ent.Finding {
				d := draftCopy(x.f)
				d.ID = uuid.Nil
				return d
			},
			reason: func(t *testing.T, err error) {
				t.Helper()
				if !strings.Contains(err.Error(), "缺少待办草稿") {
					t.Fatalf("拒绝理由不是缺少草稿：%v", err)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state, err := x.store.DraftCapabilities(x.ctx, x.session.GroupID, x.session.ID, tc.draft(), x.cmd, "/")
			if err == nil {
				t.Fatalf("越组的草稿被当作前置条件依据：%+v", state)
			}
			tc.reason(t, err)
		})
	}
}

// 资产真的转走之后，草稿里仍是旧组字段也不能绕过资产归属核对。
func TestDraftCapabilitiesRejectsAssetMovedAway(t *testing.T) {
	x := setupDisk(t, "apt-get clean")
	x.save(t)
	x.bind(t)
	// 正对照：转组之前同一份草稿必须通过，否则转组后的拒绝可能另有原因。
	if state, err := x.store.DraftCapabilities(x.ctx, x.session.GroupID, x.session.ID, draftCopy(x.f), x.cmd, "/"); err != nil || state.Status != "ready" {
		t.Fatalf("转组前的合法草稿应通过：%+v %v", state, err)
	}
	otherGroup := x.db.Group.Create().SetName("other").SaveX(x.ctx)
	x.db.Asset.UpdateOneID(x.f.AssetID).SetGroupID(otherGroup.ID).ExecX(x.ctx)
	if state, err := x.store.DraftCapabilities(x.ctx, x.session.GroupID, x.session.ID, x.f, x.cmd, "/"); err == nil || !ent.IsNotFound(err) {
		t.Fatalf("转组资产仍被草稿入口接受，或拒绝理由不是资产归属：%+v %v", state, err)
	}
}

// assertCapabilitiesEqual 两条入口共用同一份实现，快照就应当逐字段一致。
func assertCapabilitiesEqual(t *testing.T, draft, persisted findings.RepairCapabilities) {
	t.Helper()
	if draft.Status != persisted.Status || draft.Reason != persisted.Reason || draft.Command != persisted.Command ||
		draft.PolicyFingerprint != persisted.PolicyFingerprint || draft.Probe != persisted.Probe {
		t.Fatalf("标量字段不一致：草稿 %+v / 已落库 %+v", draft, persisted)
	}
	if strings.Join(draft.SupportedTemplates, "|") != strings.Join(persisted.SupportedTemplates, "|") {
		t.Fatalf("可选模板不一致：草稿 %v / 已落库 %v", draft.SupportedTemplates, persisted.SupportedTemplates)
	}
	if (draft.ProbeID == nil) != (persisted.ProbeID == nil) || (draft.ProbeID != nil && *draft.ProbeID != *persisted.ProbeID) {
		t.Fatalf("探针引用不一致：草稿 %v / 已落库 %v", draft.ProbeID, persisted.ProbeID)
	}
	if (draft.RetryAt == nil) != (persisted.RetryAt == nil) || (draft.RetryAt != nil && !draft.RetryAt.Equal(*persisted.RetryAt)) {
		t.Fatalf("重试时间不一致：草稿 %v / 已落库 %v", draft.RetryAt, persisted.RetryAt)
	}
	if len(draft.Grants) != len(persisted.Grants) {
		t.Fatalf("授权条目数不一致：草稿 %d / 已落库 %d", len(draft.Grants), len(persisted.Grants))
	}
	for i := range draft.Grants {
		a, b := draft.Grants[i], persisted.Grants[i]
		if a.Action != b.Action || strings.Join(a.Units, "|") != strings.Join(b.Units, "|") || strings.Join(a.Paths, "|") != strings.Join(b.Paths, "|") ||
			!sameTimePtr(a.NotBefore, b.NotBefore) || !a.ExpiresAt.Equal(b.ExpiresAt) || !sameTimePtr(a.CooldownUntil, b.CooldownUntil) ||
			strings.Join(a.RequiredProbes, "|") != strings.Join(b.RequiredProbes, "|") {
			t.Fatalf("第 %d 条授权不一致：草稿 %+v / 已落库 %+v", i, a, b)
		}
	}
}

func sameTimePtr(a, b *time.Time) bool {
	if (a == nil) != (b == nil) {
		return false
	}
	return a == nil || a.Equal(*b)
}

// 草稿入口与已落库入口必须给出同一份前置条件快照：共用实现，不能各算一套。
func TestDraftAndPersistedCapabilitiesAgree(t *testing.T) {
	x := setupDisk(t, "apt-get clean")
	x.save(t)
	x.bind(t)
	beforeSettings, beforeWork := repairSettingSnapshot(t, x), repairStateOf(t, x)
	draft, err := x.store.DraftCapabilities(x.ctx, x.session.GroupID, x.session.ID, draftCopy(x.f), x.cmd, "/")
	if err != nil {
		t.Fatal(err)
	}
	persisted, err := x.store.Capabilities(x.ctx, x.session.GroupID, x.session.ID, x.f, x.cmd, "/")
	if err != nil {
		t.Fatal(err)
	}
	assertCapabilitiesEqual(t, draft, persisted)
	assertRepairStateUnchanged(t, beforeSettings, beforeWork, repairSettingSnapshot(t, x), repairStateOf(t, x), "草稿能力查询")
}

// 已删除或已撤回的待办同样是 NotFound：已落库入口不得退化成用调用方给的快照，
// 否则撤回也不再收窄可见面。
func TestPersistedCapabilitiesNeverFallsBackToCallerSnapshot(t *testing.T) {
	x := setupDisk(t, "apt-get clean")
	x.save(t)
	x.bind(t)
	stale := draftCopy(x.f)
	if state, err := x.store.DraftCapabilities(x.ctx, x.session.GroupID, x.session.ID, stale, x.cmd, "/"); err != nil || state.Status != "ready" {
		t.Fatalf("正常草稿应可用：%+v %v", state, err)
	}
	x.db.Finding.DeleteOneID(x.f.ID).ExecX(x.ctx)
	if _, err := x.store.Capabilities(x.ctx, x.session.GroupID, x.session.ID, stale, x.cmd, "/"); err == nil {
		t.Fatal("已撤回的待办按 ID 回库仍应失败，不能改用调用方给的快照")
	}
}

// 草稿入口不签发授权：快照 ready 之后执行期仍由 Authorize 落真实预留。
func TestDraftCapabilitiesIssuesNoAuthorization(t *testing.T) {
	x := setupDisk(t, "apt-get clean")
	x.save(t)
	x.bind(t)
	// 探针引用已在 bind 时建立：草稿查询连内容都不能动。
	if n := x.db.Setting.Query().Where(setting.IDContainsFold("repair-probe/")).CountX(x.ctx); n != 1 {
		t.Fatalf("前置条件不满足（探针引用应为 1 条）：%d", n)
	}
	beforeSettings, beforeWork := repairSettingSnapshot(t, x), repairStateOf(t, x)
	if _, err := x.store.DraftCapabilities(x.ctx, x.session.GroupID, x.session.ID, draftCopy(x.f), x.cmd, "/"); err != nil {
		t.Fatal(err)
	}
	assertRepairStateUnchanged(t, beforeSettings, beforeWork, repairSettingSnapshot(t, x), repairStateOf(t, x), "草稿能力查询")
	if n := reservedCount(t, x); n != 0 {
		t.Fatal("草稿入口创建了预留", n)
	}
	if err := x.store.Authorize(x.ctx, x.session, x.f, x.cmd); err != nil {
		t.Fatal(err)
	}
	// 执行期预留仍须落到真实行：证明上面的「无变化」不是因为整条路都不写库。
	after := repairSettingSnapshot(t, x)
	if len(after) != len(beforeSettings)+1 {
		t.Fatalf("执行期预留没有落到真实行：%d → %d", len(beforeSettings), len(after))
	}
	if n := reservedCount(t, x); n != 1 {
		t.Fatal("执行期预留没有落到真实行", n)
	}
	if got := repairStateOf(t, x); got.Attempts != beforeWork.Attempts+1 || got.RepairAt == "" {
		t.Fatalf("执行期预留没有消费预算：%+v → %+v", beforeWork, got)
	}
}
