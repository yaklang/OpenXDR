package repairpolicy

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"openxdr/server/ent"
	"openxdr/server/ent/asset"
	"openxdr/server/internal/clockskew"
	"openxdr/server/internal/findings"
	"openxdr/server/internal/repaircmd"
)

// capabilitySnapshot 前置条件快照的初始形态：模型总能拿到可选模板，核对中途失败也不返回空值。
func capabilitySnapshot(cmd string) findings.RepairCapabilities {
	return findings.RepairCapabilities{SupportedTemplates: []string{"systemctl restart -- <非关键服务.service>", "docker image prune -f", "docker image prune -a --filter until=168h -f", "docker builder prune -f", "docker builder prune --filter until=168h -f", "apt-get clean", "journalctl --vacuum-size=500M", "find -- <授权目录> -xdev -type f -mtime +<7..3650> -delete"}, Grants: []findings.RepairGrant{}, Command: cmd, Status: "action_required", Reason: "请选择精确修复命令，再检查授权、窗口、冷却与本轮探针"}
}

// Capabilities 只读查询精确动作的前置条件；执行仍由 Authorize/Revalidate 独立重新核验。
// 已落库的待办一律按 ID 回库重读：调用方传入的 *ent.Finding 只用来指认是哪一行，
// 伪造或过期的字段改变不了结论。尚未落库的新登记草稿走 DraftCapabilities。
func (s *Store) Capabilities(ctx context.Context, group, session uuid.UUID, f *ent.Finding, cmd, mount string) (findings.RepairCapabilities, error) {
	out := capabilitySnapshot(cmd)
	if f == nil {
		return out, errors.New("缺少待办")
	}
	actual, err := s.DB.Finding.Get(ctx, f.ID)
	if err != nil {
		return out, err
	}
	return s.capabilitiesWithClient(ctx, s.DB, group, session, actual, cmd, mount)
}

// DraftCapabilities 查询「即将插入、尚未落库」的新登记草稿的前置条件。
//
// 新待办刻意安排在计划校验全部通过之后才入库（校验不过不能留下或重开一行），此刻按 ID
// 回库重读只会 NotFound，所以这里用调用方给出的草稿替代那次重读。替代之前先核对草稿的组
// 归属与资产归属：组与会话不一致、资产已不属于该组一律拒绝。之后对维护模板、授权、冷却、
// 维护窗口、探针、预算与依赖的核对与已落库入口共用同一份实现，不另写一份。
//
// 与已落库入口一样，它只返回前置条件快照：不签发授权、不创建预留、不消费探针与预算，
// 执行期仍由 Authorize/Revalidate 从库里重读真实行独立核验。
func (s *Store) DraftCapabilities(ctx context.Context, group, session uuid.UUID, draft *ent.Finding, cmd, mount string) (findings.RepairCapabilities, error) {
	out := capabilitySnapshot(cmd)
	if draft == nil || draft.ID == uuid.Nil {
		return out, errors.New("缺少待办草稿")
	}
	if draft.GroupID != group {
		return out, errors.New("待办不属于当前组")
	}
	return s.capabilitiesWithClient(ctx, s.DB, group, session, draft, cmd, mount)
}

// PlanCapabilities 供待办计划写入事务内使用：在调用方已锁住目标行（或核对完草稿归属）及直接上游后，
// 直接基于事务客户端 db 与候选快照求值，避免事务内外快照漂移。
// 对外只读查询仍走 Capabilities（按 ID 回库重读），执行期授权仍走 Authorize/Revalidate。
func (s *Store) PlanCapabilities(ctx context.Context, db *ent.Client, group, session uuid.UUID, candidate *ent.Finding, cmd, mount string) (findings.RepairCapabilities, error) {
	out := capabilitySnapshot(cmd)
	if db == nil {
		db = s.DB
	}
	if candidate == nil || candidate.ID == uuid.Nil {
		return out, errors.New("缺少待办候选快照")
	}
	if candidate.GroupID != group {
		return out, errors.New("待办不属于当前组")
	}
	return s.capabilitiesWithClient(ctx, db, group, session, candidate, cmd, mount)
}

// capabilitiesWithClient 三条入口共用的前置条件核对，只接受「已核对过归属的待办」。
func (s *Store) capabilitiesWithClient(ctx context.Context, db *ent.Client, group, session uuid.UUID, actual *ent.Finding, cmd, mount string) (findings.RepairCapabilities, error) {
	out := capabilitySnapshot(cmd)
	if actual.GroupID != group {
		return out, errors.New("待办不属于当前组")
	}
	owned, err := db.Asset.Query().Where(asset.IDEQ(actual.AssetID), asset.GroupIDEQ(group)).Only(ctx)
	if err != nil {
		return out, err
	}
	var w findings.Work
	if len(actual.Work) > 0 {
		if err := json.Unmarshal(actual.Work, &w); err != nil {
			return out, err
		}
	}
	p, err := loadWithClient(ctx, db)
	if err != nil {
		return out, err
	}
	now, err := clockskew.DBNow(ctx, db)
	if err != nil {
		return out, err
	}
	versions := []string{}
	for _, g := range p.Grants {
		if !grantScopeValid(g, group, actual.AssetID, now) {
			continue
		}
		versions = append(versions, grantVersion(g))
		entry := findings.RepairGrant{Action: g.Action, Units: g.Units, Paths: g.Paths, NotBefore: g.NotBefore, ExpiresAt: g.ExpiresAt, RequiredProbes: []string{}}
		units := g.Units
		if g.Action == ReclaimDisk {
			units = []string{ReclaimDisk}
			entry.RequiredProbes = []string{"df -P <挂载点>（单条命令，本轮新鲜回执）"}
		}
		for _, unit := range units {
			if g.Action == RestartFailedService {
				entry.RequiredProbes = append(entry.RequiredProbes, ProbeCommand(unit))
			}
			row, err := db.Setting.Get(ctx, useKey(actual.AssetID, unit))
			if err != nil && !ent.IsNotFound(err) {
				return out, err
			}
			if row != nil {
				var u use
				if err := strict(row.Value, &u); err != nil {
					return out, err
				}
				if u.NextAllowedAt.After(now) && (entry.CooldownUntil == nil || u.NextAllowedAt.After(*entry.CooldownUntil)) {
					at := u.NextAllowedAt
					entry.CooldownUntil = &at
				}
			}
		}
		// 仅在目录级查询（cmd==""，供 RefreshWake 计算窗口唤醒时间）时汇总最早未来维护窗口，且只看覆盖
		// 待办登记的精确修复命令的授权；没登记命令就不汇总，免得借用无关动作的窗口提前唤醒。
		// 评估具体命令（cmd!=""）时绝不借用无关授权的 NotBefore 污染 external_dependency 等分类的 RetryAt。
		if cmd == "" && w.Blocker == "maintenance_window_required" && g.NotBefore != nil && g.NotBefore.After(now) && (out.RetryAt == nil || g.NotBefore.Before(*out.RetryAt)) {
			if action, unit, ok := repairAction(actual, w.RepairCommand); ok && actionScope(g, action, unit, w.RepairCommand) {
				out.RetryAt = g.NotBefore
			}
		}
		out.Grants = append(out.Grants, entry)
	}
	slices.Sort(versions)
	out.PolicyFingerprint = digest(versions)
	reject := func(code, reason string) (findings.RepairCapabilities, error) {
		out.Status, out.Reason = code, reason
		if code != "maintenance_window_required" && code != "cooldown" {
			out.RetryAt = nil
		}
		return out, nil
	}
	if cmd != "" {
		switch w.Blocker {
		case "manual_business_decision", "legacy_decommission_confirm":
			return reject(w.Blocker, "业务决定和退役确认尚未解除，不能通过变换命令或分类自动修复")
		case "external_dependency":
			dep, err := findings.EvaluateDependencies(ctx, db, group, actual.ID, w.DependsOn)
			if err != nil {
				return out, err
			}
			if dep.Status != findings.DepResolved {
				return reject("external_dependency", "已登记的上游依赖尚未确认恢复，仅允许只读跟进")
			}
		}
	}
	if cmd != "" && len(w.DependsOn) > 0 {
		dep, err := findings.EvaluateDependencies(ctx, db, group, actual.ID, w.DependsOn)
		if err != nil {
			return out, err
		}
		if dep.Status != findings.DepResolved {
			return reject("external_dependency", "登记的上游依赖尚未确认恢复或已重新打开")
		}
	}
	if cmd == "" {
		return out, nil
	}
	action, unit, ok := repairAction(actual, cmd)
	if !ok {
		return reject("action_unsupported", "该命令或待办类型不属于平台支持的封闭修复模板，新增授权不能使任意命令可执行")
	}
	if action == ReclaimDisk {
		m := mount
		if m == "" {
			m = w.RepairMount
		}
		if m == "" {
			m = "<挂载点>"
		}
		out.Probe = "df -P " + m
	} else {
		out.Probe = ProbeCommand(unit)
	}
	if owned.Os == nil || *owned.Os != "linux" {
		return reject("action_unsupported", "修复模板仅支持指定组内的 Linux 资产")
	}
	if w.RepairAttempts < 0 || w.RepairSpent(now) >= findings.RepairBudget {
		return reject("budget_exhausted", "修复预算已耗尽或异常，只读调查仍可继续")
	}
	if actual.WorkOwner == "human" {
		return reject("permission", "人工持有的待办仅允许自动只读复查")
	}
	var grant *Grant
	var window *time.Time
	scopedWithoutWindow := false
	for i := range p.Grants {
		g := &p.Grants[i]
		if !grantScopeValid(*g, group, actual.AssetID, now) || !actionScope(*g, action, unit, cmd) {
			continue
		}
		if g.NotBefore != nil && g.NotBefore.After(now) {
			if window == nil || g.NotBefore.Before(*window) {
				window = g.NotBefore
			}
			continue
		}
		if w.Blocker == "maintenance_window_required" && g.NotBefore == nil {
			scopedWithoutWindow = true
			continue
		}
		grant = g
		break
	}
	if grant == nil {
		if window != nil {
			out.RetryAt = window
			return reject("maintenance_window_required", "管理员配置的维护窗口尚未开始")
		}
		if scopedWithoutWindow {
			return reject("maintenance_window_required", "尚未配置适用于此精确动作的管理员维护窗口")
		}
		return reject("policy_required", "当前没有覆盖此组、资产和精确动作/服务/目录的有效维护授权")
	}
	old, err := db.Setting.Get(ctx, useKey(actual.AssetID, unit))
	if err != nil && !ent.IsNotFound(err) {
		return out, err
	}
	if old != nil {
		var u use
		if err := strict(old.Value, &u); err != nil {
			return out, err
		}
		if u.SessionID == session || u.NextAllowedAt.After(now) {
			out.RetryAt = &u.NextAllowedAt
			return reject("cooldown", "原动作已预留或资产动作仍在冷却期；先查原回执，不重放")
		}
	}
	if mount == "" {
		mount = w.RepairMount
	}
	refRow, err := db.Setting.Get(ctx, probeKey(actual.AssetID, unit))
	if err != nil && !ent.IsNotFound(err) {
		return out, err
	}
	if refRow == nil {
		if action == ReclaimDisk && mount == "" {
			mount = "/"
		}
		out.Probe = expectedProbe(action, unit, mount)
		return reject("probe_invalid", "缺少本会话单独下发的固定只读探针，不能复用其它会话回执")
	}
	var ref probeRef
	if err := strict(refRow.Value, &ref); err != nil {
		return out, err
	}
	if action == ReclaimDisk && mount == "" {
		mount = ref.Unit
	}
	if action == ReclaimDisk && !repaircmd.Mount(mount) {
		return reject("probe_invalid", "磁盘探针挂载点无效")
	}
	out.Probe = expectedProbe(action, unit, mount)
	if ref.SessionID != session || ref.AssetID != actual.AssetID || (action == RestartFailedService && ref.Unit != unit) || (action == ReclaimDisk && ref.Unit != mount) {
		return reject("probe_invalid", "固定探针属于其它会话、资产、服务或挂载点，请重新取本轮探针")
	}
	probe, err := db.Command.Get(ctx, ref.CommandID)
	if err != nil {
		return out, err
	}
	active, err := db.AgentSession.Get(ctx, session)
	if err != nil {
		return out, err
	}
	if probe.AssetID != actual.AssetID || probe.Kind != "exec" || probe.Cmd == nil || *probe.Cmd != out.Probe || probe.Status != "succeeded" || probe.ExitCode == nil || *probe.ExitCode != 0 || probe.Truncated || probe.CompletedAt == nil || probe.CompletedAt.Before(now.Add(-10*time.Minute)) || probe.CompletedAt.After(now.Add(clockskew.Max)) || probe.CreatedAt.Before(active.CreatedAt.Add(-clockskew.Max)) || probe.Stdout == nil {
		return reject("probe_invalid", "探针过期、不完整、失败或不属于本轮，请重新取完整回执")
	}
	if action == ReclaimDisk {
		if _, err := diskSample(probe, mount); err != nil {
			return reject("probe_invalid", err.Error())
		}
	} else {
		fields := map[string]string{}
		for _, line := range strings.Split(strings.TrimSpace(*probe.Stdout), "\n") {
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				return reject("probe_invalid", "服务探针字段无效")
			}
			if _, dup := fields[k]; dup {
				return reject("probe_invalid", "服务探针字段重复")
			}
			fields[k] = v
		}
		if len(fields) != 3 || fields["Id"] != unit || fields["ActiveState"] != "failed" || fields["UnitFileState"] != "enabled" {
			return reject("probe_invalid", "探针未证明精确服务 failed 且 enabled")
		}
	}
	out.ProbeID = &probe.ID
	out.Status = "ready"
	out.Reason = "前置条件快照可用；实际执行仍须有效领取、组权限、审批、全局开关、签名及下发前复核"
	return out, nil
}

// repairAction 把精确命令归到封闭修复模板：服务重启或磁盘回收（仅磁盘类待办）；其余不属于模板。
func repairAction(f *ent.Finding, cmd string) (action, unit string, ok bool) {
	if match := restart.FindStringSubmatch(cmd); len(match) == 2 && validUnit(match[1]) {
		return RestartFailedService, match[1], true
	}
	if _, ok := repaircmd.Parse(cmd); ok && diskFinding(f) {
		return ReclaimDisk, ReclaimDisk, true
	}
	return "", "", false
}
