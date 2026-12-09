package agentchat

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"entgo.io/ent/dialect/sql"
	"github.com/google/uuid"
	"openxdr/server/ent"
	"openxdr/server/ent/agentsession"
	"openxdr/server/ent/asset"
	"openxdr/server/ent/command"
	"openxdr/server/ent/finding"
	entgroup "openxdr/server/ent/group"
	"openxdr/server/ent/taskrun"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/clockskew"
	"openxdr/server/internal/commandgate"
	"openxdr/server/internal/findings"
	"openxdr/server/internal/questions"
	"openxdr/server/internal/repaircmd"
)

// prepareFindingWork 只认真实调度记录，不以可修改的标题或模型参数识别任务身份。
func (s *Service) prepareFindingWork(ctx context.Context, session *ent.AgentSession) (bool, bool, error) {
	bound, err := s.DB.TaskRun.Query().Where(taskrun.TaskIDEQ(findings.FollowupTask), taskrun.SessionIDEQ(session.ID), taskrun.GroupIDEQ(session.GroupID), taskrun.StatusEQ("running")).Exist(ctx)
	if err != nil || !bound {
		return false, false, err
	}
	if s.RefreshFindingWork != nil {
		if err := s.RefreshFindingWork(ctx, session.GroupID, time.Now()); err != nil {
			return true, false, err
		}
	}
	rows, err := findings.Claim(ctx, s.DB, session, time.Now())
	if err != nil {
		return true, false, err
	}
	subjects := make([]string, 0, len(rows))
	for _, f := range rows {
		subjects = append(subjects, "finding:"+f.ID.String())
	}
	if len(subjects) == 0 {
		return true, false, nil
	}
	n, err := s.DB.AgentSession.Update().Where(agentsession.IDEQ(session.ID), agentsession.StatusEQ("running"), agentsession.CancelRequestedAtIsNil()).SetSubjects(subjects).Save(ctx)
	if err != nil {
		return true, false, err
	}
	if n != 1 {
		return true, false, errTaskLeaseLost
	}
	session.Subjects = subjects
	return true, true, nil
}

func (s *Service) isFindingFollowup(ctx context.Context, session *ent.AgentSession) (bool, error) {
	return s.DB.TaskRun.Query().Where(taskrun.TaskIDEQ(findings.FollowupTask), taskrun.SessionIDEQ(session.ID), taskrun.GroupIDEQ(session.GroupID), taskrun.StatusEQ("running")).Exist(ctx)
}

// findingExecTarget 自治跟进会话里的命令归属到领取的待办。写操作走黑名单：模板动作（重启服务、磁盘回收）
// 返回 templated=true，继续走管理员授权、冷却与效果核验；其他写操作只做归属与安全前置检查，
// 再交通用命令闸门（硬拒绝清单 → 组黑名单 → AI 审计员）。
func (s *Service) findingExecTarget(ctx context.Context, session *ent.AgentSession, host uuid.UUID, cmd string, requested ...uuid.UUID) (*ent.Finding, bool, error) {
	bound, err := s.isFindingFollowup(ctx, session)
	if err != nil || !bound {
		return nil, false, err
	}

	rows, err := s.DB.Finding.Query().Where(finding.WorkSessionIDEQ(session.ID), finding.StatusEQ("open"), finding.GroupIDEQ(session.GroupID), finding.WorkLeaseUntilGT(time.Now())).All(ctx)
	if err != nil {
		return nil, false, err
	}
	if len(rows) == 0 {
		return nil, false, errors.New("本轮已无有效领取的待办，禁止继续执行")
	}
	hostOS := ""
	if h, err := s.DB.Asset.Get(ctx, host); err == nil && h.Os != nil {
		hostOS = *h.Os
	}
	readOnly := commandgate.ReadOnlyForOS(hostOS, cmd)
	selected := uuid.Nil
	if len(requested) > 0 {
		selected = requested[0]
	}
	allowed := false
	var target *ent.Finding
	for _, f := range rows {
		if f.AssetID == host && (selected == uuid.Nil || f.ID == selected) {
			allowed = true
			if !readOnly && f.WorkOwner != "ai" {
				return nil, false, errors.New("人工决策阻塞中的待办仅允许自动只读复查")
			}
			if !readOnly && target != nil {
				return nil, false, errors.New("同主机有多个领取的待办，写动作必须指定 finding_id")
			}
			target = f
			var work findings.Work
			if err := json.Unmarshal(f.Work, &work); err != nil && len(f.Work) > 0 {
				return nil, false, errors.New("待办计划损坏，拒绝自动修复")
			}
			if work.RepairSpent(time.Now()) >= findings.RepairBudget && !readOnly {
				return nil, false, errors.New("主动修复预算已用尽，本轮只允许只读观察")
			}
		}
	}
	if !allowed {
		return nil, false, errors.New("自主待办会话只能操作本轮领取的主机")
	}
	if readOnly {
		return nil, false, nil
	}
	_, reclaim := repaircmd.Parse(cmd)
	templated := findingRestart.MatchString(cmd) || reclaim
	// 无法确认归属到某次待办的旧写操作也不能冒险重放；先只读查清或由人确认。
	if unsettled, err := commandgate.UnsettledWrite(ctx, s.DB.Command, host, time.Now()); err != nil {
		return nil, false, err
	} else if unsettled != nil {
		return nil, false, errors.New("主机存在未确认的写操作，禁止自动新增修复指令；先查回执与只读效果")
	}
	if !templated {
		return target, false, nil
	}
	if s.AuthorizeFindingRepair == nil || s.RevalidateFindingRepair == nil {
		return nil, false, errors.New("未配置明确的自主修复维护范围，本任务只读跟进；不能自行重启生产服务、删除数据、安装补丁或修改 HA/数据库/安全采集/网络")
	}
	if reclaim && (s.RecordFindingProbe == nil || s.VerifyFindingRepair == nil) {
		return nil, false, errors.New("未配置磁盘回收指令关联与独立效果验证，本任务仅允许只读跟进")
	}
	if err := s.AuthorizeFindingRepair(ctx, session, target, cmd); err != nil {
		if recordErr := s.recordRepairBlocker(ctx, session, target, cmd, err); recordErr != nil {
			return nil, false, fmt.Errorf("%w；保存阻塞状态失败: %v", err, recordErr)
		}
		return nil, false, err
	}
	return target, true, nil
}

// findingEvidence 以新鲜、同资产的真实只读回执支撑复查，不接受单凭执行成功宣称问题已解决。
func (s *Service) findingEvidence(ctx context.Context, session *ent.AgentSession, f *ent.Finding, ids []uuid.UUID, resolved bool, blocker string) error {
	if len(ids) == 0 || len(ids) > 5 {
		return errors.New("复查修复或人工阻塞必须关联 1–5 条本轮真实复查指令")
	}
	current, err := s.DB.Asset.Query().Where(asset.IDEQ(f.AssetID), asset.GroupIDEQ(session.GroupID)).Exist(ctx)
	if err != nil {
		return err
	}
	if !current {
		return errors.New("主机已移出本组")
	}
	if resolved {
		if unsettled, err := commandgate.UnsettledWrite(ctx, s.DB.Command, f.AssetID, time.Now()); err != nil {
			return err
		} else if unsettled != nil {
			return errors.New("存在未确认写操作，不能宣称已修复")
		}
	}
	now, err := clockskew.DBNow(ctx, s.DB)
	if err != nil {
		return err
	}
	hostOS := ""
	if h, err := s.DB.Asset.Get(ctx, f.AssetID); err == nil && h.Os != nil {
		hostOS = *h.Os
	}
	seen := map[uuid.UUID]bool{}
	for _, id := range ids {
		if seen[id] || id == uuid.Nil {
			return errors.New("复查指令ID为空或重复")
		}
		seen[id] = true
		c, err := s.DB.Command.Query().Where(command.IDEQ(id), command.AssetIDEQ(f.AssetID), command.CreatedAtGTE(session.CreatedAt.Add(-clockskew.Max))).Only(ctx)
		if err != nil {
			return errors.New("复查指令不存在、早于本轮或不属该主机")
		}
		if c.Kind != "exec" || c.Cmd == nil || !commandgate.ReadOnlyForOS(hostOS, *c.Cmd) {
			return errors.New("须引用独立只读复查，不能用修复动作成功代替效果验证")
		}
		if resolved {
			if c.Status != "succeeded" || c.ExitCode == nil || *c.ExitCode != 0 || c.CompletedAt == nil || c.CompletedAt.Before(now.Add(-10*time.Minute)) || c.CompletedAt.After(now.Add(clockskew.Max)) || c.CreatedAt.After(*c.CompletedAt) || c.Truncated || c.Stdout == nil || strings.TrimSpace(*c.Stdout) == "" {
				return errors.New("复查须成功返回非空且未截断的证据；空日志或未知回执不能证明已修复")
			}
			later, err := s.DB.Command.Query().Where(command.AssetIDEQ(f.AssetID), command.CreatedAtGTE(*c.CompletedAt)).All(ctx)
			if err != nil {
				return err
			}
			for _, action := range later {
				if action.Kind != "exec" || action.Cmd == nil || !commandgate.ReadOnlyForOS(hostOS, *action.Cmd) {
					return fmt.Errorf("复查指令 %s 之后发生了写操作 %s；结案只能引用晚于该写操作的独立探针，不要混入修复前证据", c.ID, action.ID)
				}
			}
		} else {
			if blocker != "permission" && blocker != "unsupported" {
				if c.Status != "succeeded" || c.ExitCode == nil || *c.ExitCode != 0 || c.CompletedAt == nil || c.CompletedAt.Before(time.Now().Add(-10*time.Minute)) || c.Truncated || c.Stdout == nil || strings.TrimSpace(*c.Stdout) == "" {
					return errors.New("阻塞条件须引用新鲜完整且有输出的只读探针")
				}
				words := strings.Fields(*c.Cmd)
				if len(words) == 0 {
					return errors.New("阻塞证据命令为空")
				}
				switch filepath.Base(words[0]) {
				case "date", "hostname", "uname", "echo", "printf", "true", "pwd", "whoami", "id":
					return errors.New("主机基本信息不足以证明需业务决策或维护窗口")
				}
				continue
			}
			if c.Status != "failed" && c.Status != "unsupported" {
				return errors.New("权限或能力阻塞须有真实失败或不支持回执")
			}
			detail := ""
			if c.Detail != nil {
				detail += *c.Detail
			}
			if c.Stderr != nil {
				detail += " " + *c.Stderr
			}
			if blocker == "permission" && !strings.Contains(strings.ToLower(detail), "permission denied") && !strings.Contains(strings.ToLower(detail), "operation not permitted") {
				return errors.New("回执未证明权限阻塞")
			}
			if blocker == "unsupported" && c.Status != "unsupported" {
				return errors.New("回执未证明端点能力不支持")
			}
		}
	}
	if resolved && s.VerifyFindingRepair != nil {
		return s.VerifyFindingRepair(ctx, session, f, ids)
	}
	return nil
}

func (s *Service) saveFindingPlan(ctx context.Context, session *ent.AgentSession, f *ent.Finding, plan, blocker string, ids []uuid.UUID, options ...findingPlanOptions) error {
	opts := findingPlanOptions{}
	if len(options) > 0 {
		opts = options[0]
	}
	return s.saveFindingPlanWith(ctx, session, f, plan, blocker, ids, opts, planPersisted, func(*ent.Tx) error { return nil })
}

// saveFindingPlanWith 校验全部通过后，在写计划的同一事务里先执行 before。
// target 说明 f 是否已落库：新登记草稿走 planDraft（能力查询以草稿为准），
// 其余（重开、复查、执行业内记录）都走 planPersisted（按 ID 回库重读）。
func (s *Service) saveFindingPlanWith(ctx context.Context, session *ent.AgentSession, f *ent.Finding, plan, blocker string, ids []uuid.UUID, opts findingPlanOptions, target planTarget, before func(*ent.Tx) error) error {
	if len(ids) > 5 {
		return errors.New("最多关联五条本轮证据指令")
	}
	if len(plan) > 1000 {
		return errors.New("next_step 不能超过 1000 字节")
	}
	owner, stage := f.WorkOwner, "waiting"
	if owner == "" {
		owner = "ai"
	}
	var prior findings.Work
	if err := json.Unmarshal(f.Work, &prior); err != nil && len(f.Work) > 0 {
		return err
	}
	oldBlocker := prior.Blocker
	if blocker == "none" && oldBlocker == "" {
		blocker = ""
	}
	decisionAcknowledged := false
	if blocker == "none" && (oldBlocker == "manual_business_decision" || oldBlocker == "legacy_decommission_confirm" || oldBlocker == "permission") {
		d, err := findings.DecisionForSession(ctx, s.DB, session)
		if err != nil {
			return err
		}
		decisionAcknowledged = d != nil && d.FindingID == f.ID && f.WorkOwner == "ai"
		if decisionAcknowledged {
			// 承接人工意图不是声明修复；结案仍独立核对变更后证据。
			if err := s.findingEvidence(ctx, session, f, ids, false, "none"); err != nil {
				return err
			}
		}
	}
	// 子 Agent 不再直接把自己标成需人工业务决定：先问总控，答不了进了待答问题才能标，并记下问题编号。
	// 没挂着待答问题的旧阻塞续标时同样要先问——等人决定却没有问题送到人面前，等于没人知道
	if blocker == "manual_business_decision" && (oldBlocker != blocker || prior.Question == "") {
		ref, err := questions.OpenFor(ctx, s.DB, f.ID)
		if err != nil {
			return err
		}
		if ref == "" {
			return errors.New("需要业务决定前先用 ask_controller 带 finding_id 提问总控：总控答得出就按依据继续，答不了进入待答问题后再标 manual_business_decision")
		}
		prior.Question = ref
	}
	if !decisionAcknowledged && (oldBlocker == "manual_business_decision" || oldBlocker == "legacy_decommission_confirm") && blocker != "" && blocker != oldBlocker {
		return errors.New("业务决策或退役阻塞不能由模型改写为机器前置条件")
	}
	if oldBlocker == "external_dependency" && blocker != "" && blocker != oldBlocker && blocker != "none" {
		return errors.New("上游依赖阻塞不能通过换分类解除")
	}
	state, err := s.preparePlanConditions(ctx, session, f, &prior, opts, target)
	if err != nil {
		return err
	}
	if blocker == "none" {
		dependencyRecovered := false
		if prior.Blocker == "external_dependency" && len(prior.DependsOn) > 0 {
			_, all, err := findings.DependencyState(ctx, s.DB, session.GroupID, f.ID, prior.DependsOn)
			if err != nil {
				return err
			}
			dependencyRecovered = all
		}
		if !decisionAcknowledged && !findings.MachineBlocker(prior.Blocker) && prior.Blocker != "maintenance_window_required" && !dependencyRecovered {
			return errors.New("不能由模型解除业务决策、退役、人工或上游依赖阻塞")
		}
		if !decisionAcknowledged && (state == nil || state.Status != "ready") {
			return errors.New("服务端尚未确认精确动作前置条件可用")
		}
		prior.Blocker = ""
		blocker = ""
	}
	if blocker == "maintenance_window_required" && state != nil && prior.RepairCommand == "" {
		return errors.New("请先指定精确修复命令再记录维护窗口，不能用窗口掩盖不支持的动作")
	}
	// 一致性校验必须面对「本次实际要保存的阻塞」：没显式提交时就继承旧原因，
	// 否则校验看到空值直接放行，落库留下与能力快照矛盾的分类。
	// 显式提交 none 已在上面的解除分支里改成空串，这里不会再把旧原因带回来。
	finalBlocker := blocker
	if finalBlocker == "" {
		finalBlocker = prior.Blocker
	}
	if state != nil && prior.RepairCommand != "" && (findings.MachineBlocker(finalBlocker) || finalBlocker == "maintenance_window_required") {
		if state.Status != finalBlocker {
			return fmt.Errorf("阻塞原因应为 %s：%s", state.Status, state.Reason)
		}
	}
	if plan == "" {
		plan = prior.Plan
		if plan == "" {
			plan = "按计划只读复查；新证据唤醒，未知回执不重放"
		}
	}
	if blocker != "" {
		switch blocker {
		case "cooldown", "probe_invalid", "action_unsupported", "budget_exhausted":
			if state == nil || prior.RepairCommand == "" || state.Status != blocker {
				return errors.New("此阻塞必须由服务端核对精确动作，不能由模型猜测")
			}
		case "policy_required":
			if state != nil {
				if prior.RepairCommand == "" || state.Status != "policy_required" {
					return errors.New("请先查询精确修复动作能力，不能笼统宣称缺授权")
				}
				break
			}
			if s.FindingRepairAvailable == nil {
				return errors.New("未配置可信维护范围查询，不能宣称缺授权")
			}
			available, err := s.FindingRepairAvailable(ctx, session, f)
			if err != nil {
				return err
			}
			if available {
				return errors.New("资产已有维护范围，须核对具体动作，不能笼统记为缺授权")
			}
		case "permission", "unsupported", "maintenance_window_required", "manual_business_decision", "legacy_decommission_confirm", "external_dependency":
			if blocker == "maintenance_window_required" && state != nil && state.Status == blocker && state.RetryAt != nil {
				break
			}
			if err := s.findingEvidence(ctx, session, f, ids, false, blocker); err != nil {
				return err
			}
			// 声明依赖阻塞就必须真的有未恢复的上游：结构化 depends_on 还在阻塞时照旧放行，
			// 上游其实都已恢复就拒绝。不回写分类，避免绕过既有校验。
			//
			// 提示只指向真正可达的出路。把 external_dependency 换成别的分类会被下面早就生效的
			// 「上游依赖阻塞不能通过换分类解除」挡回去，所以不能这么引导；上游确已恢复时可行的是
			// 下一轮跟进里提交 blocker=none——解除分支那时 dependencyRecovered 为真，可以放行。
			if blocker == "external_dependency" && prior.RepairCommand != "" {
				if len(prior.DependsOn) == 0 {
					return errors.New("声明上游依赖阻塞须用 depends_on 指明哪些待办尚未恢复")
				}
				_, all, err := findings.DependencyState(ctx, s.DB, session.GroupID, f.ID, prior.DependsOn)
				if err != nil {
					return err
				}
				if all {
					return errors.New("登记的上游依赖均已恢复，不能记为依赖阻塞；依赖确认恢复后由平台在后续跟进中重新评估，本轮保持原分类即可")
				}
			}
		default:
			return errors.New("不支持的结构化阻塞原因")
		}
		if blocker == "permission" || blocker == "unsupported" {
			owner = "human"
		} else {
			owner = "ai"
		}
	} else {
		// 未显式提交新的阻塞结论时保留旧原因；成功复核结案另走独立路径。
		blocker = prior.Blocker
	}
	if f.WorkOwner == "human" {
		owner = "human"
	}
	if len(ids) > 0 {
		prior.EvidenceCommands = ids
		now := time.Now()
		prior.EvidenceAt, prior.EvidenceStale = &now, false
	}
	next := time.Now().Add(time.Hour)
	if f.WorkAttempts >= 3 || prior.RepairSpent(time.Now()) >= findings.RepairBudget {
		next = time.Now().Add(24 * time.Hour)
		stage = "monitoring"
	}
	if f.Severity == "high" && prior.EscalatedAt == nil {
		next = time.Now().Add(time.Hour)
	}
	if blocker != "" {
		stage = "blocked"
	}
	if prior.OriginalTitle == "" {
		prior.OriginalTitle = f.Title
	}
	if prior.OriginalProblem == "" {
		prior.OriginalProblem = f.Detail
	}
	prior.Version = 2
	if state != nil {
		prior.Version = 3
	}
	prior.Plan, prior.Blocker, prior.Stage = plan, blocker, stage
	if state != nil && state.Status == blocker {
		prior.BlockerDetail = state.Reason
	} else {
		prior.BlockerDetail = ""
	}
	prior.WakeOn = "new_observation_or_next_check"
	if prior.RetryAt != nil || prior.WakeAt != nil || len(prior.DependsOn) > 0 || prior.PolicyFingerprint != "" {
		prior.WakeOn = "condition_or_next_check"
	}
	complete, err := s.findingReferences(ctx, session, f, ids)
	if err != nil {
		return err
	}
	escalated := false
	if complete {
		escalated, err = s.updateFindingRisk(ctx, session, f, &prior, ids)
		if err != nil {
			return err
		}
	}
	if delay := findings.BlockedDelay(&prior, false); delay > 0 {
		next = time.Now().Add(delay)
	}
	if prior.RiskSince != nil && prior.EscalatedAt == nil {
		next = time.Now().Add(15 * time.Minute)
	}
	next = findings.EarlierWake(&prior, time.Now(), next)
	tx, err := s.DB.Tx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if opts.DependsOn != nil {
		if _, err := tx.Group.Query().Where(entgroup.IDEQ(session.GroupID)).Where(func(q *sql.Selector) { q.ForUpdate() }).Only(ctx); err != nil {
			return err
		}
		if err := findings.ValidateDependencies(ctx, tx.Client(), session.GroupID, f.ID, *opts.DependsOn); err != nil {
			return err
		}
		fp, all, err := findings.DependencyState(ctx, tx.Client(), session.GroupID, f.ID, *opts.DependsOn)
		if err != nil {
			return err
		}
		// 分类是拿事务外的依赖状态算出来的，这里读到的才是落库时的真实状态。
		// 只有「声明依赖阻塞」这一种分类依赖 all：它必须仍是 false。
		// 依赖在事务边界上被确认恢复，声明就失去依据，整体回滚让调用方重读重试；
		// 静默改写分类会绕过上面那套一致性校验。
		if prior.Blocker == "external_dependency" && all {
			return errors.New("依赖状态已变化（上游已全部恢复），分类依据不再成立，请重新读取后重试")
		}
		prior.DependencyFingerprint = fp
	}
	current, err := tx.Asset.Query().Where(asset.IDEQ(f.AssetID), asset.GroupIDEQ(session.GroupID)).Exist(ctx)
	if err != nil {
		return err
	}
	if !current {
		return errors.New("待办主机已转组")
	}
	if err := before(tx); err != nil {
		return err
	}
	n, err := tx.Finding.Update().Where(finding.IDEQ(f.ID), finding.GroupIDEQ(session.GroupID), finding.StatusEQ("open"), finding.WorkOwnerEQ(f.WorkOwner), findings.Snapshot(f)).SetWorkOwner(owner).SetWorkNextCheckAt(next).SetWork(findings.EncodeWork(prior)).Save(ctx)
	if err != nil {
		return err
	}
	if n != 1 {
		return errors.New("待办计划或修复预留已变化，请重新读取后跟进")
	}
	if escalated {
		if err := audit.Checked(ctx, tx.AuditLog.Create(), "system", "server", "finding_risk_escalated", f.ID.String(), "risk="+prior.RiskKind+" session="+session.ID.String()+" evidence="+fmt.Sprint(ids)); err != nil {
			return err
		}
	}
	if old := readFindingWork(f); old.EscalatedAt != nil && prior.EscalatedAt == nil {
		if err := audit.Checked(ctx, tx.AuditLog.Create(), "system", "server", "finding_risk_recovered", f.ID.String(), "独立只读探针确认当前资源风险恢复，session="+session.ID.String()+" evidence="+fmt.Sprint(ids)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// 未结案计划可以保存失败或未知回执作为后续调查线索，不能把这些引用当作恢复证明。
func (s *Service) findingReferences(ctx context.Context, session *ent.AgentSession, f *ent.Finding, ids []uuid.UUID) (bool, error) {
	now, err := clockskew.DBNow(ctx, s.DB)
	if err != nil {
		return false, err
	}
	hostOS := ""
	if h, err := s.DB.Asset.Get(ctx, f.AssetID); err == nil && h.Os != nil {
		hostOS = *h.Os
	}
	complete := len(ids) > 0
	seen := map[uuid.UUID]bool{}
	for _, id := range ids {
		if id == uuid.Nil || seen[id] {
			return false, errors.New("线索指令ID为空或重复")
		}
		seen[id] = true
		c, err := s.DB.Command.Query().Where(command.IDEQ(id), command.AssetIDEQ(f.AssetID), command.CreatedAtGTE(session.CreatedAt.Add(-clockskew.Max))).Only(ctx)
		if err != nil {
			return false, errors.New("线索指令不属本轮当前资产")
		}
		if c.CreatedAt.After(now.Add(clockskew.Max)) {
			return false, errors.New("线索指令时间无效")
		}
		if c.Kind != "exec" || c.Cmd == nil || !commandgate.ReadOnlyForOS(hostOS, *c.Cmd) || c.Status != "succeeded" || c.ExitCode == nil || *c.ExitCode != 0 || c.CompletedAt == nil || c.Truncated {
			complete = false
		}
	}
	return complete, nil
}

func findingWorkJSON(f *ent.Finding) any { var w any; _ = json.Unmarshal(f.Work, &w); return w }

var findingRestart = regexp.MustCompile(`^systemctl restart -- ([a-zA-Z0-9][a-zA-Z0-9_.-]{0,99}\.service)$`)
