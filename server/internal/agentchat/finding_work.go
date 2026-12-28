package agentchat

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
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
	// 闸门按资产而不是按模型自选的 finding_id：同主机任一领取的待办在等人或等上游，整台主机本轮只读。
	if err := s.hostWriteGate(ctx, session, rows, host, target.ID, cmd, time.Now()); err != nil {
		return nil, false, err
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
		// 非模板写动作同样必须遵守维护窗口与未恢复上游依赖闸门（人工类阻塞已由 hostWriteGate 按资产拦下）。
		var targetWork findings.Work
		if len(target.Work) > 0 && json.Unmarshal(target.Work, &targetWork) == nil {
			if targetWork.Blocker == "maintenance_window_required" {
				return nil, false, fmt.Errorf("待办当前处于阻塞状态（%s），本轮仅允许只读核查，禁止执行写操作", targetWork.Blocker)
			}
			if len(targetWork.DependsOn) > 0 {
				depEval, depErr := findings.EvaluateDependencies(ctx, s.DB, session.GroupID, target.ID, targetWork.DependsOn)
				if depErr != nil {
					return nil, false, depErr
				}
				if depEval.Status != findings.DepResolved {
					return nil, false, errors.New("待办存在未恢复的上游依赖，本轮仅允许只读核查，禁止执行写操作")
				}
			}
		}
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
	return s.findingEvidenceWithDB(ctx, s.DB, session, f, ids, resolved, blocker)
}

func (s *Service) findingEvidenceWithDB(ctx context.Context, db *ent.Client, session *ent.AgentSession, f *ent.Finding, ids []uuid.UUID, resolved bool, blocker string) error {
	if len(ids) == 0 || len(ids) > 5 {
		return errors.New("复查修复或人工阻塞必须关联 1–5 条本轮真实复查指令")
	}
	current, err := db.Asset.Query().Where(asset.IDEQ(f.AssetID), asset.GroupIDEQ(session.GroupID)).Exist(ctx)
	if err != nil {
		return err
	}
	if !current {
		return errors.New("主机已移出本组")
	}
	now, err := clockskew.DBNow(ctx, db)
	if err != nil {
		return err
	}
	if resolved {
		if unsettled, err := commandgate.UnsettledWrite(ctx, db.Command, f.AssetID, now); err != nil {
			return err
		} else if unsettled != nil {
			return errors.New("存在未确认写操作，不能宣称已修复")
		}
	}
	hostOS := ""
	if h, err := db.Asset.Get(ctx, f.AssetID); err == nil && h.Os != nil {
		hostOS = *h.Os
	}
	seen := map[uuid.UUID]bool{}
	for _, id := range ids {
		if seen[id] || id == uuid.Nil {
			return errors.New("复查指令ID为空或重复")
		}
		seen[id] = true
		c, err := db.Command.Query().Where(command.IDEQ(id), command.AssetIDEQ(f.AssetID), command.CreatedAtGTE(session.CreatedAt.Add(-clockskew.Max))).Only(ctx)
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
			later, err := db.Command.Query().Where(command.AssetIDEQ(f.AssetID), command.ExecutorIDIsNil(), command.CreatedAtGTE(*c.CompletedAt)).All(ctx)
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
				if c.Status != "succeeded" || c.ExitCode == nil || *c.ExitCode != 0 || c.CompletedAt == nil || c.CompletedAt.Before(now.Add(-10*time.Minute)) || c.Truncated || c.Stdout == nil || strings.TrimSpace(*c.Stdout) == "" {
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

// saveFindingPlanWith 在单一写事务内按固定顺序加锁、统一求值依赖与能力状态并由 findings.ResolvePlanBlocker 裁决阻塞。
// 全部校验通过后才在同一事务里执行 before（新建草稿或重开）与目标行 CAS 更新；任意环节失败整笔回滚，不留半改痕迹。
func (s *Service) saveFindingPlanWith(ctx context.Context, session *ent.AgentSession, f *ent.Finding, plan, blocker string, ids []uuid.UUID, opts findingPlanOptions, target planTarget, before func(*ent.Tx) error) error {
	if len(ids) > 5 {
		return errors.New("最多关联五条本轮证据指令")
	}
	if len(plan) > 1000 {
		return errors.New("next_step 不能超过 1000 字节")
	}
	intent, requested := findings.ParseBlockerIntent(blocker)
	if intent == findings.BlockerExplicit && !findings.ValidBlocker(requested) {
		return errors.New("不支持的结构化阻塞原因")
	}
	var oldWork findings.Work
	if err := json.Unmarshal(f.Work, &oldWork); err != nil && len(f.Work) > 0 {
		return err
	}

	tx, err := s.DB.Tx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	txDB := tx.Client()

	if opts.DependsOn != nil && len(*opts.DependsOn) > 5 {
		return errors.New("上游依赖最多 5 条")
	}
	// 锁顺序严格固定：先组锁（修改依赖边防并发成环），再在涉及上游依赖时按 UUID 升序锁目标行 + 旧/新直接上游行（持锁至提交）。
	// 无任何旧/新依赖时目标行仅由同事务内的 before(tx) 与 Snapshot CAS 更新加锁，避免阻塞并发读校验。
	if opts.DependsOn != nil {
		if _, err := tx.Group.Query().Where(entgroup.IDEQ(session.GroupID)).Where(func(q *sql.Selector) { q.ForUpdate() }).Only(ctx); err != nil {
			return err
		}
	}
	hasDeps := len(oldWork.DependsOn) > 0 || (opts.DependsOn != nil && len(*opts.DependsOn) > 0)
	if hasDeps {
		lockIDs := make([]uuid.UUID, 0, 1+len(oldWork.DependsOn)+5)
		if target == planPersisted {
			lockIDs = append(lockIDs, f.ID)
		}
		lockIDs = append(lockIDs, oldWork.DependsOn...)
		if opts.DependsOn != nil {
			lockIDs = append(lockIDs, *opts.DependsOn...)
		}
		locked, err := findings.LockFindingsInOrder(ctx, tx, session.GroupID, lockIDs)
		if err != nil {
			return err
		}
		if target == planPersisted {
			lockedTarget := locked[f.ID]
			if lockedTarget == nil || lockedTarget.Status != f.Status || lockedTarget.WorkOwner != f.WorkOwner {
				return errors.New("待办计划或修复预留已变化，请重新读取后跟进")
			}
			same, err := tx.Finding.Query().
				Where(finding.IDEQ(f.ID), finding.GroupIDEQ(session.GroupID), finding.StatusEQ(f.Status), finding.WorkOwnerEQ(f.WorkOwner), findings.Snapshot(f)).
				Exist(ctx)
			if err != nil {
				return err
			}
			if !same {
				return errors.New("待办计划或修复预留已变化，请重新读取后跟进")
			}
		}
	}

	current, err := tx.Asset.Query().Where(asset.IDEQ(f.AssetID), asset.GroupIDEQ(session.GroupID)).Exist(ctx)
	if err != nil {
		return err
	}
	if !current {
		return errors.New("待办主机已转组")
	}

	now, err := clockskew.DBNow(ctx, txDB)
	if err != nil {
		return err
	}

	prior := oldWork
	eval, err := s.evaluatePlanConditionsInTx(ctx, txDB, session, f, &prior, opts, target, now)
	if err != nil {
		return err
	}

	decisionAcknowledged := false
	if intent == findings.BlockerClear && (oldWork.Blocker == "manual_business_decision" || oldWork.Blocker == "legacy_decommission_confirm") {
		d, err := findings.DecisionForSession(ctx, txDB, session)
		if err != nil {
			return err
		}
		decisionAcknowledged = d != nil && d.FindingID == f.ID && f.WorkOwner == "ai"
	}

	hasQuestion, questionRef := false, ""
	if intent == findings.BlockerExplicit && requested == "manual_business_decision" && (oldWork.Blocker != requested || oldWork.Question == "") {
		ref, err := questions.OpenFor(ctx, txDB, f.ID)
		if err != nil {
			return err
		}
		if ref != "" {
			hasQuestion, questionRef = true, ref
		}
	}

	var repairAvailable *bool
	if eval.State == nil && intent == findings.BlockerExplicit && requested == "policy_required" && s.FindingRepairAvailable != nil {
		avail, err := s.FindingRepairAvailable(ctx, session, f)
		if err != nil {
			return err
		}
		repairAvailable = &avail
	}

	outcome, err := findings.ResolvePlanBlocker(findings.PlanBlockerInput{
		OldWork:              oldWork,
		WorkOwner:            f.WorkOwner,
		Intent:               intent,
		Requested:            requested,
		DependsOnPassed:      opts.DependsOn != nil,
		EffectiveDeps:        prior.DependsOn,
		RepairCommand:        prior.RepairCommand,
		OldDep:               eval.OldDep,
		Dep:                  eval.Dep,
		Capabilities:         eval.State,
		DecisionAcknowledged: decisionAcknowledged,
		HasQuestion:          hasQuestion,
		QuestionRef:          questionRef,
		RepairAvailable:      repairAvailable,
		CheckEvidence: func(code string) error {
			return s.findingEvidenceWithDB(ctx, txDB, session, f, ids, false, code)
		},
	})
	if err != nil {
		return err
	}

	if plan == "" {
		plan = prior.Plan
		if plan == "" {
			plan = "按计划只读复查；新证据唤醒，未知回执不重放"
		}
	}
	if len(ids) > 0 {
		prior.EvidenceCommands = ids
		evAt := now
		prior.EvidenceAt, prior.EvidenceStale = &evAt, false
	}

	stage := "waiting"
	next := now.Add(time.Hour)
	if f.WorkAttempts >= 3 || prior.RepairSpent(now) >= findings.RepairBudget {
		next = now.Add(24 * time.Hour)
		stage = "monitoring"
	}
	if f.Severity == "high" && prior.EscalatedAt == nil && outcome.Blocker == "" {
		next = now.Add(time.Hour)
	}
	if outcome.Blocker != "" {
		stage = "blocked"
	}
	if prior.OriginalTitle == "" {
		prior.OriginalTitle = f.Title
	}
	if prior.OriginalProblem == "" {
		prior.OriginalProblem = f.Detail
	}
	prior.Version = 2
	if eval.State != nil {
		prior.Version = 3
	}
	prior.Plan = plan
	prior.Stage = stage
	prior.Blocker = outcome.Blocker
	prior.BlockerDetail = outcome.BlockerDetail
	prior.RetryAt = outcome.RetryAt
	prior.Question = outcome.Question
	if findings.WaitingBlocker(prior.Blocker) {
		prior.WakeAt = nil
	}
	prior.WakeOn = "new_observation_or_next_check"
	if prior.RetryAt != nil || prior.WakeAt != nil || len(prior.DependsOn) > 0 || prior.PolicyFingerprint != "" {
		prior.WakeOn = "condition_or_next_check"
	}

	if err := applyFindingRiskTargetWithDB(ctx, txDB, f, &prior, opts.RiskTarget); err != nil {
		return err
	}
	complete, err := s.findingReferencesWithDB(ctx, txDB, session, f, ids)
	if err != nil {
		return err
	}
	escalated := false
	if complete {
		escalated, err = s.updateFindingRiskWithDB(ctx, txDB, session, f, &prior, ids)
		if err != nil {
			return err
		}
	}
	if delay := findings.BlockedDelay(&prior, false); delay > 0 {
		next = now.Add(delay)
	}
	if prior.RiskAwaitingEscalation(now) {
		next = now.Add(15 * time.Minute)
	}
	next = findings.EarlierWake(&prior, now, next)

	if err := before(tx); err != nil {
		return err
	}
	n, err := tx.Finding.Update().
		Where(finding.IDEQ(f.ID), finding.GroupIDEQ(session.GroupID), finding.StatusEQ("open"), finding.WorkOwnerEQ(f.WorkOwner), findings.Snapshot(f)).
		SetWorkOwner(outcome.Owner).
		SetWorkNextCheckAt(next).
		SetWork(findings.EncodeWork(prior)).
		Save(ctx)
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
	if oldWork.EscalatedAt != nil && prior.EscalatedAt == nil && prior.RiskKind == "" {
		if err := audit.Checked(ctx, tx.AuditLog.Create(), "system", "server", "finding_risk_recovered", f.ID.String(), "独立只读探针确认当前资源风险恢复，session="+session.ID.String()+" evidence="+fmt.Sprint(ids)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// 未结案计划可以保存失败或未知回执作为后续调查线索，不能把这些引用当作恢复证明。
func (s *Service) findingReferences(ctx context.Context, session *ent.AgentSession, f *ent.Finding, ids []uuid.UUID) (bool, error) {
	return s.findingReferencesWithDB(ctx, s.DB, session, f, ids)
}

func (s *Service) findingReferencesWithDB(ctx context.Context, db *ent.Client, session *ent.AgentSession, f *ent.Finding, ids []uuid.UUID) (bool, error) {
	now, err := clockskew.DBNow(ctx, db)
	if err != nil {
		return false, err
	}
	hostOS := ""
	if h, err := db.Asset.Get(ctx, f.AssetID); err == nil && h.Os != nil {
		hostOS = *h.Os
	}
	complete := len(ids) > 0
	seen := map[uuid.UUID]bool{}
	for _, id := range ids {
		if id == uuid.Nil || seen[id] {
			return false, errors.New("线索指令ID为空或重复")
		}
		seen[id] = true
		c, err := db.Command.Query().Where(command.IDEQ(id), command.AssetIDEQ(f.AssetID), command.CreatedAtGTE(session.CreatedAt.Add(-clockskew.Max))).Only(ctx)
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

// hostWriteGate 本会话领取的、同一资产上的待办只要有一条处于人工类硬阻塞或未恢复的上游依赖，
// 该资产上的写操作一律拒绝（只读命令在调用前已放行）；同一服务单元在冷却期内也不能换个写法重启。
func (s *Service) hostWriteGate(ctx context.Context, session *ent.AgentSession, rows []*ent.Finding, host, target uuid.UUID, cmd string, now time.Time) error {
	for _, f := range rows {
		if f.AssetID != host {
			continue
		}
		var w findings.Work
		if len(f.Work) > 0 && json.Unmarshal(f.Work, &w) != nil {
			return fmt.Errorf("同主机待办 %s 计划损坏，本轮仅允许只读核查", f.ID)
		}
		switch w.Blocker {
		case "manual_business_decision", "legacy_decommission_confirm", "permission", "unsupported":
			return fmt.Errorf("同主机待办 %s 正等人工处理（%s），该主机本轮仅允许只读核查，不论写操作归到哪条待办；需要推进请用 ask_controller 带 finding_id 提问总控，或等管理员处理", f.ID, w.Blocker)
		case "external_dependency":
			dep, err := findings.EvaluateDependencies(ctx, s.DB, session.GroupID, f.ID, w.DependsOn)
			if err != nil {
				return err
			}
			if dep.Status != findings.DepResolved {
				return fmt.Errorf("同主机待办 %s 登记的上游依赖尚未确认恢复，该主机本轮仅允许只读核查；等上游恢复后再动手", f.ID)
			}
		case "cooldown", "maintenance_window_required":
			if w.RetryAt != nil && !w.RetryAt.After(now) {
				continue
			}
			// 目标待办自己的维护窗口由非模板分支与修复授权把关；这里拦的是换一条 finding_id 去动它登记的服务
			if w.Blocker == "maintenance_window_required" {
				if f.ID == target {
					continue
				}
				for _, unit := range restartUnits(w.RepairCommand) {
					if mentionsUnit(cmd, unit) {
						return fmt.Errorf("同主机待办 %s 登记的服务 %s 要等维护窗口，窗口开始前不能借其他待办动它", f.ID, unit)
					}
				}
				continue
			}
			for _, unit := range restartUnits(w.RepairCommand) {
				if mentionsUnit(cmd, unit) {
					until := "冷却结束"
					if w.RetryAt != nil {
						until = w.RetryAt.Format(time.RFC3339)
					}
					return fmt.Errorf("服务 %s 仍在冷却期（待办 %s，至 %s），冷却期内不能以任何写法重启；等冷却结束后再按模板复查与修复", unit, f.ID, until)
				}
			}
		}
	}
	return nil
}

// mentionsUnit 写命令里是否出现该服务单元名。重启的写法太多（sudo -u、env、sh -c、-H、先 stop 再 start），
// 逐种识别总有漏网的；冷却期内同主机写命令只要提到这个服务就拒绝，只读命令在此之前已放行。
func mentionsUnit(cmd, unit string) bool {
	for _, tok := range strings.FieldsFunc(cmd, func(r rune) bool {
		return !(r == '-' || r == '_' || r == '.' || r == '@' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z')
	}) {
		if strings.TrimSuffix(tok, ".service") == unit {
			return true
		}
	}
	return false
}

var shellSeparators = regexp.MustCompile(`&&|\|\||[;|\n]`)

// restartVerbs 会让服务重启的 systemctl / service 子命令
var restartVerbs = []string{"restart", "try-restart", "reload-or-restart", "reload-or-try-restart", "condrestart", "force-reload"}

// restartUnits 从命令里找出被重启的服务单元（去掉 .service 后缀），按 ; && || | 换行切分逐段识别，忽略前导 sudo。
func restartUnits(cmd string) []string {
	var units []string
	for _, seg := range shellSeparators.Split(cmd, -1) {
		words := strings.Fields(seg)
		for len(words) > 0 && (words[0] == "sudo" || strings.HasPrefix(words[0], "-")) {
			words = words[1:]
		}
		if len(words) < 2 {
			continue
		}
		args := []string{}
		for _, word := range words[1:] {
			if !strings.HasPrefix(word, "-") {
				args = append(args, word)
			}
		}
		switch filepath.Base(words[0]) {
		case "systemctl":
			if len(args) > 1 && slices.Contains(restartVerbs, args[0]) {
				for _, unit := range args[1:] {
					units = append(units, strings.TrimSuffix(unit, ".service"))
				}
			}
		case "service":
			if len(args) > 1 && slices.Contains(restartVerbs, args[1]) {
				units = append(units, strings.TrimSuffix(args[0], ".service"))
			}
		}
	}
	return units
}

func findingWorkJSON(f *ent.Finding) any { var w any; _ = json.Unmarshal(f.Work, &w); return w }

var findingRestart = regexp.MustCompile(`^systemctl restart -- ([a-zA-Z0-9][a-zA-Z0-9_.-]{0,99}\.service)$`)
