package findings

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"entgo.io/ent/dialect/sql"
	"github.com/google/uuid"
	"openxdr/server/ent"
	"openxdr/server/ent/agentsession"
	"openxdr/server/ent/asset"
	"openxdr/server/ent/finding"
	"openxdr/server/ent/predicate"
	"openxdr/server/internal/audit"
)

const FollowupTask = "ops-followup"
const BatchSize = 3
const RepairBudget = 3

// RepairBudgetWindow 修复预算的恢复期：距最后一次真实预留超过它，之前的次数不再计入。
// 构建缓存这类会长回来的问题要周期性回收，终身 3 次用完就只能看着；频率仍由授权冷却限制。
const RepairBudgetWindow = 7 * 24 * time.Hour

// RiskNotifyCooldown 同一未恢复风险在已通知后的冷却期：24 小时内不因观测断档重推；读到恢复后清零。
const RiskNotifyCooldown = 24 * time.Hour

// SupportedWorkVersions 允许触发持续资源风险通知的计划版本（v2 为基础计划，v3 为带能力快照的计划）。
// SQL 查询与内存校验共用此定义，避免漂移。
var SupportedWorkVersions = []int{2, 3}

// ValidWorkVersion 判断计划版本是否支持持续资源风险通知。
func ValidWorkVersion(version int) bool {
	return slices.Contains(SupportedWorkVersions, version)
}

// WorkVersionPredicate 生成与 ValidWorkVersion 同源的 JSONB version 过滤条件。
func WorkVersionPredicate(col string) func(*sql.Builder) {
	return func(b *sql.Builder) {
		b.WriteString(col + "->>'version' IN (")
		for i, v := range SupportedWorkVersions {
			if i > 0 {
				b.WriteByte(',')
			}
			b.Arg(strconv.Itoa(v))
		}
		b.WriteByte(')')
	}
}

// RiskAwaitingEscalation 判断当前是否处于等待升级确认的压力观察期（未升级且不在 24 小时已通知冷却期内）。
func (w Work) RiskAwaitingEscalation(now time.Time) bool {
	return w.RiskSince != nil && w.EscalatedAt == nil && (w.RiskNotifiedAt == nil || now.Sub(*w.RiskNotifiedAt) >= RiskNotifyCooldown)
}

// RepairSpent 当前仍计入预算的修复次数。没记预留时间的旧计数早于恢复期功能上线，按已恢复算
func (w Work) RepairSpent(now time.Time) int {
	if w.RepairAt == nil || now.Sub(*w.RepairAt) > RepairBudgetWindow {
		return 0
	}
	return w.RepairAttempts
}

// Work 只记录当前调查计划与真实引用，不把模型判断当成人工授权。
type Work struct {
	BlockerDetail         string      `json:"blocker_detail,omitempty"`
	RepairCommand         string      `json:"repair_command,omitempty"`
	RepairMount           string      `json:"repair_mount,omitempty"`
	PolicyFingerprint     string      `json:"policy_fingerprint,omitempty"`
	RetryAt               *time.Time  `json:"retry_at,omitempty"`
	WakeAt                *time.Time  `json:"wake_at,omitempty"`
	DependsOn             []uuid.UUID `json:"depends_on,omitempty"`
	DependencyFingerprint string      `json:"dependency_fingerprint,omitempty"`
	LastWakeReason        string      `json:"last_wake_reason,omitempty"`
	Version               int         `json:"version,omitempty"`
	InvestigationAttempts int         `json:"investigation_attempts,omitempty"`
	RepairAttempts        int         `json:"repair_attempts,omitempty"`
	RepairAt              *time.Time  `json:"repair_at,omitempty"`
	VerificationAttempts  int         `json:"verification_attempts,omitempty"`
	TransportFailures     int         `json:"transport_failures,omitempty"`
	OriginalTitle         string      `json:"original_title,omitempty"`
	OriginalProblem       string      `json:"original_problem,omitempty"`
	Stage                 string      `json:"stage"`
	Plan                  string      `json:"plan"`
	WakeOn                string      `json:"wake_on"`
	BlockedRounds         int         `json:"blocked_rounds,omitempty"`
	BlockedReason         string      `json:"blocked_reason,omitempty"`
	Blocker               string      `json:"blocker,omitempty"`
	// Question 因等管理员作答而阻塞时关联的总控问题编号（Q-…），作答后由总控解除阻塞
	Question             string      `json:"question,omitempty"`
	EvidenceCommands     []uuid.UUID `json:"evidence_commands,omitempty"`
	EvidenceAt           *time.Time  `json:"evidence_at,omitempty"`
	EvidenceStale        bool        `json:"evidence_stale,omitempty"`
	RiskSince            *time.Time  `json:"risk_since,omitempty"`
	RiskObservedAt       *time.Time  `json:"risk_observed_at,omitempty"`
	RiskKind             string      `json:"risk_kind,omitempty"`
	RiskTarget           *RiskTarget `json:"risk_target,omitempty"`
	EscalatedAt          *time.Time  `json:"escalated_at,omitempty"`
	EscalationNotifiedAt *time.Time  `json:"escalation_notified_at,omitempty"`
	RiskNotifiedAt       *time.Time  `json:"risk_notified_at,omitempty"`
}

type RiskTarget struct {
	Kind    string    `json:"kind"`
	Mount   string    `json:"mount,omitempty"`
	Pool    string    `json:"pool,omitempty"`
	AssetID uuid.UUID `json:"asset_id"`
}

func EncodeWork(w Work) json.RawMessage { b, _ := json.Marshal(w); return b }

// Snapshot 防止旧巡检计划覆盖并发新增的修复预留、证据或人工决定。
func Snapshot(f *ent.Finding) predicate.Finding {
	return func(s *sql.Selector) {
		if len(f.Work) == 0 {
			s.Where(sql.IsNull(s.C(finding.FieldWork)))
			return
		}
		s.Where(sql.P(func(b *sql.Builder) {
			b.Ident(s.C(finding.FieldWork)).WriteString(" = ").Arg(string(f.Work)).WriteString("::jsonb")
		}))
	}
}

// Claim 每轮只领取少量到期记录。租约随任务硬期限设置，节点退出后自动到期。
// 预算耗尽后仍由平台负责，但只做低频只读观察，不再主动修复。
func Claim(ctx context.Context, db *ent.Client, session *ent.AgentSession, now time.Time) ([]*ent.Finding, error) {
	tx, err := db.Tx(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := recoverEndedWork(ctx, tx, session.GroupID); err != nil {
		return nil, err
	}
	rows, err := tx.Finding.Query().Where(
		finding.GroupIDEQ(session.GroupID), finding.StatusEQ("open"),
		finding.Or(finding.WorkOwnerEQ("ai"), finding.And(finding.WorkOwnerEQ("human"), func(s *sql.Selector) {
			s.Where(sql.ExprP(s.C(finding.FieldWork) + "->>'stage' = 'blocked'"))
		})),
		finding.Or(finding.WorkNextCheckAtIsNil(), finding.WorkNextCheckAtLTE(now), legacyPlan()),
		finding.Or(finding.WorkLeaseUntilIsNil(), finding.WorkLeaseUntilLTE(now)),
	).Where(func(s *sql.Selector) {
		owned := sql.Table(asset.Table).As("work_asset")
		s.Where(sql.Exists(sql.Select(owned.C(asset.FieldID)).From(owned).Where(sql.And(
			sql.ColumnsEQ(owned.C(asset.FieldID), s.C(finding.FieldAssetID)),
			sql.EQ(owned.C(asset.FieldGroupID), session.GroupID),
			sql.IsNull(owned.C(asset.FieldRetiredAt)),
			sql.IsNull(owned.C(asset.FieldParkedAt)),
		))))
		s.ForUpdate(sql.WithLockAction(sql.SkipLocked))
	}).Order(func(s *sql.Selector) {
		s.OrderExpr(sql.Expr("CASE " + s.C(finding.FieldSeverity) + " WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END"))
		s.OrderExpr(sql.Expr(s.C(finding.FieldWorkNextCheckAt) + " ASC NULLS FIRST"))
	}, ent.Asc(finding.FieldFirstSeen), ent.Asc(finding.FieldID)).Limit(BatchSize).All(ctx)
	if err != nil {
		return nil, err
	}
	lease := now.Add(30 * time.Minute)
	if session.RunDeadlineAt != nil && session.RunDeadlineAt.Before(lease) {
		lease = *session.RunDeadlineAt
	}
	claimed := make([]*ent.Finding, 0, len(rows))
	for _, f := range rows {
		allowed, err := tx.Asset.Query().
			Where(asset.IDEQ(f.AssetID), asset.GroupIDEQ(session.GroupID), asset.RetiredAtIsNil(), asset.ParkedAtIsNil()).
			Exist(ctx)
		if err != nil {
			return nil, err
		}
		if !allowed {
			continue
		}
		var prior Work
		if err := json.Unmarshal(f.Work, &prior); err != nil && len(f.Work) > 0 {
			return nil, err
		}
		if prior.OriginalTitle == "" {
			prior.OriginalTitle = f.Title
		}
		if prior.OriginalProblem == "" {
			prior.OriginalProblem = f.Detail
		}
		prior.Version = max(prior.Version, 2)
		prior.InvestigationAttempts = f.WorkAttempts + 1
		prior.Stage = "investigating"
		if prior.Plan == "" {
			prior.Plan = "先只读复查现状；在明确授权范围内最小修复，再独立验证"
		}
		if prior.RepairSpent(now) >= RepairBudget {
			prior.Stage = "monitoring"
		}
		if prior.Blocker != "" {
			prior.Stage = "blocked"
		}
		if len(prior.EvidenceCommands) > 0 && (prior.EvidenceAt == nil || prior.EvidenceAt.Before(now.Add(-time.Hour))) {
			prior.EvidenceStale = true
		}
		f, err = tx.Finding.UpdateOneID(f.ID).SetWorkSessionID(session.ID).SetWorkLeaseUntil(lease).
			AddWorkAttempts(1).SetWork(EncodeWork(prior)).Save(ctx)
		if err != nil {
			return nil, err
		}
		claimed = append(claimed, f)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("提交待办领取或孤儿租约对账结果未知，需只读核实，未重放指令: %w", err)
	}
	return claimed, nil
}

// legacyPlan 让误耗尽旧调查预算的计划有界补查一次，不重置计数、不伪造新证据。
func legacyPlan() predicate.Finding {
	return func(s *sql.Selector) {
		col := s.C(finding.FieldWork)
		s.Where(sql.ExprP("(" + col + " IS NULL OR " + col + "->>'version' IS NULL OR " + col + "->>'version' IN ('0','1'))"))
	}
}

// Release 无论模型成功、失败或超时都释放本次领取，不把未复查的待办标为修复。
func Release(ctx context.Context, db *ent.Client, session uuid.UUID, now time.Time, failed ...bool) error {
	tx, err := db.Tx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.Finding.Query().Where(finding.WorkSessionIDEQ(session), finding.StatusEQ("open")).
		Where(func(s *sql.Selector) { s.ForUpdate() }).Order(ent.Asc(finding.FieldID)).All(ctx)
	if err != nil {
		return err
	}
	for _, f := range rows {
		var w Work
		if err := json.Unmarshal(f.Work, &w); err != nil && len(f.Work) > 0 {
			return err
		}
		if len(failed) > 0 && failed[0] {
			w.TransportFailures++
		}
		delay := time.Hour
		if w.RepairSpent(now) >= RepairBudget || w.Blocker != "" || f.WorkAttempts >= 3 {
			delay = 24 * time.Hour
		} else if f.WorkAttempts > 1 {
			delay = 4 * time.Hour
		}
		if f.Severity == "high" && w.EscalatedAt == nil && w.Blocker == "" {
			delay = time.Hour
		}
		if blocked := BlockedDelay(&w, true); blocked > 0 {
			delay = blocked
		}
		if w.RiskAwaitingEscalation(now) {
			delay = 15 * time.Minute
		}
		next := EarlierWake(&w, now, now.Add(delay))
		if f.WorkNextCheckAt != nil && f.WorkNextCheckAt.After(now) && f.WorkNextCheckAt.Before(next) {
			next = *f.WorkNextCheckAt
		}
		if w.Stage == "investigating" {
			w.Stage = "waiting"
		}
		n, err := tx.Finding.Update().Where(finding.IDEQ(f.ID), finding.StatusEQ("open"), finding.WorkSessionIDEQ(session), Snapshot(f)).
			SetWorkNextCheckAt(next).SetWork(EncodeWork(w)).ClearWorkSessionID().ClearWorkLeaseUntil().Save(ctx)
		if err != nil {
			return err
		}
		if n != 1 {
			return errors.New("释放待办租约时记录已变化，整批未提交")
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("提交待办租约释放结果未知，需只读核实，未重放指令: %w", err)
	}
	return nil
}

// recoverEndedWork 仅对账已结束执行者的遗留元数据，不改计划、结论、计数或下次复查时间。
func recoverEndedWork(ctx context.Context, tx *ent.Tx, group uuid.UUID) error {
	rows, err := tx.Finding.Query().Where(finding.GroupIDEQ(group), finding.StatusEQ("open"), finding.WorkSessionIDNotNil()).
		Where(func(s *sql.Selector) {
			owned := sql.Table(asset.Table).As("orphan_work_asset")
			s.Where(sql.Exists(sql.Select(owned.C(asset.FieldID)).From(owned).Where(sql.And(sql.ColumnsEQ(owned.C(asset.FieldID), s.C(finding.FieldAssetID)), sql.EQ(owned.C(asset.FieldGroupID), group)))))
			ended := sql.Table(agentsession.Table).As("ended_work_session")
			s.Where(sql.Exists(sql.Select(ended.C(agentsession.FieldID)).From(ended).Where(sql.And(sql.ColumnsEQ(ended.C(agentsession.FieldID), s.C(finding.FieldWorkSessionID)), sql.EQ(ended.C(agentsession.FieldGroupID), group), sql.In(ended.C(agentsession.FieldStatus), "succeeded", "failed")))))
			s.ForUpdate(sql.WithLockAction(sql.SkipLocked))
		}).All(ctx)
	if err != nil {
		return err
	}
	recovered := 0
	for _, f := range rows {
		// 同时锁定并复查旧执行者；不能把刚恢复活跃的会话误判为孤儿。
		_, err := tx.AgentSession.Query().Where(agentsession.IDEQ(*f.WorkSessionID), agentsession.GroupIDEQ(group), agentsession.StatusIn("succeeded", "failed")).
			Where(func(s *sql.Selector) { s.ForUpdate(sql.WithLockAction(sql.SkipLocked)) }).Only(ctx)
		if ent.IsNotFound(err) {
			continue
		}
		if err != nil {
			return err
		}
		n, err := tx.Finding.Update().Where(finding.IDEQ(f.ID), finding.GroupIDEQ(group), finding.StatusEQ("open"), finding.WorkSessionIDEQ(*f.WorkSessionID), Snapshot(f)).ClearWorkSessionID().ClearWorkLeaseUntil().Save(ctx)
		if err != nil {
			return err
		}
		if n != 1 {
			return errors.New("孤儿租约对账时记录已变化，整批未提交")
		}
		recovered++
	}
	if recovered > 0 {
		return audit.Checked(ctx, tx.AuditLog.Create(), "system", "server", "finding_work_orphan_recovered", group.String(), fmt.Sprintf("count=%d；仅清理已结束会话遗留的待办租约，计划、计数、结论与复查时间未改；未下发或重放指令", recovered))
	}
	return nil
}

// BlockedDelay 只计算复查间隔；advance 仅在释放本轮任务时累计，保存计划不重复计数。
func BlockedDelay(w *Work, advance bool) time.Duration {
	if w.Blocker == "" || w.Blocker != w.BlockedReason {
		w.BlockedRounds = 0
	}
	w.BlockedReason = w.Blocker
	if w.Blocker == "" {
		return 0
	}
	rounds := min(max(w.BlockedRounds, 0), 4)
	delay := min(6*time.Hour*time.Duration(1<<rounds), 72*time.Hour)
	if w.Blocker == "external_dependency" {
		delay = min(delay, 12*time.Hour)
	}
	if advance {
		w.BlockedRounds = min(rounds+1, 4)
	}
	return delay
}

// Resolution 待办结案的理由口径：修好了（repaired，默认）、本来就不是问题（authorized：人工环境记忆或管理员决定覆盖）、
// 现象消失了（subsided：服务端按所列规则过去的出现间隔自适应计算安静期）
type Resolution struct {
	Kind  string   `json:"kind"`
	Rules []string `json:"rules,omitempty"`
}

// ResolutionKinds 合法的结案口径
var ResolutionKinds = []string{"repaired", "authorized", "subsided"}
