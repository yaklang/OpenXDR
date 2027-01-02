package questions

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"entgo.io/ent/dialect/sql"
	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/fact"
	"openxdr/server/ent/question"
	"openxdr/server/ent/schema"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/facts"
)

const (
	effectGrant = "grant"
	effectDeny  = "deny"
	renewalPage = 200
)

// RenewalDecision 批量续期里单条授权事实的作答
type RenewalDecision struct {
	FactID        uuid.UUID `json:"factId"`
	Choice        string    `json:"choice"`
	ExpiresInDays int       `json:"expiresInDays,omitempty"`
}

// RenewalItemResult 批量续期单条执行结果（逐条独立事务，单条失败不连累其余）
type RenewalItemResult struct {
	FactID    uuid.UUID  `json:"factId"`
	FactRef   string     `json:"factRef"`
	Choice    string     `json:"choice"`
	Status    string     `json:"status"` // renewed / declined / failed
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
	Error     string     `json:"error,omitempty"`
}

// RenewalOutcome 批量续期提交结果
type RenewalOutcome struct {
	QuestionStatus string              `json:"questionStatus"`
	Succeeded      int                 `json:"succeeded"`
	Failed         int                 `json:"failed"`
	Remaining      int                 `json:"remaining"`
	Results        []RenewalItemResult `json:"results"`
	Warning        string              `json:"warning,omitempty"`
}

// ParseRenewalBatchSubject 解析批量续期主题键：<组 UUID 或 global>/<YYYY-MM-DD>/<对象类型>
func ParseRenewalBatchSubject(subject string) (groupKey, dateKey, targetKind string, ok bool) {
	parts := strings.Split(subject, "/")
	if len(parts) != 3 {
		return "", "", "", false
	}
	groupKey, dateKey, targetKind = parts[0], parts[1], parts[2]
	if groupKey != "global" {
		if _, err := uuid.Parse(groupKey); err != nil {
			return "", "", "", false
		}
	}
	_, dateErr := time.Parse("2006-01-02", dateKey)
	_, validTarget := renewalTargetNames[targetKind]
	return groupKey, dateKey, targetKind, dateErr == nil && validTarget
}

// RenewalBatchCounts 统计批量续期各状态条数
func RenewalBatchCounts(items []schema.RenewalItem) (total, pending, renewed, declined, skipped int) {
	total = len(items)
	for _, it := range items {
		switch it.Decision {
		case "":
			pending++
		case "grant":
			renewed++
		case "deny":
			declined++
		case "skipped":
			skipped++
		}
	}
	return
}

func renewalBucket(f *ent.Fact) (authKind, subject string, ok bool) {
	parts := strings.SplitN(f.Subject, ":", 3)
	if len(parts) < 2 || (parts[0] != "authorization" && parts[0] != "permission") || f.ExpiresAt == nil {
		return "", "", false
	}
	target := "other"
	switch parts[1] {
	case "key", "ip", "asset", "change":
		target = parts[1]
	case "domain", "domain-tree":
		target = "domain"
	}
	g := "global"
	if f.GroupID != nil && *f.GroupID != uuid.Nil {
		g = f.GroupID.String()
	}
	return parts[0], g + "/" + f.ExpiresAt.UTC().Format("2006-01-02") + "/" + target, true
}

// backfillFactEffects 存量事实结构化回填：只看原人工已答问题的 answer.choice（最早那条即原始作答，不猜文字），幂等
func backfillFactEffects(ctx context.Context, db *ent.Client) (int, error) {
	rows, err := db.Fact.Query().
		Where(fact.EffectEQ(""), fact.RetiredAtIsNil(),
			fact.Or(fact.SubjectHasPrefix("authorization:"), fact.SubjectHasPrefix("permission:"))).
		Order(ent.Asc(fact.FieldID)).Limit(500).All(ctx)
	if err != nil || len(rows) == 0 {
		return 0, err
	}
	ids := make([]uuid.UUID, len(rows))
	for i, f := range rows {
		ids[i] = f.ID
	}
	qs, err := db.Question.Query().
		Where(question.FactIDIn(ids...), question.StatusEQ("answered"), question.AnsweredByNEQ("system")).
		Order(ent.Asc(question.FieldAnsweredAt)).All(ctx)
	if err != nil {
		return 0, err
	}
	effByFact := make(map[uuid.UUID]string, len(qs))
	for _, q := range qs {
		if q.FactID != nil && q.Answer != nil && (q.Answer.Choice == effectGrant || q.Answer.Choice == effectDeny) {
			if _, exists := effByFact[*q.FactID]; !exists {
				effByFact[*q.FactID] = q.Answer.Choice
			}
		}
	}
	updated := 0
	for _, f := range rows {
		if eff := effByFact[f.ID]; eff != "" {
			n, err := db.Fact.Update().Where(fact.IDEQ(f.ID), fact.EffectEQ("")).SetEffect(eff).Save(ctx)
			if err != nil {
				return updated, err
			}
			updated += n
		}
	}
	return updated, nil
}

// voidLegacyRenewals 条件作废存量未答单条续期问题（subject_kind=fact）；同轮扫描随后按事实把 effect=grant 的合成批次。
// 管理员正好在答的由条件更新（status=open）保证不冲突：先答成的跳过，先作废的管理员收到 409
func voidLegacyRenewals(ctx context.Context, db *ent.Client, now time.Time) (int, error) {
	rows, err := db.Question.Query().
		Where(question.StatusEQ("open"), question.SubjectKindEQ("fact")).
		Order(ent.Asc(question.FieldID)).Limit(500).All(ctx)
	if err != nil || len(rows) == 0 {
		return 0, err
	}
	voided := 0
	for _, q := range rows {
		tx, err := db.Tx(ctx)
		if err != nil {
			return voided, err
		}
		n, err := tx.Question.Update().Where(question.IDEQ(q.ID), question.StatusEQ("open")).
			SetStatus("voided").SetAnsweredBy("system").SetAnsweredAt(now).
			SetAnswer(&schema.QuestionAnswer{Choice: "voided_superseded", Content: "续期提醒已改按批合并，单项变更不再问续期，此单条问题作废"}).Save(ctx)
		if err == nil && n == 1 {
			detail := fmt.Sprintf("%s %s fact %s 已作废：续期提醒已改按批合并", Ref(q.ID), q.Kind, q.Subject)
			err = audit.Checked(ctx, tx.AuditLog.Create(), "system", "server", "question_voided", q.ID.String(), detail)
		}
		if err != nil || n == 0 {
			_ = tx.Rollback()
			if err != nil {
				return voided, err
			}
			continue
		}
		if err := tx.Commit(); err != nil {
			return voided, err
		}
		voided++
	}
	return voided, nil
}

func upsertRenewalBatch(ctx context.Context, db *ent.Client, authKind, batchSubject string, toAdd []*ent.Fact, now time.Time) (int, error) {
	for attempt := 0; attempt < 2; attempt++ {
		tx, err := db.Tx(ctx)
		if err != nil {
			return 0, err
		}
		cur, err := tx.Question.Query().
			Where(question.StatusEQ("open"), question.KindEQ(authKind), question.SubjectKindEQ("renewal"), question.SubjectEQ(batchSubject)).
			Where(func(s *sql.Selector) { s.ForUpdate() }).Only(ctx)
		if err != nil && !ent.IsNotFound(err) {
			_ = tx.Rollback()
			return 0, err
		}
		var groups []uuid.UUID
		var items []schema.RenewalItem
		var curEv []schema.QuestionEvidence
		if cur != nil {
			groups, items, curEv = slices.Clone(cur.GroupIds), slices.Clone(cur.RenewalItems), cur.Evidence
		}
		added := 0
		for _, f := range toAdd {
			if f.GroupID != nil {
				groups = addIDs(groups, *f.GroupID)
			}
			if !slices.ContainsFunc(items, func(it schema.RenewalItem) bool {
				return it.FactID == f.ID && it.BaselineExpiresAt.Sub(*f.ExpiresAt).Abs() <= time.Minute
			}) {
				items = append(items, schema.RenewalItem{FactID: f.ID, BaselineExpiresAt: *f.ExpiresAt})
				added++
			}
		}
		if added == 0 {
			_ = tx.Rollback()
			return 0, nil
		}
		slices.SortFunc(items, func(a, b schema.RenewalItem) int {
			if c := a.BaselineExpiresAt.Compare(b.BaselineExpiresAt); c != 0 {
				return c
			}
			return cmp.Compare(a.FactID.String(), b.FactID.String())
		})
		evidence, _ := mergeEvidence(curEv, nil, &schema.QuestionEvidence{At: now, Source: "renewal", Note: fmt.Sprintf("到期提醒合入 %d 条授权", added)})
		if cur == nil {
			var q *ent.Question
			q, err = tx.Question.Create().
				SetKind(authKind).SetSubjectKind("renewal").SetSubject(batchSubject).
				SetGroupIds(addIDs(nil, groups...)).SetIncidentIds([]uuid.UUID{}).SetFindingIds([]uuid.UUID{}).
				SetEvidence(evidence).SetRenewalItems(items).SetAskedCount(added).
				SetCreatedBy("system").SetCreatedAt(now).SetUpdatedAt(now).Save(ctx)
			if err == nil {
				err = audit.Checked(ctx, tx.AuditLog.Create(), "system", "server", "question_created", q.ID.String(),
					fmt.Sprintf("%s %s renewal %s 来源=renewal 条数=%d", Ref(q.ID), authKind, batchSubject, added))
			}
		} else {
			err = tx.Question.UpdateOne(cur).SetGroupIds(addIDs(cur.GroupIds, groups...)).
				SetEvidence(evidence).SetRenewalItems(items).AddAskedCount(added).SetUpdatedAt(now).Exec(ctx)
		}
		if err != nil {
			_ = tx.Rollback()
			if ent.IsConstraintError(err) && attempt == 0 {
				continue
			}
			return 0, err
		}
		return added, tx.Commit()
	}
	return 0, nil
}

// AnswerRenewalBatch 作答批量续期问题：支持全部续期、全部不续或逐条挑着答。
// 每条事实独立短事务写回 expires_at 与独立审计，单条校验失败或数据库错误只影响该条，前面已成功条目完整返回
func AnswerRenewalBatch(ctx context.Context, db *ent.Client, id uuid.UUID, in AnswerInput, actor, remote string, now time.Time) (*RenewalOutcome, error) {
	q, err := db.Question.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	switch {
	case q.SubjectKind != "renewal":
		return nil, ErrInvalid{errors.New("仅批量续期问题支持逐条续期作答")}
	case q.Status != "open":
		return nil, ErrAnswered
	case in.Scope != "":
		return nil, ErrInvalid{errors.New("续期问题不能扩大或更改授权范围")}
	}
	decisions := in.Items
	if len(decisions) == 0 {
		if in.Choice != "grant" && in.Choice != "deny" {
			return nil, ErrInvalid{errors.New("请选择要处理的条目，或指定全部续期（grant）/ 全部不续（deny）")}
		}
		for _, it := range q.RenewalItems {
			if it.Decision == "" {
				decisions = append(decisions, RenewalDecision{FactID: it.FactID, Choice: in.Choice, ExpiresInDays: in.ExpiresInDays})
			}
		}
		if len(decisions) == 0 {
			return nil, ErrInvalid{errors.New("没有待处理的续期条目")}
		}
	}

	out := &RenewalOutcome{QuestionStatus: "open", Results: make([]RenewalItemResult, 0, len(decisions))}
	seen := make(map[uuid.UUID]bool, len(decisions))
	for _, dec := range decisions {
		var res RenewalItemResult
		switch {
		case dec.FactID == uuid.Nil:
			res = RenewalItemResult{Choice: dec.Choice, Status: "failed", Error: "缺少事实编号"}
		case seen[dec.FactID]:
			res = RenewalItemResult{FactID: dec.FactID, FactRef: facts.Ref("F", dec.FactID), Choice: dec.Choice, Status: "failed", Error: "重复提交了同一条事实"}
		default:
			seen[dec.FactID] = true
			res = applyOneRenewalDecision(ctx, db, id, dec, in.ExpiresInDays, actor, remote, now)
		}
		if res.Status == "failed" {
			out.Failed++
		} else {
			out.Succeeded++
		}
		out.Results = append(out.Results, res)
	}

	status, remaining, _, err := settleRenewalBatch(ctx, db, id, actor, remote, now)
	if err != nil {
		if out.Succeeded > 0 {
			out.Warning = "部分条目已写入，但批次结案检查失败：" + err.Error()
			return out, nil
		}
		return nil, err
	}
	out.QuestionStatus, out.Remaining = status, remaining
	return out, nil
}

func applyOneRenewalDecision(ctx context.Context, db *ent.Client, questionID uuid.UUID, dec RenewalDecision, defaultDays int, actor, remote string, now time.Time) RenewalItemResult {
	ref := facts.Ref("F", dec.FactID)
	fail := func(msg string) RenewalItemResult {
		return RenewalItemResult{FactID: dec.FactID, FactRef: ref, Choice: dec.Choice, Status: "failed", Error: msg}
	}
	if dec.Choice != "grant" && dec.Choice != "deny" {
		return fail("续期选择只能是续期（grant）或不续期（deny）")
	}
	tx, err := db.Tx(ctx)
	if err != nil {
		return fail(err.Error())
	}
	defer tx.Rollback()

	q, err := tx.Question.Query().Where(question.IDEQ(questionID)).Where(func(s *sql.Selector) { s.ForUpdate() }).Only(ctx)
	if err != nil {
		return fail(err.Error())
	}
	idx := slices.IndexFunc(q.RenewalItems, func(it schema.RenewalItem) bool { return it.FactID == dec.FactID })
	switch {
	case q.Status != "open":
		return fail("该批量续期问题已结案")
	case idx < 0:
		return fail("该事实不属于本续期批次")
	case q.RenewalItems[idx].Decision != "":
		return fail("该条事实已处理，不能重复作答")
	}
	f, err := tx.Fact.Query().Where(fact.IDEQ(dec.FactID)).Where(func(s *sql.Selector) { s.ForUpdate() }).Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return fail("要续期的事实不存在")
		}
		return fail(err.Error())
	}

	items := slices.Clone(q.RenewalItems)
	decidedAt := now
	items[idx].Decision, items[idx].DecidedBy, items[idx].DecidedAt = dec.Choice, actor, &decidedAt

	var newExp *time.Time
	status, auditAction, auditDetail := "declined", "fact_renewal_declined", fmt.Sprintf("%s 不续期，按原到期时间失效（总控问题 %s）", ref, Ref(q.ID))
	if dec.Choice == "grant" {
		switch {
		case f.RetiredAt != nil:
			return fail("事实已停用，不能续期")
		case f.Effect != effectGrant:
			return fail("该事实不是正向授权结论，不能续期")
		}
		days := dec.ExpiresInDays
		if days == 0 {
			days = defaultDays
		}
		exp, err := expiry(days, now)
		if err != nil {
			return fail(err.Error())
		}
		if f.ExpiresAt != nil && f.ExpiresAt.After(now) {
			exp = f.ExpiresAt.Add(exp.Sub(now))
		}
		if err := tx.Fact.UpdateOne(f).SetExpiresAt(exp).Exec(ctx); err != nil {
			return fail(err.Error())
		}
		newExp, items[idx].NewExpiresAt = &exp, &exp
		status, auditAction, auditDetail = "renewed", "fact_renewed", fmt.Sprintf("%s 续期至 %s（总控问题 %s）", ref, exp.Format(time.RFC3339), Ref(q.ID))
	}
	if err := tx.Question.UpdateOneID(q.ID).SetRenewalItems(items).SetUpdatedAt(now).Exec(ctx); err != nil {
		return fail(err.Error())
	}
	if err := audit.Checked(ctx, tx.AuditLog.Create(), actor, remote, auditAction, f.ID.String(), auditDetail); err != nil {
		return fail(err.Error())
	}
	if err := tx.Commit(); err != nil {
		return fail(err.Error())
	}
	return RenewalItemResult{FactID: f.ID, FactRef: ref, Choice: dec.Choice, Status: status, ExpiresAt: newExp}
}

// settleRenewalBatch 检查批次剩余待定项（过期/停用/外部已续标 skipped）；无剩余则结为 answered 或 voided_expired
func settleRenewalBatch(ctx context.Context, db *ent.Client, id uuid.UUID, actor, remote string, now time.Time) (status string, remaining int, closed bool, err error) {
	tx, err := db.Tx(ctx)
	if err != nil {
		return "", 0, false, err
	}
	defer tx.Rollback()

	q, err := tx.Question.Query().Where(question.IDEQ(id)).Where(func(s *sql.Selector) { s.ForUpdate() }).Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return "", 0, false, nil
		}
		return "", 0, false, err
	}
	if q.Status != "open" {
		_, pending, _, _, _ := RenewalBatchCounts(q.RenewalItems)
		return q.Status, pending, false, nil
	}

	items := slices.Clone(q.RenewalItems)
	var pendingIDs []uuid.UUID
	for _, it := range items {
		if it.Decision == "" {
			pendingIDs = append(pendingIDs, it.FactID)
		}
	}
	changed, extRenewed := false, false
	if len(pendingIDs) > 0 {
		fs, err := tx.Fact.Query().Where(fact.IDIn(pendingIDs...)).All(ctx)
		if err != nil {
			return "", 0, false, err
		}
		byID := make(map[uuid.UUID]*ent.Fact, len(fs))
		for _, f := range fs {
			byID[f.ID] = f
		}
		decidedAt := now
		for i := range items {
			if items[i].Decision != "" {
				continue
			}
			f := byID[items[i].FactID]
			expiredOrDead := f == nil || f.RetiredAt != nil || f.ExpiresAt == nil || !f.ExpiresAt.After(now) || f.Effect != effectGrant
			if expiredOrDead || f.ExpiresAt.After(now.Add(RenewBefore)) {
				items[i].Decision, items[i].DecidedBy, items[i].DecidedAt = "skipped", "system", &decidedAt
				changed = true
				extRenewed = extRenewed || !expiredOrDead
			}
		}
	}

	total, pending, renewed, declined, skipped := RenewalBatchCounts(items)
	if pending > 0 {
		if changed {
			if err := tx.Question.UpdateOneID(q.ID).SetRenewalItems(items).SetUpdatedAt(now).Exec(ctx); err != nil {
				return "", 0, false, err
			}
			return "open", pending, false, tx.Commit()
		}
		return "open", pending, false, nil
	}

	nextStatus, choice, answeredBy, auditAction := "answered", "partial", actor, "question_answered"
	var summary, detail string
	if renewed == 0 && declined == 0 && !extRenewed {
		nextStatus, choice, answeredBy, auditAction = "voided", "voided_expired", "system", "question_voided"
		summary = fmt.Sprintf("批次内 %d 条授权均已到期失效或停用，未自动续期", total)
		detail = fmt.Sprintf("%s %s renewal %s 已作废：%s", Ref(q.ID), q.Kind, q.Subject, summary)
	} else {
		switch {
		case renewed > 0 && declined == 0:
			choice = "grant"
		case declined > 0 && renewed == 0:
			choice = "deny"
		case renewed == 0 && declined == 0:
			choice = "auto_lookup"
		}
		if answeredBy == "system" {
			auditAction = "controller_answered"
			for _, it := range items {
				if it.DecidedBy != "" && it.DecidedBy != "system" {
					answeredBy = it.DecidedBy
				}
			}
		}
		summary = fmt.Sprintf("共 %d 条：续期 %d 条，不续 %d 条", total, renewed, declined)
		if skipped > 0 {
			summary += fmt.Sprintf("，跳过 %d 条", skipped)
		}
		detail = fmt.Sprintf("%s %s renewal %s choice=%s %s", Ref(q.ID), q.Kind, q.Subject, choice, summary)
	}
	if err := tx.Question.UpdateOneID(q.ID).SetRenewalItems(items).SetStatus(nextStatus).
		SetAnsweredBy(answeredBy).SetAnsweredAt(now).
		SetAnswer(&schema.QuestionAnswer{Choice: choice, Content: summary}).Exec(ctx); err != nil {
		return "", 0, false, err
	}
	if err := audit.Checked(ctx, tx.AuditLog.Create(), actor, remote, auditAction, q.ID.String(), detail); err != nil {
		return "", 0, false, err
	}
	return nextStatus, 0, true, tx.Commit()
}
