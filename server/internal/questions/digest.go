package questions

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"entgo.io/ent/dialect/sql"
	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/asset"
	"openxdr/server/ent/fact"
	"openxdr/server/ent/finding"
	"openxdr/server/ent/incident"
	"openxdr/server/ent/question"
	"openxdr/server/ent/schema"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/facts"
)

// StaleQuestionAge 关联待办与事件均已解决后，未答问题自动作废的静默等待时间
const StaleQuestionAge = 24 * time.Hour

// Digest 待答问题总数与按主题的一行摘要，给每日群消息用。
// 群里不止管理员一人：只放类型、格式受限的对象与影响面，钥匙注释、命令行、提问原文这类攻击者可控的内容一概不放；
// 域名与主机名去掉点号的链接化，防止被渲染成可点的链接
func Digest(ctx context.Context, db *ent.Client, limit int) (int, []string, error) {
	rows, err := db.Question.Query().Where(question.StatusEQ("open")).Order(ent.Asc(question.FieldCreatedAt)).All(ctx)
	if err != nil || len(rows) == 0 {
		return 0, nil, err
	}
	var assets []uuid.UUID
	for _, q := range rows {
		if id, ok := SubjectAsset(q.SubjectKind, q.Subject); ok {
			assets = append(assets, id)
		}
	}
	names := map[uuid.UUID]string{}
	if len(assets) > 0 {
		hosts, err := db.Asset.Query().Where(asset.IDIn(assets...)).Select(asset.FieldID, asset.FieldHostname).All(ctx)
		if err != nil {
			return 0, nil, err
		}
		for _, h := range hosts {
			names[h.ID] = h.Hostname
		}
	}
	var renewalQuestions, renewalFacts int
	var entries []string
	for _, q := range rows {
		if q.SubjectKind == "renewal" || q.SubjectKind == "fact" {
			renewalQuestions++
			renewalFacts += RenewalPendingCount(q)
			continue
		}
		entries = append(entries, fmt.Sprintf("%s %s｜%s %s｜%d 个事件、%d 条待办", Ref(q.ID), KindNames[q.Kind], SubjectNames[q.SubjectKind],
			Label(q.SubjectKind, q.Subject, names), len(q.IncidentIds), len(q.FindingIds)))
	}
	if renewalQuestions > 0 {
		entries = append(entries, RenewalSummaryLine(renewalQuestions, renewalFacts))
	}
	lines := make([]string, 0, min(len(entries), limit)+1)
	for i, line := range entries {
		if i == limit {
			lines = append(lines, fmt.Sprintf("…另有 %d 项", len(entries)-limit))
			break
		}
		lines = append(lines, line)
	}
	return len(rows), lines, nil
}

var renewalTargetNames = map[string]string{
	"key": "钥匙", "ip": "地址", "domain": "域名", "asset": "主机", "change": "变更", "other": "其他",
}

// RenewalBatchLabel 批量续期问题的受限短标签（不含攻击者可控原文，无点号链接化）
func RenewalBatchLabel(kind, subject string) string {
	_, dateKey, targetKind, ok := ParseRenewalBatchSubject(subject)
	if !ok {
		return subject
	}
	name := KindNames[kind]
	if name == "" {
		name = "授权"
	}
	return fmt.Sprintf("%s 到期的%s%s", dateKey, renewalTargetNames[targetKind], name)
}

// RenewalSummaryLine 把续期问题合并为群消息/摘要里的一行（不含攻击者可控文本）
func RenewalSummaryLine(batchQuestions, factCount int) string {
	if batchQuestions <= 1 {
		return fmt.Sprintf("授权续期｜%d 条授权即将到期", factCount)
	}
	return fmt.Sprintf("授权续期｜%d 批共 %d 条授权即将到期", batchQuestions, factCount)
}

// RenewalPendingCount 单条或批量续期问题当前待处理的授权条数
func RenewalPendingCount(q *ent.Question) int {
	if q.SubjectKind != "renewal" {
		return 1
	}
	if total, pending, _, _, _ := RenewalBatchCounts(q.RenewalItems); pending > 0 {
		return pending
	} else {
		return total
	}
}

// Label 主题对象的短标签：指纹截短、域名去链接化、主机名只留安全字符
func Label(kind, subject string, hostnames map[uuid.UUID]string) string {
	switch kind {
	case "key":
		if len(subject) > 19 {
			return subject[:19] + "…"
		}
		return subject
	case "domain":
		return defang(subject)
	case "asset", "change":
		id, ok := SubjectAsset(kind, subject)
		if !ok {
			return "?"
		}
		label := facts.Ref("A", id)
		if h := safeHost(hostnames[id]); h != "" {
			label = defang(h)
		}
		// 变更标识字符集受限，仍去掉点号免得被渲染成链接
		if key := changeKey(subject); kind == "change" && key != "" {
			label += " · " + defang(key)
		}
		return label
	case "rule":
		return facts.Ref("R", uuid.MustParse(subject))
	case "fact":
		return facts.Ref("F", uuid.MustParse(subject))
	case "renewal":
		return RenewalBatchLabel("authorization", subject)
	}
	return subject
}

func defang(s string) string { return strings.ReplaceAll(s, ".", "[.]") }

func safeHost(h string) string {
	var b strings.Builder
	for _, r := range h {
		if r < 128 && (r == '-' || r == '_' || r == '.' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			b.WriteRune(r)
		}
		if b.Len() >= 63 {
			break
		}
	}
	return b.String()
}

// RenewalSweep 仅对结构化标记为正向授权（effect=grant）的到期事实在到期前 RenewBefore 提问续期，
// 按「组 × 到期日 × 类型 × 对象类型」合成批量续期问题（subject_kind=renewal）；否定与说明性结论不再提问，单项变更的授权到期直接归档也不提问。
// 每次先幂等回填存量事实的 effect、作废存量未答的单条续期问题，再把新进窗口的正向授权合入对应批次；同一到期周期只问一次
func RenewalSweep(ctx context.Context, db *ent.Client, now time.Time) (int, error) {
	if _, err := backfillFactEffects(ctx, db); err != nil {
		return 0, err
	}
	if _, err := voidLegacyRenewals(ctx, db, now); err != nil {
		return 0, err
	}

	// 预加载近期的批量续期与已答旧单条续期记录，用于 O(1) 判断同一到期周期是否已问过
	lookback := now.Add(-2*RenewBefore - 24*time.Hour)
	existingBatches, err := db.Question.Query().
		Where(
			question.SubjectKindEQ("renewal"),
			question.StatusIn("open", "answered"),
			question.UpdatedAtGTE(lookback),
		).
		All(ctx)
	if err != nil {
		return 0, err
	}
	askedBaselines := make(map[uuid.UUID][]time.Time)
	for _, bq := range existingBatches {
		for _, it := range bq.RenewalItems {
			askedBaselines[it.FactID] = append(askedBaselines[it.FactID], it.BaselineExpiresAt)
		}
	}
	legacyAnswered, err := db.Question.Query().
		Where(
			question.SubjectKindEQ("fact"),
			question.StatusEQ("answered"),
			question.CreatedAtGTE(lookback),
		).
		All(ctx)
	if err != nil {
		return 0, err
	}
	legacyDeniedAt := make(map[uuid.UUID][]time.Time)
	for _, lq := range legacyAnswered {
		if lq.Answer == nil || lq.Answer.Choice != "deny" {
			continue
		}
		if fid, pErr := uuid.Parse(lq.Subject); pErr == nil {
			legacyDeniedAt[fid] = append(legacyDeniedAt[fid], lq.CreatedAt)
		}
	}

	type bucketKey struct {
		kind    string
		subject string
	}
	buckets := make(map[bucketKey][]*ent.Fact)
	var bucketOrder []bucketKey

	var cursor uuid.UUID
	for {
		rows, err := db.Fact.Query().
			Where(
				facts.Live(now),
				fact.EffectEQ(effectGrant),
				fact.ExpiresAtLTE(now.Add(RenewBefore)),
				fact.Or(fact.SubjectHasPrefix("authorization:"), fact.SubjectHasPrefix("permission:")),
				fact.IDGT(cursor),
			).
			Order(ent.Asc(fact.FieldID)).
			Limit(renewalPage).
			All(ctx)
		if err != nil {
			return 0, err
		}
		for _, f := range rows {
			cursor = f.ID
			authKind, batchSubject, ok := renewalBucket(f)
			if !ok || singleChange(f) {
				continue
			}
			if slices.ContainsFunc(askedBaselines[f.ID], func(base time.Time) bool {
				return base.Sub(*f.ExpiresAt).Abs() <= time.Minute
			}) {
				continue
			}
			cycleStart := f.ExpiresAt.Add(-RenewBefore - time.Hour)
			if slices.ContainsFunc(legacyDeniedAt[f.ID], func(at time.Time) bool {
				return !at.Before(cycleStart)
			}) {
				continue
			}
			bk := bucketKey{kind: authKind, subject: batchSubject}
			if _, exists := buckets[bk]; !exists {
				bucketOrder = append(bucketOrder, bk)
			}
			buckets[bk] = append(buckets[bk], f)
		}
		if len(rows) < renewalPage {
			break
		}
	}

	addedTotal := 0
	for _, bk := range bucketOrder {
		added, err := upsertRenewalBatch(ctx, db, bk.kind, bk.subject, buckets[bk], now)
		if err != nil {
			return addedTotal, err
		}
		addedTotal += added
	}
	return addedTotal, nil
}

// VoidSweep 把关联待办与事件全部已解决/已关闭、且悬置超过 StaleQuestionAge 的待答问题自动作废并留审计（不写事实）
func VoidSweep(ctx context.Context, db *ent.Client, now time.Time) (int, error) {
	cutoff := now.Add(-StaleQuestionAge)
	rows, err := db.Question.Query().
		Where(question.StatusEQ("open"), question.CreatedAtLTE(cutoff)).
		Order(ent.Asc(question.FieldCreatedAt)).Limit(200).All(ctx)
	if err != nil || len(rows) == 0 {
		return 0, err
	}
	voided := 0
	for _, q := range rows {
		if len(q.FindingIds) == 0 && len(q.IncidentIds) == 0 {
			continue
		}
		ok, err := voidIfAllResolved(ctx, db, q.ID, cutoff, now)
		if err != nil {
			return voided, err
		}
		if ok {
			voided++
		}
	}
	return voided, nil
}

func voidIfAllResolved(ctx context.Context, db *ent.Client, id uuid.UUID, cutoff, now time.Time) (bool, error) {
	tx, err := db.Tx(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	q, err := tx.Question.Query().Where(question.IDEQ(id)).Where(func(s *sql.Selector) { s.ForUpdate() }).Only(ctx)
	if ent.IsNotFound(err) {
		return false, nil
	}
	if err != nil || q.Status != "open" || q.CreatedAt.After(cutoff) {
		return false, err
	}
	if len(q.FindingIds) == 0 && len(q.IncidentIds) == 0 {
		return false, nil
	}

	totalLinked := 0
	if len(q.FindingIds) > 0 {
		fTotal, err := tx.Finding.Query().Where(finding.IDIn(q.FindingIds...)).Count(ctx)
		if err != nil {
			return false, err
		}
		totalLinked += fTotal
		hasOpen, err := tx.Finding.Query().Where(finding.IDIn(q.FindingIds...), finding.StatusEQ("open")).Exist(ctx)
		if err != nil || hasOpen {
			return false, err
		}
	}
	if len(q.IncidentIds) > 0 {
		iTotal, err := tx.Incident.Query().Where(incident.IDIn(q.IncidentIds...)).Count(ctx)
		if err != nil {
			return false, err
		}
		totalLinked += iTotal
		hasOpen, err := tx.Incident.Query().Where(incident.IDIn(q.IncidentIds...), incident.StatusIn("open", "triaged")).Exist(ctx)
		if err != nil || hasOpen {
			return false, err
		}
	}
	if totalLinked == 0 {
		return false, nil
	}

	n, err := tx.Question.Update().Where(question.IDEQ(q.ID), question.StatusEQ("open")).
		SetStatus("voided").
		SetAnsweredBy("system").
		SetAnsweredAt(now).
		SetAnswer(&schema.QuestionAnswer{Choice: "voided_resolved", Content: "关联待办均已解决"}).
		Save(ctx)
	if err != nil || n == 0 {
		return false, err
	}
	detail := fmt.Sprintf("%s %s %s %s 已作废：关联待办均已解决（关联事件=%d 关联待办=%d）",
		Ref(q.ID), q.Kind, q.SubjectKind, q.Subject, len(q.IncidentIds), len(q.FindingIds))
	if err := audit.Checked(ctx, tx.AuditLog.Create(), "system", "server", "question_voided", q.ID.String(), detail); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// BackfillSweep 对存量待答问题执行两项收敛：
//  1. 确定性查找已能直接作答的（如平台自身组件、新登记的同主题事实、已续期的事实），自动结为 answered 并唤醒阻塞待办（退役资产交由 assetretire 统一作废）；
//  2. 尚未能作答但已有背景事实的（如授权问题对应的钥匙归属事实），补挂进问题证据，免去管理员再去翻事实表。
func BackfillSweep(ctx context.Context, db *ent.Client, now time.Time) (answered int, enriched int, err error) {
	rows, err := db.Question.Query().Where(question.StatusEQ("open")).Order(ent.Asc(question.FieldCreatedAt)).Limit(200).All(ctx)
	if err != nil || len(rows) == 0 {
		return 0, 0, err
	}
	for _, q := range rows {
		if q.SubjectKind == "renewal" {
			_, _, closed, err := settleRenewalBatch(ctx, db, q.ID, "system", "server", now)
			if err != nil {
				return answered, enriched, err
			}
			if closed {
				answered++
			}
			continue
		}
		req := Request{Kind: q.Kind, SubjectKind: q.SubjectKind, Subject: q.Subject, Groups: q.GroupIds}
		res, err := Lookup(ctx, db, req, now)
		if err != nil {
			return answered, enriched, err
		}
		if res.Answered {
			// 只靠退役资产命中的问题交由 assetretire 标为 voided_retired，保持退役口径一致
			if len(res.Facts) == 0 && len(res.Records) > 0 && !slices.ContainsFunc(res.Records, func(r Record) bool { return r.Kind != "asset_retired" }) {
				continue
			}
			ok, err := autoAnswerOpen(ctx, db, q.ID, res, now)
			if err != nil {
				return answered, enriched, err
			}
			if ok {
				answered++
			}
			continue
		}
		pinned := contextEvidences(res.Context, now)
		if len(pinned) == 0 {
			continue
		}
		if _, changed := mergeEvidence(q.Evidence, pinned, nil); !changed {
			continue
		}
		ok, err := attachPinnedEvidence(ctx, db, q.ID, pinned, now)
		if err != nil {
			return answered, enriched, err
		}
		if ok {
			enriched++
		}
	}
	return answered, enriched, nil
}

func autoAnswerOpen(ctx context.Context, db *ent.Client, id uuid.UUID, res *Result, now time.Time) (bool, error) {
	tx, err := db.Tx(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	q, err := tx.Question.Query().Where(question.IDEQ(id)).Where(func(s *sql.Selector) { s.ForUpdate() }).Only(ctx)
	if ent.IsNotFound(err) {
		return false, nil
	}
	if err != nil || q.Status != "open" {
		return false, err
	}
	var parts, refs []string
	for _, f := range res.Facts {
		r := facts.Ref("F", f.ID)
		refs = append(refs, r)
		parts = append(parts, r+" "+f.Content)
	}
	for _, rec := range res.Records {
		refs = append(refs, rec.Ref)
		parts = append(parts, rec.Detail)
	}
	summary := strings.Join(parts, "；")
	if summary == "" {
		summary = "已满足确定性条件"
	}
	u := tx.Question.Update().Where(question.IDEQ(q.ID), question.StatusEQ("open")).
		SetStatus("answered").
		SetAnsweredBy("system").
		SetAnsweredAt(now).
		SetAnswer(&schema.QuestionAnswer{Choice: "auto_lookup", Content: summary})
	if len(res.Facts) > 0 {
		u.SetFactID(res.Facts[0].ID)
	}
	n, err := u.Save(ctx)
	if err != nil || n == 0 {
		return false, err
	}
	requeued, err := requeue(ctx, tx, q, now)
	if err != nil {
		return false, err
	}
	detail := fmt.Sprintf("%s %s %s %s refs=%s 重新排队待办=%d",
		Ref(q.ID), q.Kind, q.SubjectKind, q.Subject, strings.Join(refs, ","), requeued)
	if err := audit.Checked(ctx, tx.AuditLog.Create(), "system", "server", "controller_answered", q.ID.String(), detail); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	if len(res.Facts) > 0 {
		_ = facts.Cite(ctx, db, &facts.Brief{Facts: res.Facts}, now)
	}
	return true, nil
}

func attachPinnedEvidence(ctx context.Context, db *ent.Client, id uuid.UUID, pinned []schema.QuestionEvidence, now time.Time) (bool, error) {
	tx, err := db.Tx(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	q, err := tx.Question.Query().Where(question.IDEQ(id)).Where(func(s *sql.Selector) { s.ForUpdate() }).Only(ctx)
	if ent.IsNotFound(err) {
		return false, nil
	}
	if err != nil || q.Status != "open" {
		return false, err
	}
	merged, changed := mergeEvidence(q.Evidence, pinned, nil)
	if !changed {
		return false, nil
	}
	if err := tx.Question.UpdateOneID(q.ID).SetEvidence(merged).SetUpdatedAt(now).Exec(ctx); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// Run 单活循环：定期执行过时问题自动作废、存量待答问题确定性收敛/背景补挂、将到期授权续期提醒
func Run(ctx context.Context, db *ent.Client) {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	// 变更授权曾被按资产跨问题复用：上线这一版时把错误自动作答的置回待答
	if n, err := ReopenCrossChangeAnswers(ctx, db, time.Now()); err != nil && ctx.Err() == nil {
		slog.Error("变更问题跨问题自动作答回滚失败", "err", err)
	} else if n > 0 {
		slog.Warn("变更问题跨问题自动作答已置回待答", "count", n)
	}
	for {
		now := time.Now()
		if n, err := RenewalSweep(ctx, db, now); err != nil && ctx.Err() == nil {
			slog.Error("授权到期续期提问失败", "err", err)
		} else if n > 0 {
			slog.Info("已提出或收敛授权续期问题", "count", n)
		}
		if n, err := VoidSweep(ctx, db, now); err != nil && ctx.Err() == nil {
			slog.Error("过时问题自动作废失败", "err", err)
		} else if n > 0 {
			slog.Info("过时总控问题已自动作废", "count", n)
		}
		if ans, enr, err := BackfillSweep(ctx, db, now); err != nil && ctx.Err() == nil {
			slog.Error("待答问题确定性收敛失败", "err", err)
		} else if ans+enr > 0 {
			slog.Info("待答问题确定性收敛完成", "answered", ans, "enriched", enr)
		}
		if n, err := BlockedSweep(ctx, db, now); err != nil && ctx.Err() == nil {
			slog.Error("受阻待办提问失败", "err", err)
		} else if n > 0 {
			slog.Info("受阻待办已提问总控", "count", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
