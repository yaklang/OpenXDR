//go:build integration

package questions

import (
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"

	"openxdr/server/ent/auditlog"
	"openxdr/server/ent/fact"
	"openxdr/server/ent/question"
	"openxdr/server/internal/facts"
	"openxdr/server/internal/testdb"
)

// 1. 否定与说明性结论到期不问续期；同批到期、同组同主题的正向授权合成一个问题；不同组/主题分批且幂等
func TestRenewalSkipsDenyAndBatchesSameExpiryTopic(t *testing.T) {
	ctx, db := testdb.New(t)
	g1 := db.Group.Create().SetName("ops").SaveX(ctx)
	g2 := db.Group.Create().SetName("sec").SaveX(ctx)
	now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)

	denyQ, err := Ask(ctx, db, Request{Kind: "authorization", SubjectKind: "key", Subject: royal, Groups: []uuid.UUID{g1.ID}, Source: "closure_review"}, now)
	if err != nil || denyQ.Question == nil {
		t.Fatal(err)
	}
	denyOut, err := answer(t, ctx, db, denyQ.Question.ID, AnswerInput{Choice: "deny", Content: "无效指纹，不对应任何真实钥匙", ExpiresInDays: 30})
	if err != nil || denyOut.Fact.Effect != effectDeny {
		t.Fatalf("deny 应写回结构化 effect=deny：%v %+v", err, denyOut)
	}
	db.Fact.UpdateOneID(denyOut.Fact.ID).SetExpiresAt(now.Add(48 * time.Hour)).ExecX(ctx)

	// 手工录入带前缀的说明性事实：effect=""，不该问
	db.Fact.Create().SetKind("decision").SetSubject("authorization:domain:manual.example.com").SetGroupID(g1.ID).
		SetContent("手工录入的说明").SetSource("human").SetCreatedBy("admin").SetExpiresAt(now.Add(48 * time.Hour)).SaveX(ctx)

	// 同组（g1）、同天到期（+48h）、同主题（domain）的 3 条正向授权 → 合为 1 个批量续期问题
	for i, host := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		q, err := Ask(ctx, db, Request{Kind: "authorization", SubjectKind: "domain", Subject: host, Groups: []uuid.UUID{g1.ID}, Source: "closure_review"}, now)
		if err != nil || q.Question == nil {
			t.Fatal(err)
		}
		out, err := answer(t, ctx, db, q.Question.ID, AnswerInput{Choice: "grant", Content: "红队测试", ExpiresInDays: 30})
		if err != nil || out.Fact.Effect != effectGrant {
			t.Fatalf("grant 应写回 effect=grant：%v %+v", err, out)
		}
		db.Fact.UpdateOneID(out.Fact.ID).SetExpiresAt(now.Add(48*time.Hour + time.Duration(i*5)*time.Minute)).ExecX(ctx)
	}

	// 同组同天不同主题（ip）与另一组（g2）各自成批
	ipQ, _ := Ask(ctx, db, Request{Kind: "authorization", SubjectKind: "ip", Subject: "203.0.113.10", Groups: []uuid.UUID{g1.ID}, Source: "closure_review"}, now)
	ipOut, err := answer(t, ctx, db, ipQ.Question.ID, AnswerInput{Choice: "grant", Content: "扫描出口", ExpiresInDays: 30})
	if err != nil {
		t.Fatal(err)
	}
	db.Fact.UpdateOneID(ipOut.Fact.ID).SetExpiresAt(now.Add(48 * time.Hour)).ExecX(ctx)

	g2Q, _ := Ask(ctx, db, Request{Kind: "authorization", SubjectKind: "domain", Subject: "d.example.com", Groups: []uuid.UUID{g2.ID}, Source: "closure_review"}, now)
	g2Out, err := answer(t, ctx, db, g2Q.Question.ID, AnswerInput{Choice: "grant", Content: "另一组测试", ExpiresInDays: 30})
	if err != nil {
		t.Fatal(err)
	}
	db.Fact.UpdateOneID(g2Out.Fact.ID).SetExpiresAt(now.Add(48 * time.Hour)).ExecX(ctx)

	added, err := RenewalSweep(ctx, db, now)
	if err != nil || added != 5 {
		t.Fatalf("应入队 5 条正向授权：added=%d err=%v", added, err)
	}
	openRenewals := db.Question.Query().Where(question.StatusEQ("open"), question.SubjectKindIn("fact", "renewal")).AllX(ctx)
	if len(openRenewals) != 3 {
		t.Fatalf("应合成 3 个批次问题，实际 %d 个", len(openRenewals))
	}
	if again, err := RenewalSweep(ctx, db, now.Add(5*time.Minute)); err != nil || again != 0 {
		t.Fatalf("重复扫描应幂等返回 0：again=%d err=%v", again, err)
	}
}

// 2. 存量数据结构化回填：只看原问题的 answer.choice，不靠猜文字
func TestRenewalBackfillEffectsUsesStructuredChoiceNotText(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("legacy").SaveX(ctx)
	now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)

	qGrant, _ := Ask(ctx, db, Request{Kind: "authorization", SubjectKind: "domain", Subject: "ok.example.com", Groups: []uuid.UUID{g.ID}}, now)
	outGrant, err := answer(t, ctx, db, qGrant.Question.ID, AnswerInput{Choice: "grant", Content: "白名单", ExpiresInDays: 30})
	if err != nil {
		t.Fatal(err)
	}
	qDeny, _ := Ask(ctx, db, Request{Kind: "authorization", SubjectKind: "domain", Subject: "no.example.com", Groups: []uuid.UUID{g.ID}}, now)
	outDeny, err := answer(t, ctx, db, qDeny.Question.ID, AnswerInput{Choice: "deny", Content: "假阳性", ExpiresInDays: 30})
	if err != nil {
		t.Fatal(err)
	}
	db.Fact.UpdateOneID(outGrant.Fact.ID).SetEffect("").SetContent("不授权：故意干扰文字").SetExpiresAt(now.Add(24 * time.Hour)).ExecX(ctx)
	db.Fact.UpdateOneID(outDeny.Fact.ID).SetEffect("").SetContent("授权：故意干扰文字").SetExpiresAt(now.Add(24 * time.Hour)).ExecX(ctx)

	orphan := db.Fact.Create().SetKind("decision").SetSubject("authorization:domain:orphan.example.com").SetGroupID(g.ID).
		SetContent("授权：无问题来源").SetSource("human").SetCreatedBy("admin").SetExpiresAt(now.Add(24 * time.Hour)).SaveX(ctx)

	if n, err := backfillFactEffects(ctx, db); err != nil || n != 2 {
		t.Fatalf("应精确回填 2 条有结构化来源的事实：n=%d err=%v", n, err)
	}
	if db.Fact.GetX(ctx, outGrant.Fact.ID).Effect != effectGrant || db.Fact.GetX(ctx, outDeny.Fact.ID).Effect != effectDeny || db.Fact.GetX(ctx, orphan.ID).Effect != "" {
		t.Fatal("回填应严格按结构化 choice，不猜文字")
	}
	if added, err := RenewalSweep(ctx, db, now); err != nil || added != 1 {
		t.Fatalf("只应为 effect=grant 的 1 条开续期批次：added=%d err=%v", added, err)
	}
}

// 3. 挑着答 + 答错一条不连累别的 + 各自写回与审计 + 不扩大范围 + 没答按期失效
func TestRenewalBatchPartialAnswerAndErrorIsolation(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("ops").SaveX(ctx)
	now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)

	hosts := []string{"f1.example.com", "f2.example.com", "f3.example.com", "f4.example.com"}
	fIDs := make([]uuid.UUID, 0, len(hosts))
	origExp := now.Add(48 * time.Hour)
	for _, h := range hosts {
		q, _ := Ask(ctx, db, Request{Kind: "authorization", SubjectKind: "domain", Subject: h, Groups: []uuid.UUID{g.ID}}, now)
		out, err := answer(t, ctx, db, q.Question.ID, AnswerInput{Choice: "grant", Content: "项目授权 " + h, ExpiresInDays: 30})
		if err != nil {
			t.Fatal(err)
		}
		db.Fact.UpdateOneID(out.Fact.ID).SetExpiresAt(origExp).ExecX(ctx)
		fIDs = append(fIDs, out.Fact.ID)
	}
	if added, err := RenewalSweep(ctx, db, now); err != nil || added != 4 {
		t.Fatalf("应合入 4 条：added=%d err=%v", added, err)
	}
	bq := db.Question.Query().Where(question.SubjectKindEQ("renewal"), question.StatusEQ("open")).OnlyX(ctx)

	// f3 停用，f4 传非法天数 400 → 第一轮成功 2（f1/f2），失败 2（f3/f4），f3 在收尾时因已停用自动标 skipped，剩余 f4 1 条待定
	db.Fact.UpdateOneID(fIDs[2]).SetRetiredAt(now).SetRetiredBy("admin").ExecX(ctx)

	res1, err := AnswerRenewalBatch(ctx, db, bq.ID, AnswerInput{
		Items: []RenewalDecision{
			{FactID: fIDs[0], Choice: "grant", ExpiresInDays: 14},
			{FactID: fIDs[1], Choice: "deny"},
			{FactID: fIDs[2], Choice: "grant", ExpiresInDays: 30},
			{FactID: fIDs[3], Choice: "grant", ExpiresInDays: 400},
		},
	}, "admin", "127.0.0.1", now)
	if err != nil {
		t.Fatalf("部分失败不应整体报错：%v", err)
	}
	if res1.Succeeded != 2 || res1.Failed != 2 || res1.Remaining != 1 || res1.QuestionStatus != "open" {
		t.Fatalf("应成功 2、失败 2、剩余 1（已停用的 f3 自动 skipped）且保持 open：%+v", res1)
	}
	gotF1 := db.Fact.GetX(ctx, fIDs[0])
	if gotF1.Subject != "authorization:domain:f1.example.com" || !gotF1.ExpiresAt.Equal(origExp.AddDate(0, 0, 14)) {
		t.Fatalf("f1 应精确延长 14 天且不扩大范围：%+v", gotF1)
	}
	if !db.AuditLog.Query().Where(auditlog.ActionEQ("fact_renewed"), auditlog.TargetEQ(fIDs[0].String())).ExistX(ctx) ||
		!db.AuditLog.Query().Where(auditlog.ActionEQ("fact_renewal_declined"), auditlog.TargetEQ(fIDs[1].String())).ExistX(ctx) {
		t.Fatal("每条续期与不续均应有独立审计")
	}
	if _, err := AnswerRenewalBatch(ctx, db, bq.ID, AnswerInput{Choice: "grant", Scope: "example.com"}, "admin", "127.0.0.1", now); !errors.As(err, new(ErrInvalid)) {
		t.Fatalf("续期不允许指定 scope 扩大范围：%v", err)
	}

	// 第二轮补答剩余的 f4 → 整批结案
	res2, err := AnswerRenewalBatch(ctx, db, bq.ID, AnswerInput{
		Items: []RenewalDecision{{FactID: fIDs[3], Choice: "grant", ExpiresInDays: 60}},
	}, "admin", "127.0.0.1", now)
	if err != nil || res2.Succeeded != 1 || res2.Remaining != 0 || res2.QuestionStatus != "answered" {
		t.Fatalf("补答剩余项应结案：err=%v res=%+v", err, res2)
	}
	if gotBQ := db.Question.GetX(ctx, bq.ID); gotBQ.Status != "answered" || gotBQ.Answer == nil || gotBQ.Answer.Choice != "partial" {
		t.Fatalf("混合续期与不续应记录 choice=partial：%+v", gotBQ)
	}
	if added, err := RenewalSweep(ctx, db, now.Add(time.Hour)); err != nil || added != 0 {
		t.Fatalf("同一到期周期内不应重问：added=%d err=%v", added, err)
	}
	if db.Fact.Query().Where(fact.IDEQ(fIDs[1]), facts.Live(origExp.Add(time.Second))).ExistX(ctx) {
		t.Fatal("不续期的事实到期后应自然失效")
	}
}

// 4. applyOneRenewalDecision 中途遇到真实数据库错误时，前面已成功的条目必须完整返回，不能被 500 吞掉
func TestRenewalBatchMidwayDBErrorReturnsPrecedingSuccesses(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("ops").SaveX(ctx)
	now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	origExp := now.Add(48 * time.Hour)

	mk := func(host string) uuid.UUID {
		q, _ := Ask(ctx, db, Request{Kind: "authorization", SubjectKind: "domain", Subject: host, Groups: []uuid.UUID{g.ID}}, now)
		out, err := answer(t, ctx, db, q.Question.ID, AnswerInput{Choice: "grant", Content: host, ExpiresInDays: 30})
		if err != nil {
			t.Fatal(err)
		}
		db.Fact.UpdateOneID(out.Fact.ID).SetExpiresAt(origExp).ExecX(ctx)
		return out.Fact.ID
	}
	f1, f2 := mk("ok.example.com"), mk("boom.example.com")
	if added, err := RenewalSweep(ctx, db, now); err != nil || added != 2 {
		t.Fatalf("RenewalSweep: %d %v", added, err)
	}
	bq := db.Question.Query().Where(question.SubjectKindEQ("renewal"), question.StatusEQ("open")).OnlyX(ctx)

	// 在 facts 表装一个仅对 f2 报错的触发器，模拟第 2 条写库遇到真实 DB 错误
	rawDB, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = rawDB.Exec("DROP TRIGGER IF EXISTS fail_on_f2 ON facts; DROP FUNCTION IF EXISTS fail_on_f2_fn()")
		_ = rawDB.Close()
	})
	_, err = rawDB.Exec(`
		CREATE OR REPLACE FUNCTION fail_on_f2_fn() RETURNS trigger AS $$
		BEGIN
			IF NEW.id = '` + f2.String() + `'::uuid THEN
				RAISE EXCEPTION 'simulated db write failure';
			END IF;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql;
		CREATE TRIGGER fail_on_f2 BEFORE UPDATE ON facts FOR EACH ROW EXECUTE FUNCTION fail_on_f2_fn();
	`)
	if err != nil {
		t.Fatal(err)
	}

	res, err := AnswerRenewalBatch(ctx, db, bq.ID, AnswerInput{
		Items: []RenewalDecision{
			{FactID: f1, Choice: "grant", ExpiresInDays: 20},
			{FactID: f2, Choice: "grant", ExpiresInDays: 20},
		},
	}, "admin", "127.0.0.1", now)
	if err != nil {
		t.Fatalf("中途遇 DB 错误不应直接返回整批错误掩盖已成功条目：%v", err)
	}
	if res.Succeeded != 1 || res.Failed != 1 || res.Remaining != 1 || res.QuestionStatus != "open" ||
		res.Results[0].Status != "renewed" || res.Results[1].Status != "failed" || !strings.Contains(res.Results[1].Error, "simulated db write failure") {
		t.Fatalf("返回应清晰标明第 1 条已成功、第 2 条数据库失败：%+v", res)
	}
	if !db.Fact.GetX(ctx, f1).ExpiresAt.Equal(origExp.AddDate(0, 0, 20)) {
		t.Fatal("第 1 条已成功写库不应被第 2 条失败连累")
	}
}

// 5. 没人答的批次绝不自动续期，到期后事实自然失效且批次由 BackfillSweep 作废
func TestRenewalNoAutoRenewAndExpiresNaturally(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("ops").SaveX(ctx)
	now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)

	q, _ := Ask(ctx, db, Request{Kind: "authorization", SubjectKind: "domain", Subject: "expire.example.com", Groups: []uuid.UUID{g.ID}}, now)
	out, err := answer(t, ctx, db, q.Question.ID, AnswerInput{Choice: "grant", Content: "临时测试", ExpiresInDays: 30})
	if err != nil {
		t.Fatal(err)
	}
	exp := now.Add(24 * time.Hour)
	db.Fact.UpdateOneID(out.Fact.ID).SetExpiresAt(exp).ExecX(ctx)

	if added, err := RenewalSweep(ctx, db, now); err != nil || added != 1 {
		t.Fatalf("应开出 1 条批次续期：added=%d err=%v", added, err)
	}
	bq := db.Question.Query().Where(question.SubjectKindEQ("renewal")).OnlyX(ctx)

	after := exp.Add(time.Hour)
	if db.Fact.Query().Where(fact.IDEQ(out.Fact.ID), facts.Live(after)).ExistX(ctx) {
		t.Fatal("无人作答的授权到期后必须自然失效，绝不自动续期")
	}
	if _, _, err := BackfillSweep(ctx, db, after); err != nil {
		t.Fatal(err)
	}
	if gotBQ := db.Question.GetX(ctx, bq.ID); gotBQ.Status != "voided" || gotBQ.Answer == nil || gotBQ.Answer.Choice != "voided_expired" {
		t.Fatalf("无人答且全部过期的批次应作废为 voided_expired：%+v", gotBQ)
	}
}

// 6. 作废旧单条续期后同轮入批，与并发人工回答旧单条不冲突、完全幂等
func TestRenewalSweepVoidsLegacyAndBatchesWithoutConflict(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("ops").SaveX(ctx)
	now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	exp := now.Add(48 * time.Hour)

	mkLegacy := func(host, choice string, expiresAt time.Time) (uuid.UUID, uuid.UUID) {
		q, _ := Ask(ctx, db, Request{Kind: "authorization", SubjectKind: "domain", Subject: host, Groups: []uuid.UUID{g.ID}}, now)
		out, err := answer(t, ctx, db, q.Question.ID, AnswerInput{Choice: choice, Content: "内容 " + host, ExpiresInDays: 30})
		if err != nil {
			t.Fatal(err)
		}
		// 模拟升级前存量：effect 为空 + 已开单条续期问题
		db.Fact.UpdateOneID(out.Fact.ID).SetEffect("").SetExpiresAt(expiresAt).ExecX(ctx)
		lq := db.Question.Create().SetKind("authorization").SetSubjectKind("fact").SetSubject(out.Fact.ID.String()).
			SetGroupIds([]uuid.UUID{g.ID}).SetStatus("open").SetCreatedBy("system").
			SetCreatedAt(now.Add(-time.Hour)).SetUpdatedAt(now.Add(-time.Hour)).SaveX(ctx)
		return out.Fact.ID, lq.ID
	}

	fGrant1, lq1 := mkLegacy("g1.example.com", "grant", exp)
	fGrant2, lq2 := mkLegacy("g2.example.com", "grant", exp.Add(10*time.Minute))
	_, lqDeny := mkLegacy("d1.example.com", "deny", exp)
	_, lqLive := mkLegacy("live.example.com", "grant", exp)

	// 场景 A：管理员在扫描前抢先回答了 lqLive → 延长到期后不再被作废，也不再入批
	if _, err := answer(t, ctx, db, lqLive, AnswerInput{Choice: "grant", ExpiresInDays: 15}); err != nil {
		t.Fatalf("并发抢答旧单条应成功：%v", err)
	}

	// 同轮 RenewalSweep：先回填 effect，再条件作废剩余旧单条，同轮把 fGrant1/fGrant2 合成 1 个批次（排除 deny 与已续的 lqLive）
	added, err := RenewalSweep(ctx, db, now)
	if err != nil || added != 2 {
		t.Fatalf("同轮应入批 2 条 grant：added=%d err=%v", added, err)
	}

	for _, id := range []uuid.UUID{lq1, lq2, lqDeny} {
		q := db.Question.GetX(ctx, id)
		if q.Status != "voided" || q.Answer == nil || q.Answer.Choice != "voided_superseded" {
			t.Fatalf("未答旧单条应统一作废为 voided_superseded：%+v", q)
		}
		if !db.AuditLog.Query().Where(auditlog.ActionEQ("question_voided"), auditlog.TargetEQ(id.String())).ExistX(ctx) {
			t.Fatal("作废旧单条应落 question_voided 审计")
		}
	}
	if q := db.Question.GetX(ctx, lqLive); q.Status != "answered" {
		t.Fatalf("管理员已抢答的旧单条不应被覆盖：%+v", q)
	}

	// 场景 B：管理员拿着旧页对已作废的 lq1 晚到提交 → 返回 ErrAnswered（HTTP 409）
	if _, err := answer(t, ctx, db, lq1, AnswerInput{Choice: "grant", ExpiresInDays: 30}); !errors.Is(err, ErrAnswered) {
		t.Fatalf("已作废旧单条晚到提交应返回 ErrAnswered：%v", err)
	}

	bq := db.Question.Query().Where(question.SubjectKindEQ("renewal"), question.StatusEQ("open")).OnlyX(ctx)
	if len(bq.RenewalItems) != 2 || (bq.RenewalItems[0].FactID != fGrant1 && bq.RenewalItems[1].FactID != fGrant1) ||
		(bq.RenewalItems[0].FactID != fGrant2 && bq.RenewalItems[1].FactID != fGrant2) {
		t.Fatalf("批量续期应恰好包含 fGrant1 和 fGrant2：%+v", bq.RenewalItems)
	}

	// 再跑一轮完全幂等
	if again, err := RenewalSweep(ctx, db, now.Add(time.Minute)); err != nil || again != 0 {
		t.Fatalf("重跑应幂等返回 0：again=%d err=%v", again, err)
	}
}

// 7. Digest 摘要里多个续期批次合并成一行
func TestDigestCombinesRenewalIntoSingleLine(t *testing.T) {
	ctx, db := testdb.New(t)
	g1 := db.Group.Create().SetName("g1").SaveX(ctx)
	g2 := db.Group.Create().SetName("g2").SaveX(ctx)
	now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	exp := now.Add(48 * time.Hour)

	if _, err := Ask(ctx, db, Request{Kind: "owner", SubjectKind: "ip", Subject: "198.51.100.8", Groups: []uuid.UUID{g1.ID}}, now); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		g    uuid.UUID
		sk   string
		subj string
	}{
		{g1.ID, "domain", "a.example.com"},
		{g1.ID, "domain", "b.example.com"},
		{g1.ID, "key", royal},
		{g2.ID, "domain", "c.example.com"},
		{g2.ID, "domain", "d.example.com"},
	} {
		q, _ := Ask(ctx, db, Request{Kind: "authorization", SubjectKind: tc.sk, Subject: tc.subj, Groups: []uuid.UUID{tc.g}}, now)
		out, err := answer(t, ctx, db, q.Question.ID, AnswerInput{Choice: "grant", Content: "测试 evil-note https://phish.test", ExpiresInDays: 30})
		if err != nil {
			t.Fatal(err)
		}
		db.Fact.UpdateOneID(out.Fact.ID).SetExpiresAt(exp).ExecX(ctx)
	}
	if _, err := RenewalSweep(ctx, db, now); err != nil {
		t.Fatal(err)
	}
	total, lines, err := Digest(ctx, db, 20)
	if err != nil || total != 4 || len(lines) != 2 {
		t.Fatalf("总待答 4、摘要 2 行：total=%d lines=%v err=%v", total, lines, err)
	}
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "授权续期｜3 批共 5 条授权即将到期") || strings.Contains(joined, "phish") {
		t.Fatalf("续期摘要行格式或脱敏不符：\n%s", joined)
	}
}
