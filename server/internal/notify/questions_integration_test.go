//go:build integration

package notify

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/questions"
	"openxdr/server/internal/testdb"
)

// 待答问题每天至多一条群消息：只有数量、按主题一行与控制台链接，没有证据原文与作答令牌，存量只计数
func TestQuestionDailyDigest(t *testing.T) {
	ctx, client := testdb.New(t)
	var got []string
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, string(b))
		_, _ = w.Write([]byte(`{"code":0,"msg":"success"}`))
	}))
	t.Cleanup(hook.Close)
	n := &Notifier{DB: client, Settings: &Settings{DB: client, SQL: alertDB(t), Default: Target{URL: hook.URL, Format: "feishu", LinkBase: "http://console"}}, Client: hook.Client()}
	now := time.Date(2026, 1, 1, 9, 0, 0, 0, time.UTC)
	if err := n.dailyDigest(ctx, now); err != nil || len(got) != 1 {
		t.Fatal("没问题也发日报", err, got)
	}
	got = nil
	now = now.AddDate(0, 0, 1)
	g := client.Group.Create().SetName("g").SaveX(ctx)
	for _, d := range []string{"a.example.com", "b.example.com", "example.org"} {
		if _, err := questions.Ask(ctx, client, questions.Request{Kind: "authorization", SubjectKind: "domain", Subject: d, Groups: []uuid.UUID{g.ID},
			Note: "command=/bin/sh -c 'curl evil'"}, now); err != nil {
			t.Fatal(err)
		}
	}
	if err := n.dailyDigest(ctx, now); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !strings.Contains(got[0], "今天需要你动手") || !strings.Contains(got[0], "新增待答 3") || !strings.Contains(got[0], "example[.]com") ||
		!strings.Contains(got[0], "http://console/control?tab=questions") || strings.Contains(got[0], "curl") || strings.Contains(got[0], "token") {
		t.Fatalf("应推一条只含主题与数量的汇总：%v", got)
	}
	if err := (&Notifier{DB: client, Settings: n.Settings, Client: hook.Client()}).dailyDigest(ctx, now.Add(time.Hour)); err != nil || len(got) != 1 {
		t.Fatal("推送时刻存库，重启后一天内也不重复推", err, len(got))
	}
	if err := n.dailyDigest(ctx, now.AddDate(0, 0, 1)); err != nil || len(got) != 2 || !strings.Contains(got[1], "今天不用动手") || !strings.Contains(got[1], "待答 3 个") || strings.Contains(got[1], "example[.]") {
		t.Fatal("次日待答存量只计数", err, len(got))
	}
}

// 多个续期批次在每日群消息里合计成一行，保持每天至多一条与脱敏规则
func TestDailyDigestCombinesRenewalQuestionsIntoOneLine(t *testing.T) {
	ctx, client := testdb.New(t)
	var got []string
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, string(b))
		_, _ = w.Write([]byte(`{"code":0,"msg":"success"}`))
	}))
	t.Cleanup(hook.Close)
	n := &Notifier{DB: client, Settings: &Settings{DB: client, SQL: alertDB(t), Default: Target{URL: hook.URL, Format: "feishu", LinkBase: "http://console"}}, Client: hook.Client()}
	day1 := time.Date(2027, 1, 1, 9, 0, 0, 0, time.UTC)
	if err := n.dailyDigest(ctx, day1); err != nil || len(got) != 1 {
		t.Fatal("首次基线日报失败", err, got)
	}
	got = nil

	day2 := day1.AddDate(0, 0, 1)
	g1 := client.Group.Create().SetName("g1").SaveX(ctx)
	g2 := client.Group.Create().SetName("g2").SaveX(ctx)
	exp := day2.Add(48 * time.Hour)

	// 1 个普通待答问题
	if _, err := questions.Ask(ctx, client, questions.Request{Kind: "owner", SubjectKind: "ip", Subject: "198.51.100.7", Groups: []uuid.UUID{g1.ID}}, day2); err != nil {
		t.Fatal(err)
	}
	// 3 个续期批次（共 5 条正向授权，外加 1 条 deny 应被过滤）
	mkAns := func(gid uuid.UUID, sk, subj, choice string) {
		res, err := questions.Ask(ctx, client, questions.Request{Kind: "authorization", SubjectKind: sk, Subject: subj, Groups: []uuid.UUID{gid}}, day2)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := client.Tx(ctx)
		if err != nil {
			t.Fatal(err)
		}
		out, err := questions.Answer(ctx, tx, res.Question.ID, questions.AnswerInput{Choice: choice, Content: "curl http://attacker.test", ExpiresInDays: 30}, "admin", "127.0.0.1", day2)
		if err != nil {
			_ = tx.Rollback()
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		client.Fact.UpdateOneID(out.Fact.ID).SetExpiresAt(exp).ExecX(ctx)
	}
	mkAns(g1.ID, "domain", "a.example.com", "grant")
	mkAns(g1.ID, "domain", "b.example.com", "grant")
	mkAns(g1.ID, "ip", "203.0.113.21", "grant")
	mkAns(g2.ID, "domain", "c.example.com", "grant")
	mkAns(g2.ID, "domain", "d.example.com", "grant")
	mkAns(g1.ID, "ip", "203.0.113.22", "deny")

	if _, err := questions.RenewalSweep(ctx, client, day2); err != nil {
		t.Fatal(err)
	}

	if err := n.dailyDigest(ctx, day2); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("每天至多一条群消息：%d", len(got))
	}
	body := got[0]
	if !strings.Contains(body, "授权续期｜3 批共 5 条授权即将到期") {
		t.Fatalf("续期问题应合计成一行：\n%s", body)
	}
	if !strings.Contains(body, "198.51.100.7") || strings.Contains(body, "attacker") {
		t.Fatalf("普通问题应正常展示且不泄露攻击者可控原文：\n%s", body)
	}
	// 当天内不重复推送
	if err := n.dailyDigest(ctx, day2.Add(2*time.Hour)); err != nil || len(got) != 1 {
		t.Fatalf("当天内不应重复推：%v %d", err, len(got))
	}
}
