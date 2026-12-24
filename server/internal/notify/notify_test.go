package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"openxdr/server/ent"
)

func incidentAt(created time.Time, status string, verdictJSON string) *ent.Incident {
	inc := &ent.Incident{CreatedAt: created, Status: status}
	if verdictJSON != "" {
		inc.AiVerdict = json.RawMessage(verdictJSON)
	}
	return inc
}

// retriage 已研判 incident 之后又并入了证据：urgent 为升级类，failures 为重研判连续失败次数
func retriage(verdictJSON string, urgent bool, failures int) *ent.Incident {
	inc := incidentAt(time.Now(), "triaged", verdictJSON)
	triaged, later := time.Now().Add(-10*time.Minute), time.Now()
	inc.TriagedAt, inc.EvidenceAt, inc.TriageFailures = &triaged, &later, failures
	if urgent {
		inc.UrgentAt = &later
	}
	return inc
}

func TestInstant(t *testing.T) {
	for _, tc := range []struct {
		name     string
		v        verdict
		severity int16
		core     bool
		err      error
		want     bool
	}{
		{"恶意", verdict{Verdict: "malicious"}, 1, false, nil, true},
		{"良性", verdict{Verdict: "benign"}, 5, true, nil, false},
		{"中危核心", verdict{Verdict: "suspicious"}, 3, true, nil, false},
		{"高危普通", verdict{Verdict: "suspicious"}, 4, false, nil, false},
		{"高危核心", verdict{Verdict: "suspicious"}, 4, true, nil, true},
		{"核心查询失败", verdict{Verdict: "suspicious"}, 4, false, context.DeadlineExceeded, true},
		{"严重", verdict{Verdict: "suspicious"}, 5, false, nil, true},
		{"恶意降级", verdict{Verdict: "suspicious", DowngradedFrom: "malicious"}, 2, false, nil, true},
		{"良性降级", verdict{Verdict: "suspicious", DowngradedFrom: "benign"}, 4, false, nil, false},
		{"隔离", verdict{Verdict: "suspicious", ResponseTier: "isolate"}, 2, false, nil, true},
		{"遏制", verdict{Verdict: "benign", ResponseTier: "contain"}, 2, false, nil, true},
		{"仅建议", verdict{Verdict: "suspicious", ActionCodes: []string{"review_response"}}, 3, false, nil, false},
		{"中危无结论", verdict{}, 3, false, nil, false},
		{"高危无结论", verdict{}, 4, false, nil, true},
	} {
		if got := instant(tc.v, tc.severity, tc.core, tc.err); got != tc.want {
			t.Errorf("%s: 即时=%v", tc.name, got)
		}
	}
}

func TestDecide(t *testing.T) {
	n := &Notifier{start: time.Now().Add(-time.Hour), WaitTriage: func() bool { return true }}
	fresh := time.Now()

	cases := []struct {
		name string
		inc  *ent.Incident
		sev  int16
		send bool
		why  string
	}{
		{"历史事件跳过", incidentAt(n.start.Add(-time.Minute), "open", ""), 3, false, "历史事件不补发"},
		{"已关闭跳过", incidentAt(fresh, "closed", ""), 3, false, "已人工处理"},
		{"误报跳过", incidentAt(fresh, "false_positive", ""), 3, false, "已人工处理"},
		{"未研判等待", incidentAt(fresh, "open", ""), 3, false, "wait"},
		{"升级重开等重新研判", incidentAt(fresh, "open", `{"verdict":"benign"}`), 4, false, "wait"},
		{"普通可疑进日报", incidentAt(fresh, "triaged", `{"verdict":"suspicious"}`), 3, false, ""},
		// 普通新证据冷却中：旧结论仍可用，照它决定，不卡在冷却上
		{"冷却中恶意照推", retriage(`{"verdict":"malicious"}`, false, 0), 3, true, ""},
		{"冷却中良性照旧静默", retriage(`{"verdict":"benign"}`, false, 0), 3, false, ""},
		// 升级类：旧结论不作数，等新结论；研判一直失败就不等了，也不拿旧良性静默
		{"升级等新结论", retriage(`{"verdict":"benign"}`, true, 0), 3, false, "wait"},
		{"升级研判屡败照推", retriage(`{"verdict":"benign"}`, true, giveUpAfter), 4, true, ""},
		{"首次研判屡败照推", func() *ent.Incident { i := incidentAt(fresh, "open", ""); i.TriageFailures = giveUpAfter; return i }(), 4, true, ""},
		// 推理慢不计失败次数：等结论最多 maxTriageWait，到点照推
		{"推理慢等满照推", incidentAt(fresh.Add(-maxTriageWait-time.Minute), "open", ""), 4, true, ""},
	}
	for _, c := range cases {
		send, why := n.decide(t.Context(), c.inc, c.sev)
		if send != c.send || why != c.why {
			t.Errorf("%s: want (%v,%q) got (%v,%q)", c.name, c.send, c.why, send, why)
		}
	}
}

func TestDecideNoAI(t *testing.T) {
	n := &Notifier{start: time.Now().Add(-time.Hour), WaitTriage: func() bool { return false }}
	if send, _ := n.decide(t.Context(), incidentAt(time.Now(), "open", ""), 1); send {
		t.Fatal("AI 未启用时低危事件应进日报")
	}
	if send, _ := n.decide(t.Context(), retriage(`{"verdict":"benign"}`, true, 0), 4); !send {
		t.Fatal("AI 未启用时升级的事件不能拿旧的良性结论静默")
	}
}

func TestText(t *testing.T) {
	got := text(Message{
		Title: "可疑进程链", Verdict: "malicious", Confidence: 85,
		Summary:     "存在攻击链\n第二段详细取证依据与证据限制说明",
		ActionCodes: []string{"review_response", "hunt_related"},
		QueryTools:  []string{"process_lineage", "query_events", "query_events"},
		AlertCount:  12, Severity: 4,
		Link: "http://x/?incident=abc", RuleAuthors: []string{"Florian Roth (Nextron Systems)"},
	})
	for _, want := range []string{
		"🚨【OpenXDR】可疑进程链",
		"🤖 AI 判定: 🔴 恶意（置信度 85%）",
		"🔥 最高级别: 高危（告警 12 条）",
		"📌 AI 摘要（模型判断）: 存在攻击链",
		"🔍 AI 自治取证: 已自主完成 3 轮排查\n",
		"⚡ 建议动作: 🛑 审核隔离/阻断响应 / 🎯 按指标横向排查",
		"🏷️ 规则作者: Florian Roth (Nextron Systems)",
		"🔗 处置直达: http://x/?incident=abc",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("正文缺少 %q：\n%s", want, got)
		}
	}
	if strings.Contains(got, "第二段详细取证依据") {
		t.Errorf("IM 通知不应展开次段取证长文：\n%s", got)
	}
}

func TestTextDowngraded(t *testing.T) {
	got := text(Message{
		Title: "计划任务持久化", Verdict: "suspicious", Confidence: 55, Severity: 4, AlertCount: 1,
		DowngradedFrom: "benign", DowngradeReason: `没有变更记录支撑\n其余依据见台账`,
		Summary: `运维例行操作，判良性。\n\n取证：C:\new\nginx.exe`,
	})
	want := "⚠️【OpenXDR】计划任务持久化\n" +
		"🤖 AI 判定: 🟡 可疑（置信度 55%）｜🔥 最高级别: 高危（告警 1 条）\n" +
		"⚖️ 原判良性，复核未通过，现按可疑处理。原因: 没有变更记录支撑\n" +
		"📌 原判摘要（未通过复核，仅供参考）: 运维例行操作，判良性。\n"
	if got != want {
		t.Errorf("降级正文不符：\n%s", got)
	}
}

func TestTextBenignSeverity(t *testing.T) {
	for sev, high := range map[int16]bool{2: false, 3: false, 4: true, 5: true} {
		if got := text(Message{Verdict: "benign", Severity: sev}); strings.Contains(got, "级别高") != high || !strings.Contains(got, "需人工复核") {
			t.Errorf("级别 %d：\n%s", sev, got)
		}
	}
}

func TestConciseHeadlineLiteralNewline(t *testing.T) {
	for in, want := range map[string]string{
		`判可疑。\n取证见下`:             "判可疑。",
		`判可疑。\r\n\r\n1. 取证`:      "判可疑。",
		`执行 C:\tools\new\nc.exe`: `执行 C:\tools\new\nc.exe`,
	} {
		if got := conciseHeadline(in, 110); got != want {
			t.Errorf("%q：得到 %q，应为 %q", in, got, want)
		}
	}
}

// DRL 1.1 要求保留作者：每个人都在、只写一次、不换行；自研规则不署名
func TestFormatAuthors(t *testing.T) {
	got := formatAuthors([]string{"OpenXDR", "Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems)", "Nasreddine Bencherchali (Nextron Systems),\n Cedric Maurugeon"})
	if got != "Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems), Cedric Maurugeon" {
		t.Errorf("作者不符：%q", got)
	}
}

func TestPayloadFormats(t *testing.T) {
	m := Message{Title: "t", AlertCount: 1}
	cases := []struct {
		format string
		want   string
	}{
		{"dingtalk", `"msgtype":"text"`},
		{"feishu", `"msg_type":"text"`},
		{"wecom", `"msgtype":"text"`},
		{"generic", `"alertCount":1`},
		{"unknown", `"alertCount":1`},
	}
	for _, c := range cases {
		b := payload(c.format, m, text(m))
		if !json.Valid(b) {
			t.Errorf("%s: 不是合法 JSON", c.format)
		}
		if !strings.Contains(string(b), c.want) {
			t.Errorf("%s: 缺少 %s：%s", c.format, c.want, b)
		}
	}
}

func TestWebhookSendText(t *testing.T) {
	var got []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte(`{"errcode":0}`))
	}))
	defer srv.Close()

	h := &Webhook{}
	target := Target{URL: srv.URL, Format: "dingtalk", LinkBase: "http://x"}
	if err := h.SendTo(context.Background(), target, "每日巡检", "3 台主机正常", "/r/1"); err != nil {
		t.Fatal(err)
	}
	var v struct {
		Text struct{ Content string } `json:"text"`
	}
	if err := json.Unmarshal(got, &v); err != nil {
		t.Fatal(err)
	}
	if v.Text.Content != "📋【OpenXDR】每日巡检\n3 台主机正常\n🔗 查看详情: http://x/r/1" {
		t.Errorf("正文不符：%q", v.Text.Content)
	}

	// 未配置 URL：静默不发，也不报错
	if err := h.SendTo(context.Background(), Target{}, "x", "", ""); err != nil {
		t.Errorf("未配置时不应报错：%v", err)
	}
}

// HTTP 200 不等于机器人接受，坏回执必须阻止上层标记已投递。
func TestWebhookReceipt(t *testing.T) {
	for _, tc := range []struct {
		name, format, body string
		status             int
		wantError          bool
	}{
		{"钉钉成功", "dingtalk", `{"errcode":0,"errmsg":"ok"}`, 200, false},
		{"企微拒绝", "wecom", `{"errcode":93000,"errmsg":"secret"}`, 200, true},
		{"企微成功", "wecom", `{"errcode":0}`, 200, false},
		{"飞书成功", "feishu", `{"code":0,"data":{}}`, 200, false},
		{"飞书拒绝", "feishu", `{"code":9499}`, 200, true},
		{"飞书旧版", "feishu", `{"StatusCode":0}`, 200, false},
		{"飞书冲突", "feishu", `{"code":0,"StatusCode":1}`, 200, true},
		{"缺状态", "dingtalk", `{}`, 200, true},
		{"空状态", "dingtalk", `{"errcode":null}`, 200, true},
		{"类型错误", "dingtalk", `{"errcode":"0"}`, 200, true},
		{"坏JSON", "dingtalk", `<html>secret</html>`, 200, true},
		{"尾部垃圾", "feishu", `{"code":0}secret`, 200, true},
		{"空回执", "wecom", ``, 204, true},
		{"超限", "wecom", strings.Repeat(" ", 65537), 200, true},
		{"通用空回执", "generic", ``, 204, false},
		{"通用自定义正文", "generic", `{"errcode":1}`, 200, false},
		{"HTTP失败", "dingtalk", `{"errcode":0}`, 503, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			err := (&Webhook{}).SendTo(context.Background(), Target{URL: srv.URL, Format: tc.format}, "测试", "", "")
			if (err != nil) != tc.wantError {
				t.Fatalf("err=%v, wantError=%v", err, tc.wantError)
			}
			if err != nil && strings.Contains(err.Error(), "secret") {
				t.Fatal("回执正文泄漏")
			}
		})
	}
}

func TestDailySectionLimit(t *testing.T) {
	var b strings.Builder
	dailySection(&b, "新增待复核", []string{"规则 @ 主机", "规则 @ 主机", "二", "三", "四", "五", "六", "七"}, nil, 1)
	if strings.Count(b.String(), "· ") != 5 || !strings.Contains(b.String(), "规则 @ 主机 ×2") || !strings.HasSuffix(b.String(), "另有 3 条") {
		t.Fatal(b.String())
	}
}

func TestDailyLongRuleKeepsHostAndDetail(t *testing.T) {
	var b strings.Builder
	host := "app-01.example.test"
	title := strings.Repeat("长规则", 20) + " @ " + host
	detail := "：证据不足，待管理员核实"
	dailySection(&b, "新增待复核", []string{title}, map[string]string{title: detail}, 0)
	if !strings.HasSuffix(b.String(), "… @ "+host+detail) {
		t.Fatal(b.String())
	}
}
