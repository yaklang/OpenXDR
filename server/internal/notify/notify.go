// Package notify 告警通知：把研判后的 incident 推到 webhook。
// "一万条进三个出"——那三个出来了得有人知道，不能指望有人一直盯着屏幕。
//
// 投递语义：
//   - 研判可用或等到上限后分档，紧急事件即时推送，其余需人工看的进日报
//   - 推送目标启用前的历史事件不补发，防止首次启用时轰炸群
//   - 发送失败不落投递标记，下个周期自动重试
package notify

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"entgo.io/ent/dialect/sql"
	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/alert"
	"openxdr/server/ent/asset"
	"openxdr/server/ent/incident"
	"openxdr/server/ent/predicate"
	"openxdr/server/internal/containment"
	"openxdr/server/internal/review"
)

type Notifier struct {
	DB       *ent.Client
	Settings *Settings
	Interval time.Duration
	// AI 研判启用时返回 true：等 verdict 出来再推。模型可在控制台随时改，每次判断时取
	WaitTriage func() bool
	AIAlerts   *AIAlerts
	DisplayTZ  *time.Location
	Client     *http.Client
	// Rules 查规则作者：社区规则（DRL 1.1）要求基于命中的消息保留作者
	Rules interface {
		AuthorOf(id string) string
	}
	// MaxTriageWait 等研判结论最多这么久，每次取当前值；nil 或非正数按 maxTriageWait
	MaxTriageWait func() time.Duration

	// 推送目标启用的时刻（Settings.since 的缓存，每次接手任务重新读）；未配置目标时为零值
	start time.Time
	// 本轮平台模型断服时不等研判，助手单独断服不影响事件通知。
	platformDown bool
	// 上次打"通知未送达"日志的时刻
	warned time.Time
}

// failBudget 一轮里花在失败推送上的总时间上限，用完就结束本轮。按时间而不是次数：webhook 卡住时每条要等到超时，
// 一轮几百条会堵上一个多小时；个别消息被立刻拒收很快，不该挡住后面的
var failBudget = 30 * time.Second

func (n *Notifier) Run(ctx context.Context) {
	if n.Client == nil {
		n.Client = &http.Client{
			Timeout:       10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	// 别的节点执行期间可能停用又启用过，不能沿用上次接手时的缓存
	n.start = time.Time{}
	if n.Settings.SQL != nil {
		go n.runDaily(ctx)
	}
	ticker := time.NewTicker(n.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := n.sweep(ctx); err != nil {
				slog.Error("通知批次失败", "err", err)
			}
			if err := n.sweepFindings(ctx); err != nil {
				slog.Error("运维紧急风险通知失败", "err", err)
			}
			n.watch(ctx)
		}
	}
}

// verdict 提取通知需要的核心结论、AI 自治取证工具与建议代码
type verdict struct {
	Verdict      string   `json:"verdict"`
	Confidence   int      `json:"confidence"`
	Summary      string   `json:"summary"`
	ResponseTier string   `json:"response_tier"`
	ActionCodes  []string `json:"action_codes"`
	// 结论未通过复核被降级时的原判与原因，见 triage 的 downgradeHighImpactVerdict
	DowngradedFrom  string `json:"downgraded_from"`
	DowngradeReason string `json:"downgrade_reason"`
	QueryEvidence   []struct {
		Tool string `json:"tool"`
	} `json:"query_evidence"`
}

func (n *Notifier) sweep(ctx context.Context) error {
	target, err := n.Settings.Current(ctx)
	if err != nil {
		return err
	}
	if target.URL == "" {
		n.start = time.Time{}
		return n.Settings.clearEnabled(ctx)
	}
	if n.start.IsZero() {
		if n.start, err = n.Settings.since(ctx); err != nil {
			return err
		}
	}
	const (
		pageSize = 50
		maxPages = 10
	)
	n.platformDown = n.AIAlerts != nil && n.AIAlerts.platformDown(ctx)
	var cursorTime time.Time
	var cursorID uuid.UUID
	var failed time.Duration
	for page := 0; page < maxPages; page++ {
		q := n.DB.Incident.Query().
			Where(incident.NotifiedAtIsNil(), incident.Not(review.DecoyOnly()))
		if !cursorTime.IsZero() {
			q = q.Where(incident.Or(
				incident.CreatedAtGT(cursorTime),
				incident.And(incident.CreatedAtEQ(cursorTime), incident.IDGT(cursorID)),
			))
		}
		incidents, err := q.
			Order(ent.Asc(incident.FieldCreatedAt), ent.Asc(incident.FieldID)).
			Limit(pageSize).
			All(ctx)
		if err != nil {
			return err
		}
		if len(incidents) == 0 {
			break
		}
		last := incidents[len(incidents)-1]
		cursorTime, cursorID = last.CreatedAt, last.ID

		for _, inc := range incidents {
			msg, err := n.message(ctx, inc, target.LinkBase)
			if err != nil {
				return err
			}
			send, why := n.decide(ctx, inc, msg.Severity)
			if why == "wait" {
				continue // 等研判，先不落标记
			}
			immediate := send && msg.Severity >= target.MinSeverity
			if immediate {
				began := time.Now()
				if err := n.post(ctx, target, msg); err != nil {
					slog.Error("webhook 推送失败，下周期重试", "incident", inc.ID, "err", err)
					if failed += time.Since(began); failed >= failBudget {
						return nil
					}
					continue
				}
			}
			// 日报只查已落标的事件。两档共用一次条件更新，改判后留到下一轮重新分档。
			marked, err := n.markNotified(ctx, inc)
			if err != nil {
				return err
			}
			if marked && immediate {
				slog.Info("incident 已推送", "id", inc.ID)
			}
		}
		if len(incidents) < pageSize {
			break
		}
	}
	return nil
}

// decide 是否推送。返回 (false, "wait") 表示暂缓，(false, 其他) 表示静默跳过。
func (n *Notifier) decide(ctx context.Context, inc *ent.Incident, severity int16) (bool, string) {
	if inc.CreatedAt.Before(n.start) {
		return false, "历史事件不补发"
	}
	// 分析师已经处理过的不用再喊人
	if inc.Status == "closed" || inc.Status == "authorized" || inc.Status == "false_positive" {
		return false, "已人工处理"
	}
	if !usable(inc) && !n.platformDown && n.WaitTriage != nil && n.WaitTriage() &&
		inc.TriageFailures < giveUpAfter && time.Since(waitingSince(inc)) < n.triageWait() {
		return false, "wait"
	}
	return n.isInstant(ctx, inc, severity), ""
}

// 只有 4 级可疑的档位取决于资产等级。任一关联资产为核心即按核心处理。
func (n *Notifier) isInstant(ctx context.Context, inc *ent.Incident, severity int16) bool {
	var v verdict
	if usable(inc) {
		_ = json.Unmarshal(inc.AiVerdict, &v)
	}
	var core bool
	var err error
	if severity == review.Severity && v.Verdict == "suspicious" {
		core, err = n.hasCore(ctx, inc.ID)
		if err != nil {
			slog.Warn("查询资产等级失败，按核心处理", "incident", inc.ID, "err", err)
		}
	}
	return instant(v, severity, core, err)
}

func (n *Notifier) hasCore(ctx context.Context, id uuid.UUID) (bool, error) {
	hosts, err := n.DB.Asset.Query().Where(asset.HasAlertsWith(alert.IncidentIDEQ(id))).All(ctx)
	if err != nil {
		return false, err
	}
	for _, host := range hosts {
		tier, _, err := containment.EffectiveTier(ctx, n.DB, host)
		if err != nil || tier == containment.TierCore {
			return tier == containment.TierCore, err
		}
	}
	return false, nil
}

// instant 判定是否即时推送。无可用结论时传零值，不看旧研判。
func instant(v verdict, severity int16, core bool, coreErr error) bool {
	if v.DowngradedFrom == "malicious" || v.ResponseTier == "contain" || v.ResponseTier == "isolate" {
		return true
	}
	switch v.Verdict {
	case "malicious":
		return true
	case "benign":
		return false
	case "suspicious":
		return severity >= 5 || severity >= review.Severity && (core || coreErr != nil)
	default:
		return severity >= review.Severity
	}
}

// giveUpAfter 研判连续失败这么多次后通知不再等结论
const giveUpAfter = 3

// maxTriageWait 等研判结论的默认上限。推理慢不计失败次数（见 triage.retryLater），没有这道上限，
// 推理一直慢时通知会一直压着
const maxTriageWait = 30 * time.Minute

func (n *Notifier) triageWait() time.Duration {
	if n.MaxTriageWait != nil {
		if d := n.MaxTriageWait(); d > 0 {
			return d
		}
	}
	return maxTriageWait
}

// waitingSince 从什么时候开始等结论：升级类证据从升级时刻算，其余从事件创建算
func waitingSince(inc *ent.Incident) time.Time {
	if inc.UrgentAt != nil && review.IsUrgent(inc) {
		return *inc.UrgentAt
	}
	return inc.CreatedAt
}

// usable incident 当前的 AI 结论能否代表它的全部证据
func usable(inc *ent.Incident) bool {
	return len(inc.AiVerdict) > 0 && inc.Status != "open" && !review.IsUrgent(inc)
}

// rankFields 决定通知档位的结论字段，与 triage.verdictRank 看的是同一组
var rankFields = []string{"verdict", "downgraded_from", "response_tier"}

// sameVerdict 结论的通知档位还是读到时的那样。推送期间改判的不落标记，否则新结论会被当成已通知；下一轮按新结论重新决定。
// 只改了摘要、置信度的不算改判，否则同一结论会重推
func sameVerdict(inc *ent.Incident) predicate.Incident {
	return func(s *sql.Selector) {
		var old any
		if len(inc.AiVerdict) > 0 {
			old = string(inc.AiVerdict)
		}
		for _, field := range rankFields {
			s.Where(sql.P(func(b *sql.Builder) {
				b.Ident(s.C(incident.FieldAiVerdict)).WriteString("->>'" + field + "' IS NOT DISTINCT FROM ").
					Arg(old).WriteString("::jsonb->>'" + field + "'")
			}))
		}
	}
}

// markNotified 落通知标记；读到之后已改判的不落，返回 false
func (n *Notifier) markNotified(ctx context.Context, inc *ent.Incident) (bool, error) {
	changed, err := n.DB.Incident.Update().Where(incident.IDEQ(inc.ID), sameVerdict(inc)).SetNotifiedAt(time.Now()).Save(ctx)
	return changed > 0, err
}

// Message 通知内容，也是 generic 格式的推送体。
type Message struct {
	IncidentID  string    `json:"incidentId"`
	CreatedAt   time.Time `json:"createdAt"`
	Title       string    `json:"title"`
	Verdict     string    `json:"verdict,omitempty"`
	Confidence  int       `json:"confidence,omitempty"`
	Summary     string    `json:"summary,omitempty"`
	ActionCodes []string  `json:"actionCodes,omitempty"`
	QueryTools  []string  `json:"queryTools,omitempty"`
	// 结论未通过复核被降级时的原判与原因
	DowngradedFrom  string `json:"downgradedFrom,omitempty"`
	DowngradeReason string `json:"downgradeReason,omitempty"`
	AlertCount      int    `json:"alertCount"`
	Severity        int16  `json:"maxSeverity"`
	Link            string `json:"link,omitempty"`
	// RuleAuthors 命中规则的作者（去重）
	RuleAuthors []string `json:"ruleAuthors,omitempty"`
}

func (n *Notifier) message(ctx context.Context, inc *ent.Incident, linkBase string) (Message, error) {
	alerts, err := n.DB.Alert.Query().
		Where(alert.IncidentIDEQ(inc.ID)).
		All(ctx)
	if err != nil {
		return Message{}, err
	}
	m := Message{IncidentID: inc.ID.String(), CreatedAt: inc.CreatedAt, AlertCount: len(alerts)}
	for _, a := range alerts {
		if a.Severity > m.Severity {
			m.Severity = a.Severity
		}
		if n.Rules != nil {
			if author := n.Rules.AuthorOf(a.RuleID); author != "" && !slices.Contains(m.RuleAuthors, author) {
				m.RuleAuthors = append(m.RuleAuthors, author)
			}
		}
	}
	if inc.Title != nil {
		m.Title = *inc.Title
	}
	externalOnly := len(alerts) > 0 && !slices.ContainsFunc(alerts, func(a *ent.Alert) bool { return a.IntegrationID == nil })
	if usable(inc) {
		var v verdict
		_ = json.Unmarshal(inc.AiVerdict, &v)
		m.Verdict, m.Confidence, m.Summary = v.Verdict, v.Confidence, v.Summary
		m.ActionCodes = v.ActionCodes
		m.DowngradedFrom, m.DowngradeReason = v.DowngradedFrom, v.DowngradeReason
		for _, q := range v.QueryEvidence {
			if q.Tool != "" {
				m.QueryTools = append(m.QueryTools, q.Tool)
			}
		}
	} else if n.platformDown {
		m.Summary = "AI 平台模型不可用，未等研判结论先推送"
	} else if inc.TriageFailures > 0 {
		m.Summary = fmt.Sprintf("AI 研判连续失败 %d 次，未等结论先推送", inc.TriageFailures)
	} else if wait := n.triageWait(); time.Since(waitingSince(inc)) >= wait && externalOnly {
		m.Summary = "只含第三方连接器或 AV 集成告警，自动研判受每小时名额限制，未等结论先推送"
	} else if time.Since(waitingSince(inc)) >= wait {
		m.Summary = fmt.Sprintf("AI 研判 %d 分钟内还没出结论（推理较慢），未等结论先推送", int(wait.Minutes()))
	}
	if linkBase != "" {
		m.Link = linkBase + "/?incident=" + m.IncidentID
	}
	return m, nil
}

var severityText = []string{"-", "信息", "低危", "中危", "高危", "严重"}

var severityEmoji = []string{"⚪", "ℹ️", "🟢", "⚠️", "🔥", "🚨"}

var verdictText = map[string]string{
	"malicious":  "🔴 恶意",
	"suspicious": "🟡 可疑",
	"benign":     "🟢 良性，需人工复核",
}

// verdictName 不带图标的定性名称
var verdictName = map[string]string{"malicious": "恶意", "suspicious": "可疑", "benign": "良性"}

var verdictHeaderEmoji = map[string]string{
	"malicious":  "🚨",
	"suspicious": "⚠️",
	"benign":     "🛡️",
}

var actionShortLabel = map[string]string{
	"verify_source":            "🔍 核实来源与授权",
	"collect_original_records": "📥 补取原始记录",
	"trace_process":            "🧬 追查进程血缘",
	"inspect_history":          "📜 核对告警历史",
	"inspect_baseline":         "📊 核对 UEBA 基线",
	"monitor":                  "👁️ 持续监测",
	"preserve_evidence":        "🔒 保留现场证据",
	"review_closure":           "✅ 复核后良性结案",
	"review_response":          "🛑 审核隔离/阻断响应",
	"hunt_related":             "🎯 按指标横向排查",
}

// literalNewline 模型写成两个字符的换行。后面跟小写字母的多半是路径（C:\new），不动
var literalNewline = regexp.MustCompile(`(?:(?:\\r)?\\n)+([^a-z]|$)`)

// conciseHeadline 从研判摘要中提炼首屏一句话核心结论（≤110 字），剥离长篇过程流水账与尾部免责套话。
func conciseHeadline(summary string, maxRunes int) string {
	s := strings.TrimSpace(literalNewline.ReplaceAllString(summary, "\n$1"))
	if s == "" {
		return ""
	}
	if idx := strings.IndexByte(s, '\n'); idx >= 0 {
		first := strings.TrimSpace(s[:idx])
		if first != "" {
			s = first
		}
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	// 兼容单段长摘要：剔除尾部证据边界套话，优先取含定性判断的分句
	for _, marker := range []string{"证据限制：", "限制说明：", "注意：", "本次证据未提供"} {
		if idx := strings.Index(s, marker); idx > 0 {
			s = strings.TrimSpace(s[:idx])
		}
	}
	r = []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "…"
}

// formatAuthors 规则作者压成一行：DRL 1.1 要求基于命中的消息保留作者，不能删；多条规则重复的人只写一次，自研规则不署名
func formatAuthors(authors []string) string {
	var out []string
	for _, a := range authors {
		for name := range strings.SplitSeq(strings.Join(strings.Fields(a), " "), ", ") {
			if name != "" && name != "OpenXDR" && !slices.Contains(out, name) {
				out = append(out, name)
			}
		}
	}
	return strings.Join(out, ", ")
}

func formatActionCodes(codes []string) string {
	if len(codes) == 0 {
		return ""
	}
	var out []string
	for _, c := range codes {
		if label := actionShortLabel[c]; label != "" {
			out = append(out, label)
		} else {
			out = append(out, c)
		}
		if len(out) >= 3 {
			break
		}
	}
	return strings.Join(out, " / ")
}

// text 各家 IM 共用的精简电报体正文。
func text(m Message) string {
	var b bytes.Buffer
	headIcon := verdictHeaderEmoji[m.Verdict]
	if headIcon == "" {
		headIcon = "🔔"
	}
	fmt.Fprintf(&b, "%s【OpenXDR】%s\n", headIcon, m.Title)
	sev := fmt.Sprint(m.Severity)
	sevIcon := "⚪"
	if int(m.Severity) < len(severityText) && m.Severity > 0 {
		sev = severityText[m.Severity]
		sevIcon = severityEmoji[m.Severity]
	}
	if m.Verdict != "" {
		label := verdictText[m.Verdict]
		if label == "" {
			label = m.Verdict
		}
		if m.Verdict == "benign" && m.Severity >= review.Severity {
			label = "🟢 良性，但级别高需人工复核"
		}
		fmt.Fprintf(&b, "🤖 AI 判定: %s（置信度 %d%%）｜%s 最高级别: %s（告警 %d 条）\n", label, m.Confidence, sevIcon, sev, m.AlertCount)
	} else {
		fmt.Fprintf(&b, "%s 最高级别: %s（告警 %d 条）\n", sevIcon, sev, m.AlertCount)
	}
	downgraded := m.DowngradedFrom != ""
	if downgraded {
		fmt.Fprintf(&b, "⚖️ 原判%s，复核未通过，现按%s处理。原因: %s\n",
			cmp.Or(verdictName[m.DowngradedFrom], m.DowngradedFrom), cmp.Or(verdictName[m.Verdict], m.Verdict), conciseHeadline(m.DowngradeReason, 110))
	}
	if m.Summary != "" {
		if downgraded {
			b.WriteString("📌 原判摘要（未通过复核，仅供参考）: ")
		} else if m.Verdict != "" {
			b.WriteString("📌 AI 摘要（模型判断）: ")
		} else {
			b.WriteString("📌 状态说明: ")
		}
		fmt.Fprintf(&b, "%s\n", conciseHeadline(m.Summary, 110))
	}
	if len(m.QueryTools) > 0 {
		fmt.Fprintf(&b, "🔍 AI 自治取证: 已自主完成 %d 轮排查\n", len(m.QueryTools))
	}
	if acts := formatActionCodes(m.ActionCodes); acts != "" {
		fmt.Fprintf(&b, "⚡ 建议动作: %s\n", acts)
	}
	if authors := formatAuthors(m.RuleAuthors); authors != "" {
		fmt.Fprintf(&b, "🏷️ 规则作者: %s\n", authors)
	}
	if m.Link != "" {
		fmt.Fprintf(&b, "🔗 处置直达: %s\n", m.Link)
	}
	return b.String()
}

// payload 按目标平台包装消息体：IM 发纯文本，generic 原样发结构体。未知格式按 generic 处理。
func payload(format string, generic any, text string) []byte {
	v := generic
	switch format {
	case "dingtalk":
		v = map[string]any{"msgtype": "text", "text": map[string]string{"content": text}}
	case "feishu":
		v = map[string]any{"msg_type": "text", "content": map[string]string{"text": text}}
	case "wecom":
		v = map[string]any{"msgtype": "text", "text": map[string]string{"content": text}}
	}
	b, _ := json.Marshal(v)
	return b
}

func (n *Notifier) post(ctx context.Context, t Target, m Message) error {
	err := send(ctx, n.Client, t.URL, t.Format, payload(t.Format, m, text(m)))
	n.Settings.Record(ctx, err)
	return err
}

// Text 非 incident 的通知：任务报告、任务失败等。也是 generic 格式的推送体。
type Text struct {
	Title string `json:"title"`
	Body  string `json:"body"`
	Link  string `json:"link,omitempty"`
}

// Webhook 推送任意文本，与 incident 通知共用目标与格式。未配置目标时 Send 什么都不做；配置读不出来时报错，不当作发送成功。
type Webhook struct {
	Settings *Settings
	Client   *http.Client
}

// Send 的 path 是控制台内的相对链接，如 /?session=…，有链接前缀时才拼出来。
// 结果计入通知健康；SendTo（发送测试）不计，未保存的配置不代表当前渠道。
func (h *Webhook) Send(ctx context.Context, title, body, path string) error {
	target, err := h.Settings.Current(ctx)
	if err != nil {
		return err
	}
	err = h.SendTo(ctx, target, title, body, path)
	if target.URL != "" {
		h.Settings.Record(ctx, err)
	}
	return err
}

// SendTo 推到指定目标，供"发送测试"在保存前验证配置。
func (h *Webhook) SendTo(ctx context.Context, target Target, title, body, path string) error {
	return h.sendTo(ctx, target, title, body, path, "")
}

func (h *Webhook) sendTo(ctx context.Context, target Target, title, body, path, key string) error {
	if target.URL == "" {
		return nil
	}
	client := h.Client
	if client == nil {
		client = &http.Client{
			Timeout:       10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	t := Text{Title: title, Body: body}
	if path != "" && target.LinkBase != "" {
		t.Link = target.LinkBase + path
	}
	icon := "📋"
	if strings.Contains(t.Title, "紧急") || strings.Contains(t.Title, "失败") || strings.Contains(t.Title, "离线") {
		icon = "🚨"
	}
	full := icon + "【OpenXDR】" + t.Title + "\n" + t.Body
	if t.Link != "" {
		full += "\n🔗 查看详情: " + t.Link
	}
	return sendWithKey(ctx, client, target.URL, target.Format, payload(target.Format, t, full), key)
}

func send(ctx context.Context, client *http.Client, url, format string, body []byte) error {
	return sendWithKey(ctx, client, url, format, body, "")
}

func sendWithKey(ctx context.Context, client *http.Client, url, format string, body []byte, key string) error {
	// 地址解析与请求错误都带完整地址，返回前去掉：所有调用方（推送、任务报告、失联、审批回退）都会把错误打进日志
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return redact(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	resp, err := client.Do(req)
	if err != nil {
		return redact(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook 返回 %d", resp.StatusCode)
	}
	field := map[string]string{"dingtalk": "errcode", "wecom": "errcode", "feishu": "code"}[format]
	if field == "" {
		return nil // generic 仅约定 HTTP 成功，不猜测接收方正文协议
	}
	const maxReceipt = 64 << 10
	body, err = io.ReadAll(io.LimitReader(resp.Body, maxReceipt+1))
	if err != nil || len(body) > maxReceipt {
		return fmt.Errorf("webhook 回执读取失败或超出限制")
	}
	// 只解码状态字段，消息正文可能含接收方返回的敏感信息，不写日志。
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return fmt.Errorf("webhook 回执不是有效 JSON 对象")
	}
	keys := []string{field}
	if format == "feishu" {
		keys = append(keys, "StatusCode") // 兼容旧飞书回执；两者都有时均须成功
	}
	found := false
	for _, key := range keys {
		value, ok := fields[key]
		if !ok {
			continue
		}
		var code *int
		if err := json.Unmarshal(value, &code); err != nil || code == nil {
			return fmt.Errorf("webhook 回执状态字段无效")
		}
		found = true
		if *code != 0 {
			return fmt.Errorf("webhook 业务拒绝: %s=%d", key, *code)
		}
	}
	if !found {
		return fmt.Errorf("webhook 回执缺少状态字段")
	}
	return nil
}
