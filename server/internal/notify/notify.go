// Package notify 告警通知：把研判后的 incident 推到 webhook。
// "一万条进三个出"——那三个出来了得有人知道，不能指望有人一直盯着屏幕。
//
// 投递语义：
//   - AI 启用时等研判完成再推，避免推完 AI 又改口；未启用则事件一出就推。
//     升级类证据待重研判时同样等新结论；研判连续失败几次就不等了，照推
//   - benign 判定静默跳过：AI 说是噪声的不打扰人。但高危及以上照推并标"需复核"——
//     AI 会看错，高危事件被它一句"良性"吞掉的代价太大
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
	"openxdr/server/ent/incident"
	"openxdr/server/ent/predicate"
	"openxdr/server/internal/connector"
	"openxdr/server/internal/review"
)

type Notifier struct {
	DB       *ent.Client
	Settings *Settings
	Interval time.Duration
	// AI 研判启用时返回 true：等 verdict 出来再推。模型可在控制台随时改，每次判断时取
	WaitTriage func() bool
	AIAlerts   *AIAlerts
	Client     *http.Client
	// Rules 查规则标题与作者：社区规则（DRL 1.1）要求基于命中的消息保留作者
	Rules interface {
		TitleOf(id string) string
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
	// 同一规则的推送节流：窗口内只推第一条，其余攒成一条汇总。每轮从库里读（见 loadBursts）：
	// 攒下的事件已落通知标记，只留在进程内的话一重启就没了
	bursts map[string]*burst
}

// failBudget 一轮里花在失败推送上的总时间上限，用完就结束本轮。按时间而不是次数：webhook 卡住时每条要等到超时，
// 一轮几百条会堵上一个多小时；个别消息被立刻拒收很快，不该挡住后面的
var failBudget = 30 * time.Second

// burstWindow 同一规则在这段时间内只即时推第一条。2026-11-12 一次批量换钥匙让「SSH authorized_keys 持久化」
// 等规则在 30 多台主机上各推一条，群里被刷屏；每个事件照常进复核列表，只是推送合并
const burstWindow = 15 * time.Minute

// maxHeldMessages 单条规则在 burst.Held 中最多保留的样本数（digest 本身只展前 20 条），
// 超出仅累计 Overflow，防止 Webhook 故障期间 JSONB 无限膨胀拖垮整个通知循环。
const maxHeldMessages = 20

// maxBursts 同时保留的窗口数上限，整张表存在一行设置里，不能随标题种类无限增长
const maxBursts = 200

// burst 一条规则的节流状态：上次推送时刻与窗口内攒下的消息
type burst struct {
	Last     time.Time `json:"last"`
	Held     []Message `json:"held,omitempty"`
	Overflow int       `json:"overflow,omitempty"`
}

// burstKey 事件标题是「规则 @ 主机」，按规则合并
func burstKey(title string) string {
	if i := strings.LastIndex(title, " @ "); i > 0 {
		return title[:i]
	}
	return title
}

// key 合并键。标题是第三方连接器给的时不能拿来合并（见 connectorKey），由 message 另行指定
func (m Message) key() string {
	if m.burst != "" {
		return m.burst
	}
	return burstKey(m.Title)
}

// connectorKey 含连接器告警的事件用什么合并，空串表示照常按标题。这时的标题可能是外部任意给的，
// 也可能是连接器碰上的内置规则：每条换一个就绕过合并，凑出一条内置规则的名字就能压住第一方的通知。
//   - 只含连接器告警：按集成加规则前缀，一个集成一个窗口
//   - 并入第一方事件：按其中最高级的第一方规则，不进连接器的窗口
func (n *Notifier) connectorKey(ctx context.Context, alerts []*ent.Alert) (string, error) {
	var own, external *ent.Alert
	for _, a := range alerts {
		top := &own
		if a.IntegrationID != nil {
			top = &external
		}
		if *top == nil || a.Severity > (*top).Severity || a.Severity == (*top).Severity && a.ID.String() < (*top).ID.String() {
			*top = a
		}
	}
	if external == nil {
		return "", nil
	}
	if own != nil {
		// 合并键也是汇总的标题，给人看的是规则名
		if n.Rules != nil {
			if t := n.Rules.TitleOf(own.RuleID); t != "" {
				return t, nil
			}
		}
		return own.RuleID, nil
	}
	name := "已删除"
	in, err := n.DB.Integration.Get(ctx, *external.IntegrationID)
	if err != nil && !ent.IsNotFound(err) {
		return "", err
	}
	if in != nil {
		name = in.Name
	}
	return fmt.Sprintf("第三方连接器「%s」（%s%s）", name, connector.RulePrefix, external.IntegrationID), nil
}

// urgent 恶意或要求人审批遏制的事件从不节流
func urgent(m Message) bool {
	return m.Verdict == "malicious" || slices.Contains(m.ActionCodes, "review_response")
}

// hold 窗口内同规则已推过的，攒起来不即时推；返回 true 表示已攒下。
// 窗口到期但汇总还没推出去的也继续攒，不能另开窗口把它们丢掉
func (n *Notifier) hold(m Message, now time.Time) bool {
	b := n.bursts[m.key()]
	if urgent(m) || b == nil || (len(b.Held) == 0 && now.Sub(b.Last) >= burstWindow) {
		return false
	}
	// 上一轮攒下后没来得及落通知标记的会再来一次，换成最新内容
	if i := slices.IndexFunc(b.Held, func(h Message) bool { return h.IncidentID == m.IncidentID }); i >= 0 {
		b.Held[i] = m
	} else if len(b.Held) < maxHeldMessages {
		b.Held = append(b.Held, m)
	} else {
		b.Overflow++
	}
	return true
}

// opened 即时推送成功后开窗口；紧急事件不参与节流。
// 表满时淘汰最早的空窗口；全都攒着消息就不开新窗口，宁可多推也不丢
func (n *Notifier) opened(m Message, now time.Time) {
	if urgent(m) {
		return
	}
	if n.bursts[m.key()] == nil && len(n.bursts) >= maxBursts {
		oldest := ""
		for key, b := range n.bursts {
			if len(b.Held) == 0 && b.Overflow == 0 && (oldest == "" || b.Last.Before(n.bursts[oldest].Last)) {
				oldest = key
			}
		}
		if oldest == "" {
			return
		}
		delete(n.bursts, oldest)
	}
	n.bursts[m.key()] = &burst{Last: now}
}

// flush 窗口到期的规则把攒下的合成一条汇总推出去；推不出去的留到下一轮
func (n *Notifier) flush(ctx context.Context, t Target, now time.Time) error {
	var failed time.Duration
	for key, b := range n.bursts {
		if now.Sub(b.Last) < burstWindow {
			continue
		}
		if len(b.Held) == 0 && b.Overflow == 0 {
			delete(n.bursts, key)
		} else {
			body := digest(key, b.Held, b.Overflow, t.LinkBase)
			began := time.Now()
			if err := send(ctx, n.Client, t.URL, t.Format, payload(t.Format, Text{Title: key, Body: body}, body)); err != nil {
				n.Settings.Record(ctx, err)
				slog.Error("webhook 汇总推送失败，下周期重试", "rule", key, "err", err)
				if failed += time.Since(began); failed >= failBudget {
					return nil
				}
				continue
			}
			n.Settings.Record(ctx, nil)
			b.Last, b.Held, b.Overflow = now, nil, 0
		}
		if err := n.Settings.saveBursts(ctx, n.bursts); err != nil {
			return err
		}
	}
	return nil
}

// digest 汇总正文：每个事件一行（主机、AI 判定、级别），最多列 20 行
func digest(key string, held []Message, overflow int, linkBase string) string {
	var b strings.Builder
	counts := map[string]int{}
	var top int16
	for _, m := range held {
		counts[m.Verdict]++
		top = max(top, m.Severity)
	}
	total := len(held) + overflow
	fmt.Fprintf(&b, "📦【OpenXDR】%s：%d 分钟内又有 %d 个事件（已合并，不逐条推送）\n", key, int(burstWindow.Minutes()), total)
	var parts []string
	for _, v := range []string{"malicious", "suspicious", "benign", ""} {
		if counts[v] > 0 {
			label := map[string]string{"malicious": "恶意", "suspicious": "可疑", "benign": "良性", "": "未研判"}[v]
			parts = append(parts, fmt.Sprintf("%s %d", label, counts[v]))
		}
	}
	sev := fmt.Sprint(top)
	if int(top) < len(severityText) && top > 0 {
		sev = severityText[top]
	}
	fmt.Fprintf(&b, "🤖 AI 判定：%s｜最高级别：%s\n", strings.Join(parts, "，"), sev)
	for i, m := range held {
		if i == 20 {
			break
		}
		host := m.Title
		if j := strings.LastIndex(host, " @ "); j > 0 {
			host = host[j+3:]
		}
		label := map[string]string{"malicious": "恶意", "suspicious": "可疑", "benign": "良性"}[m.Verdict]
		if label == "" {
			label = "未研判"
		}
		fmt.Fprintf(&b, "· %s｜%s", host, label)
		if m.Link != "" {
			fmt.Fprintf(&b, "｜%s", m.Link)
		}
		b.WriteString("\n")
	}
	if more := total - min(len(held), 20); more > 0 {
		fmt.Fprintf(&b, "…另有 %d 个\n", more)
	}
	if linkBase != "" {
		fmt.Fprintf(&b, "🔗 待复核列表：%s/incidents?status=review\n", linkBase)
	}
	return b.String()
}

func (n *Notifier) Run(ctx context.Context) {
	if n.Client == nil {
		n.Client = &http.Client{
			Timeout:       10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	// 别的节点执行期间可能停用又启用过，不能沿用上次接手时的缓存
	n.start = time.Time{}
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
			if err := n.severeBenignDigest(ctx, time.Now()); err != nil {
				slog.Error("高危良性每日汇总失败", "err", err)
			}
			if err := n.questionDigest(ctx, time.Now()); err != nil {
				slog.Error("总控待答问题汇总失败", "err", err)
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
	if n.bursts, err = n.Settings.loadBursts(ctx); err != nil {
		return err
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
			send, why := n.decide(inc, msg.Severity)
			// 通知和待复核列表使用同一持久工作责任口径。
			if usable(inc) && !inc.CreatedAt.Before(n.start) && inc.Status != "closed" && inc.Status != "authorized" && inc.Status != "false_positive" {
				needed, err := n.DB.Incident.Query().Where(incident.IDEQ(inc.ID), review.Needed()).Exist(ctx)
				if err != nil {
					return err
				}
				send = needed
				if !needed {
					send = false
					why = "AI 已接管持续跟进"
				}
				// AI 判良性却因高危告警没有事实兜底要人确认的，不逐条推，进每日汇总
				if needed {
					daily, err := n.DB.Incident.Query().Where(incident.IDEQ(inc.ID), review.SevereBenign()).Exist(ctx)
					if err != nil {
						return err
					}
					if daily {
						send = false
						why = "高危良性待确认，进每日汇总"
					}
				}
			}
			if why == "wait" {
				continue // 等研判，先不落标记
			}
			if !send || msg.Severity < target.MinSeverity {
				if _, err := n.markNotified(ctx, inc); err != nil {
					return err
				}
				continue
			}
			if n.hold(msg, time.Now()) {
				// 先存下再落标记：中途出错最多重来一次，不会丢
				if err := n.Settings.saveBursts(ctx, n.bursts); err != nil {
					return err
				}
				if _, err := n.markNotified(ctx, inc); err != nil {
					return err
				}
				continue
			}
			began := time.Now()
			if err := n.post(ctx, target, msg); err != nil {
				slog.Error("webhook 推送失败，下周期重试", "incident", inc.ID, "err", err)
				if failed += time.Since(began); failed >= failBudget {
					return nil
				}
				continue
			}
			marked, err := n.markNotified(ctx, inc)
			if err != nil {
				return err
			}
			// 发送期间改判了：不开窗口，否则下一轮的新结论会被攒进汇总
			if !marked {
				continue
			}
			n.opened(msg, time.Now())
			if err := n.Settings.saveBursts(ctx, n.bursts); err != nil {
				return err
			}
			slog.Info("incident 已推送", "id", inc.ID)
		}
		if len(incidents) < pageSize {
			break
		}
	}
	return n.flush(ctx, target, time.Now())
}

// decide 是否推送。返回 (false, "wait") 表示暂缓，(false, 其他) 表示静默跳过。
func (n *Notifier) decide(inc *ent.Incident, severity int16) (bool, string) {
	if inc.CreatedAt.Before(n.start) {
		return false, "历史事件不补发"
	}
	// 分析师已经处理过的不用再喊人
	if inc.Status == "closed" || inc.Status == "authorized" || inc.Status == "false_positive" {
		return false, "已人工处理"
	}
	// 没有可用结论（没研判过、分析师重开、升级类证据还没重研判）：先等研判；
	// 研判连续失败到 giveUpAfter 次就不等了，AI 未启用也不等——照推，不拿旧结论静默掉升级。
	// 普通新证据待重研判（冷却中）不在此列：旧结论仍可用，照它决定，不把通知卡在冷却上
	if !usable(inc) {
		if !n.platformDown && n.WaitTriage != nil && n.WaitTriage() && inc.TriageFailures < giveUpAfter && time.Since(waitingSince(inc)) < n.triageWait() {
			return false, "wait"
		}
		return true, ""
	}
	var v verdict
	_ = json.Unmarshal(inc.AiVerdict, &v)
	if needsHumanEscalation(v) {
		return true, ""
	}
	if v.Verdict == "benign" {
		return false, "AI 判定良性"
	}
	if v.Verdict == "suspicious" && severity < review.Severity {
		return false, "可疑事件无需人工即时介入"
	}
	return true, ""
}

func needsHumanEscalation(v verdict) bool {
	return v.ResponseTier == "contain" ||
		v.ResponseTier == "isolate" ||
		slices.Contains(v.ActionCodes, "review_response") ||
		slices.Contains(v.ActionCodes, "collect_original_records")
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

	burst string // 合并键，空串按标题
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
	if m.burst, err = n.connectorKey(ctx, alerts); err != nil {
		return Message{}, err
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
		m.Summary = "只含第三方连接器告警，自动研判受每小时名额限制，未等结论先推送"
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
