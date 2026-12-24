package triage

import (
	"cmp"
	"context"
	stdsql "database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/asset"
	"openxdr/server/internal/automation"
	"openxdr/server/internal/facts"
	"openxdr/server/internal/sshkeys"
)

const (
	// reviewFactsBudget 权威事实在复核材料里的字节上限：事实多的组不能把后面的意图、变更记录与已登记自动化挤掉
	reviewFactsBudget = 6_000
	// reviewLogins 复核材料里最多列几个登录身份
	reviewLogins = 8
	// loginLookback 往前多久内找同一身份的 sshd 登录成功事件
	loginLookback = 24 * time.Hour
	// loginSkew 登录事件可以比代表事件晚多少：两条事件的时间戳来自不同路径，留的时钟容差
	loginSkew = time.Minute
	// reviewCited 最多核对几个候选引用、但不在已取事实里的编号
	reviewCited = 20
)

// reviewLogin 一个登录身份与它名下的告警
type reviewLogin struct {
	asset  uuid.UUID
	login  automation.Login
	event  uuid.UUID
	ts     time.Time
	alerts int
}

// loginPart 告警的登录归属，逐字段取自 agent 事件的 login_session（agent 按 sshd 认证日志与审计会话号打标，
// 不取自命令行或日志正文），再与平台单独收到的 sshd 登录成功事件核对。没有归属、没列出、没核对的都照实写明；
// total 是事件的告警总数，明细抽样时大于 len(alerts)
func (e *Engine) loginPart(ctx context.Context, alerts []*ent.Alert, total int) string {
	var logins []reviewLogin
	unknown := 0
	for _, a := range alerts {
		l, ok := AgentLogin(a.Edges.Event)
		if !ok || a.AssetID == nil {
			unknown++
			continue
		}
		i := slices.IndexFunc(logins, func(x reviewLogin) bool { return x.asset == *a.AssetID && x.login == l })
		if i < 0 {
			logins = append(logins, reviewLogin{asset: *a.AssetID, login: l, event: a.Edges.Event.ID, ts: a.Edges.Event.Ts})
			i = len(logins) - 1
		}
		logins[i].alerts++
	}
	if len(alerts) == 0 {
		return ""
	}
	listed := logins[:min(len(logins), reviewLogins)]
	rest := 0
	for _, l := range logins[len(listed):] {
		rest += l.alerts
	}
	// 汇总放最前：材料从尾部截断，没核对到的部分不能跟着被截掉
	var sb strings.Builder
	sb.WriteString("## 登录归属（平台字段：agent 按 sshd 认证日志与审计会话号记录，不取自命令行或日志正文；" +
		"只说明触发告警的会话是谁登录的，不证明行为获授权，凭据也可能被盗用；是否授权要与下面的权威事实逐项核对）\n")
	if len(alerts) < total {
		fmt.Fprintf(&sb, "- 事件共 %d 条告警，本节只覆盖明细中的 %d 条\n", total, len(alerts))
	}
	if len(logins) == 0 {
		fmt.Fprintf(&sb, "- 明细里的 %d 条告警都没有平台记录的登录归属，不知道是谁登录的；原文里自称的登录不算\n", unknown)
		return sb.String()
	}
	if unknown > 0 {
		fmt.Fprintf(&sb, "- 明细里另有 %d 条告警没有登录归属，不能套用下面的身份\n", unknown)
	}
	if n := len(logins) - len(listed); n > 0 {
		fmt.Fprintf(&sb, "- 共 %d 个登录身份，下面只列 %d 个；另有 %d 个身份、涉及 %d 条告警未列出也未核对\n", len(logins), len(listed), n, rest)
	}
	fmt.Fprintf(&sb, "- 与 sshd 登录成功事件的核对，每个身份只用括号里那一条代表事件，查它之前 24 小时（另放宽 %d 秒时钟容差），不代表该身份的每条告警都核对过\n",
		int(loginSkew.Seconds()))
	for _, l := range listed {
		fmt.Fprintf(&sb, "- 主机 %s：用户 %q，来源 %s，公钥 %s，方式 %q，告警 %d 条（代表 event=%s）；%s\n", l.asset, l.login.User, l.login.SrcIP,
			cmp.Or(l.login.KeyFP, "无"), l.login.Method, l.alerts, l.event, e.loginRecord(ctx, l))
	}
	return sb.String()
}

// AgentLogin 事件上的登录归属，研判与结案审计共用。只认 agent 上报的事件：syslog、探针、连接器的事件体由外部内容拼成
func AgentLogin(ev *ent.Event) (automation.Login, bool) {
	if ev == nil || ev.Source != "agent" {
		return automation.Login{}, false
	}
	var raw map[string]any
	if json.Unmarshal(ev.Raw, &raw) != nil {
		return automation.Login{}, false
	}
	l, ok := automation.Session(raw)
	if _, err := netip.ParseAddr(l.SrcIP); !ok || err != nil || l.User == "" || (l.KeyFP != "" && !sshkeys.ValidFingerprint(l.KeyFP)) {
		return automation.Login{}, false
	}
	return l, true
}

// loginRecord 平台有没有另外收到同一主机、用户、来源、公钥的 sshd 登录成功事件；告警事件自己不算。
// e.ts 的时间窗与 a.ts 重复，是给 events 裁剪分区用的
func (e *Engine) loginRecord(ctx context.Context, l reviewLogin) string {
	if e.SQL == nil {
		return "未核对 sshd 登录成功事件"
	}
	var id uuid.UUID
	var ts time.Time
	err := e.SQL.QueryRowContext(ctx, `SELECT a.event_id, a.ts FROM auth_events a JOIN events e ON e.id = a.event_id AND e.ts = a.ts
WHERE a.asset_id = $1 AND a.ts > $2 AND a.ts <= $3 AND e.ts > $2 AND e.ts <= $3 AND a.success AND a.event_id <> $4 AND e.source = 'agent' AND e.class_uid = 3002
  AND e.raw->'login_session'->>'user' = $5 AND e.raw->'login_session'->>'src_ip' = $6 AND COALESCE(e.raw->'login_session'->>'key_fp', '') = $7
ORDER BY a.ts DESC LIMIT 1`, l.asset, l.ts.Add(-loginLookback), l.ts.Add(loginSkew), l.event, l.login.User, l.login.SrcIP, l.login.KeyFP).Scan(&id, &ts)
	switch {
	case errors.Is(err, stdsql.ErrNoRows):
		return "代表事件前 24 小时内没有查到同一身份的 sshd 登录成功事件，仅有进程事件上的标记"
	case err != nil:
		slog.Warn("核对 sshd 登录成功事件失败", "asset", l.asset, "err", err)
		return "核对 sshd 登录成功事件失败"
	}
	return fmt.Sprintf("平台另收到同一身份的 sshd 登录成功事件 event=%s（%s）", id, ts.UTC().Format(time.RFC3339))
}

// reviewFacts 复核材料里的权威事实。先按相关程度给与本次登录、本主机直接对上的留固定额度，这部分不看候选引用了什么；
// 剩下的篇幅候选引用的优先。引用按编号独立核对，没取到、没列出、对不上的都写在最前——引用只影响排序，内容与是否相关由服务端给
func (e *Engine) reviewFacts(ctx context.Context, alerts []*ent.Alert, cited []string) string {
	b, scope := e.relatedFacts(ctx, alerts)
	if b == nil {
		if len(cited) == 0 {
			return ""
		}
		return fmt.Sprintf("## 权威事实核对\n- 权威事实没有读到，候选结论引用的 %d 个事实编号都未核对\n", len(cited))
	}
	var notes []string
	if scope.keyless > 0 {
		notes = append(notes, fmt.Sprintf("明细里有 %d 条告警的登录没有公钥指纹（如口令登录），这类登录没有参与钥匙、通道与意图的核对："+
			"下面没列出或没对上，不表示钥匙、通道与它无关，也不能据此当作授权", scope.keyless))
	}
	unmatched := e.checkCited(ctx, b, scope, cited, &notes)
	if b.More {
		notes = append(notes, "对得上的有效事实条数超过读取上限，其余没有读取")
	}
	kept, omitted := pickFacts(b.Facts, scope.hostnames, cited)
	if len(omitted) > 0 {
		notes = append(notes, fmt.Sprintf("因篇幅未列出的有效事实 %d 条：%s", len(omitted), refList(omitted)))
	}
	other, dropped := fitFacts(unmatched, scope.hostnames, reviewFactsBudget/2)
	if len(unmatched) > 0 {
		notes = append(notes, fmt.Sprintf("候选结论引用、但没有与本事件的主机或带公钥指纹的登录对上的事实 %d 条：%s", len(unmatched), refList(unmatched)))
	}
	if len(dropped) > 0 {
		notes = append(notes, fmt.Sprintf("其中因篇幅没有给出内容的 %d 条：%s", len(dropped), refList(dropped)))
	}
	var sb strings.Builder
	if len(notes) > 0 {
		sb.WriteString("## 权威事实核对\n- " + strings.Join(notes, "\n- ") + "\n")
	}
	sb.WriteString(facts.Render(&facts.Brief{Facts: kept, Intents: b.Intents}, scope.hostnames))
	if len(other) > 0 {
		sb.WriteString("## 没有与本事件对上的引用事实（真实存在，不能直接当作本事件的授权）\n")
		for _, f := range other {
			sb.WriteString(facts.Line(f, scope.hostnames))
		}
	}
	return sb.String()
}

// checkCited 按编号核对候选引用、但 b 里没有的事实：对得上的（只是没赶上条数上限）补进 b，对不上的返回，查不到与没核对的记进 notes
func (e *Engine) checkCited(ctx context.Context, b *facts.Brief, scope factScope, cited []string, notes *[]string) []*ent.Fact {
	has := func(rows []*ent.Fact, ref string) bool {
		return slices.ContainsFunc(rows, func(f *ent.Fact) bool { return facts.Ref("F", f.ID) == ref })
	}
	var refs []string
	for _, ref := range cited {
		if !has(b.Facts, ref) {
			refs = append(refs, ref)
		}
	}
	if n := len(refs) - reviewCited; n > 0 {
		*notes = append(*notes, fmt.Sprintf("候选结论引用的事实编号太多，另有 %d 个未核对", n))
		refs = refs[:reviewCited]
	}
	if len(refs) == 0 {
		return nil
	}
	rows, err := facts.ByRefs(ctx, e.DB, scope.groups, refs, time.Now())
	if err != nil {
		slog.Warn("读取候选结论引用的事实失败", "err", err)
		*notes = append(*notes, "候选结论引用的 "+strings.Join(refs, "、")+" 读取失败，未能核对")
		return nil
	}
	if missing := slices.DeleteFunc(refs, func(ref string) bool { return has(rows, ref) }); len(missing) > 0 {
		*notes = append(*notes, "候选结论引用、但查不到有效内容的事实编号（不存在、已失效或不在本组）："+strings.Join(missing, "、"))
	}
	var unmatched []*ent.Fact
	var hosts []uuid.UUID
	for _, f := range rows {
		if facts.Applies(f, scope.assets, scope.logins) {
			b.Facts = append(b.Facts, f)
			continue
		}
		unmatched = append(unmatched, f)
		if f.AssetID != nil && scope.hostnames[*f.AssetID] == "" {
			hosts = append(hosts, *f.AssetID)
		}
	}
	if len(hosts) > 0 {
		if found, err := e.DB.Asset.Query().Where(asset.IDIn(hosts...)).Select(asset.FieldID, asset.FieldHostname).All(ctx); err == nil {
			for _, a := range found {
				scope.hostnames[a.ID] = a.Hostname
			}
		}
	}
	return unmatched
}

// pickFacts 在篇幅内挑事实：一半额度只给直接对上登录或主机的，按原有相关顺序取，候选引用多少都挤不掉；其余篇幅引用的优先。
// 最相关的那条自己就超过一半时，额度放宽到刚好容下它
func pickFacts(rows []*ent.Fact, hostnames map[uuid.UUID]string, cited []string) (kept, omitted []*ent.Fact) {
	var direct, rest []*ent.Fact
	for _, f := range rows {
		if f.Kind == "key" || f.Kind == "channel" || f.AssetID != nil {
			direct = append(direct, f)
		} else {
			rest = append(rest, f)
		}
	}
	reserved := reviewFactsBudget / 2
	if len(direct) > 0 {
		reserved = min(max(reserved, len(facts.Line(direct[0], hostnames))), reviewFactsBudget)
	}
	kept, over := fitFacts(direct, hostnames, reserved)
	left := reviewFactsBudget
	for _, f := range kept {
		left -= len(facts.Line(f, hostnames))
	}
	rest = append(over, rest...)
	rank := func(f *ent.Fact) int {
		if slices.Contains(cited, facts.Ref("F", f.ID)) {
			return 0
		}
		return 1
	}
	slices.SortStableFunc(rest, func(x, y *ent.Fact) int { return cmp.Compare(rank(x), rank(y)) })
	more, omitted := fitFacts(rest, hostnames, left)
	return append(kept, more...), omitted
}

// fitFacts 依次放进 budget 字节，放不下的跳过且不计篇幅
func fitFacts(rows []*ent.Fact, hostnames map[uuid.UUID]string, budget int) (kept, omitted []*ent.Fact) {
	for _, f := range rows {
		n := len(facts.Line(f, hostnames))
		if n > budget {
			omitted = append(omitted, f)
			continue
		}
		budget -= n
		kept = append(kept, f)
	}
	return kept, omitted
}

// refList 事实编号清单，最多写 20 个
func refList(rows []*ent.Fact) string {
	var refs []string
	for _, f := range rows[:min(len(rows), 20)] {
		refs = append(refs, facts.Ref("F", f.ID))
	}
	text := strings.Join(refs, "、")
	if n := len(rows) - len(refs); n > 0 {
		text += fmt.Sprintf(" 等，另有 %d 个编号未写出", n)
	}
	return text
}
