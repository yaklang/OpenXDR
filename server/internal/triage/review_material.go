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
// 不取自命令行或日志正文），再与平台单独收到的 sshd 登录成功事件核对。没有归属的告警照实计数，不能让复核员以为都核对过
func (e *Engine) loginPart(ctx context.Context, alerts []*ent.Alert) string {
	var logins []reviewLogin
	unknown := 0
	for _, a := range alerts {
		l, ok := agentLogin(a)
		if !ok {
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
	if len(logins) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("## 登录归属（平台字段：agent 按 sshd 认证日志与审计会话号记录，不取自命令行或日志正文；" +
		"只说明触发告警的会话是谁登录的，不证明行为获授权，凭据也可能被盗用；是否授权要与下面的权威事实逐项核对）\n")
	for _, l := range logins[:min(len(logins), reviewLogins)] {
		fmt.Fprintf(&sb, "- 主机 %s：用户 %q，来源 %s，公钥 %s，方式 %q，告警 %d 条（如 event=%s）；%s\n", l.asset, l.login.User, l.login.SrcIP,
			cmp.Or(l.login.KeyFP, "无"), l.login.Method, l.alerts, l.event, e.loginRecord(ctx, l))
	}
	if n := len(logins) - reviewLogins; n > 0 {
		fmt.Fprintf(&sb, "- 另有 %d 个登录身份未列出\n", n)
	}
	if unknown > 0 {
		fmt.Fprintf(&sb, "- 明细里另有 %d 条告警没有登录归属，不能套用上面的身份\n", unknown)
	}
	return sb.String()
}

// agentLogin 告警事件上的登录归属。只认 agent 上报的事件：syslog、探针、连接器的事件体由外部内容拼成
func agentLogin(a *ent.Alert) (automation.Login, bool) {
	if a.AssetID == nil || a.Edges.Event == nil || a.Edges.Event.Source != "agent" {
		return automation.Login{}, false
	}
	var raw map[string]any
	if json.Unmarshal(a.Edges.Event.Raw, &raw) != nil {
		return automation.Login{}, false
	}
	l, ok := automation.Session(raw)
	if _, err := netip.ParseAddr(l.SrcIP); !ok || err != nil || l.User == "" || (l.KeyFP != "" && !sshkeys.ValidFingerprint(l.KeyFP)) {
		return automation.Login{}, false
	}
	return l, true
}

// loginRecord 平台有没有另外收到同一主机、用户、来源、公钥的 sshd 登录成功事件；告警事件自己不算
func (e *Engine) loginRecord(ctx context.Context, l reviewLogin) string {
	if e.SQL == nil {
		return "未核对 sshd 登录成功事件"
	}
	var id uuid.UUID
	var ts time.Time
	err := e.SQL.QueryRowContext(ctx, `SELECT a.event_id, a.ts FROM auth_events a JOIN events e ON e.id = a.event_id AND e.ts = a.ts
WHERE a.asset_id = $1 AND a.ts > $2 AND a.ts <= $3 AND a.success AND a.event_id <> $4 AND e.source = 'agent' AND e.class_uid = 3002
  AND e.raw->'login_session'->>'user' = $5 AND e.raw->'login_session'->>'src_ip' = $6 AND COALESCE(e.raw->'login_session'->>'key_fp', '') = $7
ORDER BY a.ts DESC LIMIT 1`, l.asset, l.ts.Add(-loginLookback), l.ts.Add(time.Minute), l.event, l.login.User, l.login.SrcIP, l.login.KeyFP).Scan(&id, &ts)
	switch {
	case errors.Is(err, stdsql.ErrNoRows):
		return "告警前 24 小时内没有查到同一身份的 sshd 登录成功事件，仅有进程事件上的标记"
	case err != nil:
		slog.Warn("核对 sshd 登录成功事件失败", "asset", l.asset, "err", err)
		return "核对 sshd 登录成功事件失败"
	}
	return fmt.Sprintf("平台另收到同一身份的 sshd 登录成功事件 event=%s（%s）", id, ts.UTC().Format(time.RFC3339))
}

// reviewFacts 复核材料里的权威事实：候选结论引用的排最前，超出篇幅的按条省略并写明编号。
// 引用了却与本事件的主机、登录身份对不上的单独列出，查不到的照实写明——排序只听编号，事实内容与是否相关都由服务端给
func (e *Engine) reviewFacts(ctx context.Context, alerts []*ent.Alert, cited []string) string {
	b, groups, hostnames := e.relatedFacts(ctx, alerts)
	if b == nil {
		return ""
	}
	rank := func(f *ent.Fact) int {
		if slices.Contains(cited, facts.Ref("F", f.ID)) {
			return 0
		}
		return 1
	}
	slices.SortStableFunc(b.Facts, func(x, y *ent.Fact) int { return cmp.Compare(rank(x), rank(y)) })
	size := 0
	var kept []*ent.Fact
	var omitted, unmatched []string
	for _, f := range b.Facts {
		if size += len(facts.Line(f, hostnames)); size > reviewFactsBudget {
			omitted = append(omitted, facts.Ref("F", f.ID))
			continue
		}
		kept = append(kept, f)
	}
	for _, ref := range cited {
		if !slices.ContainsFunc(b.Facts, func(f *ent.Fact) bool { return facts.Ref("F", f.ID) == ref }) {
			unmatched = append(unmatched, ref)
		}
	}
	var sb strings.Builder
	sb.WriteString(facts.Render(&facts.Brief{Facts: kept, Intents: b.Intents}, hostnames))
	if len(omitted) > 0 {
		fmt.Fprintf(&sb, "因篇幅未列出的有效事实 %d 条：%s\n", len(omitted), strings.Join(omitted[:min(len(omitted), 20)], "、"))
	}
	sb.WriteString(e.unmatchedFacts(ctx, groups, hostnames, unmatched))
	return sb.String()
}

// unmatchedFacts 候选结论引用、但按主机与登录身份对不上本事件的事实
func (e *Engine) unmatchedFacts(ctx context.Context, groups []uuid.UUID, hostnames map[uuid.UUID]string, refs []string) string {
	refs = refs[:min(len(refs), 20)]
	if len(refs) == 0 {
		return ""
	}
	rows, err := facts.ByRefs(ctx, e.DB, groups, refs, time.Now())
	if err != nil {
		slog.Warn("读取候选结论引用的事实失败", "err", err)
		return "候选结论还引用了 " + strings.Join(refs, "、") + "，读取失败，未能核对\n"
	}
	var hosts []uuid.UUID
	for _, f := range rows {
		if f.AssetID != nil && hostnames[*f.AssetID] == "" {
			hosts = append(hosts, *f.AssetID)
		}
	}
	if len(hosts) > 0 {
		if found, err := e.DB.Asset.Query().Where(asset.IDIn(hosts...)).Select(asset.FieldID, asset.FieldHostname).All(ctx); err == nil {
			for _, a := range found {
				hostnames[a.ID] = a.Hostname
			}
		}
	}
	var sb strings.Builder
	size := 0
	for _, f := range rows {
		line := facts.Line(f, hostnames)
		if size += len(line); size > reviewFactsBudget/2 {
			break
		}
		if sb.Len() == 0 {
			sb.WriteString("候选结论引用、但与本事件的主机和登录身份对不上的事实（真实存在，不能直接当作本事件的授权）：\n")
		}
		sb.WriteString(line)
		refs = slices.DeleteFunc(refs, func(ref string) bool { return ref == facts.Ref("F", f.ID) })
	}
	if len(refs) > 0 {
		fmt.Fprintf(&sb, "候选结论引用、但本材料没有给出内容的事实编号（不存在、已失效、不在本组或超出篇幅）：%s\n", strings.Join(refs, "、"))
	}
	return sb.String()
}
