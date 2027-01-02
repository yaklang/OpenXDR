package containment

// 慢路径：研判结论驱动的分级处置。确定性信号之外的攻击要等 AI 研判下结论，这里把结论变成处置：
//   - 恶意且置信度达到自动门槛：直接执行，与快路径同一套租约、熔断与处置等级
//   - 可疑或恶意但不够自动门槛：提出处置、等组管理员批准，超时作废，绝不默认执行
//
// 处置对象只从证据里取（告警触发事件里的进程、容器与外部地址），不让模型点名目标，
// 提示注入改写不了要结束哪个进程、封锁哪个地址。先用最小的动作：隔离容器、结束进程、封锁外部地址，
// 一样都认不出时才考虑隔离主机——自动执行只在实验等级上，生产要批准，核心永远不隔离。

import (
	"context"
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
	"openxdr/server/ent/alert"
	entcontainment "openxdr/server/ent/containment"
	"openxdr/server/ent/incident"
	"openxdr/server/ent/predicate"
	"openxdr/server/ent/setting"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/connector"
	"openxdr/server/internal/decoy"
	"openxdr/server/internal/review"
	"openxdr/server/internal/triage"
)

// SignalVerdict 研判结论驱动的处置在 containments.signal 里的标记
const SignalVerdict = "ai:verdict"

// VerdictPolicy 慢路径的门槛。零值不处置任何结论
type VerdictPolicy struct {
	// Auto 关掉时达到自动门槛的结论也只提出处置、等批准
	Auto bool
	// 恶意且置信度不低于 AutoConfidence 自动执行；可疑或恶意且不低于 ProposeConfidence 提出处置
	AutoConfidence, ProposeConfidence int
	// 待审批处置的有效期，过期作废
	ProposalTTL time.Duration
	// 绝不自动处置的主机名：达到自动门槛也只提出处置
	Exempt map[string]bool
}

// 一条结论最多生成这么多个处置：证据再多也只动最直接的几处，多出来的交给人
const maxVerdictActions = 10

// defaultProposalTTL 未配置处置策略（测试或未注入）时待审批处置的默认有效期
const defaultProposalTTL = 4 * time.Hour

// 作为处置依据的告警至少这个级别；首次出现这类低危观察不足以动手
const verdictMinSeverity = 3

// ErrNotProposed 不是待审批状态（已被处理、已过期或本来就不是提出的处置）
var ErrNotProposed = errors.New("这条处置不在待审批状态")

type verdictOf struct {
	Verdict    string `json:"verdict"`
	Confidence int    `json:"confidence"`
	// held 含第三方未核实内容的说明，附在每条处置的理由后面；达到自动门槛的还写明为什么只提出
	held string
}

// activeVerdictIncidents 仍处于活跃态、需要响应或推送待审批处置的事件（排除已结案、误报、已授权）
func activeVerdictIncidents() predicate.Incident {
	return incident.StatusIn("open", "triaged")
}

// reactVerdicts 回看窗口内研判过的事件，结论新于上次处理的才看
func (e *Engine) reactVerdicts(ctx context.Context) error {
	p := get(e.Verdicts)
	if p.ProposeConfidence <= 0 && !p.Auto {
		return nil
	}
	now := e.now()
	incidents, err := e.DB.Incident.Query().
		Where(incident.TriagedAtGTE(now.Add(-lookback)), activeVerdictIncidents()).
		All(ctx)
	if err != nil {
		return err
	}
	if e.verdictSeen == nil {
		e.verdictSeen = map[uuid.UUID]time.Time{}
	}
	for id, at := range e.verdictSeen {
		if at.Before(now.Add(-2 * lookback)) {
			delete(e.verdictSeen, id)
		}
	}
	for _, inc := range incidents {
		if seen, ok := e.verdictSeen[inc.ID]; ok && !inc.TriagedAt.After(seen) {
			continue
		}
		if err := e.reactVerdict(ctx, inc); err != nil {
			return fmt.Errorf("事件 %s: %w", inc.ID, err)
		}
		e.verdictSeen[inc.ID] = *inc.TriagedAt
	}
	return nil
}

func (e *Engine) reactVerdict(ctx context.Context, inc *ent.Incident) error {
	var v verdictOf
	if json.Unmarshal(inc.AiVerdict, &v) != nil || (v.Verdict != "malicious" && v.Verdict != "suspicious") {
		return nil
	}
	p := get(e.Verdicts)
	auto := p.Auto && v.Verdict == "malicious" && v.Confidence >= p.AutoConfidence
	if !auto && (p.ProposeConfidence <= 0 || v.Confidence < p.ProposeConfidence) {
		return nil
	}
	// 第三方连接器自报的内容伪造一条就能左右结论：只提出，由人批准，原因写进处置记录与通知。
	// 标记之外再查一遍告警，研判之后才并进来的、没有标记的旧结论也要挡住
	external, err := e.DB.Incident.Query().Where(incident.IDEQ(inc.ID), review.External()).Exist(ctx)
	if err != nil {
		return err
	}
	if external {
		v.held = "，结论含第三方连接器或 AV 扫描集成提交的未核实内容"
		if auto {
			auto, v.held = false, v.held+"，不自动执行，须人工批准"
			if p.ProposeConfidence <= 0 || v.Confidence < p.ProposeConfidence {
				return nil
			}
		}
	}
	steps, err := e.verdictPlan(ctx, inc, v, auto)
	if err != nil {
		return err
	}
	for _, s := range steps {
		if s.auto {
			if err := e.decideWithEdge(ctx, s.alert, nil, s.action, s.last); err != nil {
				return err
			}
			continue
		}
		if _, err := e.propose(ctx, s.alert, s.action, s.last); err != nil {
			return err
		}
	}
	if v.Verdict == "malicious" {
		return e.proposeBlocks(ctx, inc, fmt.Sprintf("事件「%s」研判为恶意（置信度 %d）%s", title(inc), v.Confidence, v.held))
	}
	return nil
}

type verdictStep struct {
	alert  *ent.Alert
	action action
	last   time.Time
	auto   bool
}

// verdictPlan 从事件的告警证据里找处置对象，每台主机先取最小的动作
func (e *Engine) verdictPlan(ctx context.Context, inc *ent.Incident, v verdictOf, auto bool) ([]verdictStep, error) {
	host, err := e.notAtWAF(ctx)
	if err != nil {
		return nil, err
	}
	alerts, err := e.DB.Alert.Query().
		Where(alert.IncidentIDEQ(inc.ID), alert.AssetIDNotNil(), host, alert.SeverityGTE(verdictMinSeverity),
			alert.CommandIDIsNil(), alert.AutomationIDIsNil(), alert.HealthcheckEQ(false),
			alert.Not(alert.RuleIDHasPrefix(decoy.ObservationRulePrefix))).
		Order(ent.Desc(alert.FieldSeverity), ent.Desc(alert.FieldTs)).
		Limit(50).All(ctx)
	if err != nil {
		return nil, err
	}
	label := map[string]string{"malicious": "恶意", "suspicious": "可疑"}[v.Verdict]
	because := fmt.Sprintf("事件「%s」研判为%s（置信度 %d%s）", title(inc), label, v.Confidence, v.held)
	type hostPlan struct {
		host    *ent.Asset
		tier    string
		auto    bool
		alert   *ent.Alert
		last    time.Time
		actions []action
		// other 有不是「前面的设备看到公网来源」的证据；全是这种证据时，来源在设备上封，与主机本身无关
		other bool
		// sawExited 证据里认出已退出进程；sawNonProcess 有非进程事件或无进程身份的证据，避免仅有已退出进程时误升级整机隔离
		sawExited, sawNonProcess bool
	}
	hosts := map[uuid.UUID]*hostPlan{}
	var order []uuid.UUID
	seen := map[string]bool{}
	for _, al := range alerts {
		hp := hosts[*al.AssetID]
		if hp == nil {
			host, err := e.DB.Asset.Get(ctx, *al.AssetID)
			if err != nil {
				return nil, err
			}
			t, _, err := e.tier(ctx, host)
			if err != nil {
				return nil, err
			}
			outOfScope, err := e.scoped(ctx, host)
			if err != nil {
				return nil, err
			}
			hp = &hostPlan{host: host, tier: t, auto: auto && outOfScope == "" && !get(e.Verdicts).Exempt[host.Hostname], alert: al, last: lastOf(al)}
			hosts[host.ID] = hp
			order = append(order, host.ID)
		}
		ev, err := e.eventOf(ctx, al)
		if err != nil {
			return nil, err
		}
		if ev == nil {
			hp.other = true
			hp.sawNonProcess = true
			continue
		}
		hp.other = hp.other || !fromDevice(hp.host, ev)
		acts, sawExited, sawNonProc := e.evidenceActions(ctx, hp.host, hp.tier, ev, because)
		hp.sawExited = hp.sawExited || sawExited
		hp.sawNonProcess = hp.sawNonProcess || sawNonProc
		for _, a := range acts {
			if seen[a.key()] {
				continue
			}
			seen[a.key()] = true
			a.alert = al
			hp.actions = append(hp.actions, a)
		}
	}
	var steps []verdictStep
	for _, id := range order {
		hp := hosts[id]
		if len(hp.actions) == 0 {
			// 只认出已退出的进程时不提出隔离整机；高置信恶意的照旧，木马跑完就退很常见
			if !hp.auto && hp.sawExited && !hp.sawNonProcess {
				continue
			}
			// 认不出更小的处置对象：实验等级才自动隔离整机，生产只提出，核心不动
			if hp.tier == TierCore {
				continue
			}
			if !hp.other {
				if guarded, err := e.hasExecutor(ctx, hp.host.ID); err != nil {
					return nil, err
				} else if guarded {
					continue
				}
			}
			a := action{asset: hp.host, kind: "isolate_host", role: "host", alert: hp.alert,
				why: because + "，证据里认不出可单独处置的进程、容器或外部地址，隔离本机"}
			if len(e.AllowEndpoints) == 0 {
				a.skip = "未配置 ISOLATION_ALLOW，隔离后收不到解除指令"
			}
			hp.actions = append(hp.actions, a)
		}
		var killCandidates []action
		for _, a := range hp.actions {
			auto := hp.auto && (a.kind != "isolate_host" || hp.tier == TierLab)
			if !auto && a.kind == "kill_process" {
				killCandidates = append(killCandidates, a)
				continue
			}
			if len(steps) == maxVerdictActions {
				return steps, nil
			}
			steps = append(steps, verdictStep{alert: a.alert, action: a, last: lastOf(a.alert), auto: auto})
		}
		if len(killCandidates) > 0 {
			picked, ok, err := e.selectKillProposal(ctx, inc.ID, hp.host.ID, killCandidates)
			if err != nil {
				return nil, err
			}
			if ok && len(steps) < maxVerdictActions {
				steps = append(steps, verdictStep{alert: picked.alert, action: picked, last: lastOf(picked.alert), auto: false})
			}
		}
	}
	return steps, nil
}

func (e *Engine) hasOpenKillProposal(ctx context.Context, incidentID, assetID uuid.UUID) (bool, error) {
	return e.DB.Containment.Query().Where(entcontainment.IncidentIDEQ(incidentID), entcontainment.AssetIDEQ(assetID),
		entcontainment.KindEQ("kill_process"), entcontainment.StateEQ(entcontainment.StateProposed)).Exist(ctx)
}

// selectKillProposal 同事件同主机最多一条待批准的 kill_process 提议；多个未决候选优先进程树最靠上的，无祖先关系取最新。
func (e *Engine) selectKillProposal(ctx context.Context, incidentID, assetID uuid.UUID, candidates []action) (action, bool, error) {
	if open, err := e.hasOpenKillProposal(ctx, incidentID, assetID); err != nil || open {
		return action{}, false, err
	}
	keys := make([]string, 0, len(candidates))
	for _, a := range candidates {
		if a.skip == "" && a.alert != nil {
			keys = append(keys, a.key())
		}
	}
	if len(keys) == 0 {
		return action{}, false, nil
	}
	existing, err := e.DB.Containment.Query().Where(entcontainment.KeyIn(keys...)).
		Select(entcontainment.FieldKey, entcontainment.FieldAlertID, entcontainment.FieldState, entcontainment.FieldDecidedBy).All(ctx)
	if err != nil {
		return action{}, false, err
	}
	seenKey, seenAlert := map[string]bool{}, map[uuid.UUID]bool{}
	for _, r := range existing {
		seenAlert[r.AlertID] = true
		if r.State != entcontainment.StateSkipped && r.State != entcontainment.StateHeld &&
			(r.State != entcontainment.StateDeclined || (r.DecidedBy != nil && *r.DecidedBy != "")) {
			seenKey[r.Key] = true
		}
	}
	var pending []action
	for _, a := range candidates {
		if a.skip == "" && a.alert != nil && !seenKey[a.key()] && !seenAlert[a.alert.ID] {
			pending = append(pending, a)
		}
	}
	if len(pending) == 0 {
		return action{}, false, nil
	}
	picked := pending[0]
	if len(pending) > 1 {
		byGUID := make(map[uuid.UUID]int, len(pending))
		for i, a := range pending {
			if g, err := uuid.Parse(a.target); err == nil {
				byGUID[g] = i
			}
		}
		hasAnc, isAnc, parents := make([]bool, len(pending)), make([]bool, len(pending)), map[uuid.UUID]uuid.UUID{}
		for i, a := range pending {
			for cur, seen := a.parentGUID, map[uuid.UUID]bool{}; len(seen) < 16 && cur != uuid.Nil && !seen[cur]; {
				seen[cur] = true
				if j, ok := byGUID[cur]; ok && j != i {
					hasAnc[i], isAnc[j] = true, true
				}
				next, ok := parents[cur]
				if !ok && e.SQL != nil {
					var pg uuid.NullUUID
					if e.SQL.QueryRowContext(ctx, `SELECT parent_process_guid FROM events WHERE asset_id=$1 AND class_uid=1007 AND process_guid=$2 AND parent_process_guid IS NOT NULL LIMIT 1`,
						assetID, cur).Scan(&pg) == nil && pg.Valid {
						next = pg.UUID
					}
					parents[cur] = next
				}
				cur = next
			}
		}
		best := 0
		for i := range pending {
			if !hasAnc[i] && (hasAnc[best] || (isAnc[i] && !isAnc[best]) || (isAnc[i] == isAnc[best] && pending[i].eventTs.After(pending[best].eventTs))) {
				best = i
			}
		}
		picked = pending[best]
		picked.why += fmt.Sprintf("（另有 %d 个相关进程）", len(pending)-1)
	}
	return picked, true, nil
}

// evidenceActions 一条告警触发事件里能单独处置的对象：容器里的就隔离容器（不再结束其中的进程），
// 否则结束触发的进程；事件里的外部地址（出站的目的、入站与认证的来源）在本机封锁。内网地址不封：
// 纳管主机之间的处置交给快路径的确定性信号。
// 第三方连接器报的进程与容器没有平台核实过的身份，不作为处置对象；AV 扫描集成判恶意的文件隔离该文件
// （核心资产不隔离文件）。AV 告警带 integration_id，结论按外部证据只提出、等人工批准。
func (e *Engine) evidenceActions(ctx context.Context, host *ent.Asset, tier string, ev *ent.Event, because string) (out []action, sawExited, sawNonProcess bool) {
	var doc eventDoc
	_ = json.Unmarshal(ev.Raw, &doc)
	external := ev.Source == connector.Source || ev.Source == "av"
	switch {
	case external:
		if ev.Source == "av" && doc.AV.Verdict == "malicious" && doc.File.Path != "" {
			a := action{asset: host, kind: "quarantine_file", target: doc.File.Path, role: "host",
				why: because + "，隔离 AV 判定恶意的文件 " + doc.File.Path}
			if tier == TierCore {
				a.skip = "核心资产不自动隔离文件，隔离错了可能停掉关键服务"
			}
			out = append(out, a)
		} else {
			sawNonProcess = true
		}
		// 连接器报的进程与容器没有平台核实过的身份，不作为处置对象
	case doc.Container.UID != "" && doc.Container.Runtime == "docker":
		if tier != TierCore {
			out = append(out, action{asset: host, kind: "isolate_container", target: doc.Container.UID, role: "host",
				why: because + "，隔离涉事容器 " + container{doc.Container.UID, doc.Container.Name}.label()})
		}
	case ev.ClassUID == 1007 && ev.ProcessGUID != nil && doc.Process.PID > 1:
		if (doc.ActivityID == 2 && ev.Source == "agent") || e.processExited(ctx, host.ID, *ev.ProcessGUID, doc.Process.PID, ev.Ts) {
			sawExited = true
		} else {
			out = append(out, e.killProcess(host, ev, doc, "", because+"，结束涉事进程 "+doc.Process.Name))
		}
	default:
		sawNonProcess = true
	}
	peer := doc.Dst.IP
	if fromSource(host, ev, doc) {
		peer = doc.Src.IP
	}
	// 主机前面的设备（WAF）看到的来源，主机上看到的是设备自己：在主机上封不住
	if public(peer) && !fromDevice(host, ev) {
		out = append(out, action{asset: host, kind: "block_network", target: peer, role: "host",
			why: because + "，封锁涉事外部地址 " + peer})
	}
	return out, sawExited, sawNonProcess
}

// processExited 涉事进程（原地 exec 过的取当前那个）的退出事件已经到了：结束它没有意义，不提或自动收掉。
// agent 不单独上报 2 秒内成功退出的进程，这类拿不准就保留；查询出错也保留
func (e *Engine) processExited(ctx context.Context, assetID, guid uuid.UUID, pid uint32, since time.Time) bool {
	if e.SQL == nil || guid == uuid.Nil || pid == 0 {
		return false
	}
	head, err := e.execHead(ctx, assetID, guid, pid, since)
	if err != nil {
		return false
	}
	var gone bool
	err = e.SQL.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM events WHERE asset_id=$1 AND source='agent' AND class_uid=1007
  AND ts>=$2 AND ts<=$3 AND process_guid=$4 AND raw->>'activity_id'='2')`, assetID, since.Add(-time.Minute), e.now(), head).Scan(&gone)
	return err == nil && gone
}

var (
	globalV6 = netip.MustParsePrefix("2000::/3")
	// 看着像公网、其实不会是真实对端的地址段。IPv4 的文档示例段不在内，执行器自己会拒
	reserved = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	}
)

// public 公网地址才能封：内网、回环、链路本地、组播、保留段与 IPv6 过渡地址都不是
func public(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && a.IsGlobalUnicast() && !a.IsPrivate() && (a.Is4() || globalV6.Contains(a)) &&
		!slices.ContainsFunc(reserved, func(p netip.Prefix) bool { return p.Contains(a) })
}

func lastOf(al *ent.Alert) time.Time {
	if al.LastTs != nil {
		return *al.LastTs
	}
	return al.Ts
}

func title(inc *ent.Incident) string {
	if inc.Title != nil {
		return *inc.Title
	}
	return inc.ID.String()
}

// propose 记一条待审批处置。同一个键已有在途处置、这条证据已经决定过、或人工解除晚于证据的，不再提出
func (e *Engine) propose(ctx context.Context, al *ent.Alert, a action, last time.Time) (bool, error) {
	if a.skip != "" {
		return false, nil
	}
	if External(a.kind) {
		return false, errors.New(a.kind + " 只能经 proposeBlock 提出")
	}
	if a.kind == "kill_process" {
		since := a.eventTs
		if since.IsZero() {
			since = al.Ts
		}
		if guid, err := uuid.Parse(a.target); err == nil && e.processExited(ctx, a.asset.ID, guid, a.pid, since) {
			return false, nil
		}
		if al.IncidentID != nil {
			if open, err := e.hasOpenKillProposal(ctx, *al.IncidentID, a.asset.ID); err != nil || open {
				return false, err
			}
		}
	}
	key := a.key()
	preds := []predicate.Containment{
		entcontainment.StateIn(entcontainment.StateProposed, entcontainment.StatePending, entcontainment.StateActive),
		entcontainment.AlertIDEQ(al.ID),
		entcontainment.And(entcontainment.StateEQ(entcontainment.StateLifted), entcontainment.EndedAtGTE(last)),
	}
	if a.kind == "kill_process" {
		preds = append(preds, entcontainment.StateIn(entcontainment.StateExecuted, entcontainment.StateFailed))
	}
	decided, err := e.DB.Containment.Query().Where(entcontainment.KeyEQ(key), entcontainment.Or(preds...)).Exist(ctx)
	if err != nil || decided {
		return false, err
	}
	ttl := get(e.Verdicts).ProposalTTL
	if ttl <= 0 {
		ttl = defaultProposalTTL
	}
	err = e.DB.Containment.Create().SetID(initialContainmentID(al.ID, key)).SetCreatedAt(e.now()).
		SetAssetID(a.asset.ID).SetNillableGroupID(a.asset.GroupID).
		SetKind(a.kind).SetTarget(a.target).SetPid(a.pid).SetKey(key).
		SetSignal(SignalVerdict).SetAlertID(al.ID).SetNillableIncidentID(al.IncidentID).
		SetRole(entcontainment.Role(a.role)).SetState(entcontainment.StateProposed).
		SetReason(a.why).SetExpiresAt(e.now().Add(ttl)).
		Exec(ctx)
	if ent.IsConstraintError(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	audit.System(ctx, e.DB, "containment_proposed", al.ID.String(), a.asset.Hostname+" "+a.kind+" "+a.target+"："+a.why)
	return true, nil
}

// expireProposals 过了审批期限的作废，不默认执行；等待期间涉事进程已退出的结束进程提议一并自动收掉
func (e *Engine) expireProposals(ctx context.Context) error {
	now := e.now()
	due, err := e.DB.Containment.Query().
		Where(entcontainment.StateEQ(entcontainment.StateProposed), entcontainment.ExpiresAtLTE(now)).All(ctx)
	if err != nil {
		return err
	}
	for _, c := range due {
		if err := e.DB.Containment.Update().Where(entcontainment.IDEQ(c.ID), entcontainment.StateEQ(entcontainment.StateProposed)).
			SetState(entcontainment.StateDeclined).SetEndedAt(now).ClearExpiresAt().
			SetReason(c.Reason + "；审批超时未批准，作废").Exec(ctx); err != nil {
			return err
		}
	}
	if e.SQL == nil {
		return nil
	}
	kills, err := e.DB.Containment.Query().Where(entcontainment.StateEQ(entcontainment.StateProposed), entcontainment.KindEQ("kill_process")).All(ctx)
	if err != nil {
		return err
	}
	for _, c := range kills {
		guid, err := uuid.Parse(c.Target)
		if err != nil || c.Pid == 0 {
			continue
		}
		since := c.CreatedAt
		if al, err := e.DB.Alert.Get(ctx, c.AlertID); err == nil {
			since = al.Ts
			if ev, err := e.eventOf(ctx, al); err == nil && ev != nil {
				since = ev.Ts
			}
		}
		if !e.processExited(ctx, c.AssetID, guid, c.Pid, since) {
			continue
		}
		if n, err := e.DB.Containment.Update().Where(entcontainment.IDEQ(c.ID), entcontainment.StateEQ(entcontainment.StateProposed)).
			SetState(entcontainment.StateDeclined).SetEndedAt(now).ClearExpiresAt().
			SetReason(appendReasonOnce(c.Reason, "涉事进程已退出，自动作废")).Save(ctx); err != nil {
			return err
		} else if n > 0 {
			audit.System(ctx, e.DB, "containment_proposal_closed", c.ID.String(), fmt.Sprintf("kill_process PID %d：涉事进程已退出，自动作废", c.Pid))
		}
	}
	return nil
}

// Approve 组管理员批准待审批处置：按快路径同一流程下发（目标校验、熔断、租约），租约从批准时算起
func (e *Engine) Approve(ctx context.Context, c *ent.Containment, actor string) (*ent.Containment, error) {
	return e.ApproveFrom(ctx, c, actor, "")
}

// ApproveFrom 同 Approve，remote 是批准人当前请求的来源地址（飞书卡片上批准的没有）：不能把自己封在外面
func (e *Engine) ApproveFrom(ctx context.Context, c *ent.Containment, actor, remote string) (*ent.Containment, error) {
	return e.approve(ctx, c, actor, remote, nil)
}

// approve judged 是 AI 判断网关封锁时看到的封锁点配置，见 reserveGateway
func (e *Engine) approve(ctx context.Context, c *ent.Containment, actor, remote string, judged *ent.Gateway) (*ent.Containment, error) {
	if c.State != entcontainment.StateProposed || c.ExpiresAt == nil || !c.ExpiresAt.After(e.now()) {
		return nil, ErrNotProposed
	}
	if External(c.Kind) {
		return e.approveBlock(ctx, c, actor, remote)
	}
	if timedBlock(c) {
		return e.approveGateway(ctx, c, actor, remote, judged)
	}
	host, err := e.DB.Asset.Get(ctx, c.AssetID)
	if err != nil {
		return nil, err
	}
	al, err := e.DB.Alert.Get(ctx, c.AlertID)
	if err != nil {
		return nil, err
	}
	a := action{asset: host, kind: c.Kind, target: c.Target, pid: c.Pid, role: string(c.Role), why: c.Reason + "；" + actor + " 批准"}
	cmdID := initialCommandID(c.AlertID, c.Key)
	req, skip, err := e.request(ctx, a, cmdID, c.IncidentID, al.Ts)
	if err != nil {
		return nil, err
	}
	if skip != "" {
		return e.closeProposal(ctx, c, entcontainment.StateSkipped, a.why+"；"+skip, actor)
	}
	var finished *ent.Containment
	var pending *ent.Containment
	if err := e.withFuseLock(ctx, func() error {
		busy, err := e.DB.Containment.Query().Where(entcontainment.KeyEQ(c.Key), entcontainment.IDNEQ(c.ID),
			entcontainment.StateIn(entcontainment.StatePending, entcontainment.StateActive)).Exist(ctx)
		if err != nil {
			return err
		}
		if busy {
			finished, err = e.closeProposal(ctx, c, entcontainment.StateDeclined, a.why+"；同一处置已在生效，不重复下发", actor)
			return err
		}
		held, err := e.fuse(ctx, a)
		if err != nil {
			return err
		}
		if held != "" {
			finished, err = e.closeProposal(ctx, c, entcontainment.StateHeld, a.why+"；"+held, actor)
			return err
		}
		upd := e.DB.Containment.Update().Where(entcontainment.IDEQ(c.ID), entcontainment.StateEQ(entcontainment.StateProposed)).
			SetState(entcontainment.StatePending).SetCommandID(cmdID).SetReason(a.why).SetDecidedBy(actor)
		// 租约就设到期、否则清掉审批期限；同一 update 里 Clear 再 Set 会让 PG 报重复赋值
		if _, lease := leases[a.kind]; lease {
			upd.SetExpiresAt(e.now().Add(get(e.TTL)))
		} else {
			upd.ClearExpiresAt()
		}
		n, err := upd.Save(ctx)
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotProposed
		}
		pending, err = e.DB.Containment.Get(ctx, c.ID)
		return err
	}); err != nil {
		return nil, err
	}
	if finished != nil {
		return finished, nil
	}
	if err := e.dispatch(ctx, pending, a, req, c.AlertID); err != nil {
		return nil, err
	}
	// 批准的是公网封锁就连同边界一起；边界那条按快路径同一流程自动执行
	edge, err := e.edgeActions(ctx, a)
	if err != nil {
		return nil, err
	}
	for _, ea := range edge {
		ea.why = c.Reason + "；" + actor + " 批准后在边界网关 " + ea.asset.Hostname + " 一并封锁"
		if err := e.decide(ctx, al, nil, ea, e.now()); err != nil {
			return nil, err
		}
	}
	return e.DB.Containment.Get(ctx, c.ID)
}

// closeProposal 待审批处置批准时没能执行：按 state 结束并记下批准人
func (e *Engine) closeProposal(ctx context.Context, c *ent.Containment, state entcontainment.State, reason, actor string) (*ent.Containment, error) {
	n, err := e.DB.Containment.Update().Where(entcontainment.IDEQ(c.ID), entcontainment.StateEQ(entcontainment.StateProposed)).
		SetState(state).SetReason(reason).SetDecidedBy(actor).SetEndedAt(e.now()).ClearExpiresAt().Save(ctx)
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, ErrNotProposed
	}
	return e.DB.Containment.Get(ctx, c.ID)
}

// Decline 组管理员驳回待审批处置
func (e *Engine) Decline(ctx context.Context, c *ent.Containment, actor, reason string) (*ent.Containment, error) {
	why := c.Reason + "；" + actor + " 驳回"
	if reason != "" {
		why += "：" + reason
	}
	n, err := e.DB.Containment.Update().Where(entcontainment.IDEQ(c.ID), entcontainment.StateEQ(entcontainment.StateProposed)).
		SetState(entcontainment.StateDeclined).SetDecidedBy(actor).SetEndedAt(e.now()).ClearExpiresAt().SetReason(why).Save(ctx)
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, ErrNotProposed
	}
	return e.DB.Containment.Get(ctx, c.ID)
}

const (
	proposalNotifiedKey = "containment.proposal_notified"
	// 每轮 Tick 最多发送的事件数，余下留待下一轮继续，避免单轮积压拉长处置周期
	maxProposalNoticesPerTick = 3
)

// notifyPendingProposals 按当前状态统一处理恶意待审批提议的首发、重试与改判补发：
// 初次查询仅用来确定候选事件并清理已离开 proposed 的旧记录；进入每个事件发送前重读事件与提议，
// 仅对仍处于活跃态、结论为恶意且仍有未通知提议的事件发送，每轮至多发 3 个事件，失败即停、下轮再来。
func (e *Engine) notifyPendingProposals(ctx context.Context) error {
	if e.Notify == nil {
		return nil
	}
	now := e.now()
	rows, err := e.DB.Containment.Query().
		Where(
			entcontainment.StateEQ(entcontainment.StateProposed),
			entcontainment.SignalEQ(SignalVerdict),
			entcontainment.IncidentIDNotNil(),
			entcontainment.ExpiresAtGT(now),
		).
		Order(ent.Asc(entcontainment.FieldCreatedAt), ent.Asc(entcontainment.FieldID)).
		All(ctx)
	if err != nil {
		return err
	}
	notified, err := e.loadProposalNotified(ctx)
	if err != nil {
		return err
	}
	active := make(map[uuid.UUID]bool, len(rows))
	for _, c := range rows {
		active[c.ID] = true
	}
	pruned := false
	for id := range notified {
		if !active[id] {
			delete(notified, id)
			pruned = true
		}
	}
	var candidateIDs []uuid.UUID
	for _, c := range rows {
		if notified[c.ID] {
			continue
		}
		if !slices.Contains(candidateIDs, *c.IncidentID) {
			candidateIDs = append(candidateIDs, *c.IncidentID)
		}
	}
	if len(candidateIDs) == 0 {
		if pruned {
			return e.saveProposalNotified(ctx, notified)
		}
		return nil
	}
	incs, err := e.DB.Incident.Query().
		Where(incident.IDIn(candidateIDs...), activeVerdictIncidents()).
		All(ctx)
	if err != nil {
		return err
	}
	malicious := map[uuid.UUID]bool{}
	for _, inc := range incs {
		var v verdictOf
		if json.Unmarshal(inc.AiVerdict, &v) == nil && v.Verdict == "malicious" {
			malicious[inc.ID] = true
		}
	}
	sent := 0
	for _, id := range candidateIDs {
		if !malicious[id] {
			continue
		}
		if sent >= maxProposalNoticesPerTick {
			break
		}
		// 发送前重读事件与提议，防止初次查询后事件已结案/改判或提议已被批准/驳回/过期
		inc, err := e.DB.Incident.Query().
			Where(incident.IDEQ(id), activeVerdictIncidents()).
			Only(ctx)
		if ent.IsNotFound(err) {
			continue
		}
		if err != nil {
			return err
		}
		var v verdictOf
		if json.Unmarshal(inc.AiVerdict, &v) != nil || v.Verdict != "malicious" {
			continue
		}
		fresh, err := e.DB.Containment.Query().
			Where(
				entcontainment.IncidentIDEQ(id),
				entcontainment.StateEQ(entcontainment.StateProposed),
				entcontainment.SignalEQ(SignalVerdict),
				entcontainment.ExpiresAtGT(e.now()),
			).
			Order(ent.Asc(entcontainment.FieldCreatedAt), ent.Asc(entcontainment.FieldID)).
			All(ctx)
		if err != nil {
			return err
		}
		var toSend []*ent.Containment
		for _, c := range fresh {
			if !notified[c.ID] {
				toSend = append(toSend, c)
			}
		}
		if len(toSend) == 0 {
			continue
		}
		external, err := e.DB.Incident.Query().Where(incident.IDEQ(id), review.External()).Exist(ctx)
		if err != nil {
			return err
		}
		noticeTitle, body := e.formatProposalNotice(ctx, inc, v, external, toSend)
		if err := e.Notify(ctx, noticeTitle, body, "/containment"); err != nil {
			return err
		}
		for _, c := range toSend {
			notified[c.ID] = true
		}
		if err := e.saveProposalNotified(ctx, notified); err != nil {
			return err
		}
		pruned = false
		sent++
	}
	if pruned {
		return e.saveProposalNotified(ctx, notified)
	}
	return nil
}

func (e *Engine) formatProposalNotice(ctx context.Context, inc *ent.Incident, v verdictOf, external bool, proposed []*ent.Containment) (string, string) {
	incTitle := title(inc)
	var head strings.Builder
	if v.Confidence > 0 {
		fmt.Fprintf(&head, "事件「%s」研判为恶意（置信度 %d%%）", incTitle, v.Confidence)
	} else {
		fmt.Fprintf(&head, "事件「%s」研判为恶意", incTitle)
	}
	if external {
		head.WriteString("；含第三方连接器或 AV 扫描集成未核实内容，须人工批准")
	}
	lines := make([]string, 0, len(proposed))
	for _, c := range proposed {
		lines = append(lines, e.formatProposalLine(ctx, c))
	}
	body := head.String() + "\n\n" + strings.Join(lines, "\n") + "\n\n逾期自动作废，不默认执行。"
	return "处置待审批：" + incTitle, body
}

func (e *Engine) formatProposalLine(ctx context.Context, c *ent.Containment) string {
	host, hostErr := e.DB.Asset.Get(ctx, c.AssetID)
	hostname := c.AssetID.String()
	if hostErr == nil {
		hostname = host.Hostname
	}
	var ev *ent.Event
	var doc eventDoc
	if al, err := e.DB.Alert.Get(ctx, c.AlertID); err == nil {
		if got, err := e.eventOf(ctx, al); err == nil && got != nil {
			ev = got
			_ = json.Unmarshal(ev.Raw, &doc)
		}
	}
	deadline := e.now().Add(get(e.Verdicts).ProposalTTL)
	if c.ExpiresAt != nil {
		deadline = *c.ExpiresAt
	}
	until := formatDisplayTime(deadline)
	lease := leaseDurationText(get(e.TTL))
	switch c.Kind {
	case "kill_process":
		target := fmt.Sprintf("%s PID %d", hostname, c.Pid)
		if doc.Process.Name != "" {
			target = fmt.Sprintf("%s 进程 %s（PID %d）", hostname, doc.Process.Name, c.Pid)
		}
		exited := false
		if ev != nil && ev.ClassUID == 1007 {
			if doc.ActivityID == 2 {
				exited = true
			} else if hostErr == nil && ev.ProcessGUID != nil && e.SQL != nil {
				exited = e.processExited(ctx, host.ID, *ev.ProcessGUID, doc.Process.PID, ev.Ts)
			}
		}
		impact := "若仍在运行则终止（可能已退出，按身份核对）"
		if exited {
			impact = "涉事进程已退出，无需终止"
		}
		return fmt.Sprintf("· 结束进程｜%s｜%s｜截止 %s", target, impact, until)
	case "isolate_container":
		label := c.Target
		if doc.Container.UID == c.Target {
			label = container{doc.Container.UID, doc.Container.Name}.label()
		}
		return fmt.Sprintf("· 隔离容器｜%s 容器 %s｜断容器网，不影响宿主机（%s）｜截止 %s", hostname, label, lease, until)
	case "quarantine_file":
		return fmt.Sprintf("· 隔离文件｜%s 文件 %s｜移入隔离区，需人工恢复｜截止 %s", hostname, c.Target, until)
	case "isolate_host":
		return fmt.Sprintf("· 隔离主机｜%s｜断主机外网，仅留控制面与放行地址（%s）｜截止 %s", hostname, lease, until)
	case "block_network":
		if timedBlock(c) {
			return fmt.Sprintf("· 在网关封锁｜%s 封锁 %s｜全部网站都会挡住，批准后封 %d 小时，到期自行解封｜截止 %s", hostname, c.Target, c.BlockHours, until)
		}
		impact := fmt.Sprintf("阻断该主机通信（%s）", lease)
		if len(get(e.EdgeHosts)) > 0 {
			impact = fmt.Sprintf("阻断该主机，并按配置尝试边界网关（%s）", lease)
		}
		return fmt.Sprintf("· 封锁外部地址｜%s 封锁 %s｜%s｜截止 %s", hostname, c.Target, impact, until)
	case KindBlockAddress:
		label := hostname
		if x, err := e.DB.Executor.Get(ctx, ptr(c.ExecutorID)); err == nil {
			label = x.Label
		}
		return fmt.Sprintf("· 在 WAF 封锁｜%s 封锁 %s｜批准后封 %d 小时，到期自行解封｜截止 %s", label, c.Target, c.BlockHours, until)
	default:
		return fmt.Sprintf("· %s｜%s %s｜%s｜截止 %s", c.Kind, hostname, c.Target, c.Reason, until)
	}
}

func displayLoc() *time.Location {
	if triage.DisplayLocation != nil {
		return triage.DisplayLocation
	}
	return time.UTC
}

func formatDisplayTime(t time.Time) string {
	return t.In(displayLoc()).Format("01-02 15:04 (UTC-07:00)")
}

func leaseDurationText(d time.Duration) string {
	switch {
	case d <= 0:
		return "到期自动解除"
	case d >= 48*time.Hour && d%(24*time.Hour) == 0:
		return fmt.Sprintf("租约 %d 天，到期自动解除", int(d/(24*time.Hour)))
	case d >= time.Hour && d%time.Hour == 0:
		return fmt.Sprintf("租约 %d 小时，到期自动解除", int(d/time.Hour))
	default:
		return fmt.Sprintf("租约 %d 分钟，到期自动解除", max(1, int(d.Minutes())))
	}
}

func (e *Engine) loadProposalNotified(ctx context.Context) (map[uuid.UUID]bool, error) {
	row, err := e.DB.Setting.Get(ctx, proposalNotifiedKey)
	if ent.IsNotFound(err) {
		return map[uuid.UUID]bool{}, nil
	}
	if err != nil {
		return nil, err
	}
	var ids []uuid.UUID
	if err := json.Unmarshal(row.Value, &ids); err != nil {
		slog.Warn("待审批处置已通知记录损坏，按空集合重建", "err", err)
		return map[uuid.UUID]bool{}, nil
	}
	out := make(map[uuid.UUID]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out, nil
}

func (e *Engine) saveProposalNotified(ctx context.Context, notified map[uuid.UUID]bool) error {
	if len(notified) == 0 {
		_, err := e.DB.Setting.Delete().Where(setting.IDEQ(proposalNotifiedKey)).Exec(ctx)
		return err
	}
	ids := make([]uuid.UUID, 0, len(notified))
	for id := range notified {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b uuid.UUID) int { return strings.Compare(a.String(), b.String()) })
	value, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	n, err := e.DB.Setting.Update().Where(setting.IDEQ(proposalNotifiedKey)).SetValue(value).Save(ctx)
	if err == nil && n == 0 {
		err = e.DB.Setting.Create().SetID(proposalNotifiedKey).SetValue(value).Exec(ctx)
	}
	return err
}
