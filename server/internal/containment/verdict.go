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

// 作为处置依据的告警至少这个级别；首次出现这类低危观察不足以动手
const verdictMinSeverity = 3

// ErrNotProposed 不是待审批状态（已被处理、已过期或本来就不是提出的处置）
var ErrNotProposed = errors.New("这条处置不在待审批状态")

type verdictOf struct {
	Verdict    string `json:"verdict"`
	Confidence int    `json:"confidence"`
	// held 达到自动处置条件却只提出的原因，附在每条处置的理由后面
	held string
}

// reactVerdicts 回看窗口内研判过的事件，结论新于上次处理的才看
func (e *Engine) reactVerdicts(ctx context.Context) error {
	p := get(e.Verdicts)
	if p.ProposeConfidence <= 0 && !p.Auto {
		return nil
	}
	now := e.now()
	incidents, err := e.DB.Incident.Query().
		Where(incident.TriagedAtGTE(now.Add(-lookback)), incident.StatusIn("open", "triaged")).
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
	if auto {
		// 第三方连接器自报的内容伪造一条就能左右结论：只提出，由人批准，原因写进处置记录与通知。
		// 标记之外再查一遍告警，研判之后才并进来的、没有标记的旧结论也要挡住
		external, err := e.DB.Incident.Query().Where(incident.IDEQ(inc.ID), review.External()).Exist(ctx)
		if err != nil {
			return err
		}
		if external {
			auto, v.held = false, "，结论含第三方连接器提交的未核实内容，不自动执行，须人工批准"
		}
	}
	if !auto && (p.ProposeConfidence <= 0 || v.Confidence < p.ProposeConfidence) {
		return nil
	}
	steps, err := e.verdictPlan(ctx, inc, v, auto)
	if err != nil {
		return err
	}
	var proposed []*ent.Containment
	for _, s := range steps {
		if s.auto {
			if err := e.decideWithEdge(ctx, s.alert, nil, s.action, s.last); err != nil {
				return err
			}
			continue
		}
		c, err := e.propose(ctx, s.alert, s.action, s.last)
		if err != nil {
			return err
		}
		if c != nil {
			proposed = append(proposed, c)
		}
	}
	// 只有恶意事件的处置提议才即时推送；可疑事件的提议照常入库、可审批与超时作废，不推送打扰
	if v.Verdict == "malicious" && len(proposed) > 0 && e.Notify != nil {
		if err := e.notifyProposals(ctx, inc, proposed); err != nil {
			return err
		}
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
	alerts, err := e.DB.Alert.Query().
		Where(alert.IncidentIDEQ(inc.ID), alert.AssetIDNotNil(), alert.SeverityGTE(verdictMinSeverity),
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
			continue
		}
		for _, a := range e.evidenceActions(ctx, hp.host, hp.tier, ev, because) {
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
			// 认不出更小的处置对象：实验等级才自动隔离整机，生产只提出，核心不动
			if hp.tier == TierCore {
				continue
			}
			a := action{asset: hp.host, kind: "isolate_host", role: "host", alert: hp.alert,
				why: because + "，证据里认不出可单独处置的进程、容器或外部地址，隔离本机"}
			if len(e.AllowEndpoints) == 0 {
				a.skip = "未配置 ISOLATION_ALLOW，隔离后收不到解除指令"
			}
			hp.actions = append(hp.actions, a)
		}
		for _, a := range hp.actions {
			if len(steps) == maxVerdictActions {
				return steps, nil
			}
			auto := hp.auto && (a.kind != "isolate_host" || hp.tier == TierLab)
			steps = append(steps, verdictStep{alert: a.alert, action: a, last: lastOf(a.alert), auto: auto})
		}
	}
	return steps, nil
}

// evidenceActions 一条告警触发事件里能单独处置的对象：容器里的就隔离容器（不再结束其中的进程），
// 否则结束触发的进程；事件里的外部地址（出站的目的、入站与认证的来源）在本机封锁。内网地址不封：
// 纳管主机之间的处置交给快路径的确定性信号
func (e *Engine) evidenceActions(ctx context.Context, host *ent.Asset, tier string, ev *ent.Event, because string) []action {
	var doc eventDoc
	_ = json.Unmarshal(ev.Raw, &doc)
	var out []action
	external := ev.Source == connector.Source
	switch {
	case external:
		// 连接器报的进程与容器没有平台核实过的身份，不作为处置对象
	case doc.Container.UID != "" && doc.Container.Runtime == "docker":
		if tier != TierCore {
			out = append(out, action{asset: host, kind: "isolate_container", target: doc.Container.UID, role: "host",
				why: because + "，隔离涉事容器 " + container{doc.Container.UID, doc.Container.Name}.label()})
		}
	case ev.ClassUID == 1007 && ev.ProcessGUID != nil && doc.Process.PID > 1 && !e.exited(ctx, host, ev, doc):
		out = append(out, e.killProcess(host, ev, doc, "", because+"，结束涉事进程 "+doc.Process.Name))
	}
	peer := doc.Dst.IP
	if ev.ClassUID == 3002 || external && doc.Metadata.AssetRole == "destination" || !external && doc.Connection.Direction == "inbound" {
		peer = doc.Src.IP
	}
	if public(peer) {
		out = append(out, action{asset: host, kind: "block_network", target: peer, role: "host",
			why: because + "，封锁涉事外部地址 " + peer})
	}
	return out
}

// exited 涉事进程（原地 exec 过的取当前那个）的退出事件已经到了：结束它没有意义，不提。
// agent 不单独上报 2 秒内成功退出的进程，这类判断不了，照常处置；查询出错也照常处置
func (e *Engine) exited(ctx context.Context, host *ent.Asset, ev *ent.Event, doc eventDoc) bool {
	guid, err := e.execHead(ctx, host.ID, *ev.ProcessGUID, doc.Process.PID, ev.Ts)
	if err != nil {
		return false
	}
	var gone bool
	err = e.SQL.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM events WHERE asset_id=$1 AND class_uid=1007
  AND ts>=$2 AND ts<=$3 AND process_guid=$4 AND raw->>'activity_id'='2')`, host.ID, ev.Ts.Add(-time.Minute), e.now(), guid).Scan(&gone)
	return err == nil && gone
}

// public 公网地址才自动封：内网、回环、链路本地、组播都不是
func public(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && a.IsGlobalUnicast() && !a.IsPrivate() && !a.Is4In6() &&
		!netip.MustParsePrefix("100.64.0.0/10").Contains(a)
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
func (e *Engine) propose(ctx context.Context, al *ent.Alert, a action, last time.Time) (*ent.Containment, error) {
	if a.skip != "" {
		return nil, nil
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
		return nil, err
	}
	c, err := e.DB.Containment.Create().SetID(initialContainmentID(al.ID, key)).SetCreatedAt(e.now()).
		SetAssetID(a.asset.ID).SetNillableGroupID(a.asset.GroupID).
		SetKind(a.kind).SetTarget(a.target).SetPid(a.pid).SetKey(key).
		SetSignal(SignalVerdict).SetAlertID(al.ID).SetNillableIncidentID(al.IncidentID).
		SetRole(entcontainment.Role(a.role)).SetState(entcontainment.StateProposed).
		SetReason(a.why).SetExpiresAt(e.now().Add(get(e.Verdicts).ProposalTTL)).
		Save(ctx)
	if ent.IsConstraintError(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	audit.System(ctx, e.DB, "containment_proposed", al.ID.String(), a.asset.Hostname+" "+a.kind+" "+a.target+"："+a.why)
	return c, nil
}

// expireProposals 过了审批期限的作废，不默认执行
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
	return nil
}

// Approve 组管理员批准待审批处置：按快路径同一流程下发（目标校验、熔断、租约），租约从批准时算起
func (e *Engine) Approve(ctx context.Context, c *ent.Containment, actor string) (*ent.Containment, error) {
	if c.State != entcontainment.StateProposed || c.ExpiresAt == nil || !c.ExpiresAt.After(e.now()) {
		return nil, ErrNotProposed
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
	end := func(state entcontainment.State, reason string) (*ent.Containment, error) {
		n, err := e.DB.Containment.Update().Where(entcontainment.IDEQ(c.ID), entcontainment.StateEQ(entcontainment.StateProposed)).
			SetState(state).SetReason(reason).SetDecidedBy(actor).ClearExpiresAt().Save(ctx)
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return nil, ErrNotProposed
		}
		return e.DB.Containment.Get(ctx, c.ID)
	}
	if skip != "" {
		return end(entcontainment.StateSkipped, a.why+"；"+skip)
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
			finished, err = end(entcontainment.StateDeclined, a.why+"；同一处置已在生效，不重复下发")
			return err
		}
		held, err := e.fuse(ctx, a)
		if err != nil {
			return err
		}
		if held != "" {
			finished, err = end(entcontainment.StateHeld, a.why+"；"+held)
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
	proposalNoticeKey      = "containment.proposal_notices"
	proposalNotifyRetry    = time.Minute
	proposalNotifyMaxRetry = 5 * time.Minute
)

type pendingProposalNotice struct {
	IncidentID     uuid.UUID   `json:"incidentId"`
	ContainmentIDs []uuid.UUID `json:"containmentIds"`
	NextRetry      time.Time   `json:"nextRetry"`
	Attempts       int         `json:"attempts"`
}

func (e *Engine) notifyProposals(ctx context.Context, inc *ent.Incident, proposed []*ent.Containment) error {
	noticeTitle, body := e.formatProposalNotice(ctx, inc, proposed)
	if err := e.Notify(ctx, noticeTitle, body, "/containment"); err != nil {
		slog.Error("待审批处置推送失败，已记入重试队列", "incident", inc.ID, "err", err)
		return e.queueProposalNotice(ctx, inc.ID, proposed)
	}
	return nil
}

func (e *Engine) formatProposalNotice(ctx context.Context, inc *ent.Incident, proposed []*ent.Containment) (string, string) {
	incTitle := ""
	var v verdictOf
	if inc != nil {
		incTitle = title(inc)
		_ = json.Unmarshal(inc.AiVerdict, &v)
	}
	if incTitle == "" && len(proposed) > 0 && proposed[0].IncidentID != nil {
		incTitle = proposed[0].IncidentID.String()
	}
	var head strings.Builder
	if v.Confidence > 0 {
		fmt.Fprintf(&head, "事件「%s」研判为恶意（置信度 %d%%）", incTitle, v.Confidence)
	} else {
		fmt.Fprintf(&head, "事件「%s」研判为恶意", incTitle)
	}
	for _, c := range proposed {
		if strings.Contains(c.Reason, "第三方连接器") {
			head.WriteString("；含第三方连接器未核实内容，须人工批准")
			break
		}
	}

	lines := make([]string, 0, len(proposed))
	var deadline time.Time
	for _, c := range proposed {
		lines = append(lines, e.formatProposalLine(ctx, c))
		if c.ExpiresAt != nil && (deadline.IsZero() || c.ExpiresAt.Before(deadline)) {
			deadline = *c.ExpiresAt
		}
	}
	if deadline.IsZero() {
		deadline = e.now().Add(get(e.Verdicts).ProposalTTL)
	}
	body := head.String() + "\n\n" + strings.Join(lines, "\n") +
		"\n\n审批截止：" + formatDisplayTime(deadline) + "，逾期自动作废，不默认执行。"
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
				exited = e.exited(ctx, host, ev, doc)
			}
		}
		impact := "若进程仍在运行将立即终止（短命进程可能已退出，下发时按进程身份核对，不会误杀其他进程）"
		if exited {
			impact = "涉事进程已退出，无需再终止（批准后不会误杀其他进程）"
		}
		return fmt.Sprintf("· 动作：结束进程｜目标：%s｜影响：%s", target, impact)
	case "isolate_container":
		label := c.Target
		if doc.Container.UID == c.Target {
			label = container{doc.Container.UID, doc.Container.Name}.label()
		}
		return fmt.Sprintf("· 动作：隔离容器｜目标：%s 容器 %s｜影响：切断该容器网络，宿主机与其他容器不受影响（%s）", hostname, label, lease)
	case "isolate_host":
		return fmt.Sprintf("· 动作：隔离主机｜目标：%s｜影响：切断该主机除平台控制面与放行地址外的全部网络（%s）", hostname, lease)
	case "block_network":
		scope := "该主机"
		if len(get(e.EdgeHosts)) > 0 {
			scope = "该主机及边界网关"
		}
		return fmt.Sprintf("· 动作：封锁外部地址｜目标：%s 封锁 %s｜影响：阻断%s与该地址通信（%s）", hostname, c.Target, scope, lease)
	default:
		return fmt.Sprintf("· 动作：%s｜目标：%s %s｜影响：%s", c.Kind, hostname, c.Target, c.Reason)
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
		return fmt.Sprintf("批准后生效 %d 天，到期自动解除", int(d/(24*time.Hour)))
	case d >= time.Hour && d%time.Hour == 0:
		return fmt.Sprintf("批准后生效 %d 小时，到期自动解除", int(d/time.Hour))
	default:
		return fmt.Sprintf("批准后生效 %d 分钟，到期自动解除", max(1, int(d.Minutes())))
	}
}

func proposalRetryDelay(attempts int) time.Duration {
	delay := proposalNotifyRetry
	for i := 1; i < attempts && delay < proposalNotifyMaxRetry; i++ {
		delay *= 2
	}
	if delay > proposalNotifyMaxRetry {
		return proposalNotifyMaxRetry
	}
	return delay
}

func (e *Engine) loadProposalNotices(ctx context.Context) ([]pendingProposalNotice, error) {
	row, err := e.DB.Setting.Get(ctx, proposalNoticeKey)
	if ent.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var list []pendingProposalNotice
	if err := json.Unmarshal(row.Value, &list); err != nil {
		slog.Warn("待审批处置重试队列损坏，已忽略", "err", err)
		return nil, nil
	}
	return list, nil
}

func (e *Engine) saveProposalNotices(ctx context.Context, list []pendingProposalNotice) error {
	if len(list) == 0 {
		_, err := e.DB.Setting.Delete().Where(setting.IDEQ(proposalNoticeKey)).Exec(ctx)
		return err
	}
	value, err := json.Marshal(list)
	if err != nil {
		return err
	}
	n, err := e.DB.Setting.Update().Where(setting.IDEQ(proposalNoticeKey)).SetValue(value).Save(ctx)
	if err == nil && n == 0 {
		err = e.DB.Setting.Create().SetID(proposalNoticeKey).SetValue(value).Exec(ctx)
	}
	return err
}

func (e *Engine) queueProposalNotice(ctx context.Context, incidentID uuid.UUID, proposed []*ent.Containment) error {
	list, err := e.loadProposalNotices(ctx)
	if err != nil {
		return err
	}
	next := e.now().Add(proposalNotifyRetry)
	idx := slices.IndexFunc(list, func(p pendingProposalNotice) bool { return p.IncidentID == incidentID })
	if idx < 0 {
		ids := make([]uuid.UUID, 0, len(proposed))
		for _, c := range proposed {
			ids = append(ids, c.ID)
		}
		list = append(list, pendingProposalNotice{IncidentID: incidentID, ContainmentIDs: ids, NextRetry: next, Attempts: 1})
	} else {
		for _, c := range proposed {
			if !slices.Contains(list[idx].ContainmentIDs, c.ID) {
				list[idx].ContainmentIDs = append(list[idx].ContainmentIDs, c.ID)
			}
		}
		list[idx].NextRetry = next
		list[idx].Attempts = 1
	}
	return e.saveProposalNotices(ctx, list)
}

// retryProposalNotices 补发此前因 Webhook 故障未能送达的恶意事件待审批处置通知。
// 只重发仍处于 proposed 且尚未过期的提议，已批准、驳回或过期的自动清除。
func (e *Engine) retryProposalNotices(ctx context.Context) error {
	if e.Notify == nil {
		return nil
	}
	list, err := e.loadProposalNotices(ctx)
	if err != nil || len(list) == 0 {
		return err
	}
	now := e.now()
	var remain []pendingProposalNotice
	changed := false
	for _, item := range list {
		if item.NextRetry.After(now) {
			remain = append(remain, item)
			continue
		}
		rows, err := e.DB.Containment.Query().
			Where(entcontainment.IDIn(item.ContainmentIDs...), entcontainment.StateEQ(entcontainment.StateProposed), entcontainment.ExpiresAtGT(now)).
			Order(ent.Asc(entcontainment.FieldCreatedAt)).All(ctx)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			changed = true
			continue
		}
		inc, err := e.DB.Incident.Get(ctx, item.IncidentID)
		if err != nil && !ent.IsNotFound(err) {
			return err
		}
		noticeTitle, body := e.formatProposalNotice(ctx, inc, rows)
		if err := e.Notify(ctx, noticeTitle, body, "/containment"); err != nil {
			slog.Error("待审批处置补发失败，稍后再试", "incident", item.IncidentID, "attempts", item.Attempts+1, "err", err)
			item.Attempts++
			item.NextRetry = now.Add(proposalRetryDelay(item.Attempts))
			remain = append(remain, item)
			changed = true
			continue
		}
		changed = true
	}
	if !changed {
		return nil
	}
	return e.saveProposalNotices(ctx, remain)
}
