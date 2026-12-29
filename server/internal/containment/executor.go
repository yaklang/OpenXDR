package containment

// 外部执行器（WAF）：在入口封单个公网 IP。平台不连执行器，由它用集成令牌来取任务、报结果。
//
//   - block_address 指令只从 approveBlock 产生：默认由人批准，执行器开了 ai_approve 的由 AI 审计员逐条批准（blockreview.go）。
//     快路径、边界联动与自动处置都到不了这里（decide 直接拒绝这个动作）
//   - 指令带 executor_id，从不进 agent 的 Hub；领取、超时、回执、解除、到期各自用条件更新，多节点同时来抢也只有一个成功
//   - 封锁的到期时间随任务一起签名下发，执行器自己到点解封，平台到点只收记录，不续期也不请 AI 复核
//   - 回执只是对方的说法：不算处置成功的证据，不能让事件结案（closurereview）

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	entsql "entgo.io/ent/dialect/sql"
	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/alert"
	entasset "openxdr/server/ent/asset"
	"openxdr/server/ent/auditlog"
	entcommand "openxdr/server/ent/command"
	entcontainment "openxdr/server/ent/containment"
	"openxdr/server/ent/event"
	"openxdr/server/ent/executor"
	"openxdr/server/ent/fact"
	entintegration "openxdr/server/ent/integration"
	"openxdr/server/ent/integrationgroup"
	"openxdr/server/ent/predicate"
	"openxdr/server/internal/alertscope"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/clockskew"
	"openxdr/server/internal/commandgate"
	"openxdr/server/internal/connector"
	"openxdr/server/internal/decoy"
	"openxdr/server/internal/facts"
	"openxdr/server/internal/response"
)

const (
	KindBlockAddress   = "block_address"
	KindUnblockAddress = "unblock_address"
	// SignalManual 组管理员在事件页手动提出的封锁在 containments.signal 里的标记
	SignalManual = "manual"

	// DefaultBlockHours 自动提出的封锁时长
	DefaultBlockHours = 4

	// 签发后这么久没人取就作废；取走后这么久没回执记结果未知，不自动重发
	executorClaimWindow   = 5 * time.Minute
	executorReceiptWindow = 2 * time.Minute
	// ExecutorOnlineWindow 最近这么久内来取过任务算在线：长轮询最多 10 秒一次
	ExecutorOnlineWindow = time.Minute
	maxClaimedActions    = 10

	// 每组每小时批准与同时生效的上限，独立于自主响应的熔断
	maxBlocksPerHour = 10
	maxBlocksActive  = 50

	maxActionReason  = 120
	maxReceiptDetail = 500
)

// executorSignContext 与 agent 指令签名用同一把私钥，前缀不同，两种签名不能互相冒用
const executorSignContext = "openxdr-action-v1\x00"

// scopeEvents 与 integration.ScopeEvents 相同；那个包引用本包，不能反过来引
const scopeEvents = "events:write"

// BlockHours 可选的封锁时长（小时）
var BlockHours = []int{1, 4, 12, 24}

var (
	// ErrExecutorOff 没开执行器响应、集成没配执行器或执行器已停用
	ErrExecutorOff = errors.New("外部执行器未启用")
	// ErrExecutorUnavailable 执行器现在不能接任务，待审批的封锁保持原样
	ErrExecutorUnavailable = errors.New("执行器不可用")
	// ErrBlockRejected 这个地址不能封，或已经有同样的封锁
	ErrBlockRejected    = errors.New("不能提出封锁")
	ErrActionNotFound   = errors.New("任务不存在或不属于这个执行器")
	ErrReceiptConflict  = errors.New("任务已有不同的结果，或还没有被取走")
	ErrReceiptInvalid   = errors.New("回执无效")
	receiptCode         = regexp.MustCompile(`^[a-z_]{1,40}$`)
	receiptSuccessCodes = map[string][]string{
		KindBlockAddress:   {"applied", "already_blocked"},
		KindUnblockAddress: {"removed", "already_absent"},
	}
	receiptText = map[string]string{
		"allowlisted":         "地址在执行器的白名单里",
		"proxy_not_confirmed": "执行器没有确认访客直连本机，封锁可能误伤代理后面的所有人",
		"no_site":             "执行器上没有配置网站",
		"not_enforced":        "网站没有处于拦截模式，封了也不会拦",
		"capacity":            "执行器的名单已满",
		"expired":             "任务到执行器时已过期",
		"wrong_executor":      "任务不是发给这个执行器的",
		"internal":            "执行器内部错误",
	}
)

// Approved 批准真的生效了：进入待执行、生效或已执行。跳过、挂起、重复与下发失败都不算
func Approved(c *ent.Containment) bool {
	return c != nil && slices.Contains([]entcontainment.State{entcontainment.StatePending, entcontainment.StateActive, entcontainment.StateExecuted}, c.State)
}

// External 在外部执行器上执行的处置
func External(kind string) bool { return kind == KindBlockAddress }

// ParseBlockAddress 单个公网 IP 的规范写法；网段、域名、带区域或内网地址都不行
func ParseBlockAddress(s string) (string, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || a.Zone() != "" {
		return "", fmt.Errorf("%w：只能封单个 IP 地址", ErrBlockRejected)
	}
	if a = a.Unmap(); !public(a.String()) {
		return "", fmt.Errorf("%w：%s 不是公网地址", ErrBlockRejected, a)
	}
	return a.String(), nil
}

// protectedAddress 不能封的地址，返回原因。批准与下发两个时刻各查一次；approver 是批准人，remote 是其当前请求的地址。
// 批准的是 AI 审计员时没有「自己的地址」，改为护住所有人最近登录平台用过的地址
func (e *Engine) protectedAddress(ctx context.Context, db *ent.Client, host *ent.Asset, address, approver, remote string) (string, error) {
	if canonical, err := ParseBlockAddress(address); err != nil || canonical != address {
		return address + " 不是规范的公网 IP", nil
	}
	ip := netip.MustParseAddr(address)
	for _, p := range response.ProtectedAddrs(e.AllowEndpoints) {
		if p.Unmap() == ip {
			return address + " 是平台自身地址或隔离放行地址（ISOLATION_ALLOW）", nil
		}
	}
	ref, err := managedChannel(ctx, db, host, address)
	if err != nil {
		return "", err
	}
	if ref != "" {
		return address + " 是已登记的管理通道（" + ref + "）", nil
	}
	if approver == "" {
		return "", nil
	}
	// 登录会话最长 7 天。只认成功登录与批准动作：登录失败也记审计，攻击者填个管理员用户名就能让自己封不掉
	logins := db.AuditLog.Query().Where(auditlog.ActionIn("login", "containment_approved"), auditlog.TsGTE(time.Now().Add(-7*24*time.Hour)))
	who := "平台用户最近的登录地址"
	if approver != commandgate.ReviewerActor {
		logins.Where(auditlog.UsernameEQ(approver))
		who = "批准人 " + approver + " 的登录地址"
	}
	remotes, err := logins.Unique(true).Select(auditlog.FieldRemoteAddr).Strings(ctx)
	if err != nil {
		return "", err
	}
	for _, r := range append(remotes, remote) {
		if a, err := netip.ParseAddr(r); err == nil && a.Unmap() == ip {
			return address + " 是" + who, nil
		}
	}
	return "", nil
}

// AddressOwners 平台登记过的地址归属（owner:ip: 事实），批准时提醒。一次请求读一次，逐个地址比对
type AddressOwners []*ent.Fact

func LoadAddressOwners(ctx context.Context, db *ent.Client) (AddressOwners, error) {
	return db.Fact.Query().Where(facts.Live(time.Now()), fact.SubjectHasPrefix("owner:ip:")).All(ctx)
}

// Of 地址在这个组里（含全局事实）登记的归属，没有返回空
func (o AddressOwners) Of(group *uuid.UUID, address string) string {
	for _, f := range o {
		if (f.GroupID == nil || group != nil && *f.GroupID == *group) && facts.Covers(strings.TrimPrefix(f.Subject, "owner:ip:"), address) {
			return facts.Ref("F", f.ID) + " " + f.Content
		}
	}
	return ""
}

// ExecutorOnline 执行器最近来取过任务
func ExecutorOnline(x *ent.Executor) bool {
	return x.LastSeenAt != nil && time.Since(*x.LastSeenAt) < ExecutorOnlineWindow
}

// 不能批准的原因码，控制台按码翻译
const (
	ExecutorOff      = "off"
	ExecutorDisabled = "disabled"
	ExecutorOffline  = "offline"
	ExecutorRemoved  = "removed"
)

var executorReasons = map[string]string{
	ExecutorOff:      "未开启 EXECUTOR_RESPONSE_ENABLED",
	ExecutorDisabled: "执行器已停用",
	ExecutorOffline:  "执行器离线，最近一分钟没有来取任务",
	ExecutorRemoved:  "执行器配置已删除",
}

// ExecutorReady 现在能不能批准交给它的封锁，不能就返回原因码。x 为空表示配置已删除，e 为空表示没开响应
func (e *Engine) ExecutorReady(x *ent.Executor) string {
	switch {
	case x == nil:
		return ExecutorRemoved
	case e == nil || !e.ExecutorsEnabled:
		return ExecutorOff
	case !x.Enabled:
		return ExecutorDisabled
	case !ExecutorOnline(x):
		return ExecutorOffline
	}
	return ""
}

// guarded 被保护的主机还在执行器所在的组里、没下线
func guarded(x *ent.Executor, host *ent.Asset) bool {
	return host.ID == x.AssetID && host.RetiredAt == nil && host.GroupID != nil && *host.GroupID == x.GroupID
}

// fromSource 事件里远端是不是连接的发起方：认证事件、落在目的主机上的外部告警、第一方入站连接。
// 装在主机上的设备（WAF）报的告警常只有来源、按 device 归到主机：没有别的目的地址、来源也不是主机自己，就是外面打进来的
func fromSource(host *ent.Asset, ev *ent.Event, doc eventDoc) bool {
	if ev.ClassUID == 3002 {
		return true
	}
	if ev.Source != connector.Source && ev.Source != "av" {
		return doc.Connection.Direction == "inbound"
	}
	switch doc.Metadata.AssetRole {
	case "destination":
		return true
	case "device":
		return doc.Src.IP != "" && !ownAddress(host, doc.Src.IP) && (doc.Dst.IP == "" || ownAddress(host, doc.Dst.IP))
	}
	return false
}

// fromDevice 主机前面的设备（WAF）看到的公网来源打进来
func fromDevice(host *ent.Asset, ev *ent.Event) bool {
	var doc eventDoc
	_ = json.Unmarshal(ev.Raw, &doc)
	return ev.Source == connector.Source && doc.Metadata.AssetRole == "device" && public(doc.Src.IP) && fromSource(host, ev, doc)
}

// hasExecutor 主机前面有启用的执行器，公网来源由它封
func (e *Engine) hasExecutor(ctx context.Context, asset uuid.UUID) (bool, error) {
	if !e.ExecutorsEnabled {
		return false, nil
	}
	return e.DB.Executor.Query().Where(executor.EnabledEQ(true), executor.AssetIDEQ(asset)).Exist(ctx)
}

// reportedBy 执行器所在的那台 WAF 自己报的告警。同一个集成也可能交 AV 结论，那不算
func reportedBy(x *ent.Executor) predicate.Alert {
	return alert.And(alert.IntegrationIDEQ(*x.AlertIntegrationID), alert.GroupIDEQ(x.GroupID), alert.HasEventWith(event.SourceEQ(connector.Source)))
}

// notAtWAF 去掉各台 WAF 自己报的告警：攻击止步于 WAF 或经它转来，来源在它上面封；主机看到的来源是 WAF，不必动主机
func (e *Engine) notAtWAF(ctx context.Context) (predicate.Alert, error) {
	all := func(*entsql.Selector) {}
	if !e.ExecutorsEnabled {
		return all, nil
	}
	rows, err := e.DB.Executor.Query().Where(executor.EnabledEQ(true), executor.AlertIntegrationIDNotNil()).All(ctx)
	if err != nil || len(rows) == 0 {
		return all, err
	}
	var at []predicate.Alert
	for _, x := range rows {
		at = append(at, reportedBy(x))
	}
	return alert.Not(alert.Or(at...)), nil
}

// groupAddress 是不是本组在册主机自己的地址。不看事件上的归属：归属先认 device，迟到的事件也不归属
func (e *Engine) groupAddress(ctx context.Context, group uuid.UUID, ip string) (bool, error) {
	hosts, err := e.DB.Asset.Query().Where(entasset.GroupIDEQ(group), entasset.RetiredAtIsNil()).Select(entasset.FieldID, entasset.FieldIPAddrs).All(ctx)
	return slices.ContainsFunc(hosts, func(h *ent.Asset) bool { return ownAddress(h, ip) }), err
}

func ownAddress(host *ent.Asset, ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && slices.ContainsFunc(host.IPAddrs, func(s string) bool {
		own, err := netip.ParseAddr(s)
		return err == nil && own.Unmap() == a.Unmap()
	})
}

// proposeBlocks 研判为恶意的事件里，落在执行器所保护主机上的告警来自公网：提出在执行器上封锁来源。
// 只提出：由人批准，执行器开了 ai_approve 的交 AI 审计员
func (e *Engine) proposeBlocks(ctx context.Context, inc *ent.Incident, because string) error {
	if !e.ExecutorsEnabled {
		return nil
	}
	var hosts, sources []uuid.UUID
	if err := e.DB.Alert.Query().Where(alert.IncidentIDEQ(inc.ID), alert.AssetIDNotNil()).
		Unique(true).Select(alert.FieldAssetID).Scan(ctx, &hosts); err != nil {
		return err
	}
	if err := e.DB.Alert.Query().Where(alert.IncidentIDEQ(inc.ID), alert.IntegrationIDNotNil()).
		Unique(true).Select(alert.FieldIntegrationID).Scan(ctx, &sources); err != nil {
		return err
	}
	executors, err := e.DB.Executor.Query().Where(executor.EnabledEQ(true),
		executor.Or(executor.AssetIDIn(hosts...), executor.AlertIntegrationIDIn(sources...))).All(ctx)
	if err != nil {
		return err
	}
	for _, x := range executors {
		host, err := e.DB.Asset.Get(ctx, x.AssetID)
		if err != nil {
			return err
		}
		scope := alert.AssetIDEQ(x.AssetID)
		if x.AlertIntegrationID != nil {
			scope = alert.Or(scope, reportedBy(x))
		}
		alerts, err := e.DB.Alert.Query().
			Where(alert.IncidentIDEQ(inc.ID), scope, alert.SeverityGTE(verdictMinSeverity),
				alert.CommandIDIsNil(), alert.AutomationIDIsNil(), alert.HealthcheckEQ(false),
				alert.Not(alert.RuleIDHasPrefix(decoy.ObservationRulePrefix))).
			Order(ent.Desc(alert.FieldSeverity), ent.Desc(alert.FieldTs)).
			Limit(50).All(ctx)
		if err != nil {
			return err
		}
		events, err := e.eventsOf(ctx, alerts)
		if err != nil {
			return err
		}
		seen := map[string]bool{}
		ai, err := e.AIBlocks(ctx, x)
		if err != nil {
			return err
		}
		ai = ai && (inc.Work == nil || !inc.Work.ManualLock)
		for _, al := range alerts {
			if len(seen) == maxVerdictActions {
				break
			}
			ev := events[ptr(al.EventID)]
			if ev == nil {
				continue
			}
			var doc eventDoc
			_ = json.Unmarshal(ev.Raw, &doc)
			address, err := ParseBlockAddress(doc.Src.IP)
			if err != nil || seen[address] {
				continue
			}
			signal := SignalVerdict
			if ai {
				signal = SignalAIReview
			}
			if ev.Source == connector.Source && x.AlertIntegrationID != nil && ptr(al.IntegrationID) == *x.AlertIntegrationID {
				// 来源是自己的主机，是自己人往外打，不是访客
				if own, err := e.groupAddress(ctx, x.GroupID, address); err != nil {
					return err
				} else if own {
					continue
				}
				if !strings.HasPrefix(al.RuleID, connector.RulePrefix) {
					signal = SignalVerdict // 平台规则的告警不按来源分开，次数说明不了这个地址
				}
			} else if !fromSource(host, ev, doc) {
				continue
			} else if ev.Source == connector.Source || ev.Source == "av" {
				signal = SignalVerdict // 不是这台 WAF 报的第三方内容，别人伪造一条就能让 AI 封掉任意地址：照旧由人批准
			}
			seen[address] = true
			why := because + "，在 " + x.Label + " 封锁来源 " + address
			if len(connector.ForwardedFor(ev.Raw)) > 0 {
				why += "（请求带代理转发头，这个地址可能是代理，封锁会误伤代理后面的其他人）"
			}
			_, err = e.proposeBlock(ctx, wafPoint(x), al, address, DefaultBlockHours, signal, why)
			if errors.Is(err, errBlockQueueFull) {
				// WAF 自己报的，扫描循环会接着提；平台自己采集到的只有这一次机会，改由人批准
				if err = nil; ev.Source != connector.Source {
					_, err = e.proposeBlock(ctx, wafPoint(x), al, address, DefaultBlockHours, SignalVerdict, why)
				}
			}
			if err != nil && !errors.Is(err, ErrBlockRejected) {
				return err
			}
		}
	}
	return nil
}

// proposeBlock 记一条待审批的封锁。同地址已有待审批或生效中的不重复提；
// 自动提出的还要求这条告警没为它做过决定、人工解除之后有新证据
func (e *Engine) proposeBlock(ctx context.Context, p blockPoint, al *ent.Alert, address string, hours int, signal, why string) (*ent.Containment, error) {
	host, err := e.DB.Asset.Get(ctx, p.asset)
	if err != nil {
		return nil, err
	}
	protected, role := e.gatewayProtected, entcontainment.RoleEdge
	if p.waf != nil {
		protected, role = func(ctx context.Context, host *ent.Asset, address, approver, remote string) (string, error) {
			return e.protectedAddress(ctx, e.DB, host, address, approver, remote)
		}, entcontainment.RoleVictim
	}
	if p.waf != nil && !guarded(p.waf, host) || p.gateway != nil && !gatewayHost(p.gateway, host) {
		return nil, fmt.Errorf("%w：被保护的主机已下线或移出本组", ErrBlockRejected)
	}
	approver := ""
	if signal == SignalAIReview {
		approver = commandgate.ReviewerActor
	}
	if reason, err := protected(ctx, host, address, approver, ""); err != nil {
		return nil, err
	} else if reason != "" {
		return nil, fmt.Errorf("%w：%s", ErrBlockRejected, reason)
	}
	ttl := get(e.Verdicts).ProposalTTL
	if ttl <= 0 {
		ttl = defaultProposalTTL
	}
	key := action{asset: host, kind: p.kind, target: address}.key()
	var saved *ent.Containment
	err = e.withFuseLock(ctx, func() error {
		open := entcontainment.StateIn(entcontainment.StateProposed, entcontainment.StatePending, entcontainment.StateActive)
		if signal == SignalVerdict {
			open = entcontainment.Or(open, entcontainment.AlertIDEQ(al.ID),
				entcontainment.And(entcontainment.StateEQ(entcontainment.StateLifted), entcontainment.EndedAtGTE(lastOf(al))))
		}
		exists, err := e.DB.Containment.Query().Where(entcontainment.KeyEQ(key), open).Exist(ctx)
		if err != nil {
			return err
		}
		if !exists && p.gateway != nil {
			if exists, err = heldByOthers(ctx, e.DB, host.ID, address); err != nil {
				return err
			}
		}
		if !exists && signal == SignalAIReview {
			prior, err := e.DB.Containment.Query().Where(entcontainment.KeyEQ(key), entcontainment.CreatedAtGTE(e.now().Add(-2*blockMemory))).All(ctx)
			if err != nil {
				return err
			}
			exists, hours = blockSettled(prior, lastOf(al), e.now()), blockHoursFor(prior, e.now())
			if full, err := e.blockQueueFull(ctx, p); err != nil {
				return err
			} else if full && !exists {
				return errBlockQueueFull
			}
		}
		if exists {
			return fmt.Errorf("%w：%s 已有待审批、生效中或处理过的封锁", ErrBlockRejected, address)
		}
		tx, err := e.DB.Tx(ctx)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		create := tx.Containment.Create()
		if p.waf != nil {
			create.SetExecutorID(p.waf.ID)
		} else if ok, err := gatewayStays(ctx, tx, p.gateway); err != nil {
			return err
		} else if !ok {
			return fmt.Errorf("%w：网关封锁点已删除或换了主机", ErrBlockRejected)
		}
		saved, err = create.SetCreatedAt(e.now()).
			SetAssetID(host.ID).SetGroupID(p.group).SetBlockHours(hours).
			SetKind(p.kind).SetTarget(address).SetKey(key).
			SetSignal(signal).SetAlertID(al.ID).SetNillableIncidentID(al.IncidentID).
			SetRole(role).SetState(entcontainment.StateProposed).
			SetReason(why).SetExpiresAt(e.now().Add(ttl)).Save(ctx)
		if err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		saved = saved.Unwrap()
		return nil
	})
	if err != nil {
		return nil, err
	}
	audit.System(ctx, e.DB, "containment_proposed", al.ID.String(), fmt.Sprintf("%s %s %s（%d 小时）：%s", p.label, p.kind, address, hours, why))
	return saved, nil
}

// BlockCandidate 事件里出现过、可以手动提出封锁的公网地址。From 是它在告警里的位置：
// source / destination 两端，forwarded 代理转发头所报的来源（未经核实）
type BlockCandidate struct {
	Address string     `json:"address"`
	From    string     `json:"from"`
	Owner   string     `json:"owner,omitempty"`
	alert   *ent.Alert `json:"-"`
}

// eventsOf 一批告警的触发事件，按事件 ID 取；合成告警或事件已过保留期的没有
func (e *Engine) eventsOf(ctx context.Context, alerts []*ent.Alert) (map[uuid.UUID]*ent.Event, error) {
	var ids []uuid.UUID
	for _, al := range alerts {
		if al.EventID != nil {
			ids = append(ids, *al.EventID)
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := e.DB.Event.Query().Where(event.IDIn(ids...)).All(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[uuid.UUID]*ent.Event, len(rows))
	for _, ev := range rows {
		out[ev.ID] = ev
	}
	return out, nil
}

// BlockCandidates 事件里归属执行器所在组的告警涉及的公网地址，owners 用来标归属
func (e *Engine) BlockCandidates(ctx context.Context, x *ent.Executor, incidentID uuid.UUID, owners AddressOwners) ([]BlockCandidate, error) {
	alerts, err := e.DB.Alert.Query().Where(alert.IncidentIDEQ(incidentID), alertscope.In(x.GroupID)).
		Order(ent.Desc(alert.FieldSeverity), ent.Desc(alert.FieldTs), ent.Asc(alert.FieldID)).Limit(200).All(ctx)
	if err != nil {
		return nil, err
	}
	events, err := e.eventsOf(ctx, alerts)
	if err != nil {
		return nil, err
	}
	out := []BlockCandidate{}
	seen := map[string]bool{}
	for _, al := range alerts {
		ev := events[ptr(al.EventID)]
		if ev == nil {
			continue
		}
		var doc eventDoc
		_ = json.Unmarshal(ev.Raw, &doc)
		found := []BlockCandidate{{Address: doc.Src.IP, From: "source"}, {Address: doc.Dst.IP, From: "destination"}}
		for _, ip := range connector.ForwardedFor(ev.Raw) {
			found = append(found, BlockCandidate{Address: ip, From: "forwarded"})
		}
		for _, c := range found {
			address, err := ParseBlockAddress(c.Address)
			if err != nil || seen[address] {
				continue
			}
			seen[address] = true
			c.Address, c.alert, c.Owner = address, al, owners.Of(&x.GroupID, address)
			out = append(out, c)
		}
	}
	return out, nil
}

// ProposeBlock 组管理员对事件里出现过的公网地址提出封锁，照样要再批准一次才下发
func (e *Engine) ProposeBlock(ctx context.Context, executorID, incidentID uuid.UUID, address string, hours int, actor string) (*ent.Containment, error) {
	if !e.ExecutorsEnabled {
		return nil, ErrExecutorOff
	}
	if !slices.Contains(BlockHours, hours) {
		return nil, fmt.Errorf("%w：时长只能是 1、4、12 或 24 小时", ErrBlockRejected)
	}
	address, err := ParseBlockAddress(address)
	if err != nil {
		return nil, err
	}
	x, err := e.DB.Executor.Get(ctx, executorID)
	if err != nil {
		return nil, err
	}
	if !x.Enabled {
		return nil, ErrExecutorOff
	}
	candidates, err := e.BlockCandidates(ctx, x, incidentID, nil)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(candidates, func(c BlockCandidate) bool { return c.Address == address })
	if i < 0 {
		return nil, fmt.Errorf("%w：%s 没有出现在这个事件里", ErrBlockRejected, address)
	}
	why := actor + " 手动提出在 " + x.Label + " 封锁 " + address
	if candidates[i].From == "forwarded" {
		why += "（来自代理转发头，可被伪造，未经核实）"
	}
	return e.proposeBlock(ctx, wafPoint(x), candidates[i].alert, address, hours, SignalManual, why)
}

// approveBlock 批准一条封锁：查执行器在线、目标保护与限额，然后在同一事务里建指令并转为待执行，等执行器来取
func (e *Engine) approveBlock(ctx context.Context, c *ent.Containment, actor, remote string) (*ent.Containment, error) {
	if !e.Hub.Enabled || e.Hub.Signer == nil || c.ExecutorID == nil {
		return nil, fmt.Errorf("%w：%w", ErrExecutorUnavailable, ErrExecutorOff)
	}
	x, err := e.DB.Executor.Get(ctx, *c.ExecutorID)
	if err != nil && !ent.IsNotFound(err) {
		return nil, err
	}
	if code := e.ExecutorReady(x); code != "" {
		return nil, fmt.Errorf("%w：%s", ErrExecutorUnavailable, executorReasons[code])
	}
	if actor == commandgate.ReviewerActor {
		if on, err := e.AIBlocks(ctx, x); err != nil {
			return nil, err
		} else if !on {
			return nil, fmt.Errorf("%w：这个执行器现在不由 AI 审批", ErrExecutorUnavailable)
		}
	}
	host, err := e.DB.Asset.Get(ctx, c.AssetID)
	if err != nil {
		return nil, err
	}
	why := c.Reason + "；" + actor + " 批准"
	if !guarded(x, host) {
		return e.closeProposal(ctx, c, entcontainment.StateSkipped, why+"；被保护的主机已下线、移出本组或不再由这个执行器保护", actor)
	}
	if !slices.Contains(BlockHours, c.BlockHours) {
		return e.closeProposal(ctx, c, entcontainment.StateSkipped, why+"；封锁时长无效", actor)
	}
	reason, err := e.protectedAddress(ctx, e.DB, host, c.Target, actor, remote)
	if err != nil {
		return nil, err
	}
	if reason != "" {
		return e.closeProposal(ctx, c, entcontainment.StateSkipped, why+"；目标不能处置："+reason, actor)
	}
	var out *ent.Containment
	if err := e.withFuseLock(ctx, func() error {
		busy, err := e.DB.Containment.Query().Where(entcontainment.KeyEQ(c.Key), entcontainment.IDNEQ(c.ID),
			entcontainment.StateIn(entcontainment.StatePending, entcontainment.StateActive)).Exist(ctx)
		if err != nil {
			return err
		}
		if busy {
			out, err = e.closeProposal(ctx, c, entcontainment.StateDeclined, why+"；同一处置已在生效，不重复下发", actor)
			return err
		}
		held, err := e.blockQuota(ctx, x.GroupID)
		if err != nil {
			return err
		}
		if held != "" {
			out, err = e.closeProposal(ctx, c, entcontainment.StateHeld, why+"；"+held, actor)
			return err
		}
		tx, err := e.DB.Tx(ctx)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		now, err := clockskew.DBNow(ctx, tx.Client())
		if err != nil {
			return err
		}
		now = now.Truncate(time.Second) // 任务里的时间只写到秒，签发时刻取整，领取截止两边才一致
		// 先转状态再建指令：驳回、超时或另一次批准抢先时整个事务作废
		cmdID := uuid.NewSHA1(uuid.NameSpaceOID, []byte("openxdr:executor-block|"+c.ID.String()))
		n, err := tx.Containment.Update().Where(entcontainment.IDEQ(c.ID), entcontainment.StateEQ(entcontainment.StateProposed)).
			SetState(entcontainment.StatePending).SetCommandID(cmdID).SetReason(why).SetDecidedBy(actor).
			SetExpiresAt(now.Add(time.Duration(c.BlockHours) * time.Hour)).Save(ctx)
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotProposed
		}
		if err := tx.Command.Create().SetID(cmdID).SetCreatedAt(now).SetKind(KindBlockAddress).SetTarget(c.Target).
			SetAssetID(c.AssetID).SetNillableIncidentID(c.IncidentID).SetExecutorID(x.ID).SetIssuedBy(actor).Exec(ctx); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		out, err = e.DB.Containment.Get(ctx, c.ID)
		return err
	}); err != nil {
		return nil, err
	}
	switch out.State {
	case entcontainment.StateHeld:
		audit.System(ctx, e.DB, "containment_held", c.AlertID.String(), x.Label+" "+c.Kind+" "+c.Target+"："+out.Reason)
	case entcontainment.StatePending:
		audit.System(ctx, e.DB, "containment", out.CommandID.String(), x.Label+" "+c.Kind+" "+c.Target+"："+out.Reason)
	}
	return out, nil
}

// blockQuota 每组的封锁限额，返回非空表示超出。按批准时刻（指令创建）计，确定没生效的不算
func (e *Engine) blockQuota(ctx context.Context, group uuid.UUID) (string, error) {
	now, err := clockskew.DBNow(ctx, e.DB)
	if err != nil {
		return "", err
	}
	hour, err := e.DB.Containment.Query().Where(entcontainment.GroupIDEQ(group), entcontainment.KindEQ(KindBlockAddress),
		func(s *entsql.Selector) {
			s.Where(entsql.P(func(b *entsql.Builder) {
				b.WriteString("EXISTS (SELECT 1 FROM commands cmd WHERE cmd.id = ").WriteString(s.C(entcontainment.FieldCommandID)).
					WriteString(" AND cmd.status NOT IN ('failed', 'unsupported') AND cmd.created_at > ").Arg(now.Add(-time.Hour)).WriteString(")")
			}))
		}).Count(ctx)
	if err != nil {
		return "", err
	}
	if hour >= maxBlocksPerHour {
		return fmt.Sprintf("本组一小时内已批准 %d 个封锁（上限 %d）", hour, maxBlocksPerHour), nil
	}
	active, err := e.DB.Containment.Query().Where(entcontainment.GroupIDEQ(group), entcontainment.KindEQ(KindBlockAddress),
		entcontainment.StateIn(entcontainment.StatePending, entcontainment.StateActive)).Count(ctx)
	if err != nil {
		return "", err
	}
	if active >= maxBlocksActive {
		return fmt.Sprintf("本组同时生效的封锁已有 %d 个（上限 %d）", active, maxBlocksActive), nil
	}
	return "", nil
}

// SignedAction 交给执行器的一条任务：原文与签名，对方先验签再解析
type SignedAction struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

type actionPayload struct {
	V         int        `json:"v"`
	ID        uuid.UUID  `json:"id"`
	Executor  uuid.UUID  `json:"executor"`
	Group     uuid.UUID  `json:"group"`
	Action    string     `json:"action"`
	Address   string     `json:"address"`
	Reason    string     `json:"reason"`
	IssuedAt  string     `json:"issuedAt"`
	ClaimBy   string     `json:"claimBy"`
	ExpiresAt string     `json:"expiresAt,omitempty"`
	Blocks    *uuid.UUID `json:"blocks,omitempty"`
	Approver  string     `json:"approver,omitempty"`
	URL       string     `json:"url,omitempty"`
}

func (e *Engine) sign(p actionPayload) (SignedAction, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return SignedAction{}, err
	}
	return SignedAction{Payload: raw, Signature: ed25519.Sign(e.Hub.Signer, append([]byte(executorSignContext), raw...))}, nil
}

// executorFor 集成对应的执行器。集成换了授权组就对不上，按未启用处理
func (e *Engine) executorFor(ctx context.Context, db *ent.Client, integration, group uuid.UUID) (*ent.Executor, error) {
	if !e.Hub.Enabled || e.Hub.Signer == nil {
		return nil, ErrExecutorOff
	}
	x, err := db.Executor.Query().Where(executor.IntegrationIDEQ(integration), executor.GroupIDEQ(group)).Only(ctx)
	if ent.IsNotFound(err) {
		return nil, ErrExecutorOff
	}
	return x, err
}

// ClaimActions 执行器来取任务，没有就最多等 wait。取走即记为已领取，同一条不会再给第二次。
// EXECUTOR_RESPONSE_ENABLED 关着或执行器停用时只给解封，不给封锁：误封随时要能解
func (e *Engine) ClaimActions(ctx context.Context, integration, group uuid.UUID, wait time.Duration) ([]SignedAction, error) {
	x, err := e.executorFor(ctx, e.DB, integration, group)
	if err != nil {
		return nil, err
	}
	if err := e.DB.Executor.UpdateOneID(x.ID).SetLastSeenAt(time.Now()).Exec(ctx); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(wait)
	for {
		out, err := e.claimOnce(ctx, integration, group)
		if err != nil || len(out) > 0 {
			return out, err
		}
		pause := min(time.Second, time.Until(deadline))
		if pause <= 0 {
			return []SignedAction{}, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(pause):
		}
	}
}

func (e *Engine) claimOnce(ctx context.Context, integration, group uuid.UUID) ([]SignedAction, error) {
	// 开关要另外查库，放在事务前面：拿着一条连接再等一条，连接池紧张时会互相等死
	x, err := e.executorFor(ctx, e.DB, integration, group)
	if err != nil {
		return nil, err
	}
	ai, err := e.AIBlocks(ctx, x)
	if err != nil {
		return nil, err
	}
	origin := ""
	if e.PlatformOrigin != nil {
		origin = e.PlatformOrigin(ctx)
	}
	tx, err := e.DB.Tx(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	db := tx.Client()
	if x, err = e.executorFor(ctx, db, integration, group); err != nil {
		return nil, err
	}
	now, err := clockskew.DBNow(ctx, db)
	if err != nil {
		return nil, err
	}
	kinds := []string{KindUnblockAddress}
	if e.ExecutorsEnabled && x.Enabled {
		kinds = append(kinds, KindBlockAddress)
	}
	// 行锁加跳过已锁的行：另一个节点正在发的不等也不重发
	cmds, err := tx.Command.Query().Where(entcommand.ExecutorIDEQ(x.ID), entcommand.StatusEQ("pending"), entcommand.KindIn(kinds...),
		entcommand.CreatedAtGT(now.Add(-executorClaimWindow))).
		Order(ent.Asc(entcommand.FieldCreatedAt), ent.Asc(entcommand.FieldID)).Limit(maxClaimedActions).
		Where(func(s *entsql.Selector) { s.ForUpdate(entsql.WithLockAction(entsql.SkipLocked)) }).All(ctx)
	if err != nil {
		return nil, err
	}
	if len(cmds) == 0 {
		return nil, nil
	}
	out := []SignedAction{}
	for _, cmd := range cmds {
		p, refused, err := e.actionFor(ctx, db, x, cmd, ai && x.AiApprove, now, origin)
		if err != nil {
			return nil, err
		}
		if refused != "" {
			if err := tx.Command.UpdateOne(cmd).SetStatus("failed").SetDetail("下发前复查不通过，没有下发：" + refused).SetCompletedAt(now).Exec(ctx); err != nil {
				return nil, err
			}
			continue
		}
		signed, err := e.sign(p)
		if err != nil {
			return nil, err
		}
		if err := tx.Command.UpdateOne(cmd).SetStatus("sent").SetClaimedAt(now).Exec(ctx); err != nil {
			return nil, err
		}
		out = append(out, signed)
	}
	return out, tx.Commit()
}

// actionFor 组装任务内容；封锁在这里再查一遍保护，refused 非空表示不能下发。ai 表示现在还允许 AI 审批
func (e *Engine) actionFor(ctx context.Context, db *ent.Client, x *ent.Executor, cmd *ent.Command, ai bool, now time.Time, origin string) (p actionPayload, refused string, err error) {
	if cmd.Target == nil {
		return p, "指令没有目标地址", nil
	}
	p = actionPayload{V: 1, ID: cmd.ID, Executor: x.IntegrationID, Group: x.GroupID, Action: cmd.Kind, Address: *cmd.Target,
		IssuedAt: cmd.CreatedAt.UTC().Format(time.RFC3339), ClaimBy: cmd.CreatedAt.Add(executorClaimWindow).UTC().Format(time.RFC3339)}
	match := entcontainment.CommandIDEQ(cmd.ID)
	if cmd.Kind == KindUnblockAddress {
		match = entcontainment.LiftCommandIDEQ(cmd.ID)
	}
	c, err := db.Containment.Query().Where(match, entcontainment.KindEQ(KindBlockAddress)).Only(ctx)
	if ent.IsNotFound(err) {
		return p, "对应的处置记录已不存在或已改变", nil
	}
	if err != nil {
		return p, "", err
	}
	p.Reason = shortReason(c.Reason)
	if c.DecidedBy != nil && *c.DecidedBy != "" {
		p.Approver = BlockApprover(c.DecidedBy)
	}
	p.URL = AddressURL(origin, p.Address)
	if cmd.Kind == KindUnblockAddress {
		if c.CommandID == nil {
			return p, "找不到原来的封锁任务", nil
		}
		p.Blocks = c.CommandID
		return p, "", nil
	}
	if c.State != entcontainment.StatePending || c.ExpiresAt == nil || !c.ExpiresAt.After(now) || c.DecidedBy == nil || *c.DecidedBy == "" {
		return p, "处置已不在待执行状态", nil
	}
	// AI 批准之后、WAF 来取之前，开关可能关了，事件也可能结案、改判或由人接管
	if *c.DecidedBy == commandgate.ReviewerActor {
		if !ai {
			return p, "AI 审批已关闭", nil
		}
		inc, err := blockIncident(ctx, db, c)
		if err != nil {
			return p, "", err
		}
		if _, ok := blockable(inc); !ok {
			return p, "事件已结案、改判或由人接管", nil
		}
	}
	host, err := db.Asset.Get(ctx, cmd.AssetID)
	if err != nil {
		return p, "", err
	}
	if !guarded(x, host) {
		return p, "被保护的主机已下线、移出本组或不再由这个执行器保护", nil
	}
	if refused, err = e.protectedAddress(ctx, db, host, *cmd.Target, *c.DecidedBy, ""); err != nil || refused != "" {
		return p, refused, err
	}
	p.ExpiresAt = c.ExpiresAt.UTC().Format(time.RFC3339)
	return p, "", nil
}

// OneLine 外来文本压成一行：换行与控制字符当空格，看不见的格式字符（双向控制、零宽）去掉，免得显示出来的与存的不一样
func OneLine(s string) string {
	return strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		switch {
		case unicode.IsControl(r):
			return ' '
		case unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, s)), " ")
}

// shortReason 给执行器显示的一行理由
func shortReason(s string) string {
	r := []rune(OneLine(s))
	if len(r) > maxActionReason {
		r = append(r[:maxActionReason-1], '…')
	}
	return string(r)
}

// Receipt 执行器的回执。ExpiresAt 只在封锁成功时有意义：执行器上那条规则的到期时间
type Receipt struct {
	Outcome   string     `json:"outcome"`
	Code      string     `json:"code"`
	Detail    string     `json:"detail"`
	ExpiresAt *time.Time `json:"expiresAt"`
}

func (r Receipt) validate(kind string) error {
	if utf8.RuneCountInString(r.Detail) > maxReceiptDetail {
		return fmt.Errorf("%w：detail 最多 %d 字", ErrReceiptInvalid, maxReceiptDetail)
	}
	if r.Outcome != "succeeded" {
		for _, codes := range receiptSuccessCodes {
			if slices.Contains(codes, r.Code) {
				return fmt.Errorf("%w：没有成功的任务不能用成功的 code", ErrReceiptInvalid)
			}
		}
	}
	switch r.Outcome {
	case "succeeded":
		if !slices.Contains(receiptSuccessCodes[kind], r.Code) {
			return fmt.Errorf("%w：code 与成功的 %s 不符", ErrReceiptInvalid, kind)
		}
	case "failed":
		if !receiptCode.MatchString(r.Code) {
			return fmt.Errorf("%w：code 无效", ErrReceiptInvalid)
		}
	case "unsupported":
		if r.Code != "" && !receiptCode.MatchString(r.Code) {
			return fmt.Errorf("%w：code 无效", ErrReceiptInvalid)
		}
	default:
		return fmt.Errorf("%w：outcome 只能是 succeeded、failed 或 unsupported", ErrReceiptInvalid)
	}
	return nil
}

// RecordReceipt 落定一条已领取的任务；结果未知之后晚到的回执照样算数。相同结果重复提交视为成功，
// 已有不同结果返回 ErrReceiptConflict。处置记录由对账（Reconcile）按指令状态推进
func (e *Engine) RecordReceipt(ctx context.Context, integration, group, id uuid.UUID, r Receipt) error {
	x, err := e.executorFor(ctx, e.DB, integration, group)
	if err != nil {
		return err
	}
	tx, err := e.DB.Tx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	mine := entcommand.And(entcommand.IDEQ(id), entcommand.ExecutorIDEQ(x.ID))
	cmd, err := tx.Command.Query().Where(mine).Only(ctx)
	if ent.IsNotFound(err) {
		return ErrActionNotFound
	}
	if err != nil {
		return err
	}
	if err := r.validate(cmd.Kind); err != nil {
		return err
	}
	// 处置行先于指令行，与解除（liftBlock）同一加锁顺序
	if r.Outcome == "succeeded" && r.Code == "already_blocked" {
		if err := existingBlock(ctx, tx, id, r.ExpiresAt); err != nil {
			return err
		}
	}
	now, err := clockskew.DBNow(ctx, tx.Client())
	if err != nil {
		return err
	}
	detail := cmp.Or(r.Code, r.Outcome)
	if text := OneLine(r.Detail); text != "" {
		detail += ": " + text
	}
	n, err := tx.Command.Update().Where(mine, entcommand.StatusIn("sent", "unknown")).
		SetStatus(r.Outcome).SetDetail(detail).SetCompletedAt(now).Save(ctx)
	if err != nil {
		return err
	}
	if n == 0 {
		current, err := tx.Command.Query().Where(mine).Only(ctx)
		if err != nil {
			return err
		}
		if current.Status == r.Outcome && current.Detail != nil && receiptCodeOf(*current.Detail) == cmp.Or(r.Code, r.Outcome) {
			return nil
		}
		return ErrReceiptConflict
	}
	return tx.Commit()
}

func receiptCodeOf(detail string) string {
	code, _, _ := strings.Cut(detail, ": ")
	return code
}

// existingBlock 执行器上早有同地址的封锁：那条不是我们建的，平台解除也不会删它。
// 它先到期就按它的时间显示；后到期或永久的写进理由，不延长人批准过的时长
func existingBlock(ctx context.Context, tx *ent.Tx, cmdID uuid.UUID, expires *time.Time) error {
	c, err := tx.Containment.Query().Where(entcontainment.CommandIDEQ(cmdID)).
		Where(func(s *entsql.Selector) { s.ForUpdate() }).Only(ctx)
	if ent.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	until := "永久有效"
	upd := tx.Containment.UpdateOne(c)
	if expires != nil {
		until = "到期时间 " + formatDisplayTime(*expires)
		if c.ExpiresAt != nil && expires.Before(*c.ExpiresAt) {
			upd.SetExpiresAt(*expires)
		}
	}
	return upd.SetReason(appendReasonOnce(c.Reason, "执行器上已有这个地址的封锁（"+until+"），平台解除时不会删它")).Exec(ctx)
}

// sweepExecutorCommands 收口超时：没人取的作废，取走没回执的记结果未知。只认带 executor_id 的指令
func sweepExecutorCommands(ctx context.Context, db *ent.Client) error {
	now, err := clockskew.DBNow(ctx, db)
	if err != nil {
		return err
	}
	if err := db.Command.Update().Where(entcommand.ExecutorIDNotNil(), entcommand.StatusEQ("pending"), entcommand.CreatedAtLTE(now.Add(-executorClaimWindow))).
		SetStatus("failed").SetDetail("5 分钟内执行器没有来取，任务作废").SetCompletedAt(now).Exec(ctx); err != nil {
		return err
	}
	return db.Command.Update().Where(entcommand.ExecutorIDNotNil(), entcommand.StatusEQ("sent"), entcommand.ClaimedAtLTE(now.Add(-executorReceiptWindow))).
		SetStatus("unknown").SetDetail("执行器取走后 2 分钟没有回执；晚到的回执仍然算数").Exec(ctx)
}

// expireBlock 封锁到期：执行器按任务里的到期时间自己解封，平台只收记录。
// 清掉在途的解除指令，免得它之后超时又把已到期的封锁对账回生效中
// 结束时间记实际到期的时刻，不记对账的时刻：到期之后、对账之前来的新告警不能算旧的
func (e *Engine) expireBlock(ctx context.Context, c *ent.Containment) error {
	ended := e.now()
	if c.ExpiresAt != nil && c.ExpiresAt.Before(ended) {
		ended = *c.ExpiresAt
	}
	why := "已到期，由执行器自行解封"
	n, err := e.DB.Containment.Update().Where(entcontainment.IDEQ(c.ID), entcontainment.StateEQ(c.State), entcontainment.ExpiresAtLTE(e.now())).
		SetState(entcontainment.StateExpired).SetEndedAt(ended).ClearLiftCommandID().
		SetReason(appendReasonOnce(c.Reason, why)).Save(ctx)
	if err != nil {
		return err
	}
	if n > 0 {
		audit.System(ctx, e.DB, "containment_expired", c.ID.String(), c.Kind+" "+c.Target+"（"+why+"）")
	}
	return nil
}

// liftBlock 提前解除。还没被取走的直接作废，不再发解封；已经生效或结果未知的建一条解封指令等执行器来取。
// 与领取抢同一条指令时由行锁分出先后：领取先提交就作废不了，按执行中处理
func liftBlock(ctx context.Context, db *ent.Client, id uuid.UUID, actor, why string) (*ent.Containment, error) {
	tx, err := db.Tx(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	c, err := tx.Containment.Query().Where(entcontainment.IDEQ(id)).Where(func(s *entsql.Selector) { s.ForUpdate() }).Only(ctx)
	if err != nil {
		return nil, err
	}
	initial, err := initialStatus(ctx, tx.Client(), c)
	if err != nil {
		return nil, err
	}
	if !Liftable(c, initial) {
		return nil, ErrNotLiftable
	}
	now, err := clockskew.DBNow(ctx, tx.Client())
	if err != nil {
		return nil, err
	}
	reason := buildManualLiftReason(c.Reason, actor, why)
	if c.State == entcontainment.StatePending && initial == "pending" {
		n, err := tx.Command.Update().Where(entcommand.IDEQ(*c.CommandID), entcommand.StatusEQ("pending")).
			SetStatus("failed").SetDetail("执行器取走之前已解除，任务作废").SetCompletedAt(now).Save(ctx)
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return nil, ErrNotLiftable
		}
		if err := tx.Containment.UpdateOne(c).SetState(entcontainment.StateLifted).SetLiftedBy(actor).SetEndedAt(now).
			SetReason(appendReasonOnce(reason, "还没下发，直接作废")).Exec(ctx); err != nil {
			return nil, err
		}
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		return db.Containment.Get(ctx, id)
	}
	existing, cmdID, _, err := resolveLiftCommand(ctx, tx.Client(), c)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		_ = tx.Rollback()
		return settleExistingLift(ctx, db, c, existing, actor, reason)
	}
	x, err := tx.Executor.Query().Where(executor.IDEQ(ptr(c.ExecutorID))).Only(ctx)
	if ent.IsNotFound(err) {
		return nil, errors.New("执行器配置已删除，解封送不到；封锁会在到期时由执行器自行解除，也可以在执行器上直接删除")
	}
	if err != nil {
		return nil, err
	}
	if err := tx.Command.Create().SetID(cmdID).SetCreatedAt(now.Truncate(time.Second)).SetKind(KindUnblockAddress).SetTarget(c.Target).
		SetAssetID(c.AssetID).SetNillableIncidentID(c.IncidentID).SetExecutorID(x.ID).SetIssuedBy(actor).Exec(ctx); err != nil {
		return nil, err
	}
	if err := tx.Containment.UpdateOne(c).SetLiftCommandID(cmdID).SetLiftedBy(actor).SetReason(reason).Exec(ctx); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return db.Containment.Get(ctx, id)
}

func ptr(id *uuid.UUID) uuid.UUID {
	if id == nil {
		return uuid.Nil
	}
	return *id
}

// ErrExecutorAsset 被保护的主机不合适
var ErrExecutorAsset = errors.New("被保护的主机不存在、已下线或不在集成授权的组里")

// ErrExecutorSource 告警集成不合适
var ErrExecutorSource = errors.New("告警集成须授权 events:write，且与执行器授权同一个组")

// ErrExecutorBusy 还有没结束的封锁，不能换主机或删除
var ErrExecutorBusy = errors.New("还有待审批或生效中的封锁，先处理完再改被保护的主机或删除")

// SaveExecutor 新建或修改集成的执行器配置。换主机要等手上的封锁都结束，免得解封找不到原来的位置
func SaveExecutor(ctx context.Context, tx *ent.Tx, integration, group, asset uuid.UUID, source *uuid.UUID, label string, enabled, aiApprove bool) (*ent.Executor, error) {
	// 锁住主机行：与主机换组互斥，绑定之后它不会再离开这个组
	host, err := tx.Asset.Query().Where(entasset.IDEQ(asset), entasset.GroupIDEQ(group), entasset.RetiredAtIsNil()).
		Where(func(s *entsql.Selector) { s.ForUpdate() }).Exist(ctx)
	if err != nil {
		return nil, err
	}
	if !host {
		return nil, ErrExecutorAsset
	}
	x, err := tx.Executor.Query().Where(executor.IntegrationIDEQ(integration)).Where(func(s *entsql.Selector) { s.ForUpdate() }).Only(ctx)
	if err != nil && !ent.IsNotFound(err) {
		return nil, err
	}
	// 没换的不再查：它后来被收回了权限，也要能改别的项、停用执行器
	if source != nil && (x == nil || x.GroupID != group || ptr(x.AlertIntegrationID) != *source) {
		i, err := tx.Integration.Query().Where(entintegration.IDEQ(*source)).Only(ctx)
		if err != nil && !ent.IsNotFound(err) {
			return nil, err
		}
		granted, err := tx.IntegrationGroup.Query().Where(integrationgroup.IntegrationIDEQ(*source), integrationgroup.GroupIDEQ(group)).Exist(ctx)
		if err != nil {
			return nil, err
		}
		if i == nil || !granted || !slices.Contains(i.Scopes, scopeEvents) {
			return nil, ErrExecutorSource
		}
	}
	if x == nil {
		return tx.Executor.Create().SetIntegrationID(integration).SetGroupID(group).SetAssetID(asset).SetNillableAlertIntegrationID(source).SetLabel(label).SetEnabled(enabled).SetAiApprove(aiApprove).Save(ctx)
	}
	if x.AssetID != asset || x.GroupID != group {
		if err := executorIdle(ctx, tx, x.ID); err != nil {
			return nil, err
		}
	}
	update := tx.Executor.UpdateOne(x).SetGroupID(group).SetAssetID(asset).SetLabel(label).SetEnabled(enabled).SetAiApprove(aiApprove)
	if source == nil {
		return update.ClearAlertIntegrationID().Save(ctx)
	}
	return update.SetAlertIntegrationID(*source).Save(ctx)
}

// DeleteExecutor 删除执行器配置，历史指令与处置记录保留
func DeleteExecutor(ctx context.Context, tx *ent.Tx, integration uuid.UUID) error {
	x, err := tx.Executor.Query().Where(executor.IntegrationIDEQ(integration)).Where(func(s *entsql.Selector) { s.ForUpdate() }).Only(ctx)
	if err != nil {
		return err
	}
	if err := executorIdle(ctx, tx, x.ID); err != nil {
		return err
	}
	return tx.Executor.DeleteOne(x).Exec(ctx)
}

func executorIdle(ctx context.Context, tx *ent.Tx, id uuid.UUID) error {
	busy, err := tx.Containment.Query().Where(entcontainment.ExecutorIDEQ(id),
		entcontainment.StateIn(entcontainment.StateProposed, entcontainment.StatePending, entcontainment.StateActive)).Exist(ctx)
	if err != nil {
		return err
	}
	if busy {
		return ErrExecutorBusy
	}
	return nil
}

// BlockApprover 对外只公开批准方式，不给操作人姓名。
func BlockApprover(actor *string) string {
	if actor == nil || *actor == "" {
		return "auto"
	}
	if *actor == commandgate.ReviewerActor {
		return "ai"
	}
	return "person"
}

func AddressURL(origin, address string) string {
	if !strings.HasPrefix(origin, "https://") {
		return ""
	}
	ip, err := netip.ParseAddr(address)
	if err != nil || ip.Zone() != "" {
		return ""
	}
	return origin + "/containment/addresses/" + ip.Unmap().String()
}

// RefusalCode 对外只给有限的拒绝分类，任何未知理由都不回传原文。
func RefusalCode(state, actor, reason string) string {
	switch {
	case state == "failed":
		return "failed"
	case state == "held" || strings.Contains(reason, "上限"):
		return "limit"
	case strings.Contains(reason, "已登记的管理通道"):
		return "registered"
	case strings.Contains(reason, "登录地址") || strings.Contains(reason, "成功登录"):
		return "logged_in"
	case strings.Contains(reason, "平台自身地址") || strings.Contains(reason, "自身 IP"):
		return "own_address"
	case state == "declined" && actor == "ai":
		return "ai_declined"
	case state == "declined" && actor == "person":
		return "person_declined"
	default:
		return "other"
	}
}
