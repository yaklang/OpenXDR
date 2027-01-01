package containment

// 公网入口上的封锁点（网关）：打的不是 WAF 保护的网站时，来源在这里封，后面的网站一起挡住。
//
//   - 由网关主机自己的 agent 执行 block_network，走现有的签名指令、回执对账与解除；只是时长固定，到期就解，不续期
//   - 到期时间随指令下发，agent 到点自己解除，平台断线也不会一直封着。做不到的旧版 agent 不能当封锁点
//   - 证据来自全流量探针：只认它明确标成「外面主动连进来的 TCP」的告警。应答包的来源是服务器，UDP 的来源可以伪造，都不能拿来封
//   - 网关替访客转发的请求（例如它解开 HTTPS 之后）来源是网关自己。管理员打开 trust_forwarded 才认它写的访客地址，
//     并且封之前要在流量里查到这个地址那时连着网关，见 visited
//   - WAF 报过的来源归 WAF 封，除非探针看到它还在打 WAF 之外的网站
//   - 影响所有网站，限额比 WAF 低；近 7 天有人正常登录过的地址 AI 不封

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	entsql "entgo.io/ent/dialect/sql"
	"github.com/google/uuid"

	"openxdr/server/ent"
	entasset "openxdr/server/ent/asset"
	entcommand "openxdr/server/ent/command"
	entcontainment "openxdr/server/ent/containment"
	"openxdr/server/ent/executor"
	entgateway "openxdr/server/ent/gateway"
	entintegration "openxdr/server/ent/integration"
	"openxdr/server/ent/integrationgroup"
	"openxdr/server/ent/predicate"
	"openxdr/server/internal/commandgate"
	"openxdr/server/internal/connector"
)

const (
	kindBlockNetwork = "block_network"

	// 每个网关每小时批准与同时生效的上限
	maxGatewayBlocksPerHour = 5
	maxGatewayBlocksActive  = 20

	// 认 WAF 保护哪些网站时回看多久的告警
	wafSitesWindow = 7 * 24 * time.Hour
	// unsentGrace 批准之后这么久还没建出指令，就是下发时断了
	unsentGrace = 5 * time.Minute

	// gatewayLeasePath agent 健康状态里 netblock 这一项的取值：封锁能在本地到期
	gatewayLeasePath = "nft-lease"
)

// inboundTCP 探针标明外面主动连进来的 TCP 连接：OCSF direction_id 1，来源就是发起方
const inboundTCP = `e.raw #>> '{metadata,asset_role}' = 'destination' AND e.raw #>> '{evidences,0,connection_info,protocol_name}' = 'tcp'
 AND e.raw #>> '{evidences,0,connection_info,direction_id}' = '1'`

// forwardedBy 由 trusted 里的网关转发、来自它自己选定的探针、收下时已核对过访客地址的告警。
// 每次都按当时的配置认：只看记下的 visitor_ip，关掉信任、换了主机或探针之后旧告警还会算数，也会算到别的网关头上
func forwardedBy(trusted []*ent.Gateway) string {
	mine := []string{"false"}
	for _, g := range trusted {
		mine = append(mine, `a.asset_id = '`+g.AssetID.String()+`' AND a.integration_id = ANY(string_to_array('`+joinIDs(g.AlertIntegrationIds)+`', ',')::uuid[])`)
	}
	return `(e.raw #>> '{metadata,visitor_ip}' IS NOT NULL AND (` + strings.Join(mine, " OR ") + `))`
}

// sameEvidence 两份封锁点配置认的证据一样
func sameEvidence(a, b *ent.Gateway) bool {
	return a.AssetID == b.AssetID && a.TrustForwarded == b.TrustForwarded && slices.Equal(a.AlertIntegrationIds, b.AlertIntegrationIds)
}

// openedBy 能算到访客头上的探针告警：直接连进来的，以及 trusted 这些网关转发的
func openedBy(trusted []*ent.Gateway) string {
	return " AND (" + inboundTCP + " OR " + forwardedBy(trusted) + ")"
}

// GatewayNoLease 网关上的 agent 做不到本地到期。其余原因码与执行器共用
const GatewayNoLease = "no_lease"

// GatewayReady 网关现在能不能封，不能就返回原因码
func (e *Engine) GatewayReady(ctx context.Context, g *ent.Gateway) (string, error) {
	switch {
	case g == nil:
		return ExecutorRemoved, nil
	case e == nil || e.Hub == nil || !e.Hub.Enabled || e.Hub.Signer == nil:
		return ExecutorOff, nil
	case !g.Enabled:
		return ExecutorDisabled, nil
	}
	host, err := e.DB.Asset.Get(ctx, g.AssetID)
	if ent.IsNotFound(err) {
		return ExecutorRemoved, nil
	}
	if err != nil {
		return "", err
	}
	switch {
	case !gatewayHost(g, host):
		return ExecutorRemoved, nil
	case !e.Hub.Online(*host.AgentID):
		return ExecutorOffline, nil
	case !localLease(host.CollectorHealth):
		return GatewayNoLease, nil
	}
	return "", nil
}

// GatewayOnline 网关主机的 agent 现在连着平台；停用不影响它
func (e *Engine) GatewayOnline(ctx context.Context, g *ent.Gateway) (bool, error) {
	if g == nil || e == nil || e.Hub == nil {
		return false, nil
	}
	host, err := e.DB.Asset.Get(ctx, g.AssetID)
	if ent.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return gatewayHost(g, host) && e.Hub.Online(*host.AgentID), nil
}

// gatewayHost 网关主机还装着 agent、在封锁点所在的组里、没下线
func gatewayHost(g *ent.Gateway, host *ent.Asset) bool {
	return host.ID == g.AssetID && host.AgentID != nil && host.RetiredAt == nil && host.GroupID != nil && *host.GroupID == g.GroupID
}

// localLease agent 报告自己能让封锁在本地到期
func localLease(health json.RawMessage) bool {
	var h struct {
		Capabilities map[string]struct {
			Path  string `json:"path"`
			State string `json:"state"`
		} `json:"capabilities"`
	}
	if json.Unmarshal(health, &h) != nil {
		return false
	}
	c := h.Capabilities["netblock"]
	return c.Path == gatewayLeasePath && c.State == "active"
}

// timedBlock 时长固定的网关封锁：到期就解，不续期
func timedBlock(c *ent.Containment) bool { return c.Kind == kindBlockNetwork && c.BlockHours > 0 }

// gatewayOf 这条封锁所在的封锁点，已删除返回 nil
func (e *Engine) gatewayOf(ctx context.Context, c *ent.Containment) (*ent.Gateway, error) {
	g, err := e.DB.Gateway.Query().Where(entgateway.AssetIDEQ(c.AssetID)).Only(ctx)
	if ent.IsNotFound(err) {
		return nil, nil
	}
	return g, err
}

// gatewayQuota 网关自己的限额，返回非空表示超出。确定没生效的不算
func (e *Engine) gatewayQuota(ctx context.Context, asset uuid.UUID) (string, error) {
	mine := entcontainment.And(entcontainment.AssetIDEQ(asset), entcontainment.KindEQ(kindBlockNetwork), entcontainment.BlockHoursGT(0))
	hour, err := e.DB.Containment.Query().Where(mine, entcontainment.CommandIDNotNil(), entcontainment.StateNEQ(entcontainment.StateFailed),
		func(s *entsql.Selector) {
			s.Where(entsql.P(func(b *entsql.Builder) {
				// 刚批准、还没建指令的也算，否则两条同时批准会超
				b.WriteString("(").WriteString(s.C(entcontainment.FieldState)).WriteString(" = 'pending' OR EXISTS (SELECT 1 FROM commands cmd WHERE cmd.id = ").
					WriteString(s.C(entcontainment.FieldCommandID)).WriteString(" AND cmd.created_at > ").Arg(e.now().Add(-time.Hour)).WriteString("))")
			}))
		}).Count(ctx)
	if err != nil {
		return "", err
	}
	if hour >= maxGatewayBlocksPerHour {
		return fmt.Sprintf("网关一小时内已批准 %d 个封锁（上限 %d）", hour, maxGatewayBlocksPerHour), nil
	}
	active, err := e.DB.Containment.Query().Where(mine, entcontainment.StateIn(entcontainment.StatePending, entcontainment.StateActive)).Count(ctx)
	if err != nil {
		return "", err
	}
	if active >= maxGatewayBlocksActive {
		return fmt.Sprintf("网关同时生效的封锁已有 %d 个（上限 %d）", active, maxGatewayBlocksActive), nil
	}
	return "", nil
}

// heldByOthers 网关上另有一条对这个地址的封锁，不是定时封锁下发的：有人手动封的，或边界联动封的。
// 那条没有本地到期时间，不能再叠一条会到期的。定时封锁自己的下发与解除都不算
func heldByOthers(ctx context.Context, db *ent.Client, asset uuid.UUID, address string) (bool, error) {
	last, err := db.Command.Query().Where(entcommand.AssetIDEQ(asset), entcommand.TargetEQ(address), entcommand.ExecutorIDIsNil(),
		entcommand.KindIn(kindBlockNetwork, "unblock_network"), entcommand.StatusIn("pending", "sent", "succeeded", "unknown"),
		func(s *entsql.Selector) {
			s.Where(entsql.ExprP(`NOT EXISTS (SELECT 1 FROM containments c WHERE c.asset_id = ` + s.C(entcommand.FieldAssetID) +
				` AND c.block_hours > 0 AND ` + s.C(entcommand.FieldID) + ` IN (c.command_id, c.lift_command_id))`))
		}).
		Order(ent.Desc(entcommand.FieldCreatedAt), ent.Desc(entcommand.FieldID)).First(ctx)
	if ent.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return last.Kind == kindBlockNetwork, nil
}

// gatewayStays 锁住封锁点再落提案：与删除、换主机互斥，不留下没人能批的提案
func gatewayStays(ctx context.Context, tx *ent.Tx, g *ent.Gateway) (bool, error) {
	return tx.Gateway.Query().Where(entgateway.IDEQ(g.ID), entgateway.AssetIDEQ(g.AssetID)).
		Where(func(s *entsql.Selector) { s.ForShare() }).Exist(ctx)
}

func (e *Engine) agentOnline(ctx context.Context, asset uuid.UUID) bool {
	host, err := e.DB.Asset.Get(ctx, asset)
	return err == nil && host.AgentID != nil && e.Hub != nil && e.Hub.Online(*host.AgentID)
}

// dropUnsent 批准后还没建指令进程就断了：确定没有下发，记失败，不补发，免得占着限额、挡住删除
func (e *Engine) dropUnsent(ctx context.Context, now time.Time) error {
	rows, err := e.DB.Containment.Query().Where(entcontainment.KindEQ(kindBlockNetwork), entcontainment.BlockHoursGT(0),
		entcontainment.StateEQ(entcontainment.StatePending), entcontainment.CommandIDNotNil(), unsent()).All(ctx)
	if err != nil {
		return err
	}
	for _, c := range rows {
		if c.ExpiresAt == nil || now.Before(c.ExpiresAt.Add(unsentGrace-time.Duration(c.BlockHours)*time.Hour)) {
			continue
		}
		if err := e.DB.Containment.Update().Where(entcontainment.IDEQ(c.ID), entcontainment.StateEQ(entcontainment.StatePending), unsent()).
			SetState(entcontainment.StateFailed).SetEndedAt(now).SetReason(appendReasonOnce(c.Reason, "下发中断，没有执行")).Exec(ctx); err != nil {
			return err
		}
	}
	return nil
}

// unsent 处置指令还没建单
func unsent() predicate.Containment {
	return func(s *entsql.Selector) {
		s.Where(entsql.ExprP(`NOT EXISTS (SELECT 1 FROM commands cmd WHERE cmd.id = ` + s.C(entcontainment.FieldCommandID) + `)`))
	}
}

const (
	// 网关转发的请求，前后多久内访客应当连着网关；会话记录可能要等连接结束才有，这么久还没有就算没连过
	visitBefore, visitAfter = 30 * time.Minute, 5 * time.Minute
	visitPatience           = 15 * time.Minute
	visitRetry              = time.Minute
	// 会话太多没列全时，最多按网关的几个地址分别再查，一次核对总共最多查几回
	maxVisitPeers   = 8
	maxVisitLookups = 12

	noLookup = "没有流量回查，核对不了网关转发时写的访客地址"
)

// visited 访客地址只见于网关写的转发头时，封之前先在流量里核对：那段时间它确实和网关有一条双方都发过包的 TCP 连接。
// 代理万一没覆盖访客自带的转发头，伪造的地址过不了这一关。no 非空表示不封；wait 不为 0 表示现在还说不清，隔这么久再查；
// failed 表示是流量源没答上来，不是没查到
func (e *Engine) visited(ctx context.Context, p blockPoint, c *ent.Containment) (no string, wait time.Duration, failed bool, err error) {
	if e.Contacts == nil {
		return noLookup, 0, false, nil
	}
	al, err := e.DB.Alert.Get(ctx, c.AlertID)
	if err != nil {
		return "", 0, false, err
	}
	host, err := e.DB.Asset.Get(ctx, p.asset)
	if err != nil {
		return "", 0, false, err
	}
	now, last := e.now(), lastOf(al)
	to := last.Add(visitAfter)
	if to.After(now) {
		to = now
	}
	// 先不限对端；它连别处的太多、没列全时，再只查它和网关之间的，还列不全就接着往前翻
	type page struct {
		peer string
		to   time.Time
	}
	from, pages, more := last.Add(-visitBefore), []page{{"", to}}, false
	for i := 0; i < len(pages); i++ {
		if i == maxVisitLookups {
			more = true
			break
		}
		found, reason, err := e.Contacts(ctx, p.group, c.Target, pages[i].peer, from, pages[i].to)
		if err != nil {
			return "", 0, false, err
		}
		if reason == "disabled" || reason == "no_source" {
			return noLookup, 0, false, nil
		}
		if reason != "" { // 流量源恢复了就接着审，一直不通则到期作废
			return "", blockReviewBackoff, true, nil
		}
		for _, x := range found.Items {
			if x.TCP && x.Answered && ownAddress(host, x.Host) {
				return "", 0, false, nil
			}
		}
		switch {
		case !found.Partial:
		case i == 0:
			for _, peer := range reachable(host) {
				pages = append(pages, page{peer, to})
			}
		default:
			next := pages[i]
			for _, x := range found.Items { // 按最后活动时间从新到旧列的：用开始时间翻，会跳过长连接期间的短连接
				if last := cmp.Or(x.End, x.Start); last.Before(next.to) {
					next.to = last
				}
			}
			if next.to.After(from) && next.to.Before(pages[i].to) {
				pages = append(pages, next)
			} else {
				more = true
			}
		}
	}
	if now.Before(last.Add(visitPatience)) {
		return "", visitRetry, false, nil
	}
	if more {
		return "这个地址和网关之间的连接太多，没查全，确认不了转发时写的访客地址", 0, false, nil
	}
	return "流量里没看到这个地址连过网关，转发时写的访客地址可能是伪造的", 0, false, nil
}

// reachable 主机上别的机器连得到的地址，最多几个
func reachable(host *ent.Asset) (out []string) {
	for _, s := range host.IPAddrs {
		if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" && a.IsGlobalUnicast() && len(out) < maxVisitPeers {
			out = append(out, a.Unmap().String())
		}
	}
	return out
}

// backing 现在还能据以在这个网关上封这个地址的告警：有没有它直接连进来的，有没有这个网关转发的。
// 不从送审材料里看：材料有条数上限，次要的会被挤掉
func (e *Engine) backing(ctx context.Context, p blockPoint, address string, since time.Time) (direct, forwarded bool, err error) {
	err = e.SQL.QueryRowContext(ctx, `SELECT COALESCE(bool_or(`+inboundTCP+`), false), COALESCE(bool_or(`+forwardedBy(p.trusted())+`), false)
 FROM alerts a JOIN events e ON e.id = a.event_id AND e.ts = a.ts
 WHERE a.group_id = $1 AND a.integration_id = ANY(string_to_array($2, ',')::uuid[]) AND a.ts >= $3 AND e.ts >= $3 AND a.severity >= $4
 AND a.command_id IS NULL AND a.automation_id IS NULL AND NOT a.healthcheck AND a.rule_id LIKE '`+connector.RulePrefix+`%' AND e.source = $5
 AND `+connector.SourceSQL+` = ANY(string_to_array($6, ','))`,
		p.group, joinIDs(p.sources), since, verdictMinSeverity, connector.Source, bothForms(address)).Scan(&direct, &forwarded)
	return direct, forwarded, err
}

// managedAddress 是不是平台管着的主机（不分组）自己的地址：在入口封掉，等于断开自己人
func (e *Engine) managedAddress(ctx context.Context, address string) (bool, error) {
	var own bool
	err := e.SQL.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM assets a, jsonb_array_elements_text(CASE WHEN jsonb_typeof(a.ip_addrs) = 'array' THEN a.ip_addrs ELSE '[]' END) ip
 WHERE a.retired_at IS NULL AND ip = ANY(string_to_array($1, ',')))`, bothForms(address)).Scan(&own)
	return own, err
}

// approveGateway 批准一条网关封锁并下发。限额与目标保护在这里再查一次。judged 是 AI 判断时的封锁点配置，人批准时为 nil
func (e *Engine) approveGateway(ctx context.Context, c *ent.Containment, actor, remote string, judged *ent.Gateway) (*ent.Containment, error) {
	g, err := e.gatewayOf(ctx, c)
	if err != nil {
		return nil, err
	}
	if code, err := e.GatewayReady(ctx, g); err != nil {
		return nil, err
	} else if code != "" {
		return nil, fmt.Errorf("%w：%s", ErrExecutorUnavailable, gatewayReasons[code])
	}
	if actor == commandgate.ReviewerActor {
		if on, err := e.aiReviews(ctx, gatewayPoint(g)); err != nil {
			return nil, err
		} else if !on {
			return nil, fmt.Errorf("%w：这个网关现在不由 AI 审批", ErrExecutorUnavailable)
		}
	}
	host, err := e.DB.Asset.Get(ctx, c.AssetID)
	if err != nil {
		return nil, err
	}
	why := c.Reason + "；" + actor + " 批准"
	if !slices.Contains(BlockHours, c.BlockHours) {
		return e.closeProposal(ctx, c, entcontainment.StateSkipped, why+"；封锁时长无效", actor)
	}
	reason, err := e.gatewayProtected(ctx, host, c.Target, actor, remote)
	if err != nil {
		return nil, err
	}
	// 问模型的这段时间里也可能有人登录成功
	if actor == commandgate.ReviewerActor && reason == "" {
		if reason, err = e.signedIn(ctx, g.GroupID, c.Target); err != nil {
			return nil, err
		}
	}
	if reason != "" {
		return e.closeProposal(ctx, c, entcontainment.StateSkipped, why+"；目标不能处置："+reason, actor)
	}
	a := action{asset: host, kind: c.Kind, target: c.Target, role: string(c.Role), why: why}
	cmdID := uuid.NewSHA1(uuid.NameSpaceOID, []byte("openxdr:gateway-block|"+c.ID.String()))
	req, skip, err := e.request(ctx, a, cmdID, c.IncidentID, e.now())
	if err != nil {
		return nil, err
	}
	if skip != "" {
		return e.closeProposal(ctx, c, entcontainment.StateSkipped, why+"；"+skip, actor)
	}
	var finished, pending *ent.Containment
	if err := e.withFuseLock(ctx, func() error {
		busy, err := e.DB.Containment.Query().Where(entcontainment.KeyEQ(c.Key), entcontainment.IDNEQ(c.ID),
			entcontainment.StateIn(entcontainment.StatePending, entcontainment.StateActive)).Exist(ctx)
		if err == nil && !busy {
			busy, err = heldByOthers(ctx, e.DB, c.AssetID, c.Target)
		}
		if err != nil {
			return err
		}
		if busy {
			finished, err = e.closeProposal(ctx, c, entcontainment.StateDeclined, why+"；网关上已封着这个地址，不重复下发", actor)
			return err
		}
		held, err := e.gatewayQuota(ctx, c.AssetID)
		if err != nil {
			return err
		}
		if held != "" {
			finished, err = e.closeProposal(ctx, c, entcontainment.StateHeld, why+"；"+held, actor)
			return err
		}
		until := e.now().Add(time.Duration(c.BlockHours) * time.Hour).Truncate(time.Second)
		if err := e.reserveGateway(ctx, g, judged, c, actor, why, cmdID, until); err != nil {
			return err
		}
		req.LeaseUntil, req.IssuedBy = &until, actor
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
	return e.DB.Containment.Get(ctx, c.ID)
}

// reserveGateway 把提案转成待下发。锁住封锁点再看一次开关：前面检查之后可能刚停用，或验证发现挡不住、刚停掉 AI 审批。
// 问模型期间改过认哪些证据的，那次判断不算数，按新配置重新审
func (e *Engine) reserveGateway(ctx context.Context, g, judged *ent.Gateway, c *ent.Containment, actor, why string, cmdID uuid.UUID, until time.Time) error {
	tx, err := e.DB.Tx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ready, err := tx.Gateway.Query().Where(entgateway.IDEQ(g.ID), entgateway.AssetIDEQ(c.AssetID), entgateway.EnabledEQ(true)).
		Where(func(s *entsql.Selector) { s.ForShare() }).Only(ctx)
	if ent.IsNotFound(err) || err == nil && actor == commandgate.ReviewerActor && !ready.AiApprove {
		return fmt.Errorf("%w：封锁点刚停用、删除，或不再由 AI 审批", ErrExecutorUnavailable)
	}
	if err != nil {
		return err
	}
	if judged != nil && !sameEvidence(ready, judged) {
		return fmt.Errorf("%w：封锁点认哪些证据刚改过，要重新审", ErrExecutorUnavailable)
	}
	n, err := tx.Containment.Update().Where(entcontainment.IDEQ(c.ID), entcontainment.StateEQ(entcontainment.StateProposed)).
		SetState(entcontainment.StatePending).SetCommandID(cmdID).SetReason(why).SetDecidedBy(actor).SetExpiresAt(until).Save(ctx)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotProposed
	}
	return tx.Commit()
}

// gatewayProtected 入口封锁的目标保护：与 WAF 相同，另加平台管着的所有主机
func (e *Engine) gatewayProtected(ctx context.Context, host *ent.Asset, address, approver, remote string) (string, error) {
	reason, err := e.protectedAddress(ctx, e.DB, host, address, approver, remote)
	if err != nil || reason != "" {
		return reason, err
	}
	own, err := e.managedAddress(ctx, address)
	if own {
		reason = address + " 是平台管理的主机自己的地址"
	}
	return reason, err
}

// signedIn 近 7 天有人从这个地址成功登录过本组主机或单点登录：AI 不在入口封它，留给人
func (e *Engine) signedIn(ctx context.Context, group uuid.UUID, address string) (string, error) {
	n, _, err := e.logins(ctx, group, address, e.now())
	if n == 0 {
		return "", err
	}
	return fmt.Sprintf("近 7 天有 %d 次从这个地址成功登录，不在网关上自动封锁", n), err
}

var gatewayReasons = map[string]string{
	ExecutorOff:      "未开启 RESPONSE_ENABLED",
	ExecutorDisabled: "网关封锁已停用",
	ExecutorOffline:  "网关上的 agent 离线",
	ExecutorRemoved:  "网关封锁点已删除，或网关主机已下线、移出本组",
	GatewayNoLease:   "网关上的 agent 不能让封锁在本地到期，请先升级",
}

// elsewhere 从探针看到的来源里去掉归 WAF 管的：WAF 24 小时内报过它，并且探针没看到它在打 WAF 之外的网站
func (e *Engine) elsewhere(ctx context.Context, g *ent.Gateway, sources []blockSource, now time.Time) ([]blockSource, error) {
	if len(sources) == 0 || !e.ExecutorsEnabled {
		return sources, nil
	}
	wafs, err := e.DB.Executor.Query().Where(executor.GroupIDEQ(g.GroupID), executor.EnabledEQ(true), executor.AlertIntegrationIDNotNil()).All(ctx)
	if err != nil || len(wafs) == 0 {
		return sources, err
	}
	var ids []uuid.UUID
	for _, x := range wafs {
		ids = append(ids, *x.AlertIntegrationID)
	}
	seen, err := e.reportedSites(ctx, g.GroupID, ids, "", "", now.Add(-blockFactWindow))
	if err != nil {
		return nil, err
	}
	// 别的网关转发的，在这里封也挡不住
	here := " AND (e.raw #>> '{metadata,visitor_ip}' IS NULL OR " + forwardedBy(gatewayPoint(g).trusted()) + ")"
	var covered map[string]bool
	out := sources[:0:0]
	for _, s := range sources {
		if _, ok := seen[canonicalIP(s.address)]; !ok {
			out = append(out, s)
			continue
		}
		if covered == nil {
			if covered, err = e.wafSites(ctx, g.GroupID, ids, now); err != nil {
				return nil, err
			}
		}
		theirs, err := e.reportedSites(ctx, g.GroupID, g.AlertIntegrationIds, s.address, here, now.Add(-blockFactWindow))
		if err != nil {
			return nil, err
		}
		for site := range theirs[canonicalIP(s.address)] {
			if !covered[site] {
				out = append(out, s)
				break
			}
		}
	}
	return out, nil
}

// wafSites 这些 WAF 集成最近报过的网站，就当是 WAF 护着的
func (e *Engine) wafSites(ctx context.Context, group uuid.UUID, wafs []uuid.UUID, now time.Time) (map[string]bool, error) {
	all, err := e.reportedSites(ctx, group, wafs, "", "", now.Add(-wafSitesWindow))
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, sites := range all {
		for site := range sites {
			out[site] = true
		}
	}
	return out, nil
}

// reportedSites 这些集成报过的来源地址与各自打过的网站；address 非空只看这一个，event 另外限定触发事件
func (e *Engine) reportedSites(ctx context.Context, group uuid.UUID, integrations []uuid.UUID, address, event string, since time.Time) (map[string]map[string]bool, error) {
	rows, err := e.SQL.QueryContext(ctx, `SELECT DISTINCT `+connector.SourceSQL+`, COALESCE(e.raw #>> '{evidences,0,http_request,url,hostname}', '')
 FROM alerts a JOIN events e ON e.id = a.event_id AND e.ts = a.ts
 WHERE a.group_id = $1 AND a.integration_id = ANY(string_to_array($2, ',')::uuid[]) AND a.ts >= $3 AND e.ts >= $3 AND e.source = $4
 AND a.rule_id LIKE '`+connector.RulePrefix+`%' AND `+connector.SourceSQL+` IS NOT NULL AND ($5 = '' OR `+connector.SourceSQL+` = ANY(string_to_array($5, ',')))`+event,
		group, joinIDs(integrations), since, connector.Source, bothFormsOrAll(address))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[string]bool{}
	for rows.Next() {
		var ip, site string
		if err := rows.Scan(&ip, &site); err != nil {
			return nil, err
		}
		ip = canonicalIP(ip)
		if out[ip] == nil {
			out[ip] = map[string]bool{}
		}
		if site = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(site), ".")); site != "" {
			out[ip][site] = true
		}
	}
	return out, rows.Err()
}

func bothFormsOrAll(address string) string {
	if address == "" {
		return ""
	}
	return bothForms(address)
}

func canonicalIP(s string) string {
	if a, err := ParseBlockAddress(s); err == nil {
		return a
	}
	return s
}

func joinIDs(ids []uuid.UUID) string {
	s := make([]string, len(ids))
	for i, id := range ids {
		s[i] = id.String()
	}
	return strings.Join(s, ",")
}

var (
	// ErrGatewayAsset 网关主机不合适
	ErrGatewayAsset = errors.New("网关主机不存在、已下线、没装 agent 或没有归组")
	// ErrGatewayBusy 还有没结束的封锁，不能换主机或删除
	ErrGatewayBusy = errors.New("网关上还有待审批或生效中的封锁，先处理完再换主机或删除")
	// ErrGatewaySource 证据集成不合适
	ErrGatewaySource = errors.New("证据来源须是授权 events:write、且与网关授权同一个组的集成，并且不能是 WAF 执行器的告警来源")
)

// GatewayInput 控制台提交的封锁点配置
type GatewayInput struct {
	AssetID             uuid.UUID   `json:"assetId"`
	Label               string      `json:"label"`
	AlertIntegrationIDs []uuid.UUID `json:"alertIntegrationIds"`
	Enabled             bool        `json:"enabled"`
	AIApprove           bool        `json:"aiApprove"`
	TrustForwarded      bool        `json:"trustForwarded"`
}

// SaveGateway 新建（id 为空）或修改封锁点。换主机要等手上的封锁都结束
func SaveGateway(ctx context.Context, tx *ent.Tx, id *uuid.UUID, in GatewayInput) (*ent.Gateway, error) {
	// 锁住主机行：与主机换组互斥
	host, err := tx.Asset.Query().Where(entasset.IDEQ(in.AssetID), entasset.RetiredAtIsNil(), entasset.AgentIDNotNil(), entasset.GroupIDNotNil()).
		Where(func(s *entsql.Selector) { s.ForUpdate() }).Only(ctx)
	if ent.IsNotFound(err) {
		return nil, ErrGatewayAsset
	}
	if err != nil {
		return nil, err
	}
	var g *ent.Gateway
	var kept []uuid.UUID
	if id != nil {
		if g, err = tx.Gateway.Query().Where(entgateway.IDEQ(*id)).Where(func(s *entsql.Selector) { s.ForUpdate() }).Only(ctx); err != nil {
			return nil, err
		}
		if g.AssetID != in.AssetID {
			if err := gatewayIdle(ctx, tx, g.AssetID); err != nil {
				return nil, err
			}
		}
		if g.GroupID == *host.GroupID {
			kept = g.AlertIntegrationIds
		}
	}
	sources := []uuid.UUID{}
	for _, source := range in.AlertIntegrationIDs {
		if slices.Contains(sources, source) {
			continue
		}
		// 没换的不再查：它后来被收回了权限，也要能改别的项、停用封锁点
		if !slices.Contains(kept, source) {
			i, err := tx.Integration.Query().Where(entintegration.IDEQ(source)).Only(ctx)
			if err != nil && !ent.IsNotFound(err) {
				return nil, err
			}
			granted, err := tx.IntegrationGroup.Query().Where(integrationgroup.IntegrationIDEQ(source), integrationgroup.GroupIDEQ(*host.GroupID)).Exist(ctx)
			if err != nil {
				return nil, err
			}
			waf, err := tx.Executor.Query().Where(executor.AlertIntegrationIDEQ(source)).Exist(ctx)
			if err != nil {
				return nil, err
			}
			if i == nil || !granted || waf || !slices.Contains(i.Scopes, scopeEvents) {
				return nil, ErrGatewaySource
			}
		}
		sources = append(sources, source)
	}
	if g == nil {
		return tx.Gateway.Create().SetGroupID(*host.GroupID).SetAssetID(host.ID).SetLabel(in.Label).SetAlertIntegrationIds(sources).
			SetEnabled(in.Enabled).SetAiApprove(in.AIApprove).SetTrustForwarded(in.TrustForwarded).Save(ctx)
	}
	return tx.Gateway.UpdateOne(g).SetGroupID(*host.GroupID).SetAssetID(host.ID).SetLabel(in.Label).SetAlertIntegrationIds(sources).
		SetEnabled(in.Enabled).SetAiApprove(in.AIApprove).SetTrustForwarded(in.TrustForwarded).Save(ctx)
}

// DeleteGateway 删除封锁点，历史处置保留
func DeleteGateway(ctx context.Context, tx *ent.Tx, id uuid.UUID) error {
	g, err := tx.Gateway.Query().Where(entgateway.IDEQ(id)).Where(func(s *entsql.Selector) { s.ForUpdate() }).Only(ctx)
	if err != nil {
		return err
	}
	if err := gatewayIdle(ctx, tx, g.AssetID); err != nil {
		return err
	}
	return tx.Gateway.DeleteOne(g).Exec(ctx)
}

func gatewayIdle(ctx context.Context, tx *ent.Tx, asset uuid.UUID) error {
	busy, err := tx.Containment.Query().Where(entcontainment.AssetIDEQ(asset), entcontainment.KindEQ(kindBlockNetwork), entcontainment.BlockHoursGT(0),
		entcontainment.StateIn(entcontainment.StateProposed, entcontainment.StatePending, entcontainment.StateActive)).Exist(ctx)
	if err == nil && busy {
		return ErrGatewayBusy
	}
	return err
}
