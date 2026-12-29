package containment

// 网关封锁生效后，回查一次流量，看它是不是真的挡住了。agent 的回执只说明规则装上了，说明不了流量都从这台主机走。
//
//   - 只看生效之后新建的连接：之前建好的连接可能还留着没结束的记录
//   - 有应答指两个方向都有包。经网关仍有应答，说明这个封锁点挡不住，停掉它的 AI 审批并通知；
//     应答来自别的主机，说明那条路不经过网关，只记下来
//   - 说挡住了，至少要看到它又来连网关而没有应答；只看到别的连接、或地址归属说不清，都记查不到
//   - 查不到不影响封锁和到期，隔几分钟再试，过了时限就记着查不到
//   - 期限快到就不查了：agent 会自己解封，之后的应答不能算没挡住
//   - WAF 上的封锁不查：它会给被挡的人回一个拦截页，从连接上看不出区别

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"time"

	entsql "entgo.io/ent/dialect/sql"
	"github.com/google/uuid"

	"openxdr/server/ent"
	entasset "openxdr/server/ent/asset"
	entcontainment "openxdr/server/ent/containment"
	entgateway "openxdr/server/ent/gateway"
	"openxdr/server/ent/predicate"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/commandgate"
)

const (
	// verifyAfter 生效多久后查；verifyGrace 生效之后这么久内的连接不算，容下两边时钟的偏差
	verifyAfter = 10 * time.Minute
	verifyGrace = 2 * time.Minute
	// 查不到时隔多久再试，生效多久后不再试
	verifyRetry  = 5 * time.Minute
	verifyGiveUp = 40 * time.Minute

	verifyInterval = 30 * time.Second
)

// Contact 一个外部地址与我们某台主机的一条连接
type Contact struct {
	Host string
	Port int64
	// Start 连接开始的时间
	Start time.Time
	// Counted 流量源给了两个方向的包数或字节数；没给就看不出有没有应答
	Counted bool
	// Sent 外部地址发来过包；Answered 我们也回了包
	Sent, Answered bool
}

// Contacts 回查结果，最近的在前。Partial 表示还有更早的没列出来
type Contacts struct {
	Items   []Contact
	Partial bool
}

// ContactLookup 回查 address 在这段时间里与本组的连接。查不到时返回原因码
type ContactLookup func(ctx context.Context, group uuid.UUID, address string, from, to time.Time) (found Contacts, reason string, err error)

// RunVerify 单活循环。回查要等流量源应答，不和封锁审批挤在一起
func (e *Engine) RunVerify(ctx context.Context) {
	if e.Contacts == nil {
		<-ctx.Done()
		return
	}
	t := time.NewTicker(verifyInterval)
	defer t.Stop()
	for {
		if err := e.verifyBlocks(ctx); err != nil && ctx.Err() == nil {
			slog.Error("核对网关封锁效果失败，稍后重试", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (e *Engine) verifyBlocks(ctx context.Context) error {
	rows, err := e.DB.Containment.Query().Where(entcontainment.KindEQ(kindBlockNetwork), entcontainment.BlockHoursGT(0), entcontainment.GroupIDNotNil(),
		entcontainment.StateEQ(entcontainment.StateActive), entcontainment.LiftCommandIDIsNil(),
		entcontainment.Or(entcontainment.VerifiedAtIsNil(),
			entcontainment.And(entcontainment.Or(entcontainment.VerifyIsNil(), entcontainment.VerifyEQ(entcontainment.VerifyUnknown)),
				entcontainment.VerifiedAtLT(e.now().Add(-verifyRetry))))).
		Order(ent.Asc(entcontainment.FieldCreatedAt)).All(ctx)
	if err != nil {
		return err
	}
	for _, c := range rows {
		if err := e.verifyBlock(ctx, c); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) verifyBlock(ctx context.Context, c *ent.Containment) error {
	cmd, err := e.DB.Command.Get(ctx, ptr(c.CommandID))
	if ent.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	now := e.now()
	// expires_at 在解除失败后会往后推，agent 的期限从下发时算
	ends := cmd.CreatedAt.Add(time.Duration(c.BlockHours)*time.Hour - verifyGrace)
	if cmd.CompletedAt == nil || now.Before(cmd.CompletedAt.Add(verifyAfter)) || !now.Before(ends) ||
		c.VerifiedAt != nil && now.After(cmd.CompletedAt.Add(verifyGiveUp)) {
		return nil
	}
	from := cmd.CompletedAt.Add(verifyGrace)
	to := now
	if to.Sub(from) > time.Hour {
		to = from.Add(time.Hour)
	}
	found, reason, err := e.Contacts(ctx, *c.GroupID, c.Target, from, to)
	if err != nil {
		return err
	}
	hosts, err := e.DB.Asset.Query().Where(entasset.GroupIDEQ(*c.GroupID), entasset.RetiredAtIsNil()).Select(entasset.FieldID, entasset.FieldIPAddrs).All(ctx)
	if err != nil {
		return err
	}
	result, note := entcontainment.VerifyUnknown, reason
	if reason == "" {
		result, note = judgeContacts(c.AssetID, hosts, found, from)
	}
	if result == entcontainment.VerifyAnswered {
		return e.notBlocked(ctx, c, note, cmd.CompletedAt.Add(verifyGiveUp))
	}
	return e.DB.Containment.Update().Where(sameCheck(c)).SetVerify(result).SetVerifyNote(note).SetVerifiedAt(e.now()).Exec(ctx)
}

// sameCheck 查的这段时间里没有解除，也没有别的节点先记下结果
func sameCheck(c *ent.Containment) predicate.Containment {
	at := entcontainment.VerifiedAtIsNil()
	if c.VerifiedAt != nil {
		at = entcontainment.VerifiedAtEQ(*c.VerifiedAt)
	}
	return entcontainment.And(entcontainment.IDEQ(c.ID), entcontainment.StateEQ(entcontainment.StateActive), entcontainment.LiftCommandIDIsNil(), at)
}

// judgeContacts 从生效之后的连接看出封锁有没有用；note 是仍有应答的地址，或看不出来的原因码
func judgeContacts(gateway uuid.UUID, hosts []*ent.Asset, found Contacts, from time.Time) (entcontainment.Verify, string) {
	elsewhere, why, tried, seen := "", "", false, false
	for _, c := range found.Items {
		if c.Start.Before(from) {
			continue
		}
		seen = true
		here, others := false, false
		for _, h := range hosts {
			if ownAddress(h, c.Host) {
				here, others = here || h.ID == gateway, others || h.ID != gateway
			}
		}
		where := net.JoinHostPort(c.Host, strconv.FormatInt(c.Port, 10))
		switch {
		case !c.Counted:
			why = cmp.Or(why, "no_counts")
		case here && others: // 主备切换的虚拟地址，分不清是谁应答的
			why = cmp.Or(why, "shared_address")
		case here && c.Answered:
			return entcontainment.VerifyAnswered, where
		case here && c.Sent:
			tried = true
		case c.Answered:
			elsewhere = cmp.Or(elsewhere, where)
		}
	}
	switch {
	case elsewhere != "":
		return entcontainment.VerifyElsewhere, elsewhere
	case tried: // 规则对这个地址要么全挡要么全不挡，没列全也够判断
		return entcontainment.VerifyBlocked, ""
	case !seen && !found.Partial:
		return entcontainment.VerifyQuiet, ""
	}
	return entcontainment.VerifyUnknown, cmp.Or(why, "not_at_gateway")
}

// notBlocked 经网关仍有应答：先停掉这个封锁点的 AI 审批，通知发出去了再记结果。
// 中途断了或没发出去，过几分钟会重查、重发；到了时限不管发没发都记下
func (e *Engine) notBlocked(ctx context.Context, c *ent.Containment, where string, giveUp time.Time) error {
	if live, err := e.stopAI(ctx, c, where); err != nil || !live {
		return err
	}
	byAI := c.DecidedBy != nil && *c.DecidedBy == commandgate.ReviewerActor
	// AI 批的几条一起没挡住，说一次就够；人批的每条都说
	told, err := e.DB.Containment.Query().Where(entcontainment.AssetIDEQ(c.AssetID), entcontainment.IDNEQ(c.ID), entcontainment.VerifyEQ(entcontainment.VerifyAnswered),
		entcontainment.VerifiedAtGT(e.now().Add(-time.Hour))).Exist(ctx)
	if err != nil {
		return err
	}
	if e.Notify != nil && !(byAI && told) {
		text := fmt.Sprintf("%s 在网关上封锁后，仍能从 %s 得到应答。请检查这个地址的流量是否真的经过网关主机。", c.Target, where)
		if byAI {
			text += "\n这个网关已停用 AI 审批，查清后到「系统集成」重新打开。"
		}
		if err := e.Notify(ctx, "网关封锁没有挡住 "+c.Target, text, "/containment"); err != nil {
			slog.Error("网关封锁没有生效，通知未能发出", "id", c.ID, "err", err)
			if now := e.now(); now.Add(verifyRetry).Before(giveUp) {
				return e.DB.Containment.Update().Where(sameCheck(c)).SetVerifiedAt(now).Exec(ctx)
			}
		}
	}
	return e.DB.Containment.Update().Where(sameCheck(c)).SetVerify(entcontainment.VerifyAnswered).SetVerifyNote(where).SetVerifiedAt(e.now()).Exec(ctx)
}

// stopAI 停掉这个封锁点的 AI 审批；live 为 false 表示这条不用再记了
func (e *Engine) stopAI(ctx context.Context, c *ent.Containment, where string) (live bool, err error) {
	tx, err := e.DB.Tx(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	// 锁住这条再确认一遍：别的节点已经记了结果，或人已经解除，就不动开关
	live, err = tx.Containment.Query().Where(sameCheck(c)).Where(func(s *entsql.Selector) { s.ForUpdate() }).Exist(ctx)
	if err != nil || !live {
		return false, err
	}
	stopped, err := tx.Gateway.Update().Where(entgateway.AssetIDEQ(c.AssetID), entgateway.AiApproveEQ(true)).SetAiApprove(false).Save(ctx)
	if err != nil {
		return false, err
	}
	slog.Warn("网关封锁没有生效", "id", c.ID, "address", c.Target, "answered", where, "ai_stopped", stopped > 0)
	if stopped == 0 {
		return true, nil
	}
	if err := audit.Checked(ctx, tx.AuditLog.Create(), "containment", "server", "gateway_ai_stopped", c.ID.String(),
		fmt.Sprintf("封锁 %s 后经 %s 仍有应答，停用这个网关的 AI 审批", c.Target, where)); err != nil {
		return false, err
	}
	return true, tx.Commit()
}
