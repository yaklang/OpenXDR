package containment

// 网关封锁生效后，回查一次流量，看它是不是真的挡住了。agent 的回执只说明规则装上了，说明不了流量都从这台主机走。
//
//   - 只看生效之后新建的连接：之前建好的连接可能还留着没结束的记录
//   - 有应答指两个方向都有包。经网关仍有应答，说明这个封锁点挡不住，停掉它的 AI 审批并通知；
//     应答来自别的主机，说明那条路不经过网关，只记下来
//   - 查不到不影响封锁和到期，隔几分钟再试，过了时限就记着查不到
//   - WAF 上的封锁不查：它会给被挡的人回一个拦截页，从连接上看不出区别

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	entcontainment "openxdr/server/ent/containment"
	entgateway "openxdr/server/ent/gateway"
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
)

// Contact 一个外部地址与我们某台主机的一条连接
type Contact struct {
	Host string
	Port int64
	// Start 连接开始的时间
	Start time.Time
	// Counted 流量源给了两个方向的包数或字节数；没给就看不出有没有应答
	Counted bool
	// Answered 两个方向都有包
	Answered bool
}

// ContactLookup 回查 address 在这段时间里与本组的连接，最近的在前。查不到时返回原因码
type ContactLookup func(ctx context.Context, group uuid.UUID, address string, from, to time.Time) (contacts []Contact, reason string, err error)

func (e *Engine) verifyBlocks(ctx context.Context) error {
	if e.Contacts == nil {
		return nil
	}
	now := e.now()
	rows, err := e.DB.Containment.Query().Where(entcontainment.KindEQ(kindBlockNetwork), entcontainment.BlockHoursGT(0), entcontainment.GroupIDNotNil(),
		entcontainment.StateEQ(entcontainment.StateActive), entcontainment.LiftCommandIDIsNil(),
		entcontainment.Or(entcontainment.VerifiedAtIsNil(),
			entcontainment.And(entcontainment.VerifyEQ(entcontainment.VerifyUnknown), entcontainment.VerifiedAtLT(now.Add(-verifyRetry))))).
		Order(ent.Asc(entcontainment.FieldCreatedAt)).All(ctx)
	if err != nil {
		return err
	}
	for _, c := range rows {
		if err := e.verifyBlock(ctx, c, now); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) verifyBlock(ctx context.Context, c *ent.Containment, now time.Time) error {
	cmd, err := e.DB.Command.Get(ctx, ptr(c.CommandID))
	if ent.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if cmd.CompletedAt == nil || now.Before(cmd.CompletedAt.Add(verifyAfter)) || c.VerifiedAt != nil && now.After(cmd.CompletedAt.Add(verifyGiveUp)) {
		return nil
	}
	host, err := e.DB.Asset.Get(ctx, c.AssetID)
	if ent.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	from := cmd.CompletedAt.Add(verifyGrace)
	to := now
	if to.Sub(from) > time.Hour {
		to = from.Add(time.Hour)
	}
	contacts, reason, err := e.Contacts(ctx, *c.GroupID, c.Target, from, to)
	if err != nil {
		return err
	}
	result, note := entcontainment.VerifyUnknown, reason
	if reason == "" {
		result, note = judgeContacts(host, contacts, from)
	}
	if result == entcontainment.VerifyAnswered {
		return e.notBlocked(ctx, c, note, now)
	}
	_, err = stillActive(e.DB.Containment.Update(), c).SetVerify(result).SetVerifyNote(note).SetVerifiedAt(now).Save(ctx)
	return err
}

// stillActive 查的这段时间里可能已经解除，解除了就不记
func stillActive(u *ent.ContainmentUpdate, c *ent.Containment) *ent.ContainmentUpdate {
	return u.Where(entcontainment.IDEQ(c.ID), entcontainment.StateEQ(entcontainment.StateActive), entcontainment.LiftCommandIDIsNil())
}

// judgeContacts 从生效之后的连接看出封锁有没有用；note 是仍有应答的地址
func judgeContacts(gateway *ent.Asset, contacts []Contact, from time.Time) (entcontainment.Verify, string) {
	fresh := slices.DeleteFunc(slices.Clone(contacts), func(c Contact) bool { return c.Start.Before(from) })
	elsewhere, uncounted := "", false
	for _, c := range fresh {
		where := net.JoinHostPort(c.Host, strconv.FormatInt(c.Port, 10))
		switch {
		case !c.Counted:
			uncounted = true
		case c.Answered && ownAddress(gateway, c.Host):
			return entcontainment.VerifyAnswered, where
		case c.Answered:
			elsewhere = cmp.Or(elsewhere, where)
		}
	}
	switch {
	case elsewhere != "":
		return entcontainment.VerifyElsewhere, elsewhere
	case uncounted:
		return entcontainment.VerifyUnknown, "no_counts"
	case len(fresh) == 0:
		return entcontainment.VerifyQuiet, ""
	}
	return entcontainment.VerifyBlocked, ""
}

// notBlocked 经网关仍有应答：记下来，停掉这个封锁点的 AI 审批，通知一次
func (e *Engine) notBlocked(ctx context.Context, c *ent.Containment, where string, now time.Time) error {
	tx, err := e.DB.Tx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	n, err := stillActive(tx.Containment.Update(), c).SetVerify(entcontainment.VerifyAnswered).SetVerifyNote(where).SetVerifiedAt(now).Save(ctx)
	if err != nil || n == 0 {
		return err
	}
	stopped, err := tx.Gateway.Update().Where(entgateway.AssetIDEQ(c.AssetID), entgateway.AiApproveEQ(true)).SetAiApprove(false).Save(ctx)
	if err != nil {
		return err
	}
	if stopped > 0 {
		if err := audit.Checked(ctx, tx.AuditLog.Create(), "containment", "server", "gateway_ai_stopped", c.ID.String(),
			fmt.Sprintf("封锁 %s 后经 %s 仍有应答，停用这个网关的 AI 审批", c.Target, where)); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	slog.Warn("网关封锁没有生效", "id", c.ID, "address", c.Target, "answered", where, "ai_stopped", stopped > 0)
	// AI 批的几条一起没挡住时，只在停用那一次说；人批的每条都说
	if e.Notify == nil || stopped == 0 && c.DecidedBy != nil && *c.DecidedBy == commandgate.ReviewerActor {
		return nil
	}
	text := fmt.Sprintf("%s 在网关上封锁后，仍能从 %s 得到应答。请检查这个地址的流量是否真的经过网关主机。", c.Target, where)
	if stopped > 0 {
		text += "\n这个网关已停用 AI 审批，查清后到「系统集成」重新打开。"
	}
	if err := e.Notify(ctx, "网关封锁没有挡住 "+c.Target, text, "/containment"); err != nil {
		slog.Error("网关封锁没有生效，通知未能发出", "id", c.ID, "err", err)
	}
	return nil
}
