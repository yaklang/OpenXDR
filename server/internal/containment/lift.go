package containment

import (
	"context"
	"errors"
	"time"

	"openxdr/server/ent"
	entcontainment "openxdr/server/ent/containment"
	"openxdr/server/ent/predicate"
	"openxdr/server/internal/response"
)

// reverse 人工能撤回的处置与对应的恢复动作。结束进程撤不回
var reverse = map[string]string{
	"isolate_host":      "unisolate_host",
	"isolate_container": "unisolate_container",
	"block_network":     "unblock_network",
	KindBlockAddress:    KindUnblockAddress,
	"quarantine_file":   "restore_file",
	"disable_account":   "enable_account",
	// SSO 账号由 server 直接调 Authentik 恢复，不经 agent（见 sso.go 的 LiftSSO）
	KindSSO: "enable_sso_account",
}

// ErrNotLiftable 这条处置不在生效中，或动作撤不回（结束进程）
var ErrNotLiftable = errors.New("只有生效中或执行结果未知的封锁、隔离与已执行的隔离文件、锁定账号可以解除")

// Lift 人工解除或恢复一条处置：先原子预留确定性 LiftCommandID 再下发恢复动作，收到成功回执才经对账记 lifted。
// 已有解除指令在途或结果未知时不重复建指令；解除时间之前的证据不再触发同一处置（见 decide），新的证据照样会。
func Lift(ctx context.Context, db *ent.Client, hub *response.Hub, c *ent.Containment, actor, why string) (*ent.Containment, error) {
	curr, err := db.Containment.Get(ctx, c.ID)
	if err != nil {
		return nil, err
	}
	initial, err := initialStatus(ctx, db, curr)
	if err != nil {
		return nil, err
	}
	if !Liftable(curr, initial) {
		return nil, ErrNotLiftable
	}
	if curr.Kind == KindSSO {
		return nil, errors.New("SSO 账号恢复须经身份源接口（LiftSSO），不能经 agent 下发")
	}
	if External(curr.Kind) {
		if !hub.Enabled {
			return nil, errors.New("响应能力未启用（RESPONSE_ENABLED），解封送不到执行器；封锁会在到期时由执行器自行解除")
		}
		return liftBlock(ctx, db, curr.ID, actor, why)
	}
	reason := buildManualLiftReason(curr.Reason, actor, why)

	existingCmd, cmdID, _, err := resolveLiftCommand(ctx, db, curr)
	if err != nil {
		return nil, err
	}
	if existingCmd != nil {
		return settleExistingLift(ctx, db, curr, existingCmd, actor, reason)
	}
	// 已预留同一 cmdID 却没有这条指令：上次在建单前失败或进程中断，也可能另一调用正在建单。
	// 照常按同一个 ID 预留并下发：Hub.Issue 按 ID 幂等，不会重复建单或重送

	reserve := db.Containment.Update().
		Where(
			entcontainment.IDEQ(curr.ID),
			entcontainment.StateIn(liftableStates...),
			sameLiftCommandPredicate(curr),
		).
		SetLiftCommandID(cmdID).
		SetLiftedBy(actor).
		SetReason(reason)
	n, err := reserve.Save(ctx)
	if err != nil {
		return nil, err
	}
	if n == 0 {
		latest, getErr := db.Containment.Get(ctx, curr.ID)
		if getErr != nil {
			return nil, getErr
		}
		initial, err := initialStatus(ctx, db, latest)
		if err != nil {
			return nil, err
		}
		if !Liftable(latest, initial) {
			return nil, ErrNotLiftable
		}
		existingCmd, _, _, err := resolveLiftCommand(ctx, db, latest)
		if err != nil {
			return nil, err
		}
		if existingCmd != nil {
			return settleExistingLift(ctx, db, latest, existingCmd, actor, buildManualLiftReason(latest.Reason, actor, why))
		}
		return latest, nil
	}

	kind := reverse[curr.Kind]
	cmd, issueErr := hub.Issue(ctx, response.Request{
		CommandID: cmdID, AssetID: curr.AssetID, Kind: kind, Target: curr.Target, IncidentID: curr.IncidentID, IssuedBy: actor,
		LeasedOnly: timedBlock(curr),
	})
	// 自动到期（IssuedBy="auto"）与人工解除并发竞争同一预留 cmdID 时，Hub.Issue 会因 IssuedBy 不同返回主键冲突；
	// 查出已建好的同一解除指令走统一结算路径，避免暴露原始 DB 约束错误。
	if cmd == nil && ent.IsConstraintError(issueErr) {
		if prior, lookupErr := db.Command.Get(ctx, cmdID); lookupErr == nil && prior.AssetID == curr.AssetID && prior.Kind == kind {
			// 对方那条已下发失败（如 agent 离线）：照实报错，不能让人工解除看起来成功了而处置仍在生效
			if prior.Status == "failed" {
				return nil, errors.New("恢复指令下发失败：agent 未收到，处置仍在生效，请稍后重试")
			}
			return settleExistingLift(ctx, db, curr, prior, actor, reason)
		}
	}
	if issueErr != nil && !errors.Is(issueErr, response.ErrDeliveryUnknown) && cmd == nil {
		wctx, cancel := detached(ctx)
		defer cancel()
		if _, lookupErr := db.Command.Get(wctx, cmdID); ent.IsNotFound(lookupErr) {
			rollback := db.Containment.Update().
				Where(entcontainment.IDEQ(curr.ID), entcontainment.LiftCommandIDEQ(cmdID)).
				ClearLiftedBy().SetReason(curr.Reason)
			if curr.LiftCommandID == nil {
				rollback.ClearLiftCommandID()
			} else {
				rollback.SetLiftCommandID(*curr.LiftCommandID)
			}
			_ = rollback.Exec(wctx)
		}
		return nil, issueErr
	}
	if cmd == nil {
		return db.Containment.Get(ctx, curr.ID)
	}
	if cmd.Status == "failed" || cmd.Status == "unsupported" {
		detail := "agent 未执行"
		if cmd.Detail != nil && *cmd.Detail != "" {
			detail = *cmd.Detail
		}
		if cmd.Status == "failed" {
			_ = db.Containment.Update().
				Where(entcontainment.IDEQ(curr.ID), entcontainment.LiftCommandIDEQ(cmd.ID)).
				ClearLiftedBy().ClearLiftCommandID().Exec(ctx)
		}
		return nil, errors.New("恢复指令下发失败：" + detail)
	}
	if cmd.Status == "succeeded" {
		ended := time.Now()
		if cmd.CompletedAt != nil {
			ended = *cmd.CompletedAt
		}
		_ = db.Containment.Update().
			Where(entcontainment.IDEQ(curr.ID), entcontainment.LiftCommandIDEQ(cmd.ID)).
			SetState(entcontainment.StateLifted).SetLiftedBy(actor).SetEndedAt(ended).SetReason(reason).Exec(ctx)
	} else if cmd.Status == "unknown" || errors.Is(issueErr, response.ErrDeliveryUnknown) {
		_ = db.Containment.Update().
			Where(entcontainment.IDEQ(curr.ID), entcontainment.LiftCommandIDEQ(cmd.ID)).
			SetLiftedBy(actor).SetReason(appendReasonOnce(reason, "解除执行结果未知（禁止自动重发）")).Exec(ctx)
	}
	return db.Containment.Get(ctx, curr.ID)
}

func sameLiftCommandPredicate(curr *ent.Containment) predicate.Containment {
	if curr.LiftCommandID == nil {
		return entcontainment.LiftCommandIDIsNil()
	}
	return entcontainment.LiftCommandIDEQ(*curr.LiftCommandID)
}

func settleExistingLift(ctx context.Context, db *ent.Client, curr *ent.Containment, prev *ent.Command, actor, reason string) (*ent.Containment, error) {
	switch prev.Status {
	case "succeeded":
		ended := time.Now()
		if prev.CompletedAt != nil {
			ended = *prev.CompletedAt
		}
		_ = db.Containment.Update().
			Where(entcontainment.IDEQ(curr.ID), entcontainment.StateIn(liftableStates...), sameLiftCommandPredicate(curr)).
			SetLiftCommandID(prev.ID).SetState(entcontainment.StateLifted).SetLiftedBy(actor).SetEndedAt(ended).SetReason(reason).Exec(ctx)
		return db.Containment.Get(ctx, curr.ID)
	case "sent", "pending", "unknown":
		upd := db.Containment.Update().
			Where(entcontainment.IDEQ(curr.ID), entcontainment.StateIn(liftableStates...), sameLiftCommandPredicate(curr)).
			SetLiftCommandID(prev.ID).SetReason(reason)
		if curr.LiftedBy == nil || *curr.LiftedBy == "" {
			upd.SetLiftedBy(actor)
		}
		_ = upd.Exec(ctx)
		return db.Containment.Get(ctx, curr.ID)
	case "unsupported":
		return nil, errors.New("恢复指令下发失败：agent 不支持该动作")
	default:
		return db.Containment.Get(ctx, curr.ID)
	}
}

func buildManualLiftReason(base, actor, why string) string {
	suffix := actor + " 人工解除"
	if why != "" {
		suffix += "：" + why
	}
	return appendReasonOnce(base, suffix)
}

// liftableStates 能下发解除的状态；pending 只限初次指令结果未知的（见 Liftable）
var liftableStates = []entcontainment.State{entcontainment.StateActive, entcontainment.StateExecuted, entcontainment.StatePending}

// Liftable 这条处置现在能不能人工解除或恢复。initial 是初次处置指令的回执状态：
// 结果未知（unknown）而停在 pending 的可能已经生效，允许解除，下发恢复动作兜底；
// 仍在途（sent/pending）的不行，恢复动作可能抢在处置前面执行。外部执行器的任务还没被取走（pending）时可以直接作废
func Liftable(c *ent.Containment, initial string) bool {
	_, ok := reverse[c.Kind]
	return ok && (c.State == entcontainment.StateActive || c.State == entcontainment.StateExecuted ||
		c.State == entcontainment.StatePending && (initial == "unknown" && c.Kind != KindSSO || initial == "pending" && External(c.Kind)))
}

// initialStatus 停在 pending 的处置的初次指令回执状态；其他状态用不到，返回空
func initialStatus(ctx context.Context, db *ent.Client, c *ent.Containment) (string, error) {
	if c.State != entcontainment.StatePending || c.CommandID == nil {
		return "", nil
	}
	cmd, err := db.Command.Get(ctx, *c.CommandID)
	if ent.IsNotFound(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return cmd.Status, nil
}
