// Package containment 自主响应：确定性信号命中后，不等研判、不等人，按角色和处置等级直接遏制。
//
// 设计见 documentation/05-response/autonomous-response.md。要点：
//   - 遏制攻击来源，受害方只做外科手术式的处置（封锁来源、锁定被攻破的账号），永远不隔离受害主机
//   - 动作强度看处置等级：实验可以隔离整机，生产不隔离，核心只封锁与结束确认恶意的进程
//   - 封锁与隔离主机是租约：证据持续就续期，到期自动解除。结束进程、隔离文件、锁定账号一次性执行，
//     不自动恢复——把被爆破的账号自动解锁、把恶意文件自动放回，都比不恢复更危险
//   - 没执行的决定也落表，决策记录就是 containments
//   - 熔断：一小时内执行太多、或一个组里隔离的主机太多，就只记录不执行。宁可漏处置，不能让一个误报信号关掉全网
//
// 单活运行（cluster.RunLeader），同一时刻只有一个节点在做决定，表里的键不会并发撞车。
package containment

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	entsql "entgo.io/ent/dialect/sql"
	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/alert"
	entasset "openxdr/server/ent/asset"
	entcommand "openxdr/server/ent/command"
	entcontainment "openxdr/server/ent/containment"
	"openxdr/server/ent/predicate"
	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/cluster"
	"openxdr/server/internal/ipdb"
	"openxdr/server/internal/response"
	"openxdr/server/internal/triage"
)

// 自动处置范围：lab 只处置涉及实验等级主机的攻击（上线初期），all 不限
const (
	ScopeLab = "lab"
	ScopeAll = "all"
)

type Engine struct {
	DB  *ent.Client
	SQL *sql.DB
	Hub *response.Hub
	// 隔离主机时放行的地址（ISOLATION_ALLOW），为空则不做隔离，同时用来挡住封锁 server 自己
	AllowEndpoints []string
	// 开关与范围，每轮从控制台配置读取；为 nil 时（测试）按 Scope 常开
	Config *Store
	// 本轮生效的范围，只在单活循环里读写
	Scope string
	// 租约长度：从最后一条证据算起
	TTL func() time.Duration
	// 一小时内最多执行的处置数，超出熔断
	MaxPerHour func() int
	Interval   time.Duration
	// 测试回放历史时刻用，默认 time.Now
	Now func() time.Time
	// Runtime 统一 Solaris AI 运行时；非空且已配置模型时优先走隔离严格契约复核
	Runtime *airuntime.Runtime
	// 租约到期时复核用的模型；未配置时到期直接解除（Runtime 为空时的兼容路径）
	LLM *triage.LLM
	// 慢路径：研判结论驱动的处置门槛（见 verdict.go）；Notify 推送待审批处置，nil 不推
	Verdicts             func() VerdictPolicy
	RequireBlockApproval bool
	// 只允许有效 IP 情报的本机封禁自动执行；其他网络封禁仍走原审批策略。
	AutoBlockIntelIP bool
	// IP 情报本机封禁独享滚动一小时的处置配额。
	IntelIPMaxPerHour int
	// 只拓宽 IP 情报快路径到生产等级，不改全局 Scope，也不包括核心资产。
	IntelIPIncludeProduction bool
	Notify                   func(ctx context.Context, title, text, path string) error
	// SSO 账号的停用与恢复（Authentik），nil 时不停用 SSO 账号
	SSO SSOAccounts
	// 边界网关的主机名（CONTAINMENT_EDGE_HOSTS）：公网地址的封锁在这些主机上一并执行，见 edge.go
	EdgeHosts func() []string
	// ExecutorsEnabled 外部执行器（WAF）封 IP 的开关（EXECUTOR_RESPONSE_ENABLED）：关着不提也不派新的封锁，解封照发，见 executor.go
	ExecutorsEnabled bool
	// BlockJudge 判断一条 WAF 封锁批不批，空则用 Runtime 问模型，见 blockreview.go
	BlockJudge BlockJudge
	// Contacts 回查一个外部地址与本组的连接，用来核对网关封锁有没有生效；nil 不核对，见 verify.go
	Contacts ContactLookup
	// IPDB 离线 IP 归属库，给 AI 认地址用；空或库缺失就不给
	IPDB *ipdb.DB
	// 已处理过的结论：事件 → 研判时刻，只在单活循环里读写
	verdictSeen map[uuid.UUID]time.Time
	// 误报自动解除失败后的退避时刻：处置 ID → 下次可重试时刻，只在单活循环里读写
	clearedBackoff map[uuid.UUID]time.Time
	// fuseMu 进程内串行化熔断计数与状态预占，配合 SQL 咨询锁防止并发审批或快慢路径突破熔断上限
	fuseMu         sync.Mutex
	PlatformOrigin func(context.Context) string
}

// withFuseLock 串行化熔断计数检查与 pending 状态预占：进程内用互斥锁，配置了数据库句柄时叠加集群咨询锁。
// 临界区内只做数据库读写，严禁包含 Hub.Issue 或外部 HTTP 调用。
func (e *Engine) withFuseLock(ctx context.Context, fn func() error) error {
	e.fuseMu.Lock()
	defer e.fuseMu.Unlock()
	if e.SQL != nil {
		return cluster.WithLock(ctx, e.SQL, "containment-fuse", fn)
	}
	return fn()
}

// lookback 每轮回看多久内有新证据的告警。处置是幂等的，回看长一点只为单活切换期间不漏
const lookback = time.Hour

// 一个组里同时被隔离的主机不超过纳管主机数的这个比例（至少允许一台）
const groupIsolationPercent = 20

// 解除失败（agent 离线等）多久后再试
const liftRetry = 5 * time.Minute

// leases 可逆、按租约到期自动解除的动作与对应的解除动作；其余动作一次性执行
var leases = map[string]string{"isolate_host": "unisolate_host", "block_network": "unblock_network", "isolate_container": "unisolate_container",
	KindBlockAddress: KindUnblockAddress}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// Run 单活循环：对新证据做决定，给到期的租约下发解除。
func (e *Engine) Run(ctx context.Context) {
	t := time.NewTicker(e.Interval)
	defer t.Stop()
	for {
		if err := e.Tick(ctx); err != nil && ctx.Err() == nil {
			slog.Error("自主响应本轮失败", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Tick 关闭时只停新的处置；已生效的照常对账、到期复核或解除。
// 恶意待审批提议的通知放在末尾独立执行：它出错不能影响对账与到期解除，前面步骤出错也不能让它永远轮不到。
func (e *Engine) Tick(ctx context.Context) error {
	err := e.tickCore(ctx)
	if ctx.Err() == nil {
		if nerr := e.notifyPendingProposals(ctx); nerr != nil {
			slog.Error("待审批处置通知失败", "err", nerr)
		}
	}
	return err
}

func (e *Engine) tickCore(ctx context.Context) error {
	if err := e.reconcile(ctx); err != nil {
		return err
	}
	if e.on(ctx) {
		if err := e.react(ctx); err != nil {
			return err
		}
		if err := e.reactVerdicts(ctx); err != nil {
			return err
		}
	}
	var closeErr error
	if e.AutoBlockIntelIP {
		closeErr = e.closeIntelIPIncidents(ctx)
	}
	if err := e.expireProposals(ctx); err != nil {
		return errors.Join(closeErr, err)
	}
	if err := e.liftCleared(ctx); err != nil {
		return errors.Join(closeErr, err)
	}
	if err := e.expire(ctx); err != nil {
		return errors.Join(closeErr, err)
	}
	return errors.Join(closeErr, response.AutoVerifyCommands(ctx, e.SQL, e.now()))
}

// on 读本轮开关与范围；读不到按关闭处理，拿不准就不动手
func (e *Engine) on(ctx context.Context) bool {
	if e.Config == nil {
		return true
	}
	v, err := e.Config.Load(ctx)
	if err != nil {
		slog.Error("读取自主响应配置失败，本轮不做新处置", "err", err)
		return false
	}
	e.Scope = v.Scope
	return v.Enabled
}

func (e *Engine) reconcile(ctx context.Context) error {
	if err := e.settleStaleSSO(ctx); err != nil {
		return err
	}
	if err := sweepExecutorCommands(ctx, e.DB); err != nil {
		return err
	}
	return Reconcile(ctx, e.DB, e.now())
}

// Reconcile 对账初次处置指令（CommandID）与解除指令（LiftCommandID）的执行回执：
//   - sent / pending / unknown / unsupported 均不视为成功；unknown 绝不自动重发；
//   - 收到 succeeded 回执才推进到 active / executed 或 expired / lifted（并写 EndedAt）；
//   - 历史已标为 active / executed 但实际指令未 succeeded 的记录同步修正。
func Reconcile(ctx context.Context, db *ent.Client, now time.Time) error {
	initialRows, err := db.Containment.Query().
		Where(entcontainment.CommandIDNotNil(),
			entcontainment.StateIn(entcontainment.StatePending, entcontainment.StateActive, entcontainment.StateExecuted)).
		All(ctx)
	if err != nil {
		return err
	}
	if len(initialRows) > 0 {
		ids := make([]uuid.UUID, 0, len(initialRows))
		for _, c := range initialRows {
			ids = append(ids, *c.CommandID)
		}
		cmds, err := db.Command.Query().Where(entcommand.IDIn(ids...)).All(ctx)
		if err != nil {
			return err
		}
		byID := make(map[uuid.UUID]*ent.Command, len(cmds))
		for _, cmd := range cmds {
			byID[cmd.ID] = cmd
		}
		for _, c := range initialRows {
			if c.CommandID == nil {
				continue
			}
			cmdID := *c.CommandID
			cmd := byID[cmdID]
			if cmd == nil {
				continue
			}
			switch cmd.Status {
			case "succeeded":
				if c.State == entcontainment.StatePending {
					upd := db.Containment.Update().Where(
						entcontainment.IDEQ(c.ID),
						entcontainment.StateEQ(entcontainment.StatePending),
						entcontainment.CommandIDEQ(cmdID),
					)
					if _, lease := leases[c.Kind]; lease {
						upd.SetState(entcontainment.StateActive)
						if c.ExpiresAt == nil {
							upd.SetExpiresAt(now.Add(24 * time.Hour))
						}
					} else {
						upd.SetState(entcontainment.StateExecuted)
					}
					if err := upd.Exec(ctx); err != nil {
						return err
					}
				}
			case "failed", "unsupported":
				if c.State != entcontainment.StateFailed {
					suffix := classifyFailure(c.Kind, cmd.Status, cmd.Detail)
					reason := appendReasonOnce(c.Reason, suffix)
					ended := now
					if cmd.CompletedAt != nil {
						ended = *cmd.CompletedAt
					}
					n, err := db.Containment.Update().Where(
						entcontainment.IDEQ(c.ID),
						entcontainment.StateEQ(c.State),
						entcontainment.CommandIDEQ(cmdID),
					).SetState(entcontainment.StateFailed).ClearExpiresAt().SetEndedAt(ended).SetReason(reason).Save(ctx)
					if err != nil {
						return err
					}
					if n > 0 {
						audit.System(ctx, db, "containment_failed", c.AlertID.String(), c.Kind+" "+c.Target+"："+suffix)
					}
				}
			case "sent", "pending", "unknown":
				reason := c.Reason
				if cmd.Status == "unknown" {
					reason = appendReasonOnce(reason, unknownReason(cmd.Detail))
				}
				if c.State != entcontainment.StatePending || reason != c.Reason {
					if err := db.Containment.Update().Where(
						entcontainment.IDEQ(c.ID),
						entcontainment.StateEQ(c.State),
						entcontainment.CommandIDEQ(cmdID),
						entcontainment.LiftCommandIDIsNil(),
					).SetState(entcontainment.StatePending).SetReason(reason).Exec(ctx); err != nil {
						return err
					}
				}
			}
		}
	}

	liftRows, err := db.Containment.Query().
		Where(entcontainment.LiftCommandIDNotNil(),
			entcontainment.StateIn(entcontainment.StatePending, entcontainment.StateActive, entcontainment.StateExecuted, entcontainment.StateExpired, entcontainment.StateLifted)).
		All(ctx)
	if err != nil {
		return err
	}
	if len(liftRows) > 0 {
		ids := make([]uuid.UUID, 0, len(liftRows))
		for _, c := range liftRows {
			ids = append(ids, *c.LiftCommandID)
		}
		cmds, err := db.Command.Query().Where(entcommand.IDIn(ids...)).All(ctx)
		if err != nil {
			return err
		}
		byID := make(map[uuid.UUID]*ent.Command, len(cmds))
		for _, cmd := range cmds {
			byID[cmd.ID] = cmd
		}
		for _, c := range liftRows {
			if c.LiftCommandID == nil {
				continue
			}
			liftCmdID := *c.LiftCommandID
			cmd := byID[liftCmdID]
			if cmd == nil {
				continue
			}
			switch cmd.Status {
			case "succeeded":
				if c.State == entcontainment.StatePending || c.State == entcontainment.StateActive || c.State == entcontainment.StateExecuted || c.EndedAt == nil {
					if c.LiftedBy != nil && *c.LiftedBy != "" {
						if err := db.Containment.Update().Where(
							entcontainment.IDEQ(c.ID),
							entcontainment.StateEQ(c.State),
							entcontainment.LiftCommandIDEQ(liftCmdID),
						).SetState(entcontainment.StateLifted).SetEndedAt(now).Exec(ctx); err != nil {
							return err
						}
					} else {
						n, err := db.Containment.Update().Where(
							entcontainment.IDEQ(c.ID),
							entcontainment.StateEQ(c.State),
							entcontainment.LiftCommandIDEQ(liftCmdID),
							entcontainment.Or(entcontainment.LiftedByIsNil(), entcontainment.LiftedByEQ("")),
						).SetState(entcontainment.StateExpired).SetEndedAt(now).Save(ctx)
						if err != nil {
							return err
						}
						if n > 0 {
							audit.System(ctx, db, "containment_expired", cmd.ID.String(), leases[c.Kind]+" "+c.Target+"（租约到期）")
						} else {
							if err := db.Containment.Update().Where(
								entcontainment.IDEQ(c.ID),
								entcontainment.LiftCommandIDEQ(liftCmdID),
								entcontainment.LiftedByNotNil(),
								entcontainment.LiftedByNEQ(""),
								entcontainment.EndedAtIsNil(),
							).SetState(entcontainment.StateLifted).SetEndedAt(now).Exec(ctx); err != nil {
								return err
							}
						}
					}
				}
			case "failed":
				restored := restoreInEffectState(c)
				reason := appendReasonOnce(c.Reason, "解除失败，保持生效")
				needExpiryBump := (restored == entcontainment.StateActive || restored == entcontainment.StatePending) && c.ExpiresAt != nil && !c.ExpiresAt.After(now) && !External(c.Kind)
				// 清除已失败的 LiftCommandID，确保本次退避到期后由 expire() 接手重发新指令，
				// 不再被下一轮 Reconcile 重复命中并无限推后 ExpiresAt 形成活锁。
				upd := db.Containment.Update().Where(
					entcontainment.IDEQ(c.ID),
					entcontainment.StateEQ(c.State),
					entcontainment.LiftCommandIDEQ(liftCmdID),
				).SetState(restored).ClearEndedAt().ClearLiftedBy().ClearLiftCommandID().SetReason(reason)
				if needExpiryBump {
					upd.SetExpiresAt(now.Add(liftRetry))
				}
				if err := upd.Exec(ctx); err != nil {
					return err
				}
			case "unsupported":
				restored := restoreInEffectState(c)
				reason := appendReasonOnce(c.Reason, "解除指令不被 agent 支持，保持生效")
				if restored != c.State || c.EndedAt != nil || reason != c.Reason {
					if err := db.Containment.Update().Where(
						entcontainment.IDEQ(c.ID),
						entcontainment.StateEQ(c.State),
						entcontainment.LiftCommandIDEQ(liftCmdID),
					).SetState(restored).ClearEndedAt().SetReason(reason).Exec(ctx); err != nil {
						return err
					}
				}
			case "sent", "pending", "unknown":
				restored := restoreInEffectState(c)
				reason := c.Reason
				if cmd.Status == "unknown" {
					reason = appendReasonOnce(reason, "解除执行结果未知（禁止自动重发）")
				}
				if restored != c.State || c.EndedAt != nil || reason != c.Reason {
					if err := db.Containment.Update().Where(
						entcontainment.IDEQ(c.ID),
						entcontainment.StateEQ(c.State),
						entcontainment.LiftCommandIDEQ(liftCmdID),
					).SetState(restored).ClearEndedAt().SetReason(reason).Exec(ctx); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

// detached 下发失败后的回查与回滚：调用方的 ctx 可能已取消（这正是下发失败的原因之一），
// 跟着它一起失败会把预留的指令 ID 留在记录上、指向一条不存在的指令
func detached(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
}

func initialContainmentID(alertID uuid.UUID, key string) uuid.UUID {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("openxdr:containment-row|"+alertID.String()+"|"+key))
}

func initialCommandID(alertID uuid.UUID, key string) uuid.UUID {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("openxdr:containment-init|"+alertID.String()+"|"+key))
}

func liftCommandID(containmentID, prevFailedLiftID uuid.UUID) uuid.UUID {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("openxdr:containment-lift|"+containmentID.String()+"|"+prevFailedLiftID.String()))
}

func matchesLiftCommand(c *ent.Containment, cmd *ent.Command) bool {
	if c == nil || cmd == nil || cmd.AssetID != c.AssetID || cmd.Kind != reverse[c.Kind] {
		return false
	}
	if c.Target == "" {
		return cmd.Target == nil || *cmd.Target == ""
	}
	return cmd.Target != nil && *cmd.Target == c.Target
}

// resolveLiftCommand 解析当前处置记录对应的解除指令状态：
//   - 若已有非 failed 的解除指令（含前次已建单但 LiftCommandID 未刷新），返回 existingCmd 供直接复用/对账；
//   - 否则返回本次应当预留并下发的确定性 cmdID 及前序失败指令 prevFailedID。
func resolveLiftCommand(ctx context.Context, db *ent.Client, c *ent.Containment) (existingCmd *ent.Command, cmdID, prevFailedID uuid.UUID, err error) {
	if c.LiftCommandID != nil {
		prev, getErr := db.Command.Get(ctx, *c.LiftCommandID)
		if getErr != nil && !ent.IsNotFound(getErr) {
			return nil, uuid.Nil, uuid.Nil, getErr
		}
		if prev == nil {
			return nil, *c.LiftCommandID, uuid.Nil, nil
		}
		if prev.Status != "failed" {
			return prev, prev.ID, uuid.Nil, nil
		}
		prevFailedID = prev.ID
	} else {
		// 失败的解除会清空 LiftCommandID：从最近一条失败的解除指令接着派生，不从链头一跳跳走
		last, lastErr := lastFailedLift(ctx, db, c)
		if lastErr != nil {
			return nil, uuid.Nil, uuid.Nil, lastErr
		}
		if last != nil {
			prevFailedID = last.ID
		}
	}
	candidate := liftCommandID(c.ID, prevFailedID)
	for range 16 {
		if err := ctx.Err(); err != nil {
			return nil, uuid.Nil, uuid.Nil, err
		}
		cmd, getErr := db.Command.Get(ctx, candidate)
		if ent.IsNotFound(getErr) {
			return nil, candidate, prevFailedID, nil
		}
		if getErr != nil {
			return nil, uuid.Nil, uuid.Nil, getErr
		}
		if !matchesLiftCommand(c, cmd) {
			return nil, candidate, prevFailedID, nil
		}
		if cmd.Status != "failed" {
			return cmd, cmd.ID, prevFailedID, nil
		}
		prevFailedID = cmd.ID
		candidate = liftCommandID(c.ID, prevFailedID)
	}
	return nil, uuid.Nil, uuid.Nil, fmt.Errorf("处置 %s 的解除指令链过长", c.ID)
}

// lastFailedLift 本处置建立以来最近一条失败的解除指令
func lastFailedLift(ctx context.Context, db *ent.Client, c *ent.Containment) (*ent.Command, error) {
	cmds, err := db.Command.Query().Where(
		entcommand.AssetID(c.AssetID),
		entcommand.Kind(reverse[c.Kind]),
		entcommand.Status("failed"),
		entcommand.CreatedAtGTE(c.CreatedAt),
	).All(ctx)
	if err != nil {
		return nil, err
	}
	var last *ent.Command
	for _, cmd := range cmds {
		if cmd.Status == "failed" && !cmd.CreatedAt.Before(c.CreatedAt) && matchesLiftCommand(c, cmd) &&
			(last == nil || cmd.CreatedAt.After(last.CreatedAt)) {
			last = cmd
		}
	}
	return last, nil
}

func restoreInEffectState(c *ent.Containment) entcontainment.State {
	if c.State == entcontainment.StateExpired || c.State == entcontainment.StateLifted {
		if _, lease := leases[c.Kind]; lease {
			return entcontainment.StateActive
		}
		return entcontainment.StateExecuted
	}
	return c.State
}

func classifyFailure(kind, status string, detailPtr *string) string {
	detail := ""
	if detailPtr != nil {
		detail = strings.TrimSpace(*detailPtr)
	}
	if External(kind) {
		if status == "unsupported" {
			return "执行器不支持该动作：" + detail
		}
		if text := receiptText[receiptCodeOf(detail)]; text != "" {
			return "执行失败：" + text + "（" + detail + "）"
		}
	}
	if status == "unsupported" {
		if detail != "" {
			return "agent 不支持该动作：" + detail
		}
		return "agent 不支持该动作"
	}
	if kind == "kill_process" {
		lower := strings.ToLower(detail)
		if isProcessGoneDetail(detail, lower) {
			return "目标已消失（进程已退出）：" + detail
		}
		if strings.Contains(detail, "身份不匹配") || strings.Contains(detail, "已过期") || strings.Contains(detail, "身份不符") {
			return "安全闸门拒绝（进程身份不匹配或已过期）：" + detail
		}
	}
	if detail != "" {
		return "执行失败：" + detail
	}
	return "执行失败"
}

func isProcessGoneDetail(detail, lower string) bool {
	if strings.Contains(lower, "no such process") || strings.Contains(lower, "esrch") || strings.Contains(lower, "os error 3)") {
		return true
	}
	// agent/src/process_identity.rs 错误前缀为「进程不存在或无法打开 pidfd: <errno>」，
	// EPERM/ENOSYS 也会带该中文前缀，含 pidfd 时必须有明确 ESRCH/No such process 才能判目标已消失。
	return strings.Contains(detail, "进程不存在") && !strings.Contains(lower, "pidfd")
}

func unknownReason(detailPtr *string) string {
	if detailPtr != nil && strings.TrimSpace(*detailPtr) != "" {
		return "执行结果未知（禁止自动重发）：" + strings.TrimSpace(*detailPtr)
	}
	return "执行结果未知（禁止自动重发）"
}

func appendReasonOnce(base, suffix string) string {
	if suffix == "" || strings.Contains(base, suffix) {
		return base
	}
	if base == "" {
		return suffix
	}
	return base + "；" + suffix
}

// action 一条计划中的处置：在 asset 上做 kind。target 是封锁的地址、隔离的文件、锁定的账号或结束的进程 GUID
type action struct {
	asset  *ent.Asset
	kind   string
	target string
	pid    uint32
	role   string
	// 非空表示按规则就不该自动执行，记 skipped
	skip string
	// 进决策记录与审计的理由
	why string
	// 慢路径用：这个动作依据的告警
	alert *ent.Alert
	// 仅由 IP 情报快路径设置，不得传递给边界网关或 AI 研判动作。
	intelLocalBlock bool
}

func (a action) key() string { return a.asset.ID.String() + "|" + a.kind + "|" + a.target }

// plan 一条告警的处置计划。source 是发起攻击的纳管主机（没有就是 nil）；
// propose 为真时动作只提出等人工批准，不自动执行（confirmed IOC）
type plan struct {
	source  *ent.Asset
	actions []action
	propose bool
}

// react 对回看窗口内有新证据的信号告警逐条做决定。平台指令、已知自动化与容器健康检查引起的告警不处置，
// 但已知自动化不豁免 noTrustSignals
func (e *Engine) react(ctx context.Context) error {
	now := e.now()
	alerts, err := e.DB.Alert.Query().
		Where(e.signalAlerts(), alert.AssetIDNotNil(), alert.CommandIDIsNil(), alert.HealthcheckEQ(false),
			alert.Or(alert.AutomationIDIsNil(), alert.RuleIDIn(noTrustSignals...)),
			alert.Or(alert.LastTsGTE(now.Add(-lookback)), alert.And(alert.LastTsIsNil(), alert.TsGTE(now.Add(-lookback)))),
			alert.TsLTE(now)).
		All(ctx)
	if err != nil {
		return err
	}
	for _, al := range alerts {
		p, err := e.planFor(ctx, al)
		if err != nil {
			return fmt.Errorf("告警 %s: %w", al.ID, err)
		}
		last := al.Ts
		if al.LastTs != nil {
			last = *al.LastTs
		}
		for _, a := range p.actions {
			if p.propose {
				if _, err := e.propose(ctx, al, a, last); err != nil {
					return fmt.Errorf("告警 %s 提出处置 %s: %w", al.ID, a.key(), err)
				}
				continue
			}
			if err := e.decideWithEdge(ctx, al, p.source, a, last); err != nil {
				return fmt.Errorf("告警 %s 处置 %s: %w", al.ID, a.key(), err)
			}
		}
	}
	// AV 扫描集成提交的恶意告警带 integration_id，不进快路径，只提出隔离等人工批准
	avAlerts, err := e.DB.Alert.Query().
		Where(avProposalAlerts(), alert.AssetIDNotNil(), alert.CommandIDIsNil(), alert.HealthcheckEQ(false),
			alert.Or(alert.LastTsGTE(now.Add(-lookback)), alert.And(alert.LastTsIsNil(), alert.TsGTE(now.Add(-lookback)))),
			alert.TsLTE(now)).
		All(ctx)
	if err != nil {
		return err
	}
	for _, al := range avAlerts {
		p, err := e.planFor(ctx, al)
		if err != nil {
			return fmt.Errorf("告警 %s: %w", al.ID, err)
		}
		last := al.Ts
		if al.LastTs != nil {
			last = *al.LastTs
		}
		for _, a := range p.actions {
			if _, err := e.propose(ctx, al, a, last); err != nil {
				return fmt.Errorf("告警 %s 提出处置 %s: %w", al.ID, a.key(), err)
			}
		}
	}
	return nil
}

// scoped 上线初期的范围限制：攻击涉及的主机里有实验等级的才处置。返回非空表示超出范围
func (e *Engine) scoped(ctx context.Context, involved ...*ent.Asset) (string, error) {
	if e.Scope == ScopeAll {
		return "", nil
	}
	var names []string
	for _, a := range involved {
		if a == nil {
			continue
		}
		t, why, err := e.tier(ctx, a)
		if err != nil || t == TierLab {
			return "", err
		}
		names = append(names, a.Hostname+" 是"+tierName(t)+"（"+why+"）")
	}
	return "自动处置范围只含实验等级主机涉及的攻击，" + strings.Join(names, "，"), nil
}

// decide 一条计划处置落表：已有生效或待确认租约就续期；人工在最后一条证据之后解除过、或这条告警已经为它做过决定，
// 就不再动；否则新决定，能执行就下发。last 是告警最后一条证据的时间
func (e *Engine) decide(ctx context.Context, al *ent.Alert, source *ent.Asset, a action, last time.Time) error {
	if External(a.kind) {
		return errors.New(a.kind + " 必须由人批准，不能自动执行")
	}
	key, expires := a.key(), last.Add(get(e.TTL))
	// 同键在途的通常只有一条；历史并发留下多条时逐条续期，不能因为不止一条让整轮 Tick 中止
	inFlight, err := e.DB.Containment.Query().
		Where(entcontainment.KeyEQ(key), entcontainment.StateIn(entcontainment.StatePending, entcontainment.StateActive)).
		All(ctx)
	if err != nil {
		return err
	}
	for _, active := range inFlight {
		if _, lease := leases[a.kind]; lease && !timedBlock(active) && active.LiftCommandID == nil && (active.ExpiresAt == nil || expires.After(*active.ExpiresAt)) {
			if err := active.Update().SetExpiresAt(expires).Exec(ctx); err != nil {
				return err
			}
		}
	}
	if len(inFlight) > 0 {
		return nil
	}
	preds := []predicate.Containment{
		entcontainment.AlertIDEQ(al.ID),
		entcontainment.And(entcontainment.StateEQ(entcontainment.StateLifted), entcontainment.EndedAtGTE(last)),
	}
	if a.kind == "kill_process" {
		preds = append(preds, entcontainment.StateIn(entcontainment.StateExecuted, entcontainment.StateFailed))
	}
	decided, err := e.DB.Containment.Query().
		Where(entcontainment.KeyEQ(key), entcontainment.Or(preds...)).
		Exist(ctx)
	if err != nil || decided {
		return err
	}

	if a.kind == "block_network" && a.skip == "" {
		ref, err := managedChannel(ctx, e.DB, a.asset, a.target)
		if err != nil {
			return err
		}
		if ref != "" {
			a.skip = "封锁目标 " + a.target + " 是已登记的管理通道（" + ref + "），不封锁，只告警"
		}
	}
	containmentID := initialContainmentID(al.ID, key)
	create := e.DB.Containment.Create().SetID(containmentID).SetCreatedAt(e.now()).
		SetAssetID(a.asset.ID).SetNillableGroupID(a.asset.GroupID).
		SetKind(a.kind).SetTarget(a.target).SetPid(a.pid).SetKey(key).
		SetSignal(al.RuleID).SetAlertID(al.ID).SetNillableIncidentID(al.IncidentID).
		SetRole(entcontainment.Role(a.role))
	if source != nil {
		create.SetSourceAssetID(source.ID)
	}
	if a.skip != "" {
		if err := create.SetState(entcontainment.StateSkipped).SetReason(a.skip).Exec(ctx); err != nil && !ent.IsConstraintError(err) {
			return err
		}
		return nil
	}
	if a.kind == KindSSO {
		return e.disableSSO(ctx, create, a, al)
	}
	cmdID := initialCommandID(al.ID, key)
	req, skip, err := e.request(ctx, a, cmdID, al.IncidentID, al.Ts)
	if err != nil {
		return err
	}
	if skip != "" {
		if err := create.SetState(entcontainment.StateSkipped).SetReason(skip).Exec(ctx); err != nil && !ent.IsConstraintError(err) {
			return err
		}
		return nil
	}
	if a.kind == "block_network" && e.RequireBlockApproval && !a.intelLocalBlock {
		_, err := e.propose(ctx, al, a, last)
		return err
	}
	// 在熔断锁内完成配额检查与 pending 预占，再在锁外下发指令：若落库失败绝不调用 Hub.Issue，
	// 若下发后进程中断，原记录已绑定 cmdID 且处于 pending，不会重放新建指令。
	var c *ent.Containment
	var heldReason string
	if err := e.withFuseLock(ctx, func() error {
		// 锁外查过之后，批准待审批处置（Approve）可能刚把同键的另一条推成 pending：锁内再查一次，不建重复记录
		busy, err := e.DB.Containment.Query().
			Where(entcontainment.KeyEQ(key), entcontainment.StateIn(entcontainment.StatePending, entcontainment.StateActive)).
			Exist(ctx)
		if err != nil || busy {
			return err
		}
		held, err := e.fuse(ctx, a)
		if err != nil {
			return err
		}
		if held != "" {
			if err := create.SetState(entcontainment.StateHeld).SetReason(held).Exec(ctx); err != nil {
				if ent.IsConstraintError(err) {
					return nil
				}
				return err
			}
			heldReason = held
			return nil
		}
		create.SetState(entcontainment.StatePending).SetCommandID(cmdID).SetReason(a.why)
		if _, lease := leases[a.kind]; lease {
			create.SetExpiresAt(expires)
		}
		saved, err := create.Save(ctx)
		if err != nil {
			if ent.IsConstraintError(err) {
				return nil
			}
			return err
		}
		c = saved
		return nil
	}); err != nil {
		return err
	}
	if heldReason != "" {
		audit.System(ctx, e.DB, "containment_held", al.ID.String(), a.asset.Hostname+" "+a.kind+" "+a.target+"："+heldReason)
		return nil
	}
	if c == nil {
		return nil
	}

	return e.dispatch(ctx, c, a, req, al.ID)
}

// request 组装下发请求。skip 非空表示这个动作做不了（缺可核对的进程身份、目标不能处置），照它记成跳过
func (e *Engine) request(ctx context.Context, a action, cmdID uuid.UUID, incidentID *uuid.UUID, since time.Time) (response.Request, string, error) {
	req := response.Request{CommandID: cmdID, AssetID: a.asset.ID, Kind: a.kind, IncidentID: incidentID, IssuedBy: "auto", AllowEndpoints: e.AllowEndpoints}
	switch a.kind {
	case "kill_process":
		guid, err := uuid.Parse(a.target)
		if err != nil || a.pid == 0 {
			return req, "事件没有可核对的进程 GUID 与 PID", nil
		}
		if guid, err = e.execHead(ctx, a.asset.ID, guid, a.pid, since); err != nil {
			return req, "", err
		}
		req.ProcessGUID, req.PID = &guid, a.pid
	case "block_network", "quarantine_file", "disable_account", "isolate_container":
		target, err := response.NormalizeTarget(a.kind, a.target, response.ProtectedAddrs(e.AllowEndpoints))
		if err != nil {
			return req, "目标不能处置：" + err.Error(), nil
		}
		req.Target = target
	}
	return req, "", nil
}

// dispatch 下发已落库为 pending 的处置并按回执推进状态。c 已绑定 req.CommandID
func (e *Engine) dispatch(ctx context.Context, c *ent.Containment, a action, req response.Request, alertID uuid.UUID) error {
	cmdID := req.CommandID
	cmd, issueErr := e.Hub.Issue(ctx, req)
	wctx, cancel := detached(ctx)
	defer cancel()
	if (issueErr != nil && !errors.Is(issueErr, response.ErrDeliveryUnknown) && cmd == nil) ||
		(cmd != nil && (cmd.Status == "failed" || cmd.Status == "unsupported")) {
		detail := ""
		clearCmd := false
		if cmd != nil {
			detail = classifyFailure(a.kind, cmd.Status, cmd.Detail)
		} else if issueErr != nil {
			detail = issueErr.Error()
			if _, lookupErr := e.DB.Command.Get(wctx, cmdID); ent.IsNotFound(lookupErr) {
				clearCmd = true
			}
		}
		audit.System(ctx, e.DB, "containment_failed", alertID.String(), a.asset.Hostname+" "+a.kind+" "+a.target+"："+detail)
		reason := a.why + "；下发失败：" + detail
		if issueErr == nil && cmd != nil {
			reason = appendReasonOnce(a.why, detail)
		}
		upd := e.DB.Containment.Update().
			Where(entcontainment.IDEQ(c.ID), entcontainment.StateEQ(entcontainment.StatePending), entcontainment.CommandIDEQ(cmdID)).
			SetState(entcontainment.StateFailed).
			ClearExpiresAt().
			SetReason(reason)
		if clearCmd {
			upd.ClearCommandID()
		}
		return upd.Exec(wctx)
	}
	audit.System(ctx, e.DB, "containment", cmdID.String(), a.asset.Hostname+" "+a.kind+" "+a.target+"："+a.why)
	if cmd != nil && cmd.Status == "succeeded" {
		targetState := entcontainment.StateExecuted
		if _, lease := leases[a.kind]; lease {
			targetState = entcontainment.StateActive
		}
		return e.DB.Containment.Update().
			Where(entcontainment.IDEQ(c.ID), entcontainment.StateEQ(entcontainment.StatePending), entcontainment.CommandIDEQ(cmdID)).
			SetState(targetState).
			Exec(ctx)
	}
	if (cmd != nil && cmd.Status == "unknown") || errors.Is(issueErr, response.ErrDeliveryUnknown) {
		var detail *string
		if cmd != nil {
			detail = cmd.Detail
		}
		reason := appendReasonOnce(a.why, unknownReason(detail))
		_ = e.DB.Containment.Update().
			Where(entcontainment.IDEQ(c.ID), entcontainment.StateEQ(entcontainment.StatePending), entcontainment.CommandIDEQ(cmdID)).
			SetReason(reason).
			Exec(ctx)
	}
	return nil
}

// execHead 进程原地 exec 之后的当前 GUID：sh -c 只有一条命令时直接 exec 成那个程序（COPY TO PROGRAM 'sleep 90'
// 就是 sh 变成 sleep），PID 与父进程不变，agent 给新程序登记新 GUID，拿告警事件的旧 GUID 去结束会被 agent 按身份不符拒绝。
// 找同一主机、同一 PID、同一父进程、不早于它的最近一条启动事件；找不到就是它自己
func (e *Engine) execHead(ctx context.Context, asset, guid uuid.UUID, pid uint32, since time.Time) (uuid.UUID, error) {
	var head uuid.UUID
	err := e.SQL.QueryRowContext(ctx, `WITH origin AS (
  SELECT ts, raw->'process'->'parent_process'->>'pid' AS ppid FROM events
  WHERE asset_id=$1 AND class_uid=1007 AND ts>=$3 AND ts<=$4 AND process_guid=$2 LIMIT 1)
SELECT e.process_guid FROM events e, origin o
WHERE e.asset_id=$1 AND e.class_uid=1007 AND e.ts>=o.ts AND e.ts<=$4 AND e.process_guid IS NOT NULL
  AND e.raw->'process'->>'pid'=$5 AND e.raw->>'activity_id'='1'
  AND e.raw->'process'->'parent_process'->>'pid' IS NOT DISTINCT FROM o.ppid
ORDER BY e.ts DESC LIMIT 1`, asset, guid, since.Add(-time.Minute), e.now(), strconv.FormatUint(uint64(pid), 10)).Scan(&head)
	if errors.Is(err, sql.ErrNoRows) {
		return guid, nil
	}
	return head, err
}

// fuse 熔断：返回非空表示挡下。计入真正生效过与待确认（pending）的处置；确定没送到的（failed）不算，
// 否则几台没装 agent 的受害主机就能把熔断顶满
func (e *Engine) fuse(ctx context.Context, a action) (string, error) {
	query := e.DB.Containment.Query().
		Where(dispatchedSince(e.now().Add(-time.Hour)), entcontainment.KindNEQ(KindBlockAddress), entcontainment.BlockHoursEQ(0),
			entcontainment.StateIn(entcontainment.StatePending, entcontainment.StateActive, entcontainment.StateExpired, entcontainment.StateExecuted, entcontainment.StateLifted))
	limit, scope := get(e.MaxPerHour), "普通响应"
	if a.intelLocalBlock {
		query.Where(intelIPBlock())
		limit, scope = e.intelIPLimit(), "IP 情报封禁"
	} else if e.AutoBlockIntelIP {
		query.Where(entcontainment.Not(intelIPBlock()))
	}
	executed, err := query.Count(ctx)
	if err != nil {
		return "", err
	}
	if executed >= limit {
		return fmt.Sprintf("熔断：%s一小时内已预占或执行 %d 次（上限 %d）", scope, executed, limit), nil
	}
	if a.kind != "isolate_host" || a.asset.GroupID == nil {
		return "", nil
	}
	hosts, err := e.DB.Asset.Query().Where(entasset.GroupIDEQ(*a.asset.GroupID), entasset.AgentIDNotNil()).Count(ctx)
	if err != nil {
		return "", err
	}
	isolated, err := e.DB.Containment.Query().
		Where(entcontainment.GroupIDEQ(*a.asset.GroupID), entcontainment.KindEQ("isolate_host"),
			entcontainment.StateIn(entcontainment.StatePending, entcontainment.StateActive)).
		Count(ctx)
	if err != nil {
		return "", err
	}
	if limit := max(1, hosts*groupIsolationPercent/100); isolated >= limit {
		return fmt.Sprintf("熔断：组内已隔离 %d 台主机（上限 %d，纳管 %d 台的 %d%%）", isolated, limit, hosts, groupIsolationPercent), nil
	}
	return "", nil
}

// expire 处理到期的租约：配了模型就先请 AI 复核，续期则推迟、解除才下发恢复动作；没配模型或租约已满最长期限就直接解除。
// 解除下发失败（agent 离线）就推迟重试，租约保持生效，不能当成已解除；sent/pending/unknown/unsupported 不重复建指令、待回执对账。
// 初次指令结果未知（unknown）而停在 pending 的租约同样到期处理：可能已经生效，不能永远封着、占着隔离配额
func (e *Engine) expire(ctx context.Context) error {
	now := e.now()
	if err := e.dropUnsent(ctx, now); err != nil {
		return err
	}
	due, err := e.DB.Containment.Query().
		Where(entcontainment.ExpiresAtLTE(now), entcontainment.Or(
			entcontainment.StateEQ(entcontainment.StateActive),
			entcontainment.And(entcontainment.StateEQ(entcontainment.StatePending), initialUnknown()))).
		All(ctx)
	if err != nil {
		return err
	}
	for _, c := range due {
		if External(c.Kind) {
			if err := e.expireBlock(ctx, c); err != nil {
				return err
			}
			continue
		}
		existingCmd, cmdID, prevFailedID, err := resolveLiftCommand(ctx, e.DB, c)
		if err != nil {
			return err
		}
		if existingCmd != nil {
			if c.LiftCommandID == nil || *c.LiftCommandID != existingCmd.ID {
				if err := e.DB.Containment.Update().
					Where(entcontainment.IDEQ(c.ID), entcontainment.StateEQ(c.State), sameLiftCommandPredicate(c)).
					SetLiftCommandID(existingCmd.ID).Exec(ctx); err != nil {
					return err
				}
			}
			if existingCmd.Status == "succeeded" {
				if c.LiftedBy != nil && *c.LiftedBy != "" {
					if err := e.DB.Containment.Update().
						Where(entcontainment.IDEQ(c.ID), entcontainment.StateEQ(c.State), entcontainment.LiftCommandIDEQ(existingCmd.ID)).
						SetState(entcontainment.StateLifted).SetEndedAt(now).Exec(ctx); err != nil {
						return err
					}
				} else {
					n, err := e.DB.Containment.Update().
						Where(entcontainment.IDEQ(c.ID), entcontainment.StateEQ(c.State), entcontainment.LiftCommandIDEQ(existingCmd.ID),
							entcontainment.Or(entcontainment.LiftedByIsNil(), entcontainment.LiftedByEQ(""))).
						SetState(entcontainment.StateExpired).SetEndedAt(now).Save(ctx)
					if err != nil {
						return err
					}
					if n > 0 {
						audit.System(ctx, e.DB, "containment_expired", existingCmd.ID.String(), leases[c.Kind]+" "+c.Target+"（租约到期）")
					}
				}
			}
			continue
		}
		// LiftCommandID 已是 cmdID 却没有这条指令：上次预留后在建单前失败或进程中断，接着用同一个 ID 下发（Hub.Issue 按 ID 幂等）。
		// 预留了就说明上次已经决定解除，不再请 AI 复核：续期的 update 要求 LiftCommandID 为空、匹配不到，只会每轮白调模型、租约冻住
		if timedBlock(c) && !e.agentOnline(ctx, c.AssetID) {
			continue // agent 按同一时刻自己解除，等它回来再确认；不改到期时间，免得看起来延长了
		}
		reviewed := prevFailedID != uuid.Nil || c.LiftCommandID != nil || timedBlock(c)
		reason := c.Reason
		if !reviewed {
			switch {
			case now.Sub(c.CreatedAt) >= maxLease:
				reason = appendReasonOnce(reason, "已到最长期限 7 天，不再复核，解除")
			case c.Kind == "block_network" && c.DecidedBy != nil:
				reason = appendReasonOnce(reason, "人工批准的封禁到期解除")
			case e.AutoBlockIntelIP && c.Kind == "block_network" && c.Role == "host" && c.Signal == intelIPPrefix+c.Target:
				reason = appendReasonOnce(reason, "IP 情报封禁租约到期，不调用 AI 复核")
			case e.reviewEnabled(ctx):
				v := e.review(ctx, c)
				if !v.lift {
					// 正常续一个租约；没拿到有效结论只续一小时，尽快再问
					next := now.Add(get(e.TTL))
					if v.retry {
						next = now.Add(reviewRetry)
					}
					n, err := e.DB.Containment.Update().
						Where(entcontainment.IDEQ(c.ID), entcontainment.StateEQ(c.State), entcontainment.LiftCommandIDIsNil()).
						SetExpiresAt(next).AddReviews(1).SetReason(c.Reason + "；AI 复核续期：" + v.why).Save(ctx)
					if err != nil {
						return err
					}
					if n > 0 {
						audit.System(ctx, e.DB, "containment_extended", c.ID.String(), c.Kind+" "+c.Target+"：AI 复核续期："+v.why)
					}
					continue
				}
				reason = appendReasonOnce(reason, "AI 复核解除："+v.why)
			}
		}

		reserve := e.DB.Containment.Update().
			Where(entcontainment.IDEQ(c.ID), entcontainment.StateEQ(c.State), sameLiftCommandPredicate(c)).
			SetLiftCommandID(cmdID).
			SetReason(reason)
		n, err := reserve.Save(ctx)
		if err != nil {
			return err
		}
		if n == 0 {
			continue
		}

		kind := leases[c.Kind]
		cmd, issueErr := e.Hub.Issue(ctx, response.Request{
			CommandID: cmdID, AssetID: c.AssetID, Kind: kind, Target: c.Target, IncidentID: c.IncidentID, IssuedBy: "auto",
			LeasedOnly: timedBlock(c),
		})
		// 管理员并发解除已用同一 cmdID 建单（IssuedBy 不同导致主键冲突）：不误判失败，也不覆盖管理员原因与到期时间
		if cmd == nil && ent.IsConstraintError(issueErr) {
			if prior, lookupErr := e.DB.Command.Get(ctx, cmdID); lookupErr == nil && prior.AssetID == c.AssetID && prior.Kind == kind {
				continue
			}
		}
		if (issueErr != nil && !errors.Is(issueErr, response.ErrDeliveryUnknown) && cmd == nil) ||
			(cmd != nil && cmd.Status == "failed") {
			slog.Warn("自主响应解除下发失败，稍后重试", "containment", c.ID, "err", issueErr)
			wctx, cancel := detached(ctx)
			upd := e.DB.Containment.Update().
				Where(entcontainment.IDEQ(c.ID), entcontainment.StateEQ(c.State), entcontainment.LiftCommandIDEQ(cmdID)).
				SetExpiresAt(now.Add(liftRetry)).SetReason(reason)
			clearLift := cmd != nil && cmd.Status == "failed"
			if cmd == nil {
				if _, lookupErr := e.DB.Command.Get(wctx, cmdID); ent.IsNotFound(lookupErr) {
					clearLift = true
				}
			}
			if clearLift {
				upd.ClearLiftCommandID()
			}
			err := upd.Exec(wctx)
			cancel()
			if err != nil {
				return err
			}
			continue
		}
		if cmd != nil && cmd.Status == "unsupported" {
			reason = appendReasonOnce(reason, "解除指令不被 agent 支持，保持生效")
			if err := e.DB.Containment.Update().
				Where(entcontainment.IDEQ(c.ID), entcontainment.StateEQ(c.State), entcontainment.LiftCommandIDEQ(cmdID)).
				SetReason(reason).Exec(ctx); err != nil {
				return err
			}
			continue
		}
		if cmd != nil && cmd.Status == "succeeded" {
			n, err := e.DB.Containment.Update().
				Where(entcontainment.IDEQ(c.ID), entcontainment.StateEQ(c.State), entcontainment.LiftCommandIDEQ(cmdID),
					entcontainment.Or(entcontainment.LiftedByIsNil(), entcontainment.LiftedByEQ(""))).
				SetState(entcontainment.StateExpired).SetEndedAt(now).SetReason(reason).Save(ctx)
			if err != nil {
				return err
			}
			if n > 0 {
				audit.System(ctx, e.DB, "containment_expired", cmd.ID.String(), kind+" "+c.Target+"（租约到期）")
			}
			continue
		}
		if (cmd != nil && cmd.Status == "unknown") || errors.Is(issueErr, response.ErrDeliveryUnknown) {
			reason = appendReasonOnce(reason, "解除执行结果未知（禁止自动重发）")
			_ = e.DB.Containment.Update().
				Where(entcontainment.IDEQ(c.ID), entcontainment.StateEQ(c.State), entcontainment.LiftCommandIDEQ(cmdID)).
				SetReason(reason).Exec(ctx)
		}
	}
	return nil
}

// initialUnknown 初次处置指令的回执是 unknown（结果未知、禁止自动重发）
func initialUnknown() predicate.Containment {
	return func(s *entsql.Selector) {
		s.Where(entsql.ExprP(`EXISTS (SELECT 1 FROM commands cmd WHERE cmd.id = ` + s.C(entcontainment.FieldCommandID) + ` AND cmd.status = 'unknown')`))
	}
}
