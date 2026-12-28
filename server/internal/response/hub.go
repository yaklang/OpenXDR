// Package response 响应指令的下发与审计。
//
// 这是系统里唯一能对被监控主机造成实际影响的部分，闸门都在这里：
//   - 全局开关 RESPONSE_ENABLED，默认关闭；指令一律真执行，没有演练
//   - 每条指令连同下发者与执行结果落库，可追溯
//   - 每条指令都用指令签名私钥签进绑定 agent 的信封；数据库、NATS 或单条投递链路被人摸到，
//     也伪造不出 agent 肯执行的指令
package response

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/asset"
	entcommand "openxdr/server/ent/command"
	"openxdr/server/internal/clockskew"
	"openxdr/server/pb"
)

// 单个 agent 的指令缓冲。满了说明 agent 卡住，此时拒绝新指令而不是无限堆积
const pendingPerAgent = 32

// ErrDeliveryUnknown 表示已尝试投递，调用方不能将其当作未执行并重试。
var ErrDeliveryUnknown = errors.New("指令投递结果未知")

// errConnGone 指令没进通道：agent 连接已断或已被重连挤掉。跨节点回复里原样带回，
// 投递方据此认定这条指令肯定没下发
var errConnGone = errors.New("agent 指令连接已失效")

// ErrReceiptRejected 回执对不上本 agent 名下的指令：重传不会改变结果，agent 应当丢弃
var ErrReceiptRejected = errors.New("指令不存在或不属于当前 agent")

type Hub struct {
	DB      *ent.Client
	Enabled bool
	Router  Router
	// Signer 指令签名私钥。NewHub 启用时先放一把进程内临时密钥，只够单进程测试；
	// main 一律换成 COMMAND_SIGNING_KEY_FILE 里的持久密钥，多节点必须是同一把
	Signer ed25519.PrivateKey
	// Uninstalled 卸载 agent 的指令回执成功后调用（main 接到资产下线）：agent 几秒后停掉自己，
	// 先下线，它最后上报的停止与卸载动作才不会被当成篡改告警。回执落在哪个节点就由哪个节点调用
	Uninstalled func(ctx context.Context, cmd *ent.Command)

	mu          sync.RWMutex
	conns       map[uuid.UUID]chan *pb.Command // agent_id -> 指令通道
	routeDetach map[uuid.UUID]func()
	// attachMu 按 agent 分片串行化同一 agent 的重连与路由注册，避免 NATS 网络 I/O 占用全局 h.mu，
	// 同时防止旧连接的 Router.Attach 乱序晚于新连接完成并误发 evict 挤掉新连接。
	attachMu [64]sync.Mutex
}

func NewHub(db *ent.Client, enabled bool) *Hub {
	if !enabled {
		slog.Warn("响应能力未启用：RESPONSE_ENABLED 为 false，指令一律拒绝下发")
	}
	h := &Hub{DB: db, Enabled: enabled, conns: map[uuid.UUID]chan *pb.Command{}, routeDetach: map[uuid.UUID]func(){}}
	if enabled {
		h.Signer = newEphemeralSigner()
	}
	return h
}

// Online 报告某个 agent 当前是否挂着指令通道。
func (h *Hub) Online(agentID uuid.UUID) bool {
	h.mu.RLock()
	_, ok := h.conns[agentID]
	h.mu.RUnlock()
	if ok || h.Router == nil {
		return ok
	}
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	return h.Router.Online(ctx, agentID)
}

// Attach 认领一个 agent 的指令通道。所有 Router 网络 I/O 均在 h.mu 锁外执行，避免阻塞其它 agent。
func (h *Hub) Attach(agentID uuid.UUID) chan *pb.Command {
	ch := make(chan *pb.Command, pendingPerAgent)
	mu := &h.attachMu[agentID[0]%uint8(len(h.attachMu))]
	mu.Lock()
	defer mu.Unlock()

	h.mu.Lock()
	if h.conns == nil {
		h.conns = map[uuid.UUID]chan *pb.Command{}
	}
	if h.routeDetach == nil {
		h.routeDetach = map[uuid.UUID]func(){}
	}
	// 同一 agent 重连时挤掉旧连接，避免指令发给已经断开的那条
	if old, ok := h.conns[agentID]; ok {
		close(old)
	}
	oldDetach := h.routeDetach[agentID]
	delete(h.routeDetach, agentID)
	h.conns[agentID] = ch
	router := h.Router
	h.mu.Unlock()

	if oldDetach != nil {
		oldDetach()
	}
	if router != nil {
		newDetach := router.Attach(agentID, func(cmd *pb.Command) error {
			if cmd == nil {
				h.evict(agentID, ch)
				return nil
			}
			_, err := h.enqueue(agentID, ch, cmd)
			return err
		})
		h.mu.Lock()
		if h.conns[agentID] == ch {
			h.routeDetach[agentID] = newDetach
			newDetach = nil
		}
		h.mu.Unlock()
		if newDetach != nil {
			newDetach()
		}
	}
	return ch
}

// evict 另一集群节点认领同一 agent 时，关闭本节点的半开旧通道并摘除路由订阅。
func (h *Hub) evict(agentID uuid.UUID, ch chan *pb.Command) {
	h.mu.Lock()
	var detach func()
	if cur, ok := h.conns[agentID]; ok && cur == ch {
		delete(h.conns, agentID)
		close(ch)
		detach = h.routeDetach[agentID]
		delete(h.routeDetach, agentID)
	}
	h.mu.Unlock()
	if detach != nil {
		detach()
	}
}

// Detach 连接结束时摘除通道，只摘自己那条；路由退订在 h.mu 锁外执行。
func (h *Hub) Detach(agentID uuid.UUID, ch chan *pb.Command) {
	h.mu.Lock()
	var detach func()
	if cur, ok := h.conns[agentID]; ok && cur == ch {
		delete(h.conns, agentID)
		detach = h.routeDetach[agentID]
		delete(h.routeDetach, agentID)
	}
	h.mu.Unlock()
	if detach != nil {
		detach()
	}
}

// Issue 下发一条非 exec 指令。exec 必须经 commandgate 的来源、组权限、名单与
// 审批，这里一律拒绝，新增调用点也绕不过去。
func (h *Hub) Issue(ctx context.Context, req Request) (*ent.Command, error) {
	if req.Kind == "exec" {
		return nil, errors.New("exec 必须经 commandgate 下发")
	}
	return h.issue(ctx, req)
}

// IssueExec 供 commandgate.Gate.Issue 调用（它已完成判权并写入 IssuedBy）；
// 另一个调用方是夜间维护（internal/maintenance），只下发写死在代码里的固定命令，没有外部输入。
func (h *Hub) IssueExec(ctx context.Context, req Request) (*ent.Command, error) {
	if req.Kind != "exec" {
		return nil, errors.New("IssueExec 只处理 exec")
	}
	return h.issue(ctx, req)
}

// issue 真正的下发：agent 不在线时直接失败——指令攒着等主机上线才执行，
// 到时候的处置意图很可能已经过期，比不执行更危险。
func (h *Hub) issue(ctx context.Context, req Request) (*ent.Command, error) {
	if !h.Enabled {
		return nil, errors.New("响应能力未启用：在部署配置（一行安装为 .env）里设置 RESPONSE_ENABLED=true 后重建 server")
	}
	// 外部执行器的动作（block_address 等）不在 Kinds 里：绝不能进 agent 的指令通道
	if _, ok := Kinds[req.Kind]; !ok {
		return nil, fmt.Errorf("agent 没有 %q 这个动作", req.Kind)
	}
	// agent 按 GUID + 启动时间核对进程身份，缺了一律拒绝；在这里拦下，别等指令落库下发后才失败
	if req.Kind == "kill_process" && (req.PID == 0 || req.ProcessGUID == nil || *req.ProcessGUID == uuid.Nil) {
		return nil, errors.New("kill_process 必须带 pid 与进程 GUID")
	}
	a, err := h.DB.Asset.Get(ctx, req.AssetID)
	if err != nil {
		return nil, fmt.Errorf("资产不存在: %w", err)
	}
	if a.AgentID == nil {
		return nil, fmt.Errorf("该资产没有 agent，无法下发指令")
	}
	if req.Kind == "block_execution" || req.Kind == "unblock_execution" {
		os := ""
		if a.Os != nil {
			os = *a.Os
		}
		req.Target, err = validateExecutionTarget(os, req.Kind, req.Target)
		if err != nil {
			return nil, err
		}
	}

	createdAt, err := clockskew.DBNow(ctx, h.DB)
	if err != nil {
		return nil, err
	}
	if err := req.validateLease(createdAt); err != nil {
		// 回查已成功建单的同一请求时，即使租约已经过期也不能重复投递。
		if req.CommandID != uuid.Nil && req.Kind == "block_network" {
			if prior, lookupErr := h.DB.Command.Get(ctx, req.CommandID); lookupErr == nil && sameCommandIntent(prior, a.ID, req) {
				return prior, nil
			}
		}
		return nil, err
	}
	cmdID := req.CommandID
	create := h.DB.Command.Create().
		SetCreatedAt(createdAt).
		SetKind(req.Kind).
		SetAssetID(a.ID).
		SetIssuedBy(req.IssuedBy).
		SetNillableIncidentID(req.IncidentID).
		SetNillableProcessGUID(req.ProcessGUID).
		SetNillableCmd(req.Cmd).
		SetTimeoutMs(req.TimeoutMS).SetPid(req.PID).SetAllowEndpoints(req.AllowEndpoints)
	if req.Target != "" {
		create.SetTarget(req.Target)
	}
	if cmdID != uuid.Nil {
		create.SetID(cmdID)
	}
	cmd, err := create.Save(ctx)
	if err != nil {
		if cmdID != uuid.Nil && ent.IsConstraintError(err) {
			prior, lookupErr := h.DB.Command.Get(ctx, cmdID)
			if lookupErr == nil && sameCommandIntent(prior, a.ID, req) {
				return prior, nil
			}
		}
		return nil, err
	}

	sealed, err := h.seal(*a.AgentID, req.toProto(cmd.ID))
	if err != nil {
		return h.finish(ctx, cmd.ID, "failed", "指令签名失败: "+err.Error())
	}
	online, err := h.enqueue(*a.AgentID, nil, sealed)
	if online {
		if err != nil {
			return h.finish(ctx, cmd.ID, "failed", err.Error())
		}
		return h.mark(ctx, cmd, "sent")
	}
	if h.Router == nil {
		return h.finish(ctx, cmd.ID, "failed", "agent 未连接指令通道")
	}
	if err := h.Router.Deliver(ctx, *a.AgentID, sealed); err != nil {
		// 能明确证明指令未进入任何 agent 通道的失败（离线/远端拒收）记 failed，与单机模式一致；
		// 其余可能已下发但响应丢失的情况记 unknown，禁止自动重试。
		status := "unknown"
		if deliveryConfirmedFailed(err) {
			status = "failed"
		}
		out, finishErr := h.finish(ctx, cmd.ID, status, err.Error())
		if finishErr != nil {
			if status == "failed" {
				return cmd, finishErr
			}
			return cmd, fmt.Errorf("%w：命令 %s 可能已投递，状态回写失败，禁止自动重试: %v", ErrDeliveryUnknown, cmd.ID, finishErr)
		}
		return out, finishErr
	}
	return h.mark(ctx, cmd, "sent")
}

// enqueue 与重连关闭通道共用锁；旧 Router 回调不能向新连接投递。
func (h *Hub) enqueue(agentID uuid.UUID, expected chan *pb.Command, cmd *pb.Command) (bool, error) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	ch, ok := h.conns[agentID]
	if !ok || (expected != nil && ch != expected) {
		return false, errConnGone
	}
	select {
	case ch <- cmd:
		return true, nil
	default:
		return true, fmt.Errorf("agent 指令队列已满")
	}
}

type Request struct {
	// CommandID 内部调用方（如 containment）预留的确定性指令 ID；非零时以该 ID 幂等建单，
	// 若库里已有同 ID 且完整动作身份一致的指令则直接返回已有记录，绝不重复签名或重复投递。
	CommandID   uuid.UUID `json:"-"`
	AssetID     uuid.UUID
	Kind        string
	IncidentID  *uuid.UUID
	ProcessGUID *uuid.UUID
	PID         uint32
	IssuedBy    string
	// 隔离时必须放行的地址，务必包含 server 自身，否则解除隔离的指令再也送不进去
	AllowEndpoints []string
	// exec 用：命令行与超时（0 交给 agent 默认值）
	Cmd       *string
	TimeoutMS uint32
	// 封锁、隔离文件、锁定账号的目标，下发前须经 NormalizeTarget
	Target string
	// 仅供内部 block_network 调用方设置。随签名指令投递，不落 commands 表，不参与幂等比较。
	LeaseUntil *time.Time `json:"-"`
	// 仅供内部 unblock_network 调用方设置：只解带期限的那条，期间被人改成不到期的由 agent 保留
	LeasedOnly bool `json:"-"`
}

func (r Request) validateLease(now time.Time) error {
	if r.LeasedOnly && r.Kind != "unblock_network" {
		return errors.New("只有 unblock_network 可限定只解带期限的封锁")
	}
	if r.LeaseUntil == nil {
		return nil
	}
	if r.Kind != "block_network" {
		return errors.New("只有 block_network 可指定本地解除时间")
	}
	if r.LeaseUntil.Unix() <= now.Unix() || r.LeaseUntil.After(now.Add(7*24*time.Hour)) {
		return errors.New("本地解除时间必须晚于当前时间且不超过 7 天")
	}
	return nil
}

func (r Request) toProto(id uuid.UUID) *pb.Command {
	cmd := &pb.Command{
		Id:             id.String(),
		Kind:           kindToProto(r.Kind),
		Pid:            r.PID,
		AllowEndpoints: r.AllowEndpoints,
		TimeoutMs:      r.TimeoutMS,
		Target:         r.Target,
	}
	if r.LeaseUntil != nil {
		cmd.LeaseExpiresUnix = r.LeaseUntil.Unix()
	}
	if r.LeasedOnly {
		cmd.LeaseExpiresUnix = 1
	}
	if r.Cmd != nil {
		cmd.Cmd = *r.Cmd
	}
	if r.ProcessGUID != nil {
		cmd.ProcessGuid = r.ProcessGUID.String()
	}
	return cmd
}

func sameCommandIntent(prior *ent.Command, assetID uuid.UUID, req Request) bool {
	if prior == nil || prior.Kind != req.Kind || prior.AssetID != assetID || prior.IssuedBy != req.IssuedBy {
		return false
	}
	if prior.Pid != req.PID || prior.TimeoutMs != req.TimeoutMS {
		return false
	}
	if !sameOptionalText(prior.Target, req.Target) || !sameUUIDPtr(prior.IncidentID, req.IncidentID) || !sameUUIDPtr(prior.ProcessGUID, req.ProcessGUID) || !sameStringPtr(prior.Cmd, req.Cmd) {
		return false
	}
	return slices.Equal(prior.AllowEndpoints, req.AllowEndpoints)
}

func sameOptionalText(ptr *string, val string) bool {
	if val == "" {
		return ptr == nil || *ptr == ""
	}
	return ptr != nil && *ptr == val
}

func sameStringPtr(a, b *string) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func sameUUIDPtr(a, b *uuid.UUID) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// Kinds 支持的动作，同时用于 API 参数校验。
var Kinds = map[string]pb.CommandKind{
	"kill_process":    pb.CommandKind_KILL_PROCESS,
	"isolate_host":    pb.CommandKind_ISOLATE_HOST,
	"unisolate_host":  pb.CommandKind_UNISOLATE_HOST,
	"exec":            pb.CommandKind_EXEC,
	"block_network":   pb.CommandKind_BLOCK_NETWORK,
	"unblock_network": pb.CommandKind_UNBLOCK_NETWORK,
	"quarantine_file": pb.CommandKind_QUARANTINE_FILE,
	"restore_file":    pb.CommandKind_RESTORE_FILE,
	"disable_account": pb.CommandKind_DISABLE_ACCOUNT,
	"enable_account":  pb.CommandKind_ENABLE_ACCOUNT,

	"isolate_container":   pb.CommandKind_ISOLATE_CONTAINER,
	"unisolate_container": pb.CommandKind_UNISOLATE_CONTAINER,

	"block_execution":   pb.CommandKind_BLOCK_EXECUTION,
	"unblock_execution": pb.CommandKind_UNBLOCK_EXECUTION,

	// 扫描单个文件（agent 调本地 AV 引擎，回执 stdout 为扫描结论 JSON）
	"scan_file": pb.CommandKind_SCAN_FILE,

	// 只经资产卸载接口下发（POST /api/assets/{id}/uninstall），通用指令接口拒绝
	"uninstall_agent": pb.CommandKind_UNINSTALL_AGENT,
}

func kindToProto(kind string) pb.CommandKind {
	return Kinds[kind]
}

// resultStatus 不把无法识别的回执解释成已知失败。
func resultStatus(st pb.CommandResult_Status) string {
	if s, ok := map[pb.CommandResult_Status]string{
		pb.CommandResult_SUCCEEDED:   "succeeded",
		pb.CommandResult_FAILED:      "failed",
		pb.CommandResult_UNSUPPORTED: "unsupported",
	}[st]; ok {
		return s
	}
	return "unknown"
}

func (h *Hub) mark(ctx context.Context, cmd *ent.Command, status string) (*ent.Command, error) {
	id := cmd.ID
	// 快速回执可能先于投递确认到达，不能把终态改回 sent。
	if _, err := h.DB.Command.Update().Where(entcommand.IDEQ(id), entcommand.StatusEQ("pending")).SetStatus(status).Save(ctx); err != nil {
		return cmd, fmt.Errorf("%w：命令 %s 可能已下发，状态回写失败，禁止自动重试: %v", ErrDeliveryUnknown, id, err)
	}
	updated, err := h.DB.Command.Get(ctx, id)
	if err != nil {
		return cmd, fmt.Errorf("%w：命令 %s 已投递，读取状态失败，禁止自动重试: %v", ErrDeliveryUnknown, id, err)
	}
	return updated, nil
}

func (h *Hub) finish(ctx context.Context, id uuid.UUID, status, detail string) (*ent.Command, error) {
	update := h.DB.Command.Update().Where(entcommand.IDEQ(id), entcommand.StatusEQ("pending")).SetStatus(status).SetDetail(detail)
	if status != "unknown" {
		completedAt, err := clockskew.DBNow(ctx, h.DB)
		if err != nil {
			return nil, err
		}
		update.SetCompletedAt(completedAt)
	}
	if _, err := update.Save(ctx); err != nil {
		return nil, err
	}
	return h.DB.Command.Get(ctx, id)
}

// Abandon 连接结束时还缓冲在通道里、没写进指令流的指令：确定没送到 agent，记失败。
// 必须在 Detach 之后调用，此后不会再有指令进这个通道
func (h *Hub) Abandon(ch chan *pb.Command) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for {
		select {
		case cmd, ok := <-ch:
			if !ok {
				return
			}
			h.settle(ctx, cmd.Id, "failed", "指令通道断开，指令未写入、未下发")
		default:
			return
		}
	}
}

// SendFailed 写指令流出错：可能已经到了 agent，记 unknown 交人核实，不重放
func (h *Hub) SendFailed(cmd *pb.Command, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	h.settle(ctx, cmd.Id, "unknown", "写入指令通道失败，执行情况未知："+err.Error())
}

// settle 只改尚未有回执的指令：已经回执的终态不覆盖
func (h *Hub) settle(ctx context.Context, id, status, detail string) {
	uid, err := uuid.Parse(id)
	if err != nil {
		return
	}
	upd := h.DB.Command.Update().Where(entcommand.IDEQ(uid), entcommand.ExecutorIDIsNil(), entcommand.StatusIn("pending", "sent")).SetStatus(status).SetDetail(detail)
	if status != "unknown" {
		completedAt, err := clockskew.DBNow(ctx, h.DB)
		if err != nil {
			slog.Warn("读取指令完成数据库时间失败", "command", uid, "err", err)
			return
		}
		upd.SetCompletedAt(completedAt)
	}
	if err := upd.Exec(ctx); err != nil {
		slog.Warn("回写未送达指令失败", "command", uid, "err", err)
	}
}

// ToProto 还原指令参数；不代表允许自动重放。
func (h *Hub) ToProto(cmd *ent.Command) *pb.Command {
	out := &pb.Command{
		Id:             cmd.ID.String(),
		Kind:           kindToProto(cmd.Kind),
		TimeoutMs:      cmd.TimeoutMs,
		Pid:            cmd.Pid,
		AllowEndpoints: append([]string(nil), cmd.AllowEndpoints...),
	}
	if cmd.Cmd != nil {
		out.Cmd = *cmd.Cmd
	}
	if cmd.Target != nil {
		out.Target = *cmd.Target
	}
	if cmd.ProcessGUID != nil {
		out.ProcessGuid = cmd.ProcessGUID.String()
	}
	return out
}

// Complete 回写执行结果。agent 上报的 command_id 必须能对上库里的记录，
// 来源不匹配或持久化失败明确返回错误；不接受来路不明的结果污染审计。
func (h *Hub) Complete(ctx context.Context, agentID uuid.UUID, res *pb.CommandResult) error {
	if res == nil {
		return errors.New("指令回执不能为空")
	}
	if res.CommandId == "" {
		return nil // 兼容连接认领消息。
	}
	id, err := uuid.Parse(res.CommandId)
	if err != nil || id == uuid.Nil {
		return errors.New("指令回执 ID 无效")
	}
	// 外部执行器的任务也挂在这台主机上，但 agent 的回执不能动它
	scope := entcommand.And(entcommand.ExecutorIDIsNil(), entcommand.HasAssetWith(asset.AgentIDEQ(agentID)))
	cmd, err := h.DB.Command.Query().Where(entcommand.IDEQ(id), scope).Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return ErrReceiptRejected
		}
		return fmt.Errorf("读取指令回执目标失败: %w", err)
	}
	status := resultStatus(res.Status)
	// 并发/重复回执只能完成非终态；终态保持首次记录。
	upd := h.DB.Command.Update().Where(entcommand.IDEQ(id), scope, entcommand.StatusIn("pending", "sent", "unknown")).SetStatus(status).SetDetail(Storable(res.Detail))
	if status != "unknown" {
		completedAt, err := clockskew.DBNow(ctx, h.DB)
		if err != nil {
			return fmt.Errorf("读取指令回执数据库时间失败: %w", err)
		}
		upd.SetCompletedAt(completedAt)
	}
	if (cmd.Kind == "exec" || cmd.Kind == "scan_file") && status != "unknown" {
		upd.SetExitCode(res.ExitCode).SetStdout(Storable(res.Stdout)).SetStderr(Storable(res.Stderr)).SetTruncated(res.Truncated)
	}
	changed, err := upd.Save(ctx)
	if err != nil {
		return fmt.Errorf("持久化指令回执失败: %w", err)
	}
	if changed == 0 {
		// 资产换绑/记录删除不能伪装为成功；合法终态重投则幂等接受。
		current, err := h.DB.Command.Query().Where(entcommand.IDEQ(id), scope).Only(ctx)
		if ent.IsNotFound(err) {
			return ErrReceiptRejected
		}
		if err != nil {
			return fmt.Errorf("读取指令回执目标失败: %w", err)
		}
		// 结果未知的回执（执行被 agent 停机打断）遇上已有终态：以已有终态为准，同样确认
		if status != "unknown" && current.Status != "succeeded" && current.Status != "failed" && current.Status != "unsupported" {
			return errors.New("回执未写入，指令状态仍未确定")
		}
		return nil
	}
	slog.Info("指令回执已记录", "command", id, "status", status)
	if cmd.Kind == "uninstall_agent" && status == "succeeded" && h.Uninstalled != nil {
		h.Uninstalled(ctx, cmd)
	}
	return nil
}

// Storable 命令输出入库前的整理：Postgres 文本列不收 NUL 字节和非法 UTF-8，读 /proc/*/cmdline 之类的输出常带这些，
// 原样写会整条回执失败、命令一直卡在已下发。NUL 换成可见的 ␀，非法字节换成替换字符，内容仍可读、不丢
func Storable(s string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "␀")
}
