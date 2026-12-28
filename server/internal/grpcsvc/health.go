package grpcsvc

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"time"
	"unicode"
	"unicode/utf8"

	"entgo.io/ent/dialect/sql"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"openxdr/server/ent"
	"openxdr/server/ent/asset"
	"openxdr/server/internal/hostres"
	"openxdr/server/pb"
)

type capability struct {
	Path  string `json:"path"`
	State string `json:"state"`
	// Reason 降级原因：agent 活性检测发现通道开着却收不到事件时给出，只能跟着 degraded
	Reason string `json:"reason,omitempty"`
	// Rebuilds 本轮静默里 agent 已自动重建采集几次仍未恢复，只能跟着 Reason
	Rebuilds uint32 `json:"rebuilds,omitempty"`
	// Recoveries 本次运行里静默后靠自动重建恢复的次数，任何状态都可以带
	Recoveries uint32 `json:"recoveries,omitempty"`
}
type receiptHealth struct {
	Pending    uint64 `json:"pending"`
	Incomplete uint64 `json:"incomplete"`
}
type collectorHealth struct {
	Receipts        *receiptHealth        `json:"receipts,omitempty"`
	BootID          string                `json:"bootId"`
	Sequence        uint64                `json:"sequence"`
	ReportedUnixMs  int64                 `json:"reportedUnixMs"`
	QueueBytes      uint64                `json:"queueBytes"`
	QueueBatches    uint64                `json:"queueBatches"`
	QueueLimitBytes uint64                `json:"queueLimitBytes"`
	DroppedEvents   uint64                `json:"droppedEvents"`
	WriteBlocked    bool                  `json:"writeBlocked"`
	Capabilities    map[string]capability `json:"capabilities"`
	// Stopping 只出现在 agent 收到停止信号后的最后一次上报：失联巡视据此区分「被停止」「主机关机」与普通失联
	Stopping *stopping `json:"stopping,omitempty"`
	// Resources 选配的主机资源样本：单独校验、存进 assets.resources，不进 collector_health
	Resources json.RawMessage `json:"resources,omitempty"`
}

// stopping agent 停止前的告知：谁、用什么信号、何时停的，以及当时的系统状态。
type stopping struct {
	AtUnixMs int64  `json:"atUnixMs"`
	Signal   string `json:"signal"`
	// SenderPid 0 表示拿不到发送方（Windows 控制台事件、信号来源不可知）
	SenderPid   uint32 `json:"senderPid"`
	SenderComm  string `json:"senderComm"`
	SystemState string `json:"systemState"`
	// Shutdown agent 认定这是主机关机或重启（如 systemctl is-system-running = stopping）
	Shutdown bool `json:"shutdown"`
}

// checkStopping 停止告知要进通知与告警正文：信号只认约定的几种，文字有界、不带控制字符，停止时刻贴着采样时刻。
func checkStopping(s *stopping, reportedMs int64) error {
	if s == nil {
		return nil
	}
	switch s.Signal {
	case "SIGTERM", "SIGINT", "CTRL_C", "CTRL_BREAK":
	default:
		return status.Error(codes.InvalidArgument, "未知停止信号")
	}
	if d := s.AtUnixMs - reportedMs; d > 5*time.Minute.Milliseconds() || d < -5*time.Minute.Milliseconds() {
		return status.Error(codes.InvalidArgument, "停止时刻与采样时刻相差过大")
	}
	if len(s.SenderComm) > 256 || len(s.SystemState) > 64 || !printable(s.SenderComm) || !printable(s.SystemState) {
		return status.Error(codes.InvalidArgument, "停止告知字段无效")
	}
	return nil
}

func printable(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// safeInteger 前端用 JSON number 读计数，超过 2^53 就失真
const safeInteger = 1<<53 - 1

// decodeHealth 严格解析状态快照：大小有界、不认识的字段直接拒绝、只能有一个 JSON 值。
func decodeHealth(raw string, v any) error {
	if len(raw) > 16*1024 {
		return status.Error(codes.InvalidArgument, "采集状态超过大小上限")
	}
	decoder := json.NewDecoder(bytes.NewBufferString(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(v) != nil || decoder.Decode(new(any)) != io.EOF {
		return status.Error(codes.InvalidArgument, "采集状态格式无效")
	}
	return nil
}

// checkSnapshot agent 与 sensor 共用的快照头：启动标识、序号、采样时刻与组件状态。
func checkSnapshot(bootID string, sequence uint64, reportedMs int64, caps map[string]capability, known func(string) bool, now time.Time) error {
	if _, err := uuid.Parse(bootID); err != nil || sequence == 0 || sequence > safeInteger || len(caps) > 16 {
		return status.Error(codes.InvalidArgument, "采集状态字段越界")
	}
	reported := time.UnixMilli(reportedMs)
	if reported.Before(now.Add(-5*time.Minute)) || reported.After(now.Add(5*time.Minute)) {
		return status.Error(codes.InvalidArgument, "状态时间与服务端相差超过 5 分钟，请校准时钟")
	}
	for name, cap := range caps {
		if !known(name) {
			return status.Error(codes.InvalidArgument, "未知采集组件")
		}
		switch cap.State {
		case "active", "degraded", "unavailable", "disabled", "unknown":
		default:
			return status.Error(codes.InvalidArgument, "未知采集状态")
		}
		if len(cap.Path) > 64 {
			return status.Error(codes.InvalidArgument, "采集路径过长")
		}
		if len(cap.Reason) > 256 || (cap.Reason != "" && cap.State != "degraded") {
			return status.Error(codes.InvalidArgument, "降级原因无效")
		}
		if cap.Rebuilds > 0 && cap.Reason == "" {
			return status.Error(codes.InvalidArgument, "重建次数无效")
		}
	}
	return nil
}

func parseHealth(raw string, now time.Time) (collectorHealth, error) {
	var h collectorHealth
	if err := decodeHealth(raw, &h); err != nil {
		return h, err
	}
	if h.QueueBytes > safeInteger || h.QueueLimitBytes > safeInteger || h.DroppedEvents > safeInteger || h.QueueBatches > 8192 {
		return h, status.Error(codes.InvalidArgument, "采集状态字段越界")
	}
	if r := h.Receipts; r != nil && (r.Pending > 256 || r.Incomplete > 256 || r.Pending+r.Incomplete > 256) {
		return h, status.Error(codes.InvalidArgument, "回执缓存数量越界")
	}
	if err := checkStopping(h.Stopping, h.ReportedUnixMs); err != nil {
		return h, err
	}
	known := func(name string) bool {
		switch name {
		case "process", "files", "network", "dns", "auth", "inventory", "local-accounts", "persist", "kmod", "powershell", "software", "ssh-keys", "netblock":
			return true
		}
		return false
	}
	return h, checkSnapshot(h.BootID, h.Sequence, h.ReportedUnixMs, h.Capabilities, known, now)
}

// newerSnapshot 只放行比库里更新的快照：同一次启动比序号；启动变化时要求采样时刻不倒退。
// column 是常量列名，不来自请求。
func newerSnapshot(column, bootID string, sequence uint64, reportedMs int64) func(*sql.Selector) {
	return func(sel *sql.Selector) {
		sel.Where(sql.P(func(b *sql.Builder) {
			b.WriteString("(" + column + " IS NULL OR " + column + " = 'null'::jsonb OR ((" + column + "->>'bootId' = ").Arg(bootID)
			b.WriteString(" AND (" + column + "->>'sequence')::numeric < ").Arg(sequence)
			b.WriteString(") OR (" + column + "->>'bootId' <> ").Arg(bootID)
			b.WriteString(" AND (" + column + "->>'reportedUnixMs')::bigint < ").Arg(reportedMs).WriteString(")))")
		}))
	}
}

// ReportHealth 不依赖事件总线。先验证证书归属，再原子拒绝重复或倒序状态。
func (s *Server) ReportHealth(ctx context.Context, req *pb.HealthRequest) (*pb.HealthAck, error) {
	id, err := uuid.Parse(req.AgentId)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "agent_id 无效")
	}
	if err := s.verifyAgentID(ctx, id); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	h, err := parseHealth(req.HealthJson, now)
	if err != nil {
		return nil, err
	}
	// 资源样本坏了只丢样本，健康状态照常保存
	res, err := hostres.Parse(h.Resources, h.ReportedUnixMs)
	if err != nil {
		slog.Warn("丢弃无效的主机资源指标", "agent", id, "err", err)
	}
	h.Resources = nil
	snapshot := struct {
		collectorHealth
		ReceivedAt time.Time `json:"receivedAt"`
	}{h, now}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return nil, status.Error(codes.Internal, "状态编码失败")
	}
	n, err := s.DB.Asset.Update().Where(asset.AgentIDEQ(id), asset.RetiredAtIsNil(), newerSnapshot(asset.FieldCollectorHealth, h.BootID, h.Sequence, h.ReportedUnixMs)).
		SetCollectorHealth(raw).SetLastSeen(now).Save(ctx)
	if err != nil {
		return nil, status.Error(codes.Internal, "采集状态保存失败")
	}
	if n > 0 && res != nil {
		s.saveResources(ctx, id, res, now)
	}
	if n == 0 {
		a, err := s.DB.Asset.Query().Where(asset.AgentIDEQ(id)).First(ctx)
		if ent.IsNotFound(err) {
			return nil, status.Error(codes.NotFound, "agent 尚未注册")
		}
		if err != nil {
			return nil, status.Error(codes.Internal, "资产核对失败")
		}
		if a.RetiredAt != nil {
			return nil, status.Error(codes.PermissionDenied, "主机已下线，需用接入令牌重新接入")
		}
	}
	return &pb.HealthAck{}, nil
}

// saveResources 只存最新一份资源样本：停机保留的不再更新，同一份样本重复上报不重写；
// 采集配置没开的不收——agent 重连前还按旧配置上报，关开关后不能再被写回来。
// 保存失败只记日志，不影响已经落库的健康状态。
func (s *Server) saveResources(ctx context.Context, id uuid.UUID, res *hostres.Sample, now time.Time) {
	raw, err := json.Marshal(res)
	if err == nil {
		err = s.DB.Asset.Update().Where(asset.AgentIDEQ(id), asset.RetiredAtIsNil(), asset.ParkedAtIsNil(), resourcesEnabled(), newerResources(res.SampledUnixMs, now.UnixMilli())).
			SetResources(raw).Exec(ctx)
	}
	if err != nil {
		slog.Warn("主机资源指标保存失败", "agent", id, "err", err)
	}
}

func resourcesEnabled() func(*sql.Selector) {
	return func(sel *sql.Selector) {
		sel.Where(sql.P(func(b *sql.Builder) {
			b.WriteString("(" + asset.FieldConfig + "->>'collectResources')::boolean IS TRUE")
		}))
	}
}

// newerResources 只收比库里更新的样本；库里那份采样时刻晚于 server 当前时间（agent 时钟偏快后又校正回来）时
// 任何新样本都能覆盖，否则校正后的正常样本要被拒到时钟追上为止，期间旧样本一直显示为不过期。
func newerResources(sampledMs, nowMs int64) func(*sql.Selector) {
	return func(sel *sql.Selector) {
		sel.Where(sql.P(func(b *sql.Builder) {
			stored := "(" + asset.FieldResources + "->>'sampledUnixMs')::bigint"
			b.WriteString("(" + asset.FieldResources + " IS NULL OR " + asset.FieldResources + " = 'null'::jsonb OR " + stored + " < ").Arg(sampledMs).
				WriteString(" OR " + stored + " > ").Arg(nowMs).WriteString(")")
		}))
	}
}
