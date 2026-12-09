package airuntime

import (
	"cmp"

	solarisagent "github.com/LordCasser/solaris-agent/go"
)

const (
	// DefaultWatchMaxQueueItems OpenXDR 进程内 Solaris WatchStream 的默认队列条数（覆盖 SDK 默认 128）。
	DefaultWatchMaxQueueItems = 2048
	// DefaultWatchMaxQueueBytes OpenXDR 进程内 Solaris WatchStream 的默认字节预算（8 MiB，覆盖 SDK 默认 1 MiB）。
	DefaultWatchMaxQueueBytes = 8 * 1024 * 1024
	// DefaultMaxSlowObserverReconnects 单次等待轮次终态期间允许连续因 slow-observer 重建订阅的最大次数。
	DefaultMaxSlowObserverReconnects = 16
)

// DefaultWatchServerOptions 返回 OpenXDR 推荐的 AgentServer WatchStream 默认参数：
// 放大队列缓冲并默认开启无损因果屏障 delta 合并，避免流式突发或慢落库击穿监听流。
func DefaultWatchServerOptions() *solarisagent.WatchServerOptions {
	return &solarisagent.WatchServerOptions{
		MaxQueueItems:  new(DefaultWatchMaxQueueItems),
		MaxQueueBytes:  new(DefaultWatchMaxQueueBytes),
		CoalesceDeltas: new(true),
	}
}

// BackgroundWatchOptions 构造无需消费逐字 delta 的后台 WatchOptions（结构化审计、探测、研判、增强与定时任务）。
// 通过 ExcludeTypes 排除 delta，使 Solaris 内核的 19 位 activeTypeMask 在源头零锁跳过逐字帧构建与投递。
func BackgroundWatchOptions(conversationID string) solarisagent.WatchOptions {
	return solarisagent.WatchOptions{
		ConversationID: conversationID,
		ExcludeTypes:   []string{solarisagent.WatchEventTypeDelta},
	}
}

// StreamingWatchOptions 构造需要逐字流式输出的 WatchOptions（交互式 Copilot 对话）。
// 队列容量与无损 delta 合并策略默认继承 AgentServerOptions.Watch。
func StreamingWatchOptions(conversationID string) solarisagent.WatchOptions {
	return solarisagent.WatchOptions{
		ConversationID: conversationID,
	}
}

// IsSlowObserverError 判断错误是否为 Solaris WatchStream 观察者缓冲溢出（503 slow-observer）。
// 该错误仅表示单条观察流队列溢出，底层轮次仍在正常执行，调用方应重建订阅并对账状态而非取消轮次。
func IsSlowObserverError(err error) bool {
	return solarisagent.IsErrorCode(err, "slow-observer")
}

// TurnStatus 表示 Solaris 持久化轮次记录的状态值。
type TurnStatus string

const (
	TurnStatusRunning   TurnStatus = "running"
	TurnStatusCompleted TurnStatus = "completed"
	TurnStatusFailed    TurnStatus = "failed"
	TurnStatusCancelled TurnStatus = "cancelled"
)

// TurnOutcome 描述通过持久化 Turn 记录对账得到的轮次状态与终态负载。
type TurnOutcome struct {
	Found   bool
	TurnID  string
	Status  TurnStatus
	Output  any
	Code    string
	Details map[string]any
}

// Settled 报告该轮次是否已落盘终态（completed / failed / cancelled）。
func (o TurnOutcome) Settled() bool {
	return o.Found && (o.Status == TurnStatusCompleted || o.Status == TurnStatusFailed || o.Status == TurnStatusCancelled)
}

// TurnAnchor 记录派发新轮次前的历史基线与目标 turnId，用于在 slow-observer 重建订阅时精准定位本轮终态。
type TurnAnchor struct {
	ConversationID string
	TurnID         string
	PriorTurnIDs   map[string]struct{}
}

// CaptureTurnAnchor 在派发新轮次前采集目标对话已有的持久化轮次 ID 集合。
func CaptureTurnAnchor(sess *solarisagent.Session, conversationID string) TurnAnchor {
	anchor := TurnAnchor{ConversationID: conversationID}
	if sess == nil {
		return anchor
	}
	turns, err := sess.Turns(conversationID)
	if err != nil || len(turns) == 0 {
		return anchor
	}
	anchor.PriorTurnIDs = make(map[string]struct{}, len(turns))
	for _, t := range turns {
		if id := strField(t, "turnId"); id != "" {
			anchor.PriorTurnIDs[id] = struct{}{}
		}
	}
	return anchor
}

// ObserveTurnID 在获得本次派发轮次的 turnId（来自 Directive/PostToInbox 回执或 turn_started 事件）后锁定锚点。
func (a *TurnAnchor) ObserveTurnID(turnID string) {
	if a == nil || turnID == "" || a.TurnID != "" {
		return
	}
	a.TurnID = turnID
}

// InspectTurnOutcome 读取 Solaris 持久化 Turn 列表，对账锚定轮次是否已在断流窗口内进入终态。
// 调用方必须先重建新的 sess.Watch 订阅再调用本函数，以消除“检查为运行中→随后完成→尚未重连”的漏事件竞态。
func InspectTurnOutcome(sess *solarisagent.Session, anchor TurnAnchor) (TurnOutcome, error) {
	if sess == nil {
		return TurnOutcome{}, nil
	}
	turns, err := sess.Turns(anchor.ConversationID)
	if err != nil {
		return TurnOutcome{}, err
	}
	var matched map[string]any
	if anchor.TurnID != "" {
		for i := len(turns) - 1; i >= 0; i-- {
			if strField(turns[i], "turnId") == anchor.TurnID {
				matched = turns[i]
				break
			}
		}
	} else {
		for i := len(turns) - 1; i >= 0; i-- {
			id := strField(turns[i], "turnId")
			if id == "" {
				continue
			}
			if _, existed := anchor.PriorTurnIDs[id]; !existed {
				matched = turns[i]
				break
			}
		}
	}
	if matched == nil {
		return TurnOutcome{}, nil
	}
	out := TurnOutcome{
		Found:  true,
		TurnID: strField(matched, "turnId"),
		Status: TurnStatus(strField(matched, "status")),
	}
	switch out.Status {
	case TurnStatusCompleted:
		out.Output = matched["output"]
	case TurnStatusFailed:
		out.Code = cmp.Or(strField(matched, "code"), nestedStrField(matched, "error", "code"), "internal-error")
		if d, ok := matched["details"].(map[string]any); ok && len(d) > 0 {
			out.Details = d
		} else if errObj, ok := matched["error"].(map[string]any); ok && errObj != nil {
			if d, ok := errObj["details"].(map[string]any); ok && len(d) > 0 {
				out.Details = d
			}
		}
	}
	return out, nil
}

func nestedStrField(m map[string]any, outer, inner string) string {
	if m == nil {
		return ""
	}
	sub, ok := m[outer].(map[string]any)
	if !ok || sub == nil {
		return ""
	}
	return strField(sub, inner)
}
