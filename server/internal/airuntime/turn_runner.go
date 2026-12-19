package airuntime

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	solarisagent "github.com/LordCasser/solaris-agent/go/v2"
)

// RunTurnOptions 统一驱动一次 Solaris 轮次执行的参数：
//   - 权威终态严格来自 sess.WhenConversationIdle + InspectTurnOutcome（绝不因 WatchStream 丢帧或 slow-observer 取消轮次，也绝不吞掉存储读取错误）；
//   - 实时 UI / 遥测 / 增量消息同步由解耦的 WatchStream 观察协程流式消费，遇到 slow-observer 自动重建订阅；
//   - 轮次结束后统一做一次 UsageLedger.Reconcile 兜底对账，确保五维用量既不遗漏也不重复计入。
type RunTurnOptions struct {
	ConversationID string
	Feature        string
	WatchOptions   solarisagent.WatchOptions
	Tracker        *RunTracker
	OnUsage        UsageSink
	OnUsageDelta   func(delta UsageTotals, byConv map[string]UsageTotals)
	// OnEvent 在观察协程内串行触发，用于推送实时 delta、工具进度、子代理状态、attempt_retry 等。
	// 若返回非 nil 错误，RunTurn 立即取消目标对话并返回该错误。
	OnEvent func(ctx context.Context, ev solarisagent.WatchEvent) error
	// OnReconnect 发生 slow-observer 重建订阅后在观察协程内触发（例如补同步消息或补录子专家结论）。
	OnReconnect func(ctx context.Context) error
	// Dispatch 派发本轮输入（如 sess.Directive / sess.PostToInbox），返回 turnId（允许为空）。
	Dispatch func(ctx context.Context) (turnID string, err error)
}

// RunTurnResult 统一轮次执行器的权威结果。
type RunTurnResult struct {
	Outcome TurnOutcome
	Usage   UsageTotals
	ByConv  map[string]UsageTotals
}

// RunTurn 执行并等待单轮 Solaris 对话到达权威终态。
func RunTurn(ctx context.Context, rt *Runtime, sess *solarisagent.Session, opts RunTurnOptions) (RunTurnResult, error) {
	var res RunTurnResult
	res.ByConv = map[string]UsageTotals{}
	if sess == nil {
		return res, fmt.Errorf("airuntime: Session 为空")
	}
	if opts.Dispatch == nil {
		return res, fmt.Errorf("airuntime: RunTurn 缺少 Dispatch 回调")
	}

	cid := cmp.Or(strings.TrimSpace(opts.ConversationID), solarisagent.RootConversationID)
	watchOpts := opts.WatchOptions

	leaseID := ""
	if rt != nil {
		if boundModel := ResolveConversationBoundModel(sess, cid, Catalog{}, ""); boundModel != "" {
			leaseID = rt.AcquireActiveModel(sess.SessionID(), boundModel)
			defer rt.ReleaseActiveModel(leaseID)
		}
	}

	var claimOwner uint64
	if rt != nil {
		claimOwner = rt.probeClaims.newOwner()
	}
	anchor := CaptureTurnAnchor(sess, cid)
	usageLedger := NewUsageLedger(sess, opts.Feature, sess.SessionID(), watchOpts.ConversationID)

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	watchCtx, cancelWatch := context.WithCancel(runCtx)
	defer cancelWatch()

	ws, err := sess.Watch(watchCtx, watchOpts)
	if err != nil {
		return res, err
	}

	var anchorMu sync.Mutex
	turnID, err := opts.Dispatch(runCtx)
	if err != nil {
		_ = ws.Close()
		return res, err
	}
	anchorMu.Lock()
	anchor.ObserveTurnID(turnID)
	anchorMu.Unlock()

	var (
		obsErrMu sync.Mutex
		obsErr   error
	)
	setObsErr := func(e error) {
		if e == nil {
			return
		}
		obsErrMu.Lock()
		if obsErr == nil {
			obsErr = e
		}
		obsErrMu.Unlock()
	}
	getObsErr := func() error {
		obsErrMu.Lock()
		defer obsErrMu.Unlock()
		return obsErr
	}

	applyGap := func(gap UsageGap) {
		if gap.Total != (UsageTotals{}) {
			res.Usage.Add(gap.Total)
		}
		for c, u := range gap.ByConversation {
			addTo(res.ByConv, cmp.Or(c, cid), u)
		}
		for _, ue := range gap.Events {
			if rt != nil {
				rt.emitUsage(ue, opts.OnUsage)
			} else if opts.OnUsage != nil {
				opts.OnUsage(ue)
			}
		}
		if opts.OnUsageDelta != nil && (gap.Total != (UsageTotals{}) || len(gap.ByConversation) > 0) {
			opts.OnUsageDelta(gap.Total, gap.ByConversation)
		}
	}

	obsDone := make(chan struct{})
	go func() {
		defer close(obsDone)
		curWS := ws
		defer func() {
			if curWS != nil {
				_ = curWS.Close()
			}
		}()

		reconnects := 0
	watchLoop:
		for {
			for ev, wErr := range curWS.Events(watchCtx) {
				if wErr != nil {
					if IsSlowObserverError(wErr) && watchCtx.Err() == nil && reconnects < DefaultMaxSlowObserverReconnects {
						reconnects++
						slog.Warn("WatchStream 触发 slow-observer，观察协程自动重建订阅",
							"session", sess.SessionID(),
							"conversation", cid,
							"feature", opts.Feature,
							"reconnect", reconnects,
						)
						_ = curWS.Close()
						curWS = nil
						nextWS, reErr := sess.Watch(watchCtx, watchOpts)
						if reErr != nil {
							if watchCtx.Err() == nil {
								slog.Warn("WatchStream 重建失败，退回持久化终态对账",
									"session", sess.SessionID(),
									"conversation", cid,
									"feature", opts.Feature,
									"err", reErr,
								)
							}
							return
						}
						curWS = nextWS
						if gap, gErr := usageLedger.Reconcile(sess); gErr == nil {
							applyGap(gap)
						}
						if opts.OnReconnect != nil {
							if rErr := opts.OnReconnect(runCtx); rErr != nil {
								setObsErr(rErr)
								cancelRun()
								return
							}
						}
						continue watchLoop
					}
					return
				}

				evType := strField(ev, "type")
				evConv := strField(ev, "conversationId")
				isTarget := evConv == "" || evConv == cid
				if evType != "" && evType != solarisagent.WatchEventTypeSnapshot {
					reconnects = 0
				}
				// 非 usage 事件直接喂给 Telemetry Tracker；usage 事件须先经 usageLedger.Admit 过水位去重，
				// 避免 slow-observer 重建订阅重放旧帧导致 LiveAgentBar 重复累加 Token。
				if opts.Tracker != nil && evType != solarisagent.WatchEventTypeUsage {
					opts.Tracker.IngestWatchEvent(ev)
				}

				switch evType {
				case solarisagent.WatchEventTypeConversationBinding:
					if isTarget && leaseID != "" && rt != nil {
						if m := strField(ev, "model"); m != "" {
							rt.UpdateActiveModel(leaseID, m)
						}
					}
				case solarisagent.WatchEventTypeTurnStarted:
					if isTarget {
						anchorMu.Lock()
						anchor.ObserveTurnID(strField(ev, "turnId"))
						anchorMu.Unlock()
					}
				case solarisagent.WatchEventTypeUsage:
					// 先过账本（标记已见，免得对账再补），再看探针用量是否已被同会话的外部 RunSafeProbe 认领记账。
					if usageLedger.Admit(ev) && (rt == nil || strField(ev, "purpose") != usagePurposeProbe ||
						rt.probeClaims.claim(sess.SessionID(), strField(ev, "requestRef"), claimOwner)) {
						if opts.Tracker != nil {
							opts.Tracker.IngestWatchEvent(ev)
						}
						if ue, ok := ParseWatchUsageEvent(ev, opts.Feature, sess.SessionID()); ok {
							u := UsageTotals{
								Input:      ue.Input,
								Output:     ue.Output,
								CacheRead:  ue.CacheRead,
								CacheWrite: ue.CacheWrite,
								Reasoning:  ue.Reasoning,
								Calls:      1,
							}
							res.Usage.Add(u)
							convKey := cmp.Or(evConv, cid)
							addTo(res.ByConv, convKey, u)
							if rt != nil {
								rt.emitUsage(ue, opts.OnUsage)
							} else if opts.OnUsage != nil {
								opts.OnUsage(ue)
							}
							if opts.OnUsageDelta != nil {
								opts.OnUsageDelta(u, map[string]UsageTotals{convKey: u})
							}
						}
					}
				}

				if opts.OnEvent != nil {
					if cbErr := opts.OnEvent(runCtx, ev); cbErr != nil {
						setObsErr(cbErr)
						cancelRun()
						return
					}
				}

				if isTarget && (evType == solarisagent.WatchEventTypeTurnCompleted ||
					evType == solarisagent.WatchEventTypeTurnFailed ||
					evType == solarisagent.WatchEventTypeTurnCancelled) {
					return
				}
			}
			break watchLoop
		}
	}()

	idleErr := sess.WhenConversationIdle(runCtx, cid)
	if idleErr != nil {
		// 上层取消/超时或观察回调报错：主动取消目标对话并等待 Solaris 完成取消结算事务
		// （落盘未配对工具取消回执、部分流式用量与 v1.5.0 TurnRecord.partialOutput），随后排空并做最终对账。
		cctx, ccancel := cleanupTimeout()
		_, _ = sess.CancelConversation(cctx, cid)
		_ = sess.WhenConversationIdle(cctx, cid)
		ccancel()
		cancelRun()
		cancelWatch()
		<-obsDone
		if gap, gErr := usageLedger.Reconcile(sess); gErr == nil {
			applyGap(gap)
		}
		anchorMu.Lock()
		finalAnchor := anchor
		anchorMu.Unlock()
		if outcome, oErr := InspectTurnOutcome(sess, finalAnchor); oErr == nil {
			res.Outcome = outcome
		}
		if e := getObsErr(); e != nil {
			return res, e
		}
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		return res, idleErr
	}

	// 对话已确认进入空闲态：给予观察协程极短排空窗口收齐已在缓冲中的尾部帧，随后统一关闭并汇合。
	drainTimer := time.NewTimer(100 * time.Millisecond)
	select {
	case <-obsDone:
		if !drainTimer.Stop() {
			select {
			case <-drainTimer.C:
			default:
			}
		}
	case <-drainTimer.C:
		cancelWatch()
		<-obsDone
	}

	// 终态统一对账持久化用量（即使观察回调报错如 errOverBudget 也先落完已产生用量，杜绝漏记与重记）。
	if gap, gErr := usageLedger.Reconcile(sess); gErr != nil {
		slog.Warn("轮次终态用量对账失败，本次用量可能少记",
			"session", sess.SessionID(),
			"conversation", cid,
			"feature", opts.Feature,
			"err", gErr,
		)
	} else if gap.Total != (UsageTotals{}) || len(gap.Events) > 0 || len(gap.ByConversation) > 0 {
		applyGap(gap)
	}

	if e := getObsErr(); e != nil {
		return res, e
	}

	anchorMu.Lock()
	finalAnchor := anchor
	anchorMu.Unlock()
	outcome, oErr := InspectTurnOutcome(sess, finalAnchor)
	if oErr != nil {
		return res, oErr
	}
	if !outcome.Settled() {
		// 空闲却没到终态说明轮次状态异常：失败返回前补一次取消，不把可能仍挂着的轮次留在会话里。
		cctx, ccancel := cleanupTimeout()
		_, _ = sess.CancelConversation(cctx, cid)
		ccancel()
		return res, fmt.Errorf("airuntime: 对话 %s 已空闲但锚定轮次未进入终态（found=%v status=%s）", cid, outcome.Found, outcome.Status)
	}
	res.Outcome = outcome
	return res, nil
}
