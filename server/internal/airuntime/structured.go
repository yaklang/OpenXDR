package airuntime

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	solarisagent "github.com/LordCasser/solaris-agent/go"
	"github.com/google/uuid"
)

const (
	defaultMaxTurnModelCalls  = uint64(3)
	defaultMaxTurnSteps       = uint64(4)
	defaultMaxStructuredToken = uint64(8_000)
)

// StructuredRequest 一次隔离的严格契约结构化推理请求（用于独立审计员与单轮结构化任务）。
// 每次执行均在全新无历史会话、零业务工具的环境中运行，避免执行会话中的不可信输出造成间接提示词注入。
type StructuredRequest struct {
	// ProfileID 使用的画像 ID；若尚未注册且提供了 OutputSchema，会自动注册该画像。
	ProfileID string
	// Feature 业务用途标识，用于五维用量归因（如 command_review / closure_review / annotate）。
	Feature string
	// 可选的遥测上下文（供全局 LiveAgentBar 按组展示独立审计状态）。
	GroupID    *uuid.UUID
	EntityKind string
	EntityID   string
	Title      string
	// SystemPrompt 画像静态系统提示词（自动注册画像时写入 Instructions 以最大化远端前缀缓存命中）。
	SystemPrompt string
	// InstructionPresets 画像预设提示词变体（可选，与 InstructionPreset 搭配复用前缀缓存）。
	InstructionPresets map[string]string
	// InstructionPreset 本次会话选用的指令预设名（可选）。
	InstructionPreset string
	// InstructionsOverride 单次临时指令覆盖（仅在系统提示词动态变化时使用）。
	InstructionsOverride string
	// UserText 纯文本用户输入（与 UserParts 二选一）。
	UserText string
	// UserParts 多模态用户输入（支持文本 + solarisagent.ImagePart，优先于 UserText）。
	UserParts []solarisagent.ContentPart
	// OutputSchema 严格结构化输出 JSON Schema（CompletionModeStrict）。
	OutputSchema map[string]any
	// Validate 可选的单次业务语义校验函数（挂载到 Solaris OutputValidateFn，拒绝时自动返回反馈令模型在同轮内修正）。
	Validate func(ctx context.Context, output any) (solarisagent.ValidationVerdict, error)
	// PreferredModel 首选模型（可为原始模型名如 session.Model 或目录键）。
	PreferredModel string
	// UsePiModels 为 true 时按 Pi 助手/任务用途解析默认主备模型；否则按研判/审计用途。
	UsePiModels bool
	// DisableFallbacks 为 true 时不启用自动切换备用模型。
	DisableFallbacks bool
	// Effort 可选推理强度（留空不传，或继承 aiconf.ReasoningEffort）。
	Effort string
	// MaxOutputTokens 本次调用输出上限；0 时默认 8000（避免带思考模型在结论前截断）。
	MaxOutputTokens uint64
	// MaxTurnModelCalls 单轮最大模型调用次数（含契约校验不通过时的原地修正）；0 时默认 3。
	MaxTurnModelCalls uint64
	// Timeout 单次候选模型的执行超时；<=0 时使用当前 AI 配置的默认请求超时。
	Timeout time.Duration
	// OnUsage 可选的本次调用额外用量回调。
	OnUsage UsageSink
	// OnModelSwitch 发生宿主层模型故障切换时的观察回调（可选）。
	OnModelSwitch func(fromModel, toModel string, failure FailureInfo)
}

// StructuredResult 一次严格契约结构化推理的成功结果。
type StructuredResult[T any] struct {
	Value        T
	Model        string
	CatalogModel string
	Usage        UsageTotals
	Attempts     int
}

// RunStructured 在隔离的干净会话中执行一次严格结构化推理，支持：
// 1) Solaris 原生 CompletionModeStrict + OutputSchema + OutputValidateFn（校验失败步内自修正）；
// 2) 多模态 SubmitParts（文本 + 图像）；
// 3) 步内瞬时重试（Profile.Limits.ModelRetry）+ 宿主层错误观测（WatchEventTypeTurnFailed）驱动的冷却与多模型/多服务商回退；
// 4) 全程五维 Token 用量统计（含 cacheRead/cacheWrite/reasoning）与退出时自动清理临时会话目录。
func RunStructured[T any](ctx context.Context, rt *Runtime, req StructuredRequest) (StructuredResult[T], error) {
	var zero StructuredResult[T]
	if rt == nil {
		return zero, errors.New("airuntime: Runtime 为空")
	}
	if req.ProfileID == "" {
		return zero, errors.New("airuntime: ProfileID 不能为空")
	}
	if req.UserText == "" && len(req.UserParts) == 0 {
		return zero, errors.New("airuntime: 用户输入不能为空")
	}

	// 若尚未注册该结构化画像，则以严格模式自动注册。
	if !rt.HasProfile(req.ProfileID) {
		if req.OutputSchema == nil {
			return zero, fmt.Errorf("airuntime: 画像 %s 未注册且未提供 OutputSchema", req.ProfileID)
		}
		maxCalls := cmp.Or(req.MaxTurnModelCalls, defaultMaxTurnModelCalls)
		maxSteps := max(defaultMaxTurnSteps, maxCalls+1)
		if err := rt.RegisterProfile(ProfileSpec{
			ID:                 req.ProfileID,
			Instructions:       req.SystemPrompt,
			InstructionPresets: req.InstructionPresets,
			Tools:              []string{},
			Completion: solarisagent.CompletionPolicy{
				Mode:         solarisagent.CompletionModeStrict,
				OutputSchema: req.OutputSchema,
			},
			Retention:           solarisagent.RetentionPersistent,
			UsePiModels:         req.UsePiModels,
			UseSessionValidator: true,
			Limits: solarisagent.ProfileLimits{
				MaxTurnModelCalls: new(maxCalls),
				MaxTurnSteps:      new(maxSteps),
			},
		}); err != nil {
			return zero, err
		}
	}

	var extra []ExtraModel
	if pref := strings.TrimSpace(req.PreferredModel); pref != "" {
		extra = append(extra, ExtraModel{ModelID: pref})
	}
	srv, cat, err := rt.ensureServer(ctx, extra)
	if err != nil {
		return zero, err
	}
	cfg := rt.opts.Config(ctx)
	candidates := cat.ResolveCandidates(cfg, CandidateOptions{
		Pi:               req.UsePiModels,
		PreferredModel:   req.PreferredModel,
		DisableFallbacks: req.DisableFallbacks,
	})
	if len(candidates) == 0 {
		return zero, ErrNotConfigured
	}
	ordered := rt.cooldown.OrderCandidates(candidates)

	timeout := req.Timeout
	if timeout <= 0 {
		timeout = cat.EffectiveRequestTimeout()
	}
	requestedMaxOut := cmp.Or(req.MaxOutputTokens, defaultMaxStructuredToken)
	effort := strings.TrimSpace(cmp.Or(req.Effort, cat.ReasoningEffort))

	var totalUsage UsageTotals
	var lastErr error

	for idx, modelKey := range ordered {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		maxOut := cat.ClampMaxOutputTokens(modelKey, requestedMaxOut)
		attemptCtx, cancel := context.WithTimeout(ctx, timeout)
		rawOut, attemptUsage, failure, runErr := runOneStructuredAttempt(attemptCtx, rt, srv, req, modelKey, effort, maxOut)
		cancel()

		totalUsage.Add(attemptUsage)

		if runErr == nil {
			rt.cooldown.RecordSuccess(modelKey)
			val, decodeErr := decodeStructuredOutput[T](rawOut)
			if decodeErr != nil {
				return zero, fmt.Errorf("airuntime: 解码结构化输出失败: %w", decodeErr)
			}
			return StructuredResult[T]{
				Value:        val,
				Model:        DisplayModel(modelKey),
				CatalogModel: modelKey,
				Usage:        totalUsage,
				Attempts:     idx + 1,
			}, nil
		}

		lastErr = runErr
		// 调用方主动取消或超时且外层 ctx 已结束时不再尝试备模。
		if ctx.Err() != nil {
			return zero, ctx.Err()
		}
		if failure != nil && failure.FailoverEligible() {
			rt.cooldown.RecordFailure(modelKey, failure.Cooldown)
			if idx+1 < len(ordered) {
				nextModel := ordered[idx+1]
				slog.Warn("AI 模型调用失败，按冷却策略切换至备用模型",
					"feature", req.Feature,
					"from", modelKey,
					"to", nextModel,
					"code", failure.Code,
					"status", failure.Status,
					"cooldown", failure.Cooldown.String(),
				)
				if req.OnModelSwitch != nil {
					req.OnModelSwitch(modelKey, nextModel, *failure)
				}
				continue
			}
		} else if errors.Is(runErr, context.DeadlineExceeded) && idx+1 < len(ordered) {
			// 单次候选推理超时同样冷却并切备模，避免卡死在慢节点上。
			timeoutFailure := FailureInfo{
				Code:     "timeout",
				Kind:     FailureUpstream,
				Cooldown: upstreamCooldown,
			}
			rt.cooldown.RecordFailure(modelKey, upstreamCooldown)
			nextModel := ordered[idx+1]
			slog.Warn("AI 模型推理超时，切换至备用模型",
				"feature", req.Feature,
				"from", modelKey,
				"to", nextModel,
				"timeout", timeout.String(),
			)
			if req.OnModelSwitch != nil {
				req.OnModelSwitch(modelKey, nextModel, timeoutFailure)
			}
			continue
		}

		// 非回退错误（例如业务校验不通过或步数耗尽）或已无更多候选，直接返回。
		break
	}

	return zero, lastErr
}

func runOneStructuredAttempt(
	ctx context.Context,
	rt *Runtime,
	srv *solarisagent.AgentServer,
	req StructuredRequest,
	modelKey string,
	effort string,
	maxOut uint64,
) (output any, usage UsageTotals, failure *FailureInfo, err error) {
	sid := "xdr-one-" + uuid.NewString()
	if req.Validate != nil {
		validateFn := req.Validate
		rt.registerSessionValidator(sid, func(vCtx context.Context, out any, _ solarisagent.TurnValidationContext) (solarisagent.ValidationVerdict, error) {
			return validateFn(vCtx, out)
		})
		defer rt.unregisterSessionValidator(sid)
	}

	createOpts := solarisagent.CreateSessionOptions{
		SessionID:         sid,
		ProfileID:         req.ProfileID,
		Model:             modelKey,
		HasModel:          true,
		MaxOutputTokens:   solarisagent.Set(maxOut),
		InstructionPreset: req.InstructionPreset,
	}
	if effort != "" {
		createOpts.Effort = solarisagent.Set(effort)
	}

	sess, err := srv.CreateSession(ctx, createOpts)
	if err != nil {
		return nil, usage, nil, err
	}
	defer func() {
		cctx, ccancel := cleanupTimeout()
		defer ccancel()
		_ = sess.Close(cctx)
		_ = srv.DeleteSession(cctx, sid)
	}()

	tracker := rt.Telemetry().BeginRun(TelemetryMeta{
		SessionID:  sid,
		Kind:       "audit",
		Stage:      cmp.Or(req.Feature, "audit"),
		EntityKind: req.EntityKind,
		EntityID:   req.EntityID,
		GroupID:    req.GroupID,
		Title:      cmp.Or(req.Title, StageLabelFor(req.Feature)),
		Model:      DisplayModel(modelKey),
	})
	defer tracker.End()

	watchOpts := BackgroundWatchOptions(solarisagent.RootConversationID)
	anchor := CaptureTurnAnchor(sess, solarisagent.RootConversationID)
	usageLedger := NewUsageLedger(sess, req.Feature, sid, watchOpts.ConversationID)

	ws, err := sess.Watch(ctx, watchOpts)
	if err != nil {
		return nil, usage, nil, err
	}
	defer func() {
		if ws != nil {
			_ = ws.Close()
		}
	}()

	var behaviors []solarisagent.DirectiveBehavior
	if req.InstructionsOverride != "" {
		behaviors = append(behaviors, solarisagent.BehaviorInstructions(solarisagent.Set(req.InstructionsOverride)))
	}
	if len(req.UserParts) > 0 {
		behaviors = append(behaviors, solarisagent.BehaviorMessageParts(req.UserParts))
	} else {
		behaviors = append(behaviors, solarisagent.BehaviorMessage(req.UserText))
	}

	dRes, err := sess.Directive(ctx, solarisagent.RootConversationID, solarisagent.DirectiveOptions{
		Control:   solarisagent.DirectiveFollowUp,
		Behaviors: behaviors,
	})
	if err != nil {
		return nil, usage, nil, err
	}
	if dRes != nil {
		anchor.ObserveTurnID(dRes.TurnID)
	}

	reconnects := 0
watchLoop:
	for {
		for ev, wErr := range ws.Events(ctx) {
			if wErr != nil {
				if IsSlowObserverError(wErr) && ctx.Err() == nil && reconnects < DefaultMaxSlowObserverReconnects {
					reconnects++
					slog.Warn("结构化推理 WatchStream 触发 slow-observer，重建订阅并对账轮次状态",
						"session", sid,
						"feature", req.Feature,
						"reconnect", reconnects,
					)
					_ = ws.Close()
					ws = nil
					nextWS, reErr := sess.Watch(ctx, watchOpts)
					if reErr != nil {
						cctx, ccancel := cleanupTimeout()
						_, _ = sess.CancelConversation(cctx, solarisagent.RootConversationID)
						ccancel()
						return nil, usage, nil, reErr
					}
					ws = nextWS
					if gap, gErr := usageLedger.Reconcile(sess); gErr != nil {
						slog.Warn("结构化推理断流窗口内的用量无法从持久化报告补齐，本次用量可能少记",
							"session", sid, "feature", req.Feature, "err", gErr)
					} else {
						usage.Add(gap.Total)
						for _, ue := range gap.Events {
							rt.emitUsage(ue, req.OnUsage)
						}
					}
					outcome, oErr := InspectTurnOutcome(sess, anchor)
					if errors.Is(oErr, ErrTurnAnchorUnresolved) {
						cctx, ccancel := cleanupTimeout()
						_, _ = sess.CancelConversation(cctx, solarisagent.RootConversationID)
						ccancel()
						return nil, usage, nil, oErr
					}
					if oErr == nil && outcome.Settled() {
						switch outcome.Status {
						case TurnStatusCompleted:
							return outcome.Output, usage, nil, nil
						case TurnStatusFailed:
							info := ClassifyTurnFailure(outcome.Code, outcome.Details)
							return nil, usage, &info, errors.New(info.Error())
						case TurnStatusCancelled:
							return nil, usage, nil, context.Canceled
						}
					}
					continue watchLoop
				}
				// ctx 超时/取消或不可恢复错误时主动取消会话内未完成的模型流，保证资源迅速排空。
				cctx, ccancel := cleanupTimeout()
				_, _ = sess.CancelConversation(cctx, solarisagent.RootConversationID)
				ccancel()
				return nil, usage, nil, wErr
			}
			tracker.IngestWatchEvent(ev)
			evType := strField(ev, "type")
			if evType != "" && evType != solarisagent.WatchEventTypeSnapshot {
				reconnects = 0
			}
			switch evType {
			case solarisagent.WatchEventTypeTurnStarted:
				anchor.ObserveTurnID(strField(ev, "turnId"))
			case solarisagent.WatchEventTypeUsage:
				if !usageLedger.Admit(ev) {
					continue
				}
				if ue, ok := ParseWatchUsageEvent(ev, req.Feature, sid); ok {
					usage.Add(UsageTotals{
						Input:      ue.Input,
						Output:     ue.Output,
						CacheRead:  ue.CacheRead,
						CacheWrite: ue.CacheWrite,
						Reasoning:  ue.Reasoning,
						Calls:      1,
					})
					rt.emitUsage(ue, req.OnUsage)
				}
			case solarisagent.WatchEventTypeTurnCompleted:
				return ev["output"], usage, nil, nil
			case solarisagent.WatchEventTypeTurnFailed:
				code := strField(ev, "code")
				details, _ := ev["details"].(map[string]any)
				info := ClassifyTurnFailure(code, details)
				return nil, usage, &info, errors.New(info.Error())
			case solarisagent.WatchEventTypeTurnCancelled:
				return nil, usage, nil, context.Canceled
			}
		}
		break watchLoop
	}

	return nil, usage, nil, errors.New("airuntime: 事件流提前关闭，未收到轮次终态")
}

func decodeStructuredOutput[T any](raw any) (T, error) {
	var out T
	data, err := json.Marshal(raw)
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return out, err
	}
	return out, nil
}

// SwitchModelOnFailure 面向持久会话（Phase 2/3）：观察到可回退的 turn_failed 后，
// 更新冷却表并通过 Solaris 原生 conv.Configure({Model: next}) 切换至下一个健康候选模型，
// 由 Solaris 内核自动写入 route_handoff 与 conversation_binding。
func (r *Runtime) SwitchModelOnFailure(
	ctx context.Context,
	conv *solarisagent.ConversationHandle,
	failedModel string,
	failure FailureInfo,
	opts CandidateOptions,
) (nextModel string, switched bool, err error) {
	if !failure.FailoverEligible() || conv == nil {
		return "", false, nil
	}
	r.cooldown.RecordFailure(failedModel, failure.Cooldown)
	_, cat, err := r.ensureServer(ctx, nil)
	if err != nil {
		return "", false, err
	}
	cfg := r.opts.Config(ctx)
	candidates := r.cooldown.OrderCandidates(cat.ResolveCandidates(cfg, opts))
	for _, cand := range candidates {
		if cand == failedModel {
			continue
		}
		if _, err := conv.Configure(ctx, solarisagent.ConfigureConversationPatch{
			Model: cand,
		}); err != nil {
			return "", false, err
		}
		return cand, true, nil
	}
	return "", false, nil
}
