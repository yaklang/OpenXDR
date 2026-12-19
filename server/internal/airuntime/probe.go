package airuntime

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"strings"

	solarisagent "github.com/LordCasser/solaris-agent/go/v2"
)

// DefaultProbeMaxOutputTokens 只读探针默认输出预算，避免推理模型在思考阶段被截断。
const DefaultProbeMaxOutputTokens uint64 = 8192

// SafeProbeOptions RunSafeProbe 的运行参数：
// 优先沿用目标对话的 activeBinding.model 以 100% 复用远端前缀 KV Cache；
// 若推理模型因继承工具声明输出空文本、泄露工具调用标签或触发 invalid-output，则自动降级为
// SidebandToolsDisabled 单次重试。
type SafeProbeOptions struct {
	Prompt           string
	OutputSchema     map[string]any
	FallbackModelKey string
	Catalog          Catalog
	DesiredMaxTokens uint64
	Effort           string
	Feature          string
	OnUsage          UsageSink
}

// SafeProbeResult RunSafeProbe 的结果与观测统计。
type SafeProbeResult struct {
	ModelKey     string
	DisplayModel string
	Text         string
	ParsedOutput any
	Usage        UsageTotals
	RetriedClean bool
}

// ResolveConversationBoundModel 优先返回对话当前绑定的模型键（若仍在当前目录内），
// 以最大化只读探针对原会话远端前缀 KV Cache 的复用；目录中不存在时回退至 fallback。
func ResolveConversationBoundModel(sess *solarisagent.Session, cid string, cat Catalog, fallback string) string {
	if sess != nil {
		targetCID := cmp.Or(strings.TrimSpace(cid), solarisagent.RootConversationID)
		if conv, err := sess.Conversations().Get(targetCID); err == nil && conv != nil {
			if snap, sErr := conv.Snapshot(); sErr == nil && snap != nil {
				if binding, ok := snap["activeBinding"].(map[string]any); ok {
					if boundModel := strings.TrimSpace(strField(binding, "model")); boundModel != "" {
						if cat.Empty() || cat.HasModel(boundModel) {
							return boundModel
						}
					}
				}
			}
		}
	}
	return strings.TrimSpace(fallback)
}

// LooksLikeLeakedToolCallText 检测推理模型在侧通道携带工具定义时输出伪工具调用标签的现象。
// 当回复直接以伪工具调用标签开头时不受长度上限约束（如带参数的长 DSML/XML 调用）；
// 仅对正文中间偶现的标签片段保留短文本上限，避免误判讨论这些标签的正常分析文本。
func LooksLikeLeakedToolCallText(text string) bool {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return false
	}
	if strings.HasPrefix(trimmed, "<｜DSML｜") ||
		strings.HasPrefix(trimmed, "<|DSML|") ||
		strings.HasPrefix(trimmed, "<tool_call>") {
		return true
	}
	if len(trimmed) >= 160 {
		return false
	}
	return strings.Contains(trimmed, "<｜DSML｜") ||
		strings.Contains(trimmed, "<|DSML|") ||
		strings.Contains(trimmed, "<tool_call>") ||
		strings.Contains(trimmed, "</tool_call>")
}

// ShouldRetryProbeWithoutTools 判断首次 SidebandToolsInherit 探针结果是否因工具定义干扰
// 产出了空内容、泄露工具调用标签或缺失结构化输出，值得降级为 SidebandToolsDisabled 单次重试。
func ShouldRetryProbeWithoutTools(rawText string, parsed any, expectSchema bool) bool {
	if expectSchema {
		return parsed == nil
	}
	trimmed := strings.TrimSpace(rawText)
	return trimmed == "" || LooksLikeLeakedToolCallText(trimmed)
}

func shouldRetryProbeError(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, token := range []string{
		"invalid-output",
		"empty-tool-stop",
		"disallowed-tool-call",
		"invalid-tool-call",
		"unexpected-tool-call",
		"tool_call",
	} {
		if strings.Contains(msg, token) {
			return true
		}
	}
	return false
}

// RunSafeProbe 对指定会话/对话执行带缓存亲和模型选择、合理输出预算、工具禁用兜底重试及用量归因的只读探针。
func RunSafeProbe(
	ctx context.Context,
	rt *Runtime,
	sess *solarisagent.Session,
	cid string,
	opts SafeProbeOptions,
) (SafeProbeResult, error) {
	var zero SafeProbeResult
	if sess == nil {
		return zero, errors.New("airuntime: Session 为空")
	}
	if strings.TrimSpace(opts.Prompt) == "" {
		return zero, errors.New("airuntime: Probe prompt 不能为空")
	}
	targetCID := cmp.Or(strings.TrimSpace(cid), solarisagent.RootConversationID)
	modelKey := ResolveConversationBoundModel(sess, targetCID, opts.Catalog, opts.FallbackModelKey)
	if modelKey == "" {
		return zero, ErrNotConfigured
	}
	if rt != nil {
		leaseID := rt.AcquireActiveModel(sess.SessionID(), modelKey)
		defer rt.ReleaseActiveModel(leaseID)
	}
	desiredMax := cmp.Or(opts.DesiredMaxTokens, DefaultProbeMaxOutputTokens)
	maxOut := desiredMax
	if !opts.Catalog.Empty() {
		maxOut = opts.Catalog.ClampMaxOutputTokens(modelKey, desiredMax)
	}
	effort := strings.TrimSpace(opts.Effort)

	var totalUsage UsageTotals
	var claimOwner uint64
	if rt != nil {
		claimOwner = rt.probeClaims.newOwner()
	}
	recordUsage := func(res *solarisagent.SidebandResult) {
		if res == nil {
			return
		}
		u := res.Output.Usage
		var inTok, outTok, cacheR, cacheW, reasonTok int64
		if u.Input != nil {
			inTok = int64(*u.Input)
		}
		if u.Output != nil {
			outTok = int64(*u.Output)
		}
		if u.CacheRead != nil {
			cacheR = int64(*u.CacheRead)
		}
		if u.CacheWrite != nil {
			cacheW = int64(*u.CacheWrite)
		}
		if u.Reasoning != nil {
			reasonTok = int64(*u.Reasoning)
		}
		if inTok == 0 && outTok == 0 && cacheR == 0 && cacheW == 0 && reasonTok == 0 {
			return
		}
		totalUsage.Add(UsageTotals{
			Input:      inTok,
			Output:     outTok,
			CacheRead:  cacheR,
			CacheWrite: cacheW,
			Reasoning:  reasonTok,
			Calls:      1,
		})
		// 同会话正在跑的 RunTurn 已从事件流认领这次探针的用量时不再重复落库（返回给调用方的 Usage 照常累计）。
		if rt != nil && strings.TrimSpace(opts.Feature) != "" && rt.probeClaims.claim(sess.SessionID(), res.RequestRef, claimOwner) {
			rt.emitUsage(UsageEvent{
				Feature:        opts.Feature,
				Model:          DisplayModel(modelKey),
				CatalogModel:   modelKey,
				SessionID:      sess.SessionID(),
				ConversationID: targetCID,
				Calls:          1,
				Input:          inTok,
				Output:         outTok,
				CacheRead:      cacheR,
				CacheWrite:     cacheW,
				Reasoning:      reasonTok,
			}, opts.OnUsage)
		}
	}

	runOnce := func(mode solarisagent.SidebandToolsMode) (*solarisagent.SidebandResult, error) {
		probeOpts := solarisagent.ProbeOptions{
			Prompt:          opts.Prompt,
			OutputSchema:    opts.OutputSchema,
			Model:           modelKey,
			MaxOutputTokens: solarisagent.Set(maxOut),
			ToolsMode:       mode,
		}
		if effort != "" {
			probeOpts.Effort = solarisagent.Set(effort)
		}
		res, err := sess.RunProbe(ctx, targetCID, probeOpts)
		recordUsage(res)
		return res, err
	}

	res, err := runOnce(solarisagent.SidebandToolsInherit)
	needRetry := false
	if err != nil {
		needRetry = shouldRetryProbeError(ctx, err)
	} else if res == nil || ShouldRetryProbeWithoutTools(res.Output.Text, res.Output.ParsedOutput, opts.OutputSchema != nil) {
		needRetry = true
	}

	retried := false
	if needRetry && ctx.Err() == nil {
		slog.Info("只读探针在 inherit 模式下未返回有效内容，降级为 disabled 工具模式重试一次",
			"session", sess.SessionID(),
			"conversation", targetCID,
			"model", modelKey,
			"first_err", err,
		)
		retryRes, retryErr := runOnce(solarisagent.SidebandToolsDisabled)
		if retryErr == nil && retryRes != nil {
			res, err = retryRes, nil
			retried = true
		} else if err == nil && retryErr != nil {
			// 首次空内容且重试出错时，优先返回显式错误而非静默空文本。
			err = retryErr
		}
	}
	if err != nil {
		return SafeProbeResult{
			ModelKey:     modelKey,
			DisplayModel: DisplayModel(modelKey),
			Usage:        totalUsage,
			RetriedClean: retried,
		}, err
	}
	var text string
	var parsed any
	if res != nil {
		text = strings.TrimSpace(res.Output.Text)
		parsed = res.Output.ParsedOutput
	}
	// 降级重试后仍为空、泄露工具调用标签或缺结构化结果时返回错误，不把无效回复当成功交给调用方。
	if ShouldRetryProbeWithoutTools(text, parsed, opts.OutputSchema != nil) {
		msg := "airuntime: 只读探针未返回有效文本（空回复或泄露工具调用标签）"
		if opts.OutputSchema != nil {
			msg = "airuntime: 只读探针未返回符合 OutputSchema 的结构化结果"
		}
		return SafeProbeResult{
			ModelKey:     modelKey,
			DisplayModel: DisplayModel(modelKey),
			Text:         text,
			Usage:        totalUsage,
			RetriedClean: retried,
		}, errors.New(msg)
	}
	return SafeProbeResult{
		ModelKey:     modelKey,
		DisplayModel: DisplayModel(modelKey),
		Text:         text,
		ParsedOutput: parsed,
		Usage:        totalUsage,
		RetriedClean: retried,
	}, nil
}
