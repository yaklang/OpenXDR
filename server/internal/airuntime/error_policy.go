package airuntime

import (
	"log/slog"
	"slices"
	"strings"

	solarisagent "github.com/LordCasser/solaris-agent/go/v2"
)

const (
	// defaultInStepRetryMaxDelayMS 与 Runtime.defaultModelRetry 的 MaxDelayMS 保持一致（5s）。
	defaultInStepRetryMaxDelayMS int64 = 5_000
)

// IsQuotaExhaustedToken 识别上游错误码/类型中的账户配额或余额耗尽标识（大小写无关）。
func IsQuotaExhaustedToken(tokens ...string) bool {
	for _, raw := range tokens {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "insufficient_quota",
			"insufficient_balance_error", "insufficient_balance",
			"quota_exceeded",
			"billing_hard_limit_reached",
			"account_overdue",
			"arrears":
			return true
		}
	}
	return false
}

// hasFailoverAlternative 判断指定画像所属用途（Pi 交互/定时任务 vs 研判/审计）是否存在除 currentModel 以外且未处于冷却期的候选模型。
func (r *Runtime) hasFailoverAlternative(profileID, currentModel string) bool {
	if r == nil {
		return false
	}
	isPi := false
	if v, ok := r.piProfiles.Load(profileID); ok {
		isPi, _ = v.(bool)
	}
	r.credMu.RLock()
	src := r.catalog.failoverModels
	if isPi {
		src = r.catalog.piFailoverModels
	}
	candidates := slices.Clone(src)
	r.credMu.RUnlock()

	for _, mk := range candidates {
		if mk != "" && mk != currentModel && !r.cooldown.IsCooling(mk) {
			return true
		}
	}
	return false
}

// defaultModelErrorPolicy 返回 OpenXDR 面向 Solaris v1.4.0+ 的统一运行期模型错误处理策略：
//  1. 余额/配额耗尽（如 HTTP 429 insufficient_quota）或主轮次存在健康备选模型且 Retry-After 超过步内退避上限（5s）时，
//     立即返回 FailErrorDecision 跳过无效步内等待，由宿主冷却并快速切换备用服务商/模型；
//  2. HTTP 5xx / 408 携带 "type": "api_error"（Solaris 默认归为非重试 model-error）、非配额耗尽且尚未产出流式增量时，
//     返回 RetryErrorDecision 使其遵循 AI_MAX_RETRIES 原地自愈；
//  3. 其余场景沿用 Solaris DefaultErrorDecision（等幅抖动退避、SSE provider_protocol_error 重试、context-overflow 自动压缩）；
//  4. 最终落向失败时借助 UpstreamRawError 记录不含密钥与原始正文的排障元数据（含 x-request-id / cf-ray）。
func (r *Runtime) defaultModelErrorPolicy() *solarisagent.ModelErrorPolicy {
	policy := solarisagent.CustomModelErrorPolicy(func(mc solarisagent.ModelErrorContext) (solarisagent.ModelErrorDecision, error) {
		decision := solarisagent.DefaultErrorDecision()
		effectiveAction := mc.DefaultDecision.Action

		switch mc.Error.Code {
		case "rate-limit":
			if IsQuotaExhaustedToken(mc.Error.UpstreamCode(), mc.Error.UpstreamType()) {
				decision = solarisagent.FailErrorDecision()
				effectiveAction = solarisagent.ModelErrorActionFail
			} else if mc.Purpose == solarisagent.ModelErrorPurposeTurn &&
				mc.Error.RetryAfterMS > defaultInStepRetryMaxDelayMS &&
				r.hasFailoverAlternative(mc.ProfileID, mc.Model) {
				decision = solarisagent.FailErrorDecision()
				effectiveAction = solarisagent.ModelErrorActionFail
			}
		case "model-error":
			if !mc.HadDelta && mc.AttemptNumber < mc.MaxAttempts &&
				!IsQuotaExhaustedToken(mc.Error.UpstreamCode(), mc.Error.UpstreamType()) {
				if status, ok := mc.Error.HTTPStatus(); ok && (status == 408 || status >= 500) {
					decision = solarisagent.RetryErrorDecision()
					effectiveAction = solarisagent.ModelErrorActionRetry
				}
			}
		}

		if (effectiveAction == solarisagent.ModelErrorActionFail || mc.AttemptNumber >= mc.MaxAttempts) &&
			mc.Error.Raw != nil && (mc.Error.Raw.RequestID != "" || mc.Error.Raw.HTTPStatus != nil) {
			httpStatus := 0
			if st, ok := mc.Error.HTTPStatus(); ok {
				httpStatus = st
			}
			slog.Warn("AI 模型上游请求失败",
				"purpose", string(mc.Purpose),
				"model", DisplayModel(mc.Model),
				"provider", mc.ProviderID,
				"protocol", string(mc.Protocol),
				"code", mc.Error.Code,
				"attempt", mc.AttemptNumber,
				"max_attempts", mc.MaxAttempts,
				"http_status", httpStatus,
				"request_id", mc.Error.Raw.RequestID,
				"upstream_type", RedactSecretText(mc.Error.UpstreamType()),
				"upstream_code", RedactSecretText(mc.Error.UpstreamCode()),
			)
		}

		return decision, nil
	})
	return &policy
}
