package airuntime

import "slices"

// Outage 只传固定原因，不把上游诊断、请求或模型配置带到通知。
type Outage uint8

const (
	QuotaExhausted Outage = iota + 1
	InvalidKey
)

func (o Outage) Error() string {
	switch o {
	case QuotaExhausted:
		return "供应商余额不足或账户配额耗尽"
	case InvalidKey:
		return "供应商拒绝鉴权，请检查密钥有效期和模型权限"
	default:
		return ""
	}
}

// ModelScope 两类用途可共用模型，也可有完全独立的主备列表。
type ModelScope uint8

const (
	PlatformModels ModelScope = 1 << iota
	AssistantModels
)

type ModelFailures map[string]FailureInfo

// Exhausted 只在本轮候选耗尽时调用。单独指定的模型、未尝试的备用均不能代表服务断供。
func (r *Runtime) Exhausted(pi bool, failed ModelFailures) Outage {
	r.credMu.RLock()
	models, scope := r.catalog.failoverModels, PlatformModels
	if pi {
		models, scope = r.catalog.piFailoverModels, AssistantModels
	}
	r.credMu.RUnlock()
	var reason Outage
	for _, model := range models {
		f, ok := failed[model]
		if !ok || !f.FailoverEligible() {
			return 0
		}
		if f.Kind != FailureQuotaOrAuth {
			continue
		}
		if f.Status == 401 || f.Status == 403 || f.Status == 0 && (f.Code == "model-auth" || f.Code == "invalid-credential") {
			if reason == 0 {
				reason = InvalidKey
			}
		} else {
			reason = QuotaExhausted
		}
	}
	if reason != 0 && r.opts.OnAvailability != nil {
		r.opts.OnAvailability(scope, reason)
	}
	return reason
}

func (r *Runtime) ModelSucceeded(key string) {
	r.cooldown.RecordSuccess(key)
	if r.opts.OnAvailability == nil {
		return
	}
	var scope ModelScope
	r.credMu.RLock()
	if slices.Contains(r.catalog.failoverModels, key) {
		scope |= PlatformModels
	}
	if slices.Contains(r.catalog.piFailoverModels, key) {
		scope |= AssistantModels
	}
	r.credMu.RUnlock()
	if scope != 0 {
		r.opts.OnAvailability(scope, 0)
	}
}
