package airuntime

import (
	"context"
	"maps"

	solarisagent "github.com/LordCasser/solaris-agent/go/v2"
)

// emptyHeaderProtocol 在发请求前把空值自定义请求头补回 Provider。
// Solaris SDK 的 Provider 校验不接受空值请求头，直接写进 endpoint.headers 会导致目录启动或热更新失败；
// 这里只在最终 ModelRequest 上补回，让三种协议真正发出空值头，而不是静默丢弃或拒绝保存。
type emptyHeaderProtocol struct {
	solarisagent.Protocol
	headers func(providerID string) map[string]string
}

func (p emptyHeaderProtocol) Stream(ctx context.Context, req solarisagent.ModelRequest) (solarisagent.ModelStream, error) {
	if p.headers != nil && req.Provider != nil {
		if id, _ := req.Provider["id"].(string); id != "" {
			if extra := p.headers(id); len(extra) > 0 {
				req.Provider = withEmptyHeaders(req.Provider, extra)
			}
		}
	}
	return p.Protocol.Stream(ctx, req)
}

// withEmptyHeaders 复制 Provider 与 endpoint，保留已有非空请求头并补入空值请求头，不改动目录里的原始 map。
func withEmptyHeaders(provider map[string]any, extra map[string]string) map[string]any {
	out := maps.Clone(provider)
	ep := map[string]any{}
	if cur, ok := out["endpoint"].(map[string]any); ok {
		ep = maps.Clone(cur)
	}
	headers := map[string]any{}
	switch cur := ep["headers"].(type) {
	case map[string]any:
		headers = maps.Clone(cur)
	case map[string]string:
		for k, v := range cur {
			headers[k] = v
		}
	}
	for name := range extra {
		headers[name] = ""
	}
	ep["headers"] = headers
	out["endpoint"] = ep
	return out
}
