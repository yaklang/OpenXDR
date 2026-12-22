package airuntime

import (
	"context"
	"encoding/json"
	"maps"
	"net/url"
	"slices"
	"strings"

	solarisagent "github.com/LordCasser/solaris-agent/go/v2"
)

// prefixCacheProtocol 让旁路探针（门禁自检、交接摘要等）真正复用主会话的前缀缓存。
//
// SDK 的 inherit 模式带着工具定义发 tool_choice=none，带 schema 时再发 response_format=json_schema。
// DeepSeek 会据此改写提示词最前面的工具与格式段，后面整段会话全部不命中：2026-12-23 实测
// 两个都带命中 11%、只去掉一个最多 22%、都去掉 98%。
// 这里对 DeepSeek 官方端点去掉这两个字段，约束不放松：schema 改写进最后一条消息，
// 由 SDK 在本地严格校验；模型仍发工具调用的，按 SDK 原有口径拒收，走调用方已有的重试。
type prefixCacheProtocol struct {
	solarisagent.Protocol
}

func (p prefixCacheProtocol) Stream(ctx context.Context, req solarisagent.ModelRequest) (solarisagent.ModelStream, error) {
	if req.ToolChoice != "none" || len(req.Tools) == 0 || !deepSeekChat(req) {
		return p.Protocol.Stream(ctx, req)
	}
	if req.ResponseFormat != nil {
		messages, ok := withSchemaPrompt(req.Messages, req.ResponseFormat)
		if !ok {
			return p.Protocol.Stream(ctx, req)
		}
		req.Messages, req.ResponseFormat = messages, nil
	}
	req.ToolChoice = ""
	stream, err := p.Protocol.Stream(ctx, req)
	if err != nil {
		return nil, err
	}
	return toolFreeStream{stream}, nil
}

// deepSeekChat 请求是否发往 DeepSeek 官方的 chat-completions 端点，模型条目可以覆盖供应商的地址与协议。
func deepSeekChat(req solarisagent.ModelRequest) bool {
	field := func(key string) string {
		if v, _ := req.Entry[key].(string); v != "" {
			return v
		}
		v, _ := req.Provider[key].(string)
		return v
	}
	if NormalizeProtocol(field("type")) != ProtocolChatCompletions {
		return false
	}
	u, err := url.Parse(field("baseUrl"))
	return err == nil && (u.Hostname() == "deepseek.com" || strings.HasSuffix(u.Hostname(), ".deepseek.com"))
}

// withSchemaPrompt 把 schema 写到最后一条用户消息末尾，不动前面的内容；写不进去时返回 false，由调用方原样发送。
func withSchemaPrompt(messages []map[string]any, format map[string]any) ([]map[string]any, bool) {
	spec, _ := format["json_schema"].(map[string]any)
	schema, err := json.Marshal(spec["schema"])
	if err != nil || spec["schema"] == nil || len(messages) == 0 {
		return nil, false
	}
	last := maps.Clone(messages[len(messages)-1])
	text, ok := last["content"].(string)
	if !ok || last["role"] != "user" {
		return nil, false
	}
	last["content"] = text + "\n\n不要调用工具。只输出一个符合以下 JSON Schema 的 JSON 对象，不要输出其他文字：\n" + string(schema)
	out := slices.Clone(messages)
	out[len(out)-1] = last
	return out, true
}

// toolFreeStream 拒收工具调用，与 SDK 在 tool_choice=none 下的口径一致
type toolFreeStream struct {
	solarisagent.ModelStream
}

func (s toolFreeStream) Next(ctx context.Context) (solarisagent.ModelEvent, error) {
	ev, err := s.ModelStream.Next(ctx)
	if err == nil && (ev.Kind == solarisagent.EventToolCall || len(ev.ToolCalls) > 0) {
		return solarisagent.ModelEvent{}, solarisagent.InvalidStreamError("disallowed-tool-call")
	}
	return ev, err
}
