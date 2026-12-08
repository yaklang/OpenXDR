// Package piruntime 仅保留 AI 会话层共用的请求、事件、工具与回调契约类型。
// 历史上的独立 Node.js Pi 子进程执行器已移除，当前统一由 server/internal/airuntime
// 中的进程内 Solaris Go SDK 运行时承载实际推理与工具编排。
package piruntime

import (
	"context"
	"encoding/json"

	"openxdr/server/internal/modelroute"
)

type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Parameters  json.RawMessage `json:"parameters"`
}

// Request 描述单轮会话运行的模型端点、上下文与工具配置。
// APIKey 仅在服务端内存中使用，不应写入日志或会话表。
type Request struct {
	FallbackEndpoints []modelroute.Endpoint `json:"fallback_endpoints,omitempty"`
	FallbackModels    string                `json:"fallback_models,omitempty"`
	Type              string                `json:"type"`
	APIBase           string                `json:"api_base"`
	APIKey            string                `json:"api_key"`
	Model             string                `json:"model"`
	SystemPrompt      string                `json:"system_prompt"`
	Prompt            string                `json:"prompt"`
	Messages          []json.RawMessage     `json:"messages,omitempty"`
	Tools             []Tool                `json:"tools,omitempty"`
	MaxTurns          int                   `json:"max_turns,omitempty"`
	MaxTokens         int                   `json:"max_tokens,omitempty"`
	ContextWindow     int                   `json:"context_window,omitempty"`
	Context           json.RawMessage       `json:"context,omitempty"`
}

type Event struct {
	Type       string          `json:"type"`
	Event      json.RawMessage `json:"event,omitempty"`
	CallID     string          `json:"call_id,omitempty"`
	Name       string          `json:"name,omitempty"`
	Args       json.RawMessage `json:"args,omitempty"`
	Response   string          `json:"response,omitempty"`
	StopReason string          `json:"stop_reason,omitempty"`
	Turns      int             `json:"turns,omitempty"`
	Error      string          `json:"error,omitempty"`
}

type Result struct {
	Response   string
	StopReason string
	Turns      int
}

// Handler 必须检查当前会话身份与权限，并响应 ctx 取消。
// 工具业务错误会回传模型；Observer 错误则立即终止会话，避免丢失审计后继续操作。
type Handler func(ctx context.Context, name string, args json.RawMessage) (string, error)
type Observer func(ctx context.Context, event Event) error
