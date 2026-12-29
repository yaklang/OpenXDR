package triage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/google/uuid"
	"net/http"
	"openxdr/server/internal/modelroute"
	"os"
	"regexp"
	"strings"
	"time"
)

// glmModel 与 Pi runner 判定 GLM 的规则一致
var glmModel = regexp.MustCompile(`(?i)(^|/)glm[-_.]`)

var deepseekThinkingModel = regexp.MustCompile(`(?i)(^|/)deepseek-(v4-)?(flash|pro)$`)

// ShortReplyTokens 短结论调用（审核、标注、解释）的输出上限。按结论本身的长度给几百 token 不行：
// 有的模型关不掉思考（如官方接口的 GLM-5.3），还没写到结论就被截断，审核一律按拒绝或不可用处理
const ShortReplyTokens = 8000

// templateNoThinking 自部署 vLLM 的模型名常是路径（如 /model），按名字认不出是哪家：
// 开了 AI_TEMPLATE_NO_THINKING 后，认不出的模型关思考时同时发 DeepSeek 与 GLM/Qwen 的模板参数，模板只认自己那个
var templateNoThinking = os.Getenv("AI_TEMPLATE_NO_THINKING") == "true"

// LLM OpenAI 兼容 chat completions 客户端。BaseURL 默认本地 Ollama——安全数据不出内网。
type LLM struct {
	BaseURL string
	Model   string
	APIKey  string
	// NoThinking 关闭 GLM / DeepSeek 的思考，避免后台短输出预算被思考耗尽。
	// 按模型使用各自的参数，未知模型不发送扩展字段。
	NoThinking bool
	// MaxTokens 输出上限，0 表示不设
	MaxTokens int
	// MaxOutputTokens 动态默认最大输出上限（控制台可改）；MaxTokens 不超过此上限，MaxTokens==0 时仍不设上限
	MaxOutputTokens func() int
	// RequestTimeout 动态单次请求超时（控制台可改）；非空且 >0 时优先于 http.Client.Timeout
	RequestTimeout func() time.Duration
	// MaxRetries 动态瞬时故障重试次数（控制台可改，0 表示不重试，上限 9）
	MaxRetries func() int
	// Endpoint 每次调用时取地址、模型与密钥（控制台可改）；为空用上面的固定值
	Endpoint func() (baseURL, model, apiKey string)
	// Headers 自定义请求头（控制台可改），随主端点发送；为空不附加
	Headers func() []modelroute.Header
	// OnUsage 调用成功后报告用量，供用量概览；为空不记
	OnUsage func(model string, input, output int)
	// FallbackModels 逗号分隔的有序备用模型；只对纯文本请求生效。
	FallbackModels    func() string
	FallbackEndpoints func() []modelroute.Endpoint
	http              *http.Client
	sessionID         string
}

func NewLLM(baseURL, model, apiKey string, timeout time.Duration) *LLM {
	return &LLM{
		BaseURL:   baseURL,
		Model:     model,
		APIKey:    apiKey,
		http:      &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		sessionID: uuid.NewString(),
	}
}

func (l *LLM) endpoint() (string, string, string) {
	if l.Endpoint != nil {
		return l.Endpoint()
	}
	return l.BaseURL, l.Model, l.APIKey
}

func (l *LLM) Enabled() bool {
	_, model, _ := l.endpoint()
	return model != ""
}

// Timeout 返回配置的推理请求超时时长（默认 120 秒）。
func (l *LLM) Timeout() time.Duration {
	if l != nil && l.RequestTimeout != nil {
		if d := l.RequestTimeout(); d > 0 {
			return d
		}
	}
	if l != nil && l.http != nil && l.http.Timeout > 0 {
		return l.http.Timeout
	}
	return 120 * time.Second
}

func (l *LLM) effectiveMaxTokens() int {
	if l == nil {
		return 0
	}
	limit := 0
	if l.MaxOutputTokens != nil {
		limit = l.MaxOutputTokens()
	}
	if l.MaxTokens <= 0 {
		// 调用方没设上限就不发 max_tokens：自部署推理服务在"输入 + max_tokens"超过模型上限时直接 400
		return 0
	}
	if limit > 0 {
		return min(l.MaxTokens, limit)
	}
	return l.MaxTokens
}

func (l *LLM) effectiveRetries() int {
	if l == nil || l.MaxRetries == nil {
		return 0
	}
	return min(max(l.MaxRetries(), 0), 9)
}

func retryableChatErr(err error) bool {
	if err == nil {
		return false
	}
	if _, ok := errors.AsType[*LLMTransportError](err); ok {
		return true
	}
	if status, ok := errors.AsType[*LLMHTTPError](err); ok {
		switch status.StatusCode {
		case http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return true
		}
	}
	return false
}

// Message OpenAI chat 消息。工具调用往返都用它承载。
type Message struct {
	FinishReason string        `json:"-"`
	Parts        []ContentPart `json:"-"`
	Role         string        `json:"role"`
	Content      string        `json:"content"`
	ToolCalls    []ToolCall    `json:"tool_calls,omitempty"`
	ToolCallID   string        `json:"tool_call_id,omitempty"`
}

// 多模态消息仅在 Parts 非空时使用内容数组；现有文本聊天协议保持不变。
type ContentPart struct {
	Type     string    `json:"type"`
	Text     string    `json:"text,omitempty"`
	ImageURL *ImageURL `json:"image_url,omitempty"`
}
type ImageURL struct {
	URL    string `json:"url"`
	Detail string `json:"detail,omitempty"`
}

func (m Message) MarshalJSON() ([]byte, error) {
	type plain Message
	if m.Parts == nil {
		return json.Marshal(plain(m))
	}
	return json.Marshal(struct {
		plain
		Content []ContentPart `json:"content"`
	}{plain(m), m.Parts})
}

type ToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

// Tool OpenAI function 工具定义。
type Tool struct {
	Type     string `json:"type"`
	Function struct {
		Name        string          `json:"name"`
		Description string          `json:"description"`
		Parameters  json.RawMessage `json:"parameters"`
	} `json:"function"`
}

func makeTool(name, description string, parameters string) Tool {
	var t Tool
	t.Type = "function"
	t.Function.Name = name
	t.Function.Description = description
	t.Function.Parameters = json.RawMessage(parameters)
	return t
}

// Chat 一轮对话。带 tools 时模型可能返回 tool_calls 而非最终答案，由调用方循环。
// 不设 response_format：与 tool calling 混用在部分推理服务上不兼容，
// 最终答案的 JSON 提取交给 parseVerdict 的容错逻辑。
func (l *LLM) Chat(ctx context.Context, msgs []Message, tools []Tool) (Message, error) {
	baseURL, model, apiKey := l.endpoint()
	ep := modelroute.Endpoint{BaseURL: baseURL, Model: model, APIKey: apiKey}
	if l.Headers != nil {
		ep.Headers = l.Headers()
	}
	return l.chatFallback(ctx, ep, msgs, tools)
}

func (l *LLM) chatOnce(ctx context.Context, ep modelroute.Endpoint, msgs []Message, tools []Tool) (Message, error) {
	retries := l.effectiveRetries()
	var lastErr error
	for attempt := range retries + 1 {
		if attempt > 0 {
			delay := min(500*time.Millisecond<<min(attempt-1, 4), 5*time.Second)
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return Message{}, ctx.Err()
			case <-timer.C:
			}
		}
		msg, err := l.chatAttempt(ctx, ep, msgs, tools)
		if err == nil {
			return msg, nil
		}
		lastErr = err
		if ctx.Err() != nil || !retryableChatErr(err) {
			return Message{}, err
		}
	}
	return Message{}, lastErr
}

func (l *LLM) chatAttempt(ctx context.Context, ep modelroute.Endpoint, msgs []Message, tools []Tool) (Message, error) {
	baseURL, model, apiKey := ep.BaseURL, ep.Model, ep.APIKey
	payload := map[string]any{
		"model":       model,
		"messages":    msgs,
		"temperature": 0.1,
	}
	if len(tools) > 0 {
		payload["tools"] = tools
	}
	if l.NoThinking && glmModel.MatchString(model) {
		payload["chat_template_kwargs"] = map[string]bool{"enable_thinking": false}
	}
	if l.NoThinking && deepseekThinkingModel.MatchString(model) {
		payload["thinking"] = map[string]string{"type": "disabled"}
	}
	if l.NoThinking && templateNoThinking && !glmModel.MatchString(model) && !deepseekThinkingModel.MatchString(model) {
		payload["chat_template_kwargs"] = map[string]bool{"thinking": false, "enable_thinking": false}
	}
	if maxTok := l.effectiveMaxTokens(); maxTok > 0 {
		payload["max_tokens"] = maxTok
	}
	reqCtx := ctx
	var dynTimeout time.Duration
	if l.RequestTimeout != nil {
		if d := l.RequestTimeout(); d > 0 {
			dynTimeout = d
			var cancel context.CancelFunc
			reqCtx, cancel = context.WithTimeout(ctx, d)
			defer cancel()
		}
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost,
		baseURL+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return Message{}, err
	}
	for _, h := range ep.Headers {
		req.Header.Set(h.Name, h.Value)
	}
	req.Header.Set("Content-Type", "application/json")
	// Go 订阅按会话归属请求；仅对该供应商域名发送专用标识，不从模型输入接受 headers。
	if strings.EqualFold(req.URL.Hostname(), "opencode.ai") {
		session := l.sessionID
		if session == "" {
			session = uuid.NewString()
		}
		req.Header.Set("x-opencode-session", session)
		req.Header.Set("x-opencode-client", "pi")
	}
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}

	resp, err := l.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return Message{}, ctx.Err()
		}
		if dynTimeout > 0 && errors.Is(reqCtx.Err(), context.DeadlineExceeded) {
			return Message{}, &LLMTransportError{Timeout: dynTimeout}
		}
		return Message{}, l.transportError(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Message{}, &LLMHTTPError{StatusCode: resp.StatusCode}
	}

	var out struct {
		Choices []struct {
			Message      Message `json:"message"`
			FinishReason string  `json:"finish_reason"`
		} `json:"choices"`
		Usage struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		if ctx.Err() == nil && dynTimeout > 0 && errors.Is(reqCtx.Err(), context.DeadlineExceeded) {
			return Message{}, &LLMTransportError{Timeout: dynTimeout}
		}
		// 客户端超时同样会在读响应正文时触发
		if ctx.Err() == nil && isTimeout(err) {
			return Message{}, l.transportError(err)
		}
		return Message{}, err
	}
	if l.OnUsage != nil {
		l.OnUsage(model, out.Usage.PromptTokens, out.Usage.CompletionTokens)
	}
	if len(out.Choices) == 0 {
		return Message{}, fmt.Errorf("LLM 返回空 choices")
	}
	out.Choices[0].Message.FinishReason = out.Choices[0].FinishReason
	return out.Choices[0].Message, nil
}

// Truncated 回复到输出上限、没写完时返回错误。短输出的调用方要先查它再解析：截断的回复不能当结论，
// 也不该报成格式错误，让人找不到真正的原因
func (m Message) Truncated() error {
	if m.FinishReason != "length" {
		return nil
	}
	return errors.New("模型回复超过输出上限被截断，常见原因是思考占满了输出，请检查模型的思考设置（路径型模型名见 AI_TEMPLATE_NO_THINKING）")
}

// LLMHTTPError 保留状态码供诊断，不携带响应正文与请求凭据。
type LLMHTTPError struct{ StatusCode int }

func (e *LLMHTTPError) Error() string {
	return fmt.Sprintf("LLM 返回 %d %s", e.StatusCode, http.StatusText(e.StatusCode))
}
