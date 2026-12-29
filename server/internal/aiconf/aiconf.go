// Package aiconf 控制台可改的 AI 与外部情报查询配置。
// 与通知配置同一套做法：控制台保存过的项为准，没保存过的用环境变量；各节点读库并短暂缓存，改完十几秒内全集群生效。
// 密钥用主机凭据同一把 HOST_CREDENTIAL_KEY 加密落库；没配这把钥匙就不接受在控制台保存密钥，绝不明文入库。
package aiconf

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"openxdr/server/ent"
	"openxdr/server/ent/setting"
	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/hostimport"
)

const (
	settingKey = "ai"
	cacheTTL   = 15 * time.Second

	DefaultContextWindow         = 128_000
	MinContextWindow             = 16_384
	MaxContextWindow             = 4_194_304
	DefaultMaxOutputTokens       = 32_768
	MinMaxOutputTokens           = 8_192
	MaxMaxOutputTokens           = 262_144
	DefaultRequestTimeoutSeconds = 300
	MinRequestTimeoutSeconds     = 10
	MaxRequestTimeoutSeconds     = 3_600
	DefaultMaxRetries            = 2
	MinMaxRetries                = 0
	MaxMaxRetries                = 9
	// 定时任务并发上限：0 不限（到期即拉起、不排队）
	DefaultTaskMaxRunning = 0
	MaxTaskMaxRunning     = 64
)

// Protocol 推理服务协议类型；空字符串按 OpenAI Chat Completions 处理。
const (
	ProtocolChatCompletions   = "chat-completions"
	ProtocolOpenAIResponses   = "openai-responses"
	ProtocolAnthropicMessages = "anthropic-messages"
)

// NormalizeProtocol 归一化协议名，空值回退为 chat-completions。
func NormalizeProtocol(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ProtocolChatCompletions
	}
	return v
}

// ValidProtocol 判断协议类型是否合法（空串表示沿用默认 chat-completions）。
func ValidProtocol(v string) bool {
	switch strings.TrimSpace(v) {
	case "", ProtocolChatCompletions, ProtocolOpenAIResponses, ProtocolAnthropicMessages:
		return true
	default:
		return false
	}
}

// ValidReasoningEffort 判断推理强度是否合法（空串表示不指定）。
func ValidReasoningEffort(v string) bool {
	switch strings.TrimSpace(v) {
	case "", "none", "minimal", "low", "medium", "high", "xhigh", "max":
		return true
	default:
		return false
	}
}

// Config 生效中的配置
type Config struct {
	Providers [4]Provider
	BaseURL   string
	Protocol  string
	APIKey    string
	// 自定义请求头；值可能与密钥一样敏感，只在内存使用、加密落库、不回显
	Headers HeaderSet
	// 事件研判与资产标注用的模型；空表示不启用
	Model string
	// AI 助手与定时任务（Pi）用的模型；空表示不启用
	PiModel string
	// 逗号分隔的备用模型，空表示关闭自动切换。
	FallbackModels string
	// 默认推理强度（可选：none/minimal/low/medium/high/xhigh/max），空表示不传
	ReasoningEffort string
	// 上下文窗口（token），<=0 表示使用默认值（128000）
	ContextWindow int
	// 默认单次最大输出（token），<=0 表示使用默认值（32768）
	MaxOutputTokens int
	// 默认单次模型请求超时（秒），<=0 表示使用默认值（300）
	RequestTimeoutSeconds int
	// 模型瞬时故障步内重试次数（0 表示不重试，上限 9）
	MaxRetries int
	// 全集群同时运行的定时任务会话上限，0 不限；小并发的自部署端点设上限，超出的排队
	TaskMaxRunning int
	// 公网目的地址反向解析
	PTR           bool
	ThreatBookKey string
	VTKey         string
	// VirusTotal 判恶意的引擎数达到这个值，就把地址加入威胁情报；0 不加
	VTAlertMin int
}

// EffectiveContextWindow 返回归一化后的上下文窗口大小（token）。
func (c Config) EffectiveContextWindow() int {
	if c.ContextWindow >= MinContextWindow && c.ContextWindow <= MaxContextWindow {
		return c.ContextWindow
	}
	return DefaultContextWindow
}

// configuredMaxOutputTokens 返回归一化后、尚未按上下文窗口夹紧的最大输出（token）。
// 历史版本留下的过小正值（如旧默认 4096）向上夹紧到 MinMaxOutputTokens，避免升级后静默跳变到 32768。
func (c Config) configuredMaxOutputTokens() int {
	if c.MaxOutputTokens <= 0 {
		return DefaultMaxOutputTokens
	}
	if c.MaxOutputTokens < MinMaxOutputTokens {
		return MinMaxOutputTokens
	}
	if c.MaxOutputTokens > MaxMaxOutputTokens {
		return MaxMaxOutputTokens
	}
	return c.MaxOutputTokens
}

// MaxOutputCap 上下文窗口能容纳的最大输出：窗口的一半。Solaris 留给输入的预算是
// 窗口 − 最大输出 − 余量，输出占满窗口时输入预算只剩 1 token，会话会卡死在压缩上。
func MaxOutputCap(contextWindow int) int { return contextWindow / 2 }

// EffectiveMaxOutputTokens 返回生效的默认最大输出上限（token），不超过上下文窗口的一半。
func (c Config) EffectiveMaxOutputTokens() int {
	return min(c.configuredMaxOutputTokens(), MaxOutputCap(c.EffectiveContextWindow()))
}

// MaxOutputClamped 报告配置的最大输出是否因上下文窗口过小被夹紧。
func (c Config) MaxOutputClamped() bool {
	return c.configuredMaxOutputTokens() > MaxOutputCap(c.EffectiveContextWindow())
}

// EffectiveRequestTimeoutSeconds 返回归一化后的默认请求超时（秒）。
func (c Config) EffectiveRequestTimeoutSeconds() int {
	if c.RequestTimeoutSeconds >= MinRequestTimeoutSeconds && c.RequestTimeoutSeconds <= MaxRequestTimeoutSeconds {
		return c.RequestTimeoutSeconds
	}
	return DefaultRequestTimeoutSeconds
}

// EffectiveRequestTimeout 返回归一化后的默认单次模型请求超时时长。
func (c Config) EffectiveRequestTimeout() time.Duration {
	return time.Duration(c.EffectiveRequestTimeoutSeconds()) * time.Second
}

// EffectiveMaxRetries 返回归一化后的瞬时故障重试次数（0–9；负数回退默认值）。
func (c Config) EffectiveMaxRetries() int {
	if c.MaxRetries < MinMaxRetries {
		return DefaultMaxRetries
	}
	if c.MaxRetries > MaxMaxRetries {
		return MaxMaxRetries
	}
	return c.MaxRetries
}

// EffectiveTaskMaxRunning 返回定时任务并发上限（0 不限；负数按不限，超过上限取上限）。
func (c Config) EffectiveTaskMaxRunning() int {
	return min(max(c.TaskMaxRunning, 0), MaxTaskMaxRunning)
}

// RuntimeConfig 将控制台/环境变量合并后的配置投影为 airuntime.Config，供 Solaris 运行时消费。
func (c Config) RuntimeConfig() airuntime.Config {
	out := airuntime.Config{
		BaseURL:               c.BaseURL,
		Protocol:              NormalizeProtocol(c.Protocol),
		APIKey:                c.APIKey,
		Headers:               c.Headers.List(),
		Model:                 c.Model,
		PiModel:               c.PiModel,
		FallbackModels:        c.FallbackModels,
		ReasoningEffort:       c.ReasoningEffort,
		ContextWindow:         uint64(c.EffectiveContextWindow()),
		MaxOutputTokens:       uint64(c.EffectiveMaxOutputTokens()),
		RequestTimeoutSeconds: c.EffectiveRequestTimeoutSeconds(),
		MaxRetries:            new(c.EffectiveMaxRetries()),
		Providers:             make([]airuntime.ProviderConfig, 0, len(c.Providers)),
	}
	for _, p := range c.Providers {
		if p.ID == "" {
			continue
		}
		out.Providers = append(out.Providers, airuntime.ProviderConfig{
			ID:             p.ID,
			Name:           p.Name,
			BaseURL:        p.BaseURL,
			Protocol:       NormalizeProtocol(p.Protocol),
			APIKey:         p.APIKey,
			Headers:        p.Headers.List(),
			Model:          p.Model,
			PiModel:        p.PiModel,
			FallbackModels: p.FallbackModels,
			Enabled:        p.Enabled,
		})
	}
	return out
}

// stored 库里存的：字段为空表示没在控制台改过，用环境变量
type stored struct {
	Providers             []providerStored `json:"providers,omitempty"`
	Headers               *[]headerStored  `json:"headers,omitempty"`
	FallbackModels        *string          `json:"fallbackModels,omitempty"`
	BaseURL               *string          `json:"baseUrl,omitempty"`
	Protocol              *string          `json:"protocol,omitempty"`
	Model                 *string          `json:"model,omitempty"`
	PiModel               *string          `json:"piModel,omitempty"`
	ReasoningEffort       *string          `json:"reasoningEffort,omitempty"`
	ContextWindow         *int             `json:"contextWindow,omitempty"`
	MaxOutputTokens       *int             `json:"maxOutputTokens,omitempty"`
	RequestTimeoutSeconds *int             `json:"requestTimeoutSeconds,omitempty"`
	MaxRetries            *int             `json:"maxRetries,omitempty"`
	TaskMaxRunning        *int             `json:"taskMaxRunning,omitempty"`
	PTR                   *bool            `json:"ptr,omitempty"`
	VTAlertMin            *int             `json:"vtAlertMin,omitempty"`
	// 密文；Sealed 为空表示在控制台清空了
	APIKey        *secret `json:"apiKey,omitempty"`
	ThreatBookKey *secret `json:"threatBookKey,omitempty"`
	VTKey         *secret `json:"vtKey,omitempty"`
}

type secret struct {
	Sealed []byte `json:"sealed,omitempty"`
	// 末四位，界面上用来认是哪把 key
	Hint string `json:"hint,omitempty"`
}

// Store 读写配置。Vault 为空时可以读写非密钥项，保存密钥会被拒绝
type Store struct {
	DB      *ent.Client
	Vault   *hostimport.Vault
	Default Config
	// OnChange 控制台保存成功后通知运行时热更新（例如刷新 Solaris surface），可选
	OnChange func(Config)

	mu     sync.Mutex
	cached Config
	at     time.Time
}

// Get 当前生效的配置。读库失败沿用上次结果，从没读成功过就用环境变量
func (s *Store) Get(ctx context.Context) Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.at.IsZero() && time.Since(s.at) < cacheTTL {
		return s.cached
	}
	raw, err := s.load(ctx)
	if err != nil {
		slog.Error("读取 AI 配置失败，沿用上次结果", "err", err)
		if s.at.IsZero() {
			return s.Default
		}
		return s.cached
	}
	s.cached, s.at = s.merge(raw), time.Now()
	return s.cached
}

func (s *Store) load(ctx context.Context) (stored, error) {
	var raw stored
	row, err := s.DB.Setting.Get(ctx, settingKey)
	if ent.IsNotFound(err) {
		return raw, nil
	}
	if err != nil {
		return raw, err
	}
	if err := json.Unmarshal(row.Value, &raw); err != nil {
		slog.Error("AI 配置损坏，按未保存处理", "err", err)
		return stored{}, nil
	}
	return raw, nil
}

func (s *Store) merge(raw stored) Config {
	c := s.Default
	c.Providers = s.providerConfig(raw.Providers)
	if raw.FallbackModels != nil {
		c.FallbackModels = *raw.FallbackModels
	}
	if raw.BaseURL != nil {
		c.BaseURL = *raw.BaseURL
	}
	if raw.Protocol != nil {
		c.Protocol = *raw.Protocol
	}
	if raw.Model != nil {
		c.Model = *raw.Model
	}
	if raw.PiModel != nil {
		c.PiModel = *raw.PiModel
	}
	if raw.ReasoningEffort != nil {
		c.ReasoningEffort = *raw.ReasoningEffort
	}
	if raw.ContextWindow != nil {
		c.ContextWindow = *raw.ContextWindow
	}
	if raw.MaxOutputTokens != nil {
		c.MaxOutputTokens = *raw.MaxOutputTokens
	}
	if raw.RequestTimeoutSeconds != nil {
		c.RequestTimeoutSeconds = *raw.RequestTimeoutSeconds
	}
	if raw.MaxRetries != nil {
		c.MaxRetries = *raw.MaxRetries
	}
	if raw.TaskMaxRunning != nil {
		c.TaskMaxRunning = *raw.TaskMaxRunning
	}
	if raw.PTR != nil {
		c.PTR = *raw.PTR
	}
	if raw.VTAlertMin != nil {
		c.VTAlertMin = *raw.VTAlertMin
	}
	if raw.Headers != nil {
		if hs, ok := s.openHeaders(*raw.Headers, mainHeaderBinding); ok {
			c.Headers = hs
		} else {
			slog.Error("控制台保存的自定义请求头无法解密或校验失败，已忽略全部请求头")
			c.Headers = HeaderSet{}
		}
	}
	c.APIKey = s.open(raw.APIKey, "apiKey", c.APIKey)
	c.ThreatBookKey = s.open(raw.ThreatBookKey, "threatBookKey", c.ThreatBookKey)
	c.VTKey = s.open(raw.VTKey, "vtKey", c.VTKey)
	return c
}

// open 解不开（钥匙换了或没配）就退回环境变量的值并记日志，不拿错的密钥去调用
func (s *Store) open(sec *secret, field, fallback string) string {
	if sec == nil {
		return fallback
	}
	if len(sec.Sealed) == 0 {
		return ""
	}
	plain, err := s.Vault.Open(sec.Sealed, "setting:ai:"+field)
	if err != nil {
		slog.Error("控制台保存的密钥无法解密，使用环境变量", "field", field)
		return fallback
	}
	return plain.Password
}

// usable 控制台存的密钥解不开时当作没存：实际生效的是环境变量，界面上的来源与末四位也得跟着它
func (s *Store) usable(sec *secret, field string) *secret {
	if sec == nil || len(sec.Sealed) == 0 {
		return sec
	}
	if _, err := s.Vault.Open(sec.Sealed, "setting:ai:"+field); err != nil {
		return nil
	}
	return sec
}

// View 给界面看的：密钥只说有没有、末四位，每项标明来自控制台还是环境变量
type View struct {
	Headers               []HeaderView      `json:"headers"`
	ThreatBookKeySet      bool              `json:"threatBookKeySet"`
	ThreatBookKeyHint     string            `json:"threatBookKeyHint,omitempty"`
	Providers             []ProviderView    `json:"providers"`
	FallbackModels        string            `json:"fallbackModels"`
	BaseURL               string            `json:"baseUrl"`
	Protocol              string            `json:"protocol"`
	Model                 string            `json:"model"`
	PiModel               string            `json:"piModel"`
	ReasoningEffort       string            `json:"reasoningEffort"`
	ContextWindow         int               `json:"contextWindow"`
	MaxOutputTokens       int               `json:"maxOutputTokens"`
	RequestTimeoutSeconds int               `json:"requestTimeoutSeconds"`
	MaxRetries            int               `json:"maxRetries"`
	TaskMaxRunning        int               `json:"taskMaxRunning"`
	PTR                   bool              `json:"ptr"`
	VTAlertMin            int               `json:"vtAlertMin"`
	APIKeySet             bool              `json:"apiKeySet"`
	APIKeyHint            string            `json:"apiKeyHint,omitempty"`
	VTKeySet              bool              `json:"vtKeySet"`
	VTKeyHint             string            `json:"vtKeyHint,omitempty"`
	Source                map[string]string `json:"source"`
	// 没配 HOST_CREDENTIAL_KEY 时不能在控制台保存密钥
	CanSaveSecrets bool `json:"canSaveSecrets"`
}

func (s *Store) View(ctx context.Context) (View, error) {
	raw, err := s.load(ctx)
	if err != nil {
		return View{}, err
	}
	c := s.merge(raw)
	apiKey, vtKey := s.usable(raw.APIKey, "apiKey"), s.usable(raw.VTKey, "vtKey")
	threatBookKey := s.usable(raw.ThreatBookKey, "threatBookKey")
	src := map[string]string{}
	mark := func(name string, set bool) {
		src[name] = map[bool]string{true: "console", false: "env"}[set]
	}
	mark("baseUrl", raw.BaseURL != nil)
	mark("protocol", raw.Protocol != nil)
	mark("model", raw.Model != nil)
	mark("piModel", raw.PiModel != nil)
	mark("fallbackModels", raw.FallbackModels != nil)
	mark("reasoningEffort", raw.ReasoningEffort != nil)
	mark("contextWindow", raw.ContextWindow != nil)
	mark("maxOutputTokens", raw.MaxOutputTokens != nil)
	mark("requestTimeoutSeconds", raw.RequestTimeoutSeconds != nil)
	mark("maxRetries", raw.MaxRetries != nil)
	mark("taskMaxRunning", raw.TaskMaxRunning != nil)
	mark("ptr", raw.PTR != nil)
	mark("vtAlertMin", raw.VTAlertMin != nil)
	mark("apiKey", apiKey != nil)
	mark("vtKey", vtKey != nil)
	mark("threatBookKey", threatBookKey != nil)
	return View{
		Headers:        headerViews(c.Headers),
		Providers:      providerViews(c),
		FallbackModels: c.FallbackModels, BaseURL: c.BaseURL, Protocol: NormalizeProtocol(c.Protocol), Model: c.Model, PiModel: c.PiModel, ReasoningEffort: c.ReasoningEffort,
		ContextWindow: c.EffectiveContextWindow(), MaxOutputTokens: c.EffectiveMaxOutputTokens(),
		RequestTimeoutSeconds: c.EffectiveRequestTimeoutSeconds(), MaxRetries: c.EffectiveMaxRetries(),
		TaskMaxRunning: c.EffectiveTaskMaxRunning(),
		PTR:            c.PTR, VTAlertMin: c.VTAlertMin,
		APIKeySet: c.APIKey != "", APIKeyHint: hintOf(apiKey, c.APIKey), VTKeySet: c.VTKey != "", VTKeyHint: hintOf(vtKey, c.VTKey),
		ThreatBookKeySet: c.ThreatBookKey != "", ThreatBookKeyHint: hintOf(threatBookKey, c.ThreatBookKey),
		Source: src, CanSaveSecrets: s.Vault != nil,
	}, nil
}

func hintOf(sec *secret, plain string) string {
	if sec != nil {
		return sec.Hint
	}
	return tail(plain)
}

func tail(s string) string {
	if len(s) < 8 {
		return ""
	}
	return s[len(s)-4:]
}

// Patch 一次修改：nil 不动；Reset 里列出的项回到环境变量。密钥传空串表示清空
type Patch struct {
	ThreatBookKey         *string          `json:"threatBookKey"`
	Headers               *[]HeaderPatch   `json:"headers"`
	Providers             *[]ProviderPatch `json:"providers"`
	FallbackModels        *string          `json:"fallbackModels"`
	BaseURL               *string          `json:"baseUrl"`
	Protocol              *string          `json:"protocol"`
	Model                 *string          `json:"model"`
	PiModel               *string          `json:"piModel"`
	ReasoningEffort       *string          `json:"reasoningEffort"`
	ContextWindow         *int             `json:"contextWindow"`
	MaxOutputTokens       *int             `json:"maxOutputTokens"`
	RequestTimeoutSeconds *int             `json:"requestTimeoutSeconds"`
	MaxRetries            *int             `json:"maxRetries"`
	TaskMaxRunning        *int             `json:"taskMaxRunning"`
	PTR                   *bool            `json:"ptr"`
	VTAlertMin            *int             `json:"vtAlertMin"`
	APIKey                *string          `json:"apiKey"`
	VTKey                 *string          `json:"vtKey"`
	Reset                 []string         `json:"reset"`
}

// ErrInvalidConfig 控制台提交的 AI 参数组合不合法（如默认最大输出大于上下文窗口）。
var ErrInvalidConfig = errors.New("AI 配置参数无效")

// ErrKeyReuse 控制台保存的密钥只属于保存时的服务地址；拒绝而不是清空，免得 AI 静默停摆
var ErrKeyReuse = errors.New("更换服务地址时须同时填写新服务的密钥；新服务不需要密钥，请先清除已保存的密钥")

var ErrNoVault = errors.New("未配置 HOST_CREDENTIAL_KEY，不能在控制台保存密钥，请改用环境变量")

// Check 校验修改，不合法直接拒绝
func (p Patch) Check() error {
	if p.Headers != nil {
		if err := checkHeaderPatches(*p.Headers); err != nil {
			return err
		}
	}
	if p.Providers != nil {
		if err := checkProviders(*p.Providers); err != nil {
			return err
		}
	}
	if p.FallbackModels != nil {
		if len(*p.FallbackModels) > 1032 {
			return errors.New("备用模型最多 8 个")
		}
		if *p.FallbackModels != "" {
			seen := map[string]bool{}
			for _, m := range strings.Split(*p.FallbackModels, ",") {
				if m == "" || len(m) > 128 || strings.ContainsAny(m, " \t\r\n") || seen[m] {
					return errors.New("备用模型名不能为空、重复或包含空白，且不超过 128 字符")
				}
				seen[m] = true
			}
			if len(seen) > 8 {
				return errors.New("备用模型最多 8 个")
			}
		}
	}
	if p.BaseURL != nil {
		if !validBaseURL(*p.BaseURL) {
			return errors.New("推理服务地址必须是无内嵌凭据、查询参数或片段的 http(s) 链接")
		}
	}
	if p.Protocol != nil && !ValidProtocol(*p.Protocol) {
		return errors.New("推理服务协议仅支持 chat-completions、openai-responses 或 anthropic-messages")
	}
	if p.ReasoningEffort != nil && !ValidReasoningEffort(*p.ReasoningEffort) {
		return errors.New("推理强度仅支持 none、minimal、low、medium、high、xhigh、max 或留空")
	}
	if p.ContextWindow != nil && (*p.ContextWindow < MinContextWindow || *p.ContextWindow > MaxContextWindow) {
		return fmt.Errorf("%w：上下文窗口须取 %d–%d", ErrInvalidConfig, MinContextWindow, MaxContextWindow)
	}
	if p.MaxOutputTokens != nil && (*p.MaxOutputTokens < MinMaxOutputTokens || *p.MaxOutputTokens > MaxMaxOutputTokens) {
		return fmt.Errorf("%w：默认最大输出须取 %d–%d", ErrInvalidConfig, MinMaxOutputTokens, MaxMaxOutputTokens)
	}
	if p.RequestTimeoutSeconds != nil && (*p.RequestTimeoutSeconds < MinRequestTimeoutSeconds || *p.RequestTimeoutSeconds > MaxRequestTimeoutSeconds) {
		return fmt.Errorf("%w：默认请求超时须取 %d–%d 秒", ErrInvalidConfig, MinRequestTimeoutSeconds, MaxRequestTimeoutSeconds)
	}
	if p.MaxRetries != nil && (*p.MaxRetries < MinMaxRetries || *p.MaxRetries > MaxMaxRetries) {
		return fmt.Errorf("%w：重试次数须取 %d–%d", ErrInvalidConfig, MinMaxRetries, MaxMaxRetries)
	}
	if p.TaskMaxRunning != nil && (*p.TaskMaxRunning < 0 || *p.TaskMaxRunning > MaxTaskMaxRunning) {
		return fmt.Errorf("%w：定时任务并发上限须取 0–%d（0 不限）", ErrInvalidConfig, MaxTaskMaxRunning)
	}
	for _, m := range []*string{p.Model, p.PiModel} {
		if m != nil && (len(*m) > 128 || strings.ContainsAny(*m, " \t\r\n")) {
			return errors.New("模型名不超过 128 个字符且不含空白")
		}
	}
	for _, k := range []*string{p.APIKey, p.VTKey, p.ThreatBookKey} {
		if k != nil && (len(*k) > 512 || strings.ContainsAny(*k, " \t\r\n")) {
			return errors.New("密钥不超过 512 个字符且不含空白")
		}
	}
	if p.VTAlertMin != nil && (*p.VTAlertMin < 0 || *p.VTAlertMin > 100) {
		return errors.New("VirusTotal 告警阈值取 0–100")
	}
	for _, r := range p.Reset {
		if !resettable[r] {
			return fmt.Errorf("不能重置 %s", r)
		}
	}
	return nil
}

var resettable = map[string]bool{
	"fallbackModels": true, "baseUrl": true, "protocol": true, "model": true, "piModel": true,
	"reasoningEffort": true, "contextWindow": true, "maxOutputTokens": true, "requestTimeoutSeconds": true, "maxRetries": true, "taskMaxRunning": true,
	"ptr": true, "vtAlertMin": true, "apiKey": true, "vtKey": true, "threatBookKey": true,
}

func (s *Store) Save(ctx context.Context, p Patch) error {
	if err := p.Check(); err != nil {
		return err
	}
	raw, err := s.load(ctx)
	if err != nil {
		return err
	}
	// 库里有请求头密文时，即便当前密钥解不开（生效配置里看不到），换地址也不能把旧密文留给新地址
	storedMainHeaders := raw.Headers != nil && len(*raw.Headers) > 0
	before := s.merge(raw)
	if p.Headers != nil {
		oldHeaders := []headerStored(nil)
		if raw.Headers != nil {
			oldHeaders = *raw.Headers
		}
		resolved, err := s.saveHeaders(oldHeaders, *p.Headers, mainHeaderBinding)
		if err != nil {
			return err
		}
		raw.Headers = &resolved
	}
	if p.Providers != nil {
		raw.Providers, err = s.saveProviders(raw.Providers, *p.Providers)
		if err != nil {
			return err
		}
	}
	if p.BaseURL != nil {
		v := strings.TrimRight(*p.BaseURL, "/")
		raw.BaseURL = &v
	}
	if p.Protocol != nil {
		v := strings.TrimSpace(*p.Protocol)
		raw.Protocol = &v
	}
	if p.FallbackModels != nil {
		raw.FallbackModels = p.FallbackModels
	}
	if p.Model != nil {
		raw.Model = p.Model
	}
	if p.PiModel != nil {
		raw.PiModel = p.PiModel
	}
	if p.ReasoningEffort != nil {
		v := strings.TrimSpace(*p.ReasoningEffort)
		raw.ReasoningEffort = &v
	}
	if p.ContextWindow != nil {
		raw.ContextWindow = p.ContextWindow
	}
	if p.MaxOutputTokens != nil {
		raw.MaxOutputTokens = p.MaxOutputTokens
	}
	if p.RequestTimeoutSeconds != nil {
		raw.RequestTimeoutSeconds = p.RequestTimeoutSeconds
	}
	if p.MaxRetries != nil {
		raw.MaxRetries = p.MaxRetries
	}
	if p.TaskMaxRunning != nil {
		raw.TaskMaxRunning = p.TaskMaxRunning
	}
	if p.PTR != nil {
		raw.PTR = p.PTR
	}
	if p.VTAlertMin != nil {
		raw.VTAlertMin = p.VTAlertMin
	}
	for _, k := range []struct {
		in    *string
		field string
		out   **secret
	}{{p.APIKey, "apiKey", &raw.APIKey}, {p.VTKey, "vtKey", &raw.VTKey}, {p.ThreatBookKey, "threatBookKey", &raw.ThreatBookKey}} {
		if k.in == nil {
			continue
		}
		if *k.in == "" {
			*k.out = &secret{}
			continue
		}
		if s.Vault == nil {
			return ErrNoVault
		}
		sealed, err := s.Vault.Seal(hostimport.Secret{Password: *k.in}, "setting:ai:"+k.field)
		if err != nil {
			return err
		}
		*k.out = &secret{Sealed: sealed, Hint: tail(*k.in)}
	}
	for _, r := range p.Reset {
		switch r {
		case "baseUrl":
			raw.BaseURL = nil
		case "protocol":
			raw.Protocol = nil
		case "model":
			raw.Model = nil
		case "piModel":
			raw.PiModel = nil
		case "fallbackModels":
			raw.FallbackModels = nil
		case "reasoningEffort":
			raw.ReasoningEffort = nil
		case "contextWindow":
			raw.ContextWindow = nil
		case "maxOutputTokens":
			raw.MaxOutputTokens = nil
		case "requestTimeoutSeconds":
			raw.RequestTimeoutSeconds = nil
		case "maxRetries":
			raw.MaxRetries = nil
		case "taskMaxRunning":
			raw.TaskMaxRunning = nil
		case "ptr":
			raw.PTR = nil
		case "vtAlertMin":
			raw.VTAlertMin = nil
		case "apiKey":
			raw.APIKey = nil
		case "threatBookKey":
			raw.ThreatBookKey = nil
		case "vtKey":
			raw.VTKey = nil
		}
	}
	after := s.merge(raw)
	checked := after
	// 若此前有效输出已因小窗口被夹紧（界面显示的是夹紧后的 EffectiveMaxOutputTokens），
	// 且本次仅改了上下文窗口而未改最大输出，当界面可见值满足新窗口上限时按可见值校验，
	// 避免前端 diff 跳过未改动字段导致「所见合法却被后端旧未夹紧值拒绝」的表单死锁。
	// 库里存过最大输出才把可见值对齐落库；没存过（沿用环境变量默认值）时不写库，运行时本就按半窗夹紧，
	// 免得把环境变量默认值固化成库内覆盖值、之后改环境变量不再生效。
	if p.ContextWindow != nil && p.MaxOutputTokens == nil && !slices.Contains(p.Reset, "maxOutputTokens") && before.MaxOutputClamped() &&
		after.configuredMaxOutputTokens() > MaxOutputCap(after.EffectiveContextWindow()) {
		if eff := before.EffectiveMaxOutputTokens(); eff >= MinMaxOutputTokens && eff <= MaxOutputCap(after.EffectiveContextWindow()) {
			if raw.MaxOutputTokens != nil {
				raw.MaxOutputTokens = new(eff)
				after = s.merge(raw)
				checked = after
			} else {
				checked.MaxOutputTokens = eff
			}
		}
	}
	if err := checkConfigRelations(checked, p); err != nil {
		return err
	}
	if err := s.checkKeyReuse(before, after, p); err != nil {
		return err
	}
	if storedMainHeaders && p.Headers == nil && strings.TrimRight(after.BaseURL, "/") != strings.TrimRight(before.BaseURL, "/") {
		return ErrHeaderReuse
	}
	if err := checkHeaderReuse(before, after, p); err != nil {
		return err
	}
	value, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	n, err := s.DB.Setting.Update().Where(setting.IDEQ(settingKey)).SetValue(value).Save(ctx)
	if err == nil && n == 0 {
		err = s.DB.Setting.Create().SetID(settingKey).SetValue(value).Exec(ctx)
	}
	if err != nil {
		return err
	}
	// 本节点立即生效；其他节点等缓存过期
	s.mu.Lock()
	s.at = time.Time{}
	s.mu.Unlock()
	if s.OnChange != nil {
		s.OnChange(after)
	}
	return nil
}

// Preview 当前生效配置叠上一份还没保存的修改，供「测试连接」用；不落库
func (s *Store) Preview(ctx context.Context, p Patch) (Config, error) {
	if err := p.Check(); err != nil {
		return Config{}, err
	}
	c := s.Get(ctx)
	before := c
	if p.Providers != nil {
		old := map[string]Provider{}
		for _, v := range c.Providers {
			old[v.ID] = v
		}
		c.Providers = [4]Provider{}
		for i, v := range *p.Providers {
			key := old[v.ID].APIKey
			if v.APIKey != nil {
				key = *v.APIKey
			}
			headers := old[v.ID].Headers
			if v.Headers != nil {
				list, err := resolveHeaderPatches(*v.Headers, old[v.ID].Headers.List())
				if err != nil {
					return Config{}, err
				}
				headers = headerSetOf(list)
			}
			c.Providers[i] = Provider{ID: v.ID, Name: v.Name, BaseURL: strings.TrimRight(v.BaseURL, "/"), Protocol: strings.TrimSpace(v.Protocol), APIKey: key, Headers: headers, Model: v.Model, PiModel: v.PiModel, FallbackModels: v.FallbackModels, Enabled: v.Enabled}
		}
	}
	for _, r := range p.Reset {
		switch r {
		case "baseUrl":
			c.BaseURL = s.Default.BaseURL
		case "protocol":
			c.Protocol = s.Default.Protocol
		case "model":
			c.Model = s.Default.Model
		case "piModel":
			c.PiModel = s.Default.PiModel
		case "fallbackModels":
			c.FallbackModels = s.Default.FallbackModels
		case "reasoningEffort":
			c.ReasoningEffort = s.Default.ReasoningEffort
		case "contextWindow":
			c.ContextWindow = s.Default.ContextWindow
		case "maxOutputTokens":
			c.MaxOutputTokens = s.Default.MaxOutputTokens
		case "requestTimeoutSeconds":
			c.RequestTimeoutSeconds = s.Default.RequestTimeoutSeconds
		case "maxRetries":
			c.MaxRetries = s.Default.MaxRetries
		case "taskMaxRunning":
			c.TaskMaxRunning = s.Default.TaskMaxRunning
		case "apiKey":
			c.APIKey = s.Default.APIKey
		case "threatBookKey":
			c.ThreatBookKey = s.Default.ThreatBookKey
		case "vtKey":
			c.VTKey = s.Default.VTKey
		}
	}
	if p.Headers != nil {
		list, err := resolveHeaderPatches(*p.Headers, c.Headers.List())
		if err != nil {
			return Config{}, err
		}
		c.Headers = headerSetOf(list)
	}
	for _, f := range []struct{ in, out *string }{{p.FallbackModels, &c.FallbackModels}, {p.BaseURL, &c.BaseURL}, {p.Protocol, &c.Protocol}, {p.Model, &c.Model}, {p.PiModel, &c.PiModel}, {p.ReasoningEffort, &c.ReasoningEffort}, {p.APIKey, &c.APIKey}, {p.VTKey, &c.VTKey}, {p.ThreatBookKey, &c.ThreatBookKey}} {
		if f.in != nil {
			*f.out = *f.in
		}
	}
	for _, f := range []struct{ in, out *int }{
		{p.ContextWindow, &c.ContextWindow},
		{p.MaxOutputTokens, &c.MaxOutputTokens},
		{p.RequestTimeoutSeconds, &c.RequestTimeoutSeconds},
		{p.MaxRetries, &c.MaxRetries},
		{p.TaskMaxRunning, &c.TaskMaxRunning},
	} {
		if f.in != nil {
			*f.out = *f.in
		}
	}
	c.BaseURL = strings.TrimRight(c.BaseURL, "/")
	if p.ContextWindow != nil && p.MaxOutputTokens == nil && !slices.Contains(p.Reset, "maxOutputTokens") && before.MaxOutputClamped() &&
		c.configuredMaxOutputTokens() > MaxOutputCap(c.EffectiveContextWindow()) {
		if eff := before.EffectiveMaxOutputTokens(); eff >= MinMaxOutputTokens && eff <= MaxOutputCap(c.EffectiveContextWindow()) {
			c.MaxOutputTokens = eff
		}
	}
	if err := checkConfigRelations(c, p); err != nil {
		return Config{}, err
	}
	if err := s.checkKeyReuse(before, c, p); err != nil {
		return Config{}, err
	}
	if err := checkHeaderReuse(before, c, p); err != nil {
		return Config{}, err
	}
	return c, nil
}

// checkConfigRelations 本次修改了上下文窗口或最大输出时，要求最大输出不超过窗口的一半；
// 没碰这两项的保存不受影响（合并出的组合越界时运行时按窗口一半夹紧），免得无关字段也存不进去。
func checkConfigRelations(c Config, p Patch) error {
	if p.ContextWindow == nil && p.MaxOutputTokens == nil {
		return nil
	}
	ctxWin := c.EffectiveContextWindow()
	if maxOut := c.configuredMaxOutputTokens(); maxOut > MaxOutputCap(ctxWin) {
		return fmt.Errorf("%w：默认最大输出（%d）不能超过上下文窗口（%d）的一半，否则留给输入的空间不够", ErrInvalidConfig, maxOut, ctxWin)
	}
	return nil
}

// checkKeyReuse 换了服务地址却没给新密钥时，不许把控制台保存的密钥带到新地址。
// 环境变量里的主服务密钥不与地址绑定：没配 HOST_CREDENTIAL_KEY 的部署靠它搭配控制台填写的地址
func (s *Store) checkKeyReuse(before, after Config, p Patch) error {
	if p.BaseURL != nil && p.APIKey == nil && after.APIKey != "" && after.APIKey != s.Default.APIKey &&
		after.BaseURL != strings.TrimRight(before.BaseURL, "/") {
		return ErrKeyReuse
	}
	if p.Providers == nil {
		return nil
	}
	for _, next := range *p.Providers {
		for _, old := range before.Providers {
			if next.ID == old.ID && next.APIKey == nil && old.APIKey != "" &&
				strings.TrimRight(next.BaseURL, "/") != strings.TrimRight(old.BaseURL, "/") {
				return ErrKeyReuse
			}
		}
	}
	return nil
}
