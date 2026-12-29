// Package airuntime 是 OpenXDR 基于 Solaris Agent Go SDK 的统一进程内 AI 运行时底座。
// 它把控制台与环境变量中的 aiconf 模型配置映射为 Solaris Provider 目录与内存凭据解析器，
// 提供单机优先的 SessionAccessor 抽象、宿主层错误观测冷却与模型回退、五维 Token 用量采集，
// 以及面向独立审计员与结构化任务的一次性严格契约执行入口。
package airuntime

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	solarisagent "github.com/LordCasser/solaris-agent/go/v2"
	"openxdr/server/internal/modelroute"
)

const (
	// ProtocolChatCompletions OpenAI 兼容 Chat Completions 协议（默认）。
	ProtocolChatCompletions = "chat-completions"
	// ProtocolOpenAIResponses OpenAI 无状态 Responses 协议（store=false）。
	ProtocolOpenAIResponses = "openai-responses"
	// ProtocolAnthropicMessages Anthropic Messages 协议（含四断点缓存）。
	ProtocolAnthropicMessages = "anthropic-messages"

	// PrimaryProviderID 主推理服务在 Solaris 目录中的服务商标识。
	PrimaryProviderID = "primary"
	// BackupProviderPrefix 控制台备用推理服务在 Solaris 目录中的服务商标识前缀。
	BackupProviderPrefix = "backup-"

	// CredentialRefPrimary 主推理服务的凭据引用标识（明文密钥不落盘、不进目录）。
	CredentialRefPrimary = "aiconf:primary"
	// CredentialRefBackupPrefix 备用推理服务的凭据引用前缀。
	CredentialRefBackupPrefix = "aiconf:provider:"

	// keylessPlaceholder 仅当管理员显式配置无密钥本地推理服务（如 Ollama/vLLM）时返回，
	// 满足 Solaris ResolveCredential 对非空凭据的 Fail-Closed 校验；未知或已停用引用仍拒绝。
	keylessPlaceholder = "openxdr-no-key"

	// DefaultContextTokens 模型目录默认上下文窗口（供 Solaris 预算估算与工具输出自适应裁切）。
	DefaultContextTokens uint64 = 128_000
	// DefaultMaxOutputTokens 模型目录默认单次最大输出上限，与控制台/环境变量默认最大输出对齐。
	DefaultMaxOutputTokens uint64 = 32_768
	// DefaultRequestTimeoutSeconds 默认单次模型请求超时（秒）。
	DefaultRequestTimeoutSeconds = 300
	// DefaultMaxRetries 默认瞬时故障步内重试次数（不含首次请求；对应 Solaris MaxAttempts = DefaultMaxRetries + 1）。
	DefaultMaxRetries = 2
)

// ErrNotConfigured 当前既未配置主服务也没有可用的备用推理服务。
var ErrNotConfigured = errors.New("未配置可用的 AI 模型服务")

// NormalizeProtocol 归一化协议名称，空值回退为 chat-completions。
func NormalizeProtocol(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ProtocolChatCompletions
	}
	return v
}

// ProviderConfig 单套备用推理服务的运行参数（纯值对象，不依赖业务存储包）。
type ProviderConfig struct {
	ID             string
	Name           string
	BaseURL        string
	Protocol       string
	APIKey         string
	Headers        []modelroute.Header
	Model          string
	PiModel        string
	FallbackModels string
	Enabled        bool
}

// Config 运行时所需的模型路由与凭据快照（由宿主从 aiconf.Config 投影传入）。
type Config struct {
	BaseURL               string
	Protocol              string
	APIKey                string
	Headers               []modelroute.Header
	Model                 string
	PiModel               string
	FallbackModels        string
	ReasoningEffort       string
	ContextWindow         uint64
	MaxOutputTokens       uint64
	RequestTimeoutSeconds int
	// MaxRetries 瞬时故障步内重试次数；nil 使用默认策略，0 表示不重试。
	MaxRetries *int
	Providers  []ProviderConfig
}

// ExtraModel 运行时按需补充进目录的额外模型（如 AI_VISION_MODEL 或历史会话绑定模型）。
type ExtraModel struct {
	ProviderID      string
	ModelID         string
	ContextTokens   uint64
	MaxOutputTokens uint64
}

// Catalog 由当前 aiconf.Config 推导出的不可变 Solaris 服务商目录与内存凭据映射。
type Catalog struct {
	Providers             []map[string]any
	AllModels             []string
	DefaultModel          string
	DefaultPiModel        string
	ReasoningEffort       string
	ContextWindow         uint64
	MaxOutputTokens       uint64
	RequestTimeoutSeconds int
	MaxRetries            *int
	// creds 仅存内存，由 ResolveCredential 实时读取，不参与 Fingerprint 与日志输出。
	creds map[string]credEntry
	// modelOwners 记录每个原始模型名对应的目录键（按优先级排列），便于将 session.Model 路由到所属服务商。
	modelOwners map[string][]string
	// modelMaxOutput 记录每个完整目录键的最大输出上限，用于在发起会话前夹紧请求值，避免触发 Solaris invalid-sampling。
	modelMaxOutput map[string]uint64
	// emptyHeaders 记录值为空的请求头（providerId -> 名称 -> ""）。Solaris SDK 不接受空值请求头，
	// 目录先不把空值请求头写进 Provider，运行时协议包装在请求发出前补回，保持发送空头的语义。
	emptyHeaders map[string]map[string]string
	// failoverModels / piFailoverModels 分别记录非 Pi（研判/审计）与 Pi（助手/定时任务）用途的有序故障切换候选列表。
	failoverModels   []string
	piFailoverModels []string
	fingerprint      string
}

type credEntry struct {
	apiKey string
}

// Empty 报告当前是否没有任何可用模型。
func (c Catalog) Empty() bool {
	return len(c.Providers) == 0 || len(c.AllModels) == 0
}

// Fingerprint 返回不含密钥的目录结构摘要，用于判断何时调用 UpdateSurface 热更新。
func (c Catalog) Fingerprint() string {
	return c.fingerprint
}

// HasModel 报告完整 Solaris 目录键（<providerId>/<modelId>）是否存在于当前目录。
func (c Catalog) HasModel(catalogKey string) bool {
	return slices.Contains(c.AllModels, catalogKey)
}

// EffectiveContextWindow 返回生效的默认上下文窗口（token）。
func (c Catalog) EffectiveContextWindow() uint64 {
	return cmp.Or(c.ContextWindow, DefaultContextTokens)
}

// EffectiveMaxOutputTokens 返回生效的默认最大输出（token）。
func (c Catalog) EffectiveMaxOutputTokens() uint64 {
	return cmp.Or(c.MaxOutputTokens, DefaultMaxOutputTokens)
}

// EffectiveRequestTimeout 返回生效的默认单次请求超时时长。
func (c Catalog) EffectiveRequestTimeout() time.Duration {
	secs := c.RequestTimeoutSeconds
	if secs <= 0 {
		secs = DefaultRequestTimeoutSeconds
	}
	return time.Duration(secs) * time.Second
}

// EffectiveMaxRetries 返回生效的步内瞬时故障重试次数（0 表示不重试）。
func (c Catalog) EffectiveMaxRetries() int {
	if c.MaxRetries == nil {
		return DefaultMaxRetries
	}
	return min(max(*c.MaxRetries, 0), int(solarisagent.MaxModelRetryMaxAttempts)-1)
}

// ClampMaxOutputTokens 按目标模型目录上限夹紧单次请求的最大输出 token；requested==0 时返回目录默认值。
func (c Catalog) ClampMaxOutputTokens(modelKey string, requested uint64) uint64 {
	limit := c.EffectiveMaxOutputTokens()
	if m, ok := c.modelMaxOutput[modelKey]; ok && m > 0 {
		limit = m
	}
	if requested == 0 {
		return limit
	}
	return max(uint64(1), min(requested, limit))
}

// ResolveCredential 按 credentialRef 从内存目录解析密钥；未知引用返回错误（Fail-Closed）。
func (c Catalog) ResolveCredential(ref string) (string, error) {
	entry, ok := c.creds[ref]
	if !ok {
		return "", solarisagent.NewServiceError("invalid-credential", 503, "未知的 AI 服务商凭据引用", map[string]any{
			"credentialRef": ref,
		})
	}
	if entry.apiKey == "" {
		return keylessPlaceholder, nil
	}
	return entry.apiKey, nil
}

// CatalogKey 组合 Solaris 目录模型键 <providerId>/<modelId>。
func CatalogKey(providerID, modelID string) string {
	return providerID + "/" + modelID
}

// DisplayModel 剥离 OpenXDR 内部服务商前缀，还原面向日志、DB 与界面的模型展示名。
func DisplayModel(catalogKey string) string {
	providerID, modelID, ok := solarisagent.SplitModel(catalogKey)
	if !ok {
		return catalogKey
	}
	if providerID == PrimaryProviderID || strings.HasPrefix(providerID, BackupProviderPrefix) {
		return modelID
	}
	return catalogKey
}

// CandidateOptions 指定某一用途的候选模型解析选项。
type CandidateOptions struct {
	// Pi 为 true 时按 AI 助手 / 定时任务用途（PiModel）解析主备模型；否则按研判 / 审计用途（Model）。
	Pi bool
	// PreferredModel 优先尝试的模型（可为完整目录键或原始模型名，如 session.Model / AI_VISION_MODEL）。
	PreferredModel string
	// DisableFallbacks 为 true 时只返回首选模型，不追加备用模型。
	DisableFallbacks bool
}

// BuildCatalog 将 Config 与可选额外模型构建为 Solaris Provider 目录。
// 始终保证主服务与每套备用服务拥有独立 providerId 与独立 credentialRef，绝不跨服务复用密钥。
func BuildCatalog(cfg Config, extra []ExtraModel, outputLimitField string) Catalog {
	defaultCtx := cmp.Or(cfg.ContextWindow, DefaultContextTokens)
	defaultMaxOut := cmp.Or(cfg.MaxOutputTokens, DefaultMaxOutputTokens)
	reqTimeoutSecs := cfg.RequestTimeoutSeconds
	if reqTimeoutSecs <= 0 {
		reqTimeoutSecs = DefaultRequestTimeoutSeconds
	}
	var maxRetries *int
	if cfg.MaxRetries != nil {
		maxRetries = new(min(max(*cfg.MaxRetries, 0), int(solarisagent.MaxModelRetryMaxAttempts)-1))
	}
	cat := Catalog{
		ReasoningEffort:       strings.TrimSpace(cfg.ReasoningEffort),
		ContextWindow:         defaultCtx,
		MaxOutputTokens:       defaultMaxOut,
		RequestTimeoutSeconds: reqTimeoutSecs,
		MaxRetries:            maxRetries,
		creds:                 make(map[string]credEntry),
		modelOwners:           make(map[string][]string),
		modelMaxOutput:        make(map[string]uint64),
		emptyHeaders:          make(map[string]map[string]string),
	}

	type providerDraft struct {
		id         string
		protocol   string
		baseURL    string
		apiKey     string
		headers    []modelroute.Header
		credRef    string
		modelSpecs map[string]ExtraModel
		modelOrder []string
	}

	var drafts []*providerDraft
	byID := make(map[string]*providerDraft)

	addModel := func(d *providerDraft, raw string, ctxTokens, maxOut uint64) {
		m := strings.TrimSpace(raw)
		if m == "" {
			return
		}
		if cur, exists := d.modelSpecs[m]; exists {
			if ctxTokens > cur.ContextTokens {
				cur.ContextTokens = ctxTokens
			}
			if maxOut > cur.MaxOutputTokens {
				cur.MaxOutputTokens = maxOut
			}
			d.modelSpecs[m] = cur
			return
		}
		d.modelSpecs[m] = ExtraModel{
			ProviderID:      d.id,
			ModelID:         m,
			ContextTokens:   cmp.Or(ctxTokens, defaultCtx),
			MaxOutputTokens: cmp.Or(maxOut, defaultMaxOut),
		}
		d.modelOrder = append(d.modelOrder, m)
	}

	// 1. 主推理服务
	if baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/"); baseURL != "" {
		d := &providerDraft{
			id:         PrimaryProviderID,
			protocol:   NormalizeProtocol(cfg.Protocol),
			baseURL:    baseURL,
			apiKey:     cfg.APIKey,
			headers:    cfg.Headers,
			credRef:    CredentialRefPrimary,
			modelSpecs: make(map[string]ExtraModel),
		}
		addModel(d, cfg.Model, 0, 0)
		addModel(d, cfg.PiModel, 0, 0)
		for m := range strings.SplitSeq(cfg.FallbackModels, ",") {
			addModel(d, m, 0, 0)
		}
		drafts = append(drafts, d)
		byID[d.id] = d
	}

	// 2. 最多 4 套已启用的备用推理服务
	for _, p := range cfg.Providers {
		baseURL := strings.TrimRight(strings.TrimSpace(p.BaseURL), "/")
		if !p.Enabled || p.ID == "" || baseURL == "" {
			continue
		}
		pid := BackupProviderPrefix + p.ID
		d := &providerDraft{
			id:         pid,
			protocol:   NormalizeProtocol(p.Protocol),
			baseURL:    baseURL,
			apiKey:     p.APIKey,
			headers:    p.Headers,
			credRef:    CredentialRefBackupPrefix + p.ID,
			modelSpecs: make(map[string]ExtraModel),
		}
		addModel(d, p.Model, 0, 0)
		addModel(d, p.PiModel, 0, 0)
		for m := range strings.SplitSeq(p.FallbackModels, ",") {
			addModel(d, m, 0, 0)
		}
		drafts = append(drafts, d)
		byID[d.id] = d
	}

	// 3. 挂载调用方补充的模型（例如视觉模型或历史会话模型）
	for _, ex := range extra {
		modelID := strings.TrimSpace(ex.ModelID)
		if modelID == "" {
			continue
		}
		targetPID := strings.TrimSpace(ex.ProviderID)
		if targetPID == "" {
			if pid, rest, ok := solarisagent.SplitModel(modelID); ok {
				if _, exists := byID[pid]; exists {
					targetPID = pid
					modelID = rest
				}
			}
		}
		if targetPID == "" {
			// 若某套备用服务已声明该模型，不强行复制到主服务，避免跨服务混用密钥。
			for _, d := range drafts {
				if _, has := d.modelSpecs[modelID]; has {
					targetPID = d.id
					break
				}
			}
		}
		if targetPID == "" {
			if _, ok := byID[PrimaryProviderID]; ok {
				targetPID = PrimaryProviderID
			} else if len(drafts) > 0 {
				targetPID = drafts[0].id
			}
		}
		if d, ok := byID[targetPID]; ok {
			addModel(d, modelID, ex.ContextTokens, ex.MaxOutputTokens)
		}
	}

	// 4. 组装 Solaris Provider 声明（跳过没有任何模型的服务商，保证 ValidateProvider 通过）
	for _, d := range drafts {
		if len(d.modelOrder) == 0 {
			continue
		}
		models := make([]map[string]any, 0, len(d.modelOrder))
		for _, mid := range d.modelOrder {
			spec := d.modelSpecs[mid]
			ctxTokens := cmp.Or(spec.ContextTokens, defaultCtx)
			maxOutTokens := cmp.Or(spec.MaxOutputTokens, defaultMaxOut)
			entry := map[string]any{
				"id":               mid,
				"contextTokens":    ctxTokens,
				"maxOutputTokens":  maxOutTokens,
				"inputModalities":  []string{"text", "image"},
				"reasoningEfforts": slices.Clone(solarisagent.ReasoningEfforts),
			}
			models = append(models, entry)
			key := CatalogKey(d.id, mid)
			cat.AllModels = append(cat.AllModels, key)
			cat.modelOwners[mid] = append(cat.modelOwners[mid], key)
			cat.modelMaxOutput[key] = maxOutTokens
		}

		scheme := "bearer"
		if d.protocol == ProtocolAnthropicMessages {
			scheme = "x-api-key"
		}
		prov := map[string]any{
			"id":      d.id,
			"type":    d.protocol,
			"baseUrl": d.baseURL,
			"auth": map[string]any{
				"scheme":        scheme,
				"credentialRef": d.credRef,
			},
			"models": models,
		}
		if len(d.headers) > 0 {
			headers := make(map[string]any, len(d.headers))
			empty := make(map[string]string)
			for _, h := range d.headers {
				if h.Name == "" {
					continue
				}
				if h.Value == "" {
					empty[h.Name] = ""
					continue
				}
				headers[h.Name] = h.Value
			}
			if len(headers) > 0 {
				prov["endpoint"] = map[string]any{"headers": headers}
			}
			if len(empty) > 0 {
				cat.emptyHeaders[d.id] = empty
			}
		}
		if outputLimitField != "" && d.protocol == ProtocolChatCompletions {
			prov["outputLimitField"] = outputLimitField
		}
		cat.Providers = append(cat.Providers, prov)
		cat.creds[d.credRef] = credEntry{apiKey: d.apiKey}
	}

	// 5. 推导默认模型与按用途隔离的故障切换候选列表（优先主服务对应用途模型，其次备用服务，最后兜底目录首个模型）
	cat.failoverModels = cat.ResolveCandidates(cfg, CandidateOptions{Pi: false})
	if len(cat.failoverModels) > 0 {
		cat.DefaultModel = cat.failoverModels[0]
	} else if len(cat.AllModels) > 0 {
		cat.DefaultModel = cat.AllModels[0]
	}
	cat.piFailoverModels = cat.ResolveCandidates(cfg, CandidateOptions{Pi: true})
	if len(cat.piFailoverModels) > 0 {
		cat.DefaultPiModel = cat.piFailoverModels[0]
	} else {
		cat.DefaultPiModel = cat.DefaultModel
	}

	// 6. 计算不含密钥的目录与运行限制指纹（含超时与重试次数，确保控制台修改后立即触发 UpdateSurface）
	cat.fingerprint = computeCatalogFingerprint(cat)

	return cat
}

func computeCatalogFingerprint(cat Catalog) string {
	fpPayload := struct {
		Providers             []map[string]any             `json:"providers"`
		EmptyHeaders          map[string]map[string]string `json:"emptyHeaders,omitempty"`
		ContextWindow         uint64                       `json:"contextWindow"`
		MaxOutputTokens       uint64                       `json:"maxOutputTokens"`
		RequestTimeoutSeconds int                          `json:"requestTimeoutSeconds"`
		MaxRetries            int                          `json:"maxRetries"`
	}{
		Providers:             cat.Providers,
		EmptyHeaders:          cat.emptyHeaders,
		ContextWindow:         cat.ContextWindow,
		MaxOutputTokens:       cat.MaxOutputTokens,
		RequestTimeoutSeconds: cat.RequestTimeoutSeconds,
		MaxRetries:            cat.EffectiveMaxRetries(),
	}
	raw, _ := json.Marshal(fpPayload)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// withRotatedCreds 返回结构不变、密钥取自 fresh 的目录副本：热更新失败回滚结构时，
// 对 id、baseUrl、type 与 credentialRef 都没变的服务商沿用新密钥，不把已轮换的密钥退回旧值。
func (c Catalog) withRotatedCreds(fresh Catalog) Catalog {
	freshByID := make(map[string]map[string]any, len(fresh.Providers))
	for _, p := range fresh.Providers {
		if id, _ := p["id"].(string); id != "" {
			freshByID[id] = p
		}
	}
	out := c
	out.creds = maps.Clone(c.creds)
	for _, p := range c.Providers {
		id, _ := p["id"].(string)
		fp, ok := freshByID[id]
		if !ok || p["baseUrl"] != fp["baseUrl"] || p["type"] != fp["type"] {
			continue
		}
		ref := providerCredRef(p)
		if ref == "" || ref != providerCredRef(fp) {
			continue
		}
		if ce, ok := fresh.creds[ref]; ok {
			out.creds[ref] = ce
		}
	}
	return out
}

func providerCredRef(p map[string]any) string {
	auth, _ := p["auth"].(map[string]any)
	ref, _ := auth["credentialRef"].(string)
	return ref
}

func cloneProviderMap(p map[string]any) map[string]any {
	out := make(map[string]any, len(p))
	for k, v := range p {
		switch tv := v.(type) {
		case map[string]any:
			out[k] = maps.Clone(tv)
		case []map[string]any:
			cp := make([]map[string]any, len(tv))
			for i, item := range tv {
				cp[i] = maps.Clone(item)
			}
			out[k] = cp
		default:
			out[k] = v
		}
	}
	return out
}

// mergeRetiredActiveModels 实现两阶段 Provider/Model 热更新的第一阶段（Union）：
// 若新目录移除了某些服务商或模型，但仍有活跃会话正在使用它们，则将旧目录中仍在途的服务商/模型与凭据
// 临时并入输出目录（不改变 DefaultModel / DefaultPiModel，新会话仍切向新配置），避免在途会话因
// provider-not-found 或 invalid-credential 崩溃；待活跃会话释放后由第二阶段（Prune）彻底清理。
// 若同 providerId 已被改指新端点或新协议，严禁将旧模型拼入新端点混用新凭据。
func (c Catalog) mergeRetiredActiveModels(prev Catalog, activeModels map[string]struct{}) (Catalog, []string) {
	if len(activeModels) == 0 || prev.Empty() {
		return c, nil
	}
	missingByProvider := make(map[string]map[string]struct{})
	for mk := range activeModels {
		if c.HasModel(mk) {
			continue
		}
		pid, mid, ok := solarisagent.SplitModel(mk)
		if !ok || pid == "" || mid == "" {
			continue
		}
		if missingByProvider[pid] == nil {
			missingByProvider[pid] = make(map[string]struct{})
		}
		missingByProvider[pid][mid] = struct{}{}
	}
	if len(missingByProvider) == 0 {
		return c, nil
	}

	prevByID := make(map[string]map[string]any, len(prev.Providers))
	for _, p := range prev.Providers {
		if id, _ := p["id"].(string); id != "" {
			prevByID[id] = p
		}
	}

	merged := c
	merged.Providers = make([]map[string]any, len(c.Providers))
	curIdxByID := make(map[string]int, len(c.Providers))
	for i, p := range c.Providers {
		merged.Providers[i] = cloneProviderMap(p)
		if id, _ := p["id"].(string); id != "" {
			curIdxByID[id] = i
		}
	}
	merged.AllModels = slices.Clone(c.AllModels)
	merged.creds = maps.Clone(c.creds)
	if merged.creds == nil {
		merged.creds = make(map[string]credEntry)
	}
	merged.emptyHeaders = maps.Clone(c.emptyHeaders)
	if merged.emptyHeaders == nil {
		merged.emptyHeaders = make(map[string]map[string]string)
	}
	merged.modelOwners = make(map[string][]string, len(c.modelOwners))
	for k, v := range c.modelOwners {
		merged.modelOwners[k] = slices.Clone(v)
	}
	merged.modelMaxOutput = maps.Clone(c.modelMaxOutput)
	if merged.modelMaxOutput == nil {
		merged.modelMaxOutput = make(map[string]uint64)
	}

	var retainedKeys []string
	for _, pid := range slices.Sorted(maps.Keys(missingByProvider)) {
		prevProv, ok := prevByID[pid]
		if !ok {
			continue
		}
		prevModels, _ := prevProv["models"].([]map[string]any)
		var retainedEntries []map[string]any
		for _, entry := range prevModels {
			mid, _ := entry["id"].(string)
			if _, want := missingByProvider[pid][mid]; want {
				retainedEntries = append(retainedEntries, maps.Clone(entry))
			}
		}
		if len(retainedEntries) == 0 {
			continue
		}

		if idx, exists := curIdxByID[pid]; exists {
			// 同 providerId 若端点或协议已变更，绝不把旧模型拼入新服务商造成跨端点/密钥混用。
			curBase, _ := merged.Providers[idx]["baseUrl"].(string)
			prevBase, _ := prevProv["baseUrl"].(string)
			curType, _ := merged.Providers[idx]["type"].(string)
			prevType, _ := prevProv["type"].(string)
			if curBase != prevBase || curType != prevType {
				continue
			}
			existingModels, _ := merged.Providers[idx]["models"].([]map[string]any)
			merged.Providers[idx]["models"] = append(existingModels, retainedEntries...)
		} else {
			cloned := cloneProviderMap(prevProv)
			cloned["models"] = retainedEntries
			merged.Providers = append(merged.Providers, cloned)
			if extra := prev.emptyHeaders[pid]; len(extra) > 0 {
				if _, exists := merged.emptyHeaders[pid]; !exists {
					merged.emptyHeaders[pid] = extra
				}
			}
			if authMap, _ := cloned["auth"].(map[string]any); authMap != nil {
				if credRef, _ := authMap["credentialRef"].(string); credRef != "" {
					if ce, hasCred := prev.creds[credRef]; hasCred {
						merged.creds[credRef] = ce
					}
				}
			}
		}

		for _, entry := range retainedEntries {
			mid, _ := entry["id"].(string)
			key := CatalogKey(pid, mid)
			if !slices.Contains(merged.AllModels, key) {
				merged.AllModels = append(merged.AllModels, key)
			}
			if maxOut, hasMax := prev.modelMaxOutput[key]; hasMax {
				merged.modelMaxOutput[key] = maxOut
			}
			retainedKeys = append(retainedKeys, key)
		}
	}

	if len(retainedKeys) == 0 {
		return c, nil
	}
	merged.fingerprint = computeCatalogFingerprint(merged)
	return merged, retainedKeys
}

// ResolveCandidates 根据 Config 与用途解析有序、去重的 Solaris 目录模型键列表。
// 当 PreferredModel 命中某套备用服务商时优先使用该服务商，避免拿主服务的地址和密钥去调用备用模型。
func (c Catalog) ResolveCandidates(cfg Config, opts CandidateOptions) []string {
	var out []string
	seen := make(map[string]struct{})
	push := func(key string) {
		if key == "" {
			return
		}
		if !c.HasModel(key) {
			return
		}
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, key)
	}

	preferred := strings.TrimSpace(opts.PreferredModel)
	if preferred != "" {
		switch {
		case c.HasModel(preferred):
			push(preferred)
		case len(c.modelOwners[preferred]) > 0:
			// 若该模型同时存在主服务和备用服务，判断它是否属于主服务主/备模型；否则优先匹配其专属备用服务商。
			primaryKey := CatalogKey(PrimaryProviderID, preferred)
			if c.HasModel(primaryKey) && primaryOwnsModel(cfg, preferred) {
				push(primaryKey)
			} else {
				for _, k := range c.modelOwners[preferred] {
					push(k)
				}
			}
		}
		if opts.DisableFallbacks && len(out) > 0 {
			return out
		}
	}

	// 主服务按用途顺序：主模型 -> FallbackModels
	primaryModel := strings.TrimSpace(cfg.Model)
	if opts.Pi {
		primaryModel = strings.TrimSpace(cfg.PiModel)
	}
	if primaryModel != "" {
		push(CatalogKey(PrimaryProviderID, primaryModel))
		if !opts.DisableFallbacks {
			for m := range strings.SplitSeq(cfg.FallbackModels, ",") {
				if m = strings.TrimSpace(m); m != "" {
					push(CatalogKey(PrimaryProviderID, m))
				}
			}
		}
	} else if !opts.DisableFallbacks && preferred != "" {
		// 会话指定了首选模型但主服务当前用途未配主模型时，仍保留主服务 FallbackModels。
		for m := range strings.SplitSeq(cfg.FallbackModels, ",") {
			if m = strings.TrimSpace(m); m != "" {
				push(CatalogKey(PrimaryProviderID, m))
			}
		}
	}

	if opts.DisableFallbacks && len(out) > 0 {
		return out
	}

	// 备用服务商按管理员保存顺序排列
	for _, p := range cfg.Providers {
		if !p.Enabled || p.ID == "" {
			continue
		}
		pid := BackupProviderPrefix + p.ID
		m := strings.TrimSpace(p.Model)
		if opts.Pi {
			m = strings.TrimSpace(p.PiModel)
		}
		if m == "" {
			continue
		}
		push(CatalogKey(pid, m))
		if !opts.DisableFallbacks {
			for fm := range strings.SplitSeq(p.FallbackModels, ",") {
				if fm = strings.TrimSpace(fm); fm != "" {
					push(CatalogKey(pid, fm))
				}
			}
		}
	}

	return out
}

func primaryOwnsModel(cfg Config, model string) bool {
	if strings.TrimSpace(cfg.Model) == model || strings.TrimSpace(cfg.PiModel) == model {
		return true
	}
	for fm := range strings.SplitSeq(cfg.FallbackModels, ",") {
		if strings.TrimSpace(fm) == model {
			return true
		}
	}
	return false
}
