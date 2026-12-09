package airuntime

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	solarisagent "github.com/LordCasser/solaris-agent/go"
)

const (
	// DefaultProfileID 底座内置的通用基础 Profile，确保 AgentServer 始终有合法默认画像。
	DefaultProfileID = "xdr-default"

	solarisAgentModulePrefix = "github.com/LordCasser/solaris-agent"
)

// SolarisAgentVersion 动态从 Go 构建信息读取当前编译链接的 solaris-agent SDK 版本号（去除前导 v）。
var SolarisAgentVersion = sync.OnceValue(func() string {
	info, ok := debug.ReadBuildInfo()
	if !ok || info == nil {
		return ""
	}
	return solarisVersionFromBuildInfo(info)
})

func solarisVersionFromBuildInfo(info *debug.BuildInfo) string {
	if info == nil {
		return ""
	}
	for _, dep := range info.Deps {
		if dep == nil {
			continue
		}
		if dep.Path != solarisAgentModulePrefix && !strings.HasPrefix(dep.Path, solarisAgentModulePrefix+"/") {
			continue
		}
		ver := dep.Version
		if dep.Replace != nil && dep.Replace.Version != "" {
			ver = dep.Replace.Version
		}
		ver = strings.TrimSpace(ver)
		if ver == "" || ver == "(devel)" {
			return ""
		}
		return strings.TrimPrefix(ver, "v")
	}
	return ""
}

// Options 初始化统一 AI 运行时的参数。
type Options struct {
	// DataDir Solaris 持久化目录（对应环境变量 SOLARIS_DATA_DIR）；必须非空。
	DataDir string
	// NodeID 当前服务节点标识；为空时回退为 os.Hostname()。
	NodeID string
	// Config 返回当前生效的 AI 路由与凭据快照（生产接入 aiconf.Store.Get(ctx).RuntimeConfig()）。
	Config func(context.Context) Config
	// ExtraModels 可选的补充模型来源（例如 AI_VISION_MODEL）。
	ExtraModels func(context.Context) []ExtraModel
	// OutputLimitField 可选覆盖 chat-completions 的输出上限字段名（"max_tokens" 或 "max_completion_tokens"）。
	OutputLimitField string
	// UseEnvProxy 默认 false（ProxyNone），避免 HTTP_PROXY 劫持内网推理服务；显式开启时遵循环境变量代理。
	UseEnvProxy bool
	// Protocol 可选覆盖默认 Wire 协议实现（测试注入用）；为空时自动构造 DefaultProtocol。
	Protocol solarisagent.Protocol
	// OnUsage 全局五维用量回调（例如写入 ai_usages）。
	OnUsage UsageSink
	// Clock 可选时钟函数（冷却测试注入用）。
	Clock func() time.Time
	// ModelRetry 覆盖默认的同模型瞬时错误步内重试策略。
	ModelRetry *solarisagent.ModelRetryOptions
	// Watch 可选覆盖 Solaris AgentServer 默认 WatchStream 缓冲与 delta 合并策略；为空时采用 DefaultWatchServerOptions()。
	Watch *solarisagent.WatchServerOptions
	// RegisteredTools 预先注册进 AgentServer 的全局工具集合。
	RegisteredTools []*solarisagent.ToolDefinition
	// SkillLoader 可选绑定 Solaris SkillLoader。
	SkillLoader *solarisagent.SkillLoader
	// ResolveSpawn 可选绑定子对话生成策略钩子。
	ResolveSpawn solarisagent.ResolveSpawnFn
	// OnInteraction 可选绑定持久化人机交互事件钩子。
	OnInteraction func(solarisagent.InteractionRecord)
}

// ProfileSpec 业务模块向 Runtime 声明的画像蓝图；模型列表与默认模型由 Runtime 随 aiconf 动态装配并热更新。
type ProfileSpec struct {
	ID                 string
	Instructions       string
	InstructionPresets map[string]string
	Tools              []string
	DeferredTools      []string
	ToolPool           *solarisagent.ToolPoolConfig
	Completion         solarisagent.CompletionPolicy
	Retention          solarisagent.RetentionPolicy
	Delegation         *solarisagent.DelegationOptions
	ToolScheduling     *solarisagent.ToolSchedulingOptions
	Background         *solarisagent.BackgroundOptions
	HumanInteraction   *solarisagent.HumanInteractionOptions
	Knowledge          *solarisagent.KnowledgeOptions
	Context            *solarisagent.ContextOptions
	TaskBoard          *solarisagent.TaskBoardConfig
	Limits             solarisagent.ProfileLimits
	// UsePiModels 为 true 时默认模型优先取 PiModel（助手/定时任务）；否则取 Model（研判/审计）。
	UsePiModels bool
	// MaxOutputTokens 画像默认输出上限（可选）。
	MaxOutputTokens *uint64
	// UseSessionValidator 为 true 时将 Completion.OutputValidate 绑定到 Runtime 按 sessionID 派发的校验器。
	UseSessionValidator bool
	// EnableKnowledge 为 true 时自动装配 L1' 组织防御策略（StaticText）与按需发现 L2/L3 Skill（SkillDisclosureAuto）。
	EnableKnowledge bool
}

// Runtime 管理 OpenXDR 进程内唯一的 Solaris AgentServer、动态配置热更新、冷却表与会话访问器。
type Runtime struct {
	opts      Options
	proto     solarisagent.Protocol
	accessor  *LocalSessionAccessor
	cooldown  *CooldownTracker
	telemetry *TelemetryHub

	// credMu 保护最新内存目录，供 ResolveCredential 在任何锁外并发安全读取。
	credMu  sync.RWMutex
	catalog Catalog

	// valMu 保护按 sessionID 隔离的一次性 OutputValidateFn 与 ResolveSpawnFn 派发表。
	valMu          sync.RWMutex
	validators     map[string]solarisagent.OutputValidateFn
	spawnResolvers map[string]solarisagent.ResolveSpawnFn

	// mu 串行化 AgentServer 懒初始化、Profile/Tool 注册与 UpdateSurface 热更新。
	mu             sync.Mutex
	server         *solarisagent.AgentServer
	closed         bool
	surfaceFP      string
	profileVersion uint64
	appliedProfVer uint64
	toolVersion    uint64
	appliedToolVer uint64
	profiles       map[string]ProfileSpec
	profileOrder   []string
	tools          map[string]*solarisagent.ToolDefinition
	toolOrder      []string
	extraModels    []ExtraModel
	extraSet       map[string]struct{}
	defenseScope   string
}

// New 创建 OpenXDR 统一 AI 运行时（不立即接触磁盘；首次请求或显式 SyncConfig 时启动 AgentServer）。
func New(opts Options) (*Runtime, error) {
	if opts.DataDir == "" {
		return nil, errors.New("airuntime: 必须指定 DataDir（SOLARIS_DATA_DIR）")
	}
	if opts.Config == nil {
		return nil, errors.New("airuntime: 必须提供 Config 读取函数")
	}
	nodeID := opts.NodeID
	if nodeID == "" {
		nodeID, _ = os.Hostname()
	}

	proto := opts.Protocol
	if proto == nil {
		if opts.UseEnvProxy {
			dp, err := solarisagent.NewDefaultProtocolWithProxy(solarisagent.ProxyConfig{Mode: solarisagent.ProxyEnv})
			if err != nil {
				return nil, fmt.Errorf("airuntime: 初始化代理协议失败: %w", err)
			}
			proto = dp
		} else {
			proto = solarisagent.NewDefaultProtocol()
		}
	}

	rt := &Runtime{
		opts:           opts,
		proto:          proto,
		cooldown:       NewCooldownTracker(opts.Clock),
		telemetry:      NewTelemetryHub(),
		validators:     make(map[string]solarisagent.OutputValidateFn),
		spawnResolvers: make(map[string]solarisagent.ResolveSpawnFn),
		profiles:       make(map[string]ProfileSpec),
		tools:          make(map[string]*solarisagent.ToolDefinition),
		extraSet:       make(map[string]struct{}),
	}
	for _, td := range opts.RegisteredTools {
		if td != nil && td.Name != "" {
			if _, exists := rt.tools[td.Name]; !exists {
				rt.toolOrder = append(rt.toolOrder, td.Name)
			}
			rt.tools[td.Name] = td
		}
	}
	rt.accessor = &LocalSessionAccessor{rt: rt, nodeID: nodeID}

	// 内置兜底画像，确保即使业务尚未注册任何画像也能初始化 AgentServer。
	_ = rt.RegisterProfile(ProfileSpec{
		ID:           DefaultProfileID,
		Instructions: "你是 OpenXDR 安全运营 AI 助手。",
		Retention:    solarisagent.RetentionPersistent,
	})
	return rt, nil
}

// Accessor 返回单机优先的本地会话访问器。
func (r *Runtime) Accessor() *LocalSessionAccessor {
	return r.accessor
}

// Cooldown 返回共享的模型故障冷却跟踪器。
func (r *Runtime) Cooldown() *CooldownTracker {
	return r.cooldown
}

// Telemetry 返回全局跨模块 AI 可观测性中枢。
func (r *Runtime) Telemetry() *TelemetryHub {
	if r == nil {
		return nil
	}
	return r.telemetry
}

// DataDir 返回 Solaris 本地持久化目录路径。
func (r *Runtime) DataDir() string {
	if r == nil {
		return ""
	}
	return r.opts.DataDir
}

// RegisterProfile 注册或更新一个画像蓝图（可重复调用；下次 SyncConfig 或 ensureServer 时自动热更新）。
func (r *Runtime) RegisterProfile(spec ProfileSpec) error {
	if spec.ID == "" {
		return errors.New("airuntime: 画像 ID 不能为空")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.profiles[spec.ID]; !exists {
		r.profileOrder = append(r.profileOrder, spec.ID)
	}
	r.profiles[spec.ID] = spec
	r.profileVersion++
	return nil
}

// HasProfile 报告指定 ID 的画像是否已注册。
func (r *Runtime) HasProfile(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.profiles[id]
	return ok
}

// RegisterTools 注册或更新全局业务工具定义（可重复调用；下次 SyncConfig 或会话创建时原子热更新到 AgentServer）。
func (r *Runtime) RegisterTools(tools ...*solarisagent.ToolDefinition) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	changed := false
	for _, td := range tools {
		if td == nil || td.Name == "" {
			return errors.New("airuntime: 工具定义及名称不能为空")
		}
		if _, exists := r.tools[td.Name]; !exists {
			r.toolOrder = append(r.toolOrder, td.Name)
		}
		r.tools[td.Name] = td
		changed = true
	}
	if changed {
		r.toolVersion++
	}
	return nil
}

// RegisterSessionValidator 为指定 sessionID 绑定临时结构化输出校验器，退出时务必调用 UnregisterSessionValidator。
func (r *Runtime) RegisterSessionValidator(sessionID string, fn solarisagent.OutputValidateFn) {
	r.registerSessionValidator(sessionID, fn)
}

// UnregisterSessionValidator 移除指定 sessionID 的结构化输出校验器。
func (r *Runtime) UnregisterSessionValidator(sessionID string) {
	r.unregisterSessionValidator(sessionID)
}

// RegisterSessionSpawnResolver 为指定 sessionID 绑定子对话生成策略钩子（锁定委派子专家元数据与作用域）。
func (r *Runtime) RegisterSessionSpawnResolver(sessionID string, fn solarisagent.ResolveSpawnFn) {
	if fn == nil || sessionID == "" {
		return
	}
	r.valMu.Lock()
	r.spawnResolvers[sessionID] = fn
	r.valMu.Unlock()
}

// UnregisterSessionSpawnResolver 移除指定 sessionID 的子对话生成策略钩子。
func (r *Runtime) UnregisterSessionSpawnResolver(sessionID string) {
	r.valMu.Lock()
	delete(r.spawnResolvers, sessionID)
	r.valMu.Unlock()
}

// ResolveOrderedCandidates 同步最新配置并返回按冷却表排序后的候选 Solaris 模型目录键列表。
func (r *Runtime) ResolveOrderedCandidates(ctx context.Context, opts CandidateOptions, extra ...ExtraModel) ([]string, Catalog, error) {
	_, cat, err := r.ensureServer(ctx, extra)
	if err != nil {
		return nil, Catalog{}, err
	}
	cfg := r.opts.Config(ctx)
	cands := cat.ResolveCandidates(cfg, opts)
	if len(cands) == 0 {
		return nil, cat, ErrNotConfigured
	}
	return r.cooldown.OrderCandidates(cands), cat, nil
}

// EmitUsage 将五维用量事件分发给全局回调与可选单次回调。
func (r *Runtime) EmitUsage(ev UsageEvent, extra UsageSink) {
	r.emitUsage(ev, extra)
}

// DeleteSessionsByPrefix 清理静默的历史会话目录（例如清理旧 EvidenceKey 对应的研判会话）。
func (r *Runtime) DeleteSessionsByPrefix(ctx context.Context, prefix, keepSessionID string) {
	srv := r.currentServer()
	if srv == nil || prefix == "" {
		return
	}
	ids, err := srv.ListSessions()
	if err != nil {
		return
	}
	for _, id := range ids {
		if id == keepSessionID || !strings.HasPrefix(id, prefix) {
			continue
		}
		_ = srv.DeleteSession(ctx, id)
	}
}

// SyncConfig 立即从 aiconf 拉取配置并同步到 Solaris AgentServer（按需懒初始化或原子 UpdateSurface）。
func (r *Runtime) SyncConfig(ctx context.Context) (Catalog, error) {
	_, cat, err := r.ensureServer(ctx, nil)
	return cat, err
}

// SetSkillLoader 绑定 Solaris SkillLoader（通常在首次 AgentServer 启动前调用）。
func (r *Runtime) SetSkillLoader(loader *solarisagent.SkillLoader) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.opts.SkillLoader = loader
	r.profileVersion++
	r.mu.Unlock()
}

// SetDefenseScope 更新 L1' 组织防御策略文本并推进 profileVersion，下次 SyncSurface/调用自动热生效。
func (r *Runtime) SetDefenseScope(markdown string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	if r.defenseScope != markdown {
		r.defenseScope = markdown
		r.profileVersion++
	}
	r.mu.Unlock()
}

// SyncSurface 若 Solaris AgentServer 已启动，立即原子应用最新的 Profile/Skill/DefenseScope 变更；
// 若尚未配置模型或未启动，则安静返回 nil（首次启动时自动带入最新快照）。
func (r *Runtime) SyncSurface(ctx context.Context) error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	started := r.server != nil
	r.mu.Unlock()
	if !started {
		return nil
	}
	_, _, err := r.ensureServer(ctx, nil)
	if errors.Is(err, ErrNotConfigured) {
		return nil
	}
	return err
}

// RequestTimeout 返回当前生效的默认单次模型请求超时时长（热跟随控制台/环境变量配置）。
func (r *Runtime) RequestTimeout(ctx context.Context) time.Duration {
	if r == nil || r.opts.Config == nil {
		return time.Duration(DefaultRequestTimeoutSeconds) * time.Second
	}
	cfg := r.opts.Config(ctx)
	if cfg.RequestTimeoutSeconds > 0 {
		return time.Duration(cfg.RequestTimeoutSeconds) * time.Second
	}
	return time.Duration(DefaultRequestTimeoutSeconds) * time.Second
}

// Configured 报告当前配置下指定用途是否存在至少一个可用的模型（纯内存判断，不触发磁盘建库）。
func (r *Runtime) Configured(ctx context.Context, pi bool) bool {
	if r == nil || r.opts.Config == nil {
		return false
	}
	cfg := r.opts.Config(ctx)
	var extra []ExtraModel
	if r.opts.ExtraModels != nil {
		extra = r.opts.ExtraModels(ctx)
	}
	cat := BuildCatalog(cfg, extra, r.opts.OutputLimitField)
	return len(cat.ResolveCandidates(cfg, CandidateOptions{Pi: pi})) > 0
}

// Close 优雅关闭底层 Solaris AgentServer（幂等）。
func (r *Runtime) Close(ctx context.Context) error {
	r.mu.Lock()
	r.closed = true
	srv := r.server
	r.server = nil
	r.mu.Unlock()
	if srv == nil {
		return nil
	}
	return srv.Close(ctx)
}

func (r *Runtime) currentServer() *solarisagent.AgentServer {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.server
}

// ensureServer 确保底层 AgentServer 已启动并与最新 aiconf/Profile 一致。
// extra 可临时补充本次调用所需但尚未在配置中的模型（如历史 session.Model）。
func (r *Runtime) ensureServer(ctx context.Context, extra []ExtraModel) (*solarisagent.AgentServer, Catalog, error) {
	cfg := r.opts.Config(ctx)
	var dynamicExtra []ExtraModel
	if r.opts.ExtraModels != nil {
		dynamicExtra = r.opts.ExtraModels(ctx)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, Catalog{}, errors.New("airuntime: 运行时已关闭")
	}

	for _, ex := range extra {
		k := ex.ProviderID + "|" + ex.ModelID
		if ex.ModelID == "" {
			continue
		}
		if _, exists := r.extraSet[k]; !exists {
			r.extraSet[k] = struct{}{}
			r.extraModels = append(r.extraModels, ex)
		}
	}

	allExtra := make([]ExtraModel, 0, len(dynamicExtra)+len(r.extraModels))
	allExtra = append(allExtra, dynamicExtra...)
	allExtra = append(allExtra, r.extraModels...)

	cat := BuildCatalog(cfg, allExtra, r.opts.OutputLimitField)
	// 先刷新内存凭据映射，确保即使目录结构未变、仅轮换了密钥也会立刻生效。
	r.credMu.Lock()
	r.catalog = cat
	r.credMu.Unlock()

	if cat.Empty() {
		return nil, cat, ErrNotConfigured
	}

	if r.server == nil {
		defs, err := r.buildProfilesLocked(cat)
		if err != nil {
			return nil, cat, err
		}
		regTools := r.collectToolsLocked()
		watchOpts := r.opts.Watch
		if watchOpts == nil {
			watchOpts = DefaultWatchServerOptions()
		}
		srv, err := solarisagent.CreateAgentServer(ctx, solarisagent.AgentServerOptions{
			DataDir: r.opts.DataDir,
			Storage: &solarisagent.StorageOptions{
				Layout:    solarisagent.LayoutPerSessionDir,
				LockScope: solarisagent.LockScopeVolume,
			},
			Providers:         cat.Providers,
			Profiles:          defs,
			DefaultProfileID:  DefaultProfileID,
			RegisteredTools:   regTools,
			SkillLoader:       r.opts.SkillLoader,
			ResolveCredential: r.resolveCredential,
			ResolveSpawn:      r.dispatchResolveSpawn,
			Protocol:          r.proto,
			OnInteraction:     r.opts.OnInteraction,
			BindingFallback:   new(solarisagent.DefaultBindingFallbackPolicy()),
			Watch:             watchOpts,
		})
		if err != nil {
			return nil, cat, fmt.Errorf("airuntime: 启动 Solaris AgentServer 失败: %w", err)
		}
		r.server = srv
		r.surfaceFP = cat.Fingerprint()
		r.appliedProfVer = r.profileVersion
		r.appliedToolVer = r.toolVersion
		return srv, cat, nil
	}

	if r.surfaceFP != cat.Fingerprint() || r.appliedProfVer != r.profileVersion || r.appliedToolVer != r.toolVersion {
		defs, err := r.buildProfilesLocked(cat)
		if err != nil {
			return nil, cat, err
		}
		patch := solarisagent.UpdateSurfacePatch{
			Providers:    cat.Providers,
			HasProviders: true,
			Profiles:     defs,
			HasProfiles:  true,
		}
		if r.appliedToolVer != r.toolVersion {
			patch.RegisteredTools = r.collectToolsLocked()
			patch.HasRegisteredTools = true
		}
		res, err := r.server.UpdateSurface(ctx, patch)
		if err != nil {
			return nil, cat, fmt.Errorf("airuntime: 热更新 AI 模型与画像配置失败: %w", err)
		}
		r.surfaceFP = cat.Fingerprint()
		r.appliedProfVer = r.profileVersion
		r.appliedToolVer = r.toolVersion
		slog.Info("Solaris AI 运行时表面已热更新", "generation", res.Generation, "models", len(cat.AllModels), "profiles", len(defs))
	}

	return r.server, cat, nil
}

func (r *Runtime) collectToolsLocked() []*solarisagent.ToolDefinition {
	if len(r.toolOrder) == 0 {
		return nil
	}
	out := make([]*solarisagent.ToolDefinition, 0, len(r.toolOrder))
	for _, name := range r.toolOrder {
		if td := r.tools[name]; td != nil {
			out = append(out, td)
		}
	}
	return out
}

func (r *Runtime) dispatchResolveSpawn(ctx context.Context, spawnCtx solarisagent.SpawnResolveContext) (*solarisagent.SpawnResolution, error) {
	r.valMu.RLock()
	fn := r.spawnResolvers[spawnCtx.SessionID]
	r.valMu.RUnlock()
	if fn != nil {
		return fn(ctx, spawnCtx)
	}
	if r.opts.ResolveSpawn != nil {
		return r.opts.ResolveSpawn(ctx, spawnCtx)
	}
	return nil, nil
}

func (r *Runtime) resolveCredential(_ context.Context, ref string) (string, error) {
	r.credMu.RLock()
	cat := r.catalog
	r.credMu.RUnlock()
	return cat.ResolveCredential(ref)
}

func (r *Runtime) buildProfilesLocked(cat Catalog) ([]*solarisagent.ProfileDefinition, error) {
	defs := make([]*solarisagent.ProfileDefinition, 0, len(r.profileOrder))
	for _, id := range r.profileOrder {
		spec := r.profiles[id]
		defModel := cat.DefaultModel
		if spec.UsePiModels && cat.DefaultPiModel != "" {
			defModel = cat.DefaultPiModel
		}
		if defModel == "" && len(cat.AllModels) > 0 {
			defModel = cat.AllModels[0]
		}

		completion := spec.Completion
		if spec.UseSessionValidator {
			completion.OutputValidate = r.dispatchSessionValidate
		}

		limits := spec.Limits
		if limits.ModelRetry == nil {
			limits.ModelRetry = r.defaultModelRetry(cat)
		}
		if limits.StreamIdleTimeoutMS == nil {
			limits.StreamIdleTimeoutMS = new(uint64(cat.EffectiveRequestTimeout().Milliseconds()))
		}

		profileMaxOut := cat.EffectiveMaxOutputTokens()
		if spec.MaxOutputTokens != nil {
			profileMaxOut = max(uint64(1), min(*spec.MaxOutputTokens, profileMaxOut))
		}

		knowledge := spec.Knowledge
		if spec.EnableKnowledge && knowledge == nil && (r.defenseScope != "" || r.opts.SkillLoader != nil) {
			ko := &solarisagent.KnowledgeOptions{
				Disclosure: solarisagent.SkillDisclosureAuto,
			}
			if r.defenseScope != "" {
				ko.StaticText = new(r.defenseScope)
			}
			if r.opts.SkillLoader != nil {
				ko.AllowedSkills = []string{"*"}
			}
			knowledge = ko
		}

		opts := solarisagent.ProfileOptions{
			ID:                 spec.ID,
			Instructions:       spec.Instructions,
			InstructionPresets: maps.Clone(spec.InstructionPresets),
			Models: solarisagent.ProfileModelsOptions{
				Default:         defModel,
				Allowed:         slices.Clone(cat.AllModels),
				MaxOutputTokens: new(profileMaxOut),
			},
			Tools:            slices.Clone(spec.Tools),
			DeferredTools:    slices.Clone(spec.DeferredTools),
			ToolPool:         spec.ToolPool,
			Completion:       completion,
			Retention:        cmp.Or(spec.Retention, solarisagent.RetentionPersistent),
			Delegation:       spec.Delegation,
			ToolScheduling:   spec.ToolScheduling,
			Background:       spec.Background,
			HumanInteraction: spec.HumanInteraction,
			Knowledge:        knowledge,
			Context:          spec.Context,
			TaskBoard:        spec.TaskBoard,
			Limits:           limits,
		}
		def, err := solarisagent.DefineProfile(opts)
		if err != nil {
			return nil, fmt.Errorf("airuntime: 构建画像 %s 失败: %w", spec.ID, err)
		}
		defs = append(defs, def)
	}
	return defs, nil
}

func (r *Runtime) defaultModelRetry(cat Catalog) *solarisagent.ModelRetryOptions {
	if r.opts.ModelRetry != nil {
		return r.opts.ModelRetry
	}
	// 默认步内重试次数由控制台/环境变量 MaxRetries 控制（MaxAttempts = retries + 1，上限 10），
	// 初始 500ms、上限 5s、不在流中途重发，短抖动原地自愈，持久故障快切宿主备模。
	attempts := uint32(cat.EffectiveMaxRetries() + 1)
	return &solarisagent.ModelRetryOptions{
		MaxAttempts:      new(attempts),
		InitialDelayMS:   new(uint64(500)),
		MaxDelayMS:       new(uint64(5_000)),
		RetryOnMidStream: new(false),
	}
}

func (r *Runtime) registerSessionValidator(sessionID string, fn solarisagent.OutputValidateFn) {
	if fn == nil {
		return
	}
	r.valMu.Lock()
	r.validators[sessionID] = fn
	r.valMu.Unlock()
}

func (r *Runtime) unregisterSessionValidator(sessionID string) {
	r.valMu.Lock()
	delete(r.validators, sessionID)
	r.valMu.Unlock()
}

func (r *Runtime) dispatchSessionValidate(ctx context.Context, output any, valCtx solarisagent.TurnValidationContext) (solarisagent.ValidationVerdict, error) {
	r.valMu.RLock()
	fn := r.validators[valCtx.SessionID]
	r.valMu.RUnlock()
	if fn == nil {
		return solarisagent.ValidationVerdict{Accepted: true}, nil
	}
	return fn(ctx, output, valCtx)
}

func (r *Runtime) emitUsage(ev UsageEvent, extra UsageSink) {
	if r.opts.OnUsage != nil {
		r.opts.OnUsage(ev)
	}
	if extra != nil {
		extra(ev)
	}
}

// WaitUntilIdle 用于工具与测试等待某段关闭窗口。
func cleanupTimeout() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 5*time.Second)
}
