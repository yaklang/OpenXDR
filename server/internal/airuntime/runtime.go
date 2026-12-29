package airuntime

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	solarisagent "github.com/LordCasser/solaris-agent/go/v2"
	"github.com/google/uuid"
)

const (
	// DefaultProfileID 底座内置的通用基础 Profile，确保 AgentServer 始终有合法默认画像。
	DefaultProfileID = "xdr-default"

	solarisAgentModulePrefix = "github.com/LordCasser/solaris-agent"

	// maxRetainedExtraModels 限制运行时临时补录的历史会话模型上限，防止长驻进程 extraModels 无限膨胀。
	maxRetainedExtraModels = 32
)

// DefaultAllowedSkills 全局默认允许模型按需发现的 Skill 路径白名单（排除非授权作用域，严禁通配 "*"）。
var DefaultAllowedSkills = []string{"domains/*", "custom/*"}

// SkillDiscoverable 报告 Skill ID 是否落在 DefaultAllowedSkills 内；不在白名单里的 Skill 建了也永远不会被模型发现。
func SkillDiscoverable(skillID string) bool {
	return slices.ContainsFunc(DefaultAllowedSkills, func(p string) bool {
		return solarisagent.MatchSkillPattern(p, skillID)
	})
}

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
	// OnAvailability 仅上报主备耗尽的断服和实际成功的用途，成功原因为零。
	OnAvailability func(ModelScope, Outage)
	// Clock 可选时钟函数（冷却测试注入用）。
	Clock func() time.Time
	// ModelRetry 覆盖默认的同模型瞬时错误步内重试策略。
	ModelRetry *solarisagent.ModelRetryOptions
	// ModelErrorPolicy 覆盖默认的 Solaris 统一模型错误处理策略；为空时采用 OpenXDR 默认策略。
	ModelErrorPolicy *solarisagent.ModelErrorPolicy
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
	// probeClaims 只读探针用量的记账归属，防止 RunSafeProbe 与同会话 RunTurn 的事件流各记一次。
	probeClaims probeUsageClaims

	// credMu 保护最新内存目录，供 ResolveCredential 在任何锁外并发安全读取。
	credMu  sync.RWMutex
	catalog Catalog
	// piProfiles 记录画像是否使用 Pi（助手/定时任务）候选模型列表，供 ModelErrorPolicy 无锁判定备选模型。
	piProfiles sync.Map

	// valMu 保护按 sessionID 隔离的一次性 OutputValidateFn、ResolveSpawnFn 与共享工具派发表。
	valMu          sync.RWMutex
	validators     map[string]solarisagent.OutputValidateFn
	spawnResolvers map[string]solarisagent.ResolveSpawnFn
	sessionTools   map[string]map[string]solarisagent.ToolExecuteFn

	// activeMu 保护在途会话模型租约与两阶段 Provider/Model Union-then-Prune 标记（严禁持 activeMu 时再锁 mu）。
	activeMu      sync.Mutex
	activeLeases  map[string]string
	retiredModels map[string]struct{}
	leaseSeq      atomic.Uint64
	prunePending  bool

	// mu 串行化 AgentServer 懒初始化、Profile/Tool 注册与 UpdateSurface 热更新。
	mu             sync.Mutex
	server         *solarisagent.AgentServer
	closed         bool
	surfaceFP      string
	appliedCatalog Catalog
	profileVersion uint64
	appliedProfVer uint64
	toolVersion    uint64
	appliedToolVer uint64
	profiles       map[string]ProfileSpec
	profileOrder   []string
	tools          map[string]*solarisagent.ToolDefinition
	toolOwners     map[string]string
	toolOrder      []string
	extraModels    []ExtraModel
	extraSet       map[string]struct{}
	defenseScope   string
}

// emptyHeadersFor 返回指定服务商目录中值为空的自定义请求头，供协议包装在请求发出前补回。
func (r *Runtime) emptyHeadersFor(providerID string) map[string]string {
	r.credMu.RLock()
	defer r.credMu.RUnlock()
	return r.catalog.emptyHeaders[providerID]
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
		var err error
		if nodeID, err = persistentNodeID(opts.DataDir); err != nil {
			return nil, err
		}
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
		proto:          prefixCacheProtocol{proto},
		cooldown:       NewCooldownTracker(opts.Clock),
		telemetry:      NewTelemetryHub(),
		validators:     make(map[string]solarisagent.OutputValidateFn),
		spawnResolvers: make(map[string]solarisagent.ResolveSpawnFn),
		sessionTools:   make(map[string]map[string]solarisagent.ToolExecuteFn),
		activeLeases:   make(map[string]string),
		profiles:       make(map[string]ProfileSpec),
		tools:          make(map[string]*solarisagent.ToolDefinition),
		toolOwners:     make(map[string]string),
		extraSet:       make(map[string]struct{}),
	}
	rt.proto = emptyHeaderProtocol{Protocol: rt.proto, headers: rt.emptyHeadersFor}
	for _, td := range opts.RegisteredTools {
		if td != nil && td.Name != "" {
			if _, exists := rt.tools[td.Name]; !exists {
				rt.toolOrder = append(rt.toolOrder, td.Name)
			}
			rt.tools[td.Name] = td
			rt.toolOwners[td.Name] = "options"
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

// nodeIDFile 未配置 NODE_ID 时，节点标识首次生成后存放在会话数据卷里的文件名。
const nodeIDFile = "node-id"

// persistentNodeID 未配置 NODE_ID 时的节点标识：首次取主机名写进数据卷，之后一律读文件。
// 容器主机名就是容器 ID，升级重建后会变；会话数据卷还在，归属却对不上，旧会话再也续不上、清不掉。
func persistentNodeID(dataDir string) (string, error) {
	file := filepath.Join(dataDir, nodeIDFile)
	if raw, err := os.ReadFile(file); err == nil {
		if id := strings.TrimSpace(string(raw)); id != "" {
			return id, nil
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("airuntime: 读取节点标识失败: %w", err)
	}
	id, _ := os.Hostname()
	if id == "" {
		id = uuid.NewString()
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return "", fmt.Errorf("airuntime: 创建数据目录失败: %w", err)
	}
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, []byte(id+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("airuntime: 写入节点标识失败: %w", err)
	}
	if err := os.Rename(tmp, file); err != nil {
		return "", fmt.Errorf("airuntime: 写入节点标识失败: %w", err)
	}
	return id, nil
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
	r.piProfiles.Store(spec.ID, spec.UsePiModels)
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

const sharedToolOwner = "__shared__"

// RegisterTools 注册或更新全局业务工具定义（可重复调用；下次 SyncConfig 或会话创建时原子热更新到 AgentServer）。
// 为防止不同业务包静默互相覆盖同名工具，若该工具已由其他命名 owner 或共享路由器注册则直接返回错误。
func (r *Runtime) RegisterTools(tools ...*solarisagent.ToolDefinition) error {
	return r.RegisterOwnedTools("", tools...)
}

// RegisterOwnedTools 以显式 owner 归属注册业务工具；同一 owner 重复注册幂等更新，跨 owner 同名直接报错。
func (r *Runtime) RegisterOwnedTools(owner string, tools ...*solarisagent.ToolDefinition) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, td := range tools {
		if td == nil || td.Name == "" {
			return errors.New("airuntime: 工具定义及名称不能为空")
		}
		if prevOwner, exists := r.toolOwners[td.Name]; exists && prevOwner != owner {
			return fmt.Errorf("airuntime: 工具 %q 已被 %q 注册，拒绝被 %q 覆盖", td.Name, cmp.Or(prevOwner, "default"), cmp.Or(owner, "default"))
		}
	}
	changed := false
	for _, td := range tools {
		if _, exists := r.tools[td.Name]; !exists {
			rtOrder := append(r.toolOrder, td.Name)
			r.toolOrder = rtOrder
		}
		r.tools[td.Name] = td
		r.toolOwners[td.Name] = owner
		changed = true
	}
	if changed {
		r.toolVersion++
	}
	return nil
}

// EnsureSharedTool 注册按 sessionID 动态路由的跨模块共享工具（如 ask_controller）。
// 多个业务模块使用同一工具名时必须通过本方法注册统一 schema，并在会话运行期间通过 RegisterSessionTool 绑定执行器。
func (r *Runtime) EnsureSharedTool(opts solarisagent.ToolOptions) error {
	if opts.Name == "" {
		return errors.New("airuntime: 共享工具名称不能为空")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if prevOwner, exists := r.toolOwners[opts.Name]; exists {
		if prevOwner == sharedToolOwner {
			return nil
		}
		return fmt.Errorf("airuntime: 工具 %q 已被 %q 注册为独占工具，不能再注册为共享工具", opts.Name, cmp.Or(prevOwner, "default"))
	}
	toolName := opts.Name
	opts.Execute = func(ctx context.Context, args any, toolCtx solarisagent.ToolContext) (any, error) {
		return r.dispatchSessionTool(ctx, toolName, args, toolCtx)
	}
	td, err := solarisagent.DefineTool(opts)
	if err != nil {
		return fmt.Errorf("airuntime: 定义共享工具 %s 失败: %w", toolName, err)
	}
	r.toolOrder = append(r.toolOrder, toolName)
	r.tools[toolName] = td
	r.toolOwners[toolName] = sharedToolOwner
	r.toolVersion++
	return nil
}

// RegisterSessionTool 为指定 sessionID 绑定共享工具执行器，退出时务必调用 UnregisterSessionTools。
func (r *Runtime) RegisterSessionTool(sessionID, toolName string, fn solarisagent.ToolExecuteFn) {
	if r == nil || sessionID == "" || toolName == "" || fn == nil {
		return
	}
	r.valMu.Lock()
	perSess := r.sessionTools[sessionID]
	if perSess == nil {
		perSess = make(map[string]solarisagent.ToolExecuteFn, 2)
		r.sessionTools[sessionID] = perSess
	}
	perSess[toolName] = fn
	r.valMu.Unlock()
}

// UnregisterSessionTools 清理指定 sessionID 绑定的全部共享工具执行器。
func (r *Runtime) UnregisterSessionTools(sessionID string) {
	if r == nil || sessionID == "" {
		return
	}
	r.valMu.Lock()
	delete(r.sessionTools, sessionID)
	r.valMu.Unlock()
}

func (r *Runtime) dispatchSessionTool(ctx context.Context, name string, args any, toolCtx solarisagent.ToolContext) (any, error) {
	r.valMu.RLock()
	var fn solarisagent.ToolExecuteFn
	if perSess := r.sessionTools[toolCtx.SessionID]; perSess != nil {
		fn = perSess[name]
	}
	r.valMu.RUnlock()
	if fn == nil {
		return nil, fmt.Errorf("当前会话 %s 未绑定工具 %s 的执行上下文", toolCtx.SessionID, name)
	}
	return fn(ctx, args, toolCtx)
}

// BindingUint64 兼容解析 Solaris activeBinding 中的无符号整型字段（覆盖内存 uint64 与 JSON 解码 float64/json.Number）。
func BindingUint64(binding map[string]any, key string) uint64 {
	if binding == nil {
		return 0
	}
	switch v := binding[key].(type) {
	case uint64:
		return v
	case uint32:
		return uint64(v)
	case uint:
		return uint64(v)
	case int64:
		if v > 0 {
			return uint64(v)
		}
	case int:
		if v > 0 {
			return uint64(v)
		}
	case float64:
		if v > 0 {
			return uint64(v)
		}
	case json.Number:
		if n, err := v.Int64(); err == nil && n > 0 {
			return uint64(n)
		}
	}
	return 0
}

// SyncConversationBinding 复用持久会话时同步模型、最大输出与推理力度，避免配置变更在复用会话上失效。
func SyncConversationBinding(ctx context.Context, conv *solarisagent.ConversationHandle, snap map[string]any, modelKey string, maxOut uint64, effort string) {
	if conv == nil || snap == nil {
		return
	}
	binding, _ := snap["activeBinding"].(map[string]any)
	boundModel, _ := binding["model"].(string)
	boundMaxOut := BindingUint64(binding, "maxOutputTokens")
	boundEffort := strings.TrimSpace(strField(binding, "effort"))
	wantEffort := strings.TrimSpace(effort)

	var patch solarisagent.ConfigureConversationPatch
	changed := false
	if modelKey != "" && boundModel != modelKey {
		patch.Model = modelKey
		changed = true
	}
	if maxOut > 0 && boundMaxOut != maxOut {
		patch.MaxOutputTokens = solarisagent.Set(maxOut)
		changed = true
	}
	if boundEffort != wantEffort {
		if wantEffort == "" {
			patch.Effort = solarisagent.Clear[string]()
		} else {
			patch.Effort = solarisagent.Set(wantEffort)
		}
		changed = true
	}
	if changed {
		_, _ = conv.Configure(ctx, patch)
	}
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
		_ = r.deleteSessionOrPurgeUnopenable(ctx, srv, id)
	}
}

// deleteSessionOrPurgeUnopenable 先走 Solaris 原生 DeleteSession；若冷态会话因升级前的旧 Schema（如 v7）
// 或损坏日志被 DeleteSession 预检拒绝，则在已持有卷排他锁且确认无活跃句柄冲突的前提下直接移除精确匹配的子目录。
func (r *Runtime) deleteSessionOrPurgeUnopenable(ctx context.Context, srv *solarisagent.AgentServer, sessionID string) error {
	err := srv.DeleteSession(ctx, sessionID)
	if err == nil {
		return nil
	}
	if !solarisagent.IsErrorCode(err, "session-schema-unsupported") &&
		!solarisagent.IsErrorCode(err, "corrupt-session") {
		return err
	}
	if pErr := purgeUnopenableSessionDir(r.opts.DataDir, sessionID); pErr != nil {
		if errors.Is(pErr, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("%w (purge: %v)", err, pErr)
	}
	slog.Info("已清理旧版或损坏的本地 Solaris 会话目录", "session", sessionID, "reason", err.Error())
	return nil
}

func purgeUnopenableSessionDir(dataDir, sessionID string) error {
	if dataDir == "" || sessionID == "" || sessionID == "." || sessionID == ".." || strings.ContainsAny(sessionID, "/\\\x00") {
		return errors.New("airuntime: 非法会话目录标识")
	}
	sessionsRoot := filepath.Join(dataDir, "sessions")
	entries, err := os.ReadDir(sessionsRoot)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		// 严格按精确大小写名称匹配真实子目录，防止大小写不敏感文件系统（如 macOS APFS）误删别名会话。
		if entry.Name() != sessionID {
			continue
		}
		if !entry.IsDir() || entry.Type()&fs.ModeSymlink != 0 {
			return errors.New("airuntime: 目标会话路径不是普通目录")
		}
		return os.RemoveAll(filepath.Join(sessionsRoot, sessionID))
	}
	return fs.ErrNotExist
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

// FilterLoadedSkills 从候选 Skill ID 列表中过滤出当前已由 SkillLoader 加载且在默认白名单内的合法项，
// 用于在 CreateSessionOptions.Skills 做确定性 L2 钉选，同时确保未启用 SkillLoader 或管理员停用某 Skill 时安全退回。
func (r *Runtime) FilterLoadedSkills(candidates []string) []string {
	if r == nil || len(candidates) == 0 {
		return nil
	}
	r.mu.Lock()
	loader := r.opts.SkillLoader
	r.mu.Unlock()
	if loader == nil || loader.IsClosed() {
		return nil
	}
	summaries, err := loader.Skills("")
	if err != nil || len(summaries) == 0 {
		return nil
	}
	loaded := make(map[string]struct{}, len(summaries))
	for _, s := range summaries {
		loaded[s.ID] = struct{}{}
	}
	out := make([]string, 0, len(candidates))
	seen := make(map[string]struct{}, len(candidates))
	for _, id := range candidates {
		id = strings.TrimSpace(id)
		if id == "" || !skillIDAllowedByDefault(id) {
			continue
		}
		if _, ok := loaded[id]; !ok {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

func skillIDAllowedByDefault(id string) bool {
	return strings.HasPrefix(id, "domains/") || strings.HasPrefix(id, "custom/")
}

// AcquireActiveModel 为在途会话/探针登记当前占用的完整目录模型键（<provider>/<model>），
// 防止配置热重载期间立即移除仍在途的服务商/模型或凭据；调用方须在结束时配对调用 ReleaseActiveModel。
func (r *Runtime) AcquireActiveModel(sessionID, catalogKey string) string {
	if r == nil || strings.TrimSpace(catalogKey) == "" {
		return ""
	}
	leaseID := sessionID + "#" + strconv.FormatUint(r.leaseSeq.Add(1), 10)
	r.activeMu.Lock()
	r.activeLeases[leaseID] = strings.TrimSpace(catalogKey)
	r.activeMu.Unlock()
	return leaseID
}

// UpdateActiveModel 在途会话发生原地切模时更新其租约指向的新目录模型键。
func (r *Runtime) UpdateActiveModel(leaseID, catalogKey string) {
	if r == nil || leaseID == "" || strings.TrimSpace(catalogKey) == "" {
		return
	}
	r.activeMu.Lock()
	if _, ok := r.activeLeases[leaseID]; ok {
		r.activeLeases[leaseID] = strings.TrimSpace(catalogKey)
	}
	r.activeMu.Unlock()
}

// ReleaseActiveModel 释放在途模型租约；仅当本次释放的是待清理的退役模型且该模型在途引用归零时，
// 触发一次第二阶段 Prune，避免无关短审计/探针退出造成同步惊群。
func (r *Runtime) ReleaseActiveModel(leaseID string) {
	if r == nil || leaseID == "" {
		return
	}
	r.activeMu.Lock()
	releasedKey, existed := r.activeLeases[leaseID]
	delete(r.activeLeases, leaseID)
	shouldPrune := false
	if existed && r.prunePending {
		_, isRetired := r.retiredModels[releasedKey]
		if isRetired || len(r.retiredModels) == 0 {
			stillHeld := false
			for _, mk := range r.activeLeases {
				if mk == releasedKey {
					stillHeld = true
					break
				}
			}
			if !stillHeld {
				shouldPrune = true
			}
		}
	}
	r.activeMu.Unlock()
	if !shouldPrune {
		return
	}
	pctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := r.SyncSurface(pctx); err != nil {
		slog.Warn("活跃会话结束后清理退役 AI 服务商失败", "err", err)
	}
}

func (r *Runtime) activeModelsSnapshot() map[string]struct{} {
	r.activeMu.Lock()
	defer r.activeMu.Unlock()
	if len(r.activeLeases) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(r.activeLeases))
	for _, mk := range r.activeLeases {
		if mk != "" {
			out[mk] = struct{}{}
		}
	}
	return out
}

// filterStillActiveRetained 在 activeMu 临界区内重新核对候选退役模型是否仍有活跃租约，
// 消除 snapshot 与 setRetiredState 之间的 Check-Then-Act 丢 Prune 窗口。
func (r *Runtime) filterStillActiveRetained(candidates []string) []string {
	if len(candidates) == 0 {
		return nil
	}
	r.activeMu.Lock()
	defer r.activeMu.Unlock()
	if len(r.activeLeases) == 0 {
		return nil
	}
	activeSet := make(map[string]struct{}, len(r.activeLeases))
	for _, mk := range r.activeLeases {
		activeSet[mk] = struct{}{}
	}
	var still []string
	for _, k := range candidates {
		if _, ok := activeSet[k]; ok {
			still = append(still, k)
		}
	}
	return still
}

func (r *Runtime) commitRetiredState(retainedKeys []string) bool {
	r.activeMu.Lock()
	defer r.activeMu.Unlock()
	if len(retainedKeys) == 0 {
		r.retiredModels = nil
		r.prunePending = false
		return false
	}
	next := make(map[string]struct{}, len(retainedKeys))
	anyActive := false
	for _, k := range retainedKeys {
		next[k] = struct{}{}
	}
	for _, mk := range r.activeLeases {
		if _, ok := next[mk]; ok {
			anyActive = true
			break
		}
	}
	r.retiredModels = next
	r.prunePending = true
	// 若 UpdateSurface 执行期间最后租约刚好释放，返回 true 提示调用方立即清理，不丢 Prune。
	return !anyActive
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
		if ex.ModelID == "" {
			continue
		}
		k := ex.ProviderID + "|" + ex.ModelID
		if _, exists := r.extraSet[k]; !exists {
			r.extraSet[k] = struct{}{}
			r.extraModels = append(r.extraModels, ex)
		}
	}
	activeModels := r.activeModelsSnapshot()
	r.pruneExtraModelsLocked(activeModels)

	allExtra := make([]ExtraModel, 0, len(dynamicExtra)+len(r.extraModels))
	allExtra = append(allExtra, dynamicExtra...)
	allExtra = append(allExtra, r.extraModels...)

	freshCat := BuildCatalog(cfg, allExtra, r.opts.OutputLimitField)
	cat, retainedKeys := freshCat.mergeRetiredActiveModels(r.appliedCatalog, activeModels)
	if len(retainedKeys) > 0 {
		// 在 activeMu 下复核仍在途的退役模型；若窗口内已全部释放，直接跳过 Union、采用纯净 freshCat。
		stillActive := r.filterStillActiveRetained(retainedKeys)
		if len(stillActive) == 0 {
			cat = freshCat
			retainedKeys = nil
		} else if len(stillActive) < len(retainedKeys) {
			stillSet := make(map[string]struct{}, len(stillActive))
			for _, k := range stillActive {
				stillSet[k] = struct{}{}
			}
			cat, retainedKeys = freshCat.mergeRetiredActiveModels(r.appliedCatalog, stillSet)
		}
	}

	if cat.Empty() {
		r.credMu.Lock()
		r.catalog = Catalog{}
		r.credMu.Unlock()
		r.appliedCatalog = Catalog{}
		r.surfaceFP = ""
		r.commitRetiredState(nil)
		return nil, cat, ErrNotConfigured
	}

	if r.server == nil {
		r.credMu.Lock()
		r.catalog = cat
		r.credMu.Unlock()
		defs, err := r.buildProfilesLocked(cat)
		if err != nil {
			return nil, cat, err
		}
		regTools := r.collectToolsLocked()
		watchOpts := r.opts.Watch
		if watchOpts == nil {
			watchOpts = DefaultWatchServerOptions()
		}
		modelErrorPolicy := r.opts.ModelErrorPolicy
		if modelErrorPolicy == nil {
			modelErrorPolicy = r.defaultModelErrorPolicy()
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
			ModelErrorPolicy:  modelErrorPolicy,
			Watch:             watchOpts,
		})
		if err != nil {
			return nil, cat, fmt.Errorf("airuntime: 启动 Solaris AgentServer 失败: %w", err)
		}
		r.server = srv
		r.surfaceFP = cat.Fingerprint()
		r.appliedCatalog = cat
		r.appliedProfVer = r.profileVersion
		r.appliedToolVer = r.toolVersion
		r.commitRetiredState(retainedKeys)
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
		// UpdateSurface 期间先临时允许新旧凭据并存；若更新失败立即回滚 r.catalog 结构，避免与 AgentServer 失步。
		// 回滚只退结构：同一服务商（id、baseUrl、type、credentialRef 都没变）的密钥沿用新值，不把已轮换的密钥退回去。
		prevCat := r.appliedCatalog
		r.credMu.Lock()
		r.catalog = cat
		r.credMu.Unlock()

		res, err := r.server.UpdateSurface(ctx, patch)
		if err != nil {
			prevCat = prevCat.withRotatedCreds(freshCat)
			r.credMu.Lock()
			r.catalog = prevCat
			r.credMu.Unlock()
			r.appliedCatalog = prevCat
			return nil, prevCat, fmt.Errorf("airuntime: 热更新 AI 模型与画像配置失败: %w", err)
		}
		r.surfaceFP = cat.Fingerprint()
		r.appliedCatalog = cat
		r.appliedProfVer = r.profileVersion
		r.appliedToolVer = r.toolVersion
		needImmediatePrune := r.commitRetiredState(retainedKeys)
		slog.Info("Solaris AI 运行时表面已热更新", "generation", res.Generation, "models", len(cat.AllModels), "profiles", len(defs), "retained_retired", len(retainedKeys))

		// 若在 UpdateSurface 执行窗口内最后一个占用退役模型的租约刚好释放，立即补做一次纯净 Prune，彻底关闭丢 Prune 窗口。
		if needImmediatePrune && !freshCat.Empty() && freshCat.Fingerprint() != r.surfaceFP {
			if pruneDefs, pErr := r.buildProfilesLocked(freshCat); pErr == nil {
				if pRes, uErr := r.server.UpdateSurface(ctx, solarisagent.UpdateSurfacePatch{
					Providers:    freshCat.Providers,
					HasProviders: true,
					Profiles:     pruneDefs,
					HasProfiles:  true,
				}); uErr == nil {
					r.credMu.Lock()
					r.catalog = freshCat
					r.credMu.Unlock()
					r.surfaceFP = freshCat.Fingerprint()
					r.appliedCatalog = freshCat
					r.commitRetiredState(nil)
					cat = freshCat
					slog.Info("Solaris AI 运行时表面已补完成退役服务商 Prune", "generation", pRes.Generation, "models", len(freshCat.AllModels))
				}
			}
		}
	} else {
		// 目录结构未变但密钥可能已轮换：同步刷新 r.catalog 与 r.appliedCatalog.creds，杜绝后续 Union 复活旧密钥。
		r.credMu.Lock()
		r.catalog = cat
		r.credMu.Unlock()
		r.appliedCatalog.creds = maps.Clone(cat.creds)
		r.commitRetiredState(retainedKeys)
	}

	return r.server, cat, nil
}

// pruneExtraModelsLocked 将临时补录的历史模型上限控制在 maxRetainedExtraModels 内，优先淘汰最旧的非活跃项。
func (r *Runtime) pruneExtraModelsLocked(activeModels map[string]struct{}) {
	if len(r.extraModels) <= maxRetainedExtraModels {
		return
	}
	isActive := func(ex ExtraModel) bool {
		if len(activeModels) == 0 {
			return false
		}
		if ex.ProviderID != "" {
			_, ok := activeModels[CatalogKey(ex.ProviderID, ex.ModelID)]
			return ok
		}
		if _, ok := activeModels[ex.ModelID]; ok {
			return true
		}
		for mk := range activeModels {
			if _, mid, ok := solarisagent.SplitModel(mk); ok && mid == ex.ModelID {
				return true
			}
		}
		return false
	}
	excess := len(r.extraModels) - maxRetainedExtraModels
	kept := make([]ExtraModel, 0, len(r.extraModels))
	for _, ex := range r.extraModels {
		if excess > 0 && !isActive(ex) {
			delete(r.extraSet, ex.ProviderID+"|"+ex.ModelID)
			excess--
			continue
		}
		kept = append(kept, ex)
	}
	r.extraModels = kept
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
				ko.AllowedSkills = slices.Clone(DefaultAllowedSkills)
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
