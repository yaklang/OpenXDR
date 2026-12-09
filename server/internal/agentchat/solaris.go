package agentchat

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	solarisagent "github.com/LordCasser/solaris-agent/go"
	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/aisessionbinding"
	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/commandgate"
	"openxdr/server/internal/piruntime"
	"openxdr/server/internal/sandboxexec"
)

const (
	profileChatAssistant   = "xdr-chat-assistant"
	profileTaskRunner      = "xdr-task-runner"
	profileTaskRunnerLarge = "xdr-task-runner-large"
	profileTaskWorker      = "xdr-task-worker"

	defaultTaskDelegationMinAssets = 10
	chatMaxConcurrentTools         = uint64(4)
	taskWorkerMaxOutTok            = uint64(8_000)

	sandboxExecDescription = "在完全断网（--network=none）、零凭据的一次性隔离容器中执行离线命令（如解码混淆脚本、分析编码载荷、解析文本或统计提取 IOC）。" +
		"容器无法访问任何受管主机、内网或公网，绝不会影响业务主机；需要操作受管主机请使用 exec 工具。"
)

var sandboxExecParameters = map[string]any{
	"type": "object",
	"properties": map[string]any{
		"cmd": map[string]any{
			"type":        "string",
			"minLength":   1,
			"maxLength":   32768,
			"description": "在断网沙箱 /home/agent 目录下经 /bin/sh -c 执行的离线命令",
		},
		"timeout_seconds": map[string]any{
			"type":        "integer",
			"minimum":     1,
			"maximum":     120,
			"description": "超时秒数（默认 30，最大 120）",
		},
		"stdin": map[string]any{
			"type":        "string",
			"maxLength":   262144,
			"description": "可选：输入到命令标准输入的文本数据",
		},
		"files": map[string]any{
			"type":                 "object",
			"additionalProperties": map[string]any{"type": "string"},
			"description":          "可选：写入沙箱工作目录 /home/agent 下的相对路径文件（最多 16 个、总计 ≤ 96 KiB）",
		},
	},
	"required":             []string{"cmd"},
	"additionalProperties": false,
}

var (
	chatEagerTools = []string{
		"command_status",
		"repair_capabilities",
		"verify_command",
		"exec",
		"track",
		"ignore",
		"identify",
		"ask_controller",
		"egress",
		"memories",
		"remember",
		"forget",
		"suppress",
		"propose_close",
		"inspect_entity_sessions",
		"dispatch_entity_session",
		"report",
		"query",
		"sandbox_exec",
	}
	chatDeferredTools = []string{
		"sandbox_exec",
	}
	// 写库/状态变更类工具串行，只读查库与多主机 exec 并发（最多 4 通道）。
	chatSerialTools = []string{
		"report",
		"track",
		"ignore",
		"identify",
		"egress",
		"remember",
		"forget",
		"suppress",
		"propose_close",
		"dispatch_entity_session",
		"ask_controller",
	}
	// 大组定时任务委派的子巡检员工具集：严格只读/查询，严禁直接写报告、待办、记忆或抑制。
	taskWorkerTools = []string{
		"query",
		"exec",
		"command_status",
		"repair_capabilities",
		"memories",
		"sandbox_exec",
	}
)

var taskWorkerResultSchema = map[string]any{
	"type": "object",
	"properties": map[string]any{
		"shard": map[string]any{
			"type":        "string",
			"minLength":   1,
			"description": "本子巡检员负责的主机分片、区域或主题范围",
		},
		"status": map[string]any{
			"type":        "string",
			"enum":        []string{"ok", "attention", "urgent", "incomplete"},
			"description": "该分片的局部状态",
		},
		"host_summaries": map[string]any{
			"type": "array",
			"items": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"host": map[string]any{"type": "string"},
					"status": map[string]any{
						"type": "string",
						"enum": []string{"ok", "attention", "urgent", "unreachable"},
					},
					"note": map[string]any{"type": "string"},
				},
				"required":             []string{"host", "status", "note"},
				"additionalProperties": false,
			},
			"description": "分片内各主机的紧凑巡检结果摘要",
		},
		"anomalies": map[string]any{
			"type":        "array",
			"items":       map[string]any{"type": "string"},
			"description": "发现的具体异常与核心证据（无异常为空数组）",
		},
		"gaps": map[string]any{
			"type":        "string",
			"description": "未覆盖项、离线主机或截断限制说明",
		},
	},
	"required":             []string{"shard", "status", "host_summaries", "anomalies"},
	"additionalProperties": false,
}

func solarisTaskWorkerInstructions() string {
	return `你是 OpenXDR 大组定时巡检的只读分片子巡检员（xdr-task-worker），负责在主协调者分配的主机子集范围内高效完成只读取证与健康检查。
工作纪律：
- 仅检查主协调者分配给你的主机与检查项；跳过 parked=true（停机保留）或已退役主机。
- 只允许执行只读检查命令与只读查询，禁止执行任何修改、重启、删除或修复动作；如发现需要写操作或待办登记的问题，记录事实并汇总交由主协调者统一处置、同步 track 与提交 report。
- 严格区分观察、推断与未验证事项；命令截断或离线不可达时如实写入 gaps。
- 完成后必须调用 submit_turn_output 输出紧凑结构化分片摘要。`
}

func largeGroupDelegationHint(activeAssets int) string {
	return fmt.Sprintf(`
大组并行分片巡检指引（本组当前共 %d 台活跃纳管主机）：
- 你可以按主机区域/角色或每片 4–6 台主机拆分，通过 conversation_spawn(profileId="xdr-task-worker", prompt="明确列出该分片的主机 UUID、主机名与具体检查项") 启动最多 4 个并行只读子巡检员，再调用 conversation_observe(conversationIds=[...], wait=true) 回收各分片结构化摘要。
- 子巡检员严格只读，无法调用 track / remember / report；全部待办同步（track）、记忆更新与最终 report 均由你（主协调者）汇总后统一完成，严禁遗漏未验证项。`, activeAssets)
}

func solarisChatSessionID(id uuid.UUID) string {
	return "chat-" + id.String()
}

// activeSolarisChatRun 绑定一次活跃 Solaris 聊天/任务执行与平台鉴权回调。
type activeSolarisChatRun struct {
	service      *Service
	runCtx       context.Context
	handle       piruntime.Handler
	live         *liveChatSession
	mu           sync.RWMutex
	allowedTools map[string]bool
}

// deriveToolContext 继承外层运行上下文的全部 Value（如定时任务租约 taskOwnerKey{}），
// 并在 Solaris 工具 ctx 或外层运行 ctx 任一取消时立即取消在途工具执行。
func deriveToolContext(toolCtx, runCtx context.Context) (context.Context, context.CancelFunc) {
	if runCtx == nil {
		return toolCtx, func() {}
	}
	base, cancel := context.WithCancel(runCtx)
	stop := context.AfterFunc(toolCtx, cancel)
	return base, func() {
		stop()
		cancel()
	}
}

func (r *activeSolarisChatRun) isAllowed(name string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.allowedTools) == 0 {
		return true
	}
	return r.allowedTools[name]
}

func (r *activeSolarisChatRun) narrowToReportOnly() {
	r.mu.Lock()
	r.allowedTools = map[string]bool{"report": true}
	r.mu.Unlock()
}

func (r *activeSolarisChatRun) reportOnly() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.allowedTools) == 1 && r.allowedTools["report"]
}

var activeSolarisChats sync.Map

func (s *Service) useSolaris() bool {
	return s.AIRuntime != nil && s.Runtime == nil
}

// ensureSolarisChatSurface 按需在统一 Solaris 运行时注册 OpenXDR 助手、定时任务与大组并行分片子巡检员画像（幂等）。
func ensureSolarisChatSurface(rt *airuntime.Runtime) error {
	if rt == nil {
		return errors.New("agentchat: AIRuntime 为空")
	}
	if rt.HasProfile(profileChatAssistant) &&
		rt.HasProfile(profileTaskRunner) &&
		rt.HasProfile(profileTaskRunnerLarge) &&
		rt.HasProfile(profileTaskWorker) {
		return nil
	}

	defs, err := buildSolarisChatTools()
	if err != nil {
		return err
	}
	if err := rt.RegisterTools(defs...); err != nil {
		return err
	}

	tbCfg := solarisagent.DefaultTaskBoardConfig()
	tbCfg.RequireCleanOnSettle = new(false)

	ctxOpts := &solarisagent.ContextOptions{
		Compaction: &solarisagent.CompactionOptions{
			Prompt: "请精炼压缩早期安全排查与工具输出历史，严格保留所有已确认的主机 UUID、事件/待办/指令/事实编号（F-/I-/R-/Q-/C-）、关键取证结果、被拒操作理由及未完成事项。",
		},
	}

	chatSpec := airuntime.ProfileSpec{
		ID:            profileChatAssistant,
		Instructions:  "你是 OpenXDR 运维与安全助手。",
		Tools:         chatEagerTools,
		DeferredTools: chatDeferredTools,
		ToolScheduling: &solarisagent.ToolSchedulingOptions{
			MaxConcurrentTools: new(chatMaxConcurrentTools),
			SerialTools:        chatSerialTools,
		},
		Retention: solarisagent.RetentionPersistent,
		TaskBoard: &tbCfg,
		HumanInteraction: &solarisagent.HumanInteractionOptions{
			AllowAskUser: true,
			AskTimeoutMS: new(uint64(600_000)),
			OnAskTimeout: "return_timeout_notice",
		},
		Context:         ctxOpts,
		UsePiModels:     true,
		EnableKnowledge: true,
		Limits: solarisagent.ProfileLimits{
			MaxTurnSteps:      new(uint64(520)),
			MaxTurnModelCalls: new(uint64(500)),
			MaxTurnToolCalls:  new(uint64(1000)),
		},
	}

	taskSpec := chatSpec
	taskSpec.ID = profileTaskRunner
	taskSpec.HumanInteraction = &solarisagent.HumanInteractionOptions{
		AllowAskUser: false,
	}

	largeTaskSpec := taskSpec
	largeTaskSpec.ID = profileTaskRunnerLarge
	largeTaskSpec.Delegation = &solarisagent.DelegationOptions{
		AllowedProfiles:    []string{profileTaskWorker},
		MaxDepth:           1,
		MaxOpenChildren:    4,
		DefaultRetention:   solarisagent.RetentionPersistent,
		AllowCommunication: new(false),
		AllowConfigure:     new(false),
	}

	workerSpec := airuntime.ProfileSpec{
		ID:            profileTaskWorker,
		Instructions:  solarisTaskWorkerInstructions(),
		Tools:         taskWorkerTools,
		DeferredTools: chatDeferredTools,
		ToolScheduling: &solarisagent.ToolSchedulingOptions{
			MaxConcurrentTools: new(chatMaxConcurrentTools),
		},
		Completion: solarisagent.CompletionPolicy{
			Mode:         solarisagent.CompletionModeStrict,
			OutputSchema: taskWorkerResultSchema,
		},
		Retention: solarisagent.RetentionPersistent,
		HumanInteraction: &solarisagent.HumanInteractionOptions{
			AllowAskUser: false,
		},
		Context:         ctxOpts,
		UsePiModels:     true,
		MaxOutputTokens: new(taskWorkerMaxOutTok),
		Limits: solarisagent.ProfileLimits{
			MaxTurnSteps:      new(uint64(36)),
			MaxTurnModelCalls: new(uint64(30)),
			MaxTurnToolCalls:  new(uint64(60)),
		},
	}

	for _, spec := range []airuntime.ProfileSpec{chatSpec, taskSpec, largeTaskSpec, workerSpec} {
		if err := rt.RegisterProfile(spec); err != nil {
			return err
		}
	}
	return nil
}

func buildSolarisChatTools() ([]*solarisagent.ToolDefinition, error) {
	baseTools := []piruntime.Tool{
		commandStatusTool,
		repairCapabilitiesTool,
		verifyCommandTool,
		{Name: "exec", Description: "对组内资产执行命令，命中高风险名单的由 AI 审计员当场评审，拒绝时附理由。host 为资产 UUID；同一主机领取多个待办时，写操作必须用 finding_id 指定本轮待办 UUID。", Parameters: json.RawMessage(`{"type":"object","properties":{"host":{"type":"string"},"cmd":{"type":"string","minLength":1,"maxLength":32768},"timeout":{"type":"integer","minimum":1,"maximum":300},"finding_id":{"type":"string","format":"uuid"}},"required":["host","cmd"],"additionalProperties":false}`)},
		{Name: "track", Description: trackDescription, Parameters: trackParameters},
		{Name: "identify", Description: identifyDescription, Parameters: identifyParameters},
		{Name: "ask_controller", Description: askDescription, Parameters: askParameters},
		{Name: "egress", Description: egressDescription, Parameters: egressParameters},
		{Name: "memories", Description: memoriesDescription, Parameters: memoriesParameters},
		{Name: "remember", Description: rememberDescription, Parameters: rememberParameters},
		{Name: "forget", Description: forgetDescription, Parameters: forgetParameters},
		{Name: "suppress", Description: suppressDescription, Parameters: suppressParameters},
		{Name: "propose_close", Description: proposeCloseDescription, Parameters: proposeCloseParameters},
		{Name: "inspect_entity_sessions", Description: inspectEntitySessionsDescription, Parameters: inspectEntitySessionsParameters},
		{Name: "dispatch_entity_session", Description: dispatchEntitySessionDescription, Parameters: dispatchEntitySessionParameters},
		{Name: "ignore", Description: ignoreDescription, Parameters: ignoreParameters},
		reportTool,
		{Name: "query", Description: queryDescription, Parameters: json.RawMessage(`{"type":"object","properties":{"sql":{"type":"string","minLength":1,"maxLength":16384}},"required":["sql"],"additionalProperties":false}`)},
	}

	defs := make([]*solarisagent.ToolDefinition, 0, len(baseTools)+1)
	for _, t := range baseTools {
		var params map[string]any
		if err := json.Unmarshal(t.Parameters, &params); err != nil {
			return nil, fmt.Errorf("agentchat: 解析工具 %s 参数失败: %w", t.Name, err)
		}
		name := t.Name
		idempotent := replaySafeTool(name)
		replay := "unsafe"
		if idempotent {
			replay = "safe"
		}
		td, err := solarisagent.DefineTool(solarisagent.ToolOptions{
			Name:        name,
			Description: t.Description,
			Parameters:  params,
			Idempotent:  new(idempotent),
			Replay:      replay,
			Execute: func(ctx context.Context, args any, toolCtx solarisagent.ToolContext) (any, error) {
				return executeSolarisChatTool(ctx, name, args, toolCtx)
			},
		})
		if err != nil {
			return nil, fmt.Errorf("agentchat: 定义 Solaris 工具 %s 失败: %w", name, err)
		}
		defs = append(defs, td)
	}

	sbxTD, err := solarisagent.DefineTool(solarisagent.ToolOptions{
		Name:        "sandbox_exec",
		Description: sandboxExecDescription,
		Parameters:  sandboxExecParameters,
		Delivery:    solarisagent.ToolDeliveryDeferred,
		Idempotent:  new(true),
		Replay:      "safe",
		Execute: func(ctx context.Context, args any, toolCtx solarisagent.ToolContext) (any, error) {
			return executeSolarisChatTool(ctx, "sandbox_exec", args, toolCtx)
		},
	})
	if err != nil {
		return nil, fmt.Errorf("agentchat: 定义 Solaris 延迟工具 sandbox_exec 失败: %w", err)
	}
	defs = append(defs, sbxTD)
	return defs, nil
}

func executeSolarisChatTool(ctx context.Context, name string, args any, toolCtx solarisagent.ToolContext) (any, error) {
	rawRun, ok := activeSolarisChats.Load(toolCtx.SessionID)
	if !ok {
		return nil, errors.New("当前对话运行上下文已结束")
	}
	run := rawRun.(*activeSolarisChatRun)
	if !run.isAllowed(name) {
		return nil, fmt.Errorf("当前阶段不允许调用工具 %s（请仅使用已开放的工具收尾）", name)
	}
	execCtx, cancelExec := deriveToolContext(ctx, run.runCtx)
	defer cancelExec()
	if err := execCtx.Err(); err != nil {
		return nil, err
	}
	argsBytes, err := json.Marshal(args)
	if err != nil {
		return nil, fmt.Errorf("工具参数序列化失败: %w", err)
	}
	// 子巡检员（xdr-task-worker）深度纵深防御：禁止调用任何写平台状态的工具，且 exec 严格限制只读检查命令。
	if toolCtx.ConversationID != "" && toolCtx.ConversationID != solarisagent.RootConversationID {
		if !slices.Contains(taskWorkerTools, name) {
			return nil, fmt.Errorf("并行分片子巡检员禁止调用 %s，请将结论汇总交由主协调者统一处理", name)
		}
		if name == "exec" {
			var body struct {
				Host uuid.UUID `json:"host"`
				Cmd  string    `json:"cmd"`
			}
			if json.Unmarshal(argsBytes, &body) == nil {
				hostOS := ""
				if run.service != nil {
					hostOS = run.service.assetOS(execCtx, body.Host)
				}
				if !commandgate.ReadOnlyForOS(hostOS, body.Cmd) {
					return nil, errors.New("并行分片子巡检员仅允许执行只读检查命令；写操作或修复动作请汇总交由主协调者统一审批执行")
				}
			}
		}
	}
	if toolCtx.ReportProgress != nil && name == "exec" {
		toolCtx.ReportProgress("正在等待命令门控评审与受管主机回执…")
	}
	out, err := run.handle(execCtx, name, json.RawMessage(argsBytes))
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Service) sandboxExec(ctx context.Context, args json.RawMessage) (string, error) {
	if s.SandboxExec == nil {
		return "", errors.New("当前未启用离线断网沙箱服务（SANDBOX_URL 未配置）")
	}
	var req sandboxexec.Request
	if err := json.Unmarshal(args, &req); err != nil {
		return "", fmt.Errorf("sandbox_exec 参数非法: %w", err)
	}
	res, err := s.SandboxExec.Exec(ctx, req)
	if err != nil {
		return "", err
	}
	return marshal(res)
}

// solarisRunOptions 传入可选的优雅收尾监控参数（由 investigate 注入）。
type solarisRunOptions struct {
	pace     *pace
	deadline time.Time
	budget   time.Duration
}

// wrapUpSteerBehaviors 时间预算临近时随 Steer 一起下发的收尾指令：工具收窄到只剩 report，
// instructions 同时换成只谈 report 的口径，消息按会话类型给出收尾要求。
//
// Steer 的 behaviors 走的是和 Directive 同一条路：它在「每个 model step 之前的 BoundaryCommit」
// 应用到 activeBinding（solaris-agent/internal/runtime/execution/boundary.go:318，
// turn_driver.go:674 的轮次循环里每步都跑）。所以这里设的 instructions 对紧接着的下一轮模型
// 调用立即生效；随后 dispatchTurn 每轮会重新 Set 完整提示，收尾口径由它自己的 reportOnly
// 判定继续维持（activeRun.narrowToReportOnly 已把 allowedTools 收成只剩 report）。
func wrapUpSteerBehaviors(kind, systemPrompt string) []solarisagent.DirectiveBehavior {
	msg := wrapUpPrompts[stopTimeout] + wrapUpPrompt + "直接用文字给出最终总结，不要再调用工具。"
	if kind == "task" {
		msg = wrapUpPrompts[stopTimeout] + wrapUpPrompt + "必须调用 report 提交最终报告。"
	}
	behaviors := []solarisagent.DirectiveBehavior{
		solarisagent.BehaviorTools(solarisagent.Set([]string{"report"})),
		solarisagent.BehaviorAllowAskUser(false),
		// 提示里的「改用 query」「去主机取证」此刻都已失效，一并与工具表对齐。
		// dispatchTurn 在收尾轮次也是这么设的，两条路径用同一份口径。
		solarisagent.BehaviorInstructions(solarisagent.Set(withReportOnlyHint(kind, systemPrompt))),
	}
	return append(behaviors, solarisagent.BehaviorMessage(msg))
}

// dispatchTurnSystemPrompt 决定某一轮下发给模型的系统提示：收尾轮次换成收尾口径，其余原样。
// 抽成纯函数是为了让测试能独立钉住「dispatchTurn 确实替换了提示」——只比对 Steer 与 helper
// 证明不了这一侧，早先那条等价比对在移除本处替换后仍然通过。
func dispatchTurnSystemPrompt(kind, systemPrompt string, reportOnly bool) string {
	if !reportOnly {
		return systemPrompt
	}
	// 收尾阶段只剩 report，原提示里的「改用 query」「去主机取证」都指向此刻不可用的工具
	return withReportOnlyHint(kind, systemPrompt)
}

// runWithSolaris 使用进程内 Solaris AgentServer 执行一轮对话或定时任务，
// 同时将消息增量投影回 PostgreSQL session_messages、把实时事件扇出至前端 SSE、
// 在大组定时任务上按需启用并行只读子巡检员委派，并支持时间临近时通过 Steer 原地优雅收尾与宿主层模型故障切换。
func (s *Service) runWithSolaris(
	ctx context.Context,
	session *ent.AgentSession,
	request piruntime.Request,
	handle piruntime.Handler,
	record piruntime.Observer,
	seq *int,
	opts ...solarisRunOptions,
) (*piruntime.Result, error) {
	if err := ensureSolarisChatSurface(s.AIRuntime); err != nil {
		return nil, err
	}

	var runOpts solarisRunOptions
	if len(opts) > 0 {
		runOpts = opts[0]
	}

	var extra []airuntime.ExtraModel
	if strings.TrimSpace(session.Model) != "" {
		extra = append(extra, airuntime.ExtraModel{ModelID: strings.TrimSpace(session.Model)})
	}
	candidates, cat, err := s.AIRuntime.ResolveOrderedCandidates(ctx, airuntime.CandidateOptions{
		Pi:             true,
		PreferredModel: session.Model,
	}, extra...)
	if err != nil {
		return nil, err
	}
	currentModel := candidates[0]
	effort := strings.TrimSpace(cat.ReasoningEffort)

	sid := solarisChatSessionID(session.ID)
	profileID := profileChatAssistant
	largeTask := false
	if session.Kind == "task" {
		profileID = profileTaskRunner
		if threshold := s.taskDelegationThreshold(); threshold > 0 {
			if activeAssets := s.activeGroupAssetCount(ctx, session.GroupID); activeAssets >= threshold {
				profileID = profileTaskRunnerLarge
				largeTask = true
				request.SystemPrompt += largeGroupDelegationHint(activeAssets)
			}
		}
	}

	maxOut := cat.ClampMaxOutputTokens(currentModel, uint64(max(request.MaxTokens, 0)))

	// 锁定大组委派边界：子巡检员只能使用 xdr-task-worker、强制继承父级不可变元数据与当前模型。
	if largeTask {
		s.AIRuntime.RegisterSessionSpawnResolver(sid, func(_ context.Context, spawnCtx solarisagent.SpawnResolveContext) (*solarisagent.SpawnResolution, error) {
			if spawnCtx.ProfileID != profileTaskWorker {
				return nil, fmt.Errorf("定时任务仅允许委派 %s 只读子巡检员", profileTaskWorker)
			}
			return &solarisagent.SpawnResolution{
				Metadata: solarisagent.InheritMetadata(),
				Model:    currentModel,
			}, nil
		})
		defer s.AIRuntime.UnregisterSessionSpawnResolver(sid)
	}

	accessor := s.AIRuntime.Accessor()
	var sess *solarisagent.Session
	reused := false

	if existing, openErr := accessor.OpenSession(ctx, sid, solarisagent.OpenSessionOptions{}); openErr == nil {
		// Solaris 结构哈希仅在画像工具集/核心契约发生结构升级时变化（Skill 与策略热更新不触发漂移）。
		// 对话会话若检测到结构升级，自动重建以立刻获得新注册的 Copilot 工具并从 PG 历史摘要衔接；
		// 非对话会话（如定时任务续跑）则通过 Rebind 保留原历史继续执行。
		compatible := true
		if info, iErr := existing.ImplementationInfo(); iErr == nil && info != nil && !info.Compatible {
			if session.Kind == "chat" {
				compatible = false
				slog.Info("检测到 Solaris 对话画像工具结构升级，重建会话以生效新工具并衔接 PG 历史摘要", "session", sid)
			} else if rebindStatus, rErr := existing.Rebind(ctx, solarisagent.RebindOptions{}); rErr != nil || (rebindStatus != nil && !rebindStatus.Compatible) {
				compatible = false
				slog.Warn("旧 Solaris 会话 Rebind 失败，将重建并从 PG 历史摘要衔接", "session", sid, "err", rErr)
			}
		}
		if compatible {
			if rootConv, cErr := existing.Conversation(solarisagent.RootConversationID); cErr == nil {
				if snap, sErr := rootConv.Snapshot(); sErr == nil {
					if pk, _ := snap["profileKey"].(string); pk == profileID {
						sess = existing
						reused = true
						binding, _ := snap["activeBinding"].(map[string]any)
						boundModel, _ := binding["model"].(string)
						boundMaxOut := uint64(0)
						if rawMax, ok := binding["maxOutputTokens"].(float64); ok && rawMax > 0 {
							boundMaxOut = uint64(rawMax)
						}
						if boundModel != currentModel || boundMaxOut != maxOut {
							patch := solarisagent.ConfigureConversationPatch{
								MaxOutputTokens: solarisagent.Set(maxOut),
							}
							if boundModel != currentModel {
								patch.Model = currentModel
							}
							_, _ = rootConv.Configure(ctx, patch)
						}
					}
				}
			}
		}
		if !reused {
			cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = existing.Close(cctx)
			ccancel()
			_ = accessor.DeleteSession(ctx, sid)
		}
	} else if !strings.Contains(openErr.Error(), "not-found") && !strings.Contains(openErr.Error(), "not found") {
		if isTransientSessionOpenErr(openErr) {
			return nil, fmt.Errorf("Solaris 对话会话正忙或已中断，请稍后重试: %w", openErr)
		}
		slog.Warn("打开已有 Solaris 对话会话失败，清理后重建", "session", sid, "err", openErr)
		_ = accessor.DeleteSession(ctx, sid)
	}

	if !reused {
		createOpts := solarisagent.CreateSessionOptions{
			SessionID:       sid,
			ProfileID:       profileID,
			Model:           currentModel,
			HasModel:        true,
			MaxOutputTokens: solarisagent.Set(maxOut),
			Metadata: map[string]any{
				"agent_session_id": session.ID.String(),
				"group_id":         session.GroupID.String(),
				"kind":             session.Kind,
				"initiator":        session.Initiator,
				"node_id":          accessor.NodeID(),
			},
		}
		if effort != "" {
			createOpts.Effort = solarisagent.Set(effort)
		}
		created, cErr := accessor.CreateSession(ctx, createOpts)
		if cErr != nil {
			return nil, cErr
		}
		sess = created
	}

	conv, err := sess.Conversation(solarisagent.RootConversationID)
	if err != nil {
		cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = sess.Close(cctx)
		ccancel()
		return nil, err
	}

	// 若会话尚有历史消息在 PG 中（如旧 Pi 会话平滑迁移），在首次 Solaris 轮次前附带只读摘要背景。
	effectivePrompt := request.Prompt
	if !reused && len(request.Messages) > 0 {
		if digest := legacyHistoryDigest(request.Messages); digest != "" {
			effectivePrompt = "【以下为本会话此前记录的历史摘要，仅供衔接上下文】\n" + digest + "\n\n【当前新消息】\n" + request.Prompt
		}
	}

	allowed := make(map[string]bool, len(request.Tools)+1)
	for _, t := range request.Tools {
		allowed[t.Name] = true
	}
	if s.SandboxExec != nil && len(request.Tools) > 1 {
		allowed["sandbox_exec"] = true
	}

	live := newLiveChatSession(session, sid, airuntime.DisplayModel(currentModel), sess, conv)
	if tb, tbErr := conv.TaskBoard(); tbErr == nil && tb != nil {
		live.updateTaskBoard(taskBoardToMap(tb))
	}
	s.liveSessions.Store(session.ID, live)
	activeRun := &activeSolarisChatRun{
		service:      s,
		runCtx:       ctx,
		handle:       handle,
		live:         live,
		allowedTools: allowed,
	}
	activeSolarisChats.Store(sid, activeRun)

	finalStatus := "idle"
	if session.Kind == "task" {
		finalStatus = "succeeded"
	}
	finalErrMsg := ""

	// 向全局 TelemetryHub 注册本会话，让顶栏 LiveAgentBar 实时可见对话与定时任务进展。
	teleKind := "chat"
	teleStage := "copilot"
	entityKind := "session"
	if session.Kind == "task" {
		teleKind = "task"
		teleStage = "task"
		entityKind = "task_run"
	}
	teleTitle := session.ID.String()
	if session.Title != nil && strings.TrimSpace(*session.Title) != "" {
		teleTitle = strings.TrimSpace(*session.Title)
	}
	gid := session.GroupID
	teleTracker := s.AIRuntime.Telemetry().BeginRun(airuntime.TelemetryMeta{
		SessionID:  sid,
		Kind:       teleKind,
		Stage:      teleStage,
		EntityKind: entityKind,
		EntityID:   session.ID.String(),
		GroupID:    &gid,
		Title:      teleTitle,
		Model:      airuntime.DisplayModel(currentModel),
	})
	if s.DB != nil {
		s.upsertSessionBinding(ctx, session, sid, profileID, airuntime.DisplayModel(currentModel), aisessionbinding.StatusActive)
	}

	defer func() {
		teleTracker.End()
		if tb, tbErr := conv.TaskBoard(); tbErr == nil && tb != nil {
			s.cacheTaskBoard(session.ID, tb)
		}
		activeSolarisChats.Delete(sid)
		s.liveSessions.Delete(session.ID)
		live.finish(finalStatus, finalErrMsg)
		cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer ccancel()
		_ = sess.Close(cctx)
		// 定时任务与对话会话都归档保留 Solaris 会话并登记绑定，供无锁 Trace 与 Copilot 追问（由 janitor 按 TTL 与磁盘水位清理）。
		if s.DB != nil {
			s.upsertSessionBinding(cctx, session, sid, profileID, airuntime.DisplayModel(currentModel), aisessionbinding.StatusArchived)
		}
	}()

	// 在建立 Watch 订阅前先统计既有消息数，避免订阅后的磁盘读取延迟拖慢事件流初始消费。
	syncedCount := 0
	if priorMsgs, mErr := conv.Messages(); mErr == nil {
		syncedCount = len(priorMsgs)
	}

	// 订阅会话级事件流（ConversationID="" 同时捕获根对话与大组并行子巡检员事件与用量）。
	// 定时任务不展示逐字打字流，显式排除 delta 让 Solaris 内核零锁跳过逐字帧；
	// 交互式对话保留 delta，由服务端默认 WatchServerOptions 提供大缓冲与无损因果屏障 delta 合并。
	watchOpts := airuntime.StreamingWatchOptions("")
	if session.Kind == "task" {
		watchOpts = airuntime.BackgroundWatchOptions("")
	}
	feature := "chat"
	if session.Kind == "task" {
		feature = "task"
	}
	usageLedger := airuntime.NewUsageLedger(sess, feature, sid, watchOpts.ConversationID)
	ws, err := sess.Watch(ctx, watchOpts)
	if err != nil {
		finalStatus, finalErrMsg = "failed", err.Error()
		return nil, err
	}
	defer func() {
		if ws != nil {
			_ = ws.Close()
		}
	}()

	// 时间预算临近时通过 Solaris 原生 Steer + BehaviorTools(["report"]) 原地收窄工具集并优雅收尾，
	// 避免杀进程重启冷拉起丢失前缀 KV 缓存。
	if runOpts.pace != nil && !runOpts.deadline.IsZero() && runOpts.budget > 0 {
		watchCtx, stopWatch := context.WithCancel(ctx)
		defer stopWatch()
		var steerOnce sync.Once
		go runOpts.pace.watch(watchCtx, runOpts.deadline, runOpts.budget, func() {
			steerOnce.Do(func() {
				activeRun.narrowToReportOnly()
				live.setWrappingUp(stopTimeout)
				steerCtx, cancelSteer := context.WithTimeout(watchCtx, 5*time.Second)
				defer cancelSteer()
				if _, sErr := conv.Steer(steerCtx, solarisagent.SteerOptions{
					Behaviors: wrapUpSteerBehaviors(session.Kind, request.SystemPrompt),
				}); sErr != nil {
					slog.Warn("优雅收尾 Steer 注入失败，等待硬期限兜底", "session", session.ID, "err", sErr)
				} else {
					slog.Info("已通过 Steer 原地收窄工具并进入优雅收尾", "session", session.ID, "left", time.Until(runOpts.deadline))
				}
			})
		})
	}

	dispatchTurn := func(promptText string) (airuntime.TurnAnchor, error) {
		anchor := airuntime.CaptureTurnAnchor(sess, solarisagent.RootConversationID)
		behaviors := []solarisagent.DirectiveBehavior{}
		reportOnly := activeRun.reportOnly() || (len(request.Tools) == 1 && request.Tools[0].Name == "report")
		systemPrompt := dispatchTurnSystemPrompt(session.Kind, request.SystemPrompt, reportOnly)
		if systemPrompt != "" {
			behaviors = append(behaviors, solarisagent.BehaviorInstructions(solarisagent.Set(systemPrompt)))
		}
		if reportOnly {
			behaviors = append(behaviors,
				solarisagent.BehaviorTools(solarisagent.Set([]string{"report"})),
				solarisagent.BehaviorAllowAskUser(false),
			)
		} else {
			// 重置可能因上一轮优雅收尾而收窄的工具集，确保持久对话后续轮次恢复完整工具列表。
			behaviors = append(behaviors,
				solarisagent.BehaviorTools(solarisagent.Clear[[]string]()),
				solarisagent.BehaviorAllowAskUser(session.Kind != "task"),
			)
		}
		behaviors = append(behaviors, solarisagent.BehaviorMessage(promptText))
		dRes, dErr := sess.Directive(ctx, solarisagent.RootConversationID, solarisagent.DirectiveOptions{
			Control:   solarisagent.DirectiveFollowUp,
			Behaviors: behaviors,
		})
		if dErr != nil {
			return anchor, dErr
		}
		if dRes != nil {
			anchor.ObserveTurnID(dRes.TurnID)
		}
		return anchor, nil
	}

	anchor, err := dispatchTurn(effectivePrompt)
	if err != nil {
		finalStatus, finalErrMsg = "failed", err.Error()
		return nil, err
	}

	var pendingUsage airuntime.UsageTotals
	modelCalls := 0
	maxModelCalls := request.MaxTurns
	if maxModelCalls <= 0 {
		maxModelCalls = s.maxTurns()
	}

	syncNewMessages := func(syncCtx context.Context, stopReason string) error {
		msgs, mErr := conv.Messages()
		if mErr != nil || len(msgs) <= syncedCount {
			return nil
		}
		for i := syncedCount; i < len(msgs); i++ {
			var usageForMsg *airuntime.UsageTotals
			if role, _ := msgs[i]["role"].(string); role == "assistant" && (pendingUsage.Input > 0 || pendingUsage.Output > 0 || pendingUsage.CacheRead > 0 || pendingUsage.CacheWrite > 0 || pendingUsage.Reasoning > 0) {
				uCopy := pendingUsage
				usageForMsg = &uCopy
				pendingUsage = airuntime.UsageTotals{}
			}
			piMsg, ok := solarisMsgToPiMessage(msgs[i], usageForMsg, stopReason)
			if !ok {
				syncedCount = i + 1
				continue
			}
			evPayload, _ := json.Marshal(map[string]any{
				"type":    "message_end",
				"message": piMsg,
			})
			if rErr := record(syncCtx, piruntime.Event{Type: "event", Event: evPayload}); rErr != nil {
				return rErr
			}
			syncedCount = i + 1
			if role, _ := msgs[i]["role"].(string); role == "assistant" {
				live.resetStreamingText()
			}
			live.broadcast(LiveEvent{
				Type: "message_synced",
				Data: map[string]any{"seq": *seq},
			})
		}
		return nil
	}

	var switchedCount int
	maxSwitches := max(0, len(candidates)-1)

	handleRootCompleted := func(rawOutput any) (*piruntime.Result, error) {
		s.AIRuntime.Cooldown().RecordSuccess(currentModel)
		if err := syncNewMessages(ctx, "stop"); err != nil {
			finalStatus, finalErrMsg = "failed", err.Error()
			return nil, err
		}
		respText := ""
		if sOut, ok := rawOutput.(string); ok {
			respText = sOut
		} else if rawOutput != nil {
			b, _ := json.Marshal(rawOutput)
			respText = string(b)
		}
		return &piruntime.Result{
			Response:   respText,
			StopReason: "stop",
			Turns:      max(modelCalls, 1),
		}, nil
	}

	handleRootFailed := func(code string, details map[string]any) (*piruntime.Result, bool, error) {
		_ = syncNewMessages(ctx, "error")
		if code == "turn-model-limit" || code == "turn-step-limit" || code == "turn-tool-limit" {
			return &piruntime.Result{StopReason: "max_turns", Turns: modelCalls}, false, nil
		}
		if code == "max-output-tokens" {
			return &piruntime.Result{StopReason: stopLength, Turns: modelCalls}, false, nil
		}

		info := airuntime.ClassifyTurnFailure(code, details)
		if info.FailoverEligible() && switchedCount < maxSwitches {
			nextModel, switched, swErr := s.AIRuntime.SwitchModelOnFailure(ctx, conv, currentModel, info, airuntime.CandidateOptions{Pi: true})
			if swErr == nil && switched {
				switchedCount++
				slog.Warn("对话模型故障，已原地切换至备用模型继续执行",
					"session", session.ID,
					"from", currentModel,
					"to", nextModel,
					"code", info.Code,
					"status", info.Status,
				)
				currentModel = nextModel
				live.setModel(airuntime.DisplayModel(nextModel))
				teleTracker.SetModel(airuntime.DisplayModel(nextModel))
				resumePrompt := effectivePrompt
				if modelCalls > 0 {
					resumePrompt = "模型已自动切换至备用端点，请基于当前已有进度继续完成任务。"
				}
				if nextAnchor, dErr := dispatchTurn(resumePrompt); dErr == nil {
					anchor = nextAnchor
					return nil, true, nil
				}
			}
		}

		finalStatus, finalErrMsg = "failed", info.Error()
		return nil, false, errors.New(info.Error())
	}

	handleRootCancelled := func() (*piruntime.Result, error) {
		cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = syncNewMessages(cctx, "aborted")
		ccancel()
		finalStatus = "idle"
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, context.Canceled
	}

	reconnects := 0
watchLoop:
	for {
		for ev, wErr := range ws.Events(ctx) {
			if wErr != nil {
				if airuntime.IsSlowObserverError(wErr) && ctx.Err() == nil && reconnects < airuntime.DefaultMaxSlowObserverReconnects {
					reconnects++
					slog.Warn("对话/任务 WatchStream 触发 slow-observer，重建订阅并对账轮次状态",
						"session", session.ID,
						"kind", session.Kind,
						"reconnect", reconnects,
					)
					_ = ws.Close()
					ws = nil
					nextWS, reErr := sess.Watch(ctx, watchOpts)
					if reErr != nil {
						cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
						_, _ = sess.CancelConversation(cctx, solarisagent.RootConversationID)
						_ = syncNewMessages(cctx, "aborted")
						ccancel()
						finalStatus, finalErrMsg = "failed", reErr.Error()
						return nil, reErr
					}
					ws = nextWS
					// 先补齐断流窗口内丢失的用量，再同步消息，让差额落到随后入库的助手消息上（组日 token 预算据此统计）。
					if gap, gErr := usageLedger.Reconcile(sess); gErr != nil {
						slog.Warn("对话/任务断流窗口内的用量无法从持久化报告补齐，本轮用量与模型调用次数可能少记",
							"session", session.ID, "kind", session.Kind, "err", gErr)
					} else {
						pendingUsage.Add(gap.Total)
						for _, ue := range gap.Events {
							s.AIRuntime.EmitUsage(ue, nil)
						}
						modelCalls += int(gap.ByConversation[solarisagent.RootConversationID].Calls)
					}
					if sErr := syncNewMessages(ctx, ""); sErr != nil {
						cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
						_, _ = sess.CancelConversation(cctx, solarisagent.RootConversationID)
						ccancel()
						finalStatus, finalErrMsg = "failed", sErr.Error()
						return nil, sErr
					}
					outcome, oErr := airuntime.InspectTurnOutcome(sess, anchor)
					if errors.Is(oErr, airuntime.ErrTurnAnchorUnresolved) {
						cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
						_, _ = sess.CancelConversation(cctx, solarisagent.RootConversationID)
						_ = syncNewMessages(cctx, "aborted")
						ccancel()
						finalStatus, finalErrMsg = "failed", oErr.Error()
						return nil, oErr
					}
					if oErr == nil && outcome.Settled() {
						switch outcome.Status {
						case airuntime.TurnStatusCompleted:
							return handleRootCompleted(outcome.Output)
						case airuntime.TurnStatusFailed:
							res, resumed, fErr := handleRootFailed(outcome.Code, outcome.Details)
							if resumed {
								reconnects = 0
								continue watchLoop
							}
							return res, fErr
						case airuntime.TurnStatusCancelled:
							return handleRootCancelled()
						}
					}
					if maxModelCalls > 0 && modelCalls >= maxModelCalls {
						cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
						_, _ = sess.CancelConversation(cctx, solarisagent.RootConversationID)
						_ = syncNewMessages(cctx, "max_turns")
						ccancel()
						return &piruntime.Result{StopReason: "max_turns", Turns: modelCalls}, nil
					}
					continue watchLoop
				}
				cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
				_, _ = sess.CancelConversation(cctx, solarisagent.RootConversationID)
				_ = syncNewMessages(cctx, "aborted")
				ccancel()
				finalStatus = "idle"
				if ctx.Err() == nil {
					finalStatus, finalErrMsg = "failed", wErr.Error()
				}
				return nil, wErr
			}

			evType, _ := ev["type"].(string)
			convID, _ := ev["conversationId"].(string)
			isChild := convID != "" && convID != solarisagent.RootConversationID
			if evType != "" && evType != solarisagent.WatchEventTypeSnapshot {
				reconnects = 0
			}
			teleTracker.IngestWatchEvent(ev)

			switch evType {
			case solarisagent.WatchEventTypeTurnStarted:
				if isChild {
					live.updateWorker(convID, "running", 1)
				} else if tid, _ := ev["turnId"].(string); tid != "" {
					anchor.ObserveTurnID(tid)
				}

			case solarisagent.WatchEventTypeDelta:
				if isChild {
					continue
				}
				kind, _ := ev["kind"].(string)
				text, _ := ev["text"].(string)
				live.appendDelta(kind, text)

			case solarisagent.WatchEventTypeTool:
				callRef, _ := ev["callRef"].(string)
				info := map[string]any{
					"call_ref": callRef,
					"call_id":  ev["callId"],
					"name":     ev["name"],
					"status":   ev["status"],
				}
				if isChild {
					info["conversation_id"] = convID
					live.broadcast(LiveEvent{Type: "tool", ConversationID: convID, Data: info})
					continue
				}
				live.updateTool(callRef, info)
				if err := syncNewMessages(ctx, ""); err != nil {
					cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
					_, _ = sess.CancelConversation(cctx, solarisagent.RootConversationID)
					ccancel()
					finalStatus, finalErrMsg = "failed", err.Error()
					return nil, err
				}

			case solarisagent.WatchEventTypeToolProgress:
				callRef, _ := ev["callRef"].(string)
				info := map[string]any{
					"call_ref": callRef,
					"name":     ev["name"],
					"status":   "progress",
					"summary":  ev["summary"],
				}
				if isChild {
					info["conversation_id"] = convID
					live.broadcast(LiveEvent{Type: "tool", ConversationID: convID, Data: info})
					continue
				}
				live.updateTool(callRef, info)

			case solarisagent.WatchEventTypeTaskBoard:
				if isChild {
					continue
				}
				board := map[string]any{
					"rev":             ev["rev"],
					"active_headline": ev["activeHeadline"],
					"summary":         ev["summary"],
					"items":           ev["items"],
				}
				live.updateTaskBoard(board)
				if tb, tbErr := conv.TaskBoard(); tbErr == nil && tb != nil {
					s.cacheTaskBoard(session.ID, tb)
				}

			case solarisagent.WatchEventTypeInteraction:
				if inter, ok := ev["interaction"].(map[string]any); ok {
					live.updateInteraction(inter)
				}

			case solarisagent.WatchEventTypeCompactionStarted:
				if !isChild {
					live.setCompacting(true)
				}

			case solarisagent.WatchEventTypeCompactionSettled:
				if !isChild {
					live.setCompacting(false)
				}

			case solarisagent.WatchEventTypeUsage:
				if !usageLedger.Admit(ev) {
					continue
				}
				if ue, ok := airuntime.ParseWatchUsageEvent(ev, feature, sid); ok {
					pendingUsage.Add(airuntime.UsageTotals{
						Input:      ue.Input,
						Output:     ue.Output,
						CacheRead:  ue.CacheRead,
						CacheWrite: ue.CacheWrite,
						Reasoning:  ue.Reasoning,
						Calls:      1,
					})
					s.AIRuntime.EmitUsage(ue, nil)
				}
				if isChild {
					continue
				}
				modelCalls++
				if err := syncNewMessages(ctx, ""); err != nil {
					cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
					_, _ = sess.CancelConversation(cctx, solarisagent.RootConversationID)
					ccancel()
					finalStatus, finalErrMsg = "failed", err.Error()
					return nil, err
				}
				if maxModelCalls > 0 && modelCalls >= maxModelCalls {
					cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
					_, _ = sess.CancelConversation(cctx, solarisagent.RootConversationID)
					_ = syncNewMessages(cctx, "max_turns")
					ccancel()
					return &piruntime.Result{StopReason: "max_turns", Turns: modelCalls}, nil
				}

			case solarisagent.WatchEventTypeTurnCompleted:
				if isChild {
					live.updateWorker(convID, "completed", -1)
					continue
				}
				return handleRootCompleted(ev["output"])

			case solarisagent.WatchEventTypeTurnFailed:
				if isChild {
					live.updateWorker(convID, "failed", -1)
					slog.Warn("大组并行子巡检员轮次失败", "session", session.ID, "conversation", convID, "code", ev["code"])
					continue
				}
				code, _ := ev["code"].(string)
				details, _ := ev["details"].(map[string]any)
				res, resumed, fErr := handleRootFailed(code, details)
				if resumed {
					reconnects = 0
					continue
				}
				return res, fErr

			case solarisagent.WatchEventTypeTurnCancelled:
				if isChild {
					live.updateWorker(convID, "cancelled", -1)
					continue
				}
				return handleRootCancelled()
			}
		}
		break watchLoop
	}

	finalStatus, finalErrMsg = "failed", "Solaris 对话事件流提前结束"
	return nil, errors.New(finalErrMsg)
}

// solarisMsgToPiMessage 将 Solaris 持久化消息映射为 OpenXDR session_messages 的标准 PiMessage 结构，
// 确保 ChatConversation 历史渲染、GroupDailyTokens 预算统计与 AIUsage 热门会话查询 100% 兼容。
func solarisMsgToPiMessage(msg map[string]any, usage *airuntime.UsageTotals, stopReason string) (map[string]any, bool) {
	if msg == nil {
		return nil, false
	}
	if _, isInternalEvent := msg["event"]; isInternalEvent {
		return nil, false
	}
	role, _ := msg["role"].(string)
	ts := time.Now().UnixMilli()
	if rawAt, ok := msg["createdAt"].(string); ok {
		if parsed, err := time.Parse(time.RFC3339Nano, rawAt); err == nil {
			ts = parsed.UnixMilli()
		}
	}

	switch role {
	case "user":
		text, _ := msg["content"].(string)
		if text == "" {
			return nil, false
		}
		return map[string]any{
			"role":      "user",
			"content":   text,
			"timestamp": ts,
		}, true

	case "assistant":
		parts := make([]map[string]any, 0, 4)
		if text, _ := msg["content"].(string); strings.TrimSpace(text) != "" {
			parts = append(parts, map[string]any{
				"type": "text",
				"text": text,
			})
		}
		if rawCalls, ok := msg["toolCalls"].([]any); ok {
			for _, item := range rawCalls {
				tc, ok := item.(map[string]any)
				if !ok {
					continue
				}
				id, _ := tc["id"].(string)
				name, _ := tc["name"].(string)
				argsObj := parseToolArgsMap(tc["arguments"])
				parts = append(parts, map[string]any{
					"type":      "toolCall",
					"id":        cmp.Or(id, fmt.Sprintf("call_%d", ts)),
					"name":      name,
					"arguments": argsObj,
				})
			}
		}
		if len(parts) == 0 {
			return nil, false
		}
		out := map[string]any{
			"role":      "assistant",
			"content":   parts,
			"timestamp": ts,
		}
		if stopReason != "" {
			out["stopReason"] = stopReason
		}
		if usage != nil {
			out["usage"] = map[string]any{
				"input":      usage.Input,
				"output":     usage.Output,
				"cacheRead":  usage.CacheRead,
				"cacheWrite": usage.CacheWrite,
				"reasoning":  usage.Reasoning,
			}
		}
		return out, true

	case "tool":
		callID, _ := msg["callId"].(string)
		callRef, _ := msg["callRef"].(string)
		name, _ := msg["name"].(string)
		content, _ := msg["content"].(string)
		isErr, _ := msg["isError"].(bool)
		out := map[string]any{
			"role":       "toolResult",
			"toolCallId": cmp.Or(callID, callRef),
			"toolName":   name,
			"isError":    isErr,
			"timestamp":  ts,
			"content": []map[string]any{{
				"type": "text",
				"text": content,
			}},
		}
		return out, true

	default:
		return nil, false
	}
}

func parseToolArgsMap(raw any) map[string]any {
	switch v := raw.(type) {
	case map[string]any:
		return v
	case string:
		var m map[string]any
		if json.Unmarshal([]byte(v), &m) == nil && m != nil {
			return m
		}
	}
	return map[string]any{}
}

func legacyHistoryDigest(messages []json.RawMessage) string {
	// 从最新一条往前取，超出上限即停，保留离当前最近的上下文。
	const maxChars = 6000
	var lines []string
	size := 0
	for _, raw := range slices.Backward(messages) {
		var m struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		}
		if json.Unmarshal(raw, &m) != nil || (m.Role != "user" && m.Role != "assistant") {
			continue
		}
		text := extractPiText(m.Content)
		if text == "" {
			continue
		}
		line := fmt.Sprintf("[%s] %s\n", m.Role, text)
		if size+len(line) > maxChars {
			break
		}
		size += len(line)
		lines = append(lines, line)
	}
	slices.Reverse(lines)
	return strings.TrimSpace(strings.Join(lines, ""))
}

func extractPiText(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s)
	}
	var parts []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if json.Unmarshal(raw, &parts) != nil {
		return ""
	}
	var out []string
	for _, p := range parts {
		if p.Type == "text" && strings.TrimSpace(p.Text) != "" {
			out = append(out, strings.TrimSpace(p.Text))
		}
	}
	return strings.Join(out, "\n")
}

func isTransientSessionOpenErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{
		"session-already-open",
		"already open",
		"session-busy",
		"busy",
		"locked",
		"canceled",
		"cancelled",
		"deadline exceeded",
		"server-closed",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}
