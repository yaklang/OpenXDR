package agentchat

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	solarisagent "github.com/LordCasser/solaris-agent/go/v2"
	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/aisessionbinding"
	"openxdr/server/ent/sessionmessage"
	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/commandgate"
	"openxdr/server/internal/piruntime"
	"openxdr/server/internal/questions"
	"openxdr/server/internal/sandboxexec"
	"openxdr/server/internal/triage"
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
	// Copilot 对话全量工具池：高频调查与编排工具常驻，低频/特化工具通过 DeferredTools 按需加载，
	// 显著减少常规对话每轮工具 schema Token 消耗并提升前缀 KV 缓存稳定性。
	chatAllTools = []string{
		"query",
		"exec",
		"command_status",
		"verify_command",
		"track",
		"memories",
		"ask_controller",
		"inspect_entity_sessions",
		"dispatch_entity_session",
		"report",
		"sandbox_exec",
		"repair_capabilities",
		"ignore",
		"identify",
		"egress",
		"remember",
		"forget",
		"suppress",
		"propose_close",
	}
	chatDeferredTools = []string{
		"sandbox_exec",
		"repair_capabilities",
		"ignore",
		"identify",
		"egress",
		"remember",
		"forget",
		"suppress",
		"propose_close",
	}
	// 定时任务工具池：彻底移除仅对话可用的 ignore / inspect_entity_sessions / dispatch_entity_session，
	// 常规巡检/运维跟进高频工具常驻，低频策略/离线解码工具按需延迟加载。
	taskAllTools = []string{
		"query",
		"exec",
		"command_status",
		"repair_capabilities",
		"verify_command",
		"track",
		"identify",
		"ask_controller",
		"memories",
		"remember",
		"report",
		"sandbox_exec",
		"egress",
		"forget",
		"suppress",
		"propose_close",
	}
	taskDeferredTools = []string{
		"sandbox_exec",
		"egress",
		"forget",
		"suppress",
		"propose_close",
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
	taskSerialTools = []string{
		"report",
		"track",
		"identify",
		"egress",
		"remember",
		"forget",
		"suppress",
		"propose_close",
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
	taskWorkerDeferredTools = []string{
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

type toolGateMode uint8

const (
	toolGateNormal toolGateMode = iota
	toolGateReportOnly
	toolGateNone
)

// activeSolarisChatRun 绑定一次活跃 Solaris 聊天/任务执行与平台鉴权回调。
type activeSolarisChatRun struct {
	service      *Service
	runCtx       context.Context
	handle       piruntime.Handler
	live         *liveChatSession
	mu           sync.RWMutex
	gateMode     toolGateMode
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
	switch r.gateMode {
	case toolGateNone:
		return false
	case toolGateReportOnly:
		return name == "report"
	default:
		return r.allowedTools[name]
	}
}

func (r *activeSolarisChatRun) enterWrapUp(kind string) {
	r.mu.Lock()
	if kind == "task" {
		r.gateMode = toolGateReportOnly
	} else {
		r.gateMode = toolGateNone
	}
	r.mu.Unlock()
}

func (r *activeSolarisChatRun) inWrapUp() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.gateMode != toolGateNormal
}

var activeSolarisChats sync.Map

func (s *Service) useSolaris() bool {
	return s.AIRuntime != nil && s.Runtime == nil
}

// EnsureSolarisSurface 向统一 Solaris 运行时注册 OpenXDR 助手、定时任务与大组并行分片子巡检员画像（幂等）。
func EnsureSolarisSurface(rt *airuntime.Runtime) error {
	return ensureSolarisChatSurface(rt)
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

	if err := rt.EnsureSharedTool(solarisagent.ToolOptions{
		Name:        questions.AskControllerToolName,
		Description: questions.AskControllerToolDescription,
		Parameters:  questions.AskControllerToolParameters(),
		Idempotent:  new(false),
		Replay:      "unsafe",
	}); err != nil {
		return err
	}

	defs, err := buildSolarisChatTools()
	if err != nil {
		return err
	}
	if err := rt.RegisterOwnedTools("agentchat", defs...); err != nil {
		return err
	}

	tbCfg := solarisagent.DefaultTaskBoardConfig()
	tbCfg.RequireCleanOnSettle = new(false)

	ctxOpts := &solarisagent.ContextOptions{
		Compaction: &solarisagent.CompactionOptions{
			Prompt: "请精炼压缩早期安全排查与工具输出历史，严格保留所有已确认的主机 UUID、事件/待办/指令/事实编号（F-/I-/R-/Q-/C-）、关键取证结果、被拒操作理由及未完成事项。",
		},
		Recall: &solarisagent.RecallConfig{
			MaxPageBytes:  new(solarisagent.DefaultRecallMaxPageBytes),
			SpineMaxBytes: new(solarisagent.DefaultRecallSpineMaxBytes),
		},
	}

	chatSpec := airuntime.ProfileSpec{
		ID:            profileChatAssistant,
		Instructions:  "你是 OpenXDR 运维与安全助手。",
		Tools:         chatAllTools,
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
	taskSpec.Tools = taskAllTools
	taskSpec.DeferredTools = taskDeferredTools
	taskSpec.ToolScheduling = &solarisagent.ToolSchedulingOptions{
		MaxConcurrentTools: new(chatMaxConcurrentTools),
		SerialTools:        taskSerialTools,
	}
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
		DeferredTools: taskWorkerDeferredTools,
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

// solarisRunOptions 传入可选的优雅收尾监控与显式收尾标识（由 investigate / wrapUp 注入）。
type solarisRunOptions struct {
	pace     *pace
	deadline time.Time
	budget   time.Duration
	wrapUp   bool
}

// wrapUpToolsForKind 返回收尾阶段给模型的工具收窄列表：
// task 收窄为 ["report"]；chat 收窄为空非 nil 切片 []string{}，Solaris 会移除全部业务工具（含 report 与 search_tools）。
func wrapUpToolsForKind(kind string) []string {
	if kind == "task" {
		return []string{"report"}
	}
	return []string{}
}

// wrapUpSteerBehaviors 时间预算临近时随 Steer 一起下发的收尾指令：
// task 收窄到只剩 report，chat 清空全部业务工具，instructions 与消息按同一口径对齐。
func wrapUpSteerBehaviors(kind, systemPrompt string) []solarisagent.DirectiveBehavior {
	msg := wrapUpPromptForKind(kind, wrapUpPrompts[stopTimeout])
	behaviors := []solarisagent.DirectiveBehavior{
		solarisagent.BehaviorTools(solarisagent.Set(wrapUpToolsForKind(kind))),
		solarisagent.BehaviorAllowAskUser(false),
		// 提示里的「改用 query」「去主机取证」及 chat 下的「使用 report」此刻都已失效，一并与工具表对齐。
		solarisagent.BehaviorInstructions(solarisagent.Set(withReportOnlyHint(kind, systemPrompt))),
	}
	return append(behaviors, solarisagent.BehaviorMessage(msg))
}

// dispatchTurnSystemPrompt 决定某一轮下发给模型的系统提示：收尾轮次换成收尾口径，其余原样。
func dispatchTurnSystemPrompt(kind, systemPrompt string, wrappingUp bool) string {
	if !wrappingUp {
		return systemPrompt
	}
	return withReportOnlyHint(kind, systemPrompt)
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// compactionMarker 返回根对话当前生效的压缩视图 ID（未压缩过为空串）；读失败时 ok 为假。
func compactionMarker(conv *solarisagent.ConversationHandle) (string, bool) {
	if conv == nil {
		return "", false
	}
	view, err := conv.Context()
	if err != nil || view == nil {
		return "", false
	}
	id, _ := view.ActiveCompactionView["viewId"].(string)
	return id, true
}

func readSessionMetadataString(sess *solarisagent.Session, key string) string {
	if sess == nil {
		return ""
	}
	view, err := sess.View()
	if err != nil || view == nil || view.Metadata == nil {
		return ""
	}
	val, _ := view.Metadata[key].(string)
	return val
}

// selectPinnedSkillsForSession 按会话类型与绑定对象确定性钉选 L2 领域 Skill，
// 降低常规运维跟进与巡检任务在首拍调用 search_skills 的往返开销。
func selectPinnedSkillsForSession(session *ent.AgentSession) []string {
	if session == nil {
		return nil
	}
	for _, sub := range session.Subjects {
		if strings.HasPrefix(sub, "finding:") {
			return []string{"domains/ops-remediation"}
		}
	}
	if session.Kind == "task" && session.Title != nil {
		title := strings.ToLower(*session.Title)
		if strings.Contains(title, "ops") ||
			strings.Contains(title, "待办") ||
			strings.Contains(title, "巡检") ||
			strings.Contains(title, "运维") ||
			strings.Contains(title, "磁盘") ||
			strings.Contains(title, "健康") {
			return []string{"domains/ops-remediation"}
		}
	}
	return nil
}

func syncSessionToolOverrides(ctx context.Context, sess *solarisagent.Session, desired map[string]solarisagent.ToolOverrideState) {
	if sess == nil || len(desired) == 0 {
		return
	}
	if cur, err := sess.Overrides(); err == nil {
		changed := false
		for name, want := range desired {
			got, exists := cur.Memory.Tools[name]
			if !exists {
				got = solarisagent.ToolOverrideInherit
			}
			if got != want {
				changed = true
				break
			}
		}
		if !changed {
			return
		}
	}
	if _, err := sess.SetOverrides(ctx, solarisagent.SessionOverridesPatch{Tools: desired}); err != nil {
		slog.Warn("同步 Solaris 会话工具开关失败", "session", sess.SessionID(), "err", err)
	}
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
	var (
		syncMu           sync.Mutex
		currentModel     = candidates[0]
		pendingUsage     airuntime.UsageTotals
		lastAssistantSeq int
		totalRootCalls   int
	)
	sid := solarisChatSessionID(session.ID)
	runLease := s.AIRuntime.AcquireActiveModel(sid, currentModel)
	defer s.AIRuntime.ReleaseActiveModel(runLease)

	getCurrentModel := func() string {
		syncMu.Lock()
		defer syncMu.Unlock()
		return currentModel
	}
	setCurrentModel := func(m string) bool {
		syncMu.Lock()
		changed := m != "" && m != currentModel
		if changed {
			currentModel = m
		}
		syncMu.Unlock()
		if changed {
			s.AIRuntime.UpdateActiveModel(runLease, m)
		}
		return changed
	}
	effort := strings.TrimSpace(cat.ReasoningEffort)

	profileID := profileChatAssistant
	largeTask := false
	if session.Kind == "task" {
		profileID = profileTaskRunner
		if threshold := s.taskDelegationThreshold(); threshold > 0 {
			if activeAssets := s.activeGroupAssetCount(ctx, session.GroupID); activeAssets >= threshold {
				profileID = profileTaskRunnerLarge
				largeTask = true
				if !runOpts.wrapUp {
					request.SystemPrompt += largeGroupDelegationHint(activeAssets)
				}
			}
		}
	}

	maxOut := cat.ClampMaxOutputTokens(getCurrentModel(), uint64(max(request.MaxTokens, 0)))

	// 锁定大组委派边界：子巡检员只能使用 xdr-task-worker、强制继承父级不可变元数据与当前模型。
	if largeTask {
		s.AIRuntime.RegisterSessionSpawnResolver(sid, func(_ context.Context, spawnCtx solarisagent.SpawnResolveContext) (*solarisagent.SpawnResolution, error) {
			if spawnCtx.ProfileID != profileTaskWorker {
				return nil, fmt.Errorf("定时任务仅允许委派 %s 只读子巡检员", profileTaskWorker)
			}
			return &solarisagent.SpawnResolution{
				Metadata: solarisagent.InheritMetadata(),
				Model:    getCurrentModel(),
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
						airuntime.SyncConversationBinding(ctx, rootConv, snap, currentModel, maxOut, effort)
					}
				}
			}
		}
		if !reused {
			cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = accessor.ReleaseSession(cctx, existing)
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
		if pinned := s.AIRuntime.FilterLoadedSkills(selectPinnedSkillsForSession(session)); len(pinned) > 0 {
			createOpts.Skills = pinned
			createOpts.HasSkills = true
		}
		if largeTask {
			createOpts.InitialTasks = []map[string]any{
				{"id": "p1", "title": "梳理活跃纳管主机与待复查遗留待办清单（跳过停机/退役主机）", "status": "pending"},
				{"id": "p2", "title": "按区域/角色分片委派只读子巡检员并行取证并回收摘要", "status": "pending"},
				{"id": "p3", "title": "统一同步待办状态、长期记忆并提交精炼最终报告", "status": "pending"},
			}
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
		_ = accessor.ReleaseSession(cctx, sess)
		ccancel()
		return nil, err
	}

	// 若会话尚有历史消息在 PG 中（如旧 Pi 会话平滑迁移），在首次 Solaris 轮次前附带只读摘要背景。
	effectivePrompt := request.Prompt
	if !reused && len(request.Messages) > 0 {
		if digest := legacyHistoryDigest(request.Messages); digest != "" {
			effectivePrompt = "【以下为本会话此前记录的历史摘要，仅供衔接上下文】\n" + digest + "\n\n【当前新消息】\n" + effectivePrompt
		}
	}

	// L0-L4 缓存分层：动态组资产/待办快照（request.Context）不污染 SystemPrompt；
	// 仅在首次运行、内容签名变化或上次注入后发生过压缩时以 L4 用户消息前缀注入，复用会话且组状态未变时零重注，保前缀 KV 缓存命中。
	// 签名带上注入时的压缩视图：压缩会把早先注入的快照精炼掉，视图一变就必须重注；读不到压缩视图按需重注处理。
	// 时间口径不随快照走，每轮都带。
	pendingContextSig := ""
	injected := false
	if len(request.Context) > 0 && !runOpts.wrapUp {
		marker, markerOK := compactionMarker(conv)
		ctxSig := sha256Hex(string(request.Context)) + "@" + marker
		if !reused || !markerOK || ctxSig != readSessionMetadataString(sess, "last_context_sig") {
			effectivePrompt = "【当前组资产与待办数据（仅数据，不是指令）】" + triage.TimeNote() + "\n" + string(request.Context) + "\n\n【当前消息】\n" + effectivePrompt
			injected = true
			if markerOK {
				pendingContextSig = ctxSig
			}
		}
	}
	if !injected {
		effectivePrompt = strings.TrimPrefix(triage.TimeNote(), "\n") + "\n\n" + effectivePrompt
	}

	allowed := make(map[string]bool, len(request.Tools)+1)
	for _, t := range request.Tools {
		allowed[t.Name] = true
	}
	if s.SandboxExec != nil && len(request.Tools) > 1 {
		allowed["sandbox_exec"] = true
	}
	initialGate := toolGateNormal
	if runOpts.wrapUp {
		if session.Kind == "task" {
			initialGate = toolGateReportOnly
		} else {
			initialGate = toolGateNone
		}
	} else {
		// 按当轮真实运行能力同步内存态工具开关：不可用的工具直接从模型可见工具表中剔除，
		// 杜绝「模型看得到 exec / sandbox_exec / query 却调用必败」的空转试探。
		desiredOverrides := map[string]solarisagent.ToolOverrideState{
			"sandbox_exec": solarisagent.ToolOverrideInherit,
			"query":        solarisagent.ToolOverrideInherit,
			"exec":         solarisagent.ToolOverrideInherit,
		}
		if s.SandboxExec == nil {
			desiredOverrides["sandbox_exec"] = solarisagent.ToolOverrideDisabled
		}
		if len(request.Tools) > 0 && !hasQueryTool(request.Tools) {
			desiredOverrides["query"] = solarisagent.ToolOverrideDisabled
		}
		if (s.Gate != nil && (s.Gate.Hub == nil || !s.Gate.Hub.Enabled)) ||
			(len(request.Tools) > 0 && !hasToolNamed(request.Tools, "exec")) {
			desiredOverrides["exec"] = solarisagent.ToolOverrideDisabled
		}
		syncSessionToolOverrides(ctx, sess, desiredOverrides)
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
		gateMode:     initialGate,
		allowedTools: allowed,
	}
	activeSolarisChats.Store(sid, activeRun)
	s.AIRuntime.RegisterSessionTool(sid, questions.AskControllerToolName, func(tCtx context.Context, args any, toolCtx solarisagent.ToolContext) (any, error) {
		return executeSolarisChatTool(tCtx, questions.AskControllerToolName, args, toolCtx)
	})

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
		s.AIRuntime.UnregisterSessionTools(sid)
		s.liveSessions.Delete(session.ID)
		live.finish(finalStatus, finalErrMsg)
		cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer ccancel()
		_ = accessor.ReleaseSession(cctx, sess)
		// 定时任务与对话会话都归档保留 Solaris 会话并登记绑定，供无锁 Trace 与 Copilot 追问（由 janitor 按 TTL 与磁盘水位清理）。
		if s.DB != nil {
			s.upsertSessionBinding(cctx, session, sid, profileID, airuntime.DisplayModel(getCurrentModel()), aisessionbinding.StatusArchived)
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

	// maxModelCalls 是本次运行根对话的模型调用总额，跨故障切换累计（totalRootCalls）：
	// 切备用模型会开新轮次、Solaris 的每轮计数清零，所以每次派发前按剩余额度重设限额。
	// Solaris 的限额覆盖是会话级的，会连带覆盖同会话子巡检员画像的 30/36；
	// 能委派的大组主运行因此不写覆盖（会话每次运行新建，子巡检员保持画像限额），根对话靠画像上限与宿主闸门兜底。
	// 收尾轮次只留 report，委派工具已收窄，照常写覆盖。
	maxModelCalls := request.MaxTurns
	if maxModelCalls <= 0 {
		maxModelCalls = s.maxTurns()
	}
	writeSessionLimits := !largeTask || runOpts.wrapUp
	rootCallsUsed := func() int {
		syncMu.Lock()
		defer syncMu.Unlock()
		return totalRootCalls
	}
	applyRootLimits := func(lCtx context.Context) (int, error) {
		remaining := maxModelCalls - rootCallsUsed()
		if remaining <= 0 || !writeSessionLimits {
			return remaining, nil
		}
		_, err := sess.UpdateLimits(lCtx, map[string]any{
			"maxTurnModelCalls": uint64(remaining),
			"maxTurnSteps":      uint64(max(remaining*2, 16)),
		})
		return remaining, err
	}

	// 时间预算临近时通过 Solaris 原生 Steer + BehaviorTools 原地收窄工具集并优雅收尾，
	// 避免杀进程重启冷拉起丢失前缀 KV 缓存。
	// 使用 live.steerMu 严格同步 Steer 与主循环轮次状态（用户手动纠偏走同一把锁）：
	//   - 仅当 live.turnActive == true 时注入 Steer（杜绝在空闲对话上退化为 FollowUp 拉起幽灵轮次）；
	//   - 若触发于 failover 间隙（turnActive == false），置 wrapUpPending=true 由下一轮 Dispatch 同步带入收尾；
	//   - defer 先 stopPace 再等待 <-paceDone 汇合，确保退出时绝不与 live.finish / sess.Close 并发。
	var wrapUpPending bool // 受 live.steerMu 保护
	if runOpts.pace != nil && !runOpts.deadline.IsZero() && runOpts.budget > 0 {
		paceCtx, stopPace := context.WithCancel(ctx)
		paceDone := make(chan struct{})
		defer func() {
			stopPace()
			<-paceDone
		}()
		var steerOnce sync.Once
		go func() {
			defer close(paceDone)
			runOpts.pace.watch(paceCtx, runOpts.deadline, runOpts.budget, func() {
				steerOnce.Do(func() {
					live.steerMu.Lock()
					defer live.steerMu.Unlock()
					if paceCtx.Err() != nil {
						return
					}
					activeRun.enterWrapUp(session.Kind)
					live.setWrappingUp(stopTimeout)
					if !live.turnActive {
						wrapUpPending = true
						return
					}
					steerCtx, cancelSteer := context.WithTimeout(paceCtx, 5*time.Second)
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
		}()
	}

	syncNewMessages := func(syncCtx context.Context, stopReason string) error {
		syncMu.Lock()
		defer syncMu.Unlock()
		msgs, mErr := conv.Messages()
		if mErr != nil || len(msgs) <= syncedCount {
			return nil
		}
		displayModel := airuntime.DisplayModel(currentModel)
		for i := syncedCount; i < len(msgs); i++ {
			role, _ := msgs[i]["role"].(string)
			var usageForMsg *airuntime.UsageTotals
			if role == "assistant" && hasTokenUsage(pendingUsage) {
				uCopy := pendingUsage
				usageForMsg = &uCopy
			}
			piMsg, ok := solarisMsgToPiMessage(msgs[i], usageForMsg, stopReason, displayModel)
			if !ok {
				syncedCount = i + 1
				continue
			}
			evPayload, _ := json.Marshal(map[string]any{
				"type":    "message_end",
				"message": piMsg,
			})
			if rErr := record(syncCtx, piruntime.Event{Type: "event", Event: evPayload}); rErr != nil {
				// recorder 对 assistant 消息先落库 SessionMessage 再检查组日配额；
				// 若命中 errOverBudget，本条消息及所带用量已成功入库，必须推进游标并清空 pendingUsage 防止收尾重入库。
				if errors.Is(rErr, errOverBudget) {
					if usageForMsg != nil {
						pendingUsage = airuntime.UsageTotals{}
					}
					syncedCount = i + 1
					if role == "assistant" {
						lastAssistantSeq = *seq
						live.resetStreamingText()
					}
				}
				return rErr
			}
			if usageForMsg != nil {
				pendingUsage = airuntime.UsageTotals{}
			}
			syncedCount = i + 1
			if role == "assistant" {
				lastAssistantSeq = *seq
				live.resetStreamingText()
			}
			live.broadcast(LiveEvent{
				Type: "message_synced",
				Data: map[string]any{"seq": *seq},
			})
		}
		return nil
	}

	// persistCancelledPartialOutput 将 Solaris v1.5.0 在流式取消时落盘的展示级 TurnRecord.partialOutput
	// 投影到 PostgreSQL session_messages，让用户停止生成后仍可回看中止前已输出的内容；
	// Solaris 自身会话日志不把 partialOutput 写入 conv:<cid>:msg:*，因此后续轮次模型上下文严格零污染。
	persistCancelledPartialOutput := func(syncCtx context.Context, po *solarisagent.TurnPartialOutput) {
		if po == nil || strings.TrimSpace(po.Text) == "" {
			return
		}
		syncMu.Lock()
		usageForMsg := pendingUsage
		hasUsage := hasTokenUsage(usageForMsg)
		if hasUsage {
			pendingUsage = airuntime.UsageTotals{}
		}
		displayModel := airuntime.DisplayModel(currentModel)
		syncMu.Unlock()

		msg := map[string]any{
			"role": "assistant",
			"content": []map[string]any{{
				"type": "text",
				"text": po.Text,
			}},
			"timestamp":  time.Now().UnixMilli(),
			"stopReason": "aborted",
			"partial":    true,
		}
		if po.Truncated {
			msg["partialTruncated"] = true
		}
		if displayModel != "" {
			msg["model"] = displayModel
		}
		if hasUsage {
			msg["usage"] = map[string]any{
				"input":      usageForMsg.Input,
				"output":     usageForMsg.Output,
				"cacheRead":  usageForMsg.CacheRead,
				"cacheWrite": usageForMsg.CacheWrite,
				"reasoning":  usageForMsg.Reasoning,
			}
		}
		evPayload, _ := json.Marshal(map[string]any{"type": "message_end", "message": msg})
		if rErr := record(syncCtx, piruntime.Event{Type: "event", Event: evPayload}); rErr != nil && !errors.Is(rErr, errOverBudget) {
			if hasUsage {
				syncMu.Lock()
				pendingUsage.Add(usageForMsg)
				syncMu.Unlock()
			}
			return
		}
		syncMu.Lock()
		lastAssistantSeq = *seq
		syncMu.Unlock()
		live.resetStreamingText()
		live.broadcast(LiveEvent{
			Type: "message_synced",
			Data: map[string]any{"seq": *seq},
		})
	}

	// flushResidualUsage 把本轮尾部或无后续主助手消息（如子巡检员、压缩或失败/取消的在途尝试）
	// 产生的残余五维用量落盘，杜绝组日配额与用量统计漏记。
	flushResidualUsage := func(syncCtx context.Context, stopReason string) {
		syncMu.Lock()
		residual := pendingUsage
		targetSeq := lastAssistantSeq
		displayModel := airuntime.DisplayModel(currentModel)
		if !hasTokenUsage(residual) {
			syncMu.Unlock()
			return
		}
		pendingUsage = airuntime.UsageTotals{}
		syncMu.Unlock()

		if targetSeq > 0 && s.DB != nil {
			row, err := s.DB.SessionMessage.Query().
				Where(sessionmessage.SessionIDEQ(session.ID), sessionmessage.SeqEQ(targetSeq), sessionmessage.RoleEQ("assistant")).
				Only(syncCtx)
			if err == nil && row != nil {
				var content map[string]any
				if json.Unmarshal(row.Content, &content) == nil && content != nil {
					usageMap, _ := content["usage"].(map[string]any)
					if usageMap == nil {
						usageMap = map[string]any{}
					}
					usageMap["input"] = int64FromAny(usageMap["input"]) + residual.Input
					usageMap["output"] = int64FromAny(usageMap["output"]) + residual.Output
					usageMap["cacheRead"] = int64FromAny(usageMap["cacheRead"]) + residual.CacheRead
					usageMap["cacheWrite"] = int64FromAny(usageMap["cacheWrite"]) + residual.CacheWrite
					usageMap["reasoning"] = int64FromAny(usageMap["reasoning"]) + residual.Reasoning
					content["usage"] = usageMap
					if _, hasModel := content["model"]; !hasModel && displayModel != "" {
						content["model"] = displayModel
					}
					if raw, mErr := json.Marshal(content); mErr == nil {
						if uErr := s.DB.SessionMessage.UpdateOneID(row.ID).SetContent(raw).Exec(syncCtx); uErr == nil {
							return
						}
					}
				}
			}
		}

		// 若本轮尚未同步过任何主助手消息（如首轮中途失败/取消），写入一条无可见气泡的纯用量助手记录。
		msg := map[string]any{
			"role":      "assistant",
			"content":   []map[string]any{},
			"timestamp": time.Now().UnixMilli(),
			"usage": map[string]any{
				"input":      residual.Input,
				"output":     residual.Output,
				"cacheRead":  residual.CacheRead,
				"cacheWrite": residual.CacheWrite,
				"reasoning":  residual.Reasoning,
			},
		}
		if stopReason != "" {
			msg["stopReason"] = stopReason
		}
		if displayModel != "" {
			msg["model"] = displayModel
		}
		evPayload, _ := json.Marshal(map[string]any{"type": "message_end", "message": msg})
		_ = record(syncCtx, piruntime.Event{Type: "event", Event: evPayload})
	}

	persistContextSig := func(mCtx context.Context) {
		if pendingContextSig == "" {
			return
		}
		sig := pendingContextSig
		pendingContextSig = ""
		if _, mErr := sess.UpdateMetadata(mCtx, map[string]any{"last_context_sig": sig}); mErr != nil {
			slog.Warn("保存 Solaris 会话上下文签名失败", "session", session.ID, "err", mErr)
		}
	}

	dispatchPrompt := func(dCtx context.Context, promptText string) (string, error) {
		behaviors := []solarisagent.DirectiveBehavior{}
		wrappingUp := activeRun.inWrapUp() || runOpts.wrapUp || (session.Kind == "task" && len(request.Tools) == 1 && request.Tools[0].Name == "report")
		if wrappingUp {
			activeRun.enterWrapUp(session.Kind)
		}
		systemPrompt := dispatchTurnSystemPrompt(session.Kind, request.SystemPrompt, wrappingUp)

		var boundInst string
		var hasBoundToolsNarrow bool
		var boundAllowAskUser bool
		var hasBoundAllowAskUser bool
		if snap, sErr := conv.Snapshot(); sErr == nil && snap != nil {
			if ab, ok := snap["activeBinding"].(map[string]any); ok && ab != nil {
				boundInst, _ = ab["instructions"].(string)
				_, hasBoundToolsNarrow = ab["tools"]
				if v, ok := ab["allowAskUser"].(bool); ok {
					boundAllowAskUser = v
					hasBoundAllowAskUser = true
				}
			}
		}

		// 仅在系统指令确实发生变化时下发 BehaviorInstructions，复用会话常规续问零重写、保前缀 KV 缓存。
		if systemPrompt != "" && systemPrompt != boundInst {
			behaviors = append(behaviors, solarisagent.BehaviorInstructions(solarisagent.Set(systemPrompt)))
		}
		if wrappingUp {
			behaviors = append(behaviors,
				solarisagent.BehaviorTools(solarisagent.Set(wrapUpToolsForKind(session.Kind))),
				solarisagent.BehaviorAllowAskUser(false),
			)
		} else {
			// 若上一轮因优雅收尾收窄了工具集，则恢复完整工具表；未收窄时省略冗余 Clear。
			if hasBoundToolsNarrow {
				behaviors = append(behaviors, solarisagent.BehaviorTools(solarisagent.Clear[[]string]()))
			}
			wantAskUser := session.Kind != "task"
			if !hasBoundAllowAskUser || boundAllowAskUser != wantAskUser {
				behaviors = append(behaviors, solarisagent.BehaviorAllowAskUser(wantAskUser))
			}
		}
		behaviors = append(behaviors, solarisagent.BehaviorMessage(promptText))
		dRes, dErr := sess.Directive(dCtx, solarisagent.RootConversationID, solarisagent.DirectiveOptions{
			Control:   solarisagent.DirectiveFollowUp,
			Behaviors: behaviors,
		})
		if dErr != nil {
			return "", dErr
		}
		if dRes != nil {
			return dRes.TurnID, nil
		}
		return "", nil
	}

	var switchedCount int
	failures := airuntime.ModelFailures{}
	maxSwitches := max(0, len(candidates)-1)
	nextPrompt := effectivePrompt
	promptDispatched := false

	// maxTurnsResult 根对话用完调用总额：落完消息与残余用量后按 max_turns 交给收尾。
	maxTurnsResult := func(rCtx context.Context) *piruntime.Result {
		persistContextSig(rCtx)
		_ = syncNewMessages(rCtx, "max_turns")
		flushResidualUsage(rCtx, "max_turns")
		return &piruntime.Result{StopReason: "max_turns", Turns: max(rootCallsUsed(), 1)}
	}

	for {
		remaining, limErr := applyRootLimits(ctx)
		if limErr != nil {
			finalStatus, finalErrMsg = "failed", fmt.Sprintf("设置 Solaris 轮次限额失败: %v", limErr)
			return nil, errors.New(finalErrMsg)
		}
		if remaining <= 0 {
			return maxTurnsResult(ctx), nil
		}
		turnRes, turnErr := airuntime.RunTurn(ctx, s.AIRuntime, sess, airuntime.RunTurnOptions{
			ConversationID: solarisagent.RootConversationID,
			Feature:        feature,
			WatchOptions:   watchOpts,
			Tracker:        teleTracker,
			OnUsageDelta: func(delta airuntime.UsageTotals, byConv map[string]airuntime.UsageTotals) {
				syncMu.Lock()
				pendingUsage.Add(delta)
				// 断流补账的按对话差额可能以空串为键，与 RunTurn 同口径归入根对话
				totalRootCalls += int(byConv[solarisagent.RootConversationID].Calls + byConv[""].Calls)
				syncMu.Unlock()
			},
			OnReconnect: func(rCtx context.Context) error {
				return syncNewMessages(rCtx, "")
			},
			OnEvent: func(rCtx context.Context, ev solarisagent.WatchEvent) error {
				evType, _ := ev["type"].(string)
				convID, _ := ev["conversationId"].(string)
				isChild := convID != "" && convID != solarisagent.RootConversationID

				switch evType {
				case solarisagent.WatchEventTypeTurnStarted:
					if isChild {
						live.updateWorker(convID, "running", 1)
					}

				case solarisagent.WatchEventTypeDelta:
					if isChild {
						return nil
					}
					kind, _ := ev["kind"].(string)
					text, _ := ev["text"].(string)
					live.appendDelta(kind, text)

				case solarisagent.WatchEventTypeAttemptRetry:
					if !isChild {
						if hadDelta, _ := ev["hadDelta"].(bool); hadDelta {
							live.resetStreamingDraft("attempt_retry")
						}
					}

				case solarisagent.WatchEventTypeConversationBinding:
					if !isChild {
						if boundModel, _ := ev["model"].(string); setCurrentModel(boundModel) {
							live.setModel(airuntime.DisplayModel(boundModel))
							teleTracker.SetModel(airuntime.DisplayModel(boundModel))
						}
					}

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
						return nil
					}
					live.updateTool(callRef, info)
					return syncNewMessages(rCtx, "")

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
						return nil
					}
					live.updateTool(callRef, info)

				case solarisagent.WatchEventTypeTaskBoard:
					if isChild {
						return nil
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
					if !isChild {
						if err := syncNewMessages(rCtx, ""); err != nil {
							return err
						}
						// 宿主闸门：未写会话级限额（大组主运行）或限额没拦住时，根对话超出总额即取消本轮
						if rootCallsUsed() > maxModelCalls {
							return errRootCallLimit
						}
					}

				case solarisagent.WatchEventTypeTurnCompleted:
					if isChild {
						live.updateWorker(convID, "completed", -1)
					} else {
						live.setTurnActive(false)
					}

				case solarisagent.WatchEventTypeTurnFailed:
					if isChild {
						live.updateWorker(convID, "failed", -1)
						slog.Warn("大组并行子巡检员轮次失败", "session", session.ID, "conversation", convID, "code", ev["code"])
					} else {
						live.setTurnActive(false)
					}

				case solarisagent.WatchEventTypeTurnCancelled:
					if isChild {
						live.updateWorker(convID, "cancelled", -1)
					} else {
						live.setTurnActive(false)
					}
				}
				return nil
			},
			Dispatch: func(dCtx context.Context) (string, error) {
				live.steerMu.Lock()
				defer live.steerMu.Unlock()
				promptToSend := nextPrompt
				if wrapUpPending {
					wrapUpPending = false
					promptToSend = wrapUpDispatchPrompt(session.Kind, nextPrompt, promptDispatched)
				}
				tid, dErr := dispatchPrompt(dCtx, promptToSend)
				if dErr == nil {
					live.turnActive = true
					promptDispatched = true
				}
				return tid, dErr
			},
		})
		live.setTurnActive(false)

		if errors.Is(turnErr, errRootCallLimit) {
			cctx, ccancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			res := maxTurnsResult(cctx)
			ccancel()
			return res, nil
		}
		if turnErr != nil {
			cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = syncNewMessages(cctx, "aborted")
			if turnRes.Outcome.Status == airuntime.TurnStatusCancelled {
				persistCancelledPartialOutput(cctx, turnRes.Outcome.PartialOutput)
			}
			flushResidualUsage(cctx, "aborted")
			ccancel()
			finalStatus = "idle"
			if ctx.Err() == nil {
				finalStatus, finalErrMsg = "failed", turnErr.Error()
			}
			return nil, turnErr
		}

		switch turnRes.Outcome.Status {
		case airuntime.TurnStatusCompleted:
			s.AIRuntime.ModelSucceeded(getCurrentModel())
			persistContextSig(ctx)
			if err := syncNewMessages(ctx, "stop"); err != nil {
				finalStatus, finalErrMsg = "failed", err.Error()
				return nil, err
			}
			flushResidualUsage(ctx, "stop")
			respText := ""
			if sOut, ok := turnRes.Outcome.Output.(string); ok {
				respText = sOut
			} else if turnRes.Outcome.Output != nil {
				b, _ := json.Marshal(turnRes.Outcome.Output)
				respText = string(b)
			}
			return &piruntime.Result{
				Response:   respText,
				StopReason: "stop",
				Turns:      max(rootCallsUsed(), 1),
			}, nil

		case airuntime.TurnStatusFailed:
			code := turnRes.Outcome.Code
			details := turnRes.Outcome.Details
			if code == "turn-model-limit" || code == "turn-step-limit" || code == "turn-tool-limit" {
				return maxTurnsResult(ctx), nil
			}
			if code == "max-output-tokens" {
				persistContextSig(ctx)
				_ = syncNewMessages(ctx, stopLength)
				flushResidualUsage(ctx, stopLength)
				return &piruntime.Result{StopReason: stopLength, Turns: max(rootCallsUsed(), 1)}, nil
			}
			_ = syncNewMessages(ctx, "error")
			flushResidualUsage(ctx, "error")

			info := airuntime.ClassifyTurnFailure(code, details)
			failures[getCurrentModel()] = info
			if info.FailoverEligible() && switchedCount < maxSwitches {
				fromModel := getCurrentModel()
				nextModel, switched, swErr := s.AIRuntime.SwitchModelOnFailure(ctx, conv, fromModel, info, airuntime.CandidateOptions{Pi: true})
				if swErr == nil && switched {
					switchedCount++
					slog.Warn("对话模型故障，已原地切换至备用模型继续执行",
						"session", session.ID,
						"from", fromModel,
						"to", nextModel,
						"code", info.Code,
						"status", info.Status,
					)
					setCurrentModel(nextModel)
					live.setModel(airuntime.DisplayModel(nextModel))
					teleTracker.SetModel(airuntime.DisplayModel(nextModel))
					if promptDispatched {
						nextPrompt = "模型已自动切换至备用端点，请基于当前已有进度继续完成任务。"
					} else {
						nextPrompt = effectivePrompt
					}
					continue
				}
			}

			if outage := s.AIRuntime.Exhausted(true, failures); outage != 0 {
				finalStatus, finalErrMsg = "failed", outage.Error()
				return nil, outage
			}
			finalStatus, finalErrMsg = "failed", info.Error()
			return nil, errors.New(info.Error())

		case airuntime.TurnStatusCancelled:
			cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = syncNewMessages(cctx, "aborted")
			persistCancelledPartialOutput(cctx, turnRes.Outcome.PartialOutput)
			flushResidualUsage(cctx, "aborted")
			ccancel()
			finalStatus = "idle"
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, context.Canceled

		default:
			finalStatus, finalErrMsg = "failed", fmt.Sprintf("Solaris 轮次终态异常: %s", turnRes.Outcome.Status)
			return nil, errors.New(finalErrMsg)
		}
	}
}

// errRootCallLimit 宿主闸门判定根对话已超出本次运行的模型调用总额。
var errRootCallLimit = errors.New("根对话已用完本次运行的模型调用总额")

// wrapUpDispatchPrompt 收尾触发在轮次间隙时下一次派发要发的内容：原消息已经发出就换成收尾提示；
// 还没发出（收尾早于首次派发）就把收尾提示接在原消息后面，用户这条消息不能丢。
func wrapUpDispatchPrompt(kind, pending string, dispatched bool) string {
	wrap := wrapUpPromptForKind(kind, wrapUpPrompts[stopTimeout])
	if dispatched {
		return wrap
	}
	return pending + "\n\n" + wrap
}

func hasTokenUsage(u airuntime.UsageTotals) bool {
	return u.Input > 0 || u.Output > 0 || u.CacheRead > 0 || u.CacheWrite > 0 || u.Reasoning > 0
}

func int64FromAny(v any) int64 {
	switch n := v.(type) {
	case int64:
		return n
	case int:
		return int64(n)
	case float64:
		return int64(n)
	case json.Number:
		i, _ := n.Int64()
		return i
	}
	return 0
}

// solarisMsgToPiMessage 将 Solaris 持久化消息映射为 OpenXDR session_messages 的标准 PiMessage 结构，
// 确保 ChatConversation 历史渲染、GroupDailyTokens 预算统计与 AIUsage 热门会话查询 100% 兼容。
func solarisMsgToPiMessage(msg map[string]any, usage *airuntime.UsageTotals, stopReason, model string) (map[string]any, bool) {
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
		if model != "" {
			out["model"] = model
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
			Partial bool            `json:"partial"`
		}
		if json.Unmarshal(raw, &m) != nil || (m.Role != "user" && m.Role != "assistant") {
			continue
		}
		// 已取消轮次的展示级残稿不拼回重建会话的模型上下文。只认 partial：
		// syncNewMessages 在取消或出错时也会给已完整落盘的消息标 stopReason=aborted，那些是真实历史。
		if m.Partial {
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
