# Orchestrator Copilot、会话与工具

Orchestrator Copilot 是 OpenXDR 管理控制台的 AI 主入口：面向分析师与组管理员的交互式会话（`agentchat`），
以及由 `schedule` 定时拉起的预设任务会话。二者共用同一套会话、工具路由、预算与事件流机制，运行在进程内
Solaris 运行时（见 [AI 运行时](runtime.md)）之上。本文说明 Copilot 前端入口、会话生命周期、工具全表、
预算与并发、运维待办（findings）与有限修复、预设任务调度、报告渲染、离线沙箱与「问 AI」事件解读。

> 基线：v0.7.0（2026-12-16），以当前代码为准。

相关文档：[AI 运行时](runtime.md)、[命令执行闸门与审批](command-gate.md)、[自治总控](autonomy-controller.md)、
两阶段 AI 研判（`../detection/triage.md`）、[结案复核](../03-detection/closure.md)、[误报抑制](../03-detection/suppress.md)、
[REST API](../07-platform/api.md)、[控制台](../07-platform/console.md)、[部署说明](../deployment.md)。

## 总览

### 前端入口与后台运行

| 组件 | 行为 | 源码 |
| --- | --- | --- |
| `CopilotProvider` | 全局状态：悬浮窗/全屏、当前会话、页面上下文、显式挂载对象、草稿；`openCopilot` 只预填草稿不自动发送；监听 `openxdr:open-copilot` 事件 | `web/src/app/copilot.tsx:44`、`web/src/app/copilot.tsx:85`、`web/src/app/copilot.tsx:119` |
| `CopilotDrawer` | 悬浮窗与全屏抽屉；活跃会话/查看会话/消息/任务板/审批分别以 5s/5s/4s/6s/3s 轮询兜底，SSE 订阅 `/api/agent-sessions/{id}/events`，终态丢失时轮询补齐；Esc 逐级退回；外部点击收起 | `web/src/components/CopilotDrawer.tsx:230`、`web/src/components/CopilotDrawer.tsx:240`、`web/src/components/CopilotDrawer.tsx:324`、`web/src/components/CopilotDrawer.tsx:371`、`web/src/components/CopilotDrawer.tsx:527`、`web/src/components/CopilotDrawer.tsx:790` |
| `LiveAgentBar` | 顶栏实时条：订阅 `/api/ai/events` SSE，每秒刷新计时，展示运行中会话、Solaris 版本，点击回到会话 | `web/src/components/LiveAgentBar.tsx:41`、`web/src/components/LiveAgentBar.tsx:57`、`web/src/components/LiveAgentBar.tsx:104`、`web/src/components/LiveAgentBar.tsx:142` |
| `Handoff` | 从事件/资产页交接：打开 Copilot 填草稿；单对象自动作为 `subjects` 挂载 | `web/src/components/Handoff.tsx:26` |
| 布局挂载 | `Layout` 引入 Provider、`<LiveAgentBar />` 与 `<CopilotDrawer />` | `web/src/app/Layout.tsx:23`、`web/src/app/Layout.tsx:510`、`web/src/app/Layout.tsx:577` |

- **后台运行、关页面不中断**：会话运行在服务端 goroutine 中，前端只订阅事件；关闭抽屉或刷新页面后重新打开，
  `GET /api/copilot/active` 取回最近活跃会话（`server/internal/api/ai_revisions.go:146`），SSE 先发快照再推增量
  （`server/internal/agentchat/solaris_live.go:327`）。
- **SSE/轮询降级**：SSE 不可用或终态事件丢失时，抽屉的 3–6s 轮询自动补齐状态；`LiveAgentBar` 同样靠 SSE 驱动
  （`web/src/api.ts:3077`）。多节点下，会话所属节点活跃时 SSE `active=true` 并转发实时快照，否则返回静态快照
  `active=false`（`server/internal/agentchat/solaris_live.go:327`）。

### agentchat 文件归类（29 个非测试文件）

| 类别 | 文件 | 职责 |
| --- | --- | --- |
| 会话核心 | `service.go`、`task.go`、`recovery.go`、`pace.go`、`compact.go` | 创建/认领/运行/取消/收尾；任务会话；过期恢复；节奏与收尾预算；历史折叠 |
| 运行时桥接 | `solaris.go`、`solaris_live.go`、`task_lease.go` | profile/工具装配、模型回退、SSE 事件、任务租约与重放安全 |
| 预算与兜底 | `budget.go`、`fallback.go`、`repair.go` | 组日额度；保底报告；工具结果修补 |
| 交互工具 | `findings.go`、`ask.go`、`memory.go`、`identify.go`、`egress.go`、`suppress.go`、`closure.go` | track/ignore、ask_controller、长期记忆、服务/外联标注、抑制草案、结案建议 |
| 运维待办与修复 | `finding_work.go`、`finding_risk.go`、`finding_escalation.go`、`repair_capabilities.go` | 待办认领、计划 CAS、证据与写闸门、风险目标、能力查询 |
| 执行与核验 | `command_status.go`、`query.go`、`endpoint_evidence.go` | 命令状态/人工核验；只读 SQL；triage 端点补证 |
| 会话编排 | `copilot_dispatch.go`、`subjects.go`、`session_binding.go`、`decoys.go` | 子会话检查/委派、挂载对象、会话绑定、诱饵提示 |
| 沙箱 | `solaris.go` 中 `sandboxExec` | `sandbox_exec` 工具（见「沙箱模式」） |

## 会话生命周期

### 数据模型与状态

- 会话实体为 `AgentSession`（`server/ent/schema/agentsession.go`），消息为 `SessionMessage`（按 `seq` 递增），
  报告为 `Report`（`server/ent/schema/report.go`），任务运行为 `TaskRun`（`server/ent/schema/task.go`）。
- 会话 `kind` 为 `chat`（交互）或 `task`（定时任务）；状态为 `idle` / `running` / `succeeded` / `failed`。
- `Service` 结构见 `server/internal/agentchat/service.go:47`，`Runner` 接口见 `server/internal/agentchat/service.go:44`。

### 创建、归属与认领

| 步骤 | 机制 | 源码 |
| --- | --- | --- |
| 创建 | `POST /api/agent-sessions`（analyst+，绑定发起人/组/挂载对象） | `server/internal/api/agentsessions.go:35` |
| 启动 | `Service.Start` 落库后在 `Base` 上起后台 goroutine，计入 `running` WaitGroup | `server/internal/agentchat/service.go:200`、`server/internal/agentchat/service.go:205` |
| 可续聊 | 仅 `kind=chat` 且 `status` 为 `idle`/`failed` 时可 `Resumable` | `server/internal/agentchat/service.go:237` |
| 认领 | 校验发起人/组 analyst、节点归属、组预算；CAS `idle|failed → running`，写 `run_expires_at`、`owner_node_id`，标题取首句 40 rune | `server/internal/agentchat/service.go:242` |
| 续聊 | `POST /api/agent-sessions/{id}/messages`（analyst+ 发起人）返回 202，`prompt` + `attachedContext` | `server/internal/api/agentsessions.go:118` |
| 挂载对象 | `subjects` 最多 10 个，仅 `incident:`/`finding:` 前缀且同组 | `server/internal/api/agentsessions.go:421`、`server/internal/agentchat/subjects.go:74` |
| 上下文懒注入 | `StartWithContext` 按 `lastContextSig` 只在变化时注入，保护模型 KV 缓存 | `server/internal/agentchat/copilot_dispatch.go:65` |

### 运行、收尾与超时

- `run`（`server/internal/agentchat/service.go:304`）执行一次会话，`timeout()` 取 `PI_TIMEOUT_SECONDS`（默认 4h，
  `server/main.go:1395`、`server/internal/agentchat/recovery.go:19`）；`watchCancel` 每 2s 轮询取消标记
  （`server/internal/agentchat/service.go:385`）。
- 终态映射：人工停止 → `idle`；`Base` 取消 → `idle` 并附 `interruptedNote`；超预算 `errOverBudget` → `idle`；
  其他错误 → `failed`（`server/internal/agentchat/service.go:304`）。
- 收尾节奏：`wrapUpTurns=4`（`server/internal/agentchat/service.go:483`）、`stopTimeout="timeout"`
  （`server/internal/agentchat/service.go:486`）、`reportGrace=15s`（`server/internal/agentchat/service.go:503`）；
  模型进入 `max_turns` 或时间将尽时 `pace.go` 预留收尾窗口：`paceWindow=5`、`wrapUpTurnsNeeded=3`、
  `wrapUpMargin=1m`（`server/internal/agentchat/pace.go:12`），`wrapUpReserve` 与 `wrapUpLead` 见
  `server/internal/agentchat/pace.go:23`、`server/internal/agentchat/pace.go:29`；`Steer` 也可触发优雅收尾
  （`server/internal/agentchat/solaris.go:1079`）。
- 任务会话 `RunTask`（`server/internal/agentchat/task.go:24`）：`kind=task`、`initiator=system`、`running`；
  启动租约、准备待办工作、追问 30 分钟超时、预算检查、`investigate`；过期且无报告则 `fallbackReport` 并标
  `partial`（`server/internal/agentchat/fallback.go:21`）；`StopReason` 非正常结束且无报告判失败。
- 每轮最多 `PI_MAX_TURNS`（默认 500，`server/main.go:1400`）；`maxTurns` 上限 1000（`server/internal/agentchat/service.go:950`）。
- 子专家会话：`investigateBudget`（`server/internal/agentchat/service.go:518`）、
  `taskDelegationThreshold`（`server/internal/agentchat/service.go:529`，由 `TASK_DELEGATION_MIN_ASSETS` 决定）。

### 历史、折叠与 artifacts

- 历史消息最多 1000 条，经 `repair` 修补 + `fold` 折叠，整体 2 MiB 上限（`server/internal/agentchat/service.go:445`）；
  折叠把工具输出压到 1024 字节、保留前缀 400 字节（`server/internal/agentchat/compact.go:18-19`）。
- `PI_HISTORY_FOLD_KB`（默认 64，`server/main.go:1403`）控制历史折叠阈值。
- 消息分页 `GET /api/agent-sessions/{id}/messages?afterSeq=`，每页 1000（`server/internal/api/agentsessions.go:94`）。
- 产物读取 `GET /api/agent-sessions/{id}/artifacts/{ref}`，`offset`/`limit` 1–262144，默认 65536
  （`server/internal/api/agentsessions.go:306`）；运行时按需脱敏读取（`server/internal/agentchat/solaris_live.go:469`）。
- SSE 事件类型见 `server/internal/agentchat/solaris_live.go:21`：`delta`、`delta_reset`、`model_switched`、
  `compaction`、`wrap_up`、`delegation`、`tool`、`task_board`、`interaction`、`session_state`、`snapshot`、
  `steered`（`server/internal/agentchat/solaris_live.go:152`–`server/internal/agentchat/solaris_live.go:379`）；
  会话收尾 `finish()` 广播 `session_state` 并关闭订阅（`server/internal/agentchat/solaris_live.go:265-290`）。

### 运行控制：停止、追问、分叉与交接

| 动作 | 接口/机制 | 源码 |
| --- | --- | --- |
| 取消 | `POST /api/agent-sessions/{id}/cancel`（发起人或组 admin），写 `cancel_requested_at` | `server/internal/api/agentsessions.go:359`、`server/internal/agentchat/service.go:225` |
| 追问/插话 | `POST /api/agent-sessions/{id}/steer`，请求体 `{prompt}` | `server/internal/api/agentsessions.go:219` |
| 交互应答 | `POST /api/agent-sessions/{id}/interactions/{interactionId}` | `server/internal/api/agentsessions.go:251` |
| 任务板 | `GET /api/agent-sessions/{id}/tasks`；运行时读取（`ReadTaskBoard`） | `server/internal/api/agentsessions.go:286`、`server/internal/agentchat/solaris_live.go:429` |
| 从事件分叉 | `POST /api/incidents/{id}/fork-copilot`（`{groupId, title?, task?}`），标题默认「延续研判排查」；查 `aisession_bindings` `stage=triage` 的 `fork_seed` | `server/internal/api/ai_revisions.go:49` |
| 续用/重置 | `GET /api/copilot/active`（用户最新 `chat` 会话，无则 `null`，不创建）；`POST /api/copilot/reset`（标题默认 `Copilot`） | `server/internal/api/ai_revisions.go:146`、`server/internal/api/ai_revisions.go:176` |
| 会话绑定 | `session_binding.go`：`entity_kind` 为 `task_run`/`session`；任务会话默认 TTL 14 天（`defaultTaskSessionTTL`） | `server/internal/agentchat/session_binding.go:12`、`server/internal/agentchat/session_binding.go:23` |
| 交接 | 前端 `Handoff` 打开 Copilot 填草稿；`subjectsPrompt`/`roster` 把挂载对象注入提示 | `server/internal/agentchat/subjects.go:27`、`server/internal/agentchat/subjects.go:35` |

### 恢复与多节点

- `Recover` 每分钟巡检（`server/internal/agentchat/recovery.go:28`）：`running` 且 `run_expires_at` 已过期 →
  置 `failed`；可重放的只读任务给 `recoveredReadOnlyTask`（`server/internal/agentchat/recovery.go:49`、`server/internal/agentchat/recovery.go:54`）。
- 任务租约：`startTaskLease` CAS `run_owner`，租约 `min(now+3m, deadline)`（`TaskLeaseWindow=3m`）、心跳 1m，
  续租单次超时 10s（`taskRenewTimeout`）、保留余量 15s（`taskLeaseReserve`），只有已确认截止仍覆盖下一拍加一次续租才容忍瞬时超时
  （`server/internal/agentchat/task_lease.go:17-20`、`server/internal/agentchat/task_lease.go:35`、`server/internal/agentchat/task_lease.go:144-163`）。
  非 `replaySafeTool` 的调用先把 `run_replay_safe` 置 `false`（`server/internal/agentchat/task_lease.go:173`）；
  只读安全工具：`query`、`command_status`、`memories`、`repair_capabilities`、`sandbox_exec`（`server/internal/agentchat/task_lease.go:211`）。
- 跨节点会话路由由 `airuntime.SessionNodeRouter` 承担，节点离线时 `dispatchEntitySession` 的 `probe`/`followup`
  降级为数据库快照或本节点修订（`server/internal/agentchat/copilot_dispatch.go:298`）。

## 工具路由

工具由 `Service.tools`（`server/internal/agentchat/service.go:1075`）注册，`tool` 分发 switch 位于
`server/internal/agentchat/service.go:1103`。工具调用分两批：`chatAllTools`/`chatDeferredTools`
（`server/internal/agentchat/solaris.go:78`、`server/internal/agentchat/solaris.go:99`）与
`taskAllTools`/`taskDeferredTools`（`server/internal/agentchat/solaris.go:112`、`server/internal/agentchat/solaris.go:130`）；
串行工具见 `server/internal/agentchat/solaris.go:138`、`server/internal/agentchat/solaris.go:151`。

### 通用工具全表

| 工具 | 作用 | 关键参数 | 权限/归组 | 审批 | 限制与结果 |
| --- | --- | --- | --- | --- | --- |
| `query` | 组只读视图 SQL | `sql`（等） | 仅组专属只读身份（`PI_QUERY_DATABASE_URLS`），未开通则不注册 | 只读直批 | 只读事务、5s 超时、禁管理权限/基表；包壳 200 行 / 8 KiB，超限标 `truncated`（`server/internal/agentchat/query.go:16`） |
| `exec` | 在目标主机执行命令 | 命令与目标资产 | 绑定组、组名单；AI 发起命中名单交 AI 审计员 | `commandgate` + `commandreview`（见[命令执行闸门](command-gate.md)） | 硬拒绝清单、冷却、组权限；`waitCommand` 默认等 60s（+15s），250ms 轮询，`unknown` 报错禁重试（`server/internal/agentchat/service.go:1119`、`server/internal/agentchat/service.go:1257`）；任务会话只读命令命中名单时由闸门自动批准（`server/internal/commandgate/gate.go:209`），子巡检员 `exec` 经 `ReadOnlyForOS` 强制只读（`server/internal/agentchat/solaris.go:539`） |
| `command_status` | 查命令执行状态 | 命令 ID | 会话归组 | 只读 | 用于 `exec` 异步回执确认（`server/internal/agentchat/command_status.go:34`） |
| `verify_command` | 人工/AI 核验命令效果 | 命令 ID、结论 | 会话归组 | 记录 `response.RecordMachineVerification`，`source=ai`，`reviewer=ai:session:<id>` | 供 `resolved` 证据链使用（`server/internal/agentchat/command_status.go:64`） |
| `report` | 交付结构化报告 | 标题、摘要、分节 | 会话归组 | 无 | 标题 ≤50、摘要 ≤120；分节固定 `结论/已执行的操作/需要人处理/证据/推断/未验证`，`结论/需要人处理/未验证` 必填（`server/internal/agentchat/service.go:1185`、`server/internal/report/format.go:15`） |
| `repair_capabilities` | 查当前主机可用的有限修复能力 | `finding_id`、`command`、`mount` | 会话归组 | 只读 | 返回 `templated` 模板与状态（`server/internal/agentchat/service.go:1216`） |
| `track` | 登记/更新/关闭运维待办 | `host`/`key`/`title`/`detail`/`severity`/`status`/`next_step`/`blocker`/`evidence_commands`/`resolution`/`recurrence_rules` | 会话归组 | `resolved` 需 ≤5 条证据命令并经 `findingreview` 复核通过（`resolved_by=system`） | 每轮新建 ≤10；`withdrawn` 仅限本轮新建；新登记默认 `WorkOwner=ai`、`NextCheckAt=now+1h`（`server/internal/agentchat/findings.go:55`） |
| `ignore` | 将待办标为 `ignored` | `host`、`key`、`reason`（1–2000 字） | 仅 `chat` 会话且人类组 admin | 审计 `finding_status` | 非 `open` 需 `note` 1–2000（`server/internal/agentchat/findings.go:355`、`server/internal/findings/findings.go:18`） |
| `identify` | 记录服务调查结论 | `host`、`port`、`name`、`note`、`risk` | 会话归组 | 写入 `assetmap.SetServiceNote`，人工结论 `locked` 不被覆盖 | `server/internal/agentchat/identify.go:29` |
| `ask_controller` | 向总控提问 | 主题、问题 | 会话归组 | 待答问题按主题合并 | 每轮最多 10（`server/internal/agentchat/ask.go:45`、`server/internal/agentchat/ask.go:41`）；见[自治总控](autonomy-controller.md) |
| `egress` | 标注外联观察 | `host`、`ip`、`name`、`note`、`risk` | 会话归组 | `assetmap.SetEgressNote` | `server/internal/agentchat/egress.go:29` |
| `memories` | 列出组内长期记忆 | 无参数（列出全组） | 会话归组，human 优先 | 只读 | 最多 200 条（`server/internal/agentchat/memory.go:44`、`server/internal/agentchat/memory.go:47`、`server/internal/memories/memories.go:20`） |
| `remember` | 写 AI 长期记忆 | 内容、资产（可选） | 会话归组；`source=ai`、`author=sessionID` | 同内容刷新 AI 记忆 `updated_at`；满 200 报错 | 内容 ≤500 rune（`server/internal/agentchat/memory.go:63`、`server/internal/memories/memories.go:23`） |
| `forget` | 删 AI 记忆 | 记忆 ID | 只能删 `source=ai`（AI 只能删自己写的） | 人工记忆不可删 | 非法 ID 报错（`server/internal/agentchat/memory.go:121`、`server/internal/agentchat/memory.go:150`） |
| `suppress` | 提交误报抑制草案 | 规则、条件、`days`、理由 | 会话归组 | AI 审计员 `suppressreview` 当场评审；无审计员留 `proposed` 待组管理员 | 需近 30 天真实命中、条件匹配；`days` 1–90 默认 30；同规则被拒后冷却 30 天（`server/internal/agentchat/suppress.go:50`、`server/internal/agentchat/suppress.go:47`） |
| `propose_close` | 写结案建议 | 事件、`status`（`false_positive`/`authorized`/`closed`）、理由 | 告警全在本组 | 绑定当前证据版本，人可采纳；低风险良性由 `closurereview` 独立审计后结案 | 已结案返回 `already_closed`（`server/internal/agentchat/closure.go:35`）；见[结案复核](../03-detection/closure.md) |
| `inspect_entity_sessions` | 查事件/待办关联的历史会话 | 实体、阶段 | 会话归组 | 只读 | 返回绑定与摘要（`server/internal/agentchat/copilot_dispatch.go:219`） |
| `dispatch_entity_session` | 委派/追问子会话 | `mode`：`probe`/`followup`/`fork_explore` | 会话归组；`followup` 仅 `chat` 且仅 `incident`，人工锁定不可绕过 | 检查组预算 | `probe` 只读探查原 triage 会话；`followup` 原地修订结论（锁定 `allowLocked=false`）；`fork_explore` 新开会话；节点离线降级（`server/internal/agentchat/copilot_dispatch.go:298`） |
| `sandbox_exec` | 离线沙箱执行数据处理 | `cmd`、`timeout_seconds`、`stdin`、`files` | 仅配置 `SANDBOX_URL` 时注册 | 只读安全（重放安全） | 见「沙箱模式」（`server/internal/agentchat/solaris.go:555`） |

### 工具执行与结果

- 工具名路由：`command_status`、`verify_command`、`exec`、`report`、`repair_capabilities`、`track`、`ignore`、
  `identify`、`ask_controller`、`egress`、`memories`、`remember`、`forget`、`suppress`、`propose_close`、
  `inspect_entity_sessions`、`dispatch_entity_session`、`query`、`sandbox_exec`（`server/internal/agentchat/service.go:1103`）。
- 返回给模型的工具结果限 16 KiB（`server/internal/agentchat/service.go:1299`、`server/internal/agentchat/service.go:1302`）。
- `repair` 去掉 `incomplete` 并补 `unknownResult`（`server/internal/agentchat/repair.go:56`、`server/internal/agentchat/repair.go:9`）。
- 模型不可用或超时的兜底：`fallbackReport`（`server/internal/agentchat/fallback.go:32`）、参数/结果/正文截断
  （`server/internal/agentchat/fallback.go:24`）、`unapproved` 与 `checkItems`（`server/internal/agentchat/fallback.go:159`、`server/internal/agentchat/fallback.go:191`）。

## 预算与额度

| 项 | 默认值/机制 | 源码 |
| --- | --- | --- |
| `PI_MAX_TURNS` | 500 轮；`maxTurns` 上限 1000 | `server/main.go:1400`、`server/internal/agentchat/service.go:950` |
| `PI_TIMEOUT_SECONDS` | 14400s（4h）；超时进收尾 | `server/main.go:1395`、`server/internal/agentchat/recovery.go:19` |
| `PI_GROUP_DAILY_TOKENS` | 0（不限额）；按组近 24h `assistant` 用量 input+output 统计；超额 `errOverBudget` 转 `idle`；追问/重新研判/分叉探索旁路调模型前也检查（用量不进本会话） | `server/main.go:1400`、`server/internal/agentchat/budget.go:19`、`server/internal/agentchat/budget.go:33`、`server/internal/agentchat/copilot_dispatch.go:313-316` |
| `PI_APPROVAL_TIMEOUT_SECONDS` | 600s；任务 YAML `approval_timeout` 默认 10m | `server/main.go:1395`、`server/internal/schedule/tasks.go:49` |
| `PI_HISTORY_FOLD_KB` | 64 | `server/main.go:1403` |
| 模型调用预算 | chat profile `MaxTurnModelCalls=500`；worker 30/36/60；上下文窗口默认 128000（最小 16384），输出默认 32768（最小 8192） | `server/internal/agentchat/solaris.go:377`、`server/internal/agentchat/solaris.go:426`、`server/internal/aiconf/aiconf.go:27-28`、`server/internal/aiconf/aiconf.go:30-31` |
| 子专家/并行子巡检员 | `TASK_DELEGATION_MIN_ASSETS` 默认 10；`"0"` 映射 -1 关闭；大组用 `xdr-task-runner-large`（MaxDepth 1、MaxOpenChildren 4）并注册 `xdr-task-worker` SpawnResolver | `server/main.go:1390`、`server/internal/agentchat/solaris.go:37`、`server/internal/agentchat/solaris.go:394`、`server/internal/agentchat/solaris.go:769` |

## 错峰与并发上限

- **错峰**：`Spread=15m`（主程序按 `SCHEDULE_SPREAD_MINUTES` 覆盖，`server/main.go:1422`）；按 `fnv64a(taskID, 0, group)`
  取偏移，窗口 `min(Spread, Period/4)`（`server/internal/schedule/spread.go:13`、`server/internal/schedule/spread.go:27`、`server/internal/schedule/spread.go:42`）。
  手动触发 `RunRequestedAt` 立即执行、不错峰（`server/internal/schedule/scheduler.go:151`）。
- **调度器并发**：`SCHEDULE_INTERVAL_SECONDS=30` 巡检（`server/main.go:1426`）；单节点在飞任务数 = 库中
  `kind=task` `running` 与本节点 active 取大（`server/internal/schedule/scheduler.go:329`）；全局上限 `SCHEDULE_MAX_RUNNING`
  （控制台 `aiconf` 设置，0–64，默认 0 不限，`server/main.go:912`、`server/internal/aiconf/aiconf.go:40`、`server/internal/aiconf/aiconf.go:175`）。
- **同组互斥**：同一组已有任务运行则跳过（`server/internal/schedule/scheduler.go:230`）；`runTimeout` 默认 30m
  （`server/internal/schedule/scheduler.go:783`）。
- **子会话并发**：chat 每会话最多 4 个并发工具（`chatMaxConcurrentTools=4`，`server/internal/agentchat/solaris.go:38`）；
  会话/任务/worker 各自独立 profile 与并发槽（`server/internal/agentchat/solaris.go:356`、`server/internal/agentchat/solaris.go:382`、`server/internal/agentchat/solaris.go:405`）。
- **外部并发**：事件「问 AI」解释 4 槽（`server/internal/api/eventai.go:114`）；PDF 渲染 2 活跃 / 8 等待
  （`server/internal/report/report.go:28`）；沙箱 `SANDBOX_MAX_RUNS=4`（`server/cmd/sandboxd/main.go:42`）。
- **任务会话排队**：优先级 `manual 0 > retry 1 > 定时 2`；排队超过周期则跳过并记录 `SkipReason`
  （`server/internal/schedule/scheduler.go:290`、`server/internal/schedule/scheduler.go:365`）。

## 运维待办与有限修复（findings）

### 来源、状态机与 WorkOwner

- 待办来源：AI 会话 `track` 登记、预设任务 `ops-followup`、人工 API 创建/批量更新；`findings.Set` 写审计
  `finding_status`（`server/internal/findings/findings.go:31`、`server/internal/findings/findings.go:44`）。
- 待办状态：`open` / `resolved` / `ignored`；非 `open` 必须带 `note`（1–2000，`server/internal/findings/findings.go:18`）。
  `open` 时重置 `WorkOwner=ai`、`attempts=0`；非 `open` 撤销 `decision`（`server/internal/findings/findings.go:44`）。
- `WorkOwner`：`ai` 或 `human`。`BlockedIntent`/`ResolvePlanBlocker` 中人工阻塞优先；`permission`/`unsupported`
  归 human，其余归 ai（`server/internal/findings/plan.go:80`）。
- 待办工作结构：`Stage`/`Plan`/`WakeOn`/`Blocker`/`Question`/`EvidenceCommands`/`RiskTarget`/`DependsOn` 等
  （`server/internal/findings/work.go:70`）；`Claim` 用 `FOR UPDATE SKIP LOCKED`、优先级 `high/medium/low`、
  `next_check_at`、每次 3 条、租约 30m 且不超过 `RunDeadlineAt`；`Version≥2`、`RepairSpent≥3` 转 `monitoring`、
  有 blocker 转 `blocked`、证据超 1h 标 `EvidenceStale`（`server/internal/findings/work.go:132`、`server/internal/findings/work.go:23`）。
- 退避：`BlockedDelay` 指数退避 `6h×2^rounds` 上限 72h，外部依赖 ≤12h（`server/internal/findings/work.go:322`）；等人或等外部依赖类阻塞（`WaitingBlocker`，`server/internal/findings/capabilities.go:51`）不接受模型自填 `wake_at` 提前唤醒，无阻塞高危待办仍保持 1 小时，`RiskAwaitingEscalation` 压力观察仍保持 15 分钟，管理员答复/授权变化/依赖恢复照常立即唤醒。
- 结案类型 `ResolutionKinds={"repaired","authorized","subsided"}`（`server/internal/findings/work.go:343`、`server/internal/findings/work.go:349`）；
  人工持有待办仅允许只读、多待办需 `finding_id`、`RepairSpent≥RepairBudget` 禁写（`server/internal/agentchat/finding_work.go:71`）。
- 依赖与唤醒：`EvaluateDependencies`、`DependencyState`、`ValidateDependencies`、`RefreshWake`
  （`server/internal/findings/wake.go:67`、`server/internal/findings/wake.go:123`、`server/internal/findings/wake.go:167`、`server/internal/findings/wake.go:220`）。

### 计划、CAS 与阻塞

- 计划写入 `saveFindingPlanWith`：事务内按 `Snapshot` 做 CAS，锁顺序固定，`ResolvePlanBlocker` 校验阻塞意图
  （`server/internal/agentchat/finding_work.go:272`、`server/internal/findings/work.go:118`）。
- 合法阻塞意图：`policy_required`、`maintenance_window_required`、`manual_business_decision`、
  `legacy_decommission_confirm`、`external_dependency`、`permission`、`unsupported`、`cooldown`、`probe_invalid`、
  `action_unsupported`、`budget_exhausted`（`server/internal/findings/plan.go:36`）。
- 写闸门 `hostWriteGate`：同主机人工阻塞、依赖、冷却、维护窗口阻断写（`server/internal/agentchat/finding_work.go:542`）；
  重启单元解析 `restartUnits`（`server/internal/agentchat/finding_work.go:611`）。
- 风险目标与升级：`disk_root→df -P /`（≥95%）、`memory→free -b`、`thin_pool→lvs --noheadings -o lv_attr,data_percent,metadata_percent -- <VG>/<LV>`（数据或元数据 ≥85%，`server/internal/agentchat/finding_risk.go:26`、`server/internal/findings/thinpool.go:15`）；同组同主机同一目标已有未结待办时拒绝显式重复绑定（静默跳过标题自动绑定）；风险持续 ≥10 分钟置 `EscalatedAt`（`server/internal/agentchat/finding_escalation.go:125`），观测断档超 2 小时重起算 `RiskSince` 时同步清旧升级标记并按 `RiskNotifiedAt` 守 24 小时防刷屏冷却；已绑定目标结案前须附正常固定探针回执并清理风险状态（`server/internal/agentchat/finding_escalation.go:177`）。
- 任务会话准备 `prepareFindingWork`：`TaskRun task=ops-followup running`、`findings.Claim`、`subjects=finding:<id>`
  （`server/internal/agentchat/finding_work.go:32`）。

### repairpolicy：管理员有限修复委托

- 设置键 `repair-policy`，结构 `RestartFailedService`、`ReclaimDisk`、`Grant`（`server/internal/repairpolicy/policy.go:36`、`server/internal/repairpolicy/policy.go:37`、`server/internal/repairpolicy/policy.go:40`）。
- 范围校验：1–50 资产、units ≤20、paths ≤20、冷却 60–10080 分钟、有效期 ≤30 天（`server/internal/repairpolicy/policy.go:134`）。
- 能力查询 `Capabilities`/`DraftCapabilities`/`PlanCapabilities`（`server/internal/repairpolicy/capabilities.go:27`、`server/internal/repairpolicy/capabilities.go:48`、`server/internal/repairpolicy/capabilities.go:62`）。
- 状态取值：`ready`、`action_required`、`policy_required`、`maintenance_window_required`、`cooldown`、`probe_invalid`、
  `budget_exhausted`、`permission`、`action_unsupported`、`external_dependency`、`manual_business_decision`、
  `legacy_decommission_confirm`（`server/internal/repairpolicy/capabilities.go:27`）。
- 授权 `Authorize`、复核 `Revalidate`、探测记录 `RecordProbe`（`server/internal/repairpolicy/policy.go:380`、`server/internal/repairpolicy/policy.go:385`、`server/internal/repairpolicy/policy.go:302`）。
- 维护窗口与冷却：`ValidServiceUnit`、`ParseWindow`、`WindowBounds`、`CooldownUntil`（`server/internal/repairpolicy/standing.go:24`、`server/internal/repairpolicy/standing.go:29`、`server/internal/repairpolicy/standing.go:56`、`server/internal/repairpolicy/standing.go:102`）。
- 核心服务前缀禁重启（openxdr/patroni/postgres/nats/ssh/network/system/dbus/audit/rsyslog/firewall/iptables/nftables/
  ufw/tailscale/docker/containerd/kube/pve/corosync/keepalived/etcd/consul/mysql/mariadb/mongo/clickhouse/kafka/zookeeper/
  apparmor/selinux/polkit/cron/chrony/ntp）；`restart` 模板仅 `systemctl restart -- <unit.service>`（`server/internal/repairpolicy/policy.go:79`）。
- 磁盘回收前后证据 `VerifyDisk`：前探针须早于预留、后探针须晚于回收完成、同文件系统、`available` 增加，
  审计 `repair_action_verified`（`server/internal/repairpolicy/disk.go:207`、`server/internal/repairpolicy/disk.go:59`、`server/internal/repairpolicy/disk.go:120`）。

### repaircmd：封闭命令语法

- 固定模板：`systemctl restart -- <非关键服务.service>`、`docker image prune -f`、`docker image prune -a --filter until=168h -f`、
  `docker builder prune -f`、`docker builder prune --filter until=168h -f`、`apt-get clean`、`journalctl --vacuum-size=500M`、
  `find -- <授权目录> -xdev -type f -mtime +<7..3650> -delete`（`server/internal/repairpolicy/capabilities.go:27`）。
- `server/internal/repaircmd/reclaim.go:14` 正则：`^find -- (/[a-zA-Z0-9_./-]+) -xdev -type f -mtime \+([0-9]{1,4}) -delete$`；
  解析校验 N 在 7–3650（`server/internal/repaircmd/reclaim.go:191`）；禁止系统目录与 `/opt/openxdr`（`server/internal/repaircmd/reclaim.go:25`）；
  备份目录与模板格式化见 `server/internal/repaircmd/reclaim.go:39`、`server/internal/repaircmd/reclaim.go:80`、`server/internal/repaircmd/reclaim.go:100`；
  `IsStandingDiskAction` 判定常设磁盘动作（`server/internal/repaircmd/reclaim.go:128`）。
- 重启服务模板正则 `^systemctl restart -- ...$` 见 `server/internal/repairpolicy/policy.go:79`（与 `server/internal/agentchat/finding_work.go:645` 的 `findingRestart` 同口径）。

### findingreview：独立效果复核与 repair 复核

- `Reviewer`（`server/internal/findingreview/review.go:30`）用模型按 `verdictSchema`（`server/internal/findingreview/review.go:41`）与
  `prompt`（`server/internal/findingreview/review.go:73`）复核 `resolved` 待办：证据 1–5 条命令、只读、`succeeded` 且 exit 0、
  未截断、stdout ≤8192（`server/internal/findingreview/review.go:156`）。
- `approve` 必须逐字引用 `proofs`（`server/internal/findingreview/evidence.go:31`）；模型未配置时保留 `open`；
  复核拒绝只返回理由并保持待办 `open`（不设冷却）；`rejectedCooldown=30天` 是 `suppress` 草案的拒绝冷却（`server/internal/agentchat/suppress.go:47`）。
- 已解决 30 天内复发检测 `recurrence`（`server/internal/findingreview/review.go:103`）；`recentResolvedWindow=30天`
  （`server/internal/agentchat/findings.go:291`）。
- 命令效果复核 `repair`（`server/internal/agentchat/repair.go:56`）与任务结束后的 `ReviewFinding`/`repair` 装配见
  `server/main.go:313`。

### findings API 与审计

| 接口 | 说明 | 源码 |
| --- | --- | --- |
| `GET /api/findings` | `assetId`/`status`/`workOwner`/`ids`（≤10）/`limit`（≤500）/`offset`；返回 `X-Total-Count`、`X-Truncated` | `server/internal/api/findings.go:47` |
| `POST /api/findings/{id}/status` | 单条更新状态与备注 | `server/internal/api/findings.go:134` |
| `POST /api/findings/batch-status` | 批量 `ids` 1–200，同一状态/备注 | `server/internal/api/findings.go:173` |
| `GET /api/findings/{id}/decision` | 查询人工决定 | `server/internal/api/finding_decisions.go:18` |
| `POST /api/findings/{id}/decision` | 组 admin 委托（`findings.Delegate`，`requestId` 幂等、30 天有效）；创建时向 chat 注入 `operator_decision` | `server/internal/api/finding_decisions.go:33`、`server/internal/findings/decision.go:136` |
| `DELETE /api/findings/{id}/decision` | 撤销决定 | `server/internal/api/finding_decisions.go:70`、`server/internal/findings/decision.go:228` |
| 审计 | 待办状态、决定、修复动作、复核均落审计 | `server/internal/findings/findings.go:44`、`server/internal/findings/decision.go:112` |

- 人工持有不可自动接管；`UnsettledWrite` 24h 内阻断自动写入（`server/internal/findings/decision.go:112`）。
- 所有状态变更走 `finding_status` 审计；修复授权/验证分别记录审计事件（`server/internal/repairpolicy/disk.go:207`）。

## 预设任务

### tasks/*.yml 字段

- 加载 `LoadDir`（`server/internal/schedule/tasks.go:98`）：坏文件跳过、重复 `id` 报错；`Sync` 将 YAML 同步入库，
  启停/周期不覆盖，消失的标 `removed`（`server/internal/schedule/tasks.go:124`）；`TASKS_PATH` 默认 `../tasks`
  （`server/main.go:1425`）。
- `Spec` 字段（`server/internal/schedule/tasks.go:24`）：`id`、`name`、`name_en`、`description`、`description_en`、
  `category`、`enabled`、`schedule`、`model`、`targets.group`、`approval_timeout`、`prompt`、`runtime_capability`。
- 解析约束（`server/internal/schedule/tasks.go:49`）：`KnownFields` 严格；`runtime_capability` 仅支持 `finding_work_v1`
  且仅 `ops-followup`；`schedule` 必填且可解析；`category` 为 `ops`/`security`/`report` 或空；`targets.group` 默认 `*`；
  `approval_timeout` 默认 10m。

### 21 个任务清单

除 `ops-followup`（`enabled: true`、`approval_timeout: 2m`、`runtime_capability: finding_work_v1`）外，`daily-host-inspection` 也默认启用（省略 `enabled`，按缺省 `true`）；其余均为 `enabled: false`。全部任务的 `schedule` 以 `CRON_TZ=Asia/Shanghai` 前缀（`ops-followup` 为 `*/30 * * * *`），`approval_timeout: 10m`（`ops-followup` 为 `2m`）、`model: ""`、`targets.group: "*"`。

| 任务 | 分类 | 周期 | 任务 | 分类 | 周期 |
| --- | --- | --- | --- | --- | --- |
| `account-audit` | security | 周二 14:00 | `memory-hygiene` | ops | 每月 3 日 10:00 |
| `backup-check` | ops | 每天 09:00 | `middleware-health` | ops | 周五 15:00 |
| `baseline-compliance` | security | 每月 1 日 14:00 | `noise-review` | security | 周三 10:30 |
| `capacity-trend` | ops | 周五 14:00 | `ops-followup` | ops | `*/30 * * * *`（`enabled: true`，`approval_timeout: 2m`，`runtime_capability: finding_work_v1`） |
| `cert-expiry` | ops | 周二 10:00 | `patch-status` | ops | 周四 10:00 |
| `collection-health` | ops | 每天 09:30 | `persistence-baseline` | security | 周三 14:00 |
| `container-audit` | security | 周五 10:00 | `suppression-review` | security | 每月 2 日 10:00 |
| `coverage-report` | report | 每月 1 日 09:30 | `suspicious-files` | security | 周日 03:30 |
| `daily-host-inspection` | ops | 每天 10:00 | `weekly-security-report` | report | 周一 09:00 |
| `egress-review` | security | 周四 14:00 | `exposure-review` | security | 周一 10:30 |
| `incident-backlog` | security | 每天 11:00 | | | |

### 调度器

- 主循环 `Run` 每 `SCHEDULE_INTERVAL_SECONDS`（默认 30s，`server/main.go:1426`）tick（`server/internal/schedule/scheduler.go:86`、`server/internal/schedule/scheduler.go:104`）。
- 到期判断 `due`：从上次 `StartedAt` 或 `CreatedAt` 起算，错过只补一次；`manual RunRequestedAt` 立即、不错峰；
  加 `Offset` 错峰（`server/internal/schedule/scheduler.go:151`、`server/internal/schedule/spread.go:42`）。
- 收集 `collect`：空组/无资产跳过、同组 `running` 跳过、`interrupted` 重跑（`server/internal/schedule/scheduler.go:230`）。
- 启动 `launch`：`rank` 为 `manual 0 > retry 1 > 定时 2`；排队超过 period 跳过并记 `SkipReason`
  （`server/internal/schedule/scheduler.go:290`、`server/internal/schedule/scheduler.go:365`）；`free` 并发检查
  （`server/internal/schedule/scheduler.go:329`）；`spawn`（`server/internal/schedule/scheduler.go:342`）。
- 恢复与重跑：`interruptedWithin=12h`（`server/internal/schedule/scheduler.go:381`）、`ErrNoWork`（`server/internal/schedule/scheduler.go:386`）、
  `interrupted`（`server/internal/schedule/scheduler.go:402`）；`rerun` 复用同一 `TaskRun` 行并换新会话（`server/internal/schedule/scheduler.go:442`）。
- 新会话：`run_expires_at=now+3m`、`run_deadline_at=now+runTimeout+1m`、`run_replay_safe=true`
  （`server/internal/schedule/scheduler.go:480`、`server/internal/schedule/scheduler.go:43`）。
- 失败处理：主备耗尽且余额、配额或鉴权出错时，任务记失败，不另开会话，统一发[断服通知](../03-detection/notify.md#44-ai-断服恢复与用量突增)。其他非超时的纯只读任务失败时用新会话重试一次，仍失败则汇入日报（`server/internal/schedule/scheduler.go:489`、`server/internal/schedule/scheduler.go:541`）。
- 报告推送：仅 `urgent` 推送，链接 `/api/agent-reports/<id>/html`。先记为待推送（`server/internal/schedule/scheduler.go:623`），由调度循环发出，失败的下一轮重试（`server/internal/schedule/scheduler.go:645`）；
  空闲会话清理 `dropIdle`（`server/internal/schedule/scheduler.go:582`）。

### 任务日历与 API

| 接口 | 说明 | 源码 |
| --- | --- | --- |
| `GET /api/tasks` | 任务列表（含 YAML 元数据） | `server/internal/api/tasks.go:131` |
| `PUT /api/tasks/{id}/groups/{groupId}` | 组级启停（admin） | `server/internal/api/tasks.go:149` |
| `PATCH /api/tasks/{id}` | 覆盖 `enabled`、`customSchedule` | `server/internal/api/tasks.go:208` |
| `POST /api/tasks/{id}/run` | 立即运行（202，写 `run_requested_at`）；所有组未启用返回 409 | `server/internal/api/tasks.go:251` |
| `GET /api/tasks/{id}/runs` | 最近 100 次运行，含 `partial`、步骤数、报告 | `server/internal/api/tasks.go:274` |
| `GET /api/tasks/calendar` | `from`/`to` RFC3339（≤43 天）、`tz` IANA；计划 ≤3000、运行 ≤5000；高频（≤1h）按天汇总；返回 `planned`/`skipped` 等 | `server/internal/api/taskcalendar.go:95` |

## 报告

- 格式规范化 `Normalize`（`server/internal/report/format.go:55`）：标题 ≤50、摘要 ≤120（`server/internal/report/format.go:15`）；
  分节固定，`结论/需要人处理/未验证` 必填（`server/internal/report/format.go:20`）；`SplitFold` 折叠
  证据/推断/未验证（`server/internal/report/format.go:89`）。
- 渲染：goldmark GFM（`server/internal/report/report.go:23`）；CSP 为
  `default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'`
  （`server/internal/report/report.go:26`）；PDF 经无头 Chromium（`CHROMIUM_PATH`，默认 `chromium`，`server/main.go:1420`、
  `server/internal/report/report.go:85`），参数 `--no-sandbox --disable-gpu --no-pdf-header-footer`，
  `--host-resolver-rules=MAP * ~NOTFOUND`、`--proxy-server=http://127.0.0.1:0`，1 分钟超时（`server/internal/report/report.go:92`）；
  无 Chromium 返回 `ErrNoChromium`（`server/internal/report/report.go:88`）；PDF 并发 2/等待 8（`server/internal/report/report.go:28`）。
- 报告 API：`GET /api/agent-reports?groupId=`（最近 100，带已读标记，`server/internal/api/agentsessions.go:382`）、
  `GET /api/agent-reports/{id}`（`server/internal/api/agentsessions.go:407`）、
  `GET /api/agent-reports/{id}/html` 与 `/pdf`（打开即标已读；PDF 附 `; sandbox` CSP，`server/internal/api/reportrender.go:39`、`server/internal/api/reportrender.go:46`）、
  `POST /api/agent-reports/{id}/read`、`POST /api/agent-reports/read?groupId=`（最近 100，`server/internal/api/reportreads.go:53`、`server/internal/api/reportreads.go:65`）。
- 存储：`Report` schema `level`（`ok`/`attention`/`urgent`，默认 `attention`）、`summary` 等（`server/ent/schema/report.go:14`）；
  `report_reads`（`report_id,user_id` 唯一）。

## 沙箱模式

- 服务器配置 `SANDBOX_URL` 后 `newSandboxExec` 启用（空则 `nil`，`sandbox_exec` 不注册）；`SANDBOX_KEY` 必填 ≥32，
  可选 `SANDBOX_CA_FILE`；`http://` 会告警明文；无效配置启动即 `os.Exit(1)`（`server/main.go:1364`、`server/internal/sandboxexec/client.go:45`）。
- 协议：`POST /exec`，`Authorization: Bearer <key>`；请求 `cmd`/`timeout_seconds`/`stdin`/`files`，响应
  `exit_code`/`stdout`/`stderr`/`truncated`/`duration_ms`；HTTP 超时 130s，响应读上限 512 KiB（`server/internal/sandboxexec/client.go:69`、`server/internal/sandboxexec/client.go:103`、`server/internal/sandboxexec/client.go:74`）。
- 守护进程 `cmd/sandboxd` 配置（`server/cmd/sandboxd/main.go:42`）：`SANDBOXD_ADDR=:8090`、`SANDBOXD_KEY`（必填 ≥32）、
  `SANDBOXD_TLS_CERT`/`SANDBOXD_TLS_KEY` 成对、`DOCKER=docker`、`SANDBOX_IMAGE=openxdr-sandbox:latest`、`SANDBOX_MEMORY=1g`、
  `SANDBOX_CPUS=1.5`、`SANDBOX_PIDS=256`、`SANDBOX_WORK_SIZE=512m`、`SANDBOX_MAX_RUNS=4`、`SANDBOX_MAX_MINUTES=60`。
- 隔离参数（`server/cmd/sandboxd/main.go:76`）：`--network none`、`--read-only`、`/tmp` tmpfs 256m、`/home/agent` tmpfs 512m
  （uid 10010）、`--memory`/`--memory-swap`、`--cpus`、`--pids-limit`、`--cap-drop ALL`、`--security-opt no-new-privileges`、
  `--user 10010:10010`，清空代理变量；无任何平台凭据。
- 限额：请求体 2 MiB、`cmd` 32 KiB、文件 ≤16 个且 ≤64 KiB、输出 64 KiB、默认超时 30s、最大 120s
  （`server/cmd/sandboxd/main.go:109`）；Bearer 常量时间比对、`DisallowUnknownFields`、槽满 503、超时 `docker rm -f` 重试 5 次并退出 124（`server/cmd/sandboxd/main.go:157`）。
- 部署步骤见 [deploy/sandbox/README.md](../../deploy/sandbox/README.md)。工具定义 `sandboxExecDescription`/`sandboxExecParameters`
  见 `server/internal/agentchat/solaris.go:41`、`server/internal/agentchat/solaris.go:45`；执行入口 `sandboxExec`
  见 `server/internal/agentchat/solaris.go:555`。

## eventai：问 AI 事件解读

- 数据来源边界：`Related`（`server/internal/eventai/eventai.go:38`）查祖先/进程/子进程/连接/对端/邻近事件，仅热表；
  常量 `maxAncestors=4`、`maxPerGroup=20`、`nearby=2m`、`peerWindow=24h`（`server/internal/eventai/eventai.go:23`）；
  冷归档需经 `EVENT_ARCHIVE_READ` 闸门读取（`server/main.go:1559`），并标注 `CandidatesHotOnly:true` 与
  `CandidatesHotOnlyNote`（`server/internal/eventai/eventai.go:167`、`server/internal/eventai/eventai.go:177`）。
- 解释：`explain` profile `xdr-worker-eventai`、`Feature="explain"`、`MaxOutputTokens=8000`（`server/internal/eventai/eventai.go:247`）；
  `Parse` 只接受候选 ID（`server/internal/eventai/eventai.go:277`）；消息截断 raw 600/4000（`server/internal/eventai/eventai.go:181`）。
- API（`server/internal/api/eventai.go:59`）：`GET /api/events/{id}/related`（`server/internal/api/eventai.go:95`）、
  `GET /api/events/{id}/explain`（取 `aijob.Latest`，`server/internal/api/eventai.go:123`）、
  `POST /api/events/{id}/explain`（`server/internal/api/eventai.go:134`）：优先运行时，否则直调模型；4 并发槽满 429；
  结果按发起人存储；变体 `lang+"/cov1"`；冷事件按 `archiveScope`（`target_from_archive`/`candidates_hot_only`）读取。
- 异步作业 `aijob`（`server/internal/aijob/aijob.go:90`）：超时 5m、6m 后视为过期（`server/internal/aijob/aijob.go:22`、`server/internal/aijob/aijob.go:24`）；
  `explain` 保留 7 天、`host_import` 1 小时（`server/internal/aijob/aijob.go:30`）；同对象在跑返回已有；部分唯一索引 `ai_jobs_one_running`（`server/internal/aijob/aijob.go:74`）。

## 长期记忆

- 组内长期记忆 `Memory`：最多 200 条、每条 ≤500 rune、30 天后标记复核（`server/internal/memories/memories.go:20`、`server/internal/memories/memories.go:23`、`server/internal/memories/memories.go:26`）；
  否定性结论正则总标复核（`server/internal/memories/memories.go:36`）；读取时 `human` 优先（`server/internal/memories/memories.go:58`）。
- 人工优先：AI 只能删 `source=ai` 记忆；同内容重复写入刷新 `updated_at`；满 200 报错（`server/internal/agentchat/memory.go:63`、`server/internal/agentchat/memory.go:121`）。
- API（`server/internal/api/memories.go:32`）：`GET /api/memories`（viewer，按组裁剪）、`POST /api/memories`、
  `PATCH /api/memories/{id}`、`DELETE /api/memories/{id}`（组内 analyst）。

## 前端接口

| 接口 | 说明 | 源码 |
| --- | --- | --- |
| `POST /api/agent-sessions` | 新建交互会话 | `server/internal/api/agentsessions.go:35` |
| `GET /api/agent-sessions?groupId=` | 列表 | `server/internal/api/agentsessions.go:68` |
| `GET /api/agent-sessions/{id}` | 详情 | `server/internal/api/agentsessions.go:84` |
| `GET /api/agent-sessions/{id}/messages?afterSeq=` | 消息分页（每页 1000） | `server/internal/api/agentsessions.go:94` |
| `POST /api/agent-sessions/{id}/messages` | 续聊（202） | `server/internal/api/agentsessions.go:118` |
| `GET /api/agent-sessions/{id}/events` | SSE：`snapshot` + 事件，25s keepalive | `server/internal/api/agentsessions.go:156` |
| `POST /api/agent-sessions/{id}/steer` | 追问 `{prompt}` | `server/internal/api/agentsessions.go:219` |
| `POST /api/agent-sessions/{id}/interactions/{interactionId}` | 回答交互 | `server/internal/api/agentsessions.go:251` |
| `GET /api/agent-sessions/{id}/tasks` | 任务板 | `server/internal/api/agentsessions.go:286` |
| `GET /api/agent-sessions/{id}/artifacts/{ref}` | 产物读取（offset/limit） | `server/internal/api/agentsessions.go:306` |
| `POST /api/agent-sessions/{id}/cancel` | 取消 | `server/internal/api/agentsessions.go:359` |
| `GET /api/copilot/active` / `POST /api/copilot/reset` | 最近活跃会话 / 重置 | `server/internal/api/ai_revisions.go:146`、`server/internal/api/ai_revisions.go:176` |
| `POST /api/incidents/{id}/fork-copilot` | 从事件分叉 | `server/internal/api/ai_revisions.go:49` |
| `GET /api/ai/live-agents`、`GET /api/ai/events` | 顶栏实时条与 SSE | `server/internal/api/ai_observability.go:28`、`server/internal/api/ai_observability.go:47` |
| `GET /api/incidents/{id}/trace`、`GET /api/tasks/runs/{sessionId}/trace`、`GET /api/ai/sessions/{sessionId}/artifacts/{ref}` | 追踪与产物 | `server/internal/api/ai_observability.go:115`、`server/internal/api/ai_observability.go:158`、`server/internal/api/ai_observability.go:216` |
| `GET /api/agent-reports*` | 报告列表/详情/HTML/PDF/已读 | `server/internal/api/agentsessions.go:382`、`server/internal/api/reportrender.go:39`、`server/internal/api/reportreads.go:53` |
| `GET /api/tasks*`、`GET /api/tasks/calendar` | 预设任务与日历 | `server/internal/api/tasks.go:130`、`server/internal/api/taskcalendar.go:94` |
| `/api/findings*` | 运维待办与决定 | `server/internal/api/findings.go:46`、`server/internal/api/finding_decisions.go:17` |
| `/api/memories*` | 长期记忆 | `server/internal/api/memories.go:32` |
| `/api/events/{id}/related`、`/explain` | 问 AI | `server/internal/api/eventai.go:59` |
| `/api/settings/repair-policy` | 有限修复范围（仅 admin） | `server/main.go:361`、`server/internal/repairpolicy/policy.go:214` |

前端调用封装见 `web/src/api.ts:1905`（agent-sessions）、`web/src/api.ts:2054`（agent-reports）、`web/src/api.ts:2124`（tasks）、
`web/src/api.ts:1330`（事件 explain）、`web/src/api.ts:1695`（memories）、`web/src/api.ts:384`（findings）、
`web/src/api.ts:2965`（live-agents/trace/artifacts）、`web/src/api.ts:3041`（AI 策略/技能）。
完整路由与认证见 [REST API](../07-platform/api.md)。

## 配置

| 环境变量 | 默认值 | 说明 | 源码 |
| --- | --- | --- | --- |
| `PI_MAX_TURNS` | 500 | 单会话最大轮数 | `server/main.go:1400` |
| `PI_TIMEOUT_SECONDS` | 14400 | 会话/任务超时 | `server/main.go:1395` |
| `PI_GROUP_DAILY_TOKENS` | 0 | 组 24h token 额度（0 不限） | `server/main.go:1400` |
| `PI_APPROVAL_TIMEOUT_SECONDS` | 600 | 审批等待超时 | `server/main.go:1395` |
| `PI_HISTORY_FOLD_KB` | 64 | 历史折叠阈值 | `server/main.go:1403` |
| `TASK_DELEGATION_MIN_ASSETS` | 10 | 大组并行子巡检员阈值；`0` 关闭 | `server/main.go:1390` |
| `SCHEDULE_INTERVAL_SECONDS` | 30 | 调度器 tick | `server/main.go:1426` |
| `SCHEDULE_SPREAD_MINUTES` | 15 | 错峰窗口 | `server/main.go:1422` |
| `TASKS_PATH` | `../tasks` | 预设任务目录 | `server/main.go:1425` |
| `CHROMIUM_PATH` | `chromium` | PDF 渲染浏览器 | `server/main.go:1420` |
| `SANDBOX_URL` / `SANDBOX_KEY` / `SANDBOX_CA_FILE` | 空 | 离线沙箱客户端 | `server/main.go:1364` |
| `SANDBOXD_ADDR` / `SANDBOXD_KEY` 等 | `:8090` / 必填 | 沙箱守护进程 | `server/cmd/sandboxd/main.go:42` |
| `PI_QUERY_DATABASE_URLS` | 空 | 组只读视图身份；未配置不注册 `query` | `server/internal/agentchat/query.go:16`、`../../deploy/pi-query/group-views.sql` |

控制台可改项（`aiconf`）：`SCHEDULE_MAX_RUNNING`（0–64，默认 0）与模型上下文/输出（`server/internal/aiconf/aiconf.go:27`、`server/internal/aiconf/aiconf.go:40`、`server/internal/aiconf/aiconf.go:175`）。

## 失败策略、边界与限制

- **失败不静默**：模型输出与工具结果视为不可信；命令结果 `unknown` 禁止重试（`server/internal/agentchat/service.go:1257`）；
  预算耗尽转 `idle` 并保留已有消息；超时/无报告走 `fallbackReport` 并标 `partial`（`server/internal/agentchat/fallback.go:21`）。
- **人工边界**：`followup` 原地修订固定 `allowLocked=false`，不可由工具参数绕过人工锁定（`server/internal/agentchat/copilot_dispatch.go:384`）；
  人工持有的待办 AI 只读，多待办需 `finding_id`，修复预算耗尽禁写（`server/internal/agentchat/finding_work.go:71`）。
- **审批与硬拒绝**：`exec` 命中名单交 AI 审计员；硬拒绝清单（停 agent、关机重启、清日志审计、清防火墙、格式化磁盘、
  删除系统目录/数据/备份/删库删卷）AI 发起一律不执行、不送评审（见 [命令执行闸门](command-gate.md)）。
- **沙箱无凭据**：`--network none` + `--cap-drop ALL` + `no-new-privileges` + 清空代理变量；槽满 503、超时退出 124
  （`server/cmd/sandboxd/main.go:76`、`server/cmd/sandboxd/main.go:157`）。
- **数据边界**：`eventai` 默认仅热表，冷归档需 `EVENT_ARCHIVE_READ`；`query` 禁管理权限/基表；
  模型未配置时复核保留 `open` 而非放行（`server/internal/findingreview/review.go:156`）。
- **已知限制**：`sandbox_exec` 仅当 `SANDBOX_URL` 配置后注册；无 Chromium 时 PDF 返回 `ErrNoChromium`；
  任务调度错峰只补一次、同组互斥；单节点并发计数与多节点不完全共享（`server/internal/schedule/scheduler.go:329`）。

## 源码地图

| 路径 | 职责 |
| --- | --- |
| `server/internal/agentchat/` | 会话、工具、预算、运行时桥接、SSE、任务租约（29 个文件，见上） |
| `server/internal/agentchat/service.go` | 会话主流程、工具注册与路由 |
| `server/internal/agentchat/solaris.go` | Solaris profile/工具装配、模型回退、sandboxExec |
| `server/internal/agentchat/solaris_live.go` | 实时事件、快照、任务板、产物读取 |
| `server/internal/agentchat/findings.go` | `track`/`ignore` 与待办状态 |
| `server/internal/agentchat/finding_work.go` | 待办认领、计划 CAS、证据与写闸门 |
| `server/internal/agentchat/copilot_dispatch.go` | 子会话检查/委派、上下文注入、跨节点 |
| `server/internal/schedule/` | `tasks.go` YAML、`scheduler.go` 调度、`spread.go` 错峰 |
| `server/internal/findings/` | 待办、计划/阻塞、决定、依赖唤醒 |
| `server/internal/repairpolicy/` | 有限修复委托、能力、窗口、磁盘前后证据 |
| `server/internal/repaircmd/` | 封闭修复命令解析与模板 |
| `server/internal/findingreview/` | 独立效果复核 |
| `server/internal/report/` | 报告格式、HTML/PDF 渲染 |
| `server/internal/sandboxexec/`、`server/cmd/sandboxd/` | 沙箱客户端与守护进程 |
| `server/internal/eventai/eventai.go`、`server/internal/aijob/aijob.go` | 问 AI 事件解读与异步作业 |
| `server/internal/memories/memories.go` | 长期记忆清洗与复核标记 |
| `server/internal/api/agentsessions.go`、`ai_revisions.go`、`ai_observability.go`、`tasks.go`、`taskcalendar.go`、`findings.go`、`finding_decisions.go`、`memories.go`、`eventai.go`、`reportrender.go`、`reportreads.go` | REST/SSE 接口 |
| `tasks/*.yml` | 21 个预设任务 |
| `deploy/sandbox/`、`deploy/pi-query/group-views.sql` | 沙箱与只读查询视图部署 |
| `web/src/app/copilot.tsx`、`web/src/components/CopilotDrawer.tsx`、`LiveAgentBar.tsx`、`Handoff.tsx` | Copilot 前端入口与顶栏 |
| `web/src/api.ts` | 前端 API 封装 |

**与旧文档漂移说明**：`steer` 字段为 `{prompt}`（非 `text`）；续聊字段为 `attachedContext`（非 `pageContext`）；
`fork-copilot` 字段为 `{groupId, title?, task?}`；`POST /api/agent-reports/read` 需 `?groupId=`；
`GET /api/copilot/active` 只查询不创建；预设任务实际为 21 个（含 `ops-followup`）；SSE 事件以
`server/internal/agentchat/solaris_live.go:21` 为准。
