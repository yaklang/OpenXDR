# AI 运行时与自治

`04-ai` 分部覆盖 OpenXDR 全部 AI 能力的进程内底座与自治闭环：模型配置与多模型容灾、Solaris Go SDK 运行时与跨节点会话、Orchestrator Copilot 交互式会话与定时任务、`exec` 命令执行闸门与审批、自治总控的事实 / 常设规矩 / 提问协议。它回答「模型怎么接、会话怎么跑、AI 能做什么写操作、谁批准、归属与授权问题从哪找答案」。源码入口集中在 `server/internal/airuntime/runtime.go:202`（`New`）、`server/internal/agentchat/service.go:47`（`Service`）、`server/internal/commandgate/gate.go:144`（`Issue`）与 `server/internal/questions/questions.go:157`（`Ask`）。

> 基线：v0.7.0（2026-12-16），以当前代码为准。返回 [文档总索引](../README.md)。相关：[安装](../install.md)、[部署与使用手册](../deployment.md)、[AI 事件研判](../03-detection/triage.md)、[自主响应](../05-response/autonomous-response.md)、[REST API](../07-platform/api.md)。

## 本节文档

| 文档 | 讲什么 | 什么时候读 |
|---|---|---|
| [runtime.md](runtime.md) | AI 运行时：进程内 Solaris Go SDK（`airuntime`）、会话与轮次执行、跨节点路由 `SessionNodeRouter`、SSE 遥测与脱敏、五维用量、`aiconf` 控制台配置与加密、`modelroute` 多模型容灾与冷却、`aiskills` L1'/L2/L3 热同步、`queryrole` 组只读库身份、`aijob` 后台任务、AI 环境变量 | 配置 AI 模型或运行参数；改 `airuntime` / `aiconf` / `aiskills` / `queryrole`；排查模型调用失败或会话断线 |
| [copilot.md](copilot.md) | Orchestrator Copilot、会话与工具：`agentchat` 会话生命周期与恢复、工具路由全表（`query` / `exec` / `report` / `track` / `identify` / `ask_controller` / `remember` / `forget` / `suppress` / `propose_close` 等）、预算与错峰、运维待办 `findings` 与 `repairpolicy` / `repaircmd` 有限修复、`schedule` 预设任务、`report` 报告渲染、`sandboxexec` 离线沙箱、`eventai` 问 AI 事件解读、组内长期记忆 | 改 Copilot 提示或工具；调定时任务与报告；改待办 / 修复 / 沙箱；排查会话卡住、报告失败 |
| [command-gate.md](command-gate.md) | 命令执行闸门与审批：组权限与命令名单（`DefaultAIDeny`）、平台硬拒绝清单、`commandgate.ReadOnly` 只读自动批准与冷却、AI 审计员 `commandreview` 当场评审、组管理员人工审批、飞书私聊审批（`feishuapproval`）、审计与 API | 改 `exec` 权限、名单或审批流；排查命令被拒 / 一直待批；配置飞书审批 |
| [autonomy-controller.md](autonomy-controller.md) | 自治总控：权威事实 `facts` 与运维意图 `intents`、常设规矩 `standingrules` 与动作模板、提问协议 `questions`（确定性查找、主题合并、待答问题、管理员作答回写）、SSH 钥匙盘点、组内长期记忆口径、P1a/P1b/P2 实现说明 | 改事实 / 规矩 / 提问协议；子 Agent 归属或授权问题答不了；排查待答问题与续期 |

## 本域源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/airuntime/` | 进程内 AI 运行时：`Runtime` 与 `New`（`server/internal/airuntime/runtime.go:146`、`server/internal/airuntime/runtime.go:202`）、`SyncConfig` 热更新（`server/internal/airuntime/runtime.go:623`）、单轮执行 `RunTurn`（`server/internal/airuntime/turn_runner.go:43`）、跨节点路由 `SessionNodeRouter`（`server/internal/airuntime/session_router.go:49`）、SSE 遥测 `TelemetryHub`（`server/internal/airuntime/telemetry.go:138`）、冷却追踪（`server/internal/airuntime/cooldown.go:11`） |
| `server/internal/aiconf/` | 控制台可改的 AI 配置：`settings` 表键 `"ai"`、缓存 15s（`server/internal/aiconf/aiconf.go:24`、`server/internal/aiconf/aiconf.go:25`）、上下文窗口默认 128_000（`server/internal/aiconf/aiconf.go:27`）、`HOST_CREDENTIAL_KEY` 加密落库（`server/internal/aiconf/aiconf.go:3`、`server/internal/aiconf/aiconf.go:659`）、模型目录与路由（`server/internal/aiconf/providers.go:178`） |
| `server/internal/aiskills/` | L1' 策略与 L2/L3 Skill 管理：PostgreSQL 真相源、物化到 `SOLARIS_DATA_DIR/skills`、NATS 主题 `openxdr.ai.surface.reload` 热同步（`server/internal/aiskills/manager.go:26`、`server/internal/aiskills/manager.go:48`） |
| `server/internal/modelroute/` | 候选端点 `Endpoint`（`server/internal/modelroute/route.go:11`）：地址、密钥、模型整组替换，仅服务端内存与可信输入传递 |
| `server/internal/queryrole/` | 每组一个只读 schema 与登录角色，组过滤固化在视图（`server/internal/queryrole/queryrole.go:29`、`server/internal/queryrole/queryrole.go:47`）；手工流程见 `deploy/pi-query/group-views.sql` |
| `server/internal/aijob/`、`server/internal/piruntime/` | 后台模型任务 `aijob`（单次上限 5 分钟 `server/internal/aijob/aijob.go:22`）；`piruntime` 仅保留会话层共用契约类型（`server/internal/piruntime/runtime.go:1`） |
| `server/internal/agentchat/` | Copilot 与定时任务会话服务 `Service`（`server/internal/agentchat/service.go:47`）、启动 `Start`（`server/internal/agentchat/service.go:200`）、定时任务入口 `RunTask`（`server/internal/agentchat/task.go:24`）、工具表（`server/internal/agentchat/service.go:1075`）、长期记忆工具（`server/internal/agentchat/memory.go:63`） |
| `server/internal/sandboxexec/`、`server/cmd/sandboxd/`、`deploy/sandbox/` | 离线断网沙箱：客户端 `Exec`（`server/internal/sandboxexec/client.go:74`），`SANDBOX_URL` 接入（`server/main.go:1370`）；守护进程仅 `GET /healthz`、`POST /exec`（`server/cmd/sandboxd/main.go:305`、`server/cmd/sandboxd/main.go:306`） |
| `server/internal/commandgate/`、`commandreview/`、`feishuapproval/` | 命令闸门 `Issue` / `Decide`（`server/internal/commandgate/gate.go:144`、`server/internal/commandgate/gate.go:431`）、默认 AI 高风险名单（`server/internal/commandgate/defaults.go:38`）、硬拒绝清单（`server/internal/commandgate/review.go:26`）、只读判定（`server/internal/commandgate/readonly.go:14`）、AI 审计员（`server/internal/commandreview/review.go:73`）、飞书审批（`server/internal/feishuapproval/notify.go:22`） |
| `server/internal/findings/`、`repairpolicy/`、`repaircmd/`、`findingreview/` | 运维待办状态与领取（`server/internal/findings/findings.go:31`、`server/internal/findings/work.go:132`）、有限修复委托（`server/internal/repairpolicy/policy.go:51`、`server/internal/repairpolicy/policy.go:380`）、封闭回收语法（`server/internal/repaircmd/reclaim.go:13`）、效果独立复核（`server/internal/findingreview/review.go:156`） |
| `server/internal/schedule/`、`tasks/`、`server/internal/report/` | 预设任务调度 `Scheduler.Run`（`server/internal/schedule/scheduler.go:86`）、YAML 加载 `LoadDir`（`server/internal/schedule/tasks.go:98`）、`tasks/*.yml` 共 21 个；报告 HTML/PDF（`server/internal/report/report.go:63`、`server/internal/report/report.go:92`） |
| `server/internal/eventai/`、`memories/`、`worklimit/` | 问 AI 事件解读（`server/internal/eventai/eventai.go:247`）；组内长期记忆上限 200（`server/internal/memories/memories.go:20`）；并发限流（`server/internal/worklimit/limit.go:13`，报告 PDF 槽位 `server/internal/report/report.go:28`） |
| `server/internal/facts/`、`standingrules/`、`questions/` | 权威事实查询 `Lookup`（`server/internal/facts/facts.go:270`）、常设规矩循环（`server/internal/standingrules/runner.go:85`）、提问与确定性查找（`server/internal/questions/questions.go:157`、`server/internal/questions/questions.go:342`）、管理员作答（`server/internal/questions/answer.go:65`） |
| `server/internal/triage/`、`suppressreview/`、`closurereview/`、`server/internal/api/` | 与 AI 共用运行时的相邻子系统（详见 03-detection）；AI 相关 REST 处理（`agentsessions.go`、`tasks.go`、`findings.go`、`commandpolicy.go`、`questions.go`、`eventai.go`、`memories.go`、`triageruns.go` 等） |
| `server/main.go` | 装配与单活任务：`startAIRuntime`（`server/main.go:782`）、`startChat`（`server/main.go:1392`）、`startScheduler`（`server/main.go:1424`）、`closure-review` / `questions-renewal` / `triage` / `standing-rules` / `suppression-review` / `feishu-approval` / `schedule` 单活（`server/main.go:333`、`server/main.go:339`、`server/main.go:340`、`server/main.go:356`、`server/main.go:697`、`server/main.go:355`、`server/main.go:1442`） |

## 边界与相邻分部

本分部只写 **AI 运行时、会话与工具、命令闸门、自治总控**；不写检测规则与研判算法、响应指令下发与签名、REST 全量端点、控制台页面实现、部署步骤。

| 主题 | 去哪里读 |
|---|---|
| 事件模型、数据表、服务启动装配、术语 | [01-overview — 总览](../01-overview/README.md) |
| AI 两阶段事件研判 `triage`、抑制评审 `suppressreview`、复核口径与自动结案 `closurereview` | [03-detection — 检测、降噪与研判](../03-detection/README.md)：[AI 事件研判](../03-detection/triage.md)、[误报抑制与良性链](../03-detection/suppress.md)、[复核口径与自动结案](../03-detection/closure.md) |
| 自主响应引擎 `containment`、响应动作与指令签名、响应效果复核 | [05-response — 响应与处置](../05-response/README.md)：[自主响应](../05-response/autonomous-response.md)、[响应效果复核](../05-response/verification.md) |
| 资产图谱与 AI 标注、身份与目录同步 | [06-assets — 资产、身份、漏洞与变更](../06-assets/README.md) |
| REST API 全量端点、认证/RBAC/审计/主密钥、控制台、集群与可观测性、规则工具与发版 | [07-platform — 平台、接口与运维](../07-platform/README.md)：[REST API 参考](../07-platform/api.md)、[认证与审计](../07-platform/security.md)、[管理控制台](../07-platform/console.md) |
| 诱饵远程安装等使用 AI 闸门的场景 | [08-deception — 诱饵防御](../08-deception/README.md) |
| 早期 AI 原生设计稿与路线图 | [09-history — 历史与实验记录](../09-history/README.md) |
| 安装、环境变量、日常部署 | [安装](../install.md)、[部署与使用手册](../deployment.md) |

## 阅读顺序建议

1. **配置 AI 模型、排查调用失败**：[AI 运行时](runtime.md)（总览、`aiconf` 与模型容灾、配置、失败策略）→ [部署与使用手册](../deployment.md)（`AI_*` / `SOLARIS_*` 环境变量）→ [认证与审计](../07-platform/security.md)（`HOST_CREDENTIAL_KEY` 与脱敏）。
2. **改 Copilot、工具或定时任务**：[AI 运行时](runtime.md) → [Copilot 与会话](copilot.md)（工具路由、预算、预设任务、报告、沙箱、长期记忆）→ [命令执行闸门](command-gate.md)（`exec` 走闸门）→ [REST API](../07-platform/api.md)。
3. **改 `exec` 权限、审批或飞书审批**：[命令执行闸门](command-gate.md) → [Copilot 与会话](copilot.md)（`exec` 与待办修复）→ [响应效果复核](../05-response/verification.md)（指令核验）。
4. **改自治总控、事实 / 规矩 / 提问 / 记忆**：[自治总控](autonomy-controller.md) → [Copilot 与会话](copilot.md)（长期记忆与 `track`）→ [AI 事件研判](../03-detection/triage.md)、[复核与自动结案](../03-detection/closure.md)（消费方）。
5. **从入口追 AI 全链**：[01-overview 架构总览](../01-overview/architecture.md) → [AI 运行时](runtime.md) → [Copilot 与会话](copilot.md) → [命令执行闸门](command-gate.md) → [自治总控](autonomy-controller.md) → [自主响应](../05-response/autonomous-response.md)。

## 相关链接

- [文档总索引](../README.md) · [安装](../install.md) · [部署与使用手册](../deployment.md)
- [项目 README](../../README.md) · [AGENTS.md](../../AGENTS.md) · [CHANGELOG.md](../../CHANGELOG.md) · [ARCH.md](../../ARCH.md)（目标架构讨论稿，不代表当前实现）
- [离线沙箱部署说明](../../deploy/sandbox/README.md) · [组只读视图 SQL](../../deploy/pi-query/group-views.sql)

## 源码地图

| 入口 | 职责与行号 |
|---|---|
| `server/internal/airuntime/runtime.go:202`、`server/internal/airuntime/turn_runner.go:43` | `New` 构造运行时；`RunTurn` 单轮执行 |
| `server/internal/airuntime/session_router.go:60`、`server/internal/airuntime/telemetry.go:152` | `NewSessionNodeRouter` 跨节点路由；`NewTelemetryHub` SSE 遥测 |
| `server/internal/aiconf/aiconf.go:24`、`server/internal/aiconf/aiconf.go:27` | `settings` 键 `"ai"`；默认上下文窗口 128_000 |
| `server/internal/aiskills/manager.go:48` | `New` 初始化 Skill 管理器与 NATS 热同步 |
| `server/internal/agentchat/service.go:200`、`server/internal/agentchat/task.go:24` | Copilot 会话 `Start`；定时任务 `RunTask` |
| `server/internal/commandgate/gate.go:144`、`server/internal/commandgate/gate.go:431` | 命令闸门 `Issue` 与人工审批 `Decide` |
| `server/internal/commandgate/readonly.go:14`、`server/internal/commandgate/defaults.go:38` | `ReadOnly` 只读判定；`DefaultAIDeny` 默认高风险名单 |
| `server/internal/schedule/scheduler.go:86`、`server/internal/report/report.go:92` | 预设任务调度 `Run`；报告 `PDF` 渲染 |
| `server/internal/sandboxexec/client.go:74`、`server/cmd/sandboxd/main.go:297` | 离线沙箱客户端 `Exec`；沙箱守护进程入口 |
| `server/internal/questions/questions.go:157`、`server/internal/facts/facts.go:270` | 提问协议 `Ask`；事实查询 `Lookup` |
| `server/internal/triage/engine.go:154`、`server/internal/triage/tools.go:24` | 研判循环 `Run`；8 个只读调查工具，另有按事件提供的 `query_traffic`（详见 [AI 事件研判](../03-detection/triage.md)） |
| `server/main.go:782`、`server/main.go:1392`、`server/main.go:1424` | `startAIRuntime`、`startChat`、`startScheduler` 装配 |
