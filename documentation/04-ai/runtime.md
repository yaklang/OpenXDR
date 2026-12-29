# AI 运行时

`server/internal/airuntime` 是 OpenXDR 全部 AI 能力的进程内底座：它用 Solaris Agent Go SDK（`github.com/LordCasser/solaris-agent/go/v2`）承载模型推理、工具编排、会话持久化与轮次执行，取代了历史上的独立 Node.js Pi 子进程。上层的事件研判（`triage`）、Orchestrator Copilot 与定时任务（`agentchat`）、独立审计员（`commandreview` / `suppressreview` / `findingreview` / `closurereview`）和日志解读、资产标注、文档导入等一次性任务，都通过同一个 `airuntime.Runtime` 调用模型。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[Copilot 与会话](copilot.md)、[命令执行闸门](command-gate.md)、[自治总控](autonomy-controller.md)、[AI 事件研判](../03-detection/triage.md)、[REST API](../07-platform/api.md)、[部署配置](../deployment.md)。

## 1. 总览与模块图

`airuntime.Runtime` 在进程内持有唯一的 Solaris `AgentServer`（懒启动，首次请求或 `SyncConfig` 时拉起），按 `aiconf` 当前配置动态装配 Provider 目录与画像（Profile），通过 `UpdateSurface` 原子热更新，不重启进程、不中断在途会话。

```
aiconf.Store（settings 表 "ai" + 环境变量默认）
   │ Get(ctx) 每 15s 缓存 / 保存即回调 OnChange
   ▼
airuntime.Runtime
 ├─ config.go     BuildCatalog / ResolveCandidates（主服务 + 最多 4 套备用服务）
 ├─ runtime.go    懒启动 AgentServer、Profile/工具/Skill/DefenseScope 热更新、在途模型租约
 ├─ accessor.go   LocalSessionAccessor（SOLARIS_DATA_DIR，引用计数）
 ├─ turn_runner.go RunTurn（WatchStream 观察 + 权威终态 + 用量对账）
 ├─ watch.go      TurnAnchor / InspectTurnOutcome / UsageLedger / slow-observer 重建
 ├─ cooldown.go   ClassifyTurnFailure / CooldownTracker（冷却与候选重排）
 ├─ structured.go RunStructured（隔离严格契约）/ SwitchModelOnFailure（会话原地切模）
 ├─ probe.go      RunSafeProbe（同会话无历史只读探针）
 ├─ session_router.go SessionNodeRouter（NATS 跨节点 request/reply）
 ├─ telemetry.go  TelemetryHub（LiveAgentBar / SSE）
 ├─ trace.go      ProjectEntityTrace / ReadRedactedArtifactSlice（脱敏）
 ├─ usage.go      五维用量解析与探针认领去重
 └─ ping.go       TestConnection（控制台「测试连接」）
```

周边包：`aiconf`（控制台可改配置与密钥/请求头加密）、`modelroute`（仅内存传递的端点：地址、密钥、模型与自定义请求头）、`aiskills`（L1' 策略与 L2/L3 Skill）、`queryrole`（组只读 DB 身份）、`aijob`（后台 AI 任务）、`piruntime`（仅保留契约类型）、`agentchat` / `triage`（画像与工具面注册）。

画像注册在启动时集中完成（`server/main.go:819-823`）：`triage.EnsureSolarisSurface`（`server/internal/triage/solaris.go:250`，研判调查员 / 综合 / 专家 / 深度增强）与 `agentchat.EnsureSolarisSurface`（`server/internal/agentchat/solaris.go:309`，`xdr-chat-assistant`、`xdr-task-runner`、`xdr-task-runner-large`、`xdr-task-worker`），底座另有兜底画像 `xdr-default`（`server/internal/airuntime/runtime.go:28`）。

## 2. 会话与轮次执行

### 2.1 节点归属与本地持久化

- 会话数据卷由 `SOLARIS_DATA_DIR` 指定（默认 `./data/solaris`，`server/main.go:783`），Solaris 以 `LayoutPerSessionDir` + `LockScopeVolume` 落盘（`server/internal/airuntime/runtime.go:962-963`）。
- 节点标识优先取 `NODE_ID`；为空时首次取主机名写入 `<SOLARIS_DATA_DIR>/node-id` 并固定，之后一律读文件（`server/internal/airuntime/runtime.go:268-293`），避免容器重建后主机名变化导致旧会话归属对不上。
- `LocalSessionAccessor`（`server/internal/airuntime/accessor.go:57`）对打开的会话句柄做引用计数：`ReleaseSession` 仅在最后一个持有者归还时关闭底层句柄（`server/internal/airuntime/accessor.go:122`），避免只读追问关掉正在运行的研判/对话。
- 归属校验 `CheckNodeOwnership`（`server/internal/airuntime/accessor.go:73`）：`ownerNodeID` 非空且不等于本节点即返回 `ErrWrongNode`，API 层映射 HTTP 409，绝不静默覆写。
- 会话目录格式为 Solaris Schema v8。0.7.0 及以前留下的 Schema v7 目录打不开：`DeleteSession` 遇到 `session-schema-unsupported` 或 `corrupt-session` 时，直接移除 `sessions/` 下名字完全一致的普通目录（拒绝符号链接与 `..`，`server/internal/airuntime/runtime.go:581-620`），对话随后按数据库历史摘要重建；旧研判会话的只读追问、分叉与轨迹视图降级为数据库最新结论快照（`IsSessionUnavailableError`，`server/internal/airuntime/accessor.go:18-35`）。升级后新会话是 v8，回退到 v1 SDK 的旧版本删不掉它们，升级按单向处理。
- `DeleteSession` 若运行时未冷启动会按需拉起再删（`server/internal/airuntime/accessor.go:142`），不静默跳过。

### 2.2 跨节点路由 SessionNodeRouter

`SessionNodeRouter`（`server/internal/airuntime/session_router.go:49`）在配置 `NATS_URL` 时连接 NATS，并订阅主题 `openxdr.ai.node.<NODE_ID>`（`server/internal/airuntime/session_router.go:92`）；单机或目标即本节点时零网络开销本地直调。

| 项 | 行为 | 源码 |
|---|---|---|
| 请求操作 `op` | `probe` / `inspect` / `artifact` / `followup` / `fork_seed` | `server/internal/airuntime/session_router.go:21-39` |
| 远端处理超时 | `remoteHandleTimeout = 3m`；调用方未设 deadline 时按 `3m+15s` 兜底 | `server/internal/airuntime/session_router.go:45`, `:172-177` |
| 重试 | 仅对 `nats.ErrNoResponders` 走 `natsretry.Default` 有界重试 | `server/internal/airuntime/session_router.go:178-186` |
| 不可达 | 返回 `ErrNodeOffline`（未配 NATS 或节点离线），调用方降级到 DB 快照或返回 502 | `server/internal/airuntime/session_router.go:18`, `:164` |
| 异步处理 | 订阅回调起 goroutine，避免阻塞 NATS 分派协程 | `server/internal/airuntime/session_router.go:110-134` |

启动时若 NATS 连接或处理器注册失败，仅告警并降级为单机本地直调（`server/main.go:285-295`）。会话的 `owner_node_id` 记在 `agent_sessions`（`server/ent/schema/agentsession.go:46`），非归属节点的写入、追问、取消等按 Fail-Closed 返回 409（`server/internal/agentchat/solaris_live.go:546-548`）。

### 2.3 RunTurn：单轮执行、流式观察与断线恢复

`airuntime.RunTurn`（`server/internal/airuntime/turn_runner.go:43`）是统一轮次执行器：

1. 登记在途模型租约（`AcquireActiveModel` / `ReleaseActiveModel`，`server/internal/airuntime/turn_runner.go:56-62`），防止配置热更新移除仍在用的模型；
2. 记录轮次锚点 `CaptureTurnAnchor`（`server/internal/airuntime/watch.go:94`），创建 `UsageLedger`（`server/internal/airuntime/watch.go:276`）；
3. 先 `sess.Watch` 再 `Dispatch` 派发输入，避免漏掉起始事件；
4. 观察协程消费 `WatchStream`：喂 `RunTracker`、处理 `conversationBinding`（原地切模后更新租约）、`turnStarted`、`usage`（过账本去重）、`turnCompleted/turnFailed/turnCancelled`；触发 `OnEvent` / `OnReconnect`；
5. 主协程等 `sess.WhenConversationIdle` 确认空闲，再给观察协程 100ms 排空尾部帧（`server/internal/airuntime/turn_runner.go:258-300`）；
6. 终态以 `InspectTurnOutcome`（`server/internal/airuntime/watch.go:132`）从持久化轮次记录读出为准，不信任流上是否收到帧；若空闲却未终态，补一次取消并报错（`server/internal/airuntime/turn_runner.go:321-330`）。

上层取消或超时时，先 `CancelConversation` 再等 Solaris 完成取消结算（落盘未配对工具的取消回执、部分用量与 `TurnRecord.partialOutput`），随后对账并读出终态（`server/internal/airuntime/turn_runner.go:260-280`）。对话被手动停止时，`agentchat` 把 `partialOutput` 作为 `partial=true`、`stopReason="aborted"` 的助手消息写入 `session_messages` 供回看（`server/internal/agentchat/solaris.go:1149`）；Solaris 不把它写进权威对话日志，会话重建摘要也只排除 `partial` 残稿（`legacyHistoryDigest`，`server/internal/agentchat/solaris.go:1783`），停止或出错时同步的完整消息仍算历史。

`WatchStream` 遇到 slow-observer 时自动重建订阅，最多连续 `DefaultMaxSlowObserverReconnects = 16` 次（`server/internal/airuntime/watch.go:18`，`server/internal/airuntime/turn_runner.go:146-179`）；重建后调用 `UsageLedger.Reconcile` 补账，避免旧帧重放导致重复计费或漏记。轮次结束统一 `Reconcile` 一次（`server/internal/airuntime/watch.go:319`），即使 `OnEvent` 报错（如超预算）也先落完已产生用量（`server/internal/airuntime/turn_runner.go:302-312`）。

### 2.4 预算、压缩与优雅收尾

- 助手/任务会话画像默认限额：`MaxTurnSteps=520`、`MaxTurnModelCalls=500`、`MaxTurnToolCalls=1000`（`server/internal/agentchat/solaris.go:375-379`）；`PI_MAX_TURNS`（默认 500）经 `Service.maxTurns` 上限夹到 1000（`server/internal/agentchat/service.go:950-953`）。根对话跨故障切换累计调用数，每次派发前用 `UpdateLimits` 重设剩余额度（`server/internal/agentchat/solaris.go:1021-1044`）。
- 交互对话、定时任务与研判/深度增强画像都启用 `RecallConfig`（`server/internal/agentchat/solaris.go:350`、`server/internal/triage/solaris.go:237`）：压缩后的视图带 `<unit_spine>` 目录索引，模型可调用 `recall_context` 在本地按关键词、单元范围或消息切片召回被压缩的原文，不额外调用模型。
- 上下文压缩使用 Solaris 原生 `CompactionOptions`（`server/internal/agentchat/solaris.go:347-353`），前端在压缩开始/结束时收到事件；`PI_HISTORY_FOLD_KB`（默认 64）仅用于旧会话历史回读折叠兜底（`server/main.go:1408`）。
- 时间预算临近时，助手会话通过 `Steer` 原地收窄工具集并注入收尾指令，保留前缀 KV 缓存（`server/internal/agentchat/solaris.go:1047-1084`）。
- `runTimeout` 级差异（研判/会话/审计）与具体工具面见 [Copilot 与会话](copilot.md) 与 [AI 事件研判](../03-detection/triage.md)。
- 独立审计与结构化任务走 `RunStructured`（`server/internal/airuntime/structured.go:85`）：全新无历史、零业务工具会话，严格 JSON Schema（`CompletionModeStrict`），单轮默认最多 3 次模型调用（`defaultMaxTurnModelCalls`）、默认输出 8000 token（`server/internal/airuntime/structured.go:17-20`），校验失败可同轮自修正；可回退错误切换下一候选，超时按 `FailureUpstream` 冷却 60s 后切备（`server/internal/airuntime/structured.go:204-224`）。
- `RunSafeProbe`（`server/internal/airuntime/probe.go:117`）在现有会话上跑无历史只读探针，默认输出上限 8192（`server/internal/airuntime/probe.go:14`），用量按 `(session, requestRef)` 认领去重（TTL 30 分钟，`server/internal/airuntime/usage.go:100-143`）。
- DeepSeek 前缀缓存：SDK 的旁路探针在 inherit 模式下发 `tool_choice=none`，带 schema 时再发 `response_format=json_schema`，DeepSeek 会因此改写提示词最前段，整段会话都不命中（实测命中 11%，两个字段都去掉为 98%）。`prefixCacheProtocol`（`server/internal/airuntime/prefix_cache.go:21`）只对 DeepSeek 官方端点（`deepseek.com` 及其子域，chat-completions）去掉这两个字段：schema 改写进最后一条用户消息，由 SDK 本地严格校验；模型仍发工具调用的按无效流拒收，走原有的 disabled 模式重试。其他供应商与自建端点的请求不变。

## 3. 实时 SSE 遥测、Trace 脱敏与用量

### 3.1 TelemetryHub 与实时接口

`TelemetryHub`（`server/internal/airuntime/telemetry.go:138`）维护在跑会话快照与按组过滤的订阅者：

| 项 | 行为 | 源码 |
|---|---|---|
| 注册运行 | `BeginRun(TelemetryMeta)`，初始阶段「准备推理」，立即广播 | `server/internal/airuntime/telemetry.go:167` |
| 合并推送 | 高频工具/token 变化在 `telemetryFlushWindow = 75ms` 内最多推一次 | `server/internal/airuntime/telemetry.go:20`, `:575-594` |
| 步骤上限 | 快照只保留最近 `maxTelemetrySteps = 12` 个工具步骤 | `server/internal/airuntime/telemetry.go:19`, `:641-642` |
| 订阅通道 | 每订阅者缓冲 64 条，满了丢弃（不阻塞推理） | `server/internal/airuntime/telemetry.go:514-519` |
| 事件类型 | `agents.update` / `incident.updated` / `verdict.revised` / `question.opened` | `server/internal/airuntime/telemetry.go:93-100` |
| 版本号 | 全局单调 `version`，随每次广播/发布递增 | `server/internal/airuntime/telemetry.go:491-498` |
| SDK 版本 | `SolarisAgentVersion()` 从 Go `BuildInfo` 动态读取 | `server/internal/airuntime/runtime.go:46-76` |

接口（`server/internal/api/ai_observability.go:27`）：

- `GET /api/ai/live-agents`（viewer，按可见组裁剪）：返回 `LiveAgentsSnapshot`（`status`、`activeCount`、`runs`、`solarisVersion`），`Cache-Control: no-store`（`server/internal/api/ai_observability.go:28`）。
- `GET /api/ai/events`（viewer）：SSE，首帧 `agents.update` 快照，之后按事件类型推送；25 秒 `: keepalive` 心跳；`X-Accel-Buffering: no`（`server/internal/api/ai_observability.go:47-111`）。

### 3.2 Trace 投影与脱敏

- `ProjectEntityTrace`（`server/internal/airuntime/trace.go:186`）基于 `AISessionBinding` 绑定与 Solaris `SessionInspector` 投影实体轨迹，并叠加 `TelemetryHub` 实时状态；接口 `GET /api/incidents/{id}/trace`（`server/internal/api/ai_observability.go:115`）与 `GET /api/tasks/runs/{sessionId}/trace`（`server/internal/api/ai_observability.go:158`），均按可见组 viewer 鉴权、`no-store`。
- 产物读取 `GET /api/ai/sessions/{sessionId}/artifacts/{ref}`（`server/internal/api/ai_observability.go:216`）：优先按 `AISessionBinding` 鉴权，兼容 `chat-<uuid>`；`offset` 默认 0，`limit` 默认 16384、最大 65536；跨节点经 `NodeRouter` 的 `artifact` 操作读取；`ReadRedactedArtifactSlice`（`server/internal/airuntime/trace.go:596`）先在完整内容上脱敏再按 UTF-8 边界切片，单次读取上限 `maxArtifactRedactBytes = 4 MiB`（`server/internal/airuntime/trace.go:592`），防止平移 offset 绕过前缀脱敏。
- 脱敏规则（`server/internal/airuntime/trace.go:815-841`）：键名含 `password` / `passwd` / `passphrase` / `secret` / `token` / `api_key` / `apikey` / `api-key` / `access_key` / `accesskey` / `authorization` / `cookie` / `private_key` / `privatekey` / `credential` 等置 `[REDACTED]`；文本正则覆盖 PEM/PGP 私钥块、`Authorization` 头（含 JSON 引号写法）、Bearer/Basic 令牌、Cookie、URL 内嵌密码、`password=`/JSON 键值（键名含 password/passwd/passphrase/pass/pwd/secret/token/api_key/access_key/private_key/credential 及中文「密码/口令/密钥/令牌」）、mysql `-p`、sshpass `-p` / redis-cli `-a`/`--pass` 口令、`-u user:pass`、GitHub token、crypt(3) 哈希（`server/internal/airuntime/trace.go:816`、`server/internal/airuntime/trace.go:823-840`）。`RedactSecretText`（`server/internal/airuntime/trace.go:884`）供 `ClassifyTurnFailure` 对上游原文先脱敏（`server/internal/airuntime/cooldown.go:74`）。
- 敏感凭据追踪：`trace.go` 的 `redactSensitiveMap` / `redactSensitiveValue`（`server/internal/airuntime/trace.go:843-882`）递归处理 map/数组中的键与字符串。

### 3.3 五维用量统计

- 五维字段：`input` / `output` / `cacheRead` / `cacheWrite` / `reasoning`，另加调用次数 `calls`（`server/internal/airuntime/usage.go:13-20`）。缓存命中率分母取 `max(input, cacheRead)`（`server/internal/airuntime/usage.go:34-40`）。
- `ParseWatchUsageEvent`（`server/internal/airuntime/usage.go:68`）从 `WatchEvent(type="usage")` 投影 `UsageEvent`；`Feature` 取值含 `command_review` / `suppress_review` / `finding_review` / `closure_review` / `containment_review` / `annotate` / `explain` / `host_import` / `triage` / `chat` / `task`（`server/internal/airuntime/usage.go:44-47`）。
- 落库：`aiconf.Record5DContext` 写 `ai_usages` 表（`feature`、`model`、`input`、`output`、`cache_read`、`cache_write`、`reasoning`、`calls`、`ts`，见 `server/ent/schema/aiusage.go:16-29` 与 `server/internal/aiconf/usage.go:28-45`），单次写超时 5 秒，失败只告警不影响调用。
- `usageQueue`（`server/main.go:706-780`）：容量 256 的异步队列，`OnUsage` 推送非 `chat`/`task` 的用量（`server/main.go:804-815`）；`chat`/`task` 已由 `agentchat` 增量投影到 `session_messages`，不重复写 `ai_usages`（`server/main.go:808-812`）。队列满时丢弃并告警；优雅停机最多等 10 秒排空，超时取消在途写入并放弃剩余统计（`server/main.go:166`）。
- 查询：`GET /api/settings/ai/usage?days=&tz=`（`server/internal/api/settings.go:243`）：`days` 1–365 默认 30，`tz` 非法或空回退 `UTC`；`aiconf.Usage`（`server/internal/aiconf/usage.go:107`）合并 `session_messages`（chat/task）与 `ai_usages`（其余 feature，排除 chat/task）按天/用途/模型聚合并给出用量 Top 10 会话（`server/internal/aiconf/usage.go:82-105`）。

## 4. 模型调用与容灾

### 4.1 aiconf：配置来源、加密与热更新

- 真相源：`settings` 表主键 `ai`（`settingKey = "ai"`，`server/internal/aiconf/aiconf.go:24`），`stored` JSON 中字段为 `nil` 表示未在控制台改过、沿用环境变量；`Get` 带 15 秒缓存（`cacheTTL`，`server/internal/aiconf/aiconf.go:25`, `:262-278`），读库失败沿用上次结果，从未读成功则用环境变量默认值（`server/internal/aiconf/aiconf.go:260-275`）。
- 来源优先级：控制台保存值 > 环境变量默认值；`View.Source` 逐项标注 `console` / `env`（`server/internal/aiconf/aiconf.go:405-445`）。`Patch.Reset` 可把项恢复回环境变量（可重置白名单见 `server/internal/aiconf/aiconf.go:568-572`）。
- 密钥加密：使用与主机凭据相同的 `HOST_CREDENTIAL_KEY`（`hostimport.Vault`），作用域为 `setting:ai:<field>` 与 `setting:ai:provider:<id>`（`server/internal/aiconf/aiconf.go:358`, `server/internal/aiconf/providers.go:103,147`）；未配 `HOST_CREDENTIAL_KEY` 时拒绝在控制台保存密钥（`ErrNoVault`，`server/internal/aiconf/aiconf.go:490`）。解不开时主服务密钥退回环境变量（`server/internal/aiconf/aiconf.go:352-365`），备用服务密钥解不开则停用该服务（`server/internal/aiconf/providers.go:97-108`）。
- 自定义请求头：主服务与每套备用服务都可配置，随模型请求、`/models` 拉取与测试连接发送（`server/internal/aiconf/aiconf.go:87`、`server/internal/aiconf/providers.go:17`、`server/internal/aiconf/models.go:21-30`）。值按密钥管理：用 `HOST_CREDENTIAL_KEY` 加密，作用域为 `setting:ai:header:<lower-name>` 与 `setting:ai:provider:<id>:header:<lower-name>`（`server/internal/aiconf/headers.go:137-144`）；`View` 只返回名称与末四位（`server/internal/aiconf/aiconf.go:379`、`server/internal/aiconf/providers.go:172`），不写日志或审计。`headers` 整表替换当前集合，同名项（不区分大小写）值省略/`null` 时沿用已保存密文，显式空列表清空（`resolveHeaderPatches` / `saveHeaders`，`server/internal/aiconf/headers.go:169`、`:193`）。每套最多 16 个；名称须为 ≤64 字符的 RFC 7230 token 且不区分大小写去重，值可为空或不超过 1024 个可打印 ASCII 字符且首尾无空格；协议/平台保留头（`Authorization`、`Content-Type`、`Host`、连接控制头、`x-api-key` 与 `x-opencode-*`）拒绝（`checkHeaderPatches`，`server/internal/aiconf/headers.go:67-73`、`:113-135`）。换服务地址时若原地址存有请求头，须显式重填全部值或清空，否则 `ErrHeaderReuse`（`checkHeaderReuse`，`server/internal/aiconf/headers.go:238-267`；主服务密文解不开时也按存有旧请求头处理，`server/internal/aiconf/aiconf.go:583`、`:726`）。空值请求头不直接写进 Solaris Provider（SDK 校验不接受空值），目录暂存后由协议包装在请求发出前补回，三种协议都会真正发送空值头（`server/internal/airuntime/config.go:413-432`、`server/internal/airuntime/headers_protocol.go:12-26`）。解不开的主服务请求头整体忽略并记日志，备用服务则停用该服务（`server/internal/aiconf/aiconf.go:336-343`、`server/internal/aiconf/providers.go:111-119`）。
- 换地址防密钥复用：`checkKeyReuse`（`server/internal/aiconf/aiconf.go:871-888`）要求更换 `baseUrl` 时必须同时提供新密钥或先清空旧密钥，否则 `ErrKeyReuse`；`Preview` 用表单未保存值校验（`server/internal/aiconf/aiconf.go:754`）。
- 保存后热更新：`Save` 成功触发 `OnChange`，`startAIRuntime` 在 10 秒超时内调用 `rt.SyncConfig`（`server/main.go:827-837`），目录指纹变化即 `UpdateSurface`；`ErrNotConfigured` 静默忽略。
- 校验（`Patch.Check`，`server/internal/aiconf/aiconf.go:493-566`）：`baseUrl` 须 http(s)、无内嵌凭据/查询/片段；`protocol` 三选一；`reasoningEffort` 七档或空；数值区间见下文「配置」；主服务 `fallbackModels` 最多 8 个（逗号分隔、无空白、不重复）；备用服务最多 4 套、每套最多 3 个备用模型（`server/internal/aiconf/providers.go:60-83`）；备用服务 ID 匹配 `^[a-zA-Z0-9_-]{1,40}$`；模型名 ≤128、密钥 ≤512 且无空白；`vtAlertMin` 0–100。改上下文窗口或最大输出时要求最大输出 ≤ 窗口一半（`checkConfigRelations`，`server/internal/aiconf/aiconf.go:858-869`）；只改窗口且旧值被夹紧时自动下调输出保持原有效值（`server/internal/aiconf/aiconf.go:838-842`）。

### 4.2 模型目录与协议

`BuildCatalog`（`server/internal/airuntime/config.go:233`）把配置装配为 Solaris Provider 目录：

| 项 | 说明 | 源码 |
|---|---|---|
| 协议 | `chat-completions`（默认）/ `openai-responses`（无状态 `store=false`）/ `anthropic-messages`（四断点缓存） | `server/internal/airuntime/config.go:22-29` |
| Provider ID | 主服务 `primary`；备用服务 `backup-<id>` | `server/internal/airuntime/config.go:31-33` |
| 凭据引用 | `aiconf:primary` / `aiconf:provider:<id>`，不落盘、不进目录；主备永不共用密钥 | `server/internal/airuntime/config.go:36-39` |
| 认证方案 | Anthropic 用 `x-api-key`，其余 `bearer` | `server/internal/airuntime/config.go:399-402` |
| 自定义请求头 | 非空请求头写入 Provider `endpoint.headers`，空值请求头暂存目录 `emptyHeaders` 并在请求前由 `emptyHeaderProtocol` 补回；SDK 在三种协议请求中合并，自定义 `anthropic-version` 优先于默认；目录指纹含请求头与空值请求头，修改触发热更新 | `server/internal/airuntime/config.go:413-432`、`:463`、`server/internal/airuntime/headers_protocol.go:12-26` |
| 模型能力 | `inputModalities: [text, image]`，`reasoningEfforts` 取 SDK 全档 | `server/internal/airuntime/config.go:385-391` |
| 输出字段 | 仅 `chat-completions` 写 `outputLimitField`（默认 `max_tokens`，可设 `max_completion_tokens`） | `server/internal/airuntime/config.go:433-435` |
| 默认模型 | 先按用途解析候选首位，再退到目录首个；Pi 缺省时退回默认模型 | `server/internal/airuntime/config.go:440-453` |
| 上下文/输出 | 每模型 `contextTokens` / `maxOutputTokens`；`ClampMaxOutputTokens` 按模型上限夹紧 | `server/internal/airuntime/config.go:152-188`, `:385-389` |
| 空密钥本地服务 | 管理员显式配置无密钥服务时用占位 `openxdr-no-key` 满足 Fail-Closed，未知引用仍拒绝 | `server/internal/airuntime/config.go:41-44`, `:185-197` |
| 额外模型 | `AI_VISION_MODEL` 或历史会话模型可临时补录，最多保留 `maxRetainedExtraModels = 32` | `server/internal/airuntime/runtime.go:32`, `:998-1032` |

候选顺序 `ResolveCandidates`（`server/internal/airuntime/config.go:664`）：首选模型（`PreferredModel`，按归属服务定位）→ 主服务当前用途主模型 → 主服务 `FallbackModels` → 各备用服务按管理员保存顺序（主模型 → 各自备用模型），去重且仅保留目录中存在的模型。`aiconf.Config.Routes(pi)`（`server/internal/aiconf/providers.go:178`）为 `triage.LLM` / `agentchat` 兼容路径提供同序端点（含自定义请求头）；`server/internal/triage/fallback.go:93` 在该路径最多取 25 个模型（`airuntime` 目录候选本身不设 25 上限）。兼容路径中同服务备用模型沿用主端点请求头、备用服务各自携带自己的请求头不跨服务复用，端点去重与冷却键包含请求头（`server/internal/triage/llm.go:272-287`、`server/internal/triage/fallback.go:22-39`、`:81-107`）。

热更新分两阶段（`mergeRetiredActiveModels`，`server/internal/airuntime/config.go:539-660`）：新目录移除的模型若仍有在途会话租约，先并入旧 Provider/模型与凭据（Union），待租约释放后由 `ReleaseActiveModel` 触发第二阶段 Prune（`server/internal/airuntime/runtime.go:709-805`）；同一 providerId 端点或协议已变时绝不拼入旧模型，避免跨端点混用密钥。`UpdateSurface` 失败回滚结构但保留同一服务商已轮换的新密钥（`withRotatedCreds`，`server/internal/airuntime/config.go:481-507`，`server/internal/airuntime/runtime.go:1006-1020`）。

### 4.3 冷却、切换与失败分类

`ClassifyTurnFailure`（`server/internal/airuntime/cooldown.go:64`）依据 `turn_failed` 的结构化诊断决定是否回退及冷却：

| 上游状态/错误码 | 分类 `Kind` | 冷却时长 | 源码 |
|---|---|---|---|
| HTTP 429 / `rate-limit` | `FailureRateLimit` | 默认 30s；`Retry-After` 夹紧到 5s–5m | `server/internal/airuntime/cooldown.go:12-14`, `:79-83` |
| HTTP 401 / 402 / 403、`model-auth` / `invalid-credential` | `FailureQuotaOrAuth` | 5m | `server/internal/airuntime/cooldown.go:16`, `:84-87` |
| HTTP 404 或 ≥500、`transport` / `timeout` / `stream-idle-timeout` / `invalid-stream` / `overloaded` / `model-unavailable` / `model-error` | `FailureUpstream` | 默认 60s（`Retry-After` 夹紧 5s–5m） | `server/internal/airuntime/cooldown.go:15`, `:88-91`, `:102-105` |
| HTTP 400 且 `upstream` 存在 / `invalid-request` | `FailureUpstream` | 60s（仅明确来自上游的 400 才回退） | `server/internal/airuntime/cooldown.go:114-119` |
| 其他（业务校验、主动取消、步数耗尽、本地契约错） | `FailureNonFailover` | 不回退 | `server/internal/airuntime/cooldown.go:19-25`, `:45-47` |

> 与旧设计稿 [09-history/model-fallback.md](../09-history/model-fallback.md) 的差异：旧文写 402 冷却 15 分钟、429 冷却 5 分钟、5xx 冷却 1 分钟；当前代码已统一为上述表（401/402/403 → 5m，429 → 默认 30s，404/5xx → 60s），以代码为准。

- `CooldownTracker`（`server/internal/airuntime/cooldown.go:134`）按目录模型键记录冷却，仅进程内、按节点隔离、不持久化；`OrderCandidates`（`server/internal/airuntime/cooldown.go:194`）把健康候选保持配置顺序放前、冷却中按最早到期放后；全部冷却时仍按到期顺序尝试，绝不静默放弃。成功调用即解除冷却（`RecordSuccess`，:157）。
- 步内重试：`defaultModelRetry`（`server/internal/airuntime/runtime.go:1206-1218`）按 `AI_MAX_RETRIES` 设 `MaxAttempts = retries + 1`（上限 10），初始 500ms、最大 5s、`RetryOnMidStream=false`；流式空闲看门狗 `StreamIdleTimeoutMS` 等于当前请求超时（`server/internal/airuntime/runtime.go:1151-1153`）。
- 统一错误策略：`AgentServer` 注入 `defaultModelErrorPolicy`（`server/internal/airuntime/error_policy.go:64`）。上游明确报配额或余额耗尽（`insufficient_quota`、`insufficient_balance_error`、`insufficient_balance`、`quota_exceeded`、`billing_hard_limit_reached`、`account_overdue`、`arrears`）时不做步内重试，`ClassifyTurnFailure` 归为 `FailureQuotaOrAuth`（冷却 5m）切备用（`server/internal/airuntime/cooldown.go:80`）；主轮次 `Retry-After` 超过 5s 且同用途还有未冷却的备选模型时跳过步内等待直接切换（`hasFailoverAlternative`，`server/internal/airuntime/error_policy.go:33`）；HTTP 5xx / 408 的 `api_error` 在尚未产出流式增量时按 `AI_MAX_RETRIES` 步内重试。最终失败记一条不含密钥与正文的日志（HTTP 状态、`request_id`、脱敏后的上游 type / code）。
- 错误摘要带脱敏上游原文：`FailureInfo.Error()`（`server/internal/airuntime/cooldown.go:51-61`）在摘要中附上 `details["upstream"]["message"]`（先经 `RedactSecretText` 脱敏，`server/internal/airuntime/cooldown.go:64-74`），形如「模型调用失败（`code`，HTTP 402：`上游原文`）」，供测试连接、研判与助手错误提示直接展示，不丢上游的配额/限流/模型名线索。
- 持久会话（助手/任务）：`agentchat` 观察到可回退 `turn_failed` 后调用 `Runtime.SwitchModelOnFailure`（`server/internal/airuntime/structured.go:357`），经 Solaris 原生 `conv.Configure({Model: next})` 原地切换并写 `route_handoff`，累计切换次数不超过候选数 − 1（`server/internal/agentchat/solaris.go:1341`, `:1515-1541`）；切换后下一条提示要求基于已有进度继续。成功消息与用量记实际命中的模型，会话设置仍显示主模型。
- 独立审计/结构化任务：`RunStructured` 按 `OrderCandidates` 逐个候选尝试，可回退错误或单次超时冷却后切下一个（`server/internal/airuntime/structured.go:142-223`）。
- 平台研判：`triage` 在失败时 `RecordFailure`、成功 `RecordSuccess`，并按候选列表逐个尝试（`server/internal/triage/solaris.go:578-666`）。

当主备全部失败且存在余额、配额或鉴权问题时，运行时向通知模块报告固定原因，实际调用成功时按模型所属用途报告恢复。详情见 [断服与用量提醒](../03-detection/notify.md#44-ai-断服恢复与用量突增)。

### 4.4 模型列表与测试连接

- `POST /api/settings/ai/models`（`server/internal/api/settings.go:105`）：用 `Preview` 的未保存表单值（含请求头）请求 `<baseUrl>/models`，可传 `providerId` 指定备用服务；`aiconf.Models`（`server/internal/aiconf/models.go:16`）发送自定义请求头（自定义 `anthropic-version` 优先于默认值，`:21-30`），超时 15 秒、不跟随重定向、响应上限 1 MiB、最多返回 1000 个去重排序模型 ID、不推断工具/图像能力。
- `POST /api/settings/ai/test`（`server/internal/api/settings.go:172`）：`target` 为 `model` / `piModel` / `vt`；模型测试超时取 `min(EffectiveRequestTimeout, 2m)`；`chat-completions` 走 `triage.NewLLM` 发「只回复 OK」并限 16 token（思考未关且无正文时给提示），其余协议走 `airuntime.TestConnection`（`server/internal/airuntime/ping.go:16`，临时目录 + 单候选 + 单次尝试，不落库，避免备模掩盖主模型故障；`TestConnection` 复制 `Headers`，`:35`）；`vt` 用 `VT_API_KEY` 查 `8.8.8.8`；错误信息中的 API 密钥与请求头值被替换为 `[已隐藏]`（`server/internal/api/settings.go:314-336`），上游错误摘要经 `FailureInfo.Error()` 带脱敏原文（`server/internal/airuntime/cooldown.go:51-61`）。

## 5. aiskills：L1' 策略、L2/L3 Skill 与热同步

`aiskills.Manager`（`server/internal/aiskills/manager.go:29`）以 PostgreSQL 为真相源（`ai_policies`、`ai_skills`，见 `server/ent/schema/aiknowledge.go:18-55`），启动及变更时把启用 Skill 物化到 `<SOLARIS_DATA_DIR>/skills/<skillId>/SKILL.md`，刷新 Solaris `SkillLoader` 并经 `UpdateSurface` 热生效。

- **L1' 组织防御策略**：`ai_policies` 每作用域一行（`scope_key` 为 `global` 或 `group:<uuid>`），`version` 递增、`updated_by` 记录修改人。启动幂等补齐全局默认 `DefaultDefenseScopeMarkdown`（`server/internal/aiskills/defaults.go:4`），不覆盖管理员版本（`server/internal/aiskills/manager.go:118`）。全局文本进 `Runtime.SetDefenseScope`（`server/internal/airuntime/runtime.go:808`）；组级策略由 `GroupPolicy(groupID)` 精确按组读取、不跨组回退（`server/internal/aiskills/manager.go:209-218`），装配到 `triage.Engine.GroupPolicy`（`server/main.go:242-244`）。
- **L2/L3 Skill 库**：预置 5 套内置 L2 Skill——`domains/linux-intrusion`、`domains/windows-ad`、`domains/container-escape`、`domains/web-rce`、`domains/ops-remediation`（`server/internal/aiskills/defaults.go:32-122`）。模型只能按需发现 `domains/*` 与 `custom/*`（`DefaultAllowedSkills`，`server/internal/airuntime/runtime.go:36-44`），API 创建时也强制校验（`server/internal/api/ai_knowledge.go:191-194`）。
- **物化与原子更新**：先写 `SKILL.md.tmp` 再 rename，写新版本后清理已禁用/删除项与空目录，避免清空窗口（`server/internal/aiskills/manager.go:252-311`）；`EnsureFrontmatter`（:314）确保符合 Solaris Frontmatter，中文名写入正文、frontmatter 用 skillID 末段；入库前 `ValidateSkillMarkdown` 用 Solaris 原生解析器校验（:340）。
- **NATS 原子热同步**：保存提交后本节点 `ReloadLocal` 并广播 `openxdr.ai.surface.reload`（带发送方 `NodeID`，自身忽略；`server/internal/aiskills/manager.go:26`, `:173-181`）；其他节点收到后异步重载（15 秒超时）；NATS 重连后主动对一次库（core pub/sub 不持久）。未配 `NATS_URL` 或连接失败时仅本节点热重载。库已提交即广播，本节点重载失败不阻塞其余节点更新。
- **编辑 API**（均写审计并触发热重载，`server/internal/api/ai_knowledge.go`）：
  - `GET /api/ai/policies`（viewer，按可见组裁剪）、`PUT /api/ai/policies/{scopeKey}`（`global` 限平台 admin，`group:<uuid>` 限该组 admin；正文 ≤128 KiB）。
  - `GET /api/ai/skills`（viewer；返回 `items`、`loadedCount`、`diagnostics`）、`POST /api/ai/skills`（平台 admin，201）、`PUT /api/ai/skills/{id}`（平台 admin）、`DELETE /api/ai/skills/{id}`（平台 admin，内置不可删）、`POST /api/ai/skills/{id}/reset`（恢复内置默认并启用）。
- **组模型额度**：`PI_GROUP_DAILY_TOKENS`（默认 0 不限，`server/main.go:1405`）。`checkBudget`（`server/internal/agentchat/budget.go:33`）统计本组近 24 小时 `session_messages` 中 assistant 消息 `usage.input + usage.output`，到顶后新一轮拒绝发起，运行中的在下次模型调用前停下（错误 `errOverBudget`，会话回到 idle）。助手对话轮次、定时任务运行，以及「追问 / 重新研判 / 分叉探索」旁路模型调用（`dispatchEntitySession`，`server/internal/agentchat/copilot_dispatch.go:313-316`，其用量不进本会话消息）在调用模型前都先过同一额度检查。

## 6. queryrole：组专属只读数据库身份

`queryrole.Provisioner`（`server/internal/queryrole/queryrole.go:29`）为每个组开通独立 schema + 登录角色，供助手 `query` 工具使用：

| 项 | 实现 | 源码 |
|---|---|---|
| 命名 | schema `xdr_g_<组 UUID 末 12 位>`，角色 `<schema>_ro` | `server/internal/queryrole/queryrole.go:40-45` |
| 手工覆盖 | `PI_QUERY_DATABASE_URLS`（JSON：组 UUID → 只读 DSN）始终优先 | `server/main.go:1351-1355`, `server/internal/queryrole/queryrole.go:48-50` |
| 自动开通条件 | 平台账号有 `rolsuper OR rolcreaterole`；否则记日志，退回 [group-views.sql](../../deploy/pi-query/group-views.sql) 手工流程 | `server/internal/queryrole/queryrole.go:65-82` |
| 并发与密码 | 事务级 advisory lock `openxdr:queryrole` 串行开通；首次生成 24 字节 URL-safe 随机密码存入 `groups.query_password` | `server/internal/queryrole/queryrole.go:112-143` |
| 角色约束 | `LOGIN NOCREATEROLE CONNECTION LIMIT 5`、`search_path=<schema>`、`default_transaction_read_only=on`、`statement_timeout='5s'`、`jit=off`、仅 `GRANT SELECT` 组内视图 | `server/internal/queryrole/queryrole.go:299-310` |
| 视图 | 18 个 `security_barrier` 视图：`assets` `findings` `suppressions` `trusted_sources` `memories` `asset_links` `ip_infos` `managed_addresses` `reports` `events` `alerts` `alert_events` `incidents` `commands` `identity_accounts` `identities` `identity_links` `identity_linux_logins`；`alerts` 与 `alert_events` 含没有资产但 `group_id` 属于本组的连接器告警，末列 `integration_id` 标明来源集成（`server/internal/queryrole/queryrole.go:176-181`、`server/internal/queryrole/queryrole.go:231-242`），`events` 仍只含本组资产的事件 | `server/internal/queryrole/queryrole.go:183-311` |
| 组过滤 | 写死在视图定义中（模型 SQL 改不了会话变量）；`managed_addresses` 仅暴露「是否本组」不泄露别组主机名 | `server/internal/queryrole/queryrole.go:220-225` |
| 生命周期 | 启动 `Reconcile` 补齐/刷新所有组（`server/main.go:1359-1363`）；`POST /api/groups` 调 `Ensure`、`DELETE /api/groups/{id}` 调 `Drop`（`server/internal/api/groups.go:158,195`） | `server/internal/queryrole/queryrole.go:72-96`, `:145-171` |
| 兼容清理 | 启动后 `DropDryRun` 删除 `commands` / `agent_sessions` / `approvals` / `tasks` 的遗留 `dry_run` 列（5s 锁等待，失败下次重试） | `server/internal/queryrole/queryrole.go:422-452` |

`ViewColumns`（`server/internal/queryrole/queryrole.go:322`）由 `ddl()` 反推视图列清单，仅用于核对模型可见列与定义是否漂移；视图定义仍是唯一口径。`agentchat/query.go` 每次查询前还会复核角色属性。

## 7. aijob 与 piruntime

`aijob`（`server/internal/aijob/aijob.go`）把一次模型调用从 HTTP 请求里挪到后台：`Start` 落一行 `running` 立即返回，goroutine 跑完写回 `done`/`failed`，前端轮询；换页、刷新、反向代理超时都不影响调用，结果在库里任何节点可读。

| 项 | 值/行为 | 源码 |
|---|---|---|
| 表 | `ai_jobs`（`kind`、`subject`、`owner`、`variant`、`status`、`result`、`error`、`finished_at`） | `server/ent/schema/aijob.go:17-42` |
| 单次上限 | `runTimeout = 5m`，超时记失败 | `server/internal/aijob/aijob.go:22` |
| 僵死判定 | `staleAfter = runTimeout + 1m`；`ViewOf` 把超时仍 `running` 的显示为 `failed`（「服务重启打断了这次调用，请重新发起」） | `server/internal/aijob/aijob.go:24-27`, `:46-54` |
| 单活约束 | 部分唯一索引 `ai_jobs_one_running(kind, subject, variant, owner) WHERE status='running'`；建索引前先清理僵死/重复行 | `server/internal/aijob/aijob.go:74-87` |
| 保留期 | `explain` 7 天、`host_import` 1 小时；每次 `Start` 前 `prune` | `server/internal/aijob/aijob.go:30`, `:160-166` |
| 启动接线 | `main.go` 启动阶段 `aijob.EnsureSchema` | `server/main.go:522` |
| 调用方 | 日志「问 AI」`explain`（`server/internal/api/eventai.go:120-198`）与运维文档导入 `host_import`（`server/internal/api/hostimport_ai.go:75-156`） | — |

`piruntime`（`server/internal/piruntime/runtime.go`）已不含执行器，仅保留 `Tool` / `Request` / `Event` / `Result` / `Handler` / `Observer` 契约类型，供 `agentchat` 兼容层与回调签名引用；实际推理全部在 `airuntime`。

## 8. 配置

`server/main.go` 启动时读取 AI 相关环境变量；数值项经 `parseAIEnvInt`（`server/main.go:854-876`）：格式错误或越界直接退出启动，`AI_CONTEXT_WINDOW` 的兼容变量 `PI_CONTEXT_WINDOW=0` 视为取默认。下表带「控制台」标记的项可在「系统设置 → AI 模型」覆盖（存 `settings` 表 `ai`，15 秒内全节点生效）。

### 8.1 模型与运行参数

| 环境变量 | 默认值 | 范围/说明 | 源码 |
|---|---|---|---|
| `AI_BASE_URL`（控制台） | `http://localhost:11434/v1` | 主服务端点；http(s)、无内嵌凭据/查询/片段 | `server/main.go:900`, `server/internal/aiconf/aiconf.go:493-517` |
| `AI_PROTOCOL`（控制台） | 空 → `chat-completions` | `chat-completions` / `openai-responses` / `anthropic-messages` | `server/main.go:900`, `server/internal/aiconf/aiconf.go:45-69` |
| `AI_API_KEY`（控制台） | 空 | 主服务密钥；控制台保存需 `HOST_CREDENTIAL_KEY` | `server/main.go:900`, `server/internal/aiconf/aiconf.go:490` |
| 控制台 `headers` / 备用服务 `headers` | 空 | 主服务与每套备用服务各最多 16 个自定义请求头（名称必填，值可为空）；值用 `HOST_CREDENTIAL_KEY` 加密、只显示末四位；换地址须重填或清空；保留头不可配置 | `server/internal/aiconf/headers.go:12-135` |
| `AI_MODEL`（控制台） | 空（关闭研判/标注） | 研判、审计、标注等平台调用模型 | `server/main.go:901`, `server/internal/aiconf/aiconf.go:89` |
| `PI_MODEL`（控制台） | 空（关闭助手/任务） | 助手与定时任务模型 | `server/main.go:901`, `server/internal/aiconf/aiconf.go:91` |
| 控制台 `fallbackModels` | 空（关闭同服务切换） | 逗号分隔，最多 8 个；主服务备用模型 | `server/internal/aiconf/aiconf.go:511-525` |
| `AI_REASONING_EFFORT`（控制台） | 空（不传） | `none`/`minimal`/`low`/`medium`/`high`/`xhigh`/`max` | `server/main.go:901`, `server/internal/aiconf/aiconf.go:71-79` |
| `AI_CONTEXT_WINDOW`（兼容 `PI_CONTEXT_WINDOW`，控制台） | `128000` | 16384–4194304；兼容变量 `0` 取默认 | `server/main.go:879-880`, `server/internal/aiconf/aiconf.go:27-29` |
| `AI_MAX_OUTPUT_TOKENS`（兼容 `PI_MAX_OUTPUT_TOKENS`，控制台） | `32768` | 8192–262144；低于 8192 启动时向上夹紧并告警；超窗口一半按一半生效 | `server/main.go:881-891`, `server/internal/aiconf/aiconf.go:30-32`, `:140-150` |
| `AI_TIMEOUT_SECONDS`（控制台） | `300` | 10–3600 秒；同作流式空闲看门狗与结构化审计超时 | `server/main.go:892-893`, `server/internal/aiconf/aiconf.go:33-35` |
| `AI_MAX_RETRIES`（控制台） | `2` | 0–9；`MaxAttempts = retries + 1` | `server/main.go:894-895`, `server/internal/aiconf/aiconf.go:36-38` |
| `AI_OUTPUT_LIMIT_FIELD` | `max_tokens` | 可设 `max_completion_tokens`（仅 chat-completions） | `server/main.go:795` |
| `AI_USE_ENV_PROXY` | `false` | `true`/`1` 时遵循 `HTTP_PROXY`；默认 `ProxyNone` 避免内网端点被误代理 | `server/main.go:796`, `server/internal/airuntime/runtime.go:92` |
| `AI_VISION_MODEL` | 空（回退 `AI_MODEL`） | 文档导入截图/扫描件视觉模型；作为额外模型补录 | `server/main.go:784`, `:1409-1411` |
| `AI_TEMPLATE_NO_THINKING` | `false` | 仅旧 LLM 路径（Solaris 运行时未配置时的回退、测试连接、资产标注回退、无运行时的审计员等）：对认不出的模型关思考时同时发 DeepSeek 与 GLM/Qwen 模板参数；Solaris 运行时改用 `AI_REASONING_EFFORT=none`（控制台「默认推理强度」），v0.7.0 起编排与一行安装不再透传 | `server/internal/triage/llm.go:27-29`, `server/internal/triage/llm.go:250-252` |
| `AI_INTERVAL_SECONDS` | `30` | 事件自动研判调度轮询周期 | `server/main.go:966` |
| `AI_RETRIAGE_COOLDOWN_MINUTES` | `30` | 新证据重研判冷却 | `server/main.go:967` |
| `CONNECTOR_TRIAGE_PER_HOUR` | `30` | 只含连接器告警的事件每小时研判次数，0 不自动研判 | `server/main.go:968` |
| `HOST_CREDENTIAL_KEY` | 空 | 控制台密钥/备用服务密钥/自定义请求头值加密主钥匙；未配则不能保存密钥或请求头值 | `server/main.go:841-852` |
| 控制台备用服务 `providers` | 空 | 最多 4 套，每套最多 3 个备用模型；独立密钥、端点与自定义请求头 | `server/internal/aiconf/providers.go:60-83` |
| 控制台外部情报 | `THREATBOOK_API_KEY` / `VT_API_KEY` / `IPINFO_PTR=true` / `VT_ALERT_MIN_ENGINES=3` | 均可控制台覆盖（`vtAlertMin` 0–100） | `server/main.go:904-905`, `server/internal/aiconf/aiconf.go:557-559` |

### 8.2 运行时、会话与沙箱

| 环境变量 | 默认值 | 说明 | 源码 |
|---|---|---|---|
| `SOLARIS_DATA_DIR` | `./data/solaris` | Solaris 持久会话卷（会话目录、skills、artifacts、node-id） | `server/main.go:783` |
| `NODE_ID` | 空（首次取主机名写入 `<SOLARIS_DATA_DIR>/node-id` 后固定） | 会话归属与 NATS 路由主题 `openxdr.ai.node.<NODE_ID>` | `server/main.go:793`, `server/internal/airuntime/runtime.go:268-293` |
| `SOLARIS_SESSION_TTL_DAYS` | `14` | 归档会话保留天数（最少 1），janitor 清理 | `server/main.go:961` |
| `SOLARIS_SESSION_MAX_MB` | `2048` | 单节点会话存储软上限（MiB），超出按 LRU 回收已结束会话 | `server/main.go:648` |
| `NATS_URL` | 空 | 配置后启用跨节点会话路由与 Skill 热同步广播 | `server/main.go:168`, `:246` |
| `TASK_DELEGATION_MIN_ASSETS` | `10` | 大组定时任务启用并行只读子巡检员门槛；`0` 显式关闭（内部置 -1） | `server/main.go:1395-1399` |
| `PI_TIMEOUT_SECONDS` | `14400` | 一轮对话/任务总超时（秒），含模型与工具 | `server/main.go:1400`, `:1336-1338` |
| `PI_MAX_TURNS` | `500` | 一轮最多模型调用次数，服务端夹到 1000 | `server/main.go:1405`, `server/internal/agentchat/service.go:950-953` |
| `PI_GROUP_DAILY_TOKENS` | `0`（不限） | 每组近 24 小时 chat/task 输入+输出 token 上限 | `server/main.go:1405`, `server/internal/agentchat/budget.go:33-46` |
| `PI_HISTORY_FOLD_KB` | `64` | 旧会话历史折叠兜底阈值（KiB） | `server/main.go:1408` |
| `PI_APPROVAL_TIMEOUT_SECONDS` | `600` | 人工发起 exec 等组管理员审批的上限（AI 发起由审计员当场评审） | `server/main.go:1400` |
| `PI_QUERY_DATABASE_URLS` | 空 | JSON：组 UUID → 只读 DSN；格式错误启动退出 | `server/main.go:1351-1355` |
| `SANDBOX_URL` | 空 | 配置后暴露延迟工具 `sandbox_exec`；未配不注册 | `server/main.go:1369-1384` |
| `SANDBOX_KEY` | 空 | 与 `sandboxd` 的共享密钥 | `server/main.go:1374` |
| `SANDBOX_CA_FILE` | 空 | 校验 `sandboxd` 证书的 CA；空用系统根证书 | `server/main.go:1374` |
| `SCHEDULE_SPREAD_MINUTES` | `15`（0 关闭） | 定时任务按组错峰窗口，见下节 | `server/main.go:1427` |
| `SCHEDULE_INTERVAL_SECONDS` | `30` | 调度器检查周期 | `server/main.go:1431` |
| `SCHEDULE_MAX_RUNNING`（控制台） | `0`（不限） | 全集群同时运行定时任务会话上限，0–64；见下节 | `server/main.go:896-897`, `server/internal/aiconf/aiconf.go:40-42` |

> 说明：`PI_MODEL` / `PI_TIMEOUT_SECONDS` / `PI_MAX_TURNS` / `PI_GROUP_DAILY_TOKENS` / `PI_HISTORY_FOLD_KB` / `PI_APPROVAL_TIMEOUT_SECONDS` / `PI_QUERY_DATABASE_URLS` 为历史命名，当前仍在用；`PI_CONTEXT_WINDOW` / `PI_MAX_OUTPUT_TOKENS` 作为兼容回退读取。`SCHEDULE_MAX_RUNNING` 经 `aiconf.Config.TaskMaxRunning` 可在控制台热更新（`server/internal/aiconf/aiconf.go:165-178`）。

## 9. 前端接口

所有接口使用现有会话 cookie 与同源保护；按可见资产组裁剪（viewer 起步，写操作限平台 admin 或组 admin）。完整参数与权限见 [REST API](../07-platform/api.md)。

| 接口 | 权限 | 用途 | 源码 |
|---|---|---|---|
| `GET /api/settings/ai` | admin | 读取生效配置、来源标注、密钥与请求头末四位、`canSaveSecrets` | `server/internal/api/settings.go:140` |
| `PUT /api/settings/ai` | admin | 保存配置（校验 + 密钥与请求头加密 + 审计 `ai_settings_updated` + 热更新） | `server/internal/api/settings.go:148` |
| `POST /api/settings/ai/models` | admin | 拉取上游 `/models`（可用未保存表单值，可指定 `providerId`） | `server/internal/api/settings.go:105` |
| `POST /api/settings/ai/test` | admin | 测试连接：`model` / `piModel` / `vt` | `server/internal/api/settings.go:172` |
| `GET /api/settings/ai/usage` | 登录用户 | 五维用量按天/用途/模型聚合 + Top 10 会话；`days` 1–365 默认 30，`tz` 默认 UTC | `server/internal/api/settings.go:243` |
| `GET /api/settings/ai/accuracy` | 登录用户 | 研判准确度统计（见 `server/internal/api/accuracy.go:68`） | `server/internal/api/accuracy.go:68` |
| `GET /api/ai/live-agents` | viewer | 当前活跃 AI 任务快照 | `server/internal/api/ai_observability.go:28` |
| `GET /api/ai/events` | viewer | 全局 AI 实时事件 SSE（25 秒心跳） | `server/internal/api/ai_observability.go:47` |
| `GET /api/incidents/{id}/trace` | 事件可见组 viewer | 事件研判/增强/追问脱敏轨迹 | `server/internal/api/ai_observability.go:115` |
| `GET /api/tasks/runs/{sessionId}/trace` | 会话所属组 viewer | 定时任务执行轨迹 | `server/internal/api/ai_observability.go:158` |
| `GET /api/ai/sessions/{sessionId}/artifacts/{ref}` | 会话所属组 viewer | 脱敏产物分页（`offset`、`limit` ≤65536） | `server/internal/api/ai_observability.go:216` |
| `GET /api/ai/policies` / `PUT /api/ai/policies/{scopeKey}` | viewer / admin | L1' 组织防御策略读写 | `server/internal/api/ai_knowledge.go:35`, `:56` |
| `GET /api/ai/skills` / `POST` / `PUT /api/ai/skills/{id}` / `DELETE` / `POST .../reset` | viewer / admin | L2/L3 Skill 列表与增改删重置 | `server/internal/api/ai_knowledge.go:139-360` |
| `GET/POST /api/events/{id}/explain` | 登录用户（事件可见） | 日志「问 AI」，`aijob` 后台任务 | `server/internal/api/eventai.go:120-198` |
| `GET/POST /api/host-import/analyze`、`POST /api/host-import/confirm` | admin / 组权限 | 运维文档 AI 解析，`aijob` 后台任务 | `server/internal/api/hostimport_ai.go:75-190` |

会话、工具、报告与预设任务接口（`/api/agent-sessions/*`、`/api/tasks/*`、`/api/copilot/*`、`/api/agent-reports/*`）见 [Copilot 与会话](copilot.md) 与 [REST API](../07-platform/api.md)。

## 10. 错峰与并发上限

所有定时任务会话共用同一个模型端点，两个组的每日巡检曾同一分钟开跑把每轮推理从 5–17 秒拖到平均 98 秒并双双超时。现有两道闸门：

- **错峰** `SCHEDULE_SPREAD_MINUTES`（默认 15，0 关闭；`server/main.go:1427`）：每个组在计划时间后固定偏移 `fnv64a(任务 ID, 组 ID) mod 窗口` 秒开跑，窗口 = `min(SCHEDULE_SPREAD_MINUTES, 这一轮到下一轮间隔的 1/4)`（`server/internal/schedule/spread.go`）。偏移只取决于任务与组；周期短的任务窗口随之缩小，不越过下一次计划时间；不同任务在同一组上也各自错开。任务页「下次上班」按偏移后时间显示；立即运行与停机打断的重跑不错峰。
- **并发上限** `SCHEDULE_MAX_RUNNING` / 控制台 `taskMaxRunning`（默认 0 不限，上限 64；`server/main.go:896-897`）：全集群同时运行的定时任务会话不超过上限。计数以库里 `kind=task`、`status=running` 的会话为准，再与本节点在跑数取大，覆盖失败重试换会话间隙；leader 切换后上一任未收尾会话仍占额度，进程被强杀留下的会话要等执行期限清理后才释放。人发起的 `kind=chat` 不计入也不受限。
- **排队与跳过**：拉不起的到期项排队，每次检查按「立即运行 > 被打断的重跑 > 定时触发、同类按开跑时刻先后」拉起；排队满这一轮的周期仍未轮到就跳过并记 `skipped` 运行，下一轮从跳过时刻起算；排队起点只在 leader 内存，leader 切换后重新起算；被打断的重跑超过 12 小时自然不再重跑。
- **立即运行** `POST /api/tasks/{id}/run` 是人触发的：不错峰，受并发上限但排在最前，不抢占已在跑的会话，同样排满一个周期未轮到会跳过。
- 默认不限适合云端 API 并行推理；小并发自建端点应设上限，并给值班人工对话留出余量（端点稳定并行 N 路则设 N−1 以下）。

详细任务调度、`nextRuns` 与预设任务 YAML 见 [Copilot 与会话](copilot.md)。

## 11. 失败策略、边界与已知限制

**失败策略**

- 未配置任何可用模型：`BuildCatalog` 产出空目录时返回 `ErrNotConfigured`，调用方按未启用处理；`SyncSurface` 遇 `ErrNotConfigured` 安静返回。
- 拿不准就拒绝：`Patch.Check` / `Preview` 不合法直接 400；换地址未给新密钥 `ErrKeyReuse`、未重填或移除已保存请求头 `ErrHeaderReuse`；无 `HOST_CREDENTIAL_KEY` 保存密钥或请求头值 `ErrNoVault`；请求头名称/值不合法或命中保留头 400；主服务请求头解不开整体忽略并记日志，备用服务密钥/请求头解不开停用该服务而非匿名调用；Skill ID 不在 `domains/*` / `custom/*` 建了也不被模型发现。
- 不静默错写：非归属节点写会话返回 409（`ErrWrongNode`）；`ErrNodeOffline` 降级 DB 快照或 502；`UpdateSurface` 失败回滚目录结构并保留新密钥；轮次空闲但未终态补取消并报错。
- 用量不丢不重：`UsageLedger` 水位去重 + 终态 `Reconcile`；探针用量按 `(session, requestRef)` 认领，TTL 30 分钟；`usageQueue` 满/关闭丢弃并告警；`chat`/`task` 走 `session_messages` 投影避免双计。
- 配置损坏容错：`settings` 表 `ai` JSON 损坏按未保存处理；控制台密钥解不开主服务退回环境变量并记日志，主服务请求头解不开整体忽略；备用服务密钥或请求头解不开停用该服务；`AI_MAX_OUTPUT_TOKENS` 过小向上夹紧而非退出。

**边界与已知限制**

- 冷却表、探针认领表、`TelemetryHub`、`usageQueue` 均为**节点内内存态**：不持久化、不跨节点共享；重启后冷却清零、用量队列中未落库条目丢失。
- 会话存储是本地卷：`LocalSessionAccessor` 单机优先，跨节点依赖 `SessionNodeRouter` 的 NATS request/reply；非归属节点且无 NATS 时 Fail-Closed，不自动迁移会话。
- `agentchat` 主路径的模型切换仅在同一持久会话内通过 `conv.Configure` 原地切模，最多 `候选数 − 1` 次；流式响应建立后中断不重发、不重跑已完成工具（由 `RetryOnMidStream=false` 保证）。
- 会话历史折叠 `PI_HISTORY_FOLD_KB` 仅对旧会话回读兜底；新会话由 Solaris 进程内压缩处理。
- `PI_MAX_TURNS` 服务端上限 1000（超过被夹紧，不报错）。
- `triage/fallback.go` 的旧端点列表路径最多 25 个模型；`airuntime` 目录候选本身不设该上限（以候选实际数量为准，未验证其他隐藏上限）。
- 后台任务 `aijob` 单对象同时只允许一个 running；进程重启后卡在 running 的记录在 `staleAfter`（6 分钟）后按失败显示，不自动重跑。
- 视觉模型 `AI_VISION_MODEL` 作为额外模型挂到主服务（除非模型名带 `<provider>/<model>` 前缀或已在某备用服务声明）；已有图片请求保持指定模型，不自动切到文本模型。
- 组级 L1' 策略与 Skill 以库为真相源，物化目录在 `<SOLARIS_DATA_DIR>/skills`，多节点各自持有副本；NATS core pub/sub 断线期间广播会丢失，靠重连对库补齐。
- 控制台改配置后依赖 15 秒缓存 + `OnChange` 热更新；直连数据库改 `settings` 表的变更最多 15 秒生效。

## 12. 源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/airuntime/runtime.go` | `Runtime` 生命周期、懒启动 AgentServer、Profile/工具注册、在途模型租约、两阶段热更新、`SwitchModelOnFailure` 入口 |
| `server/internal/airuntime/config.go` | `Config`/`Catalog`/`BuildCatalog`/`ResolveCandidates`、目录指纹、退役模型 Union/Prune |
| `server/internal/airuntime/accessor.go` | `SessionAccessor` 接口与 `LocalSessionAccessor`（引用计数、节点归属） |
| `server/internal/airuntime/turn_runner.go` | `RunTurn` 统一轮次执行、观察协程、slow-observer 重建、终态与对账 |
| `server/internal/airuntime/watch.go` | `TurnAnchor`、`InspectTurnOutcome`、`UsageLedger`、`UsageGap`、`IsSlowObserverError` |
| `server/internal/airuntime/cooldown.go` | `ClassifyTurnFailure`、`FailureInfo`、`CooldownTracker`、`OrderCandidates` |
| `server/internal/airuntime/error_policy.go` | `defaultModelErrorPolicy`：配额耗尽快速失败、长 `Retry-After` 切备、5xx 步内重试、失败排障日志 |
| `server/internal/airuntime/structured.go` | `RunStructured` 严格契约执行、`SwitchModelOnFailure` |
| `server/internal/airuntime/probe.go` | `RunSafeProbe` 无历史探针、模型绑定解析、工具调用文本泄漏检测 |
| `server/internal/airuntime/prefix_cache.go` | DeepSeek 旁路探针的请求改形，保住主会话前缀缓存 |
| `server/internal/airuntime/ping.go` | `TestConnection` 三协议连通性测试 |
| `server/internal/airuntime/headers_protocol.go` | 空值自定义请求头在请求发出前补回 Provider，绕开 Solaris SDK 的空值头校验 |
| `server/internal/airuntime/session_router.go` | `SessionNodeRouter` NATS 跨节点会话路由、`ErrNodeOffline` |
| `server/internal/airuntime/telemetry.go` | `TelemetryHub`、`RunTracker`、`LiveAgentsSnapshot`、SSE 事件与合并推送 |
| `server/internal/airuntime/trace.go` | `ProjectEntityTrace`、`ReadRedactedArtifactSlice`、凭据脱敏规则 |
| `server/internal/airuntime/usage.go` | 五维 `UsageTotals`/`UsageEvent`、`ParseWatchUsageEvent`、探针认领 |
| `server/internal/modelroute/route.go` | `Endpoint`（BaseURL + APIKey + Model + Headers）内存契约 |
| `server/internal/aiconf/aiconf.go` | `Store`、`Config`/`Patch`/`View`、校验、`Save`/`Preview`、缓存与默认值 |
| `server/internal/aiconf/headers.go` | 自定义请求头校验（值可为空）、加密保存/解密、留空沿用、换地址防复用与脱敏视图 |
| `server/internal/aiconf/providers.go` | 备用服务 `Provider` 结构、密钥与请求头加密保存、`Routes` |
| `server/internal/aiconf/models.go` | 上游 `/models` 拉取与清洗 |
| `server/internal/aiconf/usage.go` | `Record5D*` 写 `ai_usages`、`Usage` 聚合查询 |
| `server/internal/aiskills/manager.go` | L1' 策略与 Skill 物化、SkillLoader 刷新、NATS 热同步、组策略读取 |
| `server/internal/aiskills/defaults.go` | 默认全局防御策略与 5 套内置 L2 Skill |
| `server/internal/queryrole/queryrole.go` | 组 schema/角色开通、回收、视图 DDL、`DropDryRun` |
| `server/internal/aijob/aijob.go` | 后台 AI 任务落库、单活索引、超时与保留期清理 |
| `server/internal/piruntime/runtime.go` | 历史契约类型（Tool/Request/Event/Result/Handler/Observer） |
| `server/internal/api/settings.go` | `/api/settings/ai*` 配置、模型列表、测试连接、用量 |
| `server/internal/api/ai_observability.go` | `/api/ai/live-agents`、`/api/ai/events`、Trace 与产物读取 |
| `server/internal/api/ai_knowledge.go` | `/api/ai/policies`、`/api/ai/skills` 控制面 |
| `server/internal/agentchat/budget.go` | 组近 24 小时 token 额度检查 |
| `server/internal/agentchat/solaris.go` | 助手/任务/子巡检员画像注册、压缩、Steer 收尾、原地切模 |
| `server/internal/agentchat/service.go` | 会话服务装配、`maxTurns` 上限、`Endpoint` 解析 |
| `server/internal/agentchat/solaris_live.go` | 跨节点写保护（`IsWrongNodeError`）、`ask_user` 交互 |
| `server/main.go` | `startAIRuntime`、`newAIConf`、`parseAIEnvInt`、`usageQueue`、`startQueryRoles`、`startChat`、`startScheduler`、路由装配 |
| `server/ent/schema/aiknowledge.go` | `ai_policies`、`ai_skills` 实体定义 |
| `server/ent/schema/aiusage.go` | `ai_usages` 五维用量表 |
| `server/ent/schema/aijob.go` | `ai_jobs` 后台任务表 |
| `server/ent/schema/aisessionbinding.go` | `aisession_bindings` 实体-会话绑定 |
| `deploy/pi-query/group-views.sql` | 手工开通组只读视图参考 DDL（与 `queryrole.ddl` 同口径） |
