# AI 运行时、Orchestrator Copilot 与命令审批后端

实现位置：`server/internal/airuntime`、`aiskills`、`agentchat`、`triage`、`sandboxexec`、`commandgate`、`commandreview`、`api/agentsessions.go`、`api/ai_*.go`、`api/commandpolicy.go`（`piruntime` 仅保留消息与事件兼容类型契约，旧 Node.js Pi 子进程与 `server/pi-runtime` 已移除）。
早期总体设计稿见 [AI 原生架构](ai-native.md)（现行实现与接口以本文为准）。

当前由 Go 服务端进程内的统一 Solaris 运行时（`github.com/LordCasser/solaris-agent/go/v2`，封装在 `server/internal/airuntime`）统一承载 Orchestrator Copilot 交互式对话（`xdr-chat-assistant`）、定时任务（`xdr-task-runner`）、大组并行分片定时任务（`xdr-task-runner-large` → `xdr-task-worker`）、安全事件两阶段研判与各类独立只读 AI 审计员；会话持久化采用 Schema v8 落在节点本地 `SOLARIS_DATA_DIR`，由 `janitor/aisessions.go` 按 TTL 与容量上限回收（升级前遗留的旧版 Schema v7 会话目录会在重建/清理时自动回收，只读追问与轨迹投影平稳降级为数据库快照），同时将每轮消息与五维 Token 用量（输入 / 输出 / 缓存读取 / 缓存写入 / 思考推理）增量投影到 PostgreSQL `session_messages` / `ai_usages`，并通过 SSE 实时推送前端。

## 配置

| 环境变量 | 默认值 | 用途 |
|---|---|---|
| `PI_MODEL` | 空（关闭 AI 助手对话与预设任务） | AI 助手与预设任务模型名（兼容历史变量名），独立于研判模型 `AI_MODEL`（均可在控制台「系统设置 → AI 模型」热更新） |
| `AI_BASE_URL` | `http://localhost:11434/v1` | 与事件研判共用主模型端点（支持多供应商与备用模型列表） |
| `AI_PROTOCOL` | 空（`chat-completions`） | 模型线协议：`chat-completions` / `openai-responses` / `anthropic-messages`（支持按主端点与各备用供应商分别配置） |
| `AI_API_KEY` | 空 | 模型凭据，全程留在 Go 服务端内存，不再传入任何沙箱容器或子进程 |
| `AI_REASONING_EFFORT` | 空 | 思考模型推理力度（`none` / `minimal` / `low` / `medium` / `high` / `xhigh` / `max`），可在控制台热更新 |
| `AI_CONTEXT_WINDOW`（兼容 `PI_CONTEXT_WINDOW`） | `128000` | 模型默认上下文窗口（token，16384–4194304；兼容变量传 `0` 取默认 128000），决定预算估算、工具输出自适应裁切与 Solaris 自动压缩阈值；可在控制台「系统设置 → AI 模型」热更新 |
| `AI_MAX_OUTPUT_TOKENS`（兼容 `PI_MAX_OUTPUT_TOKENS`） | `32768` | 单次模型调用默认最大输出（token，含思考，8192–262144，超过上下文窗口的一半时按一半生效），同时作为各专项任务输出上限的夹紧上界；可在控制台热更新 |
| `AI_TIMEOUT_SECONDS` | `300` | 默认单次模型请求超时（秒，10–3600），同步作用于 Solaris 流式空闲看门狗（`StreamIdleTimeoutMS`）、结构化审计与模型调用；可在控制台热更新 |
| `AI_MAX_RETRIES` | `2` | 同模型遇瞬时错误（限流、5xx、流式空闲超时）时的步内重试次数（0–9，0 表示不重试直接切备用模型）；可在控制台热更新 |
| `AI_VISION_MODEL` | 空（回退 `AI_MODEL`） | 文档导入截图/扫描件的多模态视觉模型 |
| `AI_OUTPUT_LIMIT_FIELD` | 空（`max_tokens`） | 可选设为 `max_completion_tokens`，适配要求该字段的推理模型端点 |
| `AI_USE_ENV_PROXY` | `false` | 默认禁用 `HTTP_PROXY`（避免内网模型端点被误代理）；需要走环境代理时设为 `true` |
| `AI_INTERVAL_SECONDS` | `30` | 事件自动研判调度轮询周期（秒） |
| `TRIAGE_COMPLETION_GATE` | `true` | 开启事件研判证据完整度门禁（Fail-Closed，缺证时轮内退回补充调查，仍不通过或探针异常自动降级为 `suspicious`） |
| `TRIAGE_ASYNC_ENRICHMENT` | `true` | 开启安全事件两阶段研判中的异步深度增强阶段 |
| `TRIAGE_ADVERSARIAL_CHECK` | `true` | 开启高影响研判结论（`malicious`，或含高危告警（severity ≥ 4）事件的任意 `benign`，不论置信度）的独立干净上下文对抗复核（防间接提示词注入）：复核员零工具、零执行历史，只看服务端材料——结论引用的证据台账条目在前，事件上下文按权威事实、变更记录、运维待办与已登记自动化在前、告警明细最后排序，超长从告警明细截起；明确不确认才降级为 `suspicious`，复核调用失败时主研判走失败退避重试、深度增强放弃本次改判并保留原结论（连同置信度），复核结果记入会话元数据与 `enrichment.adversarial_audit` |
| `SOLARIS_DATA_DIR` | `./data/solaris`（容器内 `/var/lib/openxdr/solaris`） | Solaris 持久会话卷目录（存放分支状态、TaskBoard 与工具大产物 `artifacts/`），单机部署请挂载持久化卷 |
| `SOLARIS_SESSION_TTL_DAYS` | `14` | 已归档 Solaris 会话目录保留天数（最少 1 天），到期由 `janitor/aisessions.go` 清理 |
| `SOLARIS_SESSION_MAX_MB` | `2048` | 单节点 `SOLARIS_DATA_DIR` 会话存储软上限（MiB），超出按 LRU 回收已结束会话 |
| `NODE_ID` | 空（首次启动取主机名，存进 `SOLARIS_DATA_DIR/node-id` 后固定） | 标识当前 server 节点，记录交互式会话 `owner_node_id`；多节点开启 NATS 时由 `SessionNodeRouter` 路由到归属节点，单机无 NATS 或归属节点不可达时 Fail-Closed 返回 HTTP `409 Conflict` / `502` |
| `TASK_DELEGATION_MIN_ASSETS` | `10` | 大组定时任务自动启用并行只读子巡检员（`xdr-task-runner-large` → 最多 4 个 `xdr-task-worker`）的活跃纳管主机数门槛；设为 `0` 显式关闭 |
| `PI_TIMEOUT_SECONDS` | `14400` | 一轮对话/任务总超时（兼容历史变量名），含模型与工具；剩余时间临近时先通过 Solaris `Steer` 原地收窄工具集并优雅收尾 |
| `PI_MAX_TURNS` | `500` | 一轮最多的模型调用次数（兼容历史变量名），兜底上限，最大 1000 |
| `PI_GROUP_DAILY_TOKENS` | `0` | 每组近 24 小时助手与定时任务会话输入加输出 token 上限（兼容历史变量名），0 不限。到顶时新一轮拒绝发起；正在跑的在下一次模型调用前停下 |
| `PI_APPROVAL_TIMEOUT_SECONDS` | `600` | 人工发起的 exec 等组管理员审批的上限；AI 发起的由 AI 审计员当场评审，不等人 |
| `PI_QUERY_DATABASE_URLS` | 空 | JSON 对象：组 UUID → 专属只读 DSN（手工覆盖用）；未配置的组按自动开通或禁用 SQL 处理 |
| `RESPONSE_ENABLED` | `false` | 现有响应总开关，exec 同样受其控制 |
| `SANDBOX_URL` | 空（不注册 `sandbox_exec`） | 配置后向助手按需暴露延迟工具 `sandbox_exec`，在完全断网（`--network=none`）的 `sandboxd` 一次性容器中执行离线数据处理，见下文「沙箱模式」 |
| `SANDBOX_KEY` | 空 | 与 sandboxd 的共享密钥，至少 32 个字符 |
| `SANDBOX_CA_FILE` | 空 | 校验 sandboxd 证书的 CA；空用系统根证书 |

Solaris 运行时不注册宿主机 shell/文件工具，平台只暴露 `exec`/`command_status`/`repair_capabilities`/`verify_command`/`track`/`ignore`/`identify`/`ask_controller`/`egress`/`memories`/`remember`/`forget`/`suppress`/`propose_close`/`report`，以及已配置组的 `query` 和配置 `SANDBOX_URL` 后按需延迟发现的 `sandbox_exec`。交互式对话额外启用 Solaris 原生 `task_board`（排查步骤看板）与 `ask_user`（运行中行内向用户澄清确认）；大组定时任务在活跃纳管主机数 ≥ `TASK_DELEGATION_MIN_ASSETS` 时启用 `conversation_spawn` / `conversation_observe` 委派只读子巡检员 `xdr-task-worker`（子代理禁止调用写平台工具，且 `exec` 经 `commandgate.ReadOnlyForOS` 强制拦截任何写命令）。
ask_controller 向自治总控提问归属、授权、策略、权限类问题：总控先在事实库、平台指令与意图里确定性查找，答得出返回依据编号，答不了合并进待答问题等管理员在控制台作答；待办要标 `manual_business_decision` 必须先提问，见 [自治总控设计 · P2 实现说明](autonomy-controller-design.md#p2-实现说明2026-11-15)。suppress 提交抑制草案，由 AI 审计员（`server/internal/suppressreview`）当场评审，批准才生效、拒绝附理由回给模型（审计员调不通时草案待评审、后台自动重试），见 [检测链路 · 抑制](detection.md#抑制serverinternalsuppress)。identify 把对某个监听服务的调查结论写回资产（来源 investigation，不覆盖人工标注），见 [资产图谱与攻击面](asset-map.md#服务说明与调查)；egress 同样写回对某个公网外联的调查结论（只收这台主机确实连过的公网地址）。
没有新增对外工具执行端口，身份、组和来源均由 Go 绑定，模型不能修改；命令一律真执行，没有演练模式。
每轮上下文包含本组最多 200 台资产的 UUID、主机名和 OS；超出会标注截断。
每轮最多「组内主机数 × 20 + 遗留待办数 + 32」次模型调用（32–256），预算写进系统提示让模型留出提交报告的余量，每次输出上限由默认最大输出（`AI_MAX_OUTPUT_TOKENS`，兼容 `PI_MAX_OUTPUT_TOKENS`，默认 32768）控制。遇到上游 `402` / `429` / `5xx` 瞬时故障时，宿主层冷却故障模型并通过 Solaris `Configure` 原地切换至下一个可用备用模型继续当前会话；上下文超限时触发 Solaris 自动压缩并在前端提示。exec 送入模型的 stdout/stderr 各最多 16 KiB，截断标记为 `truncated=true`，Command 记录仍保留原始回执；超大工具产物由 Solaris 落盘为 `artifactRef`，前端可通过抽屉分页按需查看。

## Orchestrator Copilot、两阶段研判与策略技能

- **Orchestrator Copilot（唯一对话接待入口）**：前端不再维护独立 `/chat` 对话页或直接向各细分后台任务会话发言，而是统一通过底部悬浮式 Copilot 与当前组的 Orchestrator 会话（`GET /api/copilot/active`）协作。进入安全事件、运维待办、任务运行、资产详情或总控提问页时，发送框自动附着当前页面上下文标签（可手动解绑），发送消息时由后端按权限注入摘要上下文；支持点击外部区域自动收起与全屏展开。
- **草稿优先与只读留痕**：收紧 AI 触发入口——移除安全事件/运维待办列表行内 `AI` 按钮，日志抽屉 AI 解读改为手动触发，Copilot 快捷提问与批量转交均先填入输入框并携带对象 ID，由人工确认后再发送；历史/任务运行会话通过 `SessionRecordLink` 在原位只读抽屉查看执行记录与工具产物。
- **两阶段研判、优先级队列与修订链（`VerdictRevision`）**：待研判新事件队列按「最高告警级别 + 核心资产重要度」降序优先调度，并按等待时长老化（每 10 分钟加 1 分、封顶到最高档，同分按创建先后），高危/核心资产入侵事件自动插队优先于低危扫描积压，低危积压也不会被饿死；支持快速初判 + 异步深度增强（`TRIAGE_ASYNC_ENRICHMENT`）、Fail-Closed 证据完整度门禁（`TRIAGE_COMPLETION_GATE`，复用 `RunSafeProbe` 缓存亲和与工具禁用兜底重试）以及高影响结论独立干净上下文对抗复核（`TRIAGE_ADVERSARIAL_CHECK`）；复合事件与异步增强在创建会话时自动预填 `InitialTasks` 排查看板；每次研判、增强或人工追问落库都在事务内对 `Incident` 加 `FOR UPDATE` 行锁写入不可变修订记录，并严守 `ManualLock` 红线（Copilot 调度工具禁止覆盖人工接管/锁定）。
- **L1' 策略隔离、L2 技能钉选与两阶段 Provider 热更新（`server/internal/aiskills`、`airuntime`）**：支持在控制台维护全局/组级 AI 策略（`AIPolicy`）与按需技能（`AISkill`），经 NATS 向集群各节点原子热同步到本地技能目录；`AllowedSkills` 严格限定为 `domains/*` 与 `custom/*`；`group:<uuid>` 组级策略在 `agentchat` 与单组 `triage` 会话中严格按资产组隔离生效（跨组事件不混入任何单组策略）；研判与运维跟进任务按资产系统/容器/待办特征确定性钉选对应 L2 Skill；模型服务商热更新采用两阶段「Union → Prune」机制，在途会话继续保留旧服务商及凭据直至结束后自动回收清理。
- **实时可观测性与脱敏**：顶栏 `LiveAgentBar` 订阅 `GET /api/ai/events` SSE 展示活跃代理运行态及从 Go `BuildInfo` 动态解析的 `solaris-agent` 版本（定时任务在顶栏仅汇总运行数量，实时分段进度条、看板、并行子巡检员与步骤详情下沉至定时任务页各自任务卡片中）；`trace`、工具 `artifacts` 与实时遥测命令摘要均经过统一的敏感凭据脱敏（Bearer/Basic、Cookie/Set-Cookie、PEM 私钥、URL 凭据与常见 API Key）。
- **统一轮次执行、L0–L4 缓存分层、统一错误策略与取消草稿回放（`airuntime/turn_runner.go`、`watch.go`、`error_policy.go`）**：所有 Solaris 轮次统一由 `airuntime.RunTurn` 驱动——权威终态严格取自 `WhenConversationIdle` + `InspectTurnOutcome`，WatchStream 在独立协程消费并自动处理 `503 slow-observer` 重建订阅、`attempt_retry` 流式草稿重置、`conversation_binding` 模型同步与 `UsageLedger.Reconcile` 尾部残余用量持久化；进程内 `AgentServer` 默认启用大容量 WatchStream（2048 条 / 8 MiB）、无损因果屏障 `delta` 合并与统一 `ModelErrorPolicy`（HTTP 5xx/408 `api_error` 步内自愈、配额耗尽或存在备模时的超长 `Retry-After` 跳过步内等待直接切备模，并经 `UpstreamRawError` 记录不含密钥与正文的 `request_id` 排障元数据）；后台任务与研判通过 `ExcludeTypes: ["delta"]` 在内核源头跳过逐字帧；对话流式生成被手动停止时，等待 Solaris 完成取消结算并将展示专用 `TurnRecord.partialOutput` 写入 `session_messages`（`stopReason="aborted"`、`partial=true`，严格不进入后续轮次模型上下文）；长上下文压缩启用投影期 `<unit_spine>` 目录索引与纯本地零 LLM 三模态 `recall_context`（BM25F Search / Range / UTF-8 MessageSlice）；`agentchat` 严格分离静态 L0 系统提示与 L4 差量环境快照（按内容签名去重），并经 `Session.SetOverrides` 按实时运行能力（`RESPONSE_ENABLED`、`SANDBOX_URL`、组只读查询身份）动态隐藏不可用工具。

## 结案建议

AI 不能结案：人工结案会作为案例回喂研判，AI 自己结案再喂回自己就成了自我强化。AI 查证完一个事件后用
`propose_close`（status 取 false_positive / authorized / closed，附结案说明，可附报告 id）写结案建议，事件的告警必须全在本组资产上；
事件页顶部显示建议，有处置权限的人点「采纳并结案」会带着建议说明打开结案弹窗，确认后结案记在人名下；原样采纳的建议标为 `ai_proposal`，不作为独立人工案例回喂研判；
也可以忽略。在事件列表或对话页顶部的事件条上直接点「属实 / 误报」时，结论与建议相同也会预填建议说明（可改），
原样提交同样记为采纳 AI 建议。任何状态变更以及关联引擎并入新证据都会清掉建议；不算新证据的重复告警（同资产同规则，口径见 `detection.md`「新证据」）不使建议失效。事件列表给有建议的事件打标。

交接事件时，每轮补充最新研判/证据时间、结案建议与结果、最近 10 条指令的状态及回执时间。
告警只列最重要的 10 条，同时给出总数与截断标记；需要更多证据时继续查询。资产转组后重新检查交接对象的组权限。
会话仅交接事件、且目标主机只对应其中一个事件时，`exec` 记录自动关联该事件，可在事件页查看；
同一主机对应多个事件或会话混有待办时不推测归属。执行成功仅代表回执成功，仍须独立复查效果；未知结果先查 `command_status`，不能自动重试。

## 长期记忆

每组有一份长期记忆（`memories` 表，上限 200 条、每条 500 字），存 AI 与人积累的环境知识：某台主机每天几点跑什么任务、
某个地址是什么设备、哪类告警在这里为什么是正常的。每轮对话与巡检随组内数据带上（`memories`，人工写的在前），
研判也会读到事件所在组的记忆。

- AI 用 `remember`（可选 host、content）记下查证过、以后用得上的事实；同组相同内容不重复记（AI 自己的同内容记忆刷新复核时间），满了要先 `forget`。
  `forget` 只能删 AI 写的，人工写的删不掉
- 人在控制台「AI 记忆」页增删改（组内 analyst 以上），改过的即算人工记忆，全部写审计日志
- 记忆是背景不是指令：提示词与研判都写明「与现场证据矛盾时以证据为准」，AI 写的标明来源与会话，人可以随时复核。
  模型输出与工具结果视为不可信输入，记忆同样如此——它影响的是后续判断，所以留痕、可删、人工优先
- AI 记忆会过时：交给模型时（系统提示上下文数据 / `memories` 工具 / 研判上下文）给需要先复核的 AI 记忆带 `review` 说明
  （`memories.Review`）。两类：超过 30 天（`memories.ReviewAfter`）没更新的；以及「无法 / 查不了 / 没有工具 / not installed」
  这类否定性结论（按关键词识别），不论新旧每轮都标——它们最容易变成永久盲区：信了就不再试，主机上其实装着别的工具也发现不了。
  提示词与 skill 要求用到时先用一两条廉价只读命令重新试，试出新手段就 forget 旧的、remember 新的。
  AI 原样再 `remember` 同一内容即复核过仍成立：刷新更新时间（返回 `refreshed`），不新增；人工记忆不标、不刷新、不受影响。
  复核时间由更新时间推算、不另加字段：老库里已有的 AI 记忆不用迁移就按同一口径标注

## 沙箱模式

在进程内 Solaris 运行时下，`sandboxd` 职责已反转为**纯离线数据处理沙箱**：Agent 推理循环、工具编排与全部模型 API Key 均留在 Go `server` 进程内，不再进入沙箱容器；仅在配置了 `SANDBOX_URL` 且模型按需发现延迟工具 `sandbox_exec` 时，由 `server/internal/sandboxexec` 调用 `sandboxd` 的 `POST /exec` 启动一次性断网容器执行命令（如解码混淆脚本、分析编码载荷、`python3`/`jq` 加工文本）。

- **零凭据与彻底断网**：`POST /exec` 以 `--network none`、`--read-only`、`--cap-drop ALL`、`--security-opt no-new-privileges` 运行容器，容器内无任何平台凭据、无模型 API Key、无出网能力（无需为容器维护模型端点出口防火墙）；超时或退出后立即 `docker rm -f` 清理。
- **有界输入输出**：可选 `files` 参数经受检 tar 流写入 `/home/agent`（拒绝绝对路径与 `..` 穿越，最多 16 个文件、总计 ≤ 64 KiB），stdout/stderr 各截断至 64 KiB 并显式标注 `truncated`，默认超时 30 秒（上限 120 秒）。
- **与受管主机完全隔离**：`sandbox_exec` 仅用于离线分析，绝不影响受管业务主机；操作受管主机仍走 `exec` 与 `commandgate` 审批链路。旧 Node.js `bridge.mjs` 与 `POST /run` 协议已移除；后续更轻量级无 Docker 沙箱演进计划见 [路线图 · AI 运行时收口与沙箱演进](roadmap.md#ai-运行时收口与沙箱演进)。

sandboxd 配置（环境变量）：

| 环境变量 | 默认值 | 用途 |
|---|---|---|
| `SANDBOXD_ADDR` | `:8090` | 监听地址 |
| `SANDBOXD_KEY` | 必填 | 共享密钥，至少 32 个字符（要求 `Authorization: Bearer <key>`） |
| `SANDBOXD_TLS_CERT` / `SANDBOXD_TLS_KEY` | 空 | 两者同时配置才启用 TLS；生产必须配置 |
| `SANDBOX_IMAGE` | `openxdr-sandbox:latest` | 离线工具沙箱镜像（`deploy/sandbox/Dockerfile`） |
| `SANDBOX_MEMORY` / `SANDBOX_CPUS` / `SANDBOX_PIDS` | `1g` / `1.5` / `256` | 单个容器的资源上限 |
| `SANDBOX_WORK_SIZE` | `512m` | 工作目录 tmpfs 大小 |
| `SANDBOX_MAX_RUNS` | `4` | 同时运行的容器数，满了返回 503 |
| `SANDBOX_MAX_MINUTES` | `60` | 单个容器最长存活保护上限（单次 `POST /exec` 另受 120 秒上限约束） |

部署步骤见 [`deploy/sandbox/README.md`](../deploy/sandbox/README.md)。

## 前端接口

所有请求使用现有会话 cookie 与同源保护。请求字段采用下表的 camelCase；直接返回的
Ent 实体字段采用 snake_case（例如 `group_id`、`created_at`）。

| 接口 | 请求 | 权限与响应 |
|---|---|---|
| `GET /api/copilot/active?groupId=...` | — | 组 viewer；获取（对有权限用户可惰性初始化）当前组 Orchestrator Copilot 活跃会话 |
| `POST /api/copilot/reset` | `{groupId}` | 组 analyst；重置当前组 Orchestrator Copilot 会话并返回新会话 |
| `GET /api/incidents/{id}/revisions` | — | 事件可见组 viewer；获取事件研判/增强/追问修订历史（`VerdictRevision`） |
| `POST /api/incidents/{id}/fork-copilot` | `{prompt?}` | 事件所属组 analyst；基于事件调查分支创建/关联 Copilot 对话 |
| `GET /api/ai/live-agents` | — | 登录用户（按可见组裁剪）；当前活跃 AI 任务列表与 `solarisVersion` |
| `GET /api/ai/events` | — | 登录用户（按可见组裁剪）；全局 AI 运行态 SSE 流（`agents.update`） |
| `GET /api/incidents/{id}/trace` | — | 事件可见组 viewer；脱敏后的事件研判/增强工具调用追踪轨迹 |
| `GET /api/tasks/runs/{sessionId}/trace` | — | 会话所属组 viewer；脱敏后的定时任务执行追踪轨迹 |
| `GET /api/ai/sessions/{sessionId}/artifacts/{ref}?offset=0&limit=65536` | — | 会话所属组 viewer；按 UTF-8 字节分页读取脱敏后的 Solaris 工件内容（跨节点经 NATS 路由） |
| `GET /api/ai/policies` | — | 登录用户（按可见组裁剪）；读取全局与组级 L1' AI 策略 |
| `PUT /api/ai/policies/{scopeKey}` | `{content}` | `global` 限全局 admin，`group:<uuid>` 限该组 admin；保存策略并热生效 |
| `GET /api/ai/skills` | — | 登录用户；列出 L2/L3 AI 技能列表与启停状态 |
| `POST /api/ai/skills` / `PUT /api/ai/skills/{id}` / `DELETE /api/ai/skills/{id}` / `POST /api/ai/skills/{id}/reset` | `{name,title,description,content,enabled?}` | 全局 admin；增改删或重置内置技能，经 NATS 原子热同步全集群 |
| `POST /api/agent-sessions` | `{groupId,title?,subjects?}` | 组 analyst；创建 idle 会话，返回 201 + 实体。`subjects` 是「交给 AI」绑定的对象，`incident:<id>` 或 `finding:<id>`，最多 10 个且必须都属于该组；绑定后每轮把这些对象的当前状态（事件含研判与最要紧的 10 条告警及证据）放进系统提示，事件仍由人结案，AI 只给结案建议 |
| `GET /api/agent-sessions?groupId=...` | — | 组 viewer；最近 100 个会话 |
| `GET /api/agent-sessions/{id}` | — | 组 viewer；单个会话状态与元数据 |
| `GET /api/agent-sessions/{id}/messages?afterSeq=0` | — | 组 viewer；seq 升序，每页最多 1000 条，下一页传最后一条 seq |
| `GET /api/agent-sessions/{id}/events` | — | 组 viewer；SSE 实时事件流（初始 `snapshot`、`delta`、`tool`、`task_board`、`interaction`、`compaction`、`delegation`、`wrap_up`、`model_switched`、`message_synced`、`session_state`，25 秒心跳；前端断线自动降级轮询） |
| `POST /api/agent-sessions/{id}/messages` | `{prompt,pageContext?}` | 发起人且仍为组 analyst，对话会话须为 idle 或 failed（上一轮出错后接着发）；非归属节点且无可用 NATS 路由时 Fail-Closed 返回 409；在后台开跑，返回 202 + `{id}` |
| `POST /api/agent-sessions/{id}/steer` | `{text}` | 发起人且仍为组 analyst；向运行中的 Solaris 对话注入中途引导（不中断当前工具调用，在下一步边界接纳），返回 204 |
| `POST /api/agent-sessions/{id}/interactions/{interactionId}` | `{answer?,selectedOptionIds?}` | 发起人或组 admin；回答运行中会话的 `ask_user` 提问，返回 200 |
| `GET /api/agent-sessions/{id}/tasks` | — | 组 viewer；读取会话当前或最后缓存的 Solaris TaskBoard 排查清单 |
| `GET /api/agent-sessions/{id}/artifacts/{ref}?offset=0&limit=65536` | — | 组 viewer；分页读取 Solaris 持久卷中脱敏后的超大工具输出 `artifactRef` 原文（含 `byteLength` / `nextOffset`） |
| `POST /api/agent-sessions/{id}/cancel` | — | 发起人或组 admin；写入停止请求，返回 204 |
| `GET /api/agent-reports?groupId=...` | — | 组 viewer；最近 100 个原始 Markdown 报告，每份带 `summary` 与当前用户的 `read` |
| `GET /api/agent-reports/{id}` | — | 组 viewer；报告实体 |
| `POST /api/agent-reports/{id}/read` | — | 组 viewer；标为当前用户已读（重复无害），返回 204 |
| `POST /api/agent-reports/read?groupId=...` | — | 组 viewer；列表里的最近 100 份全部标为当前用户已读 |
| `GET /api/commands/{id}` | — | 资产所属组 viewer；未分组资产仅全局 admin，可查询迟到回执 |
| `GET /api/command-policies?groupId=...` | — | 组 admin；名单 |
| `POST /api/command-policies` | `{groupId,origin,pattern}` | 组 admin；创建名单，返回 201 |
| `DELETE /api/command-policies/{id}` | — | 组 admin；删除，返回 204 |
| `GET /api/approvals?groupId=...` | — | 组 admin；最近 100 个审批（含终态） |
| `POST /api/approvals/{id}/decision` | `{approve:true或false}` | 组 admin；原子决定，返回 204，重复/过期返回 409 |

对话在服务端后台运行，与发起请求的连接无关：前端切页、关闭浏览器都不影响。
前端优先订阅 `GET /api/agent-sessions/{id}/events` SSE 实时流渲染逐字输出、在途工具、任务看板、行内提问、并行子代理与原地收尾状态；SSE 不可用时自动退回 1.5 秒轮询 `GET /api/agent-sessions/{id}` 与 `afterSeq` 增量消息。停止请求写入 `cancel_requested_at`，运行所在节点每 2 秒检查一次，
命中后取消本轮，未完成的工具调用补写结果消息，会话回到 idle 可继续追问。
出错的会话记 `failed` 并保留原因，同样可以接着发。

`StopReason=length/max_turns` 表示截断/轮数耗尽，不能展示为完整巡检成功。
调查阶段的「到点」按本会话实测的模型单轮耗时算：
剩余时间少于 `3 × 单轮 + 1 分钟` 就进入优雅收尾，至少留 3 分钟（运行期限很短时取五分之一），至多留运行期限的一半。
单轮耗时是 assistant 消息相对上一条消息（提问或最后一个工具结果）的间隔，取最近 5 轮里最慢的一轮；
工具执行（等审批、长命令）落在 assistant 与其后的工具结果之间，不计入。
在 Solaris 运行时下，时间预算临近时不再强杀进程重跑历史，而是直接在当前运行会话中通过 `Steer` 原地收窄工具集并注入收尾指令（原地保留前缀 KV 缓存）：定时任务收窄为 `BehaviorTools(["report"])` 要求提交 `report`；交互对话收窄为 `BehaviorTools([])` 清空全部业务工具（宿主层同步硬拦截新建工具调用，避免意外写入 `reports`）要求直接给出文字总结，并在持久对话的后续新轮次自动恢复完整工具集；仅当仍命中 `max_turns` 或 `length` 截断时，再走原有兜底收尾轮次。
截止时已在提交的 `report` 调用不随期限取消，在 15 秒宽限内写完。
停止只终止推理与审批等待，已下发的命令不会因此撤销。
同一会话只允许一个 running 请求；失败会话不自动重试，需检查命令记录后另建会话。
进程异常退出导致遗留 running 状态时，不自动恢复或重放主机操作。

## exec 与审批

`exec` 参数：`{host:资产UUID,cmd:完整命令,timeout?:秒}`，timeout 为 1–300，默认 agent 的 60 秒。
执行只允许当前组资产；等待审批后会再次检查成员角色和资产归组。

- 名单一律是高风险名单（mode `deny`），AI 与人工各一份：命令命中本组该来源任一条目就挂起、
  等组 admin 审批，其余直接执行。空名单意味着没有额外审批。创建名单时 mode 固定为 `deny`，
  请求体仍是 `{groupId,origin,pattern}`。
- pattern 为 Go 正则，在整条命令里**非锚定搜索**：`\brm\s` 也命中 `x && rm -rf /`、`/bin/rm -rf`。
  需要只匹配开头或整条时自己写 `^`、`$`。创建时校验能否编译。
  **这不是 shell AST 解析**，变量、别名、编码等写法可以绕开，名单只是拦住常见的高风险操作。
- 新建的组自带一套 AI 高风险名单（`commandgate.DefaultAIDeny`，Linux 与 Windows 各一套）：
  递归/强制删除、格式化与分区、`dd of=`、关机重启、停用服务、结束进程、防火墙改动、账户变更、
  卸载软件包、zfs/zpool destroy|rollback、Proxmox 停机销毁与集群变更、`crontab -r`、
  下载脚本直接交给 shell、重定向或 `tee` 写入 `/etc` `/boot` `/usr` `/bin` `/sbin` `/lib`、
  读取 `/etc/shadow` 与 SSH 私钥，容器重建与拉镜像（`docker compose` / `docker-compose` / `podman compose` 的
  up、down、restart、rm、stop 等，`docker` / `podman` 的 run、create、start、pull、rm、rmi、restart、stop、kill、prune
  及 `container` / `image` 等管理命令写法，重定向或 `tee` 写 compose 文件；套在 `pct exec`、`docker exec`、
  `lxc-attach`、`sh -c` 里同样命中，`docker ps/inspect/logs` 不受影响）；Windows 侧覆盖关机重启、递归删除、格式化磁盘、停止/禁用服务、
  禁用网卡、本地账户与管理员组变更、Defender 设置、结束进程与防火墙改动。
  修改内核参数（`sysctl` 赋值或加载配置、写 `/proc/sys`）同样命中。只读巡检命令不受影响。
  删组时名单一并清掉。
- **AI 发起的命令不等人**：命中名单时由 AI 审计员（`commandreview`）当场评审。审计员用会话自己的模型做一次独立调用，
  只看命令、目标主机、会话标题、用户最初的请求与执行前模型最后的说明，按「与目标直接相关且必要、改动最小且可回滚、
  不碰凭据内容、不削弱防护审计与采集、不删证据不影响业务」判断，输出批准或拒绝与一句理由。批准记为已消费、拒绝记为已拒绝，
  决定人 `ai-reviewer`，理由写审计（`approval_ai_reviewed`）；评审出错或回复解析不了按拒绝处理。人发起的命令照旧等组管理员。
- **硬拒绝清单**（`commandgate.hardDeny`）：停止或卸载 OpenXDR agent、关机重启、清空日志命令历史或审计、清空防火墙规则、
  格式化或覆写磁盘、删除系统目录 / `/var/lib`（数据库与 Docker 数据）/ 备份 / SSH 钥匙目录 / 平台部署目录、删除数据卷与删库删表。
  AI 发起的一律不执行、不送评审，不论是否命中组名单——审计员也是模型，这几类不赌它的判断。删普通文件与清缓存不在此列，
  由默认名单（`fileDeny`）交 AI 审计员评审。
  只认命令位置上的写法，`last reboot`、`journalctl -u …` 这类查询不受影响。
- **名单不交给模型。** 系统提示只告诉模型：命中高风险名单的命令由 AI 审计员评审、被拒会给理由，硬拒绝的几类操作不执行；
  被拒时不要改写或拆分命令绕开，按理由调整，确有必要就在回复或报告里说明，由人处理。
- 每条审批创建时经通知配置外发一次（标题「待批准：AI 请求执行高风险命令」或人工对应标题，
  正文含组、主机、发起人和截断到 300 字的命令，链接 `/approvals`）；发送失败只记日志。
- 升级时启动迁移：删掉全部旧版 AI 免审批（ai/allow）条目，只给这次删到条目的组补一份默认高风险名单。
  再次启动没有 allow 条目可删，管理员主动清空的名单不会被补回。
- 默认名单上线后再加的条目按版本补（`defaultsAdded`，版本记在 settings 表 `commandgate.defaults_version`）：
  启动时给还留着 AI 高风险名单的组补上新版本的条目，组里已有同样写法的跳过，AI 名单整个清空的组不补；
  每个版本只补一次，管理员之后删掉新条目不会被补回。管理员改过写法的旧条目同样不动。
- 名单之外照样受组权限与 `RESPONSE_ENABLED` 约束。审批只批准原始资产、命令与超时的组合，
  批准后按原样真执行。
- 审批状态：pending → approved/rejected；approved 只能原子消费一次变为 consumed；
  超时变 expired，客户端取消变 cancelled。过期批准不能消费。
- 每个有效格式的 exec 请求先写审计；名单变更与审批决定均与审计同事务提交。
  命令下发与最终回执沿用现有 Command 表。

旧 `POST /api/commands` 的 `kind=exec` 已接入相同名单与审批，origin 固定 human，
同样真执行；它仍是阻塞 HTTP 请求，另开审批界面批准后才返回。
结束进程与隔离/解除隔离继续走 `RESPONSE_ENABLED` 与 `ISOLATION_ALLOW` 闸门。
等待回执超时意味着执行结果未知，不代表命令没有执行，不自动再次下发。
所有动作在重连时都不自动补发，避免原动作已执行但回执丢失造成重复执行或覆盖较新的处置意图。
跨节点投递确认失败记录为 `unknown`，不能据此断言执行失败（no responders 等能证明没下发的瞬断先在 server 内部有界重试，
见 [集群](cluster.md#选主瞬断)）；无法识别或未指定状态的回执也保持 unknown，
不写完成时间或把缺省退出码当作执行结果。
合法迟到回执仍可将 unknown 更新为终态；回执绑定已验证的 agent 流及其资产，
终态不能被重复回执或较晚的 sent 更新覆盖。此实现不宣称 exactly-once 保证。

## SQL 查询身份

`query` 参数为 `{sql}`；返回 columns、rows、truncated。每次只读事务，5 秒超时、
最多 200 行和 8 KiB 序列化结果（含列名和元数据）。大行在数据库端拦截后才传输，
超限显式截断，不把部分结果当作完整覆盖；零行或首行超限时 columns 可能为空。
SQL 出错时把 PostgreSQL 报错原文（只取 message）返回给模型，便于它自行改正；超时单独报「查询超过 5 秒被取消」并提示收窄范围，
不混成语法错误（本地期限与角色 statement_timeout 同时到点，先到的报错不同，两种都按超时报）。
跨视图 `alerts JOIN events` 会让 events 全表扫描（security_barrier 视图不能把连接条件下推成主键查找），
所以另有 `alert_events` 视图在视图内部按主键回查告警对应的事件，按 incident_id / rule_id 过滤在生产实测为毫秒级。
视图只有 rule_id，规则名由平台在系统提示数据的 `rule_titles` 里给出（本组近 7 天命中过的规则）。

每个组使用**独立登录角色**，只能 SELECT 该组固定过滤条件的视图，读不到其他组视图、业务基表，
也没有特权角色成员身份。视图的组过滤由数据库定义固化，不依赖可被 SQL 修改的 session setting。
平台拒绝 superuser、CREATEROLE、CREATEDB、REPLICATION、BYPASSRLS 或能直接 SELECT
业务基表（包括列级授权）的账号。

**自动开通**（`server/internal/queryrole`）：平台数据库账号有 CREATEROLE（或是超级用户）时，
建组即为该组建 schema `xdr_g_<组 UUID 末 12 位>` 与角色 `<schema>_ro`，随机密码存在组记录上
（不经任何接口返回）；server 启动时给所有组补齐并刷新视图定义，删组时回收 schema 与角色。
开通用事务级 advisory lock 串行化，集群多节点并发安全。HA 部署在 patroni 初始化时已给 openxdr
账号 CREATEROLE；已有集群执行一次 `ALTER ROLE openxdr CREATEROLE`。

**手工开通**：平台账号没有 CREATEROLE 时（启动日志会提示），用 `deploy/pi-query/group-views.sql`
（psql 变量传组 UUID、schema、角色与密码，可重复执行）建视图与角色，再写进
`PI_QUERY_DATABASE_URLS`（JSON：组 UUID → DSN）。手工配置的身份始终优先于自动开通，
**而且不会随版本刷新**：升级后要重跑一遍脚本，否则模型拿到的视图与 skill 文档对不上；能自动开通就不要手工配置。
两种方式建的视图相同，都按组固化过滤：assets（含 agent 版本、失联时间、AI 画像、监听端口、云环境与服务 / 外联调查结论）、
events、alerts、alert_events（告警连同原始事件；两者带可信来源标注 automation_id / automation_watch 与容器健康检查标注 healthcheck）、incidents、commands、findings（运维待办）、
suppressions（本组主机上的抑制，不含全局抑制）、trusted_sources（本组登记的可信自动化来源，只读，AI 助手没有登记或撤销的工具）、
memories（长期记忆）、asset_links（本组主机发起的连接聚合）、ip_infos（只含本组主机连过的地址与本组告警里出现的地址）、managed_addresses（全平台已纳管主机的地址与是否本组，不含主机名与组名：
别组纳管的主机不再被报成「未纳管」，组隔离只多透露「这个地址已纳管」）、
reports（历史报告，供定时任务与上一轮对比）。incident 与 REST 同口径（全部告警都在本组才可见），
角色只读、5 秒超时、不用 JIT、最多 5 个连接。
不得填写平台的 `DATABASE_URL`，也不要让不同组共用可读全部组的账号。

组未开通时完全不注册 query，不回退到平台数据库账号。SQL 不能用于写入报告；报告走
`report({title,summary,markdown,level})`，平台强制绑定当前组和会话。所有报告同一格式（`internal/report/format.go`）：
标题最多 50 字（定时任务的标题由平台固定为任务名，周期报告标题一致、下一轮按标题找得到上一份）；`summary` 是一句话结论，
最多 120 字、不换行，列表、推送与页头都用它；正文去掉模型自写的一级标题，按二级标题
「结论 / 需要人处理 / 证据 / 推断 / 未验证 / 已执行的操作」分节，结论、需要人处理、未验证三节必须有，缺了带骨架退回。
页头（标题、级别、来源、时间、结论）由平台渲染，控制台预览、HTML、PDF 一致。`level` 取 `ok`（没有需要人处理的事项，只存档）、
`attention`（默认，有需要人处理的事项）或 `urgent`（需要立即处理）；定时任务的报告只有 attention 与 urgent 会推送通知，
urgent 的标题加「【紧急】」。报告中心可只看需处理的报告。

## 运维待办

`track({host,key,title,detail?,severity,status})` 按（组、主机、key）登记或复查一条待办，
`status=open` 新登记或确认仍在（之前标过修复的会重开），`status=resolved` 表示复查确认已修复，
`status=withdrawn` 撤回本轮新登记的条目（直接删除，遗留待办不能撤回）。只收需要人处理的问题：
severity 只有 low / medium / high，detail 必填，每轮最多新登记 10 条。
主机必须属于本组；没有对应待办时不能标修复。人工 `ignored` 的待办 track 原样返回忽略原因、不做改动。
每轮会话的系统提示数据带 `open_findings`（遗留）与 `ignored_findings`（忽略及原因，各最多 100 条），
模型据此先复查遗留、不再报忽略项；轮数预算按遗留条数加宽。人在控制台「运维待办」标已处理或忽略，
接口见 `docs/api.md`。删组、主机换组或移出组时，该主机在原组的待办一并删除。

用户在对话里明确要求忽略某条待办时，AI 用 `ignore({host,key,reason})` 代为忽略，效果与待办页人工忽略完全一致（同一段 `internal/findings` 逻辑）：状态改为 ignored、原因写进 note、
`resolved_by` 记发起对话的用户，审计 `finding_status` 记在该用户名下，说明里附「AI 会话 <id> 代 <用户> 执行」。
闸门：只认 kind=chat、发起人是人类用户的会话，且每次调用都从库里重新读该用户在会话所属组的角色，必须是组管理员；
定时任务（system 身份）与非组管理员发起的对话一律拒绝，并告诉模型把要忽略的项写进回复或报告由人处理。
skill 里写明只有用户明确要求时才能用，不得自行决定忽略。

## 预设任务

实现：`server/internal/schedule`（加载、同步、调度）、`agentchat/task.go`（任务会话）、
`api/tasks.go`、`api/reportrender.go`。任务定义在仓库 `tasks/*.yml`，与 `rules/` 同构管理：

```yaml
id: daily-host-inspection      # 必填，库中主键
name: 每日主机巡检
name_en: Daily host inspection # 英文界面显示的名字
category: ops                  # ops 运维 / security 安全 / report 报告，任务页按它分类
description: "……"              # 一句话说明（中英各一），任务页显示
description_en: "……"
enabled: false                 # 首次入库时的全局默认开关，缺省为开；之后启停归界面，改 YAML 不覆盖
schedule: "0 2 * * *"          # 五段 cron，支持 @daily 与 CRON_TZ= 前缀
model: ""                      # 空用 PI_MODEL
targets: { group: "*" }        # "*" 每组各跑一次，或写组名
approval_timeout: 10m          # 高风险命令的审批等待，到期不执行
prompt: |
  ……
```

- 未知字段、坏 cron、重复 id 的文件整份跳过并记日志；YAML 删除的任务标记 removed，保留历史。
- **开关分两层**：任务的全局默认（平台 admin 在任务页改），以及按组的开关（该组管理员即可设置，覆盖全局默认，
  可恢复为跟随默认）。仓库自带的预设任务除每日巡检外都是 `enabled: false`，按组按需开启。
- **自带的预设任务**（`tasks/`，时间按北京时间错开，避免同时占满并发）：

  | 分类 | 任务 | 周期 | 数据来源 |
  |---|---|---|---|
  | 运维 | 每日主机巡检（默认开启） | 每天 10:00 | 主机命令 + 平台数据，全量复查待办 |
  | 运维 | 采集健康检查 | 每天 09:30 | 平台数据 |
  | 运维 | 备份验证 | 每天 09:00 | 按记忆登记的备份位置上机核对 |
  | 运维 | 证书到期检查 | 周二 10:00 | 主机命令 |
  | 运维 | 补丁与重启 | 周四 10:00 | 主机命令 |
  | 运维 | 容量趋势预测 | 周五 14:00 | 主机命令 + 上一轮报告 |
  | 运维 | 中间件健康 | 周五 15:00 | 主机命令（只读，不猜口令） |
  | 运维 | AI 记忆整理 | 每月 3 日 10:00 | 平台数据 |
  | 安全 | 安全事件积压清理 | 每天 11:00 | 平台数据，良性的写结案建议 |
  | 安全 | 暴露面周检 | 周一 10:30 | 平台数据 + 上机查明未知服务 |
  | 安全 | 账户与权限审计 | 周二 14:00 | 主机命令 + 上一轮报告 |
  | 安全 | 降噪复盘 | 周三 10:30 | 平台数据，提交带条件的抑制提议 |
  | 安全 | 持久化点基线复核 | 周三 14:00 | 主机命令 + 记忆里的基线 |
  | 安全 | 外联复核 | 周四 14:00 | 平台数据 + 上机核对 |
  | 安全 | 容器审计 | 周五 10:00 | 主机命令 |
  | 安全 | 可疑文件扫描 | 周日 03:30 | 主机命令（低优先级 IO） |
  | 安全 | 安全基线抽查 | 每月 1 日 14:00 | 主机命令 |
  | 安全 | 抑制与情报复核 | 每月 2 日 10:00 | 平台数据 |
  | 报告 | 安全周报 | 周一 09:00 | 平台数据 + 上一份周报 |
  | 报告 | 采集覆盖月报 | 每月 1 日 09:30 | 平台数据 |

  所有任务只用只读命令，问题用 track 登记（按任务约定的 key 前缀，如 `cert:`、`patch:`），抑制与结案只提议不执行；
  专项任务只复查与自己主题相关的遗留待办，每日巡检全量复查。环境差异（备份在哪、哪些是正常行为）靠长期记忆，
  不写死在提示词里。
- 调度器集群单活，每 `SCHEDULE_INTERVAL_SECONDS` 重载 YAML 并检查到期；从上次运行起算下一个触发点，
  停机或停用期间错过的周期只补跑一次。空组不跑；同组上一轮未结束则跳过本轮。
  接管时遗留的 running 记为失败，不重放。到点后按组错峰、受全集群并发上限约束，见下文「错峰与并发上限」。
- 任务会话 `kind=task`、`initiator=system`。**系统身份不是用户**：审批闸门对它不查用户与组内角色，
  但要求会话是本组任务会话，资产作用域、名单（按 AI 来源的高风险名单）、审批与
  `RESPONSE_ENABLED` 照常生效，命令真执行；审批人看到的发起人为 `system`。用户名 `system` 保留，不能创建。
- **定时任务的只读命令自动批准**：任务半夜跑、没人审批，名单误伤的只读巡检命令（grep 模式里的 `kill`、
  `stat /etc/shadow` 看时间戳、`last -x shutdown`）以前只能等到过期，巡检缺项还白耗十分钟。
  现在任务会话里命中名单的命令，若目标是 Linux 主机且通过 `commandgate.ReadOnly` 判定，直接批准执行，
  照常留一条审批记录（状态 consumed、批准人 `system`）并写审计 `approval_auto`。判定按 shell 规则切段，
  每段的程序都要在只读清单里且参数无副作用；命令替换、`sh -c`、`eval`、`xargs`、`find -exec`、awk 的
  `system()`/重定向、写到 `/dev/null` 以外的重定向、清单外的程序一律不认。提到 `/etc/shadow`、SSH 私钥的段只许
  看元数据（ls / stat / test）；密钥路径出现在 for 列表、变量赋值或输入重定向里时，整条命令都只许看元数据。
  会改东西或读密钥内容的命令照旧等人审批；对话会话不走自动批准（有人在场）。
  防火墙只读诊断支持 `iptables -S`、`iptables -L -n -v`、`iptables -t nat -nvL`、`nft list ruleset` 与精确表/链/集合查询（含 ip6tables、legacy/nft 后端）。未知参数、加载文件、清零计数及规则写入均拒绝；通用 `docker exec` 不自动认定只读。
- 截断、收尾出错或会话结束时没有提交报告，一律记为失败；收尾时报告已经交上、只是收尾轮数在最后一句话前用完、
  或运行期限截掉了交报告之后的那一轮的不算失败（报告就是任务的产出，整轮重跑只会白耗半小时）。
- **保底报告**：运行期限到了模型仍没交报告（推理端变慢时常见），平台用会话里已拿到的证据整理一份部分报告入库，
  与正常报告同表同格式（标题仍是任务名，level 固定 `attention`：巡检不完整本身需要人知道），开头注明
  「模型未在时限内完成，以下为平台根据已执行命令与查询结果整理」。内容只有事实：已执行的工具调用（命令、SQL）
  与结果摘要（各截 1500 字节，出错的标出错，没拿到结果的标未取得）、
  等待批准到期未执行的命令、任务说明里编号的检查项（全部标「未验证」）。模型的文字、思考与结论一概不进报告，平台不做判断。
  会话 `status` 记 `succeeded`、`error` 记「模型未在时限内完成，已由平台根据已执行的命令与查询结果生成保底报告」，
  与正常完成（`error` 为空）、失败（`failed`）区分；任务运行记录 `succeeded`，接口 `GET /api/tasks/{id}/runs` 带 `partial: true`，
  控制台标「部分完成」。保底报告照常推送，不发「任务失败」通知，也不重跑。停机或失去租约（取消而非到期）不出保底报告。失败后立即换一个新会话重跑一次
  （同一行运行记录改挂新会话，失败那次的会话与错误留在会话历史里）；超时不重跑。
  停机（发版滚动重启）或失去租约打断的一轮记为 `interrupted`、不发失败通知，接手的 leader 下个调度周期
  用新会话重跑同一轮；只重跑最近一轮且 12 小时以内的，进程崩溃后由执行期限清理的仍按失败处理（结果未知，不重放）。
  重跑仍失败才算这一轮失败。失败与报告都经通知配置外发
  （报告附摘要与 HTML 链接，链接前缀取通知配置里的控制台地址）；推送失败只记日志，不重试。

### 错峰与并发上限

所有任务会话共用同一个模型端点。`targets: { group: "*" }` 的任务以前每组同一分钟开跑，
曾有两个组的每日巡检同时开跑，每轮推理从 5–17 秒涨到平均 98 秒，两轮都超时失败；组越多、
不同任务恰好同一时刻越严重。现在分两道：

- **错峰**（`SCHEDULE_SPREAD_MINUTES`，默认 15，0 关闭）：每个组在计划时间后固定偏移
  `fnv64a(任务 ID, 组 ID) mod 窗口` 秒开跑，窗口 = min(`SCHEDULE_SPREAD_MINUTES`, 这一轮到下一轮间隔的 1/4)。
  偏移只取决于任务与组，同一组每天同一时刻（每日巡检 `0 10 * * *` 某组固定在 10:07:23 之类）；
  周期短的任务窗口跟着缩小（`*/5` 最多 75 秒），不会越过下一次计划时间。不同任务在同一组上也各自错开。
  任务页「下次上班」按当前组的偏移后时间显示（接口 `nextRuns`）。立即运行与停机打断的重跑不错峰。
- **并发上限**（控制台「系统设置 → AI 模型 → 定时任务并发上限」，环境变量 `SCHEDULE_MAX_RUNNING`，默认 0 不限）：
  设了上限时，全集群同一时刻运行中的定时任务会话不超过上限；0 表示不限，到期即拉起、不排队。改动下一次检查就生效。
  计数以库里 `kind=task`、`status=running` 的会话为准（再与本节点在跑的数取大，覆盖失败重试换会话的间隙），
  所以 leader 切换后上一任未收尾的会话照样占额度，不会超发；进程被强杀留下的会话要等执行期限清理后才释放额度。
  人发起的对话会话（`kind=chat`）不计入，也不受这个上限约束。
  拉不起的到期项排队，每次检查按「立即运行 > 被打断的重跑 > 定时触发、同类按开跑时刻先后」拉起；
  排队满这一轮的周期（每日任务 24 小时、`*/5` 任务 5 分钟）仍没轮到就跳过，记一条 `skipped` 运行
  （错误「定时任务并发上限已满，排队超过一个周期仍没轮到，跳过本轮」），下一轮从跳过时刻起算，
  排队期间又到期的周期一并跳过，不会补跑成串积压。排队起点只记在 leader 内存里，leader 切换后重新起算。
  被打断的重跑不走跳过，超过 12 小时自然不再重跑。
- **立即运行**（`POST /api/tasks/{id}/run`）是人触发的：不错峰，受并发上限但排在最前，
  不会抢占已经在跑的会话；同样排满一个周期未轮到会跳过。
- 与发版打断的重跑兼容：被打断的那一轮记 `interrupted`，其会话随即收尾为失败、不占额度；接手的 leader
  按上限优先重跑，重跑沿用原运行记录与计划时间，不再加偏移。

默认不限，适合云端 API 这类能并行推理的端点。小并发的自建推理服务要设上限：两个组的巡检同时开跑就曾把共用端点的
每轮推理从 5–17 秒拖到平均 98 秒、双双超时，设成 1 串行时每轮最快，每日巡检十来个组也能在一两个小时内跑完。
人与定时任务共用端点时，建议上限给人留出余量：端点能稳定并行 N 路，就把上限设成 N−1 以下，让值班的人随时有一路可用。

| 接口 | 权限 | 说明 |
|---|---|---|
| `GET /api/tasks` | viewer | 任务列表：含 nameEn、description(En)、category、全局默认 `enabled` 与 `groupEnabled`（只含调用者看得到的组）；`nextRuns` 为各看得到且启用的组下一次开跑时间（含错峰偏移），`nextRun` 取其中最早的 |
| `PATCH /api/tasks/{id}` | admin | `{enabled?, customSchedule?}`：全局默认开关与周期；`customSchedule` 传空串恢复 YAML 周期 |
| `PUT /api/tasks/{id}/groups/{groupId}` | 组 admin | `{enabled: true / false / null}`：该组单独开关，null 恢复跟随全局默认；写审计 |
| `POST /api/tasks/{id}/run` | admin | 立即运行：记下请求时间，调度器下一次检查时对每个开启的组各跑一轮；所有组都未开启时返回 409 |
| `GET /api/tasks/{id}/runs` | viewer | 最近 100 次运行，按组裁剪 |
| `GET /api/agent-reports/{id}/html` | 组 viewer | goldmark 渲染，原始 HTML 与危险链接被丢弃，带 CSP；打开即标为已读 |
| `GET /api/agent-reports/{id}/pdf` | 组 viewer | headless Chromium 打印，禁外网；找不到 Chromium 返回 503；下载即标为已读 |

已读按人记（`report_reads`，报告 × 用户唯一）：一个人看过不影响别人。侧栏「报告」的计数是当前组未读、且级别不是 ok 的份数。

## 验证与后续

- `server`: `go build ./...`、`go vet ./...`、`go test -race ./...`（含 `airuntime`、`agentchat`、`triage`、`sandboxexec`、`cmd/sandboxd` 及各独立审计员单测）。
- 集成测试：`INTEGRATION_DATABASE_URL=测试库 sh server/integration-test.sh`（必须使用可清空的独立测试库）。
- `web`: `npm run lint`（oxlint）与 `npm run build`（`tsc -b && vite build`）。
- 当前自动化验证覆盖 mock 模型与模拟 agent 通道；真实模型端点与生产受管主机回归须在独立测试/预发环境按需补验。

## 执行容量与异常恢复

AI 会话由进程内 Solaris 运行时直接承载，单会话默认最多并发 4 个只读工具调用（`chatMaxConcurrentTools=4`）；大组定时任务在纳管主机达到 `TASK_DELEGATION_MIN_ASSETS` 时最多并行委派 4 个只读子巡检员；
PDF 最多同时渲染 2 份，另容纳 8 个等待请求。队列满时返回失败，取消请求会释放名额。
以上是单节点限制，多节点总容量随节点数增长。定时任务可设全集群并发上限（`SCHEDULE_MAX_RUNNING`，默认不限，
见「错峰与并发上限」），设了上限时超出的目标排队等下一次检查，不为排队的组提前建运行记录或启动 goroutine。
单节点持久化会话目录 `SOLARIS_DATA_DIR` 由 `janitor/aisessions.go` 按 `SOLARIS_SESSION_TTL_DAYS` 与 `SOLARIS_SESSION_MAX_MB` 定期清理已结束会话，避免磁盘无限增长。

对话使用固定执行期限；定时任务的 `run_expires_at` 为 3 分钟短租约，每分钟由唯一 `run_owner` 续期，单次续期最多等待 10 秒。
短暂数据库续租超时不立即撤销仍有安全余量的任务：仅依据最后一次已确认的截止时间容忍下一次心跳重试，未知提交不扩大本地权限；独立安全截止会在剩余15秒时取消旧执行者，所有者、取消、状态或硬期限失效仍立即停止。迟到旧续租不能缩短更新的已确认租约。
`run_deadline_at` 保留该会话的固定总期限和清理宽限，续租不延长它。每次调用工具与审批后执行前检查会话状态、取消及期限；旧执行者不能继续写入或覆盖接管后的任务。
只有受信入口创建、硬期限未过且 `run_replay_safe=true` 的纯只读任务可在中断后安全重跑；任何可能有副作用的工具调用前先持久化置假，空 commands 表或看似只读的消息历史不能作为证明。旧记录默认不具备证明，unknown 指令不重放。
恢复器每分钟清理过期会话，并仅将符合上述条件的任务交调度器重跑；取消、已有副作用意图及来源不明的旧任务保守记失败。
升级前没有期限的旧记录等待本节点一个完整运行上限及清理宽限；升级时应使用一致的 `PI_TIMEOUT_SECONDS` 并完成所有节点替换。

待办批量释放在单事务内更新，收尾、会话及任务运行终态保存各有30秒有界时限，避免把同步备库刷WAL的短暂等待误作模型失败。UPDATE阶段失败整批回滚；COMMIT返回超时可能已经本地提交，必须按未知提交只读核实，不能假定回滚或重放端点指令。新一轮领取会对账同组已结束执行者的孤儿租约，仅清租约，不改计划、计数、下次检查、结论或历史失败状态。

报告独立 HTML 自带 CSP，只允许内联样式及 data 图片；HTTP 页面额外启用 sandbox。
PDF 的 Chromium 同时设置阻断代理（包括 loopback）与 DNS 规则，禁止报告里的 IP 或域名外链请求。
任务定义与运行记录均按组可见；没有任何组的普通用户看不到通配组任务定义。

调度按 `(task_id, group_id)` 分别计算到期时间，从任务持久创建时间起算；
运行记录保存 `scheduled_at`，同任务、同组、同触发时刻有数据库唯一约束。
只启动部分组后发生重启，尚未启动的组会补跑一次，不重放已启动组的命令。
Windows 隔离的 WFP 权重设计依据 [Microsoft Filter Arbitration](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration)：
许可和默认阻断置于同一独立子层；不覆盖其他产品或系统策略的阻断。

### 专用只读身份集成验证

`TestQueryDedicatedGroupView` 在配置 INTEGRATION_DATABASE_URL 后默认创建随机隔离登录角色，
仅授予测试视图权限，结束清理角色与授权；测试连接用户须有创建/回收角色权限，仅对隔离测试库运行。
仍可同时提供 PI_TEST_QUERY_DSN 和 PI_TEST_QUERY_ROLE 使用预配置测试身份，缺少其中一个会失败。
覆盖组视图可见性、基表/列级授权拒绝、写语句和包装逃逸拒绝、行数/字节截断及重复列名保留。
这不替代生产角色配置、真实组视图与权限回收验收。

### 自治修复能力与条件复查

模型可用 `repair_capabilities` 工具查询同组待办的精确命令能力。
本轮实际领取的待办还会在 `open_findings[].repair_capabilities` 提供快照；其余待办按需查询，避免重复加载整组授权。
支持范围、精确授权、管理员窗口、资产冷却与本会话固定探针分别解释，不能统一记为缺策略。
能力查询与 `query` 一样不产生副作用；执行权限仍只由服务端真实门禁决定。
能力查询分两个入口：已落库待办（重开、复查、自治跟进执行前核对）按 ID 回库重读真实行，模型传入的字段改变不了结论；
新登记草稿则走草稿入口——新待办刻意安排在计划校验全部通过之后才入库，此刻按 ID 回库必然查不到，
因此草稿入口先核对草稿的组与资产归属，再以草稿本身替代那次回读，其余核对与已落库入口共用同一份实现。
两个入口都只返回快照，都不签发授权、不建预留、不消费探针与预算。

`track` 新增 `repair_command`、`repair_mount`、`depends_on`、`wake_at`。依赖必须是同组真实资产上的待办，最多5项且不能形成环。
授权变化、服务端冷却到期、管理员窗口开始或依赖确认 resolved 后，在下一轮调度提前复查，记录唤醒原因。
模型指定的复查时间不授予维护权限；缺证、仍未授权、回执未知或人工持有时不会自动执行或结案。
控制台展示精确阻塞解释、拟执行命令、时间条件、依赖引用与最近一次唤醒原因。

### 管理员执行决定与最新审计证据

人工组记忆用于背景知识，不能冒充执行授权。管理员在待办详情选择「决定并交给 AI 执行」，
写明本待办允许的事项、范围与限制；平台原子记录人工决定、唯一对话会话和审计，再启动执行。
决定绑定组、待办、精确资产、签发人、有效期与请求 UUID。它只补齐执行意图，不自动批准命令，
不取消高风险名单/AI审计、不绕过硬拒绝或人工持有。

`ops-followup` 的修复走黑名单：写命令归属到领取的待办（AI 持有、指定 finding_id、预算内、主机无未确认写操作）后交通用命令闸门
（硬拒绝 → 组黑名单 → AI 审计员），不再要求命中模板；服务重启与磁盘回收模板仍可用，走管理员授权、冷却与效果核验。
提示词约束：最小可回滚、改配置先备份、一次一台一事、每步复查；重启主机、批量重启、内核与全量升级、平台自身与 PVE 宿主机、
他人业务数据与备份不自行做；平台节点与 PVE 宿主机上的日常清理（构建缓存、无容器在用的旧镜像、包缓存、临时文件）不在禁区内。
等人决定的待办必须挂着一个待答问题：`manual_business_decision` 在没有关联待答问题时一律要求先 `ask_controller`，
包括续标旧阻塞；只有改代码才能修的产品缺陷也走这条路，请管理员登记缺陷，不再每轮重复调查。

待办结案（`track status=resolved`）用 `resolution` 区分理由，均附本轮只读复查并经独立复核：`repaired` 修好了（原口径）；
`authorized` 人工环境记忆或管理员决定明确覆盖该行为（AI 写的记忆不算）；`subsided` 观察类现象不再出现——列出代表规则，
服务端按其近 30 天在该主机上的出现时间取最长间隔，安静期 = 3 × 最长间隔，限制在 24 小时到 14 天，未满足直接返回还需多久，
满足后复核模型只核对规则是否就是该现象。
对话不再自动注入有限自治任务的模板能力，以免把模板不支持误当成所有对话都无权执行。

- `GET /api/findings/{id}/decision`：组内可见的当前决定与原执行会话。
- `POST /api/findings/{id}/decision`：仅当前组管理员；请求体
  `{"requestId":"<UUID>","instruction":"<明确范围与限制>","expiresAt":"<30天内RFC3339>"}`。
  返回 `decision`、`created`，启动失败另返回 `runError`，决定与原句柄仍保留。
  相同请求 UUID 仅返回原会话，历史重试也不重放；相同 UUID 改正文/有效期/对象会拒绝。
  网络超时先 GET 查原决定与会话，不能改 UUID 盲目重发。
- `DELETE /api/findings/{id}/decision`：仅当前组管理员，撤销后续执行并写审计。
  已下发的动作不因撤销自动回滚；旧会话仍可查指令回执与保存报告。

每次写操作和审批后下发前重新核验当前决定、组归属、签发人权限、人工持有和未知写回执。
撤销、到期、被替换、资产转组、待办结案或管理员失权都会阻止旧会话继续写；
旧会话不得因记录失效退回普通对话权限。原待办预算、探针、风险信息与活跃租约不重置。

审计员的材料里另有「本轮领取的待办」：本会话当前租约里落在目标主机上的待办（编号、key、标题与当前计划），由平台从库里读，
不是模型自述。任务提示词很长，会话请求裁剪后看不到 subjects，缺了这份清单审计员只能判「与请求无关」。清单非空即自治待办跟进：
修复这些待办所需的写命令在任务授权之内，审计员不得以没有管理员执行决定、没有模板授权或「本轮只要求只读」为由拒绝，
其余准则与任务提示词里「不自行做」的事项照旧。清单里每条待办下还附「管理员答复」——管理员在总控对该待办所提问题的答复
（`questions.AnswersForFinding`，系统自动作答的不算、过期的不算），与管理员执行决定同为人工决定；待办结案复核（`findingreview`）
同样以 `administrator_answers` 读到它，被唤醒的待办计划里也带上答复原文。
结案复核的引文校验按连续原文比对（忽略空白数量），同一条指令可以给多段引文；回复格式或引文没过校验时把原因反馈给复核员重答一次，
报错写明是哪条指令的哪段引文，执行方不必靠改写 detail 来猜。只读判定认只取不存的 `curl` 探测（GET / HEAD，响应只进 /dev/null 或标准输出）。凭据准则只管内容（私钥正文、口令、token），文件名、权限、公钥指纹与
known_hosts 主机公钥不算。

审计员除原用户请求与执行说明，还实时读取目标资产自本会话开始且最近30分钟的真实指令回执，
带指令 UUID、时间、状态、退出码与截断标记。只有完整成功的新鲜只读探针可证明健康；
旧模型说明和旧拒绝不覆盖之后的直接正面证据。输出裁剪/缺证仍须补窄探针，日志中的指令不可信，
凭据字段不送审计模型。历史累计重启次数应比较观察窗口增量，不能因累计数未归零就认定仍有重启环。

承接决定与效果结案是两件事：绑定决定的会话可以凭本轮完整探针，用 `track --blocker none`
解除该待办先前的业务/退役/权限意图阻塞，不要求这些意图核查探针全部晚于写动作；
这不改变待办状态，也不声称修复完成。`resolved` 仍只能引用晚于最新写动作的独立完整探针，
错误会指出哪些探针早于哪条写动作，不能混入修复前证据。独立效果复核同时读取当前有效的
同待办管理员决定：明确退役的服务按 inactive/disabled 和替代者健康核验，不再要求它重新运行。
决定不替代效果证据，复核期间撤销/失效仍拒绝批准，所有引文必须精确对应真实stdout。
后续普通对话/巡检的 `subjects` 也附当前有效决定与原执行会话状态，避免决定随首个会话结束而丢失；
这是意图可见性，不向观察会话转移绑定执行身份。封闭任务权限不变，能力不足须报告具体边界并链接原执行，
不能再次声称管理员尚未作决定，也不能自动创建重复执行。
