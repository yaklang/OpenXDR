# 术语与速查

第一次阅读 OpenXDR 文档时用来对齐概念与常量：核心术语（含中文/英文/代码标识符）、缩写、事件 `class_uid`、端口、关键数据表，以及"想了解 X 读哪篇"的阅读路径。每个术语给出一句话定义和源码位置，展开机制见对应文档；所有行号与默认值以当前代码为准。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[系统架构总览](architecture.md)、[事件模型参考](events.md)、[数据模型与存储](data-model.md)、[服务端运行时](runtime.md)、[检测与降噪主链路](../03-detection/pipeline.md)、[AI 事件研判](../03-detection/triage.md)、[AI 运行时](../04-ai/runtime.md)、[自主响应与响应处置](../05-response/autonomous-response.md)。

## 1. 平台核心概念术语表

### 1.1 数据与检测主链

| 术语 | 英文 / 代码标识 | 一句话定义 | 源码与详情 |
|---|---|---|---|
| 事件 | event | 采集端或接入源上报、归一化后落入 `events` 表的一条 OCSF 风格 JSON 遥测；只增不改，按 `ts` 日分区 | `server/ent/schema/event.go:19`，[events.md](events.md) |
| 告警 | alert | Sigma/时序/情报/UEBA/beacon 等检测命中后在 `alerts` 表落下的记录；去重窗口内复用同一行并累加 `count` | `server/ent/schema/alert.go:16`，[pipeline.md](../03-detection/pipeline.md) |
| 安全事件 | incident | 关联引擎把同源告警聚合成的事件图（`incidents` 表），AI 研判、响应、结案的对象。**歧义提示**：代码里 `event` 是原始遥测，`incident` 才是"安全事件"；中文"事件"两者都有人用，本文一律写"事件（event）"与"安全事件（incident）" | `server/ent/schema/incident.go:22`，[correlation.md](../03-detection/correlation.md) |
| 关联 | correlate | 周期性把未归属告警按进程血缘、横向源头、资产+容器时间窗、复发与连接记录聚成 incident 的引擎；默认窗 30 分钟、间隔 10 秒 | `server/internal/correlate/engine.go:59`、`server/main.go:595`，[correlation.md](../03-detection/correlation.md) |
| 事件图 | incident graph | 存于 `incidents.graph` 的 JSON 图：节点 `asset` / `process` / `alert`，边 `hosts` / `triggered`；节点上限 `CORRELATE_MAX_GRAPH_NODES` 默认 500 | `server/internal/correlate/graph.go:8`、`server/main.go:597` |
| 去重 | dedup | 接入事务内按 `rule_id + partition_key + 指纹后缀` 算 `fingerprint`，在 `alert_dedup_state` 查窗口内已有告警并合并，窗口 `ALERT_DEDUP_WINDOW_MINUTES` 默认 5 | `server/internal/ingest/processor.go:451`、:531、`server/main.go:254` |
| 抑制 | suppress | 检测前闸门：按规则/资产/条件/进程血缘判定命中是否被已生效抑制覆盖；批准、停用、撤销均留审计 | `server/internal/suppress/store.go:30`、:157，[suppress.md](../03-detection/suppress.md) |
| 良性链 | benign chain | `rules/benign-chains/*.yml` 定义的内置已知良性模式，加载成抑制条目，由 `suppress` 统一生效 | `server/internal/suppress/builtin.go:59`、:156 |
| 误报统计 | fpstats | 统计同规则同主机被独立人工反复判误报，达到阈值自动生成抑制草案；阈值 `FP_SUPPRESS_MIN_COUNT` 默认 5 | `server/internal/fpstats/fpstats.go:6`、:114、`server/main.go:652` |
| 已知自动化 | automation | 按 SSH 登录身份（公钥指纹、来源、用户）或容器健康检查认出的运维自动化；对应告警照常入库但不进关联与研判，高危例外照常 | `server/internal/automation/automation.go:65`、:154、:225，[behavior.md](../03-detection/behavior.md) |
| 平台指令 | platform_command | agent 给指令拉起的进程树打上的标记 `raw.platform_command.uid`；server 核对指令确发给该资产且事件发生在执行期（后代允许 `Linger` 1 小时）后才挂到指令上 | `server/internal/cmdorigin/cmdorigin.go:26`、:36、:62 |
| 平台指令归属 | cmdorigin | 核对 `platform_command` 标记的包；核对不上当没有标记照常告警，对上的告警记 `alerts.command_id`，不进关联与研判 | `server/internal/cmdorigin/cmdorigin.go:36`、`server/ent/schema/alert.go:28` |
| 行为基线 | UEBA | 只做"新进程首次出现"：基线为（资产，可执行文件路径），学习期 `UEBA_LEARNING_DAYS` 默认 7 天 | `server/internal/ueba/engine.go:55`、`server/main.go:610` |
| 外联心跳 | beacon | 同一进程近似固定间隔反复连同一公网目的地；默认启用（`BEACON_ENABLED=1`），晚到事件回看 30 秒 | `server/internal/beacon/engine.go:100`、`server/main.go:618` |
| 主机失联 | liveness | agent 心跳超过静默阈值后记录失联、恢复后记录恢复，同一次失联只通知一次 | `server/internal/liveness/liveness.go:25`、:34|
| AV 扫描结论 | av event | 集中扫描节点（ClamAV/YARA）经集成 API 上报的 2004 结论；clean 只落事件，非 clean 出 `av:<engine>:<signature>` 告警 | `server/internal/av/eve.go:48`、`server/internal/ingest/av.go:91`，[av.md](../03-detection/av.md) |
| TLSH 模糊哈希 | fuzzy | 70 位十六进制局部敏感哈希；与 `kind=fuzzy` IOC 距离 ≤ `FUZZY_MATCH_THRESHOLD`（默认 30）命中 `intel:fuzzy:<tlsh>`，只告警不进自主响应快路径；也用于哈希/模糊白名单 | `server/internal/intel/store.go:183`、:278|
| 确认写入 IOC | confirmed IOC | incident 由人工或外部工单按 `closed` 结案，或 AI 研判恶意（默认关）时把告警事件顶层 `file` 的 SHA-256 与 TLSH（1001 Create/Update 或 AV 判恶意、排除系统路径与共用用户配置）写入 `intels`（`source=confirmed`，默认 TTL 90 天）；改判 `false_positive` 撤销；命中只提出处置 | `server/internal/intel/confirm.go:48`、:147|
| 本机文件扫描 | `scan_file` | 响应指令，agent 在目标主机算文件 SHA-256/TLSH 并可选调本机 clamdscan/yara，JSON 回执；只读、不自动写 IOC | `agent/src/respond/scan.rs:90`、`server/internal/response/target.go:33`，[av.md](../03-detection/av.md) |
| AV 扫描节点 | `avscanner` | 独立 Go 服务（默认 `:8095`），同步平台 AV 规则与上游 YARA，`POST /scan` 扫描并上报平台；部署在 `deploy/av/` | `server/cmd/avscanner/main.go:133`、`deploy/av/README.md:18`，[av.md](../03-detection/av.md) |

### 1.2 研判、结案与闭环

| 术语 | 英文 / 代码标识 | 一句话定义 | 源码与详情 |
|---|---|---|---|
| 研判 | triage | 对 incident 做两阶段 AI 定性：快研判落盘并通知，高危/恶意可选异步深度增强；产出 `incidents.ai_verdict` 并推进状态到 `triaged` | `server/internal/triage/engine.go:150`、:385，[triage.md](../03-detection/triage.md) |
| 研判结论 | Verdict | `ai_verdict` JSON 中的 `verdict` 字段，取值仅 `malicious` / `suspicious` / `benign`，另含 `confidence`（0–100）、`summary` 等；校验失败按无效处理 | `server/internal/triage/engine.go:713`、:759 |
| 结论修订 | VerdictRevision | 每次研判/重研判/增强/追问修订追加一条递增 `revision_no` 的不可变快照，生成与上一版的变更摘要 | `server/internal/triage/revisions.go:38`、`server/ent/schema/verdictrevision.go:20` |
| 证据完整度门控 | evidence gate | 研判出厂前用原生 Solaris `CompletionGate` 零污染核验依据，失败按 Fail-Closed 降级为 `suspicious`；开关 `TRIAGE_COMPLETION_GATE` 默认 `true` | `server/internal/triage/settle_gate.go:53`、`server/main.go:956` |
| 对抗复核 | adversarial check | 高影响结论在全新干净上下文中由独立复核员复核，不确认即降级为 `suspicious`；开关 `TRIAGE_ADVERSARIAL_CHECK` 默认 `true` | `server/internal/triage/adversarial.go:56`、:115、`server/main.go:958` |
| 人工锁定 / 人工接管 | ManualLock / manual takeover | 人工接管或锁定的事件禁止 AI 自动结案与自动修订，Copilot 追问也只读；新证据可重开 | `server/internal/closurereview/review.go:1059`，[closure.md](../03-detection/closure.md) |
| 复核口径 | review | "需要人看"的统一谓词：未结案 `open` / `triaged`、良性、可疑、高危（严重度 ≥4）、缺主机事实兜底、待重研判（`evidence_at > triaged_at`） | `server/internal/review/review.go:19`、:28、:31、:59、`server/internal/review/retriage.go:28` |
| 自动结案 / 结案 | closure | 将 incident 置终态 `closed`（属实已处置）/ `authorized`（授权活动）/ `false_positive`（误报或良性），记录 `resolved_by`、`resolution_source` 与说明 | `server/ent/schema/incident.go:15`、:35、[closure.md](../03-detection/closure.md) |
| 结案独立复核 | closurereview | 独立审计良性建议与已遏制威胁结案；缺证或审计失败保留事件，结不掉带原因转人工 | `server/internal/closurereview/review.go:225`、:1056，[closure.md](../03-detection/closure.md) |
| 认证未得手核验 | attemptoutcome | 对认证失败族告警确定性核验"真实攻击、但未得手"，满足门禁可自动结案，新证据可重开 | `server/internal/attemptoutcome/verify.go:321`、`server/internal/attemptoutcome/closer.go:67`，[closure.md](../03-detection/closure.md) |
| 抑制回溯结案 | suppressclose | 生效抑制覆盖全部告警且研判为良性的未结案事件按抑制口径结案，来源 `suppression` | `server/internal/suppressclose/close.go:35`、:49 |
| 资产退役结案 | assetretire | 主机退役后自动结案告警均落在已下线主机的未结事件，来源 `asset_retired` | `server/internal/assetretire/retire.go:47` |
| 系统结案标识 | `review.ClosedBy` | 系统自动结案的 `resolved_by` 固定为 `system`，与真实人工账号区分 | `server/internal/review/review.go:22` |

### 1.3 响应与处置

| 术语 | 英文 / 代码标识 | 一句话定义 | 源码与详情 |
|---|---|---|---|
| 自主响应 | containment | 快路径对确定性高危信号、慢路径按研判 `response_tier`（`observe` / `contain` / `isolate`）分级下发真实处置；默认 TTL 24 小时、每小时上限 10 次 | `server/internal/containment/containment.go:47`、:116、`server/main.go:1015`，[autonomous-response.md](../05-response/autonomous-response.md) |
| 响应指令 | response command | 下发到 agent 的签名指令：`kill_process`、`isolate_host`、`isolate_container`、`block_network`、`quarantine_file`、`block_execution`、`disable_account`、`exec` 等；`RESPONSE_ENABLED` 默认关闭，指令一律真执行 | `server/internal/response/hub.go:364`、`server/main.go:222`，[autonomous-response.md](../05-response/autonomous-response.md) |
| 指令签名 | command signing | 用 `COMMAND_SIGNING_KEY_FILE` 的 Ed25519 私钥把指令 ID、目标、时间与动作参数签入信封；agent TOFU 钉住公钥验签，开启响应必须配置 | `server/internal/response/sign.go:55`、`server/main.go:1738`、:223 |
| 响应 Hub | response.Hub | 维护在线 agent 指令缓冲并签发/投递指令、回收回执；缓冲满则拒绝新指令 | `server/internal/response/hub.go:43`、:168 |
| 处置租约 | TTL / lease | 自动处置带到期时间，默认 24 小时；到期自动解除，AI 续期最长 7 天，人工可提前解除 | `server/main.go:1015`、`server/internal/containment/review.go:19` |
| 处置状态机 | containment state | `proposed` → `pending` → `active` / `executed` / `failed` / `declined` / `lifted` / `expired` 等 | `server/ent/containment/containment.go:141` |
| 熔断 | fuse | 一小时内已生效与待确认处置达到 `CONTAINMENT_MAX_PER_HOUR`（默认 10）即熔断，新决定只记录不执行 | `server/internal/containment/status.go:64`、`server/main.go:1016` |
| 边界网关 | edge host | `CONTAINMENT_EDGE_HOSTS` 指定的公网入口主机；封锁公网地址时在网关上一并执行 `block_network` | `server/internal/containment/edge.go:14`、`server/main.go:1035` |
| 处置等级 | response tier | 资产响应等级 `lab` / `production` / `core`（人工指定 > 区域 > 资产 > 默认 `production`），决定能否自动隔离主机 | `server/internal/containment/tier.go:16`、:32 |
| 隔离放行清单 | ISOLATION_ALLOW | agent 执行主机隔离时必须命中的放行清单；未配置时 agent 拒绝隔离 | `server/main.go:1665`、:225 |
| 响应效果复核 | verification | 人工/AI/系统对指令是否产生预期效果进行核验，记录 `command_verifications` | `server/internal/response/verification.go:17`，[verification.md](../05-response/verification.md) |

### 1.4 AI 运行时、闸门与自治

| 术语 | 英文 / 代码标识 | 一句话定义 | 源码与详情 |
|---|---|---|---|
| AI 运行时 | airuntime | 基于 Solaris Agent Go SDK 的进程内统一运行时：会话、轮次、SSE 遥测、脱敏、模型容灾与用量 | `server/internal/airuntime/runtime.go:195`，[runtime.md](../04-ai/runtime.md) |
| Copilot / Orchestrator | Orchestrator Copilot | 控制台主入口的交互式助手，由 `xdr-copilot-orchestrator` / `xdr-chat-assistant` 配置运行，可调度研判/深度增强会话并执行工具 | `server/internal/agentchat/solaris.go:32`、`server/internal/airuntime/telemetry.go:723`，[copilot.md](../04-ai/copilot.md) |
| 会话 | session | 一次持久化 AI 对话（`agent_sessions` 及消息、产物、绑定）；跨节点由 `SessionNodeRouter` 路由 | `server/internal/airuntime/session_router.go:49`、`server/ent/schema/agentsession.go:19`，[copilot.md](../04-ai/copilot.md) |
| L1' / L2 / L3 技能 | policy / skill | L1' 是组织与组级防御策略（`ai_policies`）；L2 是领域排查 Skill、L3 为更深层 Skill（`ai_skills`），经 NATS 热同步到各节点 | `server/internal/aiskills/manager.go:28`、`server/internal/aiskills/defaults.go:4`、:32，[runtime.md](../04-ai/runtime.md) |
| 权威事实 | fact | 管理员录入或平台记录的归属/授权/角色等事实（`facts` 表，`kind` 为 `key` / `channel` / `asset_role` / `decision` / `change`），模型只能引用 | `server/internal/facts/facts.go:32`、`server/ent/schema/fact.go:21`，[autonomy-controller.md](../04-ai/autonomy-controller.md) |
| 运维意图 | intent | 解释同一登录身份在登记主机与时间窗内行为的授权说明，不放行高危类别 | `server/ent/schema/intent.go:15`、`server/internal/facts/facts.go:35` |
| 常设规矩 | standing rule | 绑定待办与资产的自动化规矩，三档执行 `auto` / `propose` / `human`，连续出错自动降级为 `propose` | `server/internal/standingrules/catalog.go:36`、:60、:199、`server/internal/standingrules/runner.go:85` |
| 提问协议 | questions | 子 Agent 与结案审计遇到归属/授权/策略问题先确定性查事实，答不了合并成待答问题交管理员，答案写回事实或规矩 | `server/internal/questions/questions.go:1`、`server/ent/schema/question.go:44`，[autonomy-controller.md](../04-ai/autonomy-controller.md) |
| 运维待办 | finding | AI 登记与复查的运维问题（`findings` 表），人工可标记 `resolved` / `ignored`（须写原因），忽略后 AI 不再登记 | `server/internal/findings/findings.go:18`、`server/ent/schema/finding.go:29`，[copilot.md](../04-ai/copilot.md) |
| 命令闸门 | commandgate | 人工与 AI `exec` 的统一判权：组权限、命令名单、硬拒绝、只读判定、冷却、审批与审计 | `server/internal/commandgate/gate.go:30`，[command-gate.md](../04-ai/command-gate.md) |
| 硬拒绝清单 | hardDeny | 平台自身或毁掉证据的操作（停 agent、关机、清日志、清防火墙、删系统目录/数据/备份/卷等）；仅 AI 发起时命中即拒绝，不送评审 | `server/internal/commandgate/review.go:26`、:139、`server/internal/commandgate/gate.go:191` |
| AI 审计员 | suppressreview / commandreview | 用会话自己的模型当场评审 AI 发起、命中名单的命令，或评审抑制草案；出错按拒绝 | `server/internal/commandreview/review.go:73`、`server/internal/suppressreview/review.go:43`、:158，[suppress.md](../03-detection/suppress.md) |
| 修复委托 | repairpolicy / repaircmd | 管理员对精确资产/目录的有限修复授权（有效期、冷却、一次性预留）；`repaircmd` 定义封闭命令语法，不授予执行权限 | `server/internal/repairpolicy/policy.go:1`、`server/internal/repairpolicy/standing.go:137`、`server/internal/repaircmd/reclaim.go:1` |
| 长期记忆 | memory | 组内长期记忆（`memories` 表），每组建模上限 200 条、每条 500 字符、30 天复查；人工优先、AI 只能删自己写的 | `server/internal/memories/memories.go:20`、:23、:26，[copilot.md](../04-ai/copilot.md) |
| 离线沙箱 | sandboxd | 独立守护进程 `POST /exec`（默认 `:8090`），启动 `--network=none` 一次性只读容器执行离线数据处理；`SANDBOX_URL` 配置后启用 | `server/cmd/sandboxd/main.go:44`、:306、`server/internal/sandboxexec/client.go:85`、`server/main.go:1344`，[copilot.md](../04-ai/copilot.md) |

### 1.5 平台、资产与欺骗

| 术语 | 英文 / 代码标识 | 一句话定义 | 源码与详情 |
|---|---|---|---|
| 单活任务 | cluster.RunLeader | 基于 PostgreSQL advisory lock（`pg_try_advisory_lock`）的集群任务租约，每节点每任务占一条连接；`server/main.go` 共 35 处调用 | `server/internal/cluster/leader.go:38`、:46、`server/main.go:473`，[runtime.md](runtime.md) |
| 事件信封 | Envelope | 队列中的唯一事件契约，含 `id`、`partition_key`、`class_uid`、`source`、`asset_id`、`raw` 等；接入节点只归一化与归属，检测节点消费 | `server/internal/ingest/envelope.go:21`、:72，[runtime.md](runtime.md) |
| 分片键 | partition_key | 按资产/来源归桶的稳定字符串，决定 JetStream 分片（默认 `QUEUE_SHARDS=32`；连接器事件走独立通道，不按它分片）与告警去重指纹前缀 | `server/internal/ingest/envelope.go:25`、`server/internal/eventbus/bus.go:516-521`、`server/main.go:1159` |
| 队列 | eventbus / JetStream | 未配 `NATS_URL` 走进程内 `Direct`；配了走 JetStream 流 `OPENXDR_EVENTS`，按 `partition_key` 分片、durable 消费者 `ingest-NN`；连接器事件独占 `ingest-connector` | `server/internal/eventbus/bus.go:83`、:115、:188，[cluster.md](../07-platform/cluster.md) |
| 事件分区 | partition | `events` 按 `ts` 日分区，`eventpart` 负责建表、预建、退役与在线迁移 | `server/internal/eventpart/schema.go:59`、`server/internal/eventpart/maintain.go:39`，[partitioning.md](../07-platform/partitioning.md) |
| 冷归档 | eventarchive | 将过期事件编码为自校验冷块（Magic `OXDRARC1`、FormatV1）并支持读取、切换与恢复；读/重传判重各有开关 | `server/internal/eventarchive/chunk.go:29`、:31，[archive.md](../07-platform/archive.md) |
| trgm 检索 | eventsearch | 关键词检索统一口径：`pg_trgm` 索引 `events_search_trgm` 只索引标量值并排除 UUID/长十六进制串，控制台与研判工具共用 | `server/internal/eventsearch/eventsearch.go:45`，[partitioning.md](../07-platform/partitioning.md) |
| 集成 Token | integration token | 外部系统独立身份的有界令牌（`integration_tokens` 只存摘要），绑定 scopes 与有效期，Bearer 鉴权 | `server/internal/integration/service.go:49`、:188、`server/ent/schema/integration.go:44`，[integrations.md](../07-platform/integrations.md) |
| 订阅游标 | subscription cursor | 外部事件订阅分页游标，HMAC 签名并绑定授权，默认 1 小时有效；订阅保存启用区间与目标 | `server/internal/integration/read.go:26`、:32、:105、`server/ent/schema/integrationsubscription.go:11`，[integrations.md](../07-platform/integrations.md) |
| 资产图谱 | asset map | 物化设备清单、聚合依赖边、判定区域与暴露、AI 标注，输出攻击面视图 | `server/internal/assetmap/engine.go:57`，[asset-map.md](../06-assets/asset-map.md) |
| 攻击面 | attack surface | 资产图谱中对外暴露的服务、端口、公网属性与依赖关系汇总 | `server/internal/assetmap/zone.go:27`、:32，[asset-map.md](../06-assets/asset-map.md) |
| 身份图 | identity graph | 从登录遥测、本地账号、目录同步提取可追溯身份标识并建图，不按显示名猜等价关系 | `server/internal/identity/graph.go:21`、:43，[identity.md](../06-assets/identity.md) |
| 诱饵 / 载体 | decoy | 登记并运行的 SSH、HTTP/HTML、文件、模拟 Shell 等诱饵；观察按类型分级并进入复核 | `server/internal/decoy/catalog.go:20`、:24，[multi-carrier-decoys.md](../08-deception/multi-carrier-decoys.md) |
| 独立欺骗引擎 | DYGK | 独立发布、按版本准入的诱饵引擎；平台通过 Unix 控制通道（`DYGK_CONTROL_SOCKET`）或 HTTPS 调度，compose profile `dygk` | `server/main.go:464`、`./docker-compose.yml:182`，[engine.md](../08-deception/engine.md) |
| 软件漏洞 | vuln / OSV | 按 5020 软件清单与 OSV 数据匹配、比较版本并标注暴露服务 | `server/internal/vuln/sync.go:69`、`server/main.go:1519`，[vulns.md](../06-assets/vulns.md) |
| 变更记录 | changerecords | 从外部代码/配置仓库增量拉取变更并确定性关联纳管资产 | `server/internal/changerecords/sync.go:66`，[changes.md](../06-assets/changes.md) |
| 审计链 | auditchain | 对 `audit_logs` 逐条编号封存（`seq`、`seal`）防篡改 | `server/ent/schema/auditlog.go:18`，[security.md](../07-platform/security.md) |
| 匿名使用遥测 | telemetry | 可选、默认关的脱敏使用数据上传：按层勾选、整装级 + admin 同意、可撤销并忘记；HMAC 假名化 + 文本清洗 + 自检 | `server/internal/telemetry/upload/service.go:54`、`server/internal/telemetry/payload/scrub.go:11`，[telemetry.md](../07-platform/telemetry.md) |

## 2. 缩写表

| 缩写 | 全称 | 在本项目中的含义 |
|---|---|---|
| XDR | Extended Detection and Response | 扩展检测与响应；OpenXDR 的核心定位 |
| EDR | Endpoint Detection and Response | 端点检测与响应；由 `agent/` 采集与 `response/` 处置承载 |
| SIEM | Security Information and Event Management | 安全信息与事件管理；syslog/日志检索与关联研判 |
| OCSF | Open Cybersecurity Schema Framework | 事件 schema 风格；`class_uid` 与事件字段遵循其语义 |
| UEBA | User and Entity Behavior Analytics | 用户与实体行为分析；当前实现为"新进程首次出现"基线 |
| ATT&CK | MITRE ATT&CK | 攻击战术/技术知识库；Sigma 规则 `tags` 映射为战术/技术 |
| OSV | Open Source Vulnerabilities | 开源软件漏洞数据源，用于软件清单匹配 |
| mTLS | mutual TLS | 双向 TLS；agent/sensor 与 server 的生产接入认证 |
| TOFU | Trust On First Use | 首次使用信任；agent 钉住指令签名公钥 |
| NATS JetStream | — | 持久事件队列与跨节点路由（`OPENXDR_EVENTS`） |
| RBAC | Role-Based Access Control | 三档角色 `admin` / `analyst` / `viewer`；REST 走 cookie 会话 |
| SSE | Server-Sent Events | 实时遥测流，用于 AI 会话追踪与前端展示 |
| CGNAT | Carrier-Grade NAT | `100.64.0.0/10`；资产图谱判定"公网"时排除该段 |
| DYGK | 独立欺骗引擎代号 | 见 [engine.md](../08-deception/engine.md) |
| TTL | Time To Live | 处置租约/缓存/抑制等的有效期 |

## 3. 事件 class_uid 速查

| class_uid | 类别 | 来源 | 产生位置 |
|---|---|---|---|
| 1001 | 文件活动 | agent | `agent/src/collector/fswatch.rs:40`、`agent/src/collector/persistwatch.rs:25` |
| 1005 | 模块活动（内核模块） | agent（Linux） | `agent/src/collector/kmodwatch.rs:23` |
| 1007 | 进程活动 | agent | `agent/src/collector/mod.rs:1020`、`agent/src/collector/periodic.rs:220` |
| 2004 | 检测告警（Suricata EVE / AV 扫描结论） | suricata / av | `server/internal/ingest/suricata.go:30`、`server/internal/ingest/av.go:18` |
| 3002 | 认证 | agent | `agent/src/collector/authwatch.rs:26` |
| 4001 | 网络活动 | agent / sensor / ntopng / nprobe | `agent/src/collector/netwatch.rs:17`、`server/internal/ingest/flow.go:22` |
| 4003 | DNS 活动 | agent / sensor | `agent/src/collector/dnswatch.rs:23` |
| 5001 | 设备清单 | agent | `agent/src/collector/inventory.rs:27`、`server/internal/assetmap/inventory.go:16` |
| 5020 | 软件清单 | agent | `agent/src/collector/software.rs:21`、`server/internal/assetmap/inventory.go:19` |
| 201002 | 注册表值活动 | agent（Windows） | `agent/src/collector/persistwatch.rs:24` |
| 100001 | 应用日志（syslog） | syslog | `server/internal/syslog/server.go:27` |

字段与 raw JSON schema 见 [事件模型参考](events.md)；`5001` 详见 [5001 设备清单](events.md#5001-设备清单)。

## 4. 默认端口 / 监听速查

| 服务 | 默认端口 / 地址 | 源码位置 | 说明 |
|---|---|---|---|
| HTTP REST | `:8080`（`HTTP_ADDR`） | `server/main.go:273`、`./docker-compose.yml:155` | 控制台/API；HA 节点模板可覆盖 |
| gRPC | `:8081`（`GRPC_ADDR`） | `server/main.go:1277`、`./docker-compose.yml:156` | agent / sensor 接入与指令信道 |
| syslog | `SYSLOG_ADDR`；compose 容器 `:5514` 映射宿主机 `514`（`SYSLOG_PORT`） | `server/main.go:1267`、`./docker-compose.syslog.yml:7` | 可选接入，RFC3164 / RFC5424 |
| web | nginx `:80`，compose `5173:80` | `web/nginx.conf:10`、`./docker-compose.yml:202` | 管理控制台 |
| NATS | 容器内 `4222`，监控 `127.0.0.1:8222` | `./docker-compose.yml:48`、:17 | JetStream 持久队列 |
| PostgreSQL | 容器内 `5432` | `./docker-compose.yml:47` | 全部持久状态 |
| DYGK | 默认 `127.0.0.1:18080-18179`（`DYGK_PORT_RANGE`） | `./docker-compose.yml:182` | profile `dygk`，控制通道 `DYGK_CONTROL_SOCKET` |
| 离线沙箱 sandboxd | `:8090`（`SANDBOXD_ADDR`） | `server/cmd/sandboxd/main.go:44` | 独立主机，`POST /exec` |
| SSH 诱饵 | 默认 `127.0.0.1:2222` | 见 [SSH 诱饵](../08-deception/ssh-decoy.md) | 独立进程 `cmd/sshdecoy` |
| 离线浏览器/报告 | 无监听 | `server/main.go:1399` | 依赖 `CHROMIUM_PATH` |

## 5. 关键数据表速查

| 表 | 类型 | 用途 | 源码 |
|---|---|---|---|
| `events` | 原生分区表 | 归一化事件，按 `ts` 日分区，主键 `(id, ts)`，事件幂等 | `server/ent/schema/event.go:19`、`server/internal/eventpart/schema.go:59` |
| `alerts` | Ent | 规则/情报/合成检测告警；去重累加 `count`，记 `command_id` / `automation_id` / `healthcheck` | `server/ent/schema/alert.go:16` |
| `incidents` | Ent | 安全事件：状态、事件图、`ai_verdict`、结案字段、证据/重研判时间 | `server/ent/schema/incident.go:22` |
| `alert_dedup_state` | 原生 SQL | 去重指纹 → 告警 ID 与首末时间，窗口内合并告警 | `server/internal/ingest/processor.go:56` |
| `triage_runs` | Ent | 每次研判执行的耗时、模型、工具调用、token 与状态 | `server/ent/schema/triagerun.go:14` |
| `verdict_revisions` | Ent | 结论修订链：`revision_no`、来源、结论 JSON、变更摘要 | `server/ent/schema/verdictrevision.go:20` |
| `audit_logs` | Ent | 操作审计：谁、何时、何地、做了什么；含防篡改 `seq` / `seal` | `server/ent/schema/auditlog.go:18` |
| `settings` | Ent | 控制台可改配置与运行标记的统一 JSON 键值表 | `server/ent/schema/setting.go:16` |
| `assets` | Ent | 主机/容器资产、分组、响应等级、健康与清单摘要 | `server/ent/schema/asset.go:20` |
| `findings` | Ent | 运维待办（`open` / `resolved` / `ignored`） | `server/ent/schema/finding.go:17` |
| `suppressions` | Ent | 抑制条目（`active` / `disabled` / `proposed` / `rejected`） | `server/ent/schema/suppression.go:21` |
| `facts` / `intents` | Ent | 权威事实与运维意图 | `server/ent/schema/fact.go:21`、`server/ent/schema/intent.go:15` |
| `questions` / `standing_rules` / `memories` | Ent | 待答问题、常设规矩、组内长期记忆 | `server/ent/schema/question.go:44`、`server/ent/schema/standingrule.go:19`、`server/ent/schema/memory.go:19` |
| `containments` / `commands` | Ent | 自主处置记录与下发指令（`pending` / `sent` / `succeeded` / `failed` 等） | `server/ent/schema/containment.go:16`、`server/ent/schema/command.go:24` |
| `integrations` / `integration_tokens` | Ent | 外部集成与令牌（只存摘要） | `server/ent/schema/integration.go:14`、:38 |
| `telemetry_uploads` | 原生 SQL | 匿名遥测上传记录：批次、窗口、层、字节、状态与错误（`server/internal/telemetry/upload/schema.go:16`） | `server/internal/telemetry/upload/schema.go:15-29`，[telemetry.md](../07-platform/telemetry.md) |

逐表字段、索引、关系与原生表清单见 [数据模型与存储](data-model.md)。

## 6. 阅读路径指引

| 想了解 | 先读 | 再读 |
|---|---|---|
| 系统全貌与模块地图 | [系统架构总览](architecture.md) | [服务端运行时](runtime.md)、[检测与降噪主链路](../03-detection/pipeline.md) |
| 事件格式、class_uid、gRPC 契约 | [事件模型参考](events.md) | [Sigma 规则引擎](../03-detection/sigma.md)、[检测证据与验证边界](../03-detection/evidence.md) |
| 表结构、索引、保留与迁移 | [数据模型与存储](data-model.md) | [按天分区](../07-platform/partitioning.md)、[冷归档](../07-platform/archive.md) |
| 一条告警如何被降噪 | [检测与降噪主链路](../03-detection/pipeline.md) | [误报抑制与良性链](../03-detection/suppress.md)、[行为基线检测](../03-detection/behavior.md) |
| 告警如何聚成安全事件 | [关联引擎与跨主机攻击](../03-detection/correlation.md) | [AI 事件研判](../03-detection/triage.md) |
| AI 如何研判、修订与门控 | [AI 事件研判](../03-detection/triage.md) | [AI 运行时](../04-ai/runtime.md)、[复核口径与自动结案](../03-detection/closure.md) |
| Copilot、工具、沙箱与命令审批 | [Orchestrator Copilot 与会话](../04-ai/copilot.md) | [命令执行闸门与审批](../04-ai/command-gate.md)、[自治总控](../04-ai/autonomy-controller.md) |
| 自动处置、租约与熔断 | [自主响应与响应处置](../05-response/autonomous-response.md) | [已遏制威胁结案](../05-response/contained-closure.md)、[响应效果复核](../05-response/verification.md) |
| 资产、身份、漏洞与变更 | [资产图谱与攻击面](../06-assets/asset-map.md) | [身份来源与关联](../06-assets/identity.md)、[软件漏洞](../06-assets/vulns.md)、[外部变更](../06-assets/changes.md) |
| REST API、外部集成与集群 | [REST API 参考](../07-platform/api.md) | [外部系统集成](../07-platform/integrations.md)、[队列、集群与可观测性](../07-platform/cluster.md) |
| 认证、审计与平台自保 | [认证、RBAC、审计与平台自保](../07-platform/security.md) | [管理控制台](../07-platform/console.md) |
| 诱饵与 DYGK | [SSH 诱饵](../08-deception/ssh-decoy.md) | [多载体诱饵](../08-deception/multi-carrier-decoys.md)、[三层诱饵防御](../08-deception/decoy-defense.md)、[独立欺骗引擎](../08-deception/engine.md) |
| 安装、部署与日常运维 | [安装](../install.md) | [部署与使用手册](../deployment.md) |
| 工具、规则验证与发版 | [规则、验证、工具与发版](../07-platform/tooling.md) | [CHANGELOG](../../CHANGELOG.md) |

## 7. 相关文档

- [系统架构总览](architecture.md) · [事件模型参考](events.md) · [数据模型与存储](data-model.md) · [服务端运行时](runtime.md)
- [检测与降噪主链路](../03-detection/pipeline.md) · [AI 事件研判](../03-detection/triage.md) · [AI 运行时](../04-ai/runtime.md) · [自主响应与响应处置](../05-response/autonomous-response.md)
- [安装](../install.md) · [部署与使用手册](../deployment.md) · [文档总索引](../README.md)

## 源码地图

| 路径 | 职责 |
|---|---|
| `server/main.go` | 启动装配、端口与任务配置、单活任务注册（`leaderLeases = 35`） |
| `server/internal/ingest/` | 事件信封、幂等写入、规则/情报/抑制/去重主链与 `alert_dedup_state` |
| `server/internal/eventbus/` | `Direct` 与 JetStream 分片事件队列 |
| `server/internal/cluster/` | PostgreSQL advisory lock 单活租约 |
| `server/internal/sigma/` | Sigma 规则加载与求值 |
| `server/internal/correlate/` | 告警关联与 incident 事件图 |
| `server/internal/triage/` | 两阶段 AI 研判、门控、对抗复核与修订链 |
| `server/internal/review/`、`closurereview/`、`attemptoutcome/`、`suppressclose/` | 统一复核口径与自动结案路径 |
| `server/internal/containment/`、`response/` | 自主响应、指令签名、处置租约与熔断 |
| `server/internal/commandgate/`、`commandreview/`、`suppressreview/` | 命令闸门、硬拒绝清单与 AI 审计员 |
| `server/internal/airuntime/`、`aiskills/`、`agentchat/` | AI 运行时、L1'/L2/L3 技能、Copilot 会话与工具 |
| `server/internal/facts/`、`standingrules/`、`questions/`、`findings/`、`repairpolicy/` | 权威事实、常设规矩、提问协议、运维待办与修复委托 |
| `server/internal/eventpart/`、`eventsearch/`、`eventarchive/` | 事件分区、trgm 检索与冷归档 |
| `server/internal/integration/` | 外部系统集成、令牌与订阅游标 |
| `server/internal/assetmap/`、`identity/`、`vuln/`、`changerecords/` | 资产图谱、身份图、软件漏洞与变更记录 |
| `server/internal/decoy/`、`server/deception/`、`integrations/dygk/` | 诱饵登记与独立欺骗引擎（DYGK） |
| `server/ent/schema/` | Ent 实体定义（`events` 与原生表由各包 DDL 维护） |
| `agent/src/collector/`、`sensor/`、`web/`、`deploy/` | 采集端、流量探针、控制台与编排配置 |
