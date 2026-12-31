# 服务端运行时与启动装配

`server/main.go` 是 OpenXDR 服务端唯一的进程入口：它按固定阶段装配数据库、AI 运行时、检测/研判/响应/通知各引擎、事件总线、HTTP/gRPC/syslog 监听与全部单活后台任务，然后在信号或监听错误时排空退出。本文面向要改 server 启动、后台任务或接入层的人，按 `server/main.go:137` 的 `main()` 顺序说明装配、单活租约、路由、队列与可观测性。事件处理语义见 [检测与降噪主链路](../03-detection/pipeline.md)，队列与集群细节见 [队列、集群与可观测性](../07-platform/cluster.md)，数据模型见 [数据模型与存储](data-model.md)。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[系统架构总览](architecture.md)、[事件模型参考](events.md)、[队列、集群与可观测性](../07-platform/cluster.md)、[认证、RBAC、审计与平台自保](../07-platform/security.md)、[AI 运行时](../04-ai/runtime.md)、[部署与使用手册](../deployment.md)。

## 1. 总览

运行时由四类组件组成：

- **启动装配**：`server/main.go`（1771 行）顺序调用各 `start*` 函数与 `register*Routes`，并通过 `cluster.RunLeader` 挂起 37 个单活循环（`leaderLeases = 37`，`server/main.go:478`）。
- **进程内常驻服务**：HTTP（默认 `:8080`，`server/main.go:274`）、gRPC（默认 `:8081`，`server/main.go:1302`）、syslog（`SYSLOG_ADDR`，`server/main.go:1292`）、NATS 事件队列（`NATS_URL`）、可选 Unix socket 欺骗引擎控制通道（`DYGK_CONTROL_SOCKET`，`server/main.go:469`）。
- **单活后台任务**：用 PostgreSQL advisory lock 绑定独占连接，集群中同名任务只在一个节点运行（`server/internal/cluster/leader.go:38`）。
- **基础设施小包**：`eventbus`、`cluster`、`telemetry`、`natsretry`、`worklimit`、`clockskew`、`redact`、`realip`、`incidentstate`、`incidentwork`、`graphqueue`、`flowinput`、`authevents`、`authfields`、`testdb`。

当前 `server/internal/` 共 91 个包；架构与全部包职责见 [系统架构总览](architecture.md)。

## 2. 启动顺序（`server/main.go`）

`main()`（`server/main.go:137`）按以下阶段串行执行，任一关键配置/迁移失败直接 `slog.Error` + `os.Exit(1)`：

| 阶段 | 代码位置 | 做什么 | 失败策略 |
|---|---|---|---|
| 日志与时区 | `server/main.go:138`、`server/main.go:140` | `configureLogging()` 按 `LOG_LEVEL` / `LOG_FORMAT` 设 `slog`；`DISPLAY_TZ`（默认 `Asia/Shanghai`）写入 `triage.DisplayLocation` | 无效时区退出 |
| 信号上下文 | `server/main.go:146` | `signal.NotifyContext(SIGINT, SIGTERM)` | — |
| DB 与 schema | `server/main.go:149`、`server/main.go:150`、`server/main.go:499` | `openStore` 连库、设连接池、在 `schema` 锁内执行 `migrateSchema`（`server/main.go:507`） | 连库/迁移失败退出 |
| 目录同步 | `server/main.go:153`、`server/main.go:553` | 登记 `IDENTITY_SOURCES_JSON`，挂 `identity-directories` / `identity-maintenance` / `identity-graph` | 配置或登记失败退出 |
| 抑制/凭据/AI 配置 | `server/main.go:155`–`server/main.go:158` | `suppress.New`（30s 重载）、`loadCredentialVault`、`newAIConf` | `HOST_CREDENTIAL_KEY` 无效退出 |
| AI 运行时与 skills | `server/main.go:159`–`server/main.go:177` | `startAIRuntime`（Solaris 运行时、用量队列）；`aiskills.New` | 运行时失败退出；skills 失败只告警 |
| 情报 | `server/main.go:178`、`server/main.go:577` | 情报内存索引 + `intel-feeds` 单活；确认写 IOC 策略（`INTEL_CONFIRM_TTL_DAYS` / `INTEL_CONFIRM_AI_ENABLED`）与模糊哈希阈值（`FUZZY_MATCH_THRESHOLD`）由运行参数注入（`server/main.go:181-183`） | 运行期告警 |
| 规则与内置良性链 | `server/main.go:185`–`server/main.go:210` | `RULES_PATH`（默认 `../rules`）加载规则与时序规则；叠加自定义规则；`builtin-suppressions` 锁内 `suppress.SyncBuiltins`；各节点 `suppressions.Run` | 规则/同步失败退出 |
| 抑制审计员与结案复核 | `server/main.go:211`–`server/main.go:214` | `startSuppressionReview`、`closurereview.NewWithRuntime` | 运行期降级 |
| analytics 任务 | `server/main.go:216`、`server/main.go:594` | 关联/UEBA/beacon/janitor/分区/误报统计/回溯结案/退役结案/未得手核验 | 运行期告警 |
| 资产图谱与 IP 补全 | `server/main.go:220`、`server/main.go:923` | `startAssetMap`，并 `defer ipDB.Close()` | 离线库缺失只告警 |
| 响应 Hub 与研判 | `server/main.go:223`–`server/main.go:244` | `response.NewHub`、`commandSigner`、`isolationAllowlist`、`startTriage`（挂 `triageEngine.OnVerdict` 在 AI 判恶意时确认写 IOC，`server/main.go:229-241`）、注入 `skillMgr.GroupPolicy` | 响应开关/签名缺项退出 |
| 通知/维护/自主响应 | `server/main.go:245`–`server/main.go:253` | `startNotify`、`startMaintenance`、`startContainment`、`selfwatch`、`startLiveness`、`startAutomation` | 配置无效退出 |
| 指标与审计链 | `server/main.go:255`–`server/main.go:260` | 建 `prometheus.Registry`，注册 Go/进程指标、`telemetry` 两个 collector、集成限流计数、通知健康 collector；`startAuditChain` | 无签名私钥时审计链不启用 |
| 事件总线 | `server/main.go:261`–`server/main.go:265` | `startEventBus`；`defer router.Close()`、`defer events.Close()` | NATS 初始化失败退出 |
| syslog 与 Authentik | `server/main.go:266`–`server/main.go:267` | `startSyslog`、`startAuthentik` | 配置无效退出；缺 NATS 时 Authentik 不接入 |
| admin 初始化 | `server/main.go:269` | `bootstrap` 锁内 `auth.Bootstrap`（首次创建 admin，密码取 `ADMIN_PASSWORD` 或随机生成打印一次，`server/internal/auth/auth.go:159`） | 失败退出 |
| 查询身份、会话与 gRPC | `server/main.go:276`–`server/main.go:295` | `startQueryRoles`、`startChat`、`startGRPC`、`NewSessionNodeRouter` | gRPC/绑定失败退出；NATS 路由失败降级单机 |
| 结案/提问/研判/调度 | `server/main.go:327`–`server/main.go:341` | `closure-review`、`questions-renewal`、`triage`、`startScheduler` | 运行期告警 |
| 飞书、常设规矩、HTTP 路由 | `server/main.go:343`–`server/main.go:460` | `routes` 装配、`feishu.EnsureSchema`（`feishu-schema` 锁）、各 `register*`、`api.Handler` | 配置/初始化失败退出 |
| 外层路由与监听 | `server/main.go:461`–`server/main.go:473` | `publicMux`、`realip.Parse`、`http.Server`、`StartDeceptionHost`、`serveUntilDone` | 配置无效退出 |

`openStore`（`server/main.go:481`）默认连接池 `DB_MAX_OPEN_CONNS = leaderLeases + QUEUE_SHARDS + 32`（`server/main.go:490`，默认 37+32+32=101），`DB_MAX_IDLE_CONNS` 默认 40（`server/main.go:491`），`DB_CONN_MAX_LIFETIME` 默认 30 分钟（`server/main.go:497`）。`migrateSchema`（`server/main.go:507`）依次做 `eventpart.Migrate`、`eventsearch.Ensure`、`commandgate.MigrateAllowToDeny`、`commandgate.UpgradeDefaults`、`standingrules.SeedBuiltins`、`aijob.EnsureSchema`、`response.EnsureVerificationSchema`、`ingest.EnsureSchema`、`upload.EnsureSchema`、`authevents.EnsureRecordedSince`。数据库连接由 `cluster.OpenDB` 打开并校验 `transaction_read_only`（`server/internal/cluster/open.go:17`、`server/internal/cluster/open.go:22`）。

## 3. `start*` 函数与装配职责

| 函数 | 位置 | 职责 | 关键依赖 | 启动的后台任务 | 主要环境变量 |
|---|---|---|---|---|---|
| `startIntel` | `server/main.go:577` | 情报内存索引与订阅拉取 | `intel.New`、`intel.Feeds` | 常驻 `intelStore.Run`（各节点）+ `intel-feeds` 单活 | `INTEL_RELOAD_SECONDS`（30）、`INTEL_FEED_INTERVAL_HOURS`（6） |
| `startCustomRules` | `server/main.go:991` | 控制台自定义规则 Overlay；各节点都加载 | `sigma.Overlay`、`customrule.Loader` | 常驻 `loader.Run` | `RULES_RELOAD_SECONDS`（30） |
| `startSuppressionReview` | `server/main.go:694` | 抑制草案 AI 审计员（会话模型→平台模型） | `suppressreview.NewWithRuntime` | `suppression-review` | — |
| `startAnalytics` | `server/main.go:594` | 关联、UEBA、beacon、janitor、分区、误报统计、回溯/退役结案、未得手核验 | `correlate`、`ueba`、`beacon`、`janitor`、`eventpart`、`fpstats`、`suppressclose`、`assetretire`、`attemptoutcome` | 9 个单活任务 + 各节点 `RunLocalAISessionSweeper` | 见第 4 节表 |
| `startAIRuntime` | `server/main.go:782` | 建 Solaris 运行时、注册 triage/agentchat 表面、热更新、用量异步落库 | `airuntime.New`、`aiconf`、`usageQueue` | 常驻 `usageQueue` 协程；`OnChange` 触发 `SyncConfig`（10s 超时） | `SOLARIS_DATA_DIR`（`./data/solaris`）、`NODE_ID`、`AI_OUTPUT_LIMIT_FIELD`（`max_tokens`）、`AI_USE_ENV_PROXY`、`AI_VISION_MODEL` |
| `newAIConf` / `newLLM` | `server/main.go:878`、`server/main.go:910` | AI 与外部情报配置（控制台覆盖环境变量）；按用途取端点/模型/超时/重试/容灾 | `aiconf.Store`、`parseAIEnvInt` | — | `AI_*`、`PI_*`、`ABUSE_CH_AUTH_KEY`、`THREATBOOK_API_KEY`、`VT_API_KEY`、`IPINFO_PTR` 等 |
| `startAssetMap` | `server/main.go:923` | 资产图谱物化与公网 IP 背景补全 | `assetmap.Engine`、`ipdb.DB` | `assetmap`、`ipinfo` | `ASSET_ANNOTATE_REFRESH_HOURS`（24）、`IPDB_DIR`、`VT_PER_MINUTE`（4）、`VT_PER_DAY`（500）、`IPINFO_TTL_DAYS`（7） |
| `startTriage` | `server/main.go:952` | 构造研判引擎（不自行起 goroutine，由 `triage` 单活驱动） | `triage.Engine`、`llmFor("triage")` | `triage`（在 `main` 挂载） | `SOLARIS_SESSION_TTL_DAYS`（14）、`TRIAGE_COMPLETION_GATE`、`TRIAGE_ASYNC_ENRICHMENT`、`TRIAGE_ADVERSARIAL_CHECK`（均默认 `true`）、`AI_INTERVAL_SECONDS`（30）、`AI_RETRIAGE_COOLDOWN_MINUTES`（30）、`CONNECTOR_TRIAGE_PER_HOUR`（30） |
| `startAuditChain` | `server/main.go:972` | 有 `COMMAND_SIGNING_KEY_FILE` 才派生链密钥并挂封存任务与指标 | `auditchain.Key`、`prometheus.Registry` | `auditchain`（5s） | `COMMAND_SIGNING_KEY_FILE` |
| `startContainment` | `server/main.go:1003` | 校验自主响应开关/范围；响应关闭时只起效果自动核验 | `containment.Store`、`response.Hub`、`authentikAccounts` | `containment`（响应开）或 `command-verification`（响应关） | `RESPONSE_ENABLED`、`CONTAINMENT_ENABLED`、`CONTAINMENT_SCOPE`、`CONTAINMENT_TTL_HOURS`（24）、`CONTAINMENT_MAX_PER_HOUR`（10）、`AUTO_RESPONSE_*`、`RESPONSE_PROPOSE_MIN_CONFIDENCE`（70）、`RESPONSE_PROPOSAL_TTL_HOURS`（4）、`CONTAINMENT_EDGE_HOSTS` |
| `startNotify` | `server/main.go:1068` | 通知目标（控制台优先，环境变量作首次默认）与 webhook | `notify.Settings`、`notify.Webhook` | `notify`（30s） | `WEBHOOK_URL`、`WEBHOOK_FORMAT`（`generic`）、`WEBHOOK_LINK_BASE`、`WEBHOOK_MIN_SEVERITY`（0）、`WEBHOOK_INTERVAL_SECONDS`（30）、`NOTIFY_TRIAGE_WAIT_MINUTES`（默认 `max(30, 2*AI_TIMEOUT_SECONDS/60)`） |
| `startLiveness` | `server/main.go:1103` | 采集端静默/丢事件告警 | `liveness.Watcher` | `liveness`（1m） | `AGENT_SILENT_MINUTES`（10）、`COLLECTOR_DROP_ALERT`（1000） |
| `startAutomation` | `server/main.go:1116` | 运维自动化识别参数校验与引擎 | `automation.Configure` | `automation`（300s） | `AUTOMATION_AUTO_ENABLED`（true）、`AUTOMATION_AUTO_WINDOW_DAYS`（7）、`AUTOMATION_AUTO_MIN_DAYS`（3）、`AUTOMATION_AUTO_MIN_LOGINS`（20）、`AUTOMATION_AUTO_AI_BENIGN`（3）、`AUTOMATION_AUTO_TTL_DAYS`（30）、`AUTOMATION_AUTO_INTERVAL_SECONDS`（300） |
| `startEventBus` | `server/main.go:1146` | 构造 `ingest.Processor`、冷归档判重（可选）、Direct 或 JetStream、跨节点指令路由 | `eventbus`、`response.NATSRouter` | JetStream 分片消费者与监控协程 | `NATS_URL`、`QUEUE_SHARDS`（32）、`QUEUE_REPLICAS`（1）、`QUEUE_MAX_BYTES_GB`（20）、`QUEUE_MAX_AGE_HOURS`（0）、`QUEUE_BATCH_SIZE`（1）、`EVENT_ARCHIVE_DEDUP`、`ALERT_DEDUP_WINDOW_MINUTES`（5） |
| `startAuthentik` | `server/main.go:1219` | 将 Authentik 登录事件接入事件总线 | `authentik.Client`、`eventbus.Bus` | `authentik-events`（30s） | `AUTHENTIK_URL`（https）、`AUTHENTIK_RESPONSE_TOKEN`、`AUTHENTIK_ASSET` |
| `startMaintenance` | `server/main.go:1233` | 夜间维护窗口（可选 Patroni 交主） | `maintenance.Runner`、`response.Hub` | `maintenance`（1m） | `MAINTENANCE_WINDOW`、`MAINTENANCE_TZ`（`Asia/Shanghai`）、`MAINTENANCE_EXCLUDE`、`PATRONI_RESTAPI_PASSWORD`、`MAINTENANCE_PATRONI_USER`（`patroni-admin`） |
| `startSyslog` | `server/main.go:1284` | UDP/TCP syslog 接入，共用事件管道 | `syslog.Server` | 常驻 `receiver.Run`（各节点） | `SYSLOG_ADDR`、`SYSLOG_TRUSTED_RELAYS` |
| `startGRPC` | `server/main.go:1301` | 监听 gRPC、TLS/mTLS、注册 Agent/Sensor 服务、安装包分发 | `grpcsvc.Server`、`SensorServer`、`enroll.Dists` | 常驻 `grpcServer.Serve` | `GRPC_ADDR`（:8081|
| `startQueryRoles` | `server/main.go:1348` | 组只读查询身份：手工 DSN 优先，其余自动开通 | `queryrole.Provisioner` | 常驻 `Reconcile` + `DropDryRun` | `PI_QUERY_DATABASE_URLS` |
| `startChat` | `server/main.go:1391` | Copilot 会话服务、命令闸门与 AI 审计员、沙箱、子巡检阈值 | `agentchat.Service`、`commandgate.Gate`、`commandreview.Reviewer`、`sandboxexec.Client` | 常驻 `chat.Recover`（1m） | `PI_TIMEOUT_SECONDS`（14400）、`PI_APPROVAL_TIMEOUT_SECONDS`（600）、`PI_GROUP_DAILY_TOKENS`（0）、`PI_MAX_TURNS`（500）、`TASK_DELEGATION_MIN_ASSETS`（10；`0` 表示 -1 关闭）、`PI_HISTORY_FOLD_KB`（64）、`SANDBOX_URL`/`SANDBOX_KEY`/`SANDBOX_CA_FILE` |
| `startScheduler` | `server/main.go:1423` | 预设任务调度（`TASKS_PATH`，默认 `../tasks`）；返回退出通道 | `schedule.Scheduler` | `schedule` 单活（30s） | `TASKS_PATH`、`SCHEDULE_INTERVAL_SECONDS`（30）、`SCHEDULE_SPREAD_MINUTES`（15）、`CHROMIUM_PATH`（`chromium`）、`SCHEDULE_MAX_RUNNING` |
| `loadEnroll` | `server/main.go:1447` | 主机在线接入配置 | `enroll.FromEnv` | — | `ENROLL_GRPC_URL`、`TLS_CA_FILE`、`TLS_CA_KEY_FILE` |
| `archiveConn` | `server/main.go:1477` | `EVENT_ARCHIVE_READ=1` 才接冷归档读连接并确保冷表存在 | `eventarchive` | — | `EVENT_ARCHIVE_READ` |
| `registerSQLRoutes` | `server/main.go:1509` | 时序缺口/快照、指令核验、身份观测与目录接口 | `api.TemporalGaps` 等 | — | — |
| `registerHostRoutes` | `server/main.go:1532` | 主机导入、setup、AI 准确率、漏洞接口与漏洞库同步 | `hostimport.Service`、`vuln.Syncer` | `vuln-sync` 单活（有条件） | `ENROLL_PUBLIC_URL`、`ENROLL_SSH_ENABLED`、`VULN_SYNC_HOURS`（24；`0` 关闭）、`VULN_OSV_URL`、`VULN_DIR`、`AI_VISION_MODEL` |
| `registerSettingsRoutes` | `server/main.go:1551` | 诱饵部署、系统设置、情报订阅、接入令牌 | `api.Settings`、`api.IntelFeeds`、`api.EnrollTokens` | — | `DECOY_DIST_DIR` |
| `registerAIRoutes` | `server/main.go:1564` | 日志「问 AI」、资产图谱、联系人/元数据 | `api.EventAI`、`api.AssetMap`、`api.Contacts` | — | — |
| `startIntegrationDelivery` | `server/main.go:1753` | 出站集成投递；无主密钥只做本地队列维护 | `integration.Worker` | 常驻 `worker.Run` / `RunMaintenance` | `HOST_CREDENTIAL_KEY`、`INTEGRATION_WEBHOOK_ALLOW` |
| `publicMux` | `server/main.go:1583` | 外层免登录路由 | `integration.Service`、`enroll.Service`、`telemetry.Handler` | — | `HOST_CREDENTIAL_KEY` |
| `serveUntilDone` | `server/main.go:1642` | 监听 HTTP 并统一排空 | `http.Server`、`agentchat.Service`、`grpc.Server` | — | — |

`parseAIEnvInt`（`server/main.go:854`）从首选及兼容变量读取整数：格式错误或越界直接退出，`AI_CONTEXT_WINDOW` 兼容 `PI_CONTEXT_WINDOW`（0 视作默认），`AI_MAX_OUTPUT_TOKENS` 兼容 `PI_MAX_OUTPUT_TOKENS`（低于下限 8192 时向上夹紧，超过上下文窗口一半时按一半夹紧，`server/main.go:883`、`server/main.go:888`）。`startAIRuntime` 的 `OnUsage` 跳过 `chat`/`task` 用途（已由会话消息投影统计，`server/main.go:808`），`usageQueue` 缓冲 256 条（`server/main.go:716`），满时丢弃并告警，不阻塞事件流（`server/main.go:748`）。

## 4. 单活任务（`cluster.RunLeader`）

### 4.1 租约实现

`cluster.RunLeader`（`server/internal/cluster/leader.go:38`）的机制：

1. 每个循环从连接池取一条独占连接（`server/internal/cluster/leader.go:40`），执行 `pg_try_advisory_lock(hashtextextended('openxdr:'+name, 0))`（`server/internal/cluster/leader.go:46`）。
2. 未拿到锁：5 秒后重试（`server/internal/cluster/leader.go:52`）；查询出错同样告警后 5 秒重试（`server/internal/cluster/leader.go:88`）。
3. 拿到锁：以可取消的 `workerCtx` 启动任务（`server/internal/cluster/leader.go:58`），每 5 秒 `PingContext` 独占连接（超时 5 秒，`server/internal/cluster/leader.go:61`、`server/internal/cluster/leader.go:70`）。连接失效或任务返回即取消任务、等其退出。
4. 退出时以 5 秒超时执行 `pg_advisory_unlock`（`server/internal/cluster/leader.go:12`、`server/internal/cluster/leader.go:82`），关闭连接，等待 1 秒后重新竞争（`server/internal/cluster/leader.go:84`）。

`cluster.WithLock`（`server/internal/cluster/leader.go:23`）用于短事务型集群操作（schema 迁移、admin 初始化、内置良性链同步、飞书 schema），用阻塞式 `pg_advisory_lock` 串行化，锁名同样加 `openxdr:` 前缀（`server/internal/cluster/leader.go:29`）。`cluster.OpenDB`（`server/internal/cluster/open.go:17`）只接受可写主库连接（`ValidateConnectTargetSessionAttrsReadWrite`，`server/internal/cluster/open.go:22`），避免切主窗口内备库上也能拿到 advisory lock 导致双主。

### 4.2 37 个单活任务全表

`leaderLeases`（`server/main.go:478`）等于 `main.go` 中 `cluster.RunLeader(` 的出现次数（含条件启动）；`TestLeaderLeasesMatchMain`（`server/pool_test.go:10`）用 `strings.Count` 强制核对（`server/pool_test.go:15`）。增删单活任务时必须同步该常量，否则连接池余量计算（`server/main.go:490`）与测试都会失配。

| # | lease 名 | `main.go` 位置 | 周期 | 职责 | 条件启动 | 主要环境变量 |
|---|---|---|---|---|---|---|
| 1 | `temporal-candidates` | `server/main.go:207` | 5m | 清理过期时序候选（`server/internal/temporal/catalog.go:89`） | 配置了 `TEMPORAL_RULES_PATH` | `TEMPORAL_RULES_PATH` |
| 2 | `selfwatch` | `server/main.go:249` | 1m | 平台节点 agent 掉线、Patroni 动态配置基线比对 | 总是 | `SELFWATCH_PATRONI_URL` |
| 3 | `closure-review` | `server/main.go:333` | 5m；良性到期扫描 1h | 良性到期复核 + 结案审计共用同一租约 | 总是；`AUTO_CLOSE_BENIGN_DAYS>0` 才加到期扫描 | `AUTO_CLOSE_BENIGN_DAYS`（7；0 关闭） |
| 4 | `questions-renewal` | `server/main.go:339` | 5m | 待答问题作废/收敛/受阻待办提问/授权续期（`server/internal/questions/digest.go:361`） | 总是 | — |
| 5 | `triage` | `server/main.go:340` | 30s | 两阶段 AI 研判与跟进（`triage.Engine.Run`） | 总是 | `AI_INTERVAL_SECONDS`、`AI_RETRIAGE_COOLDOWN_MINUTES` |
| 6 | `feishu-approval` | `server/main.go:355` | 3s | 飞书审批长连接配置热切换与重连（`server/internal/feishuapproval/events.go:546`） | 总是（schema 锁内 `EnsureSchema`） | 配置存库 |
| 7 | `standing-rules` | `server/main.go:356` | 1m | 常设规矩对账与匹配（`server/internal/standingrules/runner.go:85`） | 总是 | — |
| 8 | `change-records` | `server/main.go:443` | 300s（下限 30s） | 外部变更记录源增量同步（`server/internal/changerecords/sync.go:66`） | 总是 | `CHANGE_SYNC_INTERVAL_SECONDS`（300） |
| 9 | `identity-directories` | `server/main.go:564` | 按来源配置 | 目录来源周期同步（`server/internal/identity/directory/worker.go:23`） | `IDENTITY_SOURCES_JSON` 解析出任务 | `IDENTITY_SOURCES_JSON` |
| 10 | `identity-maintenance` | `server/main.go:573` | 1m | 目录运行记录清理（`server/internal/identity/directory/maintenance.go:39`） | 总是 | `IDENTITY_RUN_RETENTION_DAYS`（30） |
| 11 | `identity-graph` | `server/main.go:573` | 1m | 身份图增量构建（`server/internal/identity/graph.go:21`） | 总是 | — |
| 12 | `intel-feeds` | `server/main.go:588` | 6h | 内置公开源与自定义订阅拉取（`server/internal/intel/feeds.go:216`） | 总是 | `INTEL_FEED_INTERVAL_HOURS`（6） |
| 13 | `correlate` | `server/main.go:604` | 10s | 告警关联成 incident（`server/internal/correlate/engine.go:59`） | 总是 | `CORRELATE_WINDOW_MINUTES`（30）、`CORRELATE_INTERVAL_SECONDS`（10）、`CORRELATE_MAX_GRAPH_NODES`（500）、`CORRELATE_RECUR_HOURS`（24）、`CORRELATE_RECUR_COARSE`（1） |
| 14 | `ueba` | `server/main.go:617` | 30s | 首次出现检测（`server/internal/ueba/engine.go:55`） | 总是 | `UEBA_LEARNING_DAYS`（7）、`UEBA_INTERVAL_SECONDS`（30） |
| 15 | `beacon` | `server/main.go:632` | 300s | 外联心跳检测（`server/internal/beacon/engine.go:100`） | `BEACON_ENABLED=1`（默认 1） | `BEACON_ENABLED`、`BEACON_LEARNING_DAYS`（7）、`BEACON_WINDOW_HOURS`（12）、`BEACON_INTERVAL_SECONDS`（300） |
| 16 | `janitor` | `server/main.go:640` | 60m | 事件保留期退役、低危结案、AI 会话目录清理（`server/internal/janitor/janitor.go:55`） | 总是 | `RETENTION_DAYS`（30）、`RETENTION_INTERVAL_MINUTES`（60）、`TEMPORAL_GAP_RETENTION_DAYS`（30）、`SOLARIS_SESSION_MAX_MB`（2048） |
| 17 | `event-partitions` | `server/main.go:653` | 1h | 日分区预建（`server/internal/eventpart/maintain.go:17`） | 总是（非分区表时跳过） | — |
| 18 | `fp-stats` | `server/main.go:656` | 6h（下限 1h） | 误报统计生成抑制草案（`fpstats.Stats.Run`） | `FP_SUPPRESS_MIN_COUNT>0`（默认 5） | `FP_SUPPRESS_MIN_COUNT`（5）、`FP_SUPPRESS_MIN_RATIO`（90）、`FP_SUPPRESS_WINDOW_DAYS`（30）、`FP_SUPPRESS_DAYS`（30）、`FP_SUPPRESS_COOLDOWN_DAYS`（30）、`FP_SUPPRESS_INTERVAL_HOURS`（6） |
| 19 | `suppression-retro-close` | `server/main.go:671` | 10m | 抑制生效后回溯结案（`suppressclose.Closer.Run`） | `SUPPRESSION_RETRO_CLOSE_MINUTES>0`（默认 10） | `SUPPRESSION_RETRO_CLOSE_MINUTES` |
| 20 | `asset-retire-close` | `server/main.go:679` | 1m | 退役资产未结事件兜底结案（`assetretire.Closer.Run`） | 总是 | — |
| 21 | `attempt-outcome` | `server/main.go:682` | 120s（下限 10s） | 认证失败族确定性未得手核验（`server/internal/attemptoutcome/closer.go:67`） | `ATTEMPT_QUIET_HOURS>0`（默认 6） | `ATTEMPT_QUIET_HOURS`（6）、`ATTEMPT_CHECK_SECONDS`（120） |
| 22 | `suppression-review` | `server/main.go:697` | 5m | 抑制草案兜底评审（`server/internal/suppressreview/review.go:257`） | 总是 | — |
| 23 | `assetmap` | `server/main.go:934` | 1m（AI 标注刷新 24h） | 设备清单物化、依赖边、攻击面标注（`server/internal/assetmap/engine.go:58`） | 总是 | `ASSET_ANNOTATE_REFRESH_HOURS`（24） |
| 24 | `ipinfo` | `server/main.go:947` | 1m | 公网目的地址背景信息补全（PTR/离线库/VT） | 总是 | `IPDB_DIR`、`VT_PER_MINUTE`（4）、`VT_PER_DAY`（500）、`IPINFO_TTL_DAYS`（7） |
| 25 | `auditchain` | `server/main.go:978` | 5s（全量校验 10m） | 审计链封存与校验（`server/internal/auditchain/auditchain.go:53`） | 配了 `COMMAND_SIGNING_KEY_FILE` | `COMMAND_SIGNING_KEY_FILE` |
| 26 | `command-verification` | `server/main.go:1022` | 30s | 非 exec 处置指令效果自动核验（`server/internal/response/verification.go:478`） | `RESPONSE_ENABLED != true` 时启动 | `RESPONSE_ENABLED` |
| 27 | `containment` | `server/main.go:1061` | 5s | 自主响应快/慢路径、租约对账（`server/internal/containment/containment.go:125`） | `RESPONSE_ENABLED=true` | `RESPONSE_ENABLED`、`CONTAINMENT_*` |
| 28 | `notify` | `server/main.go:1091` | 30s | Webhook 推送、待复核与待答问题日报、findings 通知（`server/internal/notify/notify.go:64`） | 总是 | `WEBHOOK_INTERVAL_SECONDS`（30） |
| 29 | `liveness` | `server/main.go:1110` | 1m（首次等待 `SilentAfter`） | 采集端失联、采集健康、探针状态巡视（`server/internal/liveness/liveness.go:34`） | 总是 | `AGENT_SILENT_MINUTES`（10）、`COLLECTOR_DROP_ALERT`（1000） |
| 30 | `automation` | `server/main.go:1147` | 300s | 已知自动化识别/续期/停用（`server/internal/automation/sweep.go:57`） | 总是（总开关关闭仍收集登录与停用） | `AUTOMATION_AUTO_*` |
| 31 | `authentik-events` | `server/main.go:1229` | 30s | 轮询 Authentik 登录事件并发布到事件总线（`server/internal/authentik/events.go:126`） | `AUTHENTIK_URL` 为 https、`AUTHENTIK_RESPONSE_TOKEN`、`AUTHENTIK_ASSET` 均配置且事件总线非 nil | `AUTHENTIK_*` |
| 32 | `maintenance` | `server/main.go:1269` | 1m | 夜间维护窗口重启平台节点，可选 Patroni 交主（`server/internal/maintenance/maintenance.go:180`） | `MAINTENANCE_WINDOW` 非空且 `RESPONSE_ENABLED=true` | `MAINTENANCE_*`、`PATRONI_RESTAPI_PASSWORD` |
| 33 | `schedule` | `server/main.go:1441` | 30s | 预设任务同步与到期拉起（`server/internal/schedule/scheduler.go:86`） | 常驻；`PiModel` 非空才真正调度（`server/internal/schedule/scheduler.go:219`） | `TASKS_PATH`、`SCHEDULE_*`、`PI_TIMEOUT_SECONDS` |
| 34 | `vuln-sync` | `server/main.go:1546` | 24h | OSV 漏洞库同步（`server/internal/vuln/sync.go:69`） | `VULN_SYNC_HOURS>0`（默认 24） | `VULN_SYNC_HOURS`、`VULN_OSV_URL`、`VULN_DIR` |
| 35 | `telemetry-upload` | `server/main.go:423` | 10m（`TELEMETRY_INTERVAL_SECONDS`） | 开启且昨日未成功时构建并上传匿名遥测（`upload.Service.Run`） | 总是；控制台开启才真正上传 | `TELEMETRY_ENDPOINT`、`TELEMETRY_INTERVAL_SECONDS`、`TELEMETRY_DISABLED` |
| 36 | `waf-block-review` | `server/main.go:1061` | 15s（模型出错后 5m） | WAF 与网关封锁由 AI 审批：提出、判断、批准或驳回（`server/internal/containment/blockreview.go:188`） | 自主响应开启；WAF 另需 `EXECUTOR_RESPONSE_ENABLED=true` | `RESPONSE_ENABLED`、`EXECUTOR_RESPONSE_ENABLED` |
| 37 | `gateway-block-verify` | `server/main.go:1063` | 30s | 网关封锁生效后回查流量，挡不住时停用这个网关的 AI 审批（`server/internal/containment/verify.go:70`） | 自主响应开启；开了流量回查才有结果 | `RESPONSE_ENABLED`、`TRAFFIC_LOOKUP_ENABLED` |

**非单活（各节点都跑）的常驻循环**：`suppressions.Run`（`server/main.go:204`，重载周期 `SUPPRESSION_RELOAD_SECONDS` 默认 30s）、`intelStore.Run`（`server/main.go:579`）、`customrule.Loader.Run`（`server/main.go:997`）、`chat.Recover`（`server/main.go:1416`，1m）、`queryRoles.Reconcile`（`server/main.go:1358`，启动一次）、`janitorEngine.RunLocalAISessionSweeper`（`server/main.go:646`，本机 `SOLARIS_DATA_DIR` 独立回收）、`syslog.Server.Run`（`server/main.go:1296`）、`integration.Worker.Run`（`server/main.go:1765`）。`loadDetectionRules`（`server/detection_rules.go:11`）与 `startCustomRules`（`server/main.go:991`）的规则热重载（`RULES_RELOAD_SECONDS`）也由各节点各自执行（`server/main.go:187`、`server/main.go:192`）。

## 5. HTTP 路由装配

### 5.1 中间件与分层

请求处理链：`realip.Middleware`（`server/main.go:468`）→ `publicMux`（`server/main.go:1583`）→ 免登录端点或 `auth.Middleware(client, routes)`（`server/main.go:461`）→ `routes`（`http.ServeMux`）→ 业务 handler。`http.Server` 设 `ReadHeaderTimeout: 10s`（`server/main.go:468`）。

- **realip**：`TRUSTED_PROXIES` 解析为 CIDR/地址列表（`server/internal/realip/realip.go:18`）；仅当直连方是可信代理时读取 `X-Forwarded-For`，从右往左取第一个不可信地址并改写 `RemoteAddr`（`server/internal/realip/realip.go:42`、`server/internal/realip/realip.go:63`）；链路含非地址时放弃还原（`server/internal/realip/realip.go:67`）。未配可信代理时原样放行、不读头。
- **auth.Middleware**：`POST /api/login`、`POST /api/logout` 免会话；其余请求按 `session` cookie（存哈希）验会话与过期（`server/internal/auth/auth.go:187`），`/api/me` 直接返回用户名与角色，再按 `minRole(method, path)` 比较角色等级（viewer=1 / analyst=2 / admin=3，`server/internal/auth/auth.go:41`、`server/internal/auth/auth.go:47`），最后注入用户与审计 actor。外层 `protectOrigin` 用标准库 `http.CrossOriginProtection` 拒绝跨源写请求（登录/登出也在内），可信来源取 `TRUSTED_ORIGINS` 与 `ENROLL_PUBLIC_URL`（`server/internal/auth/csrf.go:14`、`server/internal/auth/csrf.go:16`）。
- **publicMux 免登录路径**（`server/main.go:1583`）：`/api/integration/v1/`（外部集成 API，由集成 Token 鉴权；含 AV 结论写入 `/av/events` 与规则下发 `/av/rules`，AV 发布函数在 `server/main.go:1617-1618`；游标密钥从 `HOST_CREDENTIAL_KEY` 派生，未配主密钥时返回 503，`server/main.go:1587`、`server/main.go:1623`）；`/api/enroll/`（安装脚本、二进制与令牌注册，`server/main.go:1626`、`server/internal/enroll/http.go:37`）；`/api/decoy-runtime/` 与 `/api/deception-runtime/`（受全局诱饵开关门控，关闭时 403，`server/main.go:1627`、`server/main.go:1628`）；`/healthz` 恒回 `ok`（`server/main.go:1629`）；`/readyz` 要求数据库 `PingContext` 成功且 `events.Ready()`，否则 503（`server/main.go:1630`、`server/main.go:1631`）；`/metrics`（`server/main.go:1624`）；其余交给 `auth.Middleware(client, routes)`（`server/main.go:1637`）。

### 5.2 业务路由组

| 装配位置 | 路由组 | 说明 |
|---|---|---|
| `server/main.go:344`–`server/main.go:375` | 修复策略、信任源候选、微步查询、VT 文件查询（`POST /api/intel/vt/lookup`，`server/main.go:369`）、AV 规则（`/api/av/rules`，`server/main.go:373-375`）、syslog 状态、通知健康、审计链、自定义规则与启停、containments | 微步限流 `THREATBOOK_PER_MINUTE`（5）/ `THREATBOOK_PER_DAY`（100）；VT 文件查询共用 `VT_PER_MINUTE` / `VT_PER_DAY` 与跨节点缓存；`GET /api/audit/chain` 用 `chainKey` |
| `server/main.go:424`、`server/main.go:1532` | `registerHostRoutes`：`/api/host-import/`、`/api/setup`、`/api/settings/ai/accuracy`、`/api/assets/{id}/vulns`、`/api/vulns/summary` | 比 `/api/settings/` 更具体，ServeMux 优先匹配；`ENROLL_SSH_ENABLED` 默认 `false` |
| `server/main.go:425`、`server/main.go:1551` | `registerSettingsRoutes`：`/api/decoy-install/`、`/api/settings/`、`/api/intel/feeds`、`/api/enroll-tokens` | 通知、AI、情报订阅等控制台配置 |
| `server/main.go:427`–`server/main.go:429` | `api.Telemetry`：`/api/settings/telemetry`、`/api/settings/telemetry/` | 匿名遥测设置、预览、立即上传、撤销并忘记（admin 门槛同 `/api/settings/`，详见 [匿名使用遥测](../07-platform/telemetry.md)） |
| `server/main.go:431`–`server/main.go:432`、`server/main.go:1564` | `registerAIRoutes`：`GET /api/events/{id}/related`、`GET/POST /api/events/{id}/explain`（`server/internal/api/eventai.go:59`）、`/api/asset-map`、`/api/attack-surface`、`/api/zones` 等（`server/internal/api/assetmap.go:22`）、`/api/contacts`、`/api/assets/{id}/metadata`（`server/internal/api/contacts.go:19`） | 冷归档连接受 `EVENT_ARCHIVE_READ` 闸门控制；explain 模型关闭隐式思考并限短回复 |
| `server/main.go:363`、`server/main.go:1509` | `registerSQLRoutes`：`/api/temporal-gaps`、`/api/temporal-rule-snapshots`、`/api/commands/{id}/verifications`、`/api/identity-observations`、`/api/local-account-snapshots`、`/api/identities`、`/api/identity-directories` 等 | 直接查库的接口，绕开 ent |
| `server/main.go:433`–`server/main.go:446` | `/api/system-integrations`、change-sources、`GET /api/assets/{id}/change-records` | `INTEGRATION_WEBHOOK_ALLOW` 锁定出站白名单（读取于 `server/main.go:178`） |
| `server/main.go:448`–`server/main.go:454` | 自治总控（`/api/facts`、`/api/intents`、`/api/standing-rules`、`/api/questions`）、`/api/ssh-keys` | 均由 `api.Control` / `api.SSHKeys` 处理 |
| `server/main.go:455`–`server/main.go:460` | `api.MapTraffic`（流量源与回查）和 `api.HandlerWithTraffic`（控制台其余路由）+ 诱饵管理路径门控 | `api.HandlerWithTraffic` 内按域挂载 commands、policy、sessions、suppressions、intel、events、rules、groups、tasks、findings、memories、incidents 等（`server/internal/api/api.go:141`）；`DeceptionManagementPaths`（`server/internal/api/deception_config.go:15`）在全局诱饵开关关闭时由 `GateDeception` 返回 404，`/api/deception/config` 本身始终可达（`server/main.go:456`） |
| `server/main.go:469` | 欺骗引擎控制通道 `DYGK_CONTROL_SOCKET` | 仅 Linux，Unix socket 权限 0600，目录 0700（`server/internal/api/deception_host.go:37-42`、`server/internal/api/deception_host.go:62`）；`StartDeceptionHost` 监听，`HostedDeception` 提供 `/api/deception-runtime/` 与 `POST /engine/finished`（`server/internal/api/deception_host.go:29`、`server/internal/api/deception_host.go:82-85`）；socket 为空时不启动 |

`http_routing_test.go` 的 `TestPublicHTTPRouting`（`server/http_routing_test.go:34`）与 `TestConsoleRouteRegistration`（`server/http_routing_test.go:104`）锁定上述路由归属与角色/路径断言。

## 6. gRPC 与 syslog 接入

- **gRPC 监听**：`startGRPC`（`server/main.go:1301`）在 `GRPC_ADDR`（默认 `:8081`）上 `net.Listen`，调用 `grpcsvc.ServerOptions()`（`server/internal/grpcsvc/tls.go:16`）：`TLS_CA_FILE`/`TLS_CERT_FILE`/`TLS_KEY_FILE` 三件全空则明文并告警；配一半直接报错退出；配齐则 `RequireAndVerifyClientCert` + `MinVersion: TLS1.3`（`server/internal/grpcsvc/tls.go:44`、`server/internal/grpcsvc/tls.go:45`）。`grpcsvc.Interceptors()`（`server/internal/grpcsvc/identity.go:79`）在全部 RPC 之前核对证书用途（`host:` 证书不得进 Sensor 通道，`sensor:` 证书不得进 Agent 通道，`server/internal/grpcsvc/identity.go:66`），并启用 HTTP/2 keepalive（60s/20s，`server/internal/grpcsvc/identity.go:81`）。
- **服务注册**：`AgentService` 绑定 `grpcsvc.Server`（`DB`、`SQL`、`Hub`、`Suppress`、`Events`、`Dist`、`AutoUpgrade`、`SSHKeys`，`server/main.go:1321`）；`SensorService` 绑定 `SensorServer`（`DB`、`Events`、`Dist`、`AutoUpgrade`，`server/main.go:1331`）。`AGENT_AUTO_UPGRADE=false` 同时关闭两类采集端自动升级（`server/main.go:1320`）。`enroll.NewDists(AGENT_DIST_DIR)` 按文件名分发 agent/sensor/tray（`server/internal/enroll/dist.go:63`）。
- **事件上报与批处理**：agent `ReportEvents` 每 2 秒定时冲刷未满批（`server/internal/grpcsvc/agent.go:153`、`server/internal/grpcsvc/agent.go:154`），按 `eventbus.BatchSize` 或 256 KiB 触发 flush（`server/internal/grpcsvc/agent.go:348`、`server/internal/grpcsvc/agent.go:236`），入库前 `sanitizeRawJSON` 剥 NUL 并 `redact`（`server/internal/grpcsvc/sanitize.go:13`）；sensor `ReportFlows` 同样按批发布（`server/internal/grpcsvc/sensor.go:138`、`server/internal/grpcsvc/sensor.go:139`）。`server/main.go:261` 注入的事件总线统一走 `eventbus.PublishBatch`。
- **命令通道**：`response.Hub`（`server/main.go:223`，`server/internal/response/hub.go:62`）在 `RESPONSE_ENABLED=true` 时才允许下发；agent 的 `Commands` 流认领通道（`server/main.go:281` 注册的 `Server.Hub`）。配了 `NATS_URL` 时 `startEventBus` 建 `response.NATSRouter`（`server/main.go:1191`、`server/internal/response/router.go:31`）并赋给 `hub.Router`（`server/main.go:1196`）：跨节点投递用 `openxdr.commands.<agentID>` request/reply（`server/internal/response/router.go:51`、`server/internal/response/router.go:106`），在线判断用 `openxdr.presence.<agentID>`（`server/internal/response/router.go:67`、`server/internal/response/router.go:99`），单次请求超时 10s（`server/internal/response/router.go:40-43`）。
- **syslog**：`startSyslog`（`server/main.go:1284`）解析 `SYSLOG_TRUSTED_RELAYS`（`server/internal/syslog/server.go:339`），`syslog.Server`（`server/internal/syslog/server.go:52`）在 `SYSLOG_ADDR` 上同时监听 UDP 与 TCP（`server/internal/syslog/server.go:72`、`server/internal/syslog/server.go:84`、`server/internal/syslog/server.go:129`）。单条报文上限 64 KiB（`server/internal/syslog/server.go:30`），TCP 最多 256 连接（`server/internal/syslog/server.go:34`），内部队列 4096 条、满时丢弃不阻塞收包（`server/internal/syslog/server.go:77`）；归一化为 `ClassApplicationActivity=100001`（`server/internal/syslog/server.go:27`），入库前 `redact`（`server/internal/syslog/server.go:234`），按稳定 ID 发布到 `Events.Publish`（`server/internal/syslog/server.go:255`）。

## 7. 优雅退出

`serveUntilDone`（`server/main.go:1642`）先起 `httpServer.ListenAndServe`，等待监听错误或 `ctx.Done()`（SIGINT/SIGTERM）；若 `ListenAndServe` 返回非 `ErrServerClosed` 错误则直接退出。随后创建 15 秒 `shutdownCtx`（`server/main.go:1654`）按序排空：

1. `httpServer.Shutdown`（`server/main.go:1656`）；
2. `chat.Wait` 等进程内会话收尾（`server/main.go:1657`、`server/internal/agentchat/service.go:131`）；
3. 等 `scheduler` 完成通道（`server/main.go:1658`；`startScheduler` 在 `RunLeader` 返回后关闭，`server/main.go:1438-1441`），超时告警；
4. `grpcServer.GracefulStop`（`server/main.go:1664`），超时则 `Stop()`（`server/main.go:1668`）。

`main` 中按注册逆序执行 `defer`：`router.Close()`（NATS 指令路由，`server/main.go:263`）、`events.Close()`（JetStream 排空，`server/main.go:265`，最长等 10 秒，`server/internal/eventbus/bus.go:433`）、`nodeRouter.Close()`（`server/main.go:294`）、`ipDB.Close()`（`server/main.go:221`）、`skillMgr.Close`（5s，`server/main.go:172`）、`aiRT.Close`（5s）后 `aiUsage.closeAndWait(10s)`（`server/main.go:161`–`server/main.go:167`）、`client.Close()`（`server/main.go:151`）。`usageQueue.closeAndWait`（`server/main.go:756`）停止接收、等落库协程排空；超时则取消在途写入并丢弃剩余统计（`server/main.go:772`）。docker compose 为 server 设 `stop_grace_period: 30s`（`./docker-compose.yml:34`、`./docker-compose.yml:190`），给调度器把被打断运行记成 `interrupted` 留出时间。

## 8. eventbus：单机直连与 JetStream

`startEventBus`（`server/main.go:1146`）构造 `ingest.Processor`（`server/main.go:1150`，`server/internal/ingest/processor.go:38`），并默认创建 `eventbus.NewDirect`（`server/main.go:1175`）：

| 模式 | 触发条件 | 行为 | Ready/Close |
|---|---|---|---|
| 单机直连 | `NATS_URL` 为空（`server/main.go:1179`） | `Direct.Publish` 同步调用 `processor.Process`（`server/internal/eventbus/bus.go:87`），失败计 `PublishFailed` | `Ready()` 恒 true，`Close()` 空操作（`server/internal/eventbus/bus.go:95`） |
| JetStream | 配置 `NATS_URL`（`server/main.go:1183`） | 持久流 `OPENXDR_EVENTS`（`server/internal/eventbus/bus.go:25`），主题 `openxdr.events.*`，`WorkQueuePolicy` + `FileStorage` + `DiscardNew`（`server/internal/eventbus/bus.go:150`、`server/internal/eventbus/bus.go:151`、`server/internal/eventbus/bus.go:155`），副本数与容量由参数给定 | `Ready()` 要求 NATS 已连接且全部分片与连接器通道的订阅有效（`server/internal/eventbus/bus.go:410`）；`Close()` 排空订阅与连接，最多等 10s（`server/internal/eventbus/bus.go:424`） |

JetStream 关键参数与校验（`server/internal/eventbus/bus.go:115`）：

- `QUEUE_SHARDS` 1..256（默认 32）、`QUEUE_REPLICAS` 1..5（默认 1）、`QUEUE_BATCH_SIZE` 1..64（默认 1）、`QUEUE_MAX_BYTES_GB` > 0（默认 20）、`QUEUE_MAX_AGE_HOURS` 必须为 0（已确认未处理的事件不能按时间过期，`server/internal/eventbus/bus.go:128`）；任一越界返回错误，`startEventBus` 直接退出（`server/main.go:1188`）。
- 流描述记录 `shards=N`，与现有流不一致或在线缩小容量时拒绝启动（`server/internal/eventbus/bus.go:163`、`server/internal/eventbus/bus.go:166`）。
- 分片：`shardOf` 用 FNV-32a 对 `PartitionKey` 取模（`server/internal/eventbus/bus.go:523`），主题 `openxdr.events.<shard>`（两位十六进制）；每个分片一个 durable 队列订阅 `ingest-<shard>`，`ManualAck` + `AckExplicit` + `MaxAckPending(1)` + `DeliverAll`（`server/internal/eventbus/bus.go:188-213`）。
- 消费：单条消息处理超时 30s（`server/internal/eventbus/bus.go:236`）；解码失败 `Term()` 并计 `decode`；连接器批处理超时或消息含非法数据时逐条重做。只丢弃确定非法的行并计 `poison`，其他错误按 `NakWithDelay(1s)` 重投（`server/internal/eventbus/bus.go:239`、`server/internal/eventbus/bus.go:249`、`server/internal/eventbus/bus.go:271`、`server/internal/eventbus/bus.go:278`）；成功 `Ack`（`server/internal/eventbus/bus.go:252`）。
- 连接器通道：通用连接器事件不进分片，统一发到 `openxdr.events.connector`，由 durable `ingest-connector` 消费，全集群一次只处理一条消息（`server/internal/eventbus/bus.go:507-521`）；积压再多也不占第一方分片。
- 批处理：`PublishBatch` 只合并相邻同 `PartitionKey` 的事件，受 `batchSize` 与 `min(256KiB, MaxPayload-512)` 限制（`server/internal/eventbus/batch.go:12`、`server/internal/eventbus/batch.go:13`、`server/internal/eventbus/batch.go:71`、`server/internal/eventbus/batch.go:74`）；批消息 ID 为 `StableID("queue-batch-v1", body)`（`server/internal/eventbus/batch.go:87`）；解码同时接受单事件与批消息，批消息不得跨资产分区；连接器事件不分资产，固定最多 64 条一批，不受 `QUEUE_BATCH_SIZE` 约束（`server/internal/eventbus/batch.go:100-114`）（`server/internal/eventbus/batch.go:116`、`server/internal/eventbus/batch.go:136`）。`QUEUE_BATCH_SIZE` 默认 1，旧节点退出前须保持 1。
- 积压与健康：每 10 秒采样一次流信息与分片消费者（`server/internal/eventbus/bus.go:440`、`server/internal/eventbus/bus.go:441`），写 `openxdr_queue_pending_messages`、`openxdr_queue_sample_timestamp_seconds`、`openxdr_queue_replicas_unhealthy`（`server/internal/eventbus/bus.go:458`、`server/internal/eventbus/bus.go:486`）。
- 发布重试：`publishMessage`（`server/internal/eventbus/bus.go:312`）经 `natsretry.Default`（`server/internal/eventbus/bus.go:317`）只重试能证明未被流收下的错误（`ErrNoStreamResponse`/`ErrNoResponders`、503 `raft: not leader`、错误码 10009，`server/internal/eventbus/bus.go:328`、`server/internal/eventbus/bus.go:399`）；超时等“可能已写入”错误原样返回，由事件稳定 ID 主键幂等兜底。

冷归档重传判重：`EVENT_ARCHIVE_DEDUP=1` 时给 `processor.Archive` 注入 `ingest.NewCachedArchive`（`server/main.go:1158`、`server/main.go:1159`），启动时探一次归档边界并写日志，读不到按 fail-open 运行（`server/main.go:1165`）。`EVENT_ARCHIVE_READ=1` 只影响读取连接（`server/main.go:1477`），两者相互独立。

## 9. telemetry 与 `/metrics`

`registry` 在 `server/main.go:256` 创建，注册 Go/进程 collector 与四组应用指标，经 `telemetry.Handler(registry)` 挂在 `/metrics`（`server/main.go:1624`、`server/internal/telemetry/metrics.go:112`）：

| 指标 | 类型/标签 | 含义 | 来源 |
|---|---|---|---|
| `openxdr_temporal_skipped_total` | Counter，`reason` | 时序检测未覆盖的事件数 | `server/internal/telemetry/metrics.go:39` |
| `openxdr_events_published_total` | Counter，`source` | 发布到处理管线的事件数 | `server/internal/telemetry/metrics.go:40` |
| `openxdr_events_processed_total` | Counter，`source`、`duplicate` | 处理完成的事件数 | `server/internal/telemetry/metrics.go:41` |
| `openxdr_pipeline_failures_total` | Counter，`stage` | 处理管线失败数（`publish`/`process`/`decode`/`poison` 等） | `server/internal/telemetry/metrics.go:42` |
| `openxdr_alerts_created_total` | Counter，`source` | 新建告警数 | `server/internal/telemetry/metrics.go:43` |
| `openxdr_event_processing_seconds` | Histogram，`source` | 单事件处理耗时 | `server/internal/telemetry/metrics.go:44` |
| `openxdr_event_batch_seconds` / `openxdr_event_batch_size` | Histogram | 整批入库事务耗时 / 每批事件数（1..128 桶） | `server/internal/telemetry/metrics.go:45`、`server/internal/telemetry/metrics.go:46` |
| `openxdr_queue_pending_messages` | Gauge，`shard` | JetStream 分片待处理消息（`NumPending+NumAckPending`） | `server/internal/telemetry/metrics.go:47` |
| `openxdr_queue_sample_timestamp_seconds` | Gauge，`shard` | 分片最近成功采样时间（0 表示未成功） | `server/internal/telemetry/metrics.go:48` |
| `openxdr_queue_replicas_unhealthy` | Gauge | 事件流不在同步状态的副本数（流 leader 不可达时按全部副本计） | `server/internal/telemetry/metrics.go:49` |
| `openxdr_archive_dedup_failopen_total` | Counter，`stage` | 冷归档判重 fail-open 的事件数（`boundary`/`lookup`） | `server/internal/telemetry/metrics.go:50` |
| `openxdr_collector_capability_problem_hosts` | Gauge，`capability`、`state`、`silent` | 在线、5 分钟内更新过快照、能力处于 `degraded`/`unavailable` 的主机数；抓取时现查库，查询失败只告警不让 `/metrics` 失败 | `server/internal/telemetry/collector_health.go:14`、`server/internal/telemetry/collector_health.go:33`、`server/internal/telemetry/collector_health.go:47` |
| `openxdr_integration_deliveries` / `_attempts_retained` / `_oldest_pending_seconds` / `_metrics_up` | Gauge，`status`/`result` | 保留期内投递与尝试数、最老 pending/sending 等待秒数、查询是否成功；`_metrics_up=0` 时其余指标可能缺失 | `server/internal/telemetry/integration.go:19`、`server/internal/telemetry/integration.go:39`、`server/internal/telemetry/integration.go:62` |
| `openxdr_integration_rate_limited_total` | Counter，`kind`（`all`/`write`/`events`/`backpressure`） | 集成 API 限流与背压拒绝数（进程内累计，重启清零）；`suricata:write`/`flows:write`/`av:write` 持续数据流不按请求数限流 | `server/internal/integration/service.go:31`、`server/internal/integration/service.go:279`、`server/internal/integration/service.go:286` |
| `openxdr_notify_configured` / `_pending_incidents` / `_consecutive_failures` / `_last_success_timestamp_seconds` | Gauge | 推送目标是否配置、需人工处理且创建超 15 分钟未推送的事件数、两档连续失败次数的较大值、最近成功时间；抓取时现查库 | `server/internal/notify/health.go:197`、`server/internal/notify/health.go:199`–`server/internal/notify/health.go:202` |
| `openxdr_audit_sealed_seq` | GaugeFunc | 审计链已封存最大编号（3s 超时查询）；仅启用审计链时注册 | `server/main.go:979`、`server/main.go:980` |

`CollectorHealth`、`IntegrationQueue`、`notify.HealthCollector` 都在抓取时查库，因此每个节点上报的是同一份数据库快照，换 leader 后不会残留旧值（`server/internal/telemetry/collector_health.go:23`、`server/internal/notify/health.go:189`）。

## 10. 基础设施小包

| 包 | 位置 | 机制要点 | 使用方 |
|---|---|---|---|
| `cluster` | `server/internal/cluster/leader.go` | advisory lock 单活（`RunLeader`）、短操作串行（`WithLock`）、只连可写主库（`OpenDB`） | `main.go` 全部单活任务与迁移锁 |
| `eventbus` | `server/internal/eventbus/bus.go`、`server/internal/eventbus/batch.go` | 单机直连与 JetStream 分片队列、批消息、毒消息隔离、积压采样 | `main.go`、`grpcsvc`、`syslog`、`authentik`、`integration` |
| `telemetry` | `server/internal/telemetry/metrics.go`、`collector_health.go`、`integration.go` | Prometheus 指标与两个现查 collector | `main.go`、`ingest` |
| `natsretry` | `server/internal/natsretry/retry.go:12`、`server/internal/natsretry/retry.go:21` | 有界退避：`Default = {First:100ms, Max:1s, Budget:5s}`（`server/internal/natsretry/retry.go:17`）；仅当 `undelivered(err)` 为真且下一次尝试不超预算才重试；预算耗尽返回最后一次真实错误 | `eventbus` 发布、`response.NATSRouter` 投递 |
| `worklimit` | `server/internal/worklimit/limit.go:13`、`server/internal/worklimit/limit.go:18` | 有界等待 + 并发限制：admitted 容量 = active+waiting，排队可被 ctx 取消，满员返回 `ErrBusy`（`server/internal/worklimit/limit.go:9`） | 报告 PDF 渲染 `worklimit.New(2, 8)`（`server/internal/report/report.go:28`） |
| `clockskew` | `server/internal/clockskew/clockskew.go:24`、`server/internal/clockskew/clockskew.go:28` | 墙钟偏斜容差 `Max = 5s`，只用于“本轮/本会话下界”和“不晚于现在上界”；`DBNow` 用 PostgreSQL `clock_timestamp()` 取统一时钟（`server/internal/clockskew/clockskew.go:38`）；安全因果门禁不放宽 | `response.Hub`、`findingreview`、`closurereview`、`agentchat` |
| `redact` | `server/internal/redact/redact.go:11`、`server/internal/redact/redact.go:31` | 只认格式明确的凭据：URL userinfo、`gh*`/`glpat-`/`xox*` token、`AKIA…`、`sk-…`、平台 `oxe_…`、`--password=…` 类长选项，替换为 `***`；宁可漏抹不改坏文本 | `server/internal/grpcsvc/sanitize.go:18`、`server/internal/syslog/server.go:234`、`server/internal/commandreview/evidence.go:24` |
| `realip` | `server/internal/realip/realip.go:18`、`server/internal/realip/realip.go:42` | 可信代理 CIDR 解析；从右向左取第一个不可信 XFF 跳，非地址即放弃 | `main.go` HTTP 外层中间件 |
| `incidentstate` | `server/internal/incidentstate/events.go:18`–`server/internal/incidentstate/events.go:21`、`server/internal/incidentstate/events.go:40` | 与 incident 修改同事务记录对外联动事件（`incident.created`/`triaged`/`evidence_updated`/`status_changed`），递增 `integration_revision` 并写 `integration_events`（`server/internal/incidentstate/events.go:70`）；无归属证据以空 UUID 标记 | `correlate`、`triage`、`api`、`integration`、`closurereview`、`attemptoutcome` 等 |
| `incidentwork` | `server/internal/incidentwork/work.go:33`、`server/internal/incidentwork/work.go:112`、`server/internal/incidentwork/predicates.go:26` | 服务端自治责任与跟进预算：`MaxAttempts=3`、`FollowupDelay=6h`（`server/internal/incidentwork/work.go:19`、`server/internal/incidentwork/work.go:20`）；`EvidenceKey` 取创建/证据/加急时间最大值；`Due` 只匹配仍对应已研判快照、未超预算的 AI 跟进；人工接管/锁定转为 human | `triage`、`closurereview`、`attemptoutcome`、`suppressclose`、`assetretire` |
| `graphqueue` | `server/internal/graphqueue/queue.go:20`、`server/internal/graphqueue/queue.go:48`、`server/internal/graphqueue/queue.go:98`、`server/internal/graphqueue/queue.go:151` | 已入库待物化的 4001/5001/5020 事件队列 `assetmap_queue`；投递模式存 `settings`（`assetmap.delivery`：`legacy`/`requested`/`queue`）；`Activate` 用 `LOCK TABLE events IN SHARE ROW EXCLUSIVE`（`server/internal/graphqueue/queue.go:123`）衔接旧游标；`Ack` 删除已物化条目；events 删除触发器自动释放 | `ingest.Processor` 接入事务内 `Capture`（`server/internal/ingest/processor.go:272`）、`assetmap.Engine` |
| `flowinput` | `server/internal/flowinput/flow.go:35` | ntopng/nProbe 标签 JSON 归一化：校验源地址/协议/端口/epoch 时间（`server/internal/flowinput/flow.go:75`、`server/internal/flowinput/flow.go:98`），`IN_*`→`bytes_out`、`OUT_*`→`bytes_in` 等映射（`server/internal/flowinput/flow.go:103`），Raw 重编码按键排序保证重传幂等（`server/internal/flowinput/flow.go:113`） | `integration` flows 接口 → `ingest.FlowEnvelope`（`server/main.go:1596`） |
| `authevents` | `server/internal/authevents/authevents.go:46`、`server/internal/authevents/authevents.go:77` | 认证失败族（3002、syslog sshd 100001）在接入事务内物化到 `auth_events`（`server/internal/authevents/authevents.go:48`）与 `auth_attempt_closures`（`server/internal/authevents/authevents.go:62`）；`settings` 记录 `auth_events.recorded_since`（`server/internal/authevents/authevents.go:22`）；`janitor` 按保留期 `Prune`（`server/internal/authevents/authevents.go:130`） | `ingest.Processor`、`attemptoutcome`、`janitor` |
| `authfields` | `server/internal/authfields/source_ip.go:13`、`server/internal/authfields/source_ip.go:42`、`server/internal/authfields/source_ip.go:72` | 只从已知认证字段或严格 sshd 格式（`server/internal/authfields/source_ip.go:25`）提取来源 IP；`PeerIP` 对 3002/100001/4001 inbound 取受害方对端；取不到返回空串，不归并到“未知来源” | `authevents`、`attemptoutcome`、`correlate`、`ingest`、`containment` |
| `testdb` | `server/internal/testdb/testdb.go:33`、`server/internal/testdb/testdb.go:63`、`server/internal/testdb/testdb.go:118` | 仅 `integration` 构建标签；每个测试清空 public 下全部表并拆残留 `events_a*` 分区（`session_replication_role=replica` 暂停外键与触发器，`server/internal/testdb/testdb.go:37`）；schema 指纹不变时跳过迁移（`server/internal/testdb/testdb.go:69`） | 各包集成测试 |

## 11. 失败策略、边界与限制

- **启动即失败（fail-fast）**：数据库/schema、`DISPLAY_TZ`、规则加载、内置良性链同步、admin 初始化、AI 运行时与 Solaris 表面注册、`HOST_CREDENTIAL_KEY` 格式、`RESPONSE_ENABLED=true` 但缺 `COMMAND_SIGNING_KEY_FILE`（`server/main.go:1774`）、TLS 只配一半、`TRUSTED_PROXIES` 非法、`SYSLOG_TRUSTED_RELAYS` 非法、`DECEPTION_ENABLED`/`CONTAINMENT_ENABLED`/`CONTAINMENT_SCOPE` 非法、`MAINTENANCE_WINDOW`/时区非法、`PI_QUERY_DATABASE_URLS` 非法 JSON、`INTEGRATION_WEBHOOK_ALLOW` 非法、`QUEUE_*` 越界或与现有流不一致、NATS/路由连接失败——均 `os.Exit(1)`。
- **降级而非退出**：`aiskills` 初始化失败跳过按需 Skill；`NewSessionNodeRouter` 失败降级单机本地直调（`server/main.go:285`）；冷归档读建表失败按“没有冷层”运行（`server/main.go:1487`）；冷归档判重读不到边界 fail-open（`server/main.go:1168`）；离线 IP 库缺失只告警；`INTEL_SOURCES` 未配时目录同步仍建身份图；`HOST_CREDENTIAL_KEY` 缺失时集成 API 返回 503、出站投递只维护本地队列（`server/main.go:1753`）；未配 `NATS_URL` 走单机直连；`SYSLOG_ADDR` 为空 syslog 不启用；`AUTHENTIK_*` 不完整不接入。
- **`RESPONSE_ENABLED` 闸门**：未开启时 `response.Hub` 拒绝下发，`containment` 不启动、改起 `command-verification`；`maintenance` 需响应开启才启动（`server/main.go:1241`）；`ISOLATION_ALLOW` 为空时主机隔离会被 agent 拒绝（`server/main.go:1704`）。
- **单活依赖独占连接**：每个取得租约的节点长期占一条数据库连接；`DB_MAX_OPEN_CONNS` 必须覆盖 `leaderLeases + QUEUE_SHARDS + 32`，多节点时各节点上限之和不得超过 PostgreSQL `max_connections`（`server/main.go:487`）。增删单活任务需同步 `leaderLeases`（`server/main.go:478`）与测试。
- **租约切换窗口**：`RunLeader` 每 5 秒 ping 租约连接，连接失效即取消任务并等待其他节点 5 秒轮询接管；切换期间存在最多数秒的空窗，任务循环都需幂等。`WithLock` 的解锁超时 5 秒，网络半开时不会无限阻塞停机（`server/internal/cluster/leader.go:12`）。
- **分片顺序**：JetStream 每分片 `MaxAckPending(1)`，同一分片串行消费；同资产事件按 `PartitionKey` 落入同一分片，批消息只能合并同 `PartitionKey` 的相邻事件。连接器通道同样串行，但不按资产分开。`QUEUE_BATCH_SIZE` 默认 1，开启批消息后旧节点退出前需保持 1。
- **优雅退出时限**：HTTP 排空、会话等待、调度器收尾与 gRPC 优雅停止共享 15 秒 `shutdownCtx`（`server/main.go:1654`）；超时后强制停止 gRPC，用量落库最多等 10 秒，JetStream Drain 最多等 10 秒。调度器被打断的运行依赖 `stop_grace_period: 30s` 记成 `interrupted`。
- **指标抓取隔离**：`collectorHealth`、`integrationQueue`、`notify.healthCollector` 查询失败只记日志、跳过本次指标，不让整个 `/metrics` 失败（`server/internal/telemetry/collector_health.go:47`、`server/internal/notify/health.go:218`）。
- **欺骗引擎控制通道**：`StartDeceptionHost` 仅支持 Linux，socket 权限 0600、目录 0700；已存在且非 socket 或 socket 被占用时启动失败（`server/internal/api/deception_host.go:24`、`server/internal/api/deception_host.go:30`）。

## 12. 源码地图

| 路径 | 职责 |
|---|---|
| `server/main.go` | 进程入口、启动顺序、全部 `start*`/`register*`、`publicMux`、`serveUntilDone`、`leaderLeases` |
| `server/pool_test.go` | `TestLeaderLeasesMatchMain` 核对单活任务数与连接池余量 |
| `server/http_routing_test.go` | `publicMux` 免登录/鉴权路由与 `register*Routes` 归属测试 |
| `server/internal/cluster/leader.go` | `RunLeader`、`WithLock`、advisory lock 释放超时 |
| `server/internal/cluster/open.go` | `OpenDB` 只连可写主库 |
| `server/internal/eventbus/bus.go` | `Direct`、`JetStream` 流配置、分片消费者、毒消息、采样、`Ready`/`Close` |
| `server/internal/eventbus/batch.go` | 批发布/解码与单事件兼容 |
| `server/internal/telemetry/metrics.go` | 管线/队列/归档指标与 `/metrics` Handler |
| `server/internal/telemetry/collector_health.go` | 采集能力降级主机指标（现查库） |
| `server/internal/telemetry/integration.go` | 集成投递队列指标（现查库） |
| `server/internal/grpcsvc/tls.go` | gRPC mTLS 选项与三变量校验 |
| `server/internal/grpcsvc/identity.go` | 证书用途/主机绑定、拦截器、keepalive |
| `server/internal/grpcsvc/agent.go`、`server/internal/grpcsvc/sensor.go` | 事件流上报与批冲刷 |
| `server/internal/grpcsvc/sanitize.go` | 入库前剥 NUL 与凭据脱敏 |
| `server/internal/response/hub.go`、`server/internal/response/router.go` | 响应 Hub、NATS 跨节点指令/在线路由 |
| `server/internal/syslog/server.go` | syslog UDP/TCP 监听、队列与事件发布 |
| `server/internal/auth/auth.go`、`server/internal/auth/csrf.go` | 会话认证、角色门槛、跨源保护、admin 初始化 |
| `server/internal/api/api.go`、`server/internal/api/deception_host.go`、`server/internal/api/deception_config.go` | 控制台路由、欺骗引擎控制通道、诱饵开关门控 |
| `server/internal/enroll/dist.go`、`server/internal/enroll/http.go`、`server/internal/enroll/enroll.go` | 安装包分发、免登录接入端点、接入配置 |
| `server/internal/notify/health.go`、`server/internal/integration/service.go` | 通知健康指标、集成限流指标 |
| `server/internal/natsretry/retry.go`、`server/internal/worklimit/limit.go`、`server/internal/clockskew/clockskew.go`、`server/internal/redact/redact.go`、`server/internal/realip/realip.go` | 有界重试、并发限制、数据库时钟与偏斜容差、凭据脱敏、可信代理还原 |
| `server/internal/incidentstate/events.go`、`server/internal/incidentwork/work.go`、`server/internal/graphqueue/queue.go`、`server/internal/flowinput/flow.go`、`server/internal/authevents/authevents.go`、`server/internal/authfields/source_ip.go`、`server/internal/testdb/testdb.go` | 联动事件、自治责任、图谱队列、流量输入、认证事件物化、来源 IP 提取、集成测试库 |
| `./docker-compose.yml:34`、`./docker-compose.yml:157`、`./docker-compose.yml:158` | server 停机宽限 30s、HTTP 8080 与 gRPC 8081 端口映射 |
