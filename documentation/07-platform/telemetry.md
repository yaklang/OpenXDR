# 匿名使用遥测（用户同意的数据上传）

OpenXDR 可选地向项目方（或用户自建）的接收端上传**脱敏后的使用数据**，用于审计产品行为、发现误报与漏报、改进规则与采集健康。核心约束只有两条：**用户明确同意**（默认关、按层勾选、整装级配置、仅 admin 可改、随时撤销）与**脱敏**（结构化字段假名化 + 文本白名单清洗 + 发送前自检，不过检整条丢弃）。

> 基线：v0.7.0（2026-12-16）。相关：[REST API](api.md)、[认证与安全](security.md)、[队列与可观测性](cluster.md)、[工具与发版](tooling.md)、[事件模型](../01-overview/events.md)、[数据模型](../01-overview/data-model.md)、[控制台](console.md)、[凭据脱敏 `redact`](../../server/internal/redact/redact.go)。

## 1. 目标与原则

| 原则 | 落地方式 |
|---|---|
| 默认关闭 | 未保存过 `settings` 键 `telemetry` 时 `enabled=false`，不采集、不上传、不发任何网络请求 |
| 用户同意 | 控制台「系统设置 → 匿名遥测」按层勾选，保存即记同意时间与操作者，并随载荷记录文案版本 `consentVersion`（当前 `1`）；当前代码在版本变化时只补默认值、不自动停用，改同意文案时需在发布说明里提示管理员重新确认（`server/internal/telemetry/upload/store.go:133-167`） |
| 整装级 + admin | 配置存在 `settings` 表（`server/ent/schema/setting.go`），全安装共用；写接口走 `/api/settings/` 前缀的 admin 门槛（`server/internal/auth/auth.go:47-50`） |
| 可撤销 | 「撤销并忘记」清空层勾选、重新生成 `installId`、轮换 `installSalt`（`saltVersion+1`），并尽力通知接收端删除该安装的数据；旧令牌全部失效，跨安装不可关联 |
| 可预览 | 保存前或撤销前可请求 `POST /api/settings/telemetry/preview`，看到**载荷 JSON** 与字节数；字段、层与清洗规则同真实上传，但每次重新构建，`batchId`、时间与抽样当日变化会不同；从未开启过时还没有安装盐，预览用一次性随机盐，令牌值与之后真正上传的不同 |
| 自建接收端 | 仓库内 `server/cmd/telemetryd` 可独立部署，端点可在控制台或 `TELEMETRY_ENDPOINT` 配置 |
| 失败不影响主业务 | 采集/上传失败只记 `telemetry_uploads` 与日志，不阻断任何检测、研判、响应 |
| 拿不准就丢 | 文本样本清洗后过自检；任何一条命中残留敏感模式就**整条丢弃**并计数，绝不带病上传 |

**7 个可勾选层**（`tiers` 键，层之间独立，未勾选的层不出现在载荷里）：

| 层 key | 中文名 | 内容 |
|---|---|---|
| `profile` | 安装画像 | 版本、部署形态、功能开关、资产/规则规模、模型配置（模型名原样） |
| `detection` | 检测与研判 | 漏斗、规则命中与结案分布、研判运行、工具调用、结论与降级、准确率交叉表、抑制/自动化/结案复核/待办 |
| `response` | 响应与自治 | 指令、审批、AI 审计员、硬拒绝、exec 闸门、遏制、常设规矩、修复动作、待答问题、任务会话、集成投递、诱饵 |
| `collection` | 采集健康 | 采集能力状态、sensor 状态、失联/健康问题、摄入失败 |
| `ai_usage` | AI 用量 | `ai_usages` 按日 × 用途 × 模型 |
| `structured_samples` | 结构化样本 | 告警特征、结论摘要、命令形状；标识符全部假名化；每类每日 ≤20 条 |
| `text_samples` | 脱敏文本样本 | 告警 detail、研判文本、命令 cmd/stdout/stderr、原始事件 raw、待办/抑制/提问文本；每类每日 ≤20 条 |

**模型名原样上传**（用户决定）；**`eventRaw` 覆盖全部 11 个 `class_uid`**（见 §4.9，按类白名单裁剪）；**样本封顶统一为每类每日 20 条**（见 §4.8、§4.9）。

## 2. 总体架构与数据流

```
控制台 SettingsPage「匿名遥测」标签
   │ GET/PUT /api/settings/telemetry  ──▶ server/internal/api/telemetry.go
   │ POST   /preview | /upload-now | /forget
   ▼
server/internal/telemetry/upload
   ├─ Store   settings 键 "telemetry"：enabled / tiers / endpoint / installId / salt（Vault 加密）/ saltVersion / consent
   ├─ Service build（按层查询数据库 → payload.Payload，含分桶、假名、清洗、自检、抽样封顶）
   │          Upload（gzip JSON → POST <endpoint>，写 telemetry_uploads，幂等 batchId）
   │          Run（leader 租约 "telemetry-upload"，每 10 分钟检查：开启且昨日未成功则补传）
   ├─ payload 类型、JSON Schema、ScrubText、SelfScan、Validate、金丝雀测试
   └─ EnsureSchema：telemetry_uploads 表
   ▼
接收端 server/cmd/telemetryd（项目方或用户自建）
   POST   /v1/batches            gzip/JSON，schema 校验，batchId 幂等
   DELETE /v1/install/{installId}  撤销时删除该安装的全部数据
   GET    /healthz
```

单活上传：`cluster.RunLeader(ctx, db, "telemetry-upload", svc.Run)`（`server/internal/cluster/leader.go:38`），`leaderLeases` 由 34 增为 35（`server/main.go:478`、`server/pool_test.go:10-17` 会核对）。任一节点保存同意后，持有租约的节点在下一轮（≤10 分钟）或用户点「立即上传」时发出。

## 3. 同意与设置

`settings` 表键 `"telemetry"`，JSON 结构：

| 字段 | 类型 | 说明 |
|---|---|---|
| `enabled` | bool | 总开关；默认 `false` |
| `tiers` | string[] | 勾选的层，必须是 §1 七层子集；`enabled=true` 时至少一层 |
| `endpoint` | string | 接收地址；空用 `TELEMETRY_ENDPOINT`。不内置接收地址，两者都为空时拒绝开启 |
| `installId` | uuid | 安装随机 ID；首次保存时生成，撤销后重新生成 |
| `saltVersion` | int | 假名盐版本；初始 1，每次撤销 +1 |
| `saltSealed` | []byte | 32 字节 `installSalt` 经 `HOST_CREDENTIAL_KEY` 的 AES-256-GCM Vault 封装（`server/internal/hostimport/vault.go:21`、`server/internal/hostimport/vault.go:59`，AAD 绑定 `"setting:telemetry:salt"`）；**永不上传** |
| `consentVersion` | int | 同意文案版本，当前 `1` |
| `grantedAt` | RFC3339 | 最近一次开启/更新的时间 |
| `grantedBy` | string | 操作者用户名（来自 `audit.Actor`） |
| `lastUploadAt` / `lastBatchID` / `lastStatus` / `lastError` | — | 最近一次上传结果，供界面展示 |

**Vault 依赖**：开启遥测需要 `HOST_CREDENTIAL_KEY`（安装编排已默认配置，见 `deploy/install/docker-compose.yml`）。未配置时 `PUT` 返回 400（「未配置 HOST_CREDENTIAL_KEY，无法启用遥测」），`GET` 返回 `vaultAvailable=false`；不降级为明文存盐。

**接口**（全部 admin，`/api/settings` 前缀已有门槛）：

| 方法与路径 | 请求 | 响应 |
|---|---|---|
| `GET /api/settings/telemetry` | — | `View`：state 全部字段（不含盐）、`vaultAvailable`、`tiers` 定义（key/中文名/说明/样本封顶）、`defaultEndpoint`、`lastUpload` |
| `PUT /api/settings/telemetry` | `{enabled, tiers, endpoint}` | 校验层集合与 endpoint（http/https；用 `upload.IsMetadataHost` 禁云元数据地址：链路本地段含 `169.254.169.254` 与 `fe80::/10`、`100.100.100.200`、`fd00:ec2::254`、`metadata.google.internal`，`server/internal/telemetry/upload/store.go:226-238`）→ 保存 → 审计 `telemetry_consent_granted`（从关到开）/ `telemetry_consent_updated`（开着改层）/ `telemetry_consent_revoked`（开到关）；返回新 `View` |
| `POST /api/settings/telemetry/preview` | `{tiers}`（空用已保存层；不读 endpoint） | 构建**不落库、不上传**的载荷：`{payload, bytes, stats}`；用于保存前核对确切内容 |
| `POST /api/settings/telemetry/upload-now` | — | 立即上传最近一个完整 UTC 日（昨日）；返回 `{batchId, status, httpStatus, bytes, error}`；未开启返回 400 |
| `POST /api/settings/telemetry/forget` | — | 撤销 + 轮换盐 + 换 `installId` + 清 `telemetry_uploads` + 尽力 `DELETE <endpoint 去掉 /v1/batches>/install/<旧installId>`；审计 `telemetry_consent_revoked`（detail 标 `forget=true`）；返回新 `View` |

审计动作固定为 `telemetry_consent_granted`、`telemetry_consent_updated`、`telemetry_consent_revoked`（`audit.Log`，target `telemetry`；detail 只记层名与开关，不记 endpoint 查询串）；`upload-now` 另记 `telemetry_uploaded`（detail 为 `batchId`、`status`、`bytes`，成功失败都记）。

## 4. 载荷结构

`schemaVersion = 1`。顶层 `envelope` 始终存在；`tiers` 只含已勾选层。日期一律 UTC `YYYY-MM-DD`；聚合窗口 `window.from..window.to` 为最近一个完整 UTC 日（昨日）；样本层同样只取该日。

### 4.1 公共约定：分桶与假名

分桶标签（`payload` 包统一函数，聚合层只出现标签，不出现原始计数/时长/令牌数）：

| 记法 | 取值 |
|---|---|
| `B_count` | `"0"`, `"1"`, `"2-10"`, `"11-100"`, `"101-1000"`, `"1001-10000"`, `"10001+"` |
| `B_ms` | `"<100"`, `"100-500"`, `"500-2000"`, `"2000-10000"`, `"10000-60000"`, `"60000-300000"`, `">=300000"` |
| `B_tok` | `"<1k"`, `"1k-10k"`, `"10k-100k"`, `"100k-1M"`, `">=1M"` |
| `B_conf` | `"0-20"`, `"21-40"`, `"41-60"`, `"61-80"`, `"81-100"` |
| `B_ratio` | `"0"`, `"1-10%"`, `"11-50%"`, `"51-90%"`, `"91-99%"`, `"100%"` |

假名令牌：`<kind#16位hex>`，`hex = HMAC-SHA256(installSalt, kind + "\x00" + 规范化值)[:8]`。同一安装内同一实体跨天稳定；不同安装 salt 不同，不可跨安装关联。规范化在 HMAC 之前完成（主机名小写去尾点、IP 用 `netip.Addr.Unmap().String()`、路径统一 `/` 并 `Clean`、邮箱/哈希小写等，详见 §6.1）。

### 4.2 `envelope`

| 字段 | 类型 | 说明 / 来源 |
|---|---|---|
| `schemaVersion` | int | `1` |
| `batchId` | uuid | 幂等键，每次构建随机生成；预览与「立即上传」各自构建，`batchId` 不同 |
| `installId` | uuid | 设置中的安装 ID |
| `sentAt` | RFC3339 | UTC 发送时刻 |
| `window.from` / `window.to` | date | 聚合窗口（含首尾） |
| `server.version` | string | `main.version`（构建时 `-ldflags -X main.version=<tag>`），否则 `OPENXDR_VERSION` 环境变量，再否则 `dev` |
| `server.build` | `release` \| `dev` | version 非空且非 `dev` 即 `release` |
| `server.commit` | string | `debug.ReadBuildInfo()` 的 `vcs.revision` 短提交；无则 `""` |
| `server.goVersion` / `os` / `arch` | string | `runtime.Version()` / `GOOS` / `GOARCH` |
| `server.deployment.mode` | `standalone` \| `cluster` | `NATS_URL` 非空即 `cluster`（`server/main.go:399`） |
| `server.deployment.queueShards` | int | `QUEUE_SHARDS`（默认 32） |
| `consent.version` | int | `consentVersion` |
| `consent.tiers` | string[] | 本次载荷包含的层（按七层固定顺序） |
| `consent.grantedAt` | RFC3339 | 同意时间 |
| `consent.grantedByRole` | string | 固定 `admin` |
| `pseudonym.saltVersion` | int | 盐版本（不传盐） |
| `stats.bytes` | int | 未压缩 JSON 字节数（构建后回填；`Validate` 允许 `0` 时由发送端填） |
| `stats.samplesDropped` | `{selfScan, truncated, capped}` → int | 本地丢弃计数：自检不过、超长截断、超封顶 |

### 4.3 `profile`（每批一次，当前快照）

| 字段 | 类型 | 说明 / 来源 |
|---|---|---|
| `features.responseEnabled` | bool | `RESPONSE_ENABLED` |
| `features.containmentEnabled` / `containmentScope` | bool / `lab`\|`production`\|`all`\|`""` | 自主响应开关与范围（`server/internal/containment/status.go:11-23`） |
| `features.aiTriage` / `aiChat` | bool | `aiconf.Config.Model` / `PiModel` 非空 |
| `features.deceptionEnabled` | bool | `decoy.Store` 生效开关（`server/internal/decoy/config.go:44`） |
| `features.notifyEnabled` / `notifyFormat` | bool / `generic`\|`dingtalk`\|`feishu`\|`wecom`\|`""` | 是否配置了推送目标与格式 |
| `features.selfwatch` / `archiveEnabled` | bool | 单活任务启动与否（`SELFWATCH_PATRONI_URL` 不决定开关：selfwatch 总是启动） / 冷归档读或写启用（`EVENT_ARCHIVE_READ=1` 或 `EVENT_ARCHIVE_DEDUP=1` 或已有归档数据；实现取环境变量开关） |
| `inventory.assetsTotal` / `assetsOnline` / `agentsWithHealth` / `sensors` / `groups` / `users` / `zones` / `integrations` | `B_count` | 资产与组织规模；`assetsOnline` 为 `silent_since IS NULL AND retired_at IS NULL AND parked_at IS NULL`；`sensors` 为 `sensor_seen IS NOT NULL AND retired_at IS NULL`；`agentsWithHealth` 为 `collector_health IS NOT NULL` |
| `inventory.agentVersions` | map[string]`B_count` | `agent_version` 原样分组（公开产物版本号），空串归 `""` |
| `inventory.assetTiers` | map[`lab`\|`production`\|`core`\|`""`]`B_count` | `response_tier` |
| `inventory.assetOS` | map[`linux`\|`windows`\|`other`]`B_count` | `os` 归一化 |
| `rules.builtinTotal` / `builtinEnabled` / `customTotal` / `customEnabled` / `temporalTotal` / `signalsTotal` | int | 规则规模（不传正文）：内置目录条数、启用数（总数减 `disabled`）、自定义规则条数与启用数、时序规则条数、信号规则条数 |
| `rules.disabledBuiltin` | `B_count` | 被禁用的内置规则数（`Overlay.Disabled()`，`server/internal/sigma/overlay.go:51`） |
| `scale.eventsPerDay` / `alertsPerDay` / `incidentsPerDay` | `B_count` | 近 7 日（含昨日）日均；`events` 用当日分区 `pg_class.reltuples` 估算（分区名 `events_pYYYYMMDD`，`server/internal/eventpart/partitions.go:44`），`alerts`/`incidents` 直接计数 |
| `scale.eventRetentionDays` | int | `RETENTION_DAYS`（默认 30） |
| `scale.archiveEnabled` | bool | 同 `features.archiveEnabled` |
| `ai.triageModel` / `piModel` | string | **模型名原样**；空表示未配 |
| `ai.fallbackModels` | string[] | 原样（去空、去重） |
| `ai.providerCount` | int | 0–4，启用的备用服务数 |
| `ai.protocol` | `chat-completions`\|`openai-responses`\|`anthropic-messages` | `aiconf.NormalizeProtocol` |
| `ai.reasoningEffort` | string | 枚举 `""`/`none`/`minimal`/`low`/`medium`/`high`/`xhigh`/`max` |
| `ai.contextWindow` / `maxOutputTokens` / `requestTimeoutSeconds` / `maxRetries` / `taskMaxRunning` | int | `aiconf.Config` 生效值 |
| `ai.ptrEnabled` / `vtAlertMin` | bool / int | |
| `ai.externalIntelKeysSet` | `{threatbook,vt}` → bool | 只传是否配置密钥 |
| `ai.solarisVersion` | string | `airuntime.SolarisAgentVersion()`（`server/internal/airuntime/runtime.go:46-52`） |

### 4.4 `detection`（按日；本批仅昨日一行/组）

**`funnel[]`**

| 字段 | 类型 | 来源 |
|---|---|---|
| `day` | date | |
| `events` | `B_count` | 昨日 `events` 估算/计数 |
| `eventsByClass` | map[class_uid]`B_count` | 11 类：`1001,1005,1007,2004,3002,4001,4003,5001,5020,201002,100001`（`documentation/01-overview/events.md:28-44`） |
| `eventsBySource` | map[source]`B_count` | `agent,sensor,syslog,suricata,ntopng,nprobe,connector` |
| `alertsRaw` / `alertsDedup` | `B_count` | `alerts` 行数 / `sum(count)`（按 `ts` 落昨日） |
| `incidentsCreated` | `B_count` | `incidents.created_at` 在昨日 |
| `incidentsClosed` / `incidentsFalsePositive` / `incidentsAuthorized` / `incidentsOpenAtEnd` | `B_count` | `resolved_at` 在昨日按 `status` 计数；`incidentsOpenAtEnd` 为昨日结束仍 `open/triaged` 的累计 |
| `closedByKind` | `{human,aiAdopted,aiAuto,system,external}` → `B_count` | 与 `/api/settings/ai/accuracy` 同口径（`server/internal/api/accuracy.go:47-63`）：`reviewed`→`human`，`adopted` 中 `resolved_by=system` 且 `resolution_source` 为 `ai_review`/`ops_session` 归 `aiAuto` 否则 `aiAdopted`；`auto`（`resolved_by=system` 且无 AI 来源）→`system`；`external`→`external` |

**`rules[]`**（昨日有告警或结案的规则各一行）

| 字段 | 类型 | 说明 |
|---|---|---|
| `day` | date | |
| `ruleId` | string | 内置/合成/时序/Suricata 原样（UUID、`xdr:*`、`temporal:*`、`suricata:<gid>:<sid>`）；自定义规则与连接器检测 `custom:<hmac16>`；情报规则 `intel:ip` / `intel:domain` / `intel:hash`（去掉 IOC 值） |
| `ruleKind` | `builtin`\|`custom`\|`synthetic`\|`temporal`\|`intel`\|`suricata`\|`connector` | |
| `severity` | 1–5 | |
| `alertsRaw` / `alertsDedup` / `suppressedHits` | `B_count` | 告警行数 / `sum(count)` / 被生效抑制挡下的命中（无直接计数时为 `"0"`） |
| `closedMalicious` / `closedFalsePositive` / `closedAuthorized` / `closedBenignAuto` | `B_count` | 关联到该规则告警的昨日结案：`closed` 且 `resolved_by<>system` / `false_positive` 且 `resolved_by<>system` / `authorized` / `false_positive` 且 `resolved_by=system` |

**`triageRuns[]`**

| 字段 | 类型 | 来源 |
|---|---|---|
| `day`, `model`（原样）, `trigger` | `initial,reopened,urgent,evidence,capability_upgrade_v5,autonomy_followup` | `triage_runs.trigger`（`server/internal/triage/runs.go:162-190`） |
| `status` | `succeeded`\|`failed`\|`interrupted`（`running` 不计） | `triage_runs.status` |
| `errorCode` | `""` 或 `lease_replaced,inference_timeout,inference_unreachable,canceled,timeout,context,model_or_verdict,persist` 或 `other` | `triage_runs.error_code`（`server/internal/triage/runs.go:257-280`、`server/internal/triage/engine.go:436-484`） |
| `runs` | `B_count` | 组内行数 |
| `durationMsP50` / `durationMsP95` / `modelMsP95` / `toolMsP95` | `B_ms` | 组内 `duration_ms`/`model_ms`/`tool_ms` 分位（`percentile_cont`） |
| `modelCalls` / `toolCalls` / `toolErrors` / `validationBounces` / `delegationCount` | `B_count`（组内均值） | |
| `inputTokens` / `outputTokens` / `cacheReadTokens` / `cacheWriteTokens` / `reasoningTokens` | `B_tok`（组内均值） | |

**`triageTools[]`**：`day, tool, calls, errors, truncated`（`tool` 取 `tool_details[].tool`，未知归 `unknown`；计数 `B_count`）。

**`verdicts[]`**：`day, model, verdict`（`malicious|suspicious|benign`）, `source`（`triage|retriage|enrichment|copilot_followup`）, `confidence`（`B_conf`）, `downgraded`（bool）, `downgradeSource`（`""|enrichment|copilot|adversarial|gate|other`；由 `verdict_revisions.downgrade_source` 与 `verdict_json` 的 `adversarial_downgraded`/`gate_downgraded` 映射）, `revisions`（`B_count`）。

**`accuracy[]`**：`day, scope`（`total|byModel|byRule`）, `key`（`""` / 模型名原样 / `ruleId` 同规则表）, 计数 `reviewed,aiBenign,missed,aiAlarm,falseAlarm,authorized,adopted,auto`（全部 `B_count`；口径同 `server/internal/api/accuracy.go:15-27`，按 `resolved_at` 落昨日）。

**`suppressions[]`**：`day, ruleId, status`（`active|disabled|proposed|rejected`）, `createdByKind`（`human|fp-stats|fp-stats-ai|builtin|api`）, `reviewedByKind`（`human|ai-reviewer|""`）, `matchedCount`（`B_count`）。`created_by` 以 `ai:` 开头归 `api`；`reviewed_by` 为 `commandgate.ReviewerActor` 归 `ai-reviewer`。

**`automation[]`**：`day, kind`（`ssh_automation|trusted_source|command_origin|healthcheck|automation_watch`）, `matchedAlerts`（`B_count`）, `createdByKind`（`auto|human`）, `revoked`（`B_count`）, `revokeCause`（`""|expired|manual|auto|other`）。由 `trusted_sources`（`origin`、`revoked_at`、`revoked_by`、`matched_count`）与 `alerts` 的 `automation_id`/`automation_watch`/`healthcheck` 聚合。

**`closureReview[]`**：`day, preset`（`contained|ops_session|benign|default`）, `approved`/`rejected`（`B_count`）, `rejectCode`（`not_approved,no_events,basis_coverage,empty_reason,weak_evidence,ops_session_empty,ops_key_ref_missing,ops_intent_ref_missing,benign_ref_missing,other`，由审计 `incident_closure_ai_reviewed` 的 `approved=`、`mechanism=`、`rejected=` 字段映射；`preset` 由 `mechanism` 与 `resolution_source` 推断）。

**`findings[]`**：`day, status`（`open|resolved|ignored`）, `severity`（`low|medium|high|critical`）, `workOwner`（`ai|human`）, `resolvedByKind`（`human|system|""`）, `count`（`B_count`）。

### 4.5 `response`（按日）

| 块 | 字段与枚举 |
|---|---|
| `commands[]` | `day, kind, status, issuedByKind, count, exitZero, truncated`；`kind`：`kill_process,isolate_host,unisolate_host,exec,block_network,unblock_network,quarantine_file,restore_file,disable_account,enable_account,isolate_container,unisolate_container,block_execution,unblock_execution,uninstall_agent,disable_sso_account,block_address,unblock_address,other`（`server/internal/response/hub.go:395-418`、`server/internal/containment/sso.go:14`）；`status`：`pending,sent,succeeded,failed,unsupported,unknown`（`server/internal/response/hub.go:425-434`）；`issuedByKind`：`auto,system,maintenance,human,unknown`；`exitZero`：`true,false,none`；计数 `B_count` |
| `approvals[]` | `day, origin`（`ai|human`）, `status`（`pending,approved,rejected,expired,cancelled,consumed`）, `decidedByKind`（`human,ai-reviewer,system,""`）, `async`（bool）, `count` |
| `aiReviews[]` | `day, verdict`（`approved|rejected`）, `failed`（bool，评审出错按拒绝）, `count`；来源审计 `approval_ai_reviewed`（`server/internal/commandgate/review.go:161-190`） |
| `hardDeny[]` | `day, rule, count`；稳定码：`delete_system_data,stop_agent,shutdown,clear_logs,flush_firewall,format_disk,other`（实现时在 `hardDenied` 旁加稳定 code，见 `server/internal/commandgate/review.go:26-57`） |
| `execGate[]` | `day, action`（`exec_requested,exec_issued,exec_denied,exec_unknown`）, `origin`（`ai|human|system`）, `count`（审计 detail 的 `origin=`，`server/internal/commandgate/gate.go:144-229`） |
| `containments[]` | `day, kind, state, role, decidedByKind, liftedByKind, reviews, count`；`kind` 同命令 17 种；`state`：`pending,active,expired,executed,lifted,held,skipped,failed,proposed,declined`（`server/ent/schema/containment.go:42`）；`role`：`source,victim,host,edge`；`decidedByKind`：`auto,human,other`（`decided_by` 为 `auto`/`system:false_positive` 等归 `auto`，其他非空归 `human`）；`liftedByKind`：`human,system:false_positive,auto,""`；`reviews` `B_count` |
| `containmentStatus` | `day, enabled, scope, ttlHours, maxPerHour, executedLastHour, heldLastHour, active, pending, tripped`（计数 `B_count`；取自 `containment.StatusOf` 当前值） |
| `standingRules[]` | `day, tier`（`auto,propose,human`）, `status`（`succeeded,failed,pending_approval,rejected,expired,queued_human,skipped`）, `count` |
| `repairActions[]` | `day, action`（`repair_action_issued,repair_action_denied,repair_action_reserved,repair_action_verified`）, `count`（审计 action 计数） |
| `questions[]` | `day, kind`（`owner,authorization,policy,permission`）, `subjectKind`（`key,ip,asset,domain,change,rule,fact`）, `status`（`open,answered,voided`）, `choice`（`grant,deny,claim,unknown,rule,decision,voided_resolved,auto_lookup,""`）, `answeredByKind`（`human|system|""`）, `count` |
| `tasks[]` | `day, status`（`running,succeeded,failed,interrupted,skipped`）, `count` |
| `sessions[]` | `day, kind`（`chat|task`）, `status`（`running,idle,succeeded,failed`）, `count` |
| `integrations[]` | `day, enabled, subscriptions, deliveriesPending, deliveriesFailed, deliveriesDead, attemptsOk, attemptsFailed`（计数 `B_count`；`integration_deliveries.status` 取 `pending,sending,delivered,dead`，`integration_attempts.result` 取 `delivered,dead,pending`） |
| `deception[]` | `day, kind`（`ssh,http,file,shell`）, `status`（`registered,revoked`）, `installState`（`idle,installing,installed,unconfirmed`）, `count` |

### 4.6 `collection`（按日）

| 块 | 字段 | 来源 |
|---|---|---|
| `capabilities[]` | `day, capability, state, pathKind, silent, hasReason, reasonKind, rebuilds, recoveries, hosts`；`capability`：`process,files,network,dns,auth,inventory,local-accounts,persist,kmod,powershell,software,ssh-keys`（`server/internal/grpcsvc/health.go:158-164`）；`state`：`active,degraded,unavailable,disabled,unknown`；`pathKind`：路径名白名单（`ebpf,netlink,poll,etw,fanotify,inotify,rdcw,afpacket,afxdp,other`）；`reasonKind`：`silence`\|`self_check`\|`other`（`reason` 含「活性」「静默」归 `silence`，其余非空 `other`）；`hosts` `B_count` | 昨日在线资产 `collector_health->'capabilities'`（`server/internal/telemetry/collector_health.go:14-19` 同口径） |
| `sensors[]` | `day, backend`（`afpacket,afxdp`）, `version`（原样）, `capabilityState`, `workers`, `workersAliveRatio`（`B_ratio`）, `kernelDrops`, `queueDrops`, `tlsBudgetExhausted`, `problem`（`""|capture_degraded|stale|other`）, `hosts` | `assets.sensor_health`/`sensor_version`/`sensor_problem`（`server/internal/liveness/health.go:220-243`、`server/internal/grpcsvc/sensor_control.go:81-100`） |
| `liveness` | `day, assetsSilent, assetsRetired, assetsParked, healthProblemHosts, clockSkewHosts, droppedEventsHosts, writeBlockedHosts`（全部 `B_count`） | `assets` 当前快照（`server/internal/liveness/health.go:45-97` 的问题键口径） |
| `ingest` | `day, processed, duplicates, failedDecode, failedPoison, failedProcess, droppedEvents`（全部 `B_count`） | 昨日进程内计数器（`telemetry.Metrics` 的 `Processed`/`Failed(stage)` 与 `droppedEvents`），每进程一份、重启清零；仅作量级参考 |

### 4.7 `ai_usage`（按日）

| 字段 | 类型 | 来源 |
|---|---|---|
| `day` | date | `ai_usages.ts` UTC 日 |
| `feature` | string | 白名单 `chat,task,triage,triage_eval,triage_adversarial,enrichment,enrichment_seed,fork_seed,review,suppress_review,finding_review,closure_review,command_review,containment,explain,annotate,host_import,probe`，其余归 `other` |
| `model` | string | **原样** |
| `calls` | `B_count` | `sum(calls)` |
| `input` / `output` / `cacheRead` / `cacheWrite` / `reasoning` | `B_tok` | `sum(...)` |

不传会话消息、prompt、工具参数。

### 4.8 `structured_samples`（默认关；每类每日封顶 20 条，带 `weight`）

**封顶与抽样**：对每个分组键（规则 / 模型 / 指令 kind）在昨日行里按 `(ts, id)` 排序，取前 20 条或等距抽样 20 条（确定性：按 `md5(id::text)` 排序取前 20，避免大表全扫）；`weight = 组内总数 / 实际条数`（保留 2 位小数）。总量再封顶：每类最多 2000 条（超出取前 2000 并计 `capped`）。未勾选 `text_samples` 时仍做假名，但不上传原文。

**`alertFeatures[]`**

| 字段 | 类型 | 假名/取值 |
|---|---|---|
| `day`, `ruleId`, `classUid`, `severity` | | `ruleId` 同 §4.4；`classUid` 取关联事件 `class_uid`，无则 `0` |
| `process.name` | string | 小写 basename；公开系统进程白名单保留（`bash,sh,dash,zsh,python,python3,cmd,powershell,pwsh,sshd,nginx,apache2,httpd,postgres,mysqld,redis-server,containerd,dockerd,systemd,java,node,curl,wget,sudo,su,login,cron,atd,perl,ruby,go`），其余 `proc:<hex>` |
| `process.parentName` | string | 同上 |
| `process.argvHash` | string | `argv:<hex>`（对完整 `cmd_line` 规范化后 HMAC）；`argvCount` int（按空白切分计数，上限 64） |
| `process.exeExt` | string | 扩展名白名单 `exe,dll,so,bin,sh,py,pl,rb,js,ps1,bat,cmd,vbs,jar,elf,ko,xz,service`，否则 `""` |
| `file.ext` / `file.depth` | string / int | 仅扩展名（白名单同上加 `conf,cfg,ini,yml,yaml,json,xml,txt,log,service,socket,desktop,lnk,reg`）与目录层级（`/` 或 `\` 计数，上限 32） |
| `network.proto` / `dstPort` / `dstScope` / `direction` | `tcp,udp,icmp,other` / 0–65535 / `private,public,loopback,cgnat,linklocal,multicast,other` / `in,out,unknown` | |
| `dns.queryType` / `queryHostHash` / `queryTld` | `A,AAAA,CNAME,TXT,PTR,MX,SRV,HTTPS,other` / `host:<hex>` / 公开后缀表或 `other` | |
| `auth.method` / `result` / `srcScope` | `password,publickey,kerberos,other,unknown` / `success,failure,other` / 同 `dstScope` | |
| `container.runtime` | `docker,podman,containerd,cri-o,lxc,qemu,nspawn,other` | |
| `matchedFields` | string[] | 规则命中的字段名（由规则 selection 字段路径映射到固定名，最多 8 个；未知丢弃） |
| `weight` | float | 抽样权重 |

**`verdictSamples[]`**：`day, verdict, confidence`（`B_conf`）, `model, responseTier`（`observe,contain,isolate,""`）, `actionCodes`（固定目录 `verify_source,collect_original_records,trace_process,inspect_history,inspect_baseline,monitor,preserve_evidence,review_closure,review_response,hunt_related`，`server/internal/triage/actions.go:15-26`）, `ruleIds`（同 §4.4）, `triageStatus`, `durationBucket`（`B_ms`）, `weight`。

**`commandSamples[]`**：`day, kind, issuedByKind, status, exitCodeBucket`（`0|nonzero|none`）, `cmdHead`（`{exe:<proc>, argc:int, flags:string[]}`：可执行名假名/白名单 + 参数个数 + 选项名列表（`-r`、`--force`，值不传，最多 8 个；短选项只留首字母，`-pSecret` 记为 `-p`，长选项取到 `=` 为止且只含字母数字和连字符））, `stdoutBytes` / `stderrBytes`（`B_count`）, `truncated`。

### 4.9 `text_samples`（默认关；每类每日封顶 20 条）

**封顶**：每分组（规则/模型/class_uid/指令 kind/待办状态等）每日 ≤20 条；`alertText` 按规则、`verdictText` 按模型、`eventRaw` 按 `classUid`、`commandText` 按 `kind`、`findingText` 按 `status`、`suppressionText` 按 `ruleId`、`questionText` 按 `kind`；每类总量上限 400 条（超出取前 400 并计 `capped`）。单条上限：title 200、summary 800、kill_chain 5×160、detail/cmd/stdout/stderr 各 512、raw 4096 字节（UTF-8 安全截断；截断计入 `truncated`）。每条都过 §6.2 清洗 + §6.3 自检，**自检不过整条丢弃**并计入 `selfScan`。

| 数组 | 字段 |
|---|---|
| `alertText[]` | `day, ruleId, severity, detailScrubbed` |
| `verdictText[]` | `day, verdict, model, titleScrubbed, summaryScrubbed, killChainScrubbed[], changeSummaryScrubbed, accuracyKind`（`missed|false_alarm|""`） |
| `commandText[]` | `day, kind, status, exitCodeBucket, cmdScrubbed, stdoutScrubbed, stderrScrubbed, truncated` |
| `eventRaw[]` | `day, classUid, source, rawScrubbed`（`raw` 按 §4.10 白名单裁剪后序列化为 JSON 字符串并清洗） |
| `findingText[]` | `day, status, severity, titleScrubbed, detailScrubbed` |
| `suppressionText[]` | `day, ruleId, status, reasonScrubbed` |
| `questionText[]` | `day, kind, subjectKind, choice, subjectScrubbed, contentScrubbed` |

### 4.10 `eventRaw` 覆盖全部 11 类与白名单

`eventRaw` 对每个 `class_uid` 每日取 20 条（按 `md5(id::text)` 取前 20），先按类裁剪 `raw` JSON 到白名单键，再序列化清洗；不在白名单的键丢弃：

| class_uid | 保留的 `raw` 键（裁剪后） |
|---|---|
| 1001 文件 | `activity_id, file.path(→清洗), file.ext/depth` 的等价结构：保留 `activity_id`、`file`（`path` 清洗后保留）、`process.name`、`process.file.path`、`container`、`task`（仅动作类型）、`wmi`（仅 `Class`/`Name` 等键名） |
| 1005 模块 | `activity_id, module.file.path(清洗), module.file.name` |
| 1007 进程 | `activity_id, process.pid, process.name, process.file.path(清洗), process.file.sha256(→hash 令牌), process.cmd_line(清洗), process.parent_process.{pid,name,file.path(清洗),cmd_line(清洗)}, process.exit_code, process.created_time, duration_ms, container.{runtime,uid,name(清洗),healthcheck}, login_session.{user(→user 令牌),src_ip(→ip 令牌),src_port,auth_method,key_type,key_fp(→keyfp 令牌)}, platform_command.uid, periodic.{count,window_ms}, message_number/message_total/script_path(清洗), task.{actions(清洗)}` |
| 2004 Suricata | `activity_id, metadata.product.name, metadata.observer(清洗), metadata.suricata_scope(清洗), src_endpoint.{ip(令牌),port}, dst_endpoint.{ip(令牌),port}, suricata.{event_type,timestamp,alert.{gid,signature_id,rev,severity,signature(清洗)},proto,flow_id,app_proto}` |
| 3002 认证 | `activity_id, event_id, log_name, status_id, status_code, status_detail, user.{name(→user 令牌),uid(→sid 令牌),domain(→domain 令牌)}, src_endpoint.{ip(令牌),port}, dst_endpoint.{ip(令牌),port}, service.name, session.uid, actor_user(→user 令牌), target_domain(→domain 令牌), target_server(清洗), process_name, group_name(清洗), log_cleared, policy_category, policy_subcategory, policy_changes, login_session.{user(令牌),src_ip(令牌),auth_method,key_type,key_fp(令牌)}` |
| 4001 网络 | `activity_id, connection_info.{direction,protocol_name,protocol_num,tcp_flags}, src_endpoint.{ip(令牌),port}, dst_endpoint.{ip(令牌),port,hostname(→host 令牌)}, process.{pid,name,file.path(清洗)}, container.{runtime,uid,name(清洗)}, platform_command.uid, duration_ms, traffic.{packets,bytes,packets_in,bytes_in,packets_out,bytes_out}, tls.{sni(→host 令牌),version,alpn,ja3_hash(→hash 令牌),ja3s_hash(→hash 令牌),handshake_only, cert.{subject(清洗),issuer(清洗),self_signed}}, http_request.{hostname(→host 令牌),url.path(清洗),user_agent(清洗)}, metadata.{product.name,observer(清洗),suricata_scope(清洗)}` |
| 4003 DNS | `activity_id, query.{hostname(→host 令牌),type,rcode_id}, answers[].{type,ip(→ip 令牌),rdata(→host 令牌),ttl}, src_endpoint.{ip(令牌),port}, dst_endpoint.{ip(令牌),port}, process.{pid,name,file.path(清洗)}, container.{runtime,uid,name(清洗)}, requester.ip(令牌)` |
| 5001 设备清单 | `activity_id, device.os(清洗), device.listening[].{proto,addr(→ip 令牌),port,process.{pid,name,file.path(清洗)}}, device.cloud.{provider,region(清洗),instance_id(→host 令牌),public_ip(→ip 令牌)}, device.local_accounts.{version,source,state,items[].{name(→user 令牌),uid,gid,shell}}, device.containers[].{runtime,uid,name(清洗)}` |
| 5020 软件清单 | `activity_id, os.{id,version_id}, manager, packages`（只保留前 50 项：`[name(清洗保留包名小写), version(保留), source, sourceVersion]`；包名视为公开软件标识，过清洗即可） |
| 201002 注册表 | `activity_id, reg_key.path(清洗), reg_value.{data(清洗),prev_data(清洗),changed}, user.{uid(→sid 令牌),name(→user 令牌)}` |
| 100001 应用日志 | `activity_id, severity_id, message(清洗, 512 字节), metadata.{product.name,log_name}, actor.process.pid, device.hostname(→host 令牌), facility, src_endpoint.ip(令牌), audit(仅白名单键 `type,arch,syscall,success,pid,ppid,uid,gid,exe(清洗),comm,key,res`)` |

白名单字段的字符串值一律过 `ScrubText`（清洗后再截断到上限）；数字/布尔保留。`rawScrubbed` 序列化后仍受 §6.3 自检约束。

## 5. 假名化（结构化字段）

规范化在 HMAC 之前；`token = HMAC-SHA256(installSalt, kind + "\x00" + canonical)[:8]` → `<kind#16hex>`：

| 原值类别 | 规范化 | 令牌 |
|---|---|---|
| 主机名 / FQDN / 域名 / SNI / DNS 查询 | 去尾点、小写、IDN 转 punycode；同时单独保留 `tld` | `host#…` |
| 用户名 / `DOMAIN\user` | 去域前缀、小写 | `user#…`（域另给 `domain#…`） |
| IP / CIDR | `netip.Addr.Unmap().String()`；CIDR 用 `Prefix.Masked().String()` | `ip#…`（CIDR 保留 `/prefix`） |
| MAC | 小写冒号格式 | `mac#…` |
| 绝对路径 | 统一 `/`、`filepath.Clean` | `path#…`（样本里可另给 `ext`/`depth`） |
| 文件哈希（SHA-256/MD5） | 小写 | `hash#…` |
| SSH 公钥指纹 | 原样 | `keyfp#…` |
| 容器 ID / 名称 | 小写 | `container#…` |
| 自定义规则 ID | 原样 | `custom#…` |
| 情报 IOC | 按 kind 聚合，值不上传 | `intel:ip` / `intel:domain` / `intel:hash` |
| 邮箱 | 小写 | `email#…` |
| Windows SID | 原样 | `sid#…` |
| 进程名（非白名单） | 小写 basename | `proc#…` |
| 命令行整体（`argvHash`） | 空白归一 | `argv#…` |

## 6. 文本脱敏

### 6.1 顺序

对原文（上限 16 KiB，超出先按 UTF-8 截断）按 §6.2 顺序执行；先凭据类（1–11）再实体类（12–22），最后 UTF-8 安全截断到各字段上限。每步替换结果不得被后续规则再次误改（令牌形如 `<kind#16hex>`，不含会被规则命中的字符）。

### 6.2 `ScrubText` 规则（22 条 + 已知主机名、已知用户名补充规则 22a / 22b）

| # | 类别 | 匹配 / 规则 | 替换 | 复用 |
|---|---|---|---|---|
| 1 | URL userinfo | `scheme://user:pass@` / `scheme://token@` | `scheme://user:***@` | `server/internal/redact/redact.go:18-19` |
| 2 | 平台/代码 token | `gh[pousr]_`、`github_pat_`、`glpat-`、`xox[abprs]-`、`oxe_`、`sk-(ant-)?` | 前缀 + `***` | `server/internal/redact/redact.go:21-27` |
| 3 | AWS AKIA | `AKIA[0-9A-Z]{16}` | `AKIA***` | `server/internal/redact/redact.go:22` |
| 4 | 长选项口令 | `--password\|passwd\|token\|secret\|api-key\|access-key[= ]value` | `--xxx=***` | `server/internal/redact/redact.go:27` |
| 5 | PEM/PGP 私钥块 | `-----BEGIN ... PRIVATE KEY-----` 至 END（含截断） | `[REDACTED]` | `server/internal/airuntime/trace.go:823` |
| 6 | Authorization/Cookie | `Authorization:`、`Bearer/Basic <token>`、`Cookie:` | `[REDACTED]` | `server/internal/airuntime/trace.go:825-828` |
| 7 | 键值口令（含中文） | `password=`、`"secret": "x"`、`DB_PASS=`、`密码：`、`令牌：` | 键 + `[REDACTED]` | `server/internal/airuntime/trace.go:829-830` |
| 7b | 无分隔符口令 | `密码是/为…`（一律替换）；`密码 `、`口令 `、`password `、`password is ` 后只隔空白时值须含数字或符号（`password for root`、`密码 错误` 不动） | 口令词 + `[REDACTED]` | 新增 |
| 8 | 命令行口令 | `mysql -p<pass>`、`sshpass -p`、`redis-cli -a`、`curl -u user:pass` | 口令 → `[REDACTED]` | `server/internal/airuntime/trace.go:831-837` |
| 9 | crypt 口令哈希 | `$1$ $5$ $6$ $y$ $2a/b/y$…` | `[REDACTED]` | `server/internal/airuntime/trace.go:838-840` |
| 10 | JWT | `eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+` | `<jwt#hex>` | 新增 |
| 11 | 高熵 token | 长度 ≥24、字符集 `[A-Za-z0-9+/_=-]`、香农熵 ≥3.5 bit/char 且含至少两类字符（排除纯数字版本号、UUID 与 `/` 开头的绝对路径，后者留给规则 20） | `<token#hex>` | 新增 |
| 12 | UUID | `[0-9a-fA-F]{8}-…-…-…-…` | `<uuid#hex>` | 新增 |
| 12b | 身份证号、手机号 | 18 位身份证（含出生日期与校验位形态）；`1[3-9]` 开头 11 位手机号，可带 `+86` | `<idcard#hex>`、`<phone#hex>` | 新增 |
| 13 | 邮箱 | 标准 email 正则 | `<email#hex>` | 新增 |
| 14 | IPv4 / IPv6 / CIDR | 合法八位组；v6 用 `netip.ParseAddr` 校验；保留 `/prefix` | `<ip#hex>` / `<ip#hex>/24` | 新增 |
| 15 | URL | `scheme://host[:port]/path[?q]` | `scheme://<host#hex>/<path#hex>`（query 只留参数个数 `?n=<k>`） | 新增 |
| 16 | FQDN | 至少一个点、TLD 在公开后缀表（`com,net,org,io,cn,ru,xyz,top,info,dev,local,internal,lan,corp,cloud,app,co,uk,de,jp,fr,us,edu,gov,mil,arpa,biz,me,tv,cc,site,online,store,tech,ai,sh`，内网常用的 `intra,intranet,localdomain,home,svc,test,lab,private,priv,int,office,example,invalid`，与 `xn--`） | `<host#hex>.<tld>` | 新增 |
| 17 | `user@host` / `sshd: user@pts/0` | 登录日志形态 | `<user#hex>@<host#hex>` / `sshd: <user#hex>@pts/0` | 新增 |
| 18 | Windows SID | `S-1-\d+(-[\d]+)+` | `<sid#hex>` | 新增 |
| 19 | `DOMAIN\user` | 反斜杠分隔两段（非路径盘符） | `<domain#hex>\<user#hex>` | 新增 |
| 20a | UNC 路径 | `\\server\share\…`（eventRaw 整段 JSON 清洗时反斜杠翻倍也认）；先于规则 19，免得 `server\share` 被拆成域账号、后半截路径漏掉 | `<path#hex>` | 新增 |
| 20 | 绝对路径 | `/...` 或 `X:\...`（含 `/home/<u>`、`/Users/<u>`、`C:\Users\<u>`） | `<path#hex>` | 新增 |
| 21 | MAC | `([0-9a-f]{2}:){5}[0-9a-f]{2}` | `<mac#hex>` | 新增 |
| 22 | 哈希/指纹/长 hex | 64 位 hex → `<hash#hex>`；`SHA256:...` → `<keyfp#hex>`；32+ hex → `<hash#hex>` | `<hash#hex>` / `<keyfp#hex>` | 新增 |
| 22a | 已知主机名（裸出现） | 采集前从资产表注入的主机名（`assets.hostname`，≤5000 个），规则同 22b；短主机名（`web01`、`WIN-DC01`）没有 TLD，规则 16 认不出，靠这条兜住（如 incident 标题 `规则 @ 主机名`）；先于 22b 执行 | `<host#hex>` | 新增 |
| 22b | 已知用户名（裸出现） | 采集前从库注入的账号名（`users.username` ∪ `events.username`，≤2000 个，小写、按长度降序）在自由文本中的整词出现（`\b` 边界、大小写不敏感） | `<user#hex>` | 新增 |

实体类替换的 `hex` 用同一个 `installSalt` 的 HMAC 令牌，与结构化字段同实体同令牌（`host` 在文本里也映射到 `host#…`）。清洗时 `%` 等 URL 编码先不还原（避免二次绕过）。已知用户名表由采集器在样本层开始时查询一次并注入 `Pseudonymizer.SetKnownUsers`（查询失败不阻断，其余上下文规则仍生效）；仅替换整词，未注入时原样保留。

### 6.3 自检（发送前逐条 + 整包）

对每条清洗后字符串扫描，命中即**丢弃该条样本**并计 `stats.samplesDropped.selfScan`：

| 检查 | 模式 |
|---|---|
| 私钥块 | `BEGIN [A-Z ]*PRIVATE KEY` |
| 已知 token 前缀 | `AKIA[0-9A-Z]{16}`、`gh[pousr]_`、`github_pat_`、`glpat-`、`xox[abprs]-`、`oxe_`、`sk-`、`eyJ` |
| 明文 IPv4/IPv6 | 合法地址正则（`netip.ParseAddr` 校验） |
| 邮箱 | email 正则 |
| 绝对路径（含用户名段） | `/home/...`、`/Users/...`、`[A-Z]:\\Users\\` |
| 键值敏感项 | `(?i)(password\|passwd\|secret\|token\|api[_-]?key\|authorization\|cookie\|private[_-]?key)\s*[:=]\s*\S+` 且值非 `***`/`[REDACTED]`/`<...>` |
| 残留 `user@host` / FQDN | 同清洗正则（兜底） |
| 无分隔符口令、身份证号、手机号、UNC 路径 | 同规则 7b / 12b / 20a |

整包额外检查（`Validate`）：不含 `installSalt` 原始字节的 base64/hex、不含 `BEGIN CERTIFICATE`、`schemaVersion=1`、层集合 ⊆ 七层、每个 `day` 等于 `window.to`、样本条数不超封顶。

**金丝雀测试**：构造含假主机名/用户名/IP/域名/邮箱/路径/密钥/JWT/SID 的库与样本，断言 `structured_samples` 与 `text_samples` 序列化后的 JSON 中这些原文一个都不出现；`ScrubText` 每条规则至少 3 正例 + 2 反例（如版本号 `1.2.3.4` 不误伤、`/usr/bin/ls` 不被当用户名）。

## 7. 采集实现

- `server/internal/telemetry/payload`：全部类型、分桶函数、`Pseudonymizer`、`ScrubText`、`SelfScan`、`Validate`、内嵌 `schema.json`（版本化 JSON Schema，供 `telemetryd` 校验）与金丝雀测试。
- `server/internal/telemetry/upload`：
  - `store.go`：`settings` 键 `"telemetry"` 读写、盐生成/封装/解开、`Forget` 轮换。
  - `service.go`：`build`（按层调用 `collect_*.go`，构建 `Payload` 并填 `stats`）、`Preview`、`Upload`、`UploadNow`、`Run`、`ForgetRemote`；`EnsureSchema` 建 `telemetry_uploads`。
  - 采集查询全部走 `SQL` 只读 `SELECT`（Postgres），表名见 §4 各表；规则/开关信息由 `main.go` 注入的函数/结构提供（不复制业务逻辑）。
  - 失败策略：**载荷必须完整可解析**——某层查询失败时整批失败（不写 `telemetry_uploads` 成功，`build` 返回「采集 <层> 层失败」，`server/internal/telemetry/upload/service.go:172`），下轮重试，避免把「查询失败」误报成「零告警」。单个样本自检失败只丢该条。
  - 采样确定性：`md5(id::text)` 排序；同日重跑同层得到相同样本（`batchId` 每次新生成）。
- `telemetry_uploads` 表（`EnsureSchema`，`CREATE TABLE IF NOT EXISTS`）：

```sql
CREATE TABLE IF NOT EXISTS telemetry_uploads (
  batch_id uuid PRIMARY KEY,
  window_from date NOT NULL,
  window_to date NOT NULL,
  tiers text[] NOT NULL,
  payload_sha256 text NOT NULL,
  bytes bigint NOT NULL,
  status text NOT NULL,            -- sent | failed
  http_status int NOT NULL DEFAULT 0,
  error text NOT NULL DEFAULT '',
  sent_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS telemetry_uploads_sent_at ON telemetry_uploads(sent_at);
```

- 上传：`POST <endpoint>`，`Content-Type: application/json`，`Content-Encoding: gzip`，`X-OpenXDR-Install: <installId>`，`X-OpenXDR-Schema: 1`，超时 30 秒，**不跟随重定向**（`server/internal/telemetry/upload/service.go:79`，避免 307/308 把整包与安装 ID 重发到别的主机）；2xx 记 `sent`，非 2xx/网络错误记 `failed` 并保留 `error`（截 500 字节，不含响应体全文）。`Run` 每 10 分钟：若 `enabled` 且昨日在 `telemetry_uploads` 无 `sent` 记录则构建上传；同一天失败不反复狂刷（间隔 ≥10 分钟由循环自然保证）。
- 环境变量：`TELEMETRY_ENDPOINT`（默认空；不内置接收地址，控制台也没填时不能开启）、`TELEMETRY_INTERVAL_SECONDS`（默认 600）、`TELEMETRY_DISABLED=true`（硬关闭：即使控制台开启也不上传，`GET` 显示 `lockedByEnv=true`）。`OPENXDR_VERSION` 作为版本兜底。

## 8. 接收端 `server/cmd/telemetryd`

独立二进制，无外部依赖（文件存储），供项目方或用户自建：

```bash
go run ./cmd/telemetryd -addr :8090 -dir ./telemetry-data [-token <bearer>]
```

| 变量/参数 | 默认 | 说明 |
|---|---|---|
| `TELEMETRYD_ADDR` / `-addr` | `:8090` | 监听地址 |
| `TELEMETRYD_DIR` / `-dir` | `./telemetry-data` | 数据目录：`<dir>/<installId>/<batchId>.json`（原子写临时文件后 rename） |
| `TELEMETRYD_TOKEN` / `-token` | 空 | 非空时要求 `Authorization: Bearer <token>`（常量时间比较）；空表示开放接收（内网自建） |
| `TELEMETRYD_MAX_BYTES` | `5242880` | 解压后上限 5 MB；请求体 gzip 上限 5 MB |

| 端点 | 行为 |
|---|---|
| `POST /v1/batches` | 读 body（支持 `Content-Encoding: gzip`）→ 解析 JSON → `payload.Validate` → 按 `installId/batchId` 落盘；`batchId` 已存在则 200 幂等；校验失败 400 并返回错误列表；成功 202/200 `{"accepted":true,"batchId":"..."}` |
| `DELETE /v1/install/{installId}` | 删除 `<dir>/<installId>` 整个目录；返回删除的批次数 |
| `GET /healthz` | `ok` |
| `GET /v1/stats` | 批次数、安装数、最近接收时间（不含载荷内容） |

日志只记 `installId`、`batchId`、层、字节数、校验错误，不打印载荷正文。

## 9. 数据如何用于审计与项目改进

| 分析目标 | 用到的层 | 做法 |
|---|---|---|
| 功能采用率与部署画像 | `profile` | 按版本/部署形态/功能开关分组，判断哪些能力值得默认开启、哪些模型/协议组合最常见 |
| 检测漏斗与误报率 | `detection` + `structured_samples`/`text_samples` | 规则命中→告警→事件→结案漏斗；按规则看 `closedFalsePositive`/`closedMalicious` 与 `accuracy` 交叉表，定位高误报规则；用 `alertText`/`verdictText` 抽样核对清洗后的证据是否足够复现问题，补进 `validation/` 语料与 `rules/` 修正 |
| 研判质量与成本 | `detection.triageRuns`/`verdicts` + `ai_usage` | 按模型/触发类型看失败错误码（`inference_timeout`/`inference_unreachable` 占比）、耗时与令牌分桶、降级来源（`enrichment`/`adversarial`/`gate`）比例；比较模型成本与采纳率 |
| 响应与自治效果 | `response` | 审批通过率、AI 审计员拒绝/出错比例、硬拒绝分布、遏制状态分布（`held`/`skipped`/`failed` 是否偏高）、常设规矩与待办结案效率 |
| 采集健康与兼容性 | `collection` + `profile.inventory.agentVersions` | 按版本/能力看降级与静默主机占比、sensor 丢包与线程退出、采集路径分布；指导 agent 修复优先级与发布说明 |
| 文本样本回归 | `text_samples` | 脱敏后的真实命令行/日志用于扩充 `validation/` 与 `cmd/detectcheck` 语料、调整 Sigma 字段映射与规则（必须人工审阅后入库，不自动进仓库） |

**审计操作**：每月从接收端导出一次汇总（`telemetryd` 目录或自建脚本），产出内部报告：版本采用、规则误报 Top、研判失败 Top、采集降级 Top、模型成本；报告不写任何单条原始文本，只引用已清洗样本编号。

## 10. 配置与环境变量

| 变量 | 默认 | 作用 |
|---|---|---|
| `TELEMETRY_ENDPOINT` | 空 | 接收地址（控制台可覆盖）；不内置，都为空时不能开启 |
| `TELEMETRY_INTERVAL_SECONDS` | `600` | leader 上传循环间隔 |
| `TELEMETRY_DISABLED` | `false` | `true` 时硬关闭，控制台无法开启 |
| `OPENXDR_VERSION` | 空 | 版本兜底（镜像构建用 `-ldflags -X main.version` 注入） |

`server/Dockerfile` 构建参数 `OPENXDR_VERSION`（`ARG`）注入 `main.version`；`.github/workflows/release.yml` 在 server 镜像构建时传 `OPENXDR_VERSION=${{ github.ref_name }}`。

## 11. 控制台（`web/`）

`SettingsPage` 新增标签 `telemetry`（`web/src/pages/SettingsPage.tsx:17` 的 `TABS` 加 `'telemetry'`，文案 key `settingsTelemetry` / `telemetry*` 在 `web/src/i18n.tsx` 中英文同步）：

- 总开关 + 七层勾选（每层显示中文名、说明与样本封顶）；
- 接收地址输入（默认值占位）；
- 「预览载荷」按钮 → 展示 JSON 与字节数（折叠/滚动）；
- 「立即上传」按钮（仅开启后可用）；
- 最近上传记录（时间、状态、字节、错误）；
- 「撤销并忘记」按钮（二次确认后调用 `POST /forget`，说明会轮换假名盐并重新生成安装 ID）；
- 未配置 `HOST_CREDENTIAL_KEY` 时禁用开关并提示；`lockedByEnv` 时提示环境变量锁定。

## 12. 测试与验收

- 单元测试（`server/internal/telemetry/payload`）：分桶边界、假名稳定性与规范化、22 条清洗规则正反例、自检命中、`Validate`、金丝雀（全层序列化无原文泄漏）、JSON Schema 自洽。
- 单元测试（`server/internal/telemetry/upload`，`service_test.go`、`store_test.go`，默认构建）：`Upload` 对 `httptest` 接收端验证 gzip/请求头/记录、失败落库、`UploadNow` 未开启拒绝、`ForgetRemote` 删除通知、`Preview` 不落库；层集合与地址校验、`settings` JSON 形状、硬拒绝码、样本/事件白名单裁剪辅助函数。
- 集成测试（`//go:build integration`，`server/internal/telemetry/upload`）：`Store` 保存/读取/加解密/撤销轮换（`store_integration_test.go`）；`Service.build`（经 `Preview`）在构造数据上产出各层字段与封顶 20（`collect_integration_test.go`）；`telemetryd` 的接收/校验/幂等/删除由 `server/cmd/telemetryd/main_test.go` 单元测试覆盖。
- API 集成测试（`//go:build integration`，`server/internal/api/telemetry_integration_test.go`）：GET/PUT 校验、预览不落库、upload-now、forget 审计；admin 门槛由 `auth` 测试覆盖。
- 回归：`gofmt -l .` 无输出、`go build ./...`、`go vet ./...`、`go test ./...`、`go test -race ./...`（CI 同款）、`INTEGRATION_DATABASE_URL=... sh integration-test.sh`（至少新包）、`npm run lint`、`npm run build`（web）、`python3 documentation/tools/check_docs.py`（0 错误）。
- 验收清单：
  - [ ] 默认关；未同意时无任何遥测查询/上传
  - [ ] 七层独立勾选，载荷只含已勾选层；样本层每类每日 ≤20 条
  - [ ] 模型名原样；`eventRaw` 覆盖 11 类
  - [ ] 撤销后 `installId` 变化、`saltVersion+1`、旧令牌无法与新批关联
  - [ ] 金丝雀测试通过；预览与上传的字段、层、清洗结果一致（`batchId`、令牌盐见 §1）
  - [ ] `cmd/telemetryd` 可自建接收，幂等与删除可用
  - [ ] 文档（本篇、API、安全、控制台、工具、部署、CHANGELOG）同步

## 13. 明确不传（任何层）

- 原始事件 `raw` 全文（仅 `text_samples.eventRaw` 白名单裁剪后）、告警 `detail` 原文（仅 `alertText`）
- 主机名、用户名、IP/MAC、域名/SNI、完整路径、邮箱、SID 的明文（样本里只以假名出现；聚合层连假名都不出现）
- Webhook 地址、LLM BaseURL、API Key、情报 Key、`HOST_CREDENTIAL_KEY`、证书、主机凭据
- 联系人（姓名/电话/邮箱）、分组名、区域名、审计 detail 原文、报告 HTML/Markdown、会话消息/prompt、自定义规则 YAML、agent/sensor 配置全文
- 通知正文、findings/incidents 的人工备注原文（仅清洗后的摘要）

## 14. 源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/telemetry/payload/` | 载荷类型、分桶、假名化、`ScrubText`、`SelfScan`、`Validate`、内嵌 JSON Schema、金丝雀测试 |
| `server/internal/telemetry/upload/` | 设置存储与盐、按层采集、抽样封顶、上传、leader 循环、`telemetry_uploads` 建表、撤销 |
| `server/internal/api/telemetry.go` | `GET/PUT /api/settings/telemetry`、`preview`、`upload-now`、`forget` 与审计 |
| `server/cmd/telemetryd/` | 自建接收端：接收、校验、幂等落盘、按安装删除 |
| `server/main.go` | 版本注入、Store/Service 装配、`EnsureSchema`、`telemetry-upload` 单活任务、路由注册 |
| `web/src/pages/SettingsPage.tsx`、`web/src/api.ts`、`web/src/i18n.tsx` | 「匿名遥测」标签页、接口封装、双语文案 |
