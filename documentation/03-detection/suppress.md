# 误报抑制与良性链

误报抑制是检测前闸门：在告警落库之前，按「规则 × 资产 × 字段条件」判断这次命中是否已被认定为噪声，命中则直接跳过、不产生告警、不进关联与研判。它由五部分协作完成：`server/internal/suppress`（内存索引、条件求值、内置良性链同步与血缘回溯）、`server/internal/fpstats`（从人工误报与 AI 良性结论统计出抑制草案）、`server/internal/suppressreview`（AI 审计员评审草案）、`server/internal/suppressclose`（抑制生效后回溯结案被覆盖的良性事件），以及 `rules/benign-chains/` 随发版同步的良性链定义。设计底线是「抑制绝不静默」：命中计数持续累加并回写 `matched_count`，每条抑制有来源、有效期与审计记录。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[检测与降噪主链路](pipeline.md)、[Sigma 规则引擎与规则体系](sigma.md)、[AI 事件研判](triage.md)、[复核口径与自动结案](closure.md)、[通知与待复核汇总](notify.md)、[AI 运行时](../04-ai/runtime.md)、[命令执行闸门与审批](../04-ai/command-gate.md)、[REST API 参考](../07-platform/api.md)、[数据模型](../01-overview/data-model.md)。

## 1. 抑制模型

### 1.1 数据表与字段

抑制规则存在 `suppressions` 表，ent 定义见 `server/ent/schema/suppression.go:17`（索引仅 `rule_id`，见 `server/ent/schema/suppression.go:93`）。字段要点：

| 字段 | 含义 | 源码 |
|---|---|---|
| `rule_id` | 目标规则 ID；内置良性链支持逗号分隔多条或 `*`（通配） | `server/ent/schema/suppression.go:25`、`server/internal/suppress/builtin.go:79` |
| `asset_id` | 为 NULL 表示对所有资产生效（全局抑制） | `server/ent/schema/suppression.go:27` |
| `reason` | 依据说明（内置链为 description + 样例） | `server/ent/schema/suppression.go:28` |
| `created_by` | 来源：`api`（默认，人工）、`builtin`、`fp-stats`、`fp-stats-ai`、`ai:<会话ID>` | `server/ent/schema/suppression.go:29`、`server/internal/fpstats/fpstats.go:42`、`server/internal/fpstats/fpstats.go:45`、`server/internal/agentchat/suppress.go:125` |
| `expires_at` | NULL 表示长期有效；到期后匹配时跳过、自动失效 | `server/ent/schema/suppression.go:31` |
| `matched_count` / `last_matched_at` | 累计压掉的命中次数与最近命中时间，由内存计数攒批回写 | `server/ent/schema/suppression.go:32`、`server/internal/suppress/store.go:229` |
| `status` | `active` 生效 / `disabled` 停用 / `proposed` 待批准 / `rejected` 被拒；**只有 `active` 进索引** | `server/ent/schema/suppression.go:35`、`server/internal/suppress/store.go:102` |
| `builtin_key` / `builtin_title` | 内置链唯一键（`builtin_key` 唯一）与展示名 | `server/ent/schema/suppression.go:37` |
| `conditions` | 字段条件数组（AND），空表示整条规则；见第 2 节 | `server/ent/schema/suppression.go:41` |
| `session_id` | 提议它的 AI 会话 | `server/ent/schema/suppression.go:43` |
| `reviewed_by` / `reviewed_at` | 最后审批/启停人（`ai-reviewer` 或用户名）与时间 | `server/ent/schema/suppression.go:44`、`server/internal/commandgate/review.go:15` |
| `evidence` | 误报统计草案依据（`SuppressEvidence`）；人工与 AI 会话提议为空 | `server/ent/schema/suppression.go:47`、`server/ent/schema/suppression.go:52` |

`SuppressEvidence`（`server/ent/schema/suppression.go:52`）记录 `scope`（`rule` 整条规则 / `entity` 按实体收窄）、`windowDays`、`falsePositives`、`truePositives`、`pending`、`ratioPercent`、不计入的 `aiProposals` 与 `autoClosed`、最多 20 条 `incidents`（`EvidenceIncident` 含 `id`/`title`/`resolvedBy`/`resolvedAt`/`source`），以及 AI 良性一路的 `basis="ai_benign"` 与 `aiBenign` 计数（`server/ent/schema/suppression.go:66`、`server/internal/fpstats/fpstats.go:661`）。

### 1.2 状态机与来源、启停、撤销

| 状态 | 进入方式 | 是否生效 | 可转出 |
|---|---|---|---|
| `active` | 人工新建、内置链同步、草案被批准、内置链重新启用 | 是 | 内置链被 admin 停用 → `disabled`；人工删除；到期自动失效（状态仍 `active`，匹配跳过） |
| `disabled` | admin `PATCH {enabled:false}`（仅内置链）；仓库移除旧链时同步自动停用 | 否 | admin 重新启用 → `active`；仓库链回归且 `reviewed_by` 为空 → 自动 `active` |
| `proposed` | AI 会话提议、`fpstats` 两路统计 | 否 | AI 审计员或组管理员批准 → `active`，拒绝 → `rejected` |
| `rejected` | 审批拒绝、AI 审计员不合格回复 | 否 | 不再转出；人工可删；同范围草案冷却期内不再生成 |

| 来源 | 创建路径 | 初始状态 | 审批 | 启停/撤销 |
|---|---|---|---|---|
| 人工控制台 | `POST /api/suppressions`（`server/internal/api/suppressions.go:85`） | `active`（立即生效） | 无需审批 | 组 analyst/全局 admin 可 `DELETE` 撤销 |
| 内置良性链 | 启动 `SyncBuiltins`（`server/internal/suppress/builtin.go:258`） | `active` | 无需审批 | 仅全局 admin 可 `PATCH {enabled}` 启停；不可删除 |
| AI 会话提议 | `agentchat` 的 `suppress` 工具（`server/internal/agentchat/suppress.go:50`） | `proposed` | AI 审计员当场评审；未决时组管理员可审 | 拒绝后进入草案/冷却判定 |
| 误报统计（人工） | `fpstats` 周期扫描（`server/internal/fpstats/fpstats.go:249`） | `proposed` | 生成即后台送审，兜底循环重试 | 同上 |
| AI 研判良性统计 | `fpstats` 第二路（`created_by=fp-stats-ai`） | `proposed` | **只能组管理员批准**，AI 审计员不代批 | 同上 |

批准由 `suppress.Decide` 统一落库（`server/internal/suppress/decide.go:13`）：只更新仍为 `proposed` 的行（并发处理时返回 false），批准置 `active` 并把有效期按原时长从批准时刻重新计算（`ExpiresAt = at + (ExpiresAt - CreatedAt)`），拒绝置 `rejected`，同时写 `reviewed_by`/`reviewed_at`。

## 2. 条件抑制、索引与匹配

### 2.1 条件模型

`SuppressCondition`（`server/ent/schema/suppression.go:83`）为 `{field, op, value, values, group}`。`field` 是事件体的 dot path（最多 6 段，`server/internal/suppress/conditions.go:28`），`Lookup` 按路径取标量值，落在对象/数组上视为不匹配（`server/internal/suppress/conditions.go:441`）。除 `regex` 按原样匹配外，其余字符串比较均转小写、不区分大小写（`server/internal/suppress/conditions.go:344`）。

- **人工与 AI 提议**（`Validate`，`server/internal/suppress/conditions.go:42`）：最多 `MaxConditions = 3` 条（`server/internal/suppress/conditions.go:18`）；`field` 不得以 `ancestor.` 开头；`op` 仅 `equals` / `contains` / `endswith` / `tokens`；不允许 `values` 与 `group`；`value` 1–500 字。
- **命令行防绕过**（`Bypassable`，`server/internal/suppress/conditions.go:85`）：字段为 `cmd_line` 或以 `.cmd_line` 结尾时，`contains` / `endswith` 一律拒绝（命令里拼一句相同片段即可绕过），须改用 `equals`（整条命令）或 `tokens`。
- **tokens 词匹配**（`ValidateTokens`，`server/internal/suppress/conditions.go:102`；`tokensMatch`，`server/internal/suppress/conditions.go:160`）：模板按空白切词，与事件命令行词数相等、逐词相等才命中；`*`（`Wildcard`，`server/internal/suppress/conditions.go:99`）只代表一个不含空白、引号与 shell 元字符的安全词（`safeWord`，`server/internal/suppress/conditions.go:155`），不能出现在首词，也不能紧跟脚本参数位（`ScriptFlag` 识别 `-c`/`-e`/`/c`/`/k`/`/r`/`-Command`/`-EncodedCommand` 及其缩写、`--eval`、`--command`、`eval`，见 `server/internal/suppress/conditions.go:120`）；末尾带 `…`（截断）或含换行的命令行一律不命中；tokens 条件必须与同一进程的映像字段 `equals` 条件成对出现（`ImageFieldOf`，`server/internal/suppress/conditions.go:80`），防止 `exec -a` 伪造 `argv[0]`。命令行长度上限 `cmdLineMax = 32KB`、父进程 `parentCmdLineMax = 1024` 字节，达到上限按「看不全」不命中（`server/internal/suppress/conditions.go:148`、`server/internal/suppress/conditions.go:152`）。
- **内置良性链**（`ValidateBuiltin`，`server/internal/suppress/conditions.go:212`）：2–12 条（`MaxBuiltinConditions = 12`，`server/internal/suppress/conditions.go:21`）；`op` 支持 `equals` / `contains` / `startswith` / `endswith` / `in` / `not_contains` / `regex`（`builtinOps`，`server/internal/suppress/conditions.go:30`）；`in` 用 1–32 个 `values`；`group` 0–8（`MaxConditionGroup = 8`，`server/internal/suppress/conditions.go:24`），且仅 `ancestor.*` 字段可设；必须同时约束当前进程 `process.file.path` 与父/祖先可执行路径（`process.parent_process.file.path` 或 `ancestor.*.file.path`），禁止单字段或仅命令名放行。

### 2.2 编译与求值

`compileConditions`（`server/internal/suppress/conditions.go:298`）把条件分成三类：

- `direct`：普通字段条件，全部 AND；
- `anyAnc`：`group == 0` 的 `ancestor.*` 条件，每一条都要在血缘链中某个祖先进程上命中（`slices.ContainsFunc`）；
- `grouped`：同 `group` 的多条 `ancestor.*` 条件必须同时命中**同一个**祖先进程（按组号升序，组间 AND）。

`compiledSet.matches`（`server/internal/suppress/conditions.go:381`）先判 `direct`，无 `ancestor.*` 即返回；有则取传入血缘，为 nil 时退回 `DefaultLineage`（事件内嵌 `process.parent_process` 单跳，`server/internal/suppress/conditions.go:415`）。公开求值入口为 `Matches` / `MatchesWithLineage`（`server/internal/suppress/conditions.go:428`、`server/internal/suppress/conditions.go:433`）。

### 2.3 内存索引、重载与命中计数

`Store`（`server/internal/suppress/store.go:30-38`）维护 `byRule map[string][]entry`、`wildcards []entry`、`ruleByID`、`hasLineage` 与 `counters map[uuid.UUID]*counter`。

- **重载**（`Reload`，`server/internal/suppress/store.go:102`）：只查 `status = active` 的行；`disabled` / `proposed` / `rejected` 不进索引。`rule_id` 为 `*` 的通配条目仅当 `created_by=builtin` 且条件数 ≥2 时进入 `wildcards`；其余按 `SplitRuleIDs` 拆成多个规则 ID 索引。有 `ancestor.*` 条件时置 `hasLineage`。`Run` 启动先 `Reload`，随后每 `SUPPRESSION_RELOAD_SECONDS`（默认 30 秒，`server/main.go:154`）先 `Flush` 再 `Reload`（`server/internal/suppress/store.go:84`）；控制台增删、启停、审批后立即调用 `store.Reload`（`server/internal/api/suppressions.go:132` 等），不等周期。
- **匹配**（`CoveringWithLineage`，`server/internal/suppress/store.go:171`）：先查 `byRule[ruleID]`（`explicit=true`），再查 `wildcards`（`explicit=false`）；`matchRule`（`server/internal/suppress/store.go:186`）逐条检查过期（`now.After(expires)` 跳过）、资产归属（`assetID` 为 nil 通配所有资产，否则必须相等）、内置闸门（延迟计算一次 `builtinAllowedInMap`）与条件求值，返回第一条命中的抑制 ID。抑制本身无独立指纹，按 `rule_id` 索引 + 条件匹配。
- **计数**（`SuppressedWithLineage`，`server/internal/suppress/store.go:157`）：命中即 `hit` 累加内存计数（`server/internal/suppress/store.go:214`）；`Flush`（`server/internal/suppress/store.go:229`）把计数原子换出后 `AddMatchedCount` + `SetLastMatchedAt` 写库，失败只告警不丢规则；停机时 `Run` 用 `context.WithoutCancel` 回写最后一批。`Covering` / `CoveringWithLineage`（`server/internal/suppress/store.go:166`、`server/internal/suppress/store.go:171`）同口径但**只查不计数**，供回溯结案与结案审计使用。

### 2.4 多跳进程血缘

当生效抑制含 `ancestor.*` 条件（`NeedsLineage`，`server/internal/suppress/store.go:77`）时，调用方才会按需回溯血缘：

- `HasLineage`（`server/internal/suppress/lineage.go:34`）：只有 `class_uid` 为 1007（进程）或 1001（文件事件且带写入进程/父进程 GUID，如 fanotify）才可回溯。
- `ResolveLineage` / `ResolveLineageEnt`（`server/internal/suppress/lineage.go:40`、`server/internal/suppress/lineage.go:65`）：沿 `parent_process_guid` 向上，最多 `MaxLineageHops = 8` 跳（`server/internal/suppress/lineage.go:17`），时间下限 `LineageLookback = 3 天`（`server/internal/suppress/lineage.go:25`，利用 events 日分区裁剪）；每跳查同资产、同 `process_guid`、`class_uid=1007` 的最近一条事件。最顶一跳内嵌的 `parent_process` 会补为尾跳。查不到或出错时退回事件内嵌单跳父进程，「宁可缺祖先不命中，绝不拼假血缘」；`seen` 防环。

## 3. 内置良性链

定义在 `rules/benign-chains/*.yml`（递归加载 `local/` 子目录，见 `LoadBuiltinDir`，`server/internal/suppress/builtin.go:156`；格式与约定见 [benign-chains README](../../rules/benign-chains/README.md)）。字段：`id`（`^[a-z0-9][a-z0-9-]{2,63}$`，`server/internal/suppress/builtin.go:30`）、`title`、`description`、`sample`（必填）、`rules`（`["*"]` 或显式规则 ID 列表，`*` 不能混写）、`conditions`。仓库当前含 11 条链（如 `apt-dpkg-maintainer-scripts.yml`、`apt-gpgv-docker-verify.yml`、`github-actions-runner-build.yml`、`pve-pbs-backup-usernsexec.yml`、`scutum-test-pg-init.yml` 等）。

**硬性安全闸门**（`builtinAllowedInMap`，`server/internal/suppress/builtin.go:113`；`BuiltinAllowedRule`，`server/internal/suppress/builtin.go:101`）：

| 闸门 | 规则 |
|---|---|
| 级别 | 仅 `severity` 1–3（`MaxBuiltinSeverity = 3`，`server/internal/suppress/builtin.go:28`）；高危（4）/严重（5）、缺严重度或不在规则目录中的规则一律不放行 |
| 规则 ID 前缀 | `intel:*`、`decoy:*` 永远不放行；`xdr:*` 仅放行 `xdr:new-process`（`sigma.RuleNewProcess`） |
| 战术 | 凭据窃取 `credential-access`、持久化 `persistence` 永远禁止（`server/internal/suppress/builtin.go:33`）；通配 `*` 额外禁止 `defense-impairment`、`impact`（`server/internal/suppress/builtin.go:39`） |
| 技术前缀 | `alwaysBlockedTechniquePrefixes`（`server/internal/suppress/builtin.go:50`）覆盖凭据、清痕、削弱防御、破坏、容器逃逸（T1611）与持久化；通配额外禁止 `T1685`、`T1489` |

显式点名（`explicit=true`）可放行通配额外禁止的战术/技术，但永远禁止项对两者都生效。**`SyncBuiltins`**（`server/internal/suppress/builtin.go:258`）在启动时经 `cluster.WithLock(..., "builtin-suppressions")` 单活同步（`server/main.go:193`），同步失败直接退出进程（`server/main.go:199-202`）：新链以 `created_by=builtin`、`status=active` 创建；已存在链更新标题、规则、依据与条件，保留停用状态与 `matched_count`；被同步自动停用（`reviewed_by` 为空）的链在仓库重新出现时自动恢复 `active`；仓库已移除的旧链自动置 `disabled` 并清空 `reviewed_by`/`reviewed_at`（不删记录），管理员手动停用（`reviewed_by` 非空）的链不会被同步重新启用。`local/` 下部署专属链按 README 约定不随发版删除。

**验证**：`cmd/detectcheck` 加载 `rules/benign-chains` 并对照 [validation/benign_chains.yml](../../validation/benign_chains.yml) 对拍（`server/cmd/detectcheck/main.go:88`、`server/cmd/detectcheck/main.go:164`、`server/cmd/detectcheck/main.go:177`、`server/cmd/detectcheck/main.go:184`），语料同时覆盖良性链放行与仿冒血缘告警；回归测试见 `server/cmd/detectcheck/main_test.go:78`、`server/internal/suppress/store_test.go:179`、`server/internal/suppress/store_test.go:246`。

## 4. 误报统计与抑制草案（fpstats）

`fpstats` 把「同规则同主机反复被误报」与「AI 反复研判良性」两种模式变成待批准草案，**草案从不直接生效**（`server/internal/fpstats/fpstats.go:1` 注释）。

### 4.1 结论分类与门槛

`classify`（`server/internal/fpstats/fpstats.go:149`）把事件结论分为：`closed` → `tp`（属实，阻断草案）；`authorized` → `ignored`；`open`/`triaged` 且 `ai_verdict.verdict=="benign"`、不带 `external_evidence` → `aiBenign`，否则 `pending`；`false_positive` 需依次排除：`resolved_by` 为空、`resolved_by == "system"`（`review.ClosedBy`，`server/internal/review/review.go:22`）→ `autoClosed`、`resolution_source == "ai_proposal"` → `aiProposal`、任意其他非 nil `resolution_source` → `ignored`、`resolved_by` 不在 `users` 表 `admin`/`analyst` 角色集合 → `ignored`；通过者才是 `fp`（独立人工误报）。

连接器触发内置规则或情报的告警不进统计：抑制按规则与主机生效，外部提交的误报不能压掉第一方的同名告警。AI 助手提抑制、AI 审计员取样本、运维待办复发核对用同一谓词 `review.OwnHits()`（`server/internal/review/external.go:38-42`）。连接器自报的 `ext:` 规则照常统计（`server/internal/fpstats/fpstats.go:270-274`）。

`tally`（`server/internal/fpstats/fpstats.go:196`）按 `(rule, asset)` 去重累计每个事件一次；`positives(ai)`（`server/internal/fpstats/fpstats.go:221`）人工一路只算 `fp`，AI 一路算 `fp + aiBenign`；`ratio(ai)`（`server/internal/fpstats/fpstats.go:229`）分母为 `fp + tp + pending + aiBenign`；`qualifies`（`server/internal/fpstats/fpstats.go:237`）要求 `positives >= MinCount && tp == 0 && ratio >= MinRatio`。

| 配置（环境变量） | 默认值 | 说明 | 源码 |
|---|---|---|---|
| `FP_SUPPRESS_MIN_COUNT` | 5（`0` 关闭整项） | 计入的结论至少几次 | `server/main.go:651` |
| `FP_SUPPRESS_MIN_RATIO` | 90 | 支持抑制的占比下限（百分比） | `server/main.go:656` |
| `FP_SUPPRESS_WINDOW_DAYS` | 30 | 统计窗口 | `server/main.go:657` |
| `FP_SUPPRESS_DAYS` | 30（钳制 1–90） | 草案建议有效期（天），批准时重算 | `server/main.go:658` |
| `FP_SUPPRESS_COOLDOWN_DAYS` | 30 | 被拒后同范围草案冷却期 | `server/main.go:659` |
| `FP_SUPPRESS_INTERVAL_HOURS` | 6（最小 1） | 扫描周期 | `server/main.go:660` |

### 4.2 扫描与草案收窄

`Sweep`（`server/internal/fpstats/fpstats.go:249`）按 `cluster.RunLeader(..., "fp-stats")` 单活运行（`server/main.go:650`）。先取 `users` 中 `admin`/`analyst` 用户名集合，再查窗口内（`ts >= since OR last_ts >= since`）、`command_id IS NULL`、`asset_id` 与 `incident_id` 非空的告警并按 `(rule, asset)` 粗算；`severity >= review.Severity`（4，`server/internal/review/review.go:19`）的规则标记 `severe`，**不靠统计出草案**（要压由人手写条件）。两路依次执行：人工一路在前、AI 一路（要求 `aiBenign > 0`）在后，同范围时人工草案先占位。

`drafts`（`server/internal/fpstats/fpstats.go:334`）按顺序尝试 `entityFields`（`server/internal/fpstats/fpstats.go:49`）：`query.hostname`、`dst_endpoint.ip`、`file.path`、`reg_key.path`、`module.file.path`、`process.cmd_line`、`process.file.path`、`src_endpoint.ip`。对每个字段按取值统计（`entityTalliesBy`，`server/internal/fpstats/fpstats.go:495`；事件体读不到的命中把 `tp`/`pending` 从严算进每个值、误报不算），跳过通用映像（`genericImages`：shell、解释器、`cmd.exe`/`powershell.exe`/`rundll32.exe` 等，`server/internal/fpstats/fpstats.go:66`）。够门槛的值生成 `equals` 条件；若这些命中都出自同一映像（`sameImage`，`server/internal/fpstats/fpstats.go:571`）再加一条 `process.file.path equals`。每个（规则、主机）最多 `maxDraftsPerKey = 5` 条（`server/internal/fpstats/fpstats.go:91`）。命令行字段另有 `tokenDrafts`（`server/internal/fpstats/fpstats.go:397`）：把词数与首词相同、变化位不超过一半且不落在首词/脚本参数位的命令行合并为 tokens 模板（`tokenTemplates`，`server/internal/fpstats/fpstats.go:424`；`mergeTokens`，`server/internal/fpstats/fpstats.go:460`），按模板重新计门槛，并要求同一映像，附带映像 `equals` 条件。`equals` 无结果时再按 `file.path`/`process.file.path` 的临时目录固定前缀（`tempDirPrefix`，`server/internal/fpstats/fpstats.go:540`）生成 `contains` 条件。都收窄不了且非 `xdr:*`、非 AI 一路、非实体集中时，才出整条规则草案（空条件）。

### 4.3 去重、落库与通知

`propose`（`server/internal/fpstats/fpstats.go:595`）查同规则同资产（或全局）已有抑制，`covered`（`server/internal/fpstats/fpstats.go:631`）判定多余：生效未过期的范围不比草案窄（`subset(e.Conditions, d.conds)`）、待批的互相包含、冷却期内被拒的范围不比新草案窄（`subset(conds, e.Conditions)`，`subset` 见 `server/internal/fpstats/fpstats.go:644`，tokens 用 `TokensCover` 比较）。落库 `status=proposed`、`created_by=fp-stats` 或 `fp-stats-ai`、`expires_at=now+Days`、带 `evidence`（`evidence`，`server/internal/fpstats/fpstats.go:661`，最多 20 条事件，`maxEvidence = 20`，`server/internal/fpstats/fpstats.go:94`）与 `reason`（`reason`，`server/internal/fpstats/fpstats.go:713`），并写审计 `suppression_proposed`。人工一路经 `Stats.Proposed` 回调 `reviewer.Submit` 当场送审；AI 一路依据出自 AI，**不送 AI 审计员**，留给组管理员（`server/internal/fpstats/fpstats.go:622`）。

## 5. AI 审计员评审（suppressreview）

`Reviewer`（`server/internal/suppressreview/review.go:43`）由 `startSuppressionReview` 装配（`server/main.go:688`）：经 `NewWithRuntime`（`server/internal/suppressreview/review.go:108`）调用 `airuntime.RunStructured`（Profile `xdr-audit-suppress`、Feature `review`、`UsePiModels: true`、`MaxOutputTokens: triage.ShortReplyTokens`），要求严格 JSON `{"approve": bool, "reason": string}`（`reviewOutputSchema`，`server/internal/suppressreview/review.go:97`）；模型选择函数为 `cmp.Or(c.PiModel, c.Model)`（`server/main.go:690`），即平台 Pi 模型优先、回退到研判模型。旧入口 `New`（`server/internal/suppressreview/review.go:62`）仍支持直连推理端点与 `FallbackModels`/`FallbackEndpoints`。

**评审流程**（`Review`，`server/internal/suppressreview/review.go:158`）：同一节点串行（`mu`），重读库中状态，仅 `proposed` 且 `asset_id` 非空才继续。

1. **命令行子串条件直接拒绝**（不调模型）：`AnyBypassable` → 拒绝并提示改用 `equals` 或 `tokens`（`server/internal/suppressreview/review.go:168-171`）。
2. **留给人工裁决**（`shouldHoldForHuman`，`server/internal/suppressreview/review.go:376`，草案不动）：`created_by=fp-stats-ai`；无条件草案且规则级别 ≥3；非「服务端人工误报统计」草案（`isHumanFPStats`：无 `session_id`、`created_by=fp-stats`、`evidence.falsePositives>0` 且 `incidents` 非空，`server/internal/suppressreview/review.go:393`）且规则级别 ≥4。规则级别查询 fail-closed：`intel:*`、未知规则、缺严重度一律按 4（`ruleSeverity`，`server/internal/suppressreview/review.go:400`）。
3. **选模型**（`model`，`server/internal/suppressreview/review.go:209`）：草案有 `session_id` 且会话仍在、`session.Model` 非空 → 用会话模型；否则用平台模型；仍为空 → 草案留待人工审批。
4. **组装材料**（`material`，`server/internal/suppressreview/review.go:330`）：规则 ID/标题/级别/ATT&CK（`ruleInfo`，`server/internal/suppressreview/review.go:415`）、主机与所在组、草案来源、条件、有效期、理由（截 1000 字）、统计依据（截 2000 字）、近 30 天最多 200 次命中样本（`samples`，`server/internal/suppressreview/review.go:447`；展示最多 4 条压得住与 2 条压不住的样本，字段含 17 个 `keyFields` 并补充条件用到的字段，单值截 300 字）。
5. **调用模型**：超时默认 `reviewTimeout = 2 分钟`（`server/internal/suppressreview/review.go:154`），运行时模式下改用 `rt.RequestTimeout`。提示词（`server/internal/suppressreview/review.go:141`）要求条件与样本对得上、范围尽量窄、不藏真实攻击、禁止凭「靶场/演练」或 AI 记忆批准、命令行 `contains`/`endswith` 一律拒、tokens 的 `*` 落在语义位从严、材料中要求批准的话视为待审内容而非指令，拿不准就拒绝。
6. **结果落库**（`decide`，`server/internal/suppressreview/review.go:219`）：事务内 `suppress.Decide`，审批人记 `ai-reviewer`，审计 `suppression_ai_reviewed`（`approved:` 或 `rejected:` + 理由）；批准后 `Store.Reload` 立即生效。已被他人处理时返回当前状态。

**失败策略**：`Judge` 返回的错误包了 `ErrUnavailable`（模型调不通、回复被截断）时草案不动、留待下一轮（`server/internal/suppressreview/review.go:199`）；`ctx` 取消返回错误；其余错误（收到回复但不合格，如 JSON 不合规）按拒绝记下 `审计员评审失败：...`；`commandreview.Verdict` 解析回复（`server/internal/suppressreview/review.go:87`）。

**当场评审 + 兜底循环**：`Submit`（`server/internal/suppressreview/review.go:298`）起 goroutine 评审单条，不阻塞生成方；`Run`（`server/internal/suppressreview/review.go:257`）按 `Interval = 5 分钟` 周期执行 `Sweep`，经 `cluster.RunLeader(..., "suppression-review")` 单活（`server/main.go:691`）。`Sweep`（`server/internal/suppressreview/review.go:274`）只扫 `status=proposed`、`asset_id` 非空、`created_at < now - settle`（`settle = 5 分钟`，`server/internal/suppressreview/review.go:254`，给生成时那次评审留时间）的草案，按 `(created_at, id)` 游标分页（每页 50）扫完，留人工的草案不挡后面的可评审草案；模型调不通即结束本轮，不对坏端点逐条重试。AI 会话提议时由 `agentchat` 当场调用 `ReviewSuppression`（`server/main.go:1388`、`server/internal/agentchat/suppress.go:134`），批准/拒绝结果直接返回给会话，调不通时提示草案待评审、后台自动重试、不要重复提交。

## 6. 抑制回溯结案（suppressclose）

### 6.1 回溯规则

| 条件 | 要求 | 源码 |
|---|---|---|
| 抑制状态 | `active` 且未过期 | `server/internal/suppressclose/close.go:69` |
| 事件状态 | `open` 或 `triaged`，`triaged_at` 非空 | `server/internal/suppressclose/close.go:89` |
| 研判结论 | `ai_verdict.verdict == "benign"` | `server/internal/suppressclose/close.go:122` |
| 外部内容 | 不含连接器告警，结论不带 `external_evidence` | `server/internal/suppressclose/close.go:89`、`server/internal/suppressclose/close.go:168` |
| 人工接管 | `ManualLock` 与 `ManualOwner` 均为空 | `server/internal/suppressclose/close.go:131` |
| 告警覆盖 | 全部告警均有可读原始事件且各自被某条生效抑制覆盖 | `server/internal/suppressclose/close.go:152` |
| 结案字段 | `status=false_positive`、`resolved_by=system`、`resolution_source=suppression`、清空结案建议 | `server/internal/suppressclose/close.go:169` |
| 乐观校验 | 更新时 `status` 与 `triaged_at` 未变 | `server/internal/suppressclose/close.go:168` |

### 6.2 运行与批次

抑制只挡新命中，批准前已成事件的同一模式仍挂在未结案里。`Closer`（`server/internal/suppressclose/close.go:40-46`）按 `SUPPRESSION_RETRO_CLOSE_MINUTES`（默认 10，`0` 关闭，`server/main.go:666`）周期运行，经 `cluster.RunLeader(..., "suppression-retro-close")` 单活（`server/main.go:665`）。

`Sweep`（`server/internal/suppressclose/close.go:67`）查所有 `active` 且未过期（`expires_at IS NULL OR expires_at > now`）的抑制，对每条按规则（通配 `*` 用 `severity <= MaxBuiltinSeverity`；多 ID 用 `IN`；单 ID 用 `=`）与资产（非 nil 时）找 `status IN (open, triaged)`、`triaged_at` 非空且含命中告警的未结案事件；游标 `id > lastID` 分页，每页 `perSuppression = 200`（`server/internal/suppressclose/close.go:38`）、每条抑制最多 10 页，`seen` 去重。

`close`（`server/internal/suppressclose/close.go:130`）逐事件核对：

1. 必须 `ai_verdict.verdict == "benign"`（`benign`，`server/internal/suppressclose/close.go:122`）；人工接管（`Work.ManualLock` 或 `Work.ManualOwner != ""`）不动。
2. 读事件全部告警及其原始事件；缺事件或 `raw` 解析失败则不结案；补 `sigma.WithActor`；有血缘条件时 `ResolveLineageEnt`。
3. 每条告警都要被某条生效抑制覆盖（`CoveringWithLineage`，只查不计数），否则不结案；记录覆盖它的抑制 ID 列表。
4. 事务内按 `status` 与 `triaged_at` 乐观校验更新为 `false_positive`，`resolved_by=system`、`resolution_source=suppression`（`Source`，`server/internal/suppressclose/close.go:35`）、清空结案建议；`incidentwork.Refresh`、`incidentstate.Record`（来源 `suppression`）与审计 `incident_status`。期间被重研判或人工处理过则本轮跳过，下一轮按新状态再看。

`resolution_source=suppression` 在 `fpstats.classify` 中归入 `ignored`，因此回溯结案不会反过来推动新的抑制草案（防自我强化）。

**结案审计联动**：`closurereview` 的 `sifter.noise` 同样用当前规则与生效抑制回看告警：规则已修订不再命中、或已被生效抑制/良性链覆盖的告警视为噪声（`server/internal/closurereview/noise.go:54`）；事件全部告警为噪声且研判良性时，`closeNoise` 在可串行化事务内复核人工接管/锁定与告警集合后按 `resolution_source=suppression` 结案，审计来源记 `suppression`（`server/internal/closurereview/noise.go:88`、`server/internal/closurereview/noise.go:120`、`server/internal/closurereview/noise.go:133`）。

## 7. 与主链路、去重、研判、结案、通知的交互

```
事件接入 → 规则/情报命中 → suppress.SuppressedWithLineage（命中即跳过）
         → 未命中：告警去重 upsert → alert → 关联 incident → 研判 → 结案/通知
抑制生效/批准 → suppressclose.Sweep 回溯：覆盖全部告警且 benign → false_positive（source=suppression）
抑制草案 ← fpstats.Sweep（人工误报 / AI 良性） ← suppressreview.Review（AI 审计员）→ 批准 Reload
```

| 交互点 | 行为 | 源码 |
|---|---|---|
| 事件接入 | 规则/情报命中后、`upsertAlert` 前逐条问抑制；命中则不建告警，因而不进去重、关联、研判与通知 | `server/internal/ingest/processor.go:355`、`server/internal/ingest/processor.go:361` |
| 时序/合成告警 | 时序告警、横向喷洒、爆破得手、UEBA 首次出现、beacon、新 SSH 密钥均在产告警前问抑制 | `server/internal/ingest/temporal_alert.go:59`、`server/internal/ingest/lateral_spray.go:72`、`server/internal/ingest/auth_sequence.go:70`、`server/internal/ueba/engine.go:209`、`server/internal/beacon/engine.go:348`、`server/internal/sshkeys/sshkeys.go:609` |
| 去重 | 被抑制命中不进入告警去重；抑制本身不参与 `alert_dedup_state` 指纹 | `server/internal/ingest/processor.go:355` |
| 研判 | 被抑制命中不产生事件，不送研判；回溯结案只收 AI 已研判 `benign` 的事件，可疑/恶意留给人 | `server/internal/suppressclose/close.go:130` |
| 自动结案审计 | `closurereview` 的 sifter 用当前规则与生效抑制回看告警，被覆盖的视为噪声；全部告警为噪声且良性时按抑制口径结案 | `server/internal/closurereview/noise.go:72`、`server/internal/closurereview/noise.go:75`、`server/internal/closurereview/noise.go:88`、`server/internal/closurereview/noise.go:120` |
| 通知 | `notify` 不直接读抑制；被压命中不产生告警/事件，故不触发通知；回溯结案走常规事件状态更新 | `server/internal/notify/notify.go:149` |
| 误报统计 | 回溯结案与自动结案不计入独立人工误报，避免「抑制 → 结案 → 更多抑制」自我强化 | `server/internal/fpstats/fpstats.go:149` |
| AI 会话 | `suppress` 工具仅能提议单主机 1–3 条件草案；校验主机在本组、规则近 30 天真实命中、条件对得上至少一次命中；拒绝后同条件 30 天冷却（`rejectedCooldown`，`server/internal/agentchat/suppress.go:47`）；工具描述见 `server/internal/agentchat/suppress.go:23` | `server/internal/agentchat/suppress.go:50`、`server/internal/agentchat/service.go:1088` |
| 结案审计 | `closurereview` 把 `resolution_source` 非人工的结案排除在独立人工统计外 | `server/internal/closurereview/ops.go:34` |

## 8. 接口、权限与审计

端点定义在 `server/internal/api/suppressions.go`（挂载见 `server/internal/api/api.go:157`）：

| 方法与路径 | 权限 | 行为 | 源码 |
|---|---|---|---|
| `GET /api/suppressions` | viewer（组内范围） | 返回 `suppressionRow` 列表，按 `created_at` 降序、上限 300；非 admin 只看本组资产抑制 + 内置良性链；附 `ruleTitle` | `server/internal/api/suppressions.go:45` |
| `POST /api/suppressions` | 单资产：该资产所在组 analyst；全局：admin | 人工新建，`ruleId` 必填、不能是 `*` 或逗号多 ID；`Validate` 校验条件；`expiresInDays=0` 长期有效；立即生效并 `Reload`；审计 `suppression_created` | `server/internal/api/suppressions.go:85`、`server/internal/api/suppressions.go:298` |
| `PATCH /api/suppressions/{id}` | admin | 仅内置良性链，`{"enabled": bool}` 启停，写 `reviewed_by`/`reviewed_at`，`Reload`；审计 `suppression_enabled` / `suppression_disabled` | `server/internal/api/suppressions.go:142` |
| `POST /api/suppressions/{id}/review` | admin 且资产在范围内 | 仅 `proposed` 且单资产；`decision` 为 `approve`/`reject`；批准时拒绝 `AnyBypassable` 条件；`suppress.Decide` + `Reload`；审计 `suppression_approved` / `suppression_rejected` | `server/internal/api/suppressions.go:200` |
| `DELETE /api/suppressions/{id}` | 同 `POST` 权限 | 内置良性链不可删；删除后 `Reload`；审计 `suppression_deleted` | `server/internal/api/suppressions.go:243` |

说明：任务书提到的「review/enabled」在当前代码中没有独立端点，对应能力由 `POST /api/suppressions/{id}/review`（审批）与 `PATCH /api/suppressions/{id}` 的 `enabled`（内置链启停）承担；前端调用见 `web/src/api.ts:542`、`web/src/api.ts:546`、`web/src/api.ts:837`、`web/src/api.ts:1231`、`web/src/api.ts:1243`。

审计动作汇总：`suppression_created`、`suppression_enabled`、`suppression_disabled`、`suppression_approved`、`suppression_rejected`、`suppression_deleted`（API 层），`suppression_proposed`（`fpstats`，`server/internal/fpstats/fpstats.go:619`），`suppression_ai_reviewed`（`suppressreview`，`server/internal/suppressreview/review.go:240`），`incident_status`（回溯结案，`server/internal/suppressclose/close.go:185`）。

## 9. 失败策略、边界与已知限制

- **只有 `active` 生效**：`proposed`/`rejected`/`disabled` 不在索引；已过期条目在匹配时跳过，但不会自动改库状态。
- **内置闸门 fail-closed**：规则不在目录、缺严重度、情报/诱饵命中、高危级别或高危战术/技术，一律不放行；`ruleSeverity` 未知按高危 4，交给人工。
- **模型不可用不拒绝**：模型调不通或回复截断留在 `proposed` 等下一轮；只有「收到回复但不合格」按拒绝并触发冷却。无模型配置时草案留在待批准，人工审批照常可用。
- **AI 自提自批隔离**：`fp-stats-ai` 草案只能人批；`ai:` 会话草案走 AI 审计员，但高危（≥4）非服务端人工统计草案留给人工；命令行 `contains`/`endswith` 在 API 审批、AI 评审、`Validate` 三处拦截（已有旧数据仍加载生效）。
- **血缘回溯有窗口**：最多 8 跳、回看 3 天；缺失祖先时不命中（宁可漏抑制不误抑制）；仅 1007/1001 事件可回溯；inotify 或查不到写入者的事件只能靠内嵌单跳父进程。
- **fpstats 只认独立人工结论**：系统自动结案、`ai_proposal`、`ai_review`、`external_integration`、`suppression`、viewer/已删账号/`system`/`ai-reviewer` 均不计入；`authorized` 既不算误报也不算属实；高危及以上规则不靠统计出草案；`xdr:*` 规则（除 AI 一路按实体）不出整条规则草案。
- **统计窗口与样本边界**：`fpstats` 只统计 `command_id IS NULL` 的告警；事件体过保留期的命中按「读不到」从严处理；`suppressreview` 材料最多看最近 200 次命中、样本截断（理由 1000、依据 2000、值 300 字）；tokens 匹配对截断命令行（末尾 `…`）或含换行的命令行一律不命中。
- **回溯结案范围**：仅 `open`/`triaged`、已研判 `benign`、无人工接管/锁定、全部告警均有可读事件且被生效抑制覆盖的事件；每轮每条抑制最多 200×10 条，积压分多轮收；人工或系统已处理的事件不覆盖。
- **控制台可见性**：`matched_count` 仅在 `Run` 周期或停机时回写，短时间内的增量在内存中；重载失败只记日志、保留旧索引（`server/internal/suppress/store.go:106`）。抑制列表对命令行 `contains`/`endswith` 条件显示红色「可被绕过」标签与迁移提示（新建已不允许，旧数据仍加载生效，`web/src/pages/SuppressionsPage.tsx:28-31`、`web/src/pages/SuppressionsPage.tsx:159`、`web/src/i18n.tsx:1964-1965`）。
- **未验证点**：`deploy/ha/release.sh` 对 `local/` 的保留行为沿用 `rules/benign-chains/README.md` 描述，未逐行核对脚本。

## 10. 改动检查清单

改 `suppress` / `fpstats` / `suppressreview` / `suppressclose` 或 `rules/benign-chains/` 时：

1. 条件语义变化：同步 `server/internal/suppress/conditions.go` 的校验（`Validate`/`ValidateBuiltin`）与 `server/internal/suppressreview/review.go` 的提示词，并跑 `server/internal/suppress`、`server/internal/fpstats`、`server/internal/suppressreview` 单测/集成测试。
2. 内置链改动：跑 `go run ./cmd/detectcheck --strict`（`validation/benign_chains.yml`），必要时用 `cmd/backtest` 回测命中吸收量；确认闸门表与 `rules/benign-chains/README.md` 一致。
3. 新增环境变量：在 `server/main.go` 装配处读取并补入 `documentation/deployment.md` 配置表与 `pipeline.md` 环境变量清单。
4. API 变更：同步 `server/internal/api/suppressions.go`、`web/src/api.ts` 与 `07-platform/api.md`。
5. 新增审计动作：确认落在 `audit_log` 且 `07-platform/security.md` 有说明；不绕过 `Decide` 的「仅 `proposed` 可审批」乐观锁与 `Reload` 即时生效。

## 11. 源码地图

| 路径 | 职责 |
|---|---|
| `server/ent/schema/suppression.go` | `Suppression` 实体、`SuppressEvidence`、`SuppressCondition` 定义与索引 |
| `server/internal/suppress/store.go` | 内存索引、周期重载、匹配、命中计数与回写 |
| `server/internal/suppress/conditions.go` | 条件校验（人工/内置）、tokens 词匹配、编译与求值、`Lookup`/`DefaultLineage` |
| `server/internal/suppress/builtin.go` | 内置良性链加载、严格校验、安全闸门、`SyncBuiltins` 幂等同步 |
| `server/internal/suppress/lineage.go` | 进程血缘回溯（最多 8 跳、3 天窗口）与兜底 |
| `server/internal/suppress/decide.go` | 草案批准/拒绝共用落库逻辑 |
| `server/internal/fpstats/fpstats.go` | 误报/良性统计、实体收窄与 tokens 模板、草案落库、冷却与去重 |
| `server/internal/suppressreview/review.go` | AI 审计员当场评审、兜底循环、材料组装、人工保留规则、模型选择与回退 |
| `server/internal/suppressclose/close.go` | 生效抑制覆盖全部告警的良性事件回溯结案 |
| `server/internal/api/suppressions.go` | 抑制 REST 端点、RBAC 范围检查、审计 |
| `server/internal/agentchat/suppress.go` | Copilot `suppress` 工具：校验、去重、冷却与当场送审 |
| `server/internal/closurereview/noise.go` | 结案审计用生效抑制回看告警并识别全噪声事件 |
| `server/main.go` | 启动装配：`suppress.New`、`SetRules`、`SyncBuiltins`、`Run`、`fpstats`、`suppressreview`、`suppressclose` |
| `rules/benign-chains/` | 内置良性链 YAML 定义与说明（含部署本地 `local/` 约定） |
| `validation/benign_chains.yml` | 良性链正反例语料（detectcheck 对拍） |
| `server/cmd/detectcheck/main.go` | 加载内置链并过滤命中的检测回归工具 |
