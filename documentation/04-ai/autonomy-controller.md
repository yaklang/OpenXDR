# 自治总控

自治总控（Control）是 OpenXDR 自治体系的“数据与规则底座”：用权威事实（facts）、运维意图（intents）、常设规矩（standingrules）与提问协议（questions）回答子 Agent 的归属、授权、策略与权限问题，把管理员的决定沉淀成结构化记录，避免同一类问题反复打扰人。它不替代独立审计（结案审计、抑制评审），也不批准自己的提议；模型只负责把问题映射成结构化查询与归并主题，确定性查找与规则执行都在服务端完成。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[Copilot 与长期记忆](copilot.md)、[命令执行闸门](command-gate.md)、[AI 运行时](runtime.md)、[事件研判](../03-detection/triage.md)、[复核与自动结案](../03-detection/closure.md)、[身份来源](../06-assets/identity.md)、[主机接入与 SSH 纳管](../02-collection/enrollment.md)。

## 1. 设计概览

### 1.1 分期与当前实现状态

| 阶段 | 内容 | 代码状态 | 主要源码 |
|---|---|---|---|
| P1a | 权威事实库、运维意图登记、研判/结案审计引用、`/control` 页面 | 已实现 | `server/internal/facts/facts.go:32`、`server/internal/api/control.go:125` |
| P1b | SSH 钥匙盘点与认领、常设规矩（模板、三档执行、连续出错降级、run 记录） | 已实现 | `server/internal/sshkeys/sshkeys.go:176`、`server/internal/standingrules/catalog.go:199` |
| P2 | 提问协议 `ask_controller`、主题合并、待答问题、每日群消息、作答写回与重新评估、批量续期提醒 | 已实现 | `server/internal/questions/questions.go:161`、`server/internal/questions/digest.go:500` |
| P3 | 根因归并、平台级单一执行者、优先级与预算 | 设计阶段，未发现独立 `controller` 包 | 见 [09-history/autonomy-controller-design.md](../09-history/autonomy-controller-design.md) |

### 1.2 组件与职责

| 组件 | 职责 | 入口 |
|---|---|---|
| `facts` | 事实校验、按组/资产/登录身份查找、意图登记校验与查找、引用编号 `F-`/`I-` | `server/internal/facts/facts.go:270` |
| `standingrules` | 10 个封闭动作模板（8 条内置种子 + 2 条按主机长期授权模板）、待办匹配、预探针、方案构建、三档执行、提议对账、降级 | `server/internal/standingrules/runner.go:85` |
| `questions` | 问题规范化、确定性查找、主题合并、作答写回、关联待办重排队、批量续期/存量收敛/作废/补查/受阻待办单活循环、群消息摘要 | `server/internal/questions/questions.go:161` |
| `memories` | 组内长期记忆读取与“待复核”提示 | `server/internal/memories/memories.go:36` |
| `sshkeys` | agent 上报的 authorized_keys 快照物化、登录交叉比对、新钥匙告警与移除提议 | `server/internal/sshkeys/sshkeys.go:176` |
| `api` | `/api/facts`、`/api/intents`、`/api/standing-rules`、`/api/questions`、`/api/ssh-keys`、`/api/memories` | `server/internal/api/control.go:125`、`server/internal/api/standing_rules.go:101`、`server/internal/api/questions.go:275` |
| `notify` | 日报合并待答问题 | `server/internal/notify/daily.go:139` |
| web | `/control` 总控页（概览、待答问题、钥匙、事实、意图、常设规矩） | `web/src/pages/ControlPage.tsx:24` |

## 2. 权威事实（facts）

### 2.1 事实类型与字段

事实是“可以当前提引用的结论”，只收权威来源：管理员录入、平台记录、部署流水线；日志、事件、模型输出永远不能变成事实，AI 写的环境知识留在长期记忆里（见 [长期记忆](copilot.md#长期记忆)）。

| `kind` | `subject` 约定 | 语义 | 校验要点 |
|---|---|---|---|
| `key` | `SHA256:` 开头的公钥指纹 | 持有人、所在机器、用途、可登录范围 | 指纹前缀 + 长度（`server/internal/facts/facts.go:64`）；可标 `shared` |
| `channel` | IP 或 CIDR（统一成网段） | 来源地址归属（如运维出口、办公机） | `Prefix` 解析并掩码（`server/internal/facts/facts.go:108`） |
| `asset_role` | 空，配合 `asset_id` | 主机角色与业务归属 | 必须指定 `assetId` |
| `decision` | 主题字符串 | 管理员常设决定 | `subject` 必填 |
| `change` | 空，配合 `asset_id`；总控写回时为 `<类型>:change:<资产>/<变更标识>` | 已授权变更 | 必须指定 `assetId` |

表结构见 `server/ent/schema/fact.go:21`（表名 `facts`，`server/ent/fact/fact.go:50`）：`id`、`kind`、`subject`、`group_id`（空为全局）、`asset_id`、`holder`（`user:<用户名>` 或 `integration:<集成 ID>`）、`shared`（仅 `key` 有效，`server/internal/facts/facts.go:84`）、`content`、`effect`（结构化结论方向：`grant` 授权/准许、`deny` 不授权/不准许/不认识、空为说明性或手工录入；仅 `grant` 触发到期续期）、`source`（默认 `human`）、`created_by`、`expires_at`、`retired_at`/`retired_by`、`cited_count`、`last_cited_at`。索引：`(kind, subject)`、`asset_id`（`server/ent/schema/fact.go:52`）。

“有效”由 `facts.Live` 定义：未停用且未过期（`server/internal/facts/facts.go:135`）。停用只是隐藏，引用过它的研判仍能解释依据；`cited_count` 在引用时累加（`facts.Cite`，`server/internal/facts/facts.go:373`）。

### 2.2 引用编号与上下文注入

- 编号规则：`F-<UUID 末 8 位>`、`I-<UUID 末 8 位>`、`R-<UUID 末 8 位>`、`Q-<UUID 末 8 位>`，分别由 `facts.Ref`（`server/internal/facts/facts.go:385`）、`standingrules.Ref`（`server/internal/standingrules/catalog.go:194`）、`questions.Ref`（`server/internal/questions/questions.go:58`）生成。
- `facts.Lookup`（`server/internal/facts/facts.go:270`）按组裁剪（全局事实所有组可见）并只取有效事实：`asset_role`/`change` 按 `asset_id`，`decision` 按资产或全局，`key` 按登录指纹，`channel` 用 `Covers` 匹配登录来源地址，这两类登记了 `asset_id` 的只对那台主机上的登录成立（`Applies`，`server/internal/facts/facts.go:249`）；意图要指纹、来源地址、主机、时间四项都对上（`covering`，`server/internal/facts/facts.go:354`，提前结束 `ended_at` 截断）。最多取 200 条，依次为钥匙、通道、主机事实、全局决定；钥匙与通道匹配完才计数，超限时先丢全局决定并标明（`Brief.More`）。
- `facts.Render`（`server/internal/facts/facts.go:415`）渲染进研判上下文：事实一节写明“只在事实写明的范围内成立，不外推到其他主机、身份或行为”，绑定主机的钥匙与通道同时写出指纹或网段与主机名；意图一节写明“只能解释与登记用途类别一致、在登记主机与时间窗内的行为”，高危行为不因意图成立而视为授权，事后补登只作参考。
- 接入点：研判 `server/internal/triage/engine.go:1384`（`factsPart`，引用时 `facts.Cite`）、对抗复核材料 `server/internal/triage/review_material.go`（`reviewFacts`）；良性结案审计 `server/internal/closurereview/benign.go:291`（`facts.Lookup`）并叠加已答问题写回的事实 `questions.FactsForIncident`（`server/internal/closurereview/benign.go:295`）；运维会话结案核验 `server/internal/closurereview/ops.go:428`（`verifyOpsBasis`）；运维巡检/对话 `facts.ForGroup`（`server/internal/facts/facts.go:555`，最多 100 条，`server/internal/agentchat/service.go:722`）。
- 外部变更记录（GitHub 提交等）**不是**权威事实，在材料中单独成节 `corroborating_changes`，不生成 `F-` 编号、不满足主机事实兜底（详见 [外部变更记录](../06-assets/changes.md) 与 `server/internal/triage/engine.go:1460`）。

### 2.3 主机事实兜底与单项变更边界

- `HostKinds = {asset_role, change}`（`server/internal/facts/facts.go:140`）；`HostCoverage`（`server/internal/facts/facts.go:147`）只认资产角色与**主机级**已授权变更，排除总控按单项变更写回的 `authorization:change:` / `permission:change:` 主题事实。`HostRefs`（`server/internal/facts/facts.go:166`）返回这些事实的 `F-` 编号，供高危良性结论的 `severe_hosts` 兜底（`server/internal/closurereview/benign.go:200`）。
- 单项变更批准只作上下文，不算主机级业务兜底；`review.SevereBenign` 口径同步收紧（见 [复核与自动结案](../03-detection/closure.md)）。

### 2.4 运维意图（intents）

意图回答“谁、从哪来、动哪些主机、做哪类事、多长时间”，**只解释行为，不放行**：高危类别（凭据窃取、清痕、削弱防御、破坏、往 `authorized_keys` 加钥匙、情报命中、平台控制面篡改）与范围外的主机/时间照常研判。

| 项 | 约束 | 源码 |
|---|---|---|
| 登录身份 | 公钥指纹 + 单个来源 IP 必须同时对上 | `server/ent/schema/intent.go:26` |
| 主机 | 1–20 台，不许通配；须在登记人可写组内 | `server/internal/facts/facts.go:45`、`server/internal/facts/facts.go:193` |
| 用途类别 | 固定目录 `deploy` / `troubleshoot` / `migrate` / `inspect` / `test` / `maintenance` / `backup`；`note` 自由文本给人看，**不进模型** | `server/internal/facts/facts.go:35`、`server/ent/schema/intent.go:32` |
| 时长 | ≤ 4 小时；不能预登记未来（容忍 1 分钟） | `server/internal/facts/facts.go:47`、`server/internal/facts/facts.go:201` |
| 事后补登 | 开始后 2 小时内允许，标 `late=true`，研判只作参考，不能单凭它判良性 | `server/internal/facts/facts.go:49`、`server/internal/facts/facts.go:204` |
| 归属校验 | 只能为事实库中登记在自己名下（`holder`）的有效 `key` 与 `channel` 登记 | `server/internal/facts/facts.go:191` |
| 提前结束 | `POST /api/intents/{id}/end`；仅登记人或管理员 | `server/internal/api/control.go:419` |

- 登记凭据与 SSH 钥匙分开：控制台账号（`user:<用户名>`）或集成 Token（scope `intents:write`，`server/internal/integration/service.go:34`、`server/internal/integration/service.go:252`），只偷到 SSH 钥匙的人登记不了。
- 登记与审计同事务（`intent_registered`）；提交后仅对陌生组合（近 30 天内同一登记人、同一钥匙、同一来源与同一用途类别未登记过本次全部主机；已被人工撤销的历史不算熟悉依据）、事后补登或历史查询失败即时推送通知，熟悉组合只留审计，见 `facts.Register`（`server/internal/facts/facts.go:459`）。
- 表 `intents`（`server/ent/schema/intent.go:19`）：`created_by`、`key_fingerprint`、`source_addr`、`asset_ids`、`category`、`note`、`starts_at`、`expires_at`、`ended_at`、`ended_by`、`late`；索引 `(key_fingerprint, expires_at)`。
- 运维会话结案路径：每机非共享钥匙 + 登录前登记的有效意图 + 非高危规则 + 安静窗口等确定性前置核验通过后交独立审计，按 `closed`、`resolution_source = "ops_session"` 结案（`server/internal/closurereview/ops.go:36`、`server/internal/closurereview/ops.go:75`），详见 [已遏制威胁结案](../05-response/contained-closure.md)。

## 3. 常设规矩（standingrules）

### 3.1 动作模板目录

模板定义在 `server/internal/standingrules/catalog.go:55`（共 10 个，`Templates()` 返回副本 `server/internal/standingrules/catalog.go:177`；`LookupTemplate` 在 `server/internal/standingrules/catalog.go:184`）。前 8 条 `Builtin: true`，由 `SeedBuiltins` 幂等写入、默认 `enabled=false`（`server/internal/standingrules/catalog.go:199`，在 `server/main.go:519` 启动时调用）；后 2 条为按主机长期授权模板（`RequiresHostScope`），需管理员建规矩时显式指定组与主机。

| 模板 key | 名称 | 默认档位 | 允许档位 | 默认窗口 | 默认冷却（分钟） | 关键参数 |
|---|---|---|---|---|---|---|
| `docker_unused_7d` | docker 未使用超过 7 天的镜像与匿名卷 | auto | auto/propose/human | 02:00-05:00 | 360 | `mount=/` |
| `pkg_journal_clean` | 包管理缓存、过大的 journal | auto | auto/propose/human | 不限 | 360 | `mount=/` |
| `low_mem_add_swap` | 内存 4G 以下且无 swap 的主机 | propose | propose/human | 02:00-05:00 | 1440 | `swap_size_gb=2` |
| `old_backup_compress` | 旧备份无损压缩 | auto | auto/propose/human | 02:00-05:00 | 360 | `paths=["/var/backups"]`、`min_age_days=7`、`mount=/` |
| `expired_never_login_account` | 密码过期且从未登录的本地账号 | propose | propose/human | 不限 | 1440 | — |
| `systemd_crash_loop` | 崩溃循环超过阈值的 systemd 服务 | propose | propose/human | 不限 | 720 | `min_restarts=5` |
| `stale_conn_archive` | 指向不存在目标的密钥与连接配置 | human | human | 不限 | 1440 | 固定人工（主机侧分不清永久下线与关机/隧道离线） |
| `mgmt_port_restrict` | 管理端口对内网全开 | propose | propose/human | 02:00-05:00 | 1440 | `ports=[3389,5900,8006,9090]`、`allowed_cidrs=[]` |
| `restart_failed_service` | 按主机长期授权：重启失败的非核心服务 | auto | auto/propose/human | 不限 | 180 | `units=[]`；须指定组与主机 |
| `reclaim_disk` | 按主机长期授权：清理指定目录过期文件 | auto | auto/propose/human | 02:00-05:00 | 360 | `paths=[]`、`min_age_days=7`、`mount=/`；须指定组与主机 |

说明：Docker 不记录镜像最后使用时间，`until=168h` 按创建时间过滤；匿名卷须服务端预探针核实悬空、带匿名卷标签且超过 7 天后按 64 位 ID 精确移除，不触碰具名卷（`server/internal/standingrules/plan.go:137`）。`reclaim_disk` 执行前后留存 `df -P` 独立空间证据（`server/internal/standingrules/runner.go:386`）。

### 3.2 配置校验

`ValidateInput`（`server/internal/standingrules/catalog.go:251`）与 `validateTemplateParams`（`server/internal/standingrules/catalog.go:301`）：

- 模板必须存在；`name` 1–200 字符、`conditionSummary` 1–500 字符；
- `tier` 必须在模板 `AllowedTiers` 内（如 `stale_conn_archive` 只能是 `human`）；
- `cooldownMinutes` 60–10080；`maintenanceWindow` 空或 `HH:MM-HH:MM`（`repairpolicy.ParseWindow`）；
- 指定 `assetIds` 时须同时指定组，最多 50 台，且每台必须属于该组、`os=linux`；`RequiresHostScope` 模板必须明确组与至少一台主机；
- 参数按模板校验（挂载点规范绝对路径、用户名格式 `linuxUserRe`、IPv4 前缀/地址等，见 `server/internal/standingrules/catalog.go:248`、`server/internal/standingrules/catalog.go:379`）。

### 3.3 待办匹配与执行流程

`MatchFinding`（`server/internal/standingrules/catalog.go:396`）只匹配 `enabled=true`、`status=open`、组与资产范围相符的待办；先用可选 `condition.keywords` 匹配，再按模板关键词匹配待办 `key + title + detail`（如磁盘容量、swap/OOM、崩溃循环、管理端口等）。

Runner 单活（`server/main.go:356`，`server/internal/standingrules/runner.go:85`，默认间隔 1 分钟，`server/internal/standingrules/runner.go:30`）每轮 `Tick`（`server/internal/standingrules/runner.go:105`）：

1. `reconcilePendingApprovals`（`server/internal/standingrules/runner.go:595`）推进上一轮已批准的提议（审批过期、拒绝、目标变化、待办已结案等都会收敛 run 状态）。
2. 读启用的规矩；取 `open` 且未被人/会话领走（租约空闲）的待办最多 200 条，按 `first_seen` 升序。
3. 每条待办逐条规矩匹配；每轮最多下发 5 台主机（`DefaultMaxHostDispatchesPerTick`，`server/internal/standingrules/runner.go:37`），提议执行每轮最多 3 条（`DefaultMaxProposalExecsPerTick`，`server/internal/standingrules/runner.go:36`）。
4. 主机须未退役、未停机保留、组一致、`os=linux`；`alreadyHandled`（`server/internal/standingrules/runner.go:168`）按 `(rule, finding, finding_first_seen)` 去重：`succeeded/failed/pending_approval/rejected` 不再处理；`queued_human` 仅在规矩仍为 `human` 档时算处理过；`skipped` 在 6 小时窗口内不重复（`skipDedupWindow`，`server/internal/standingrules/runner.go:33`）。
5. 按档位分派 `handleAuto` / `handlePropose` / `handleHuman`（`server/internal/standingrules/runner.go:201`）。

三档执行以代码为准：

| 档位 | 流程 | 落库状态 | 失败/边界 |
|---|---|---|---|
| `auto` | 窗口内且主机可执行（`canExec`，`server/internal/standingrules/runner.go:806`：Hub 启用、agent 在线、最近 5 分钟内在线、非 silent）→ 冷却快速检查 → 预探针 `ProbeSpec`（`server/internal/standingrules/plan.go:31`）→ `BuildPlan`（`server/internal/standingrules/plan.go:108`）→ `ReserveStanding` 预留 → `IssueExec` 下发并等待（5 分钟）→ 记录结果 | `succeeded` / `failed` / `skipped` | 预探针失败、方案不可用、冷却中记 `skipped`；执行/校验出错走 `recordAutoRunFailure`（`server/internal/standingrules/runner.go:537`） |
| `propose` | 预探针 + 方案 → 建 `Approval`（`origin=ai`，24 小时 TTL）→ 生成 run 并通知审批 | `pending_approval` → 批准后 `succeeded`/`failed`；拒绝/过期/取消 → `rejected`/`expired` | 审批超时、待办已结案、规矩停用或删除、主机变化均在 `reconcilePendingApprovals` 收口 |
| `human` | 调 `questions.Ask` 提一个 `policy` / `rule` 问题（同一规矩合并成一条），待办阻塞并写入 `work.question = Q-…` | `queued_human` | 若总控确定性查找直接答出（如管理员已写决定或规矩已非人工档），待办交回平台（`work_owner=ai`）按决定跟进；管理员改档位后同一待办按新档位再走一次 |

- 连续出错降级：同一 `auto` 规矩连续失败达到 `MaxConsecutiveFailures = 2`（`server/internal/standingrules/catalog.go:37`），自动把档位改为 `propose`，写 `degraded_at`/`degraded_reason`，落审计 `standing_rule_degraded` 并通知；管理员改档位时清零失败计数与降级字段（`server/internal/questions/answer.go:318-320`）。
- run 记录表 `standing_rule_runs`（`server/ent/schema/standingrulerun.go:17`，表名见 `server/ent/standingrulerun/standingrulerun.go:53`）：`rule_id`、`group_id`、`asset_id`、`finding_id`、`finding_first_seen`、`tier`、`status`（`succeeded` / `failed` / `pending_approval` / `rejected` / `expired` / `queued_human` / `skipped`，`server/ent/schema/standingrulerun.go:28`）、`hit_summary`、`command`、`command_id`、`approval_id`、`reservation_id`、`result`、`rollback`、`completed_at`。
- 审计事件：`standing_rule_created` / `standing_rule_deleted`（`server/internal/api/standing_rules.go:206`、`server/internal/api/standing_rules.go:362`）、`standing_rule_tier_changed`（`server/internal/questions/answer.go:324`）、`standing_rule_queued_human`、`standing_rule_proposed`、`standing_rule_auto_executed`、`standing_rule_auto_failed`、`standing_rule_degraded`、`standing_rule_proposal_executed` / `standing_rule_proposal_failed`（`server/internal/standingrules/runner.go:530`、`server/internal/standingrules/runner.go:587`）。

## 4. 提问协议（P2）与待答问题

### 4.1 问题模型与主题合并

- 类型 `kind`：`owner` / `authorization` / `policy` / `permission`；主题对象 `subject_kind`：`key` / `ip` / `asset` / `domain` / `change` / `rule` / `fact`（兼容存量单条续期）/ `renewal`（批量续期，`server/internal/questions/questions.go:36`、`server/internal/questions/questions.go:39`）。
- 规范化 `Normalize`（`server/internal/questions/questions.go:105`）：域名小写、去尾点、保留完整主机名，**不归到注册域**（避免授权扩大）；地址去多余写法；变更主题 `<资产 UUID>/<变更标识>`（标识匹配 `^[a-z0-9][a-z0-9._-]{0,79}$`，`server/internal/questions/change.go:29`、`server/internal/questions/change.go:32`）；批量续期主题 `<组 UUID 或 global>/<YYYY-MM-DD>/<对象类型>`（`server/internal/questions/renewal.go:57`）。
- 表 `questions`（`server/ent/schema/question.go:56`，表名 `server/ent/question/question.go:52`）：`kind`、`subject_kind`、`subject`、`status`（默认 `open`，另有 `answered` / `voided`）、`group_ids`、`incident_ids`、`finding_ids`、`evidence`、`renewal_items`（批量续期明细与逐条处理记录，`server/ent/schema/question.go:26`）、`asked_count`（默认 1）、`created_by`、`answer`（`QuestionAnswer`：`choice` / `holder` / `content` / `ruleId` / `tier` / `scope` / `expiresAt`）、`answered_by`、`answered_at`、`fact_id`、`rule_id`。
- 唯一约束：部分唯一索引 `question_open_subject` 在 `status='open'` 上唯一约束 `(kind, subject_kind, subject)`（`server/ent/schema/question.go:89`）；并发提问撞索引重试为合并（`questions.Ask`，`server/internal/questions/questions.go:161`）。
- 合并时追加关联组、事件、待办（各最多 200，`maxRefs`）与证据（最近 20，`maxEvidence`），`asked_count` 累计；`maxNote=500`（`server/internal/questions/questions.go:47`）。
- 同批问题：`BatchKeys`（`server/internal/questions/batch.go:14`）认同一结案审计拒绝里同类型、同对象类型、同一事件同一审计快照的 `ip`/`domain`/`key` 问题；列表给出 `siblings`，作答带 `siblings: true` 时 `AnswerBatch`（`server/internal/questions/batch.go:49`）一并作答（各自写事实、各自落审计）；父域范围答复不外推；资产、变更、规矩不成批。

### 4.2 提问入口

| 入口 | 约束 | 源码 |
|---|---|---|
| Pi 会话工具 `ask_controller` | 会话确定组、证据引用与提问人；`finding_id` 须本组 open 且（自主跟进任务）为本轮领取的待办；`incident_id` 须本组；模型不能就 `rule` / `fact` 提问；每会话最多新开 10 个问题（合并不限） | `server/internal/agentchat/ask.go:45`、`server/internal/agentchat/ask.go:41`、`server/internal/agentchat/ask.go:129` |
| 运维待办 | 标 `manual_business_decision` 前须已用 `ask_controller` 带 `finding_id` 提问，否则拒绝；问题编号记入 `work.question` | `server/internal/agentchat/finding_work.go:365`、`server/internal/agentchat/finding_work.go:552` |
| 常设规矩 `human` 档 | 提 `policy` / `rule` 问题，同一规矩合并；管理员已写决定则总控直接答 | `server/internal/standingrules/runner.go:239` |
| 结案审计 | 良性/运维会话审计拒绝时返回结构化 `missing_facts`（最多 3 条，只用于拒绝），服务端核对材料原文后提问；主机缺口由 `askHost` 提 `authorization` / `asset` 问题 | `server/internal/closurereview/review.go:64`、`server/internal/closurereview/missing.go:19`、`server/internal/closurereview/stall.go:73` |
| 受阻待办兜底 | `BlockedSweep` 对卡在 `humanBlockers` 且未挂问题的待办提变更类问题 | `server/internal/questions/blocked.go:18`、`server/internal/questions/blocked.go:23` |
| 授权续期 | `RenewalSweep` 先幂等回填存量事实的结构化 `effect`（`backfillFactEffects`）并条件作废存量未答的单条续期问题（`voidLegacyRenewals`），随后同轮按事实把 `effect=grant` 且距到期 ≤ 3 天的合成批量续期问题（`subject_kind=renewal`）；否定（`deny`）、说明性结论与单项变更授权（`authorization:change:` / `permission:change:`）不问续期，同一到期周期只问一次 | `server/internal/questions/digest.go:166`、`server/internal/questions/renewal.go:111`、`server/internal/questions/renewal.go:152`、`server/internal/questions/questions.go:52` |

### 4.3 确定性查找（`questions.Lookup`）

`Lookup`（`server/internal/questions/questions.go:346`）不调用模型，事实按组裁剪、只取有效：

| 问题类型 | 确定性答案来源 |
|---|---|
| `owner` | `key` 事实、覆盖来源地址的 `channel` 事实、`asset_role` 事实；已退役主机用退役记录作答；`parked_at` 停机保留主机在归属/策略问题直接作答；平台自身组件（环境变量、`TLS_CERT_FILE` 证书 SAN、`linkBase` 与在线资产进程/容器识别）直接答“OpenXDR 平台自身组件” |
| `authorization` / `permission` / `policy`（`key`） | 已答的 `<类型>:key:<指纹>` 决定事实；已有有效 `key` 归属事实但尚无授权决定时，把 `key` 事实挂进 `Context` 与问题证据，不直接作答 |
| 授权/权限（`domain`） | 完整主机名事实 `<类型>:domain:<主机名>`，或后缀链上的父域事实 `<类型>:domain-tree:<父域>`（只往上匹配）；共享托管/外带/隧道类域不给父域范围（名单写死在 `server/internal/questions/domain.go:12`，`DomainScopes` 在 `server/internal/questions/domain.go:42`） |
| 授权/权限（`asset`） | 同类型、同主机的主机级作答 `<类型>:asset:<资产>`；管理员在事实页直接录入的 `change` 事实（主题无前缀）算主机级授权；单项变更作答不算 |
| `change` | 只认变更标识完全相同的 `<类型>:change:<资产>/<标识>`；资产角色只作背景；带 `at` 时平台自己下发、成功执行、时间窗覆盖该时刻的写指令是答案（`changeRecords`，`server/internal/questions/questions.go:483`） |
| `rule` | 规矩已不是 `human` 档即以规矩为答复 |
| `fact` / `renewal` | 单条存量续期事实已停用/无到期/已不在提醒窗口视为已答；批量续期由 `settleRenewalBatch` 逐条收敛过期/停用/已续条目并统一结案（`server/internal/questions/renewal.go:397`） |
| 平台记录 | 意图只作 `Context` 参考，不构成授权结论；平台指令/退役/停机保留作为 `Records` |

- 答得出：返回依据编号，记事实引用 `facts.Cite`，落审计 `controller_answered`（`server/internal/questions/questions.go:161`）。自由文本到结构化主题的映射由提问方在工具调用里完成，合并靠规范化主题键，总控本身不用模型。
- 单活循环 `questions.Run`（`server/internal/questions/digest.go:500`，5 分钟 ticker，`server/main.go:339`）依次：`ReopenCrossChangeAnswers`（变更跨问题作答存量回滚，`server/internal/questions/change.go:131`）、`RenewalSweep`（结构化回填 `effect`、单条存量续期作废与新到期授权批量入队）、`VoidSweep`（关联待办与事件全结且悬置 > 24h 作废为 `voided`、`choice=voided_resolved`，`server/internal/questions/digest.go:275`）、`BackfillSweep`（确定性收敛与批量续期过期清理，`server/internal/questions/digest.go:364`）、`BlockedSweep`。
- 资产退役时同步把只涉已退役主机的待答问题置 `voided`（`choice=voided_retired`，`server/internal/assetretire/retire.go:485`），把未结待办按“资产已退役”关闭；停机保留应答问题（`server/internal/assetretire/park.go:240`）。

### 4.4 管理员作答与重新评估

- 只有平台管理员能作答（`server/internal/api/questions.go:529`）；普通问题写回、标已答、审计 `question_answered`、关联待办重排队在同一事务（`questions.Answer`，`server/internal/questions/answer.go:68`）；批量续期问题走 `AnswerRenewalBatch`（`server/internal/questions/renewal.go:258`），可一次全部续期、全部不续或逐条挑着答，每条事实在独立短事务内校验、仅更新原事实 `expires_at`（不扩大授权范围）并落独立审计（`fact_renewed` / `fact_renewal_declined`），单条校验失败或数据库错误只影响该条且完整返回前面已成功条目，全部条目决定后结案、未答条目按期失效且绝不自动续期。
- 表单按问题类型：`owner` → `claim`（持有人 + 用途）或 `unknown`；`authorization`/`permission` → `grant` / `deny`、范围、有效期默认 30 天、1–365 天（`DefaultGrantDays`/`MaxGrantDays`，`server/internal/questions/answer.go:29`、`server/internal/questions/answer.go:31`）；`policy` → `rule`（改规矩档位，档位须在模板允许范围，`server/internal/api/questions.go:570` 预校验）或 `decision`；`fact` / `renewal` 续期 → 逐条或整批 `grant`（在原到期时间上延长）或 `deny`。
- 域名问题范围：默认仅此主机名（主题 `<类型>:domain:<主机名>`），可选 `DomainScopes` 给出的某一级父域（`<类型>:domain-tree:<父域>`）；共享类域服务端同样拒绝（`subjectFor`，`server/internal/questions/answer.go:138`）。
- 写回语义：“不认识”“不授权”写成 `decision` 事实并带结构化 `effect=deny`，避免被当作资产角色/已授权变更兜底且到期不问续期；`asset`/`change` 的 `grant` 写成 `change` 事实并带 `effect=grant`；其余写 `key` / `channel` / `asset_role` / `decision`（`owner`，`server/internal/questions/answer.go:203`；`grant`，`server/internal/questions/answer.go:238`）；`renew` / `AnswerRenewalBatch` 延长原事实到期时间并审计 `fact_renewed`（`server/internal/questions/answer.go:268`、`server/internal/questions/renewal.go:319`）。
- 重新评估：`requeue`（`server/internal/questions/answer.go:344`）按问题自己的 `finding_ids` 找 `open` 待办，清阻塞、`work_owner=ai`、下次复查设为现在；事件不改状态，新事实进入结案审计“权威事实”一节使快照指纹变化，审计员自然重审；API 作答后还会把关联 `open`/`triaged` 事件的 `work_next_check_at` 提前（`server/internal/api/questions.go:599`）。已答答复也会注入待办跟进/命令评审材料（`server/internal/questions/questions.go:532`，`server/internal/findingreview/review.go:204`、`server/internal/commandreview/review.go:239`）。
- 每日 09:00（`DISPLAY_TZ`）的[日报](../03-detection/notify.md)列出新增待答问题，最多 5 行，其中全部新增续期问题合计成一行（`授权续期｜N 批共 M 条授权即将到期`）。存量只报总数，重启后沿用 `notify.daily` 中上次成功发送的编号集合。
- 控制台 `/control` 页面六个标签：`overview` / `questions` / `keys` / `facts` / `intents` / `rules`（`web/src/pages/ControlPage.tsx:24`）；`?ref=F-…` / `I-…` / `R-…` 可定位并高亮对应行。权限：viewer 只读；analyst 可登记自己名下通道/钥匙的意图、在所属组写记忆；admin 才能作答、认领钥匙、增改停用事实与规矩、删除自定义规矩。所有写操作留审计，不提供批量“全部同意”。

## 5. SSH 钥匙盘点与认领

- 采集：agent 以 root 上报 `AuthorizedKeysFile` / `AuthorizedKeysCommand` 覆盖的授权钥匙，只报指纹（`SHA256:<43 位 base64>`，`server/internal/sshkeys/sshkeys.go:53`）、注释、账号与选项，不报公钥原文；快照通过 gRPC `ReportSSHKeys` 上报（`proto/agent.proto:15`、`proto/agent.proto:183`），由 `sshkeys.Service.IngestSnapshot` 物化（`server/internal/sshkeys/sshkeys.go:176`，在 `server/main.go:278` 注入 gRPC）。详见 [主机接入与 SSH 纳管](../02-collection/enrollment.md)。
- 观测不是事实：`List`（`server/internal/sshkeys/sshkeys.go:823`）把钥匙观测与 `ssh_logins` 交叉比对，得到 `usageStatus`（`active` 在用 / `idle` 90 天无登录，`IdleWindow`，`server/internal/sshkeys/sshkeys.go:43`）与 `claimStatus`（`claimed` / `unclaimed`，`server/internal/sshkeys/sshkeys.go:793`）；在用的排前面（`compareKeyRows`，`server/internal/sshkeys/sshkeys.go:975`）。
- 认领：仅管理员通过 `POST /api/ssh-keys/claim` 确认持有人、所在机器、用途（可标 `shared`、设有效期 0–3650 天），写回一条 `source=human` 的 `key` 事实并审计 `fact_created`（`server/internal/api/sshkeys.go:59`）；重复认领返回 409。公钥注释只作提示。
- 新钥匙：`handleNewKey`（`server/internal/sshkeys/sshkeys.go:578`）查写入它的登录会话、照常告警（`xdr:new-ssh-key`），并可生成待批移除提议（`EnsureRemovalProposal`，`server/internal/sshkeys/sshkeys.go:738`；`POST /api/ssh-keys/{id}/propose-removal`，`server/internal/api/sshkeys.go:178`），**从不自动删除**。
- 与 identity 的交叉：钥匙指纹与 `login_session.key_fp` 同格式；身份图、登录归一化与目录账号候选见 [身份来源与关联](../06-assets/identity.md)；运维会话结案要求 `key` 事实有效且非共享（`server/internal/closurereview/ops.go:428`）；`sshkeys.matchKeyFact` / `anyVisibleKeyFactShared`（`server/internal/sshkeys/sshkeys.go:1011`、`server/internal/sshkeys/sshkeys.go:1040`）按资产→组→全局优先级匹配钥匙事实，任一可见生效事实标 `shared=true` 即按共享处理。

## 6. 组内长期记忆（memories）

- 定位：AI 与人积累的环境知识，是背景不是指令；人工写的优先，AI 只能删改自己写的（`server/internal/memories/memories.go:1`，详见 [Copilot 与长期记忆](copilot.md#长期记忆)）。
- 表 `memories`（`server/ent/schema/memory.go:20`，表名 `server/ent/memory/memory.go:34`）：`group_id`、`asset_id`（空表示整个组）、`content`、`source`（`ai` / `human`）、`author`、`session_id`；索引 `(group_id, updated_at)`。
- 约束：每组最多 200 条（`Max`，`server/internal/memories/memories.go:20`）、单条 1–500 字（`MaxRunes`，`server/internal/memories/memories.go:23`，`Clean` 在 `server/internal/memories/memories.go:49`）；满额返回 409 提示先删过时条目（`server/internal/api/memories.go:74`）。
- 复核提示 `Review`（`server/internal/memories/memories.go:36`）：人工记忆不标；AI 写的否定性结论（“做不到/查不了/没有工具”正则，`server/internal/memories/memories.go:31`）总是标“可能已过时，先重试”；其余 AI 记忆超过 `ReviewAfter = 30 天`（`server/internal/memories/memories.go:26`）标“超过 30 天没复核”。`Of`（`server/internal/memories/memories.go:58`）按人工优先、再按更新时间取最多 200 条，注入对话/巡检/研判（`server/internal/agentchat/service.go:718`、`server/internal/triage/engine.go:1362`）。
- API（`server/internal/api/memories.go:32`）：`GET /api/memories`（viewer，按组裁剪）、`POST /api/memories`（组内 analyst，写 `source=human`）、`PATCH /api/memories/{id}`（改为人工写入）、`DELETE /api/memories/{id}`；审计 `memory_create` / `memory_update` / `memory_delete`。AI 会话通过 `remember` / `forget` 工具写入，只能删自己会话写的记忆（见 [Copilot](copilot.md)）。

## 7. 数据表、状态机、权限与限制

### 7.1 数据表速查

| 表 | 用途 | 关键约束/索引 |
|---|---|---|
| `facts` | 权威事实 | `(kind, subject)`、`asset_id`；有效 = 未停用且未过期 |
| `intents` | 运维意图 | `(key_fingerprint, expires_at)` |
| `standing_rules` | 常设规矩 | `builtin_key`、`(enabled, tier)`、`group_id` |
| `standing_rule_runs` | 命中与执行记录 | `(rule_id, created_at)`、`status`、`(finding_id, rule_id)`、`(asset_id, created_at)` |
| `questions` | 待答/已答问题 | 部分唯一 `question_open_subject`（`status='open'`）、`(status, updated_at)`、`(subject_kind, subject)` |
| `memories` | 组内长期记忆 | `(group_id, updated_at)` |
| `ssh_key_observations` / `ssh_key_baselines` | 钥匙观测与主机授权配置基线（ent schema `server/ent/schema/sshkey.go`） | 由 `sshkeys` 维护 |

### 7.2 状态机

- 问题：`open` → `answered`（管理员、`auto_lookup` 或停机保留 `parked`）或 `voided`（`voided_resolved` / `voided_retired` / `voided_superseded` / `voided_expired`）；`ReopenCrossChangeAnswers` 可把误自动作答的 change 问题置回 `open` 并审计 `question_reopened`（`server/internal/questions/change.go:131`）。
- 常设规矩：`enabled` 开关；`tier` 可由管理员改，或 `auto` 连续失败 2 次自动降为 `propose`；改档位清零 `consecutive_failures` 与降级字段。
- 规矩 run：`pending_approval` → `succeeded` / `failed` / `rejected` / `expired`；`human` 直接 `queued_human`；条件不满足或探针失败记 `skipped`（6 小时内不重复）。
- 意图：`starts_at` 生效，`expires_at` 自动失效，`ended_at` 提前结束。

### 7.3 权限与审计

- 读：viewer 及以上，按组作用域裁剪（事实、意图、规矩、问题、记忆、钥匙）；非全局管理员仅见涉及本组的问题、只计可见事件/待办（`visibleQuestion`，`server/internal/api/questions.go:166`）。
- 写：admin 可增改停用事实、认领钥匙、增改删规矩（内置规矩不可删，只能停用，`server/internal/api/standing_rules.go:342`）、作答问题；analyst 可登记名下意图、写组内记忆；意图只能由登记人或 admin 结束。
- 审计事件：`fact_created` / `fact_updated` / `fact_retired`、`intent_registered` / `intent_ended`、`standing_rule_created` / `standing_rule_deleted` / `standing_rule_tier_changed`、`standing_rule_queued_human` / `proposed` / `auto_executed` / `auto_failed` / `degraded` / `proposal_executed` / `proposal_failed`、`controller_answered`、`question_created` / `question_answered` / `question_voided` / `question_reopened`、`fact_renewed` / `fact_renewal_declined`、`memory_create` / `memory_update` / `memory_delete`、`asset_parked`。

### 7.4 边界与已知限制

- 事实只来自权威来源；日志、事件、模型输出不能变成事实；外部仓库变更记录只作佐证（`corroborating_changes`），不生成 `F-` 编号。
- 意图只解释行为不放行，不覆盖高危类别，不跨出主机/时间窗；事后补登只作参考。
- 确定性查找不用模型；总控不批准提议、不替代独立审计；`decision` 主题事实不带资产时会进入该组所有事件的审计材料，一次作答可能让组内曾被拒事件重审一轮。
- 旧研判引擎 `triage` 只有只读调查工具，未注册 `ask_controller`；对应的 Pi 会话（事件调查、运维跟进、对话）都有（`server/internal/triage/engine.go:1405`）。
- `ask_controller` 每会话最多新开 10 个问题；合并证据最多 20 条、关联引用各最多 200；每日群消息最多列 20 行。
- 共享钥匙无法唯一定位操作主体，明确排除在运维会话自动结案之外；平台不自动删除任何 SSH 钥匙。
- 单条规矩最多指定 50 台主机；维护窗口用服务器本地时区；`canExec` 要求 Hub 启用、agent 在线且最近 5 分钟内活跃。
- P3（根因归并、平台级单一执行者、优先级与预算）仍为设计，见 [09-history/autonomy-controller-design.md](../09-history/autonomy-controller-design.md)。

## P2 实现说明（2026-11-15）

P2 代码在 `server/internal/questions`（问题、确定性查找、合并、作答、批量续期提醒、群消息摘要），表 `questions`（`server/ent/schema/question.go:56`）。

**问题与合并**：类型（`owner` / `authorization` / `policy` / `permission`）与主题对象（`key` 指纹、`ip` 地址或网段、`asset` 资产、`domain` 域名、`change` 资产上的变更、`rule` 常设规矩、`fact` 兼容单条到期事实、`renewal` 批量续期）。主题先规范化：域名小写、去尾点，保留完整主机名，**不归到注册域**（避免把单个 COS 桶授权扩大成整个云厂商）；地址去掉多余写法。控制台按注册域分组展示，每个问题仍各自作答。同一 `(kind, subject_kind, subject)` 同时只有一条待答（部分唯一索引 `question_open_subject`，并发提问撞索引就重试为合并），合并时追加关联组、事件、待办（各最多 200）与证据（最近 20 条），`asked_count` 累计被问次数（`server/internal/questions/questions.go:214`、`server/internal/questions/questions.go:276`）。

**提问入口**：
- Pi 会话工具 `ask_controller`（沙箱里是 `xdr ask`）：`{type, subject:{kind,value}, question, finding_id?, incident_id?, at?}`；change 问题必须带 `change_key`（带待办且没给时按 `finding-<key>` 生成）。组、证据引用与提问人由会话确定：主机、待办、事件必须属于本组，跟进任务只能引用本轮领取的待办；模型不能就规矩或事实提问。每个会话最多新开 10 个问题，合并不限（`server/internal/agentchat/ask.go:45`）。
- 运维待办：`track` / `saveFindingPlan` 要把阻塞改成 `manual_business_decision` 时，必须已有关联这条待办的待答问题（先 `ask_controller` 带 `finding_id`），否则拒绝；总控答得出时没有待答问题，也就标不了需人工。阻塞时把问题编号记在 `work.question`，控制台待办详情显示“已向总控提问 Q-…”（`server/internal/agentchat/finding_work.go:364`）。P2 之前已标 `manual_business_decision` 的待办不迁移。
- 常设规矩 `human` 档：不再逐条推送，改为提 `policy` / `rule` 问题，同一规矩合并成一条；管理员对规矩写过决定的，总控直接答复，待办交回平台（`server/internal/standingrules/runner.go:239`）。管理员改档位后同一待办按新档位再走一次。
- 结案审计：良性/运维会话审计员回复多一个结构化字段 `missing_facts`（最多 3 条，只用于拒绝）：拒绝原因是行为落在已登记事实范围之外时，列出缺的事实 `{kind: authorization|owner|policy, subject_kind: domain|ip|key|asset, subject}`。服务端核对后才提问：域名、地址、指纹必须在审计材料原文里出现过，主机名必须是本事件的主机（换成资产 ID）；对不上的丢弃（`server/internal/closurereview/missing.go:44`）。提问在审计结论落库之后做，失败只记日志（`server/internal/closurereview/missing.go:19`）。

**确定性查找**（`questions.Lookup`，不调用模型）：事实按组裁剪、只取有效；钥匙归属看 `key` 事实，授权/权限/策略看已答的 `<类型>:key:<指纹>` 决定事实（已有有效 `key` 归属但尚未作答授权时，把 `key` 事实固定挂进 `Context` 与问题证据，避免管理员再翻事实表）；地址归属看覆盖它的 `channel` 事实；主机归属看 `asset_role`；主机或变更授权看该主机的 `change` 事实（管理员直接录入的也算）；已退役主机直接用退役记录作答；`parked_at` 停机保留主机用停机保留记录回答归属/策略；平台自身组件（服务端配置环境变量、`TLS_CERT_FILE` 证书 SAN、通知 `linkBase` 及在线资产上的 `openxdr-server` / `sandboxd` / `openxdr-witness` 等进程与容器确定性识别）在归属类问题上直接答“这是 OpenXDR 平台自身组件”（`server/internal/questions/platform.go:287`）；域名还按后缀链往上匹配 `<类型>:domain-tree:<父域>`；规矩已非人工档就以规矩为答复；变更类带 `at` 时平台自己下发、成功执行、窗口覆盖该时刻的写指令是答案（`server/internal/questions/questions.go:483`）。运维意图只作参考附上，不构成授权结论。答得出返回依据编号、记一次事实引用、落审计 `controller_answered`。

**过时与退役收敛**：资产退役时（及单活兜底循环）把只涉已退役主机的待答问题按“资产已退役，问题作废”（`status=voided`，`choice=voided_retired`）关闭并审计 `question_voided`；关联待办与事件均已解决/关闭、悬置超过 24 小时（`StaleQuestionAge`，`server/internal/questions/digest.go:26`）仍未作答的问题由 `VoidSweep` 自动作废（`choice=voided_resolved`，不写事实）；停机保留（`asset_parked`）收敛静默待办与“是否计划停机”问题（`server/internal/assetretire/park.go:240`）。

**每日群消息**只列问题编号、类型和受限对象标签（全部新增续期问题合计成一行），附 `/control?tab=questions` 链接。指纹截短、域名去链接化，不放作答令牌、提问原文、钥匙注释、命令行和审计理由（`server/internal/notify/daily.go:139`）。

**作答**：控制台总控页“待答问题”标签（菜单徽标为待答数），卡片显示一句话与影响面，展开才看关联事件、待办、续期清单与证据原文（标明不可信）。只有平台管理员能作答；表单按类型：归属 → 认领（持有人、用途）或不认识；授权/权限 → 授权或不授权、范围、有效期（默认 30 天，1–365）；策略 → 调整规矩档位或写入决定；批量续期 → 列出同批各条授权，支持全部续期、全部不续或逐条挑着答，每条独立事务写回与审计（单条失败不连累其余，不扩大范围，不自动续期）。域名问题可选“仅此主机名”或“整个 `<父域>`”（`DomainScopes` 从主机名逐级往上取到注册域；共享托管/外带/隧道类域不给父域，服务端同样拒绝，`server/internal/questions/domain.go:42`）。“不认识”“不授权”写成 `decision` 事实并带 `effect=deny`，同类问题下次由总控直接答复，到期后默认即不授权故不再问续期；它们不会被当作高危告警的业务兜底（`server/internal/questions/answer.go:68`、`server/internal/questions/renewal.go:258`）。

**重新评估**：待办——问题自己的 `finding_ids` 里 `open` 待办解除阻塞、交回平台（`work_owner=ai`）、下次复查设为现在（`requeue`，`server/internal/questions/answer.go:344`）。事件——结案审计快照指纹本来就包含材料里的权威事实一节；作答写回的事实除按资产、登录身份、组被正常查到外，还会按“已答问题关联了这个事件”直接并进该事件的权威事实一节（`questions.FactsForIncident`，`server/internal/questions/questions.go:550`），快照必然变化，“同快照不再重审”自动失效，审计员按新事实重审。

**到期提醒**：单活任务 `questions-renewal`（`server/main.go:339`）每 5 分钟运行一轮：`backfillFactEffects` 按原已答问题的结构化 `answer.choice` 回填存量事实的 `effect`（不猜文字），`voidLegacyRenewals` 条件作废存量未答的单条续期问题，同轮 `RenewalSweep` 仅对 `effect=grant` 的授权与权限事实在到期前 3 天（`RenewBefore`，`server/internal/questions/questions.go:52`）按「组 × 到期日 × 类型 × 对象类型」合成 `renewal` 批次问题；同一到期周期只问一次，续期后到期时间后移才进入下一周期；管理员手工录入与否定结论均不触发续期（`RenewalSweep`，`server/internal/questions/digest.go:166`）。只批准一项变更的授权到期直接归档，也不问续期；归档后它只回答到期前的旧事：事件在到期后没有新告警，或待办在到期前就有，`Lookup` 仍用它作答，其余照常提问（`singleChange`、`archivedChange`，`server/internal/questions/change.go:64`、`server/internal/questions/change.go:71`）。

**已知取舍**：
- `decision` 主题事实不带资产时会进入该组所有事件的审计材料，一次作答会让组内被拒过的事件全部重审一轮（与改事实的现有效果一致）。
- 旧研判引擎（`triage`）只有只读调查工具，没有注册 `ask_controller`；研判对应的 Pi 会话（事件调查、运维跟进、对话）都有。
- 只改了良性审计的提示词；提示词变化会让快照指纹全部变化，上线后被拒过的良性事件会按新口径重审一轮。

## 源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/facts/facts.go` | 事实类型/校验、`Lookup`/`Render`/`Cite`/`HostRefs`/`ForGroup`、意图 `CheckIntent`/`Register` |
| `server/internal/standingrules/catalog.go` | 10 个动作模板、`SeedBuiltins`、`ValidateInput`、`MatchFinding`、`Ref` |
| `server/internal/standingrules/plan.go` | 预探针 `ProbeSpec`、动作方案 `BuildPlan` 与各模板命令构建、回退提示 |
| `server/internal/standingrules/runner.go` | 单活 `Runner`：三档执行、提议对账、去重、冷却、连续出错降级、run 记录 |
| `server/internal/questions/questions.go` | 问题模型、`Normalize`、`Ask`、确定性 `Lookup`、`AnswersForFinding`/`FactsForIncident` |
| `server/internal/questions/answer.go` | 管理员作答写回事实/规矩、续期、审计、待办重排队 |
| `server/internal/questions/change.go` | 变更主题 `<资产>/<标识>`、存量跨问题作答回滚 |
| `server/internal/questions/domain.go` | 注册域、父域范围、共享托管/外带/隧道域名单 |
| `server/internal/questions/digest.go` | `Run` 单活循环、`Digest`、`RenewalSweep`、`VoidSweep`、`BackfillSweep` |
| `server/internal/questions/renewal.go` | 存量 `effect` 结构化回填、单条存量续期收敛、批量续期逐条独立事务作答与过期清理 |
| `server/internal/questions/batch.go` | 同批问题 `BatchKeys` / `Siblings` / `AnswerBatch` |
| `server/internal/questions/blocked.go` | 受阻待办 `BlockedSweep` |
| `server/internal/questions/platform.go` | 平台自身组件确定性识别（环境变量、证书 SAN、进程/容器） |
| `server/internal/questions/tool_schema.go` | `ask_controller` 工具名、描述与参数 schema |
| `server/internal/questions/change.go`、`server/internal/agentchat/ask.go` | Pi 会话 `ask_controller` 工具执行与约束 |
| `server/internal/memories/memories.go` | 长期记忆读取、复核提示、长度与上限常量 |
| `server/internal/sshkeys/sshkeys.go` | SSH 钥匙快照物化、登录交叉比对、新钥匙处理与移除提议、钥匙清单 |
| `server/internal/notify/daily.go` | 待答问题合入日报（`notify.daily`） |
| `server/internal/api/control.go` | `/api/facts`、`/api/intents` 路由与权限 |
| `server/internal/api/standing_rules.go` | `/api/standing-rules` 模板、增改删、runs 路由 |
| `server/internal/api/questions.go` | `/api/questions` 列表、详情、作答路由与作用域裁剪 |
| `server/internal/api/sshkeys.go` | `/api/ssh-keys` 清单、认领、移除提议 |
| `server/internal/api/memories.go` | `/api/memories` 增改删查 |
| `server/ent/schema/fact.go`、`intent.go`、`standingrule.go`、`standingrulerun.go`、`question.go`、`memory.go` | 六张表的 ent 定义 |
| `server/internal/triage/engine.go`、`server/internal/closurereview/` | 研判与结案审计引用事实/意图、缺口提问、运维会话核验 |
| `server/main.go` | 单活任务装配（`questions-renewal`、`standing-rules`）、路由挂载、`SeedBuiltins` |
| `web/src/pages/ControlPage.tsx`、`web/src/components/Control*Tab.tsx` | 控制台总控页与各标签页组件 |
