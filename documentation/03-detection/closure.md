# 复核口径与自动结案

本篇说明 OpenXDR 中"事件与运维待办如何离开未结案状态"的全部口径：哪些事件需要人复核（`review` 统一谓词），哪些可以不经提案自动结案（`closurereview` 的良性、运维会话、全部噪声、已遏制威胁分支；`attemptoutcome` 的认证未得手核验；`suppressclose` / `assetretire` 的专项结案），哪些必须转人工并进入每日汇总，以及人工接管、新证据重开与准确度统计。所有自动结案都遵循"拿不准就保留、缺证不结案"的失败策略；结案来源记录在 `incident.resolution_source`，与人工结论可区分。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[检测与降噪主链路](pipeline.md)、[AI 事件研判](triage.md)、[误报抑制与良性链](suppress.md)、[通知与待复核汇总](notify.md)、[AI 运行时与 copilot](../04-ai/copilot.md)、[自主响应](../05-response/autonomous-response.md)、[已遏制威胁结案](../05-response/contained-closure.md)、[REST API 参考](../07-platform/api.md)。

## 1. 总览：结案路径与来源

`incident.status` 的终态有 `closed`（属实已处置）、`authorized`（授权活动）、`false_positive`（误报或良性）；未结案为 `open`、`triaged`（`server/internal/review/review.go:28`）。每条路径写入的 `resolution_source` 与 `resolved_by` 不同：

| 机制 | 入口 | 状态 | resolution_source | resolved_by | 是否调模型 |
|---|---|---|---|---|---|
| 人工单条/批量结案 | `POST /api/incidents/{id}/status`、`/batch-status` | 人选定 | `NULL`（写了理由）/ `ai_verdict`（无理由但采纳研判）/ `ai_proposal`（备注等于提案） | 用户名 | 否 |
| AI 提案人采纳 | `agentchat` `propose_close` + 上述接口 | 人选定 | `ai_proposal` | 用户名 | 提案由会话模型生成 |
| 独立结案审计：良性 | `closurereview` `Review` | `false_positive` | `ai_review` | `system` | 是 |
| 独立结案审计：已遏制 | `closurereview` `Review` | `closed` | `ai_review` | `system` | 是 |
| 独立结案审计：运维会话 | `closurereview` `Review` | `authorized` | `ops_session` | `system` | 是 |
| 全部告警已是噪声 | `closurereview` `closeNoise` | `false_positive` | `suppression` | `system` | 否 |
| 认证失败族"未得手" | `attemptoutcome.Closer` | `closed` | `attempt_verified` | `system` | 否（确定性查询） |
| 退役资产未结事件兜底 | `assetretire.Closer` | 见实现 | `asset_retired` | `system` | 否 |
| 运维待办（finding） | `agentchat` `track` + `findingreview` | finding `resolved` | — | `system` 审计员身份 | 是 |

`review.ClosedBy = "system"`（`server/internal/review/review.go:22`）用来区分系统自动结案与分析师人工结论。AI 提案（`closure_proposal`）本身不是结案，人采纳或忽略后才生效（`server/internal/agentchat/closure.go:35`、`:74`、`server/internal/api/api.go:199`）。

```text
triaged 事件
  ├─ 人工：POST /api/incidents/{id}/status ──> closed / authorized / false_positive
  ├─ 关联引擎批量：ReopenContained / ReopenForPendingAlerts（新证据重开）
  ├─ attemptoutcome（认证失败族，静默 >= ATTEMPT_QUIET_HOURS）──> closed + attempt_verified
  ├─ closure-review 单活循环（每 5 分钟，游标 100/轮）
  │    ├─ containedEligible ──> 已遏制威胁 ──> closed + ai_review
  │    ├─ eligible(提案)    ──> 平台只读提案 ──> false_positive + ai_review
  │    ├─ opsEligible       ──> 已登记运维会话 ──> authorized + ops_session
  │    ├─ benignEligible    ──> 良性低危 ──> false_positive + ai_review
  │    ├─ 全部告警为噪声   ──> false_positive + suppression
  │    └─ 确定结不掉         ──> work.owner=human, stage=escalated（HandoffPrefix）
  └─ janitor.AutoClose（AUTO_CLOSE_BENIGN_DAYS=7）：给已有当前良性提案的到期事件触发 Review
```

## 2. 统一口径：`server/internal/review`

`review` 包注释明确：通知推送、待复核计数与列表、良性事件自动结案共用一套定义，改一处全跟着变（`server/internal/review/review.go:1`）。关键常量：`Severity = 4`（高危及以上的阈值，用于高危可疑复核、误报统计与自动化识别边界，`server/internal/review/review.go:19`）；`ClosedBy = "system"`（`:22`）；`HandoffPrefix = "AI 无法自动结案："`（`:25`）。

### 2.1 谓词定义

| 谓词 | 语义 | 源码 |
|---|---|---|
| `unresolved()` | `status IN ('open','triaged')`，引擎已研判未结案的也算未结案 | `server/internal/review/review.go:28` |
| `benign()` / `suspicious()` | 读 `ai_verdict->>'verdict'`，无结论或字段缺失都不算 | `server/internal/review/review.go:31`、`:38` |
| `humanEscalation()` | 研判 `response_tier` 为 `contain`/`isolate`，或 `action_codes` 含 `review_response` | `server/internal/review/review.go:45` |
| `severe()` | 任一告警 `severity >= 4` | `server/internal/review/review.go:55` |
| `uncoveredSevere()` | 有严重级告警，或有高危告警所在主机没有 `facts.HostCoverage` 有效主机事实兜底（单项变更批准不算） | `server/internal/review/review.go:59` |
| `quiet()` | 静默自治：已研判、非升级待重研判、非诱饵观察、无需人工响应、工作计划受管，且（良性且无缺事实高危）或（可疑且低于高危） | `server/internal/review/review.go:102` |
| `Needed()` | 未结案且不满足 `quiet()`：需人复核 | `server/internal/review/review.go:120` |
| `StaleBenign(before)` | 到期良性：`triaged`、无升级待重研判、`benign`、无缺事实高危、无 `collect_original_records` 证据缺口、工作计划受管、无人工响应、非诱饵观察、创建早于 `before` | `server/internal/review/review.go:127` |
| `SevereBenign()` | 未结案、良性、但有缺事实兜底的高危/严重告警：按天汇总推送 | `server/internal/review/review.go:82` |
| `HandedOff()` | 未结案且 `work.owner='human'`、`work.reason` 以 `HandoffPrefix` 开头：转人工进每日汇总 | `server/internal/review/review.go:68` |
| `DecoyOnly()` | 只有诱饵观察（规则 ID 前缀 `decoy.ObservationRulePrefix`），站内复核不推送 | `server/internal/review/review.go:92` |

`managedWork()`（`server/internal/review/review.go:149`）要求 `work.owner='ai'`、`stage IN ('followup','monitoring')`、`version=1`、`verdict_at=triaged_at`、`evidence_key=GREATEST(created_at, evidence_at, urgent_at)`，且 `stage='monitoring'` 或 `work_next_check_at` 非空——防止旧工作计划被当作当前自治状态。

### 2.2 重研判口径（`server/internal/review/retriage.go`）

`status=open` 表示尚无可用结论；已研判（`triaged`）后再并入新证据不改状态，只推进 `evidence_at`（升级类另推进 `urgent_at`）。`triaged_at` 为空时按 `-infinity` 比较（拿不准不当作已看过，`server/internal/review/retriage.go:20`）。

- `Retriage()`：`triaged` 且 `evidence_at > triaged_at`，旧结论仍可用，冷却到期后重研判（`server/internal/review/retriage.go:28`）。
- `Urgent()`：`triaged` 且 `urgent_at > triaged_at`，旧结论不作数，立即重研判，通知等新结论（`server/internal/review/retriage.go:33`）。
- `IsRetriage` / `IsUrgent` 给已加载行用同一口径（`server/internal/review/retriage.go:37`、`:42`）。

### 2.3 四处共用

- **通知**：`notify` 只推 `review.Needed()` 且非 `SevereBenign`、非 `DecoyOnly`；推送健康检查 `Pending` 同口径（`server/internal/notify/notify.go:324`、`:348`、`:359`，`server/internal/notify/health.go:60`）。
- **每日汇总**：`SevereBenign()` 与 `HandedOff()` 合并进"高危良性待确认 / AI 无法自动结案的事件"每日消息（`server/internal/notify/severe_benign.go:41`、`:46`）。
- **总览与列表**：`stats.ReviewIncidents` 用 `review.Needed()`（`server/internal/api/stats.go:87`）；`GET /api/incidents?status=review` 与分组列表同一谓词（`server/internal/api/api.go:211`，`server/internal/api/incidentbatch.go:73`）。
- **自动结案**：`janitor.AutoClose` 用 `review.StaleBenign`（`server/internal/janitor/autoclose.go:46`）；`closurereview` 沿用 `HandoffPrefix`、`ClosedBy`、`Severity`。

## 3. 独立结案审计引擎 `server/internal/closurereview`

包注释：独立复核良性与已遏制威胁结案，缺证或不确定时保留事件（`server/internal/closurereview/review.go:1`）。`Actor = "system:closure-review"`（`:46`）。

### 3.1 调度、快照与一致性

- **单活循环**：`cluster.RunLeader(ctx, db, "closure-review", ...)` 同时承载 `janitor.AutoClose`（若 `AUTO_CLOSE_BENIGN_DAYS > 0`）与 `closureReviewer.Run`，两条路共用同一租约，不会在不同节点为同一事件各调一次模型（`server/main.go:311`、`:309`、`:314`）。`Interval` 默认 5 分钟（`server/internal/closurereview/review.go:228`、`:1047`）。
- **分页轮转**：`Sweep` 每轮按 `id > cursor` 取 `status=triaged` 至多 100 条，扫完回绕，避免被拒绝的旧事件长期占住队首（`server/internal/closurereview/review.go:957`）。
- **单事件退避**：单个事件推理超时/报错记退避（首次 15 分钟，逐次翻倍，上限 6 小时 `maxSweepBackoff`），连续模型失败达到 `modelDownAfter = 3` 视为服务整体不可用，结束本轮但游标照走（`server/internal/closurereview/review.go:986`、`:1010`、`:1024`）。
- **快照与指纹**：`material` 含研判、告警、原始事件、事实、血缘等，`fingerprint(m)` 覆盖全部批次与提示词；同一快照的审计记录按 `snapshot=<hash>` 前缀查 `audit_logs`（`server/internal/closurereview/review.go:664`、`:810`）。同一快照默认只审一次；只有服务端驳回审计员批准或回复不合格时，带 `server_feedback` 再审一次，第二次仍不过才转人工（`server/internal/closurereview/review.go:814`、`server/internal/closurereview/stall.go:97`）。
- **事务 CAS**：批准后开 `Serializable` 事务重新加载材料并比对指纹，再以 `status='triaged' AND triaged_at=...` 条件更新，防人工终态或并发新提案被覆盖（`server/internal/closurereview/review.go:852`、`:865`、`:883`）。
- **分支优先级**：`loadWithRules` 依次尝试 `containedEligible` → `eligible`（平台只读提案）→ `opsEligible` → `benignEligible` → 若均不匹配且不可系统复核则 `verdictStall`（`server/internal/closurereview/review.go:467-511`、`:514`）。
- **第三方连接器内容**：含连接器告警、或结论带 `external_evidence` 的事件，在剔除噪声与各分支之前就转人工，任何分支都不自动结案（`server/internal/closurereview/review.go:472-483`）。内容是外部产品自报的，服务端没有可核验的来源链。抑制回溯结案与认证未得手结案用同一谓词 `review.External()` 排除（`server/internal/review/external.go:19-23`）。
- **共同前提 `systemReviewable`**：`status=triaged`、`triaged_at` 非空且不早于创建时间、无人工接管/锁定、`evidence_at`/`urgent_at` 不晚于 `triaged_at`、研判心跳不在近 2 分钟内（`server/internal/closurereview/contained.go:60`）。
- **结果写入**：批准时按分支写 `false_positive`/`closed`/`authorized`、`resolved_by='system'`、`resolution_source='ai_review'` 或 `ops_session`，清空 `closure_proposal`，`incidentwork.Refresh`，`incidentstate.Record(StatusChanged)`，落 `incident_closure_ai_reviewed` 审计（`server/internal/closurereview/review.go:866`、`:883`、`:921`）。批准理由与正面证据拼入 `resolution`。

### 3.2 服务端驳回校验（`rejection`）

模型输出按 `decisionSchema`（`approve`、`reason`、`positive_evidence`、`event_ids`、`claims`、`missing_facts`）校验（`server/internal/closurereview/review.go:158`、`:293`）。`rejection` 逐项核对（`server/internal/closurereview/review.go:678`）：

1. `approve=true`、材料有原始事件；非服务端定范围分支（提案）要求来源链覆盖每个事件；`reason` 非空、`positive_evidence` 至少 20 字节。
2. 运维会话：`reason` 必须引用每个会话的钥匙事实编号（`F-…`）与运维意图编号（`I-…`）。
3. 良性分支的高危主机：`reason` 必须引用覆盖该主机的事实编号之一。
4. `event_ids` 覆盖材料全部原始事件（多写的祖先事件不算错）。
5. `claims`：字段路径合法、值 3–8192 字节、不落在被截断字段上；指向材料外事件或不存在字段仅不计入覆盖；指向材料内事件但原值不符（长值 > `longClaim=256` 字符按誊写失误）整份驳回（`server/internal/closurereview/review.go:675`、`:765`）。字段路径原路径找不到时依次去掉 `raw.`、`process.` 前缀再找（`server/internal/closurereview/review.go:765`）。

### 3.3 普通良性结案（无需提案）

门禁与材料见 `server/internal/closurereview/benign.go`：

- **入口 `benignEligible`**：`systemReviewable`、`verdict=benign`、`response_tier` 为空或 `observe`、`action_codes` 非空且全部属于 `benignCodes`（`monitor`、`preserve_evidence`、`review_closure`、`trace_process`、`inspect_history`、`inspect_baseline`、`verify_source`）（`server/internal/closurereview/benign.go:73`、`:76`）。
- **噪声先剔除**：按当前规则与生效抑制/内置良性链判为噪声的告警不计条数、不送审，只在材料 `benign.noise_alerts` 列明；全部为噪声时走 `closeNoise`（`server/internal/closurereview/benign.go:109`、`server/internal/closurereview/noise.go:53`、`:89`）。
- **逐条门禁**（`alertStall`，`server/internal/closurereview/benign.go:437`）：告警须有资产与原始事件；`severity <= 0` 或 `> 4` 含严重级 → 转人工；`intel:` 情报命中、诱饵观察、`xdr:` 平台合成检测（`sigma.RuleNewProcess` 除外）均转人工。
- **核心资产**：只挡高危告警；低于 `review.Severity` 的例行告警照常送审（`server/internal/closurereview/benign.go:191`）。
- **高危主机事实**：`severity >= 4` 的主机须有 `facts.HostRefs` 资产角色或授权变更事实，写入 `benign.severe_hosts`；没有则 `stall` 并带 `ask` 主机 ID 转人工 + 向总控提问（`server/internal/closurereview/benign.go:199`、`server/internal/closurereview/stall.go:73`）。
- **研判后新告警**：研判之后才关联、且研判时同规则同主机未出现过的告警 → 等待重研判；同规则同主机的放行（关联引擎同口径不当新证据）（`server/internal/closurereview/benign.go:133`、`:139`）。
- **分组与分批**：同规则、同主机、原文去掉进程号/`uid`/`*guid`/源端口/时间等易变字段后完全相同的告警归一组，只把代表事件交审计员（`server/internal/closurereview/group.go:19`、`:63`）；每组条数记 `benign.groups`。每批最多 `maxBenignAlerts = 20` 组，批数上限 `maxBenignBatches = 25`，即 500 组；超限转人工（`server/internal/closurereview/truncate.go:12`、`server/internal/closurereview/benign.go:174`、`:145`）。逐批审，任一批不过即停；全部批准才结案。
- **安静期**：最后一条告警后至少安静 `benignSettle = 1h`，只决定复核时机，不是良性证据（`server/internal/closurereview/benign.go:29`、`:158`）。
- **材料额度**：整份材料上限 `materialBytes = 64000` 字节；祖先进程沿同资产父进程链逐级上溯最多 `lineageDepth = 6` 级，缺级标 `missing`、额度用完 `complete=false`，均非拒绝理由（`server/internal/closurereview/benign.go:314`、`:317`、`:393`）。容器启动命令只在同主机近 2 小时内查（`launchWindow = 2 * time.Hour`，`server/internal/closurereview/benign.go:347`）。
- **截断**：原始事件字符串字段超过 `fieldKeep = 2048` 字节时保留首 `1536` 与尾 `512`，中间换为 `[服务端截断：原长 N 字节，sha256 …]`；截断后原文仍须 ≤ 8192 字节（`server/internal/closurereview/truncate.go:19`、`:49`、`server/internal/closurereview/benign.go:461`）。交审计员的研判结论去掉 `query_evidence`（`server/internal/closurereview/truncate.go:73`）。
- **权威材料**：`authoritative` 为管理员/平台录入的权威事实与运维意图，`corroborating_changes` 为外部变更记录（仅佐证）；`lineage` 为祖先原文。批准理由引用事实编号由服务端复核（`server/internal/closurereview/benign.go:229`、`:244`）。
- **缺证提问**：审计员拒绝并给出 `missing_facts`（最多 3 条，`kind` 为 authorization/owner/policy，`subject_kind` 为 domain/ip/key/asset）时，服务端核对对象在材料中出现后向总控 `questions.Ask`（`server/internal/closurereview/missing.go:19`）。

### 3.4 平台只读来源提案（无需提案）

`eligible(inc)`（`server/internal/closurereview/review.go:439`）要求：`status=triaged`、未人工接管、`closure_proposal.status='false_positive'` 且带 `report_id`、`group_id`、`session_id`，提案时间不早于 `triaged_at`，`evidence_key` 与 `triage.IncidentEvidenceKey(inc)` 一致，`verdict_hash` 与当前 `ai_verdict` 一致，研判后无新证据，研判心跳不在近 2 分钟，`verdict=benign`、`tier` 为空或 `observe`、动作仅 `monitor`/`preserve_evidence`/`review_closure`。服务端逐条核验平台指令来源、时间、资产与只读命令正文；报告、模型意见、无新增告警或等待天数都不能替代。`BindProposal` 由服务端绑定证据版本与归属，不接受模型提供（`server/internal/closurereview/review.go:340`）。注意：该分支是保守的存量来源链守卫，新产生的平台指令告警通常因绑定 `CommandID` 而不进关联，端到端可达性有限（详见 [结案审计实际边界](../../server/internal/closurereview/README.md)）。

### 3.5 已登记运维会话结案（`ops_session`）

`opsEligible` 接受 `systemReviewable`、`benign` 或 `suspicious`、`tier` 为空或 `observe`、`action_codes` 不含 `review_response`/`hunt_related`（`server/internal/closurereview/ops.go:75`）。前置门禁（`loadOpsSession`、`verifyOpsBasis`，`server/internal/closurereview/ops.go:114`、`:428`）：

1. 事件全部告警的发起 SSH 会话（原始事件 `login_session`，或沿同资产父进程链上溯的 sshd 会话，追到会话首进程时 `sshdAcceptWindow = 2m`）归并到同一（资产、用户、来源 IP、钥匙指纹）。
2. 会话公钥指纹须对应有效、非共享（`shared=false`）的权威 `key` 事实；可见生效事实中任一条标共享即排除。
3. 存在 `late=false`、登记时刻不晚于会话登录开始、指纹与来源 IP 一致、持有人与 `key` 事实一致（或未限定持有人）、覆盖主机与事件时间窗（含提前结束 `ended_at` 截断）的有效运维意图。
4. 告警规则不属于 `automation.Watch` 高危例外（凭据窃取、清痕、削弱防御、破坏、`T1098.004`/`xdr:new-ssh-key`、`intel:*`、平台控制面篡改等），且非诱饵观察；仅放行不在 Sigma 表内的常规合成规则 `sigma.RuleNewProcess`（`server/internal/closurereview/ops.go:256`）。
5. 告警 `ts`/`last_ts` 均在研判之前；最后一条告警后安静满 1 小时；无人工接管或锁定。

批准须 `reason` 引用每会话的 `F-…` 与 `I-…` 编号并逐字比对 `claims`。通过后写 `status=authorized`、`resolution_source='ops_session'`（`server/internal/closurereview/ops.go:36`），更新被引用的 `fact.cited_count`/`last_cited_at`（`server/internal/closurereview/review.go:888`）。该来源不进误报统计、不被 `ReopenContained` 扫描。

### 3.6 全部告警已是噪声

`closeNoise` 在 `Serializable` 事务内重新加载并确认全部告警为噪声（规则已修订不再命中，或已被生效抑制/内置良性链覆盖），按 `status=false_positive`、`resolution_source=suppression`、`resolved_by=system` 结案，落 `incident_status` 审计（`server/internal/closurereview/noise.go:89`、`server/internal/suppressclose/close.go:34`）。

### 3.7 已遏制威胁结案

旧版设计稿见 [09-history/contained-incident-closure.md](../09-history/contained-incident-closure.md)。包内说明见 [已遏制威胁结案（README）](../../server/internal/closurereview/README.md#已遏制威胁结案)，响应侧操作见 [自主响应](../05-response/autonomous-response.md) 与 [已遏制威胁结案](../05-response/contained-closure.md)。

- **入口**：`containedEligible` 要求 `systemReviewable` 且最新研判为 `suspicious`/`malicious`（`server/internal/closurereview/contained.go:72`）。
- **告警与处置覆盖**：告警数 1–20（`server/internal/closurereview/contained.go:87`）；每条告警 `ts` 与 `last_ts` 均不晚于 `triaged_at`，且须有关联资产与原始事件（`server/internal/closurereview/contained.go:93`）；事件或告警关联的所有 `containment` 必须 `active`/`executed`/`expired`/`lifted`（`active` 须未过期），关联原始指令 `command.status='succeeded'`、`completed_at` 非空且资产与动作类型一致；每条告警至少被一条处置覆盖（`server/internal/closurereview/contained.go:96`、`:132`、`:153`）。
- **非核心**：告警资产、处置目标资产与来源资产均经 `containment.EffectiveTier` 判定不得为 `TierCore`；等级查询失败即拒绝（`server/internal/closurereview/contained.go:214`）。`pending`/`held`/`skipped`/`failed` 或缺回执一律拒绝。
- **六小时安静窗口**：`QuietSince` 取处置创建、成功回执与结束时间中最晚者，须已满 6 小时（`server/internal/closurereview/contained.go:106`、`:165`）；相关资产上任意新增第一方告警（含去重告警 `last_ts`）阻止结案；连接器的告警与事件既不阻止结案也不触发重开；原始事件按锚点实体（进程 GUID、父进程 GUID、连接五元组、命令行、文件路径、域名、源/目的 IP）定向检索，实体无法识别或查询超限即拒绝（`server/internal/closurereview/contained_evidence.go:32`、`:178`；超限 1000 条见 `server/internal/closurereview/README.md:57`）。该窗口只说明未观察到相关新增证据，不宣称采集完整或系统恢复。
- **独立审计**：使用 `containedPrompt`（`server/internal/closurereview/contained.go:20`），材料上限 64KB；批准引用全部原始事件与字段级 `claims`。通过写 `status=closed`、`resolution_source=ai_review`、`resolved_by=system`，写明处置摘要，**不解除也不续期处置租约**（`server/internal/closurereview/review.go:875-883`、`:896-899`）。
- **新证据重开 `ReopenContained`**：在关联引擎 `batchTx` 开头调用（`server/internal/correlate/engine.go:114`），只扫最近 `reopenWindow = 7d` 内 `status=closed AND resolution_source=ai_review` 的事件（`server/internal/closurereview/contained_evidence.go:25`、`:193`）。相关资产出现新的第一方告警或匹配实体的新原始事件时，CAS 改回 `open`、写 `evidence_at`、清空结案与工作计划，落 `incident_contained_reopened` 审计（`server/internal/closurereview/contained_evidence.go:262`、`:269`）。
- **人工重开**：`POST /api/incidents/{id}/status` 设 `status=open` 时写入 `work={owner:'human', manual_owner:用户名}`，后续研判保持该标记，禁止再次自动结案（`server/internal/api/api.go:431`）；系统自动升级（`owner=human, stage=escalated` 且无 `ManualOwner`/`ManualLock`）不算人工接管（`server/internal/closurereview/contained.go:55`）。

### 3.8 处置成功与整体恢复边界

`verified_remediation_recovered -> closed` 当前不开放：`commands.status=succeeded` 只表示执行回执成功；`command_verifications.outcome=effective` 目前只核验 `kill_process` 的同资产同 GUID/PID 进程退出，不能证明服务恢复、持久化清除、凭据轮换或既有影响消除；`containments` 不构成覆盖全部告警与风险的恢复证明。当前 `closed` 提案保持待处理，不调模型自动批准（详见 [结案审计实际边界](../../server/internal/closurereview/README.md)）。

### 3.9 转人工、静默跟进与每日汇总

`Review` 对 `ErrIneligible` 调 `settle`：仅 `stallError`（确定结不掉）转人工，等待类原因（安静期不足、研判后新告警、研判在跑）什么都不做（`server/internal/closurereview/stall.go:35`）。

- **转人工 `handoff`**：仅处理 `work.owner='ai' AND stage='monitoring'` 的事件（以及此前由结案审计交出、原因已变化的事件），改为 `owner='human'`、`stage='escalated'`、`reason = HandoffPrefix + 原因（≤300 字符）`，清 `work_next_check_at`，落 `incident_closure_handoff` 审计（`server/internal/closurereview/stall.go:45`、`:69`）。研判结论与证据版本不变：补上事实后审计仍可自动结案；新证据重研判时工作计划重新交回 AI；人工接管/锁定的不改写原因。
- **转人工原因**：`verdictStall` 覆盖"研判为可疑/非良性、要求处置（contain/isolate）、要求动作无自动执行者"（`server/internal/closurereview/review.go:514`）；`alertStall`、含第三方连接器告警、分组超限、核心资产高危、主机缺业务事实、原始事件缺失/截断超限、审计员实质拒绝、重审仍驳回（`server/internal/closurereview/benign.go:437`、`:145`、`:191`、`:199`、`:461`）。
- **缺证提问**：`askHost` 对缺业务事实的高危主机向总控提问，同主机同主题合并、同事件只问一次（`server/internal/closurereview/stall.go:73`、`server/internal/closurereview/missing.go:19`）。
- **每日汇总**：`review.HandedOff()` 进入每日消息，不再静默挂着（`server/internal/notify/severe_benign.go:46`）；`review.SevereBenign()` 的缺事实高危良性按天汇总（`:41`）。通知细节见 [通知与待复核汇总](notify.md)。

## 4. 认证未得手核验 `server/internal/attemptoutcome`

包注释：对认证失败族事件执行"真实攻击、但未得手"的确定性核验、自动结案、新证据重开与入口加固建议归并；纯靠数据库确定性查询、不调模型（`server/internal/attemptoutcome/rules.go:1`）。

### 4.1 规则白名单与来源标记

只覆盖 7 条认证失败族规则（`server/internal/attemptoutcome/rules.go:38`）：Linux/Authentik 交互式登录失败 `9c4e6b2d-8f13-47a5-9e07-3d5a8c1f6b42`、SSH 认证失败 `b1e7a4f0-2c93-4d58-9a16-5f0d3e8c7b24`、Windows 登录失败 `d2b870a5-1c34-4738-9f35-0b49bac2cb76`，以及四条时序爆破规则 `temporal:linux-auth-burst`、`temporal:linux-account-auth-burst`、`temporal:wazuh-gap-sshd-fail-burst`、`temporal:wazuh-gap-windows-fail-burst`。事件全部告警属于该族才进入核验（`IncidentAllAuthFailures`，`server/internal/attemptoutcome/rules.go:64`）。结案写 `status=closed`、`resolution_source='attempt_verified'`、`resolved_by='system'`（`server/internal/attemptoutcome/rules.go:25`、`server/internal/attemptoutcome/closer.go:268`）——绝不标 `false_positive`，避免喂给误报统计生成永久抑制。

### 4.2 物化表与索引

`authevents.EnsureSchema` 在接入启动时建两张非 ent 表（`server/internal/authevents/authevents.go:46`）：

| 表 | 关键列 | 索引/约束 | 用途 |
|---|---|---|---|
| `auth_events` | `event_id` PK、`asset_id`、`ts`、`src_ip`、`service`、`source_kind`、`account`、`success` | `(src_ip, ts)`、`(asset_id, ts)`、`(ts)` | 认证事件物化，供核验、成功重开与加固统计点查 |
| `auth_attempt_closures` | `incident_id`、`src_ip`、`asset_id`、`group_id`、`first_failure`、`resolved_at` | PK `(incident_id, src_ip, asset_id)`；`(src_ip, resolved_at)`；`(resolved_at)` | 已结案来源索引，供热路径重开与 7 天批量重开 |

接入事务内 `authevents.Record` 单次 INSERT 物化 3002 / 100001 sshd 事件（`server/internal/ingest/processor.go:269`、`server/internal/authevents/authevents.go:97`）；`settings` 键 `auth_events.recorded_since` 记录物化起始时刻，早于等于该时刻的存量事件不自动结案（`server/internal/authevents/authevents.go:22`、`:77`）；`Prune` 按保留期清理，结案索引至少保留 8 天（`:130`）。

### 4.3 确定性核验 `Verify`

`Verify` / `verifyInner`（`server/internal/attemptoutcome/verify.go:321`、`:346`）读只读事务并设 `statement_timeout`（默认 5 秒，`server/internal/attemptoutcome/verify.go:52`），核验上限：失败扫描 50000 行、成功扫描 5000 行、告警扫描 2000 行（`:53-55`）。流程：

1. 从 `auth_events` 按 `event_id` 取锚点认证记录与时序证据明细，汇总来源 IP、账号、目标主机/服务、首末失败时间；缺来源 IP、告警未绑定资产等记入 `incomplete_reasons`。
2. 时间窗 `[firstFailure - 1h, max(now, lastFailure + 24h)]`，查询上界再加 5 分钟（`server/internal/attemptoutcome/verify.go:706`）。
3. `checkMaterializedCoverage` 校验存量/分区覆盖（`server/internal/attemptoutcome/verify.go:1334`）；`checkCollectionCompleteness` 校验采集完整（agent/Authentik 15 分钟新鲜度、syslog 1 小时活跃窗口等，`server/internal/attemptoutcome/verify.go:1415`、`:51`）。
4. `classifySourceIPs` 判定来源是否含内网、纳管资产、已登记通道或可信来源网段（`server/internal/attemptoutcome/verify.go:1515`）；公网判定排除 `100.64.0.0/10` CGNAT（`:1636`）。
5. 同来源成功认证查 `auth_events` 与 `ssh_logins`；同来源其他非本族告警查 `alerts` 索引；超限记 `incomplete`。
6. 按严格优先级产出结论：`succeeded` > `internal_or_registered` > `other_alerts` > `incomplete` > `unsuccessful`（`server/internal/attemptoutcome/verify.go:811`）。

`ReadyToClose` 硬门槛（`server/internal/attemptoutcome/verify.go:156`）：适用、全部告警为本族、`outcome=unsuccessful`、无 `incomplete_reasons`、无成功、无内部来源、无其他告警、有来源 IP、安静时长 ≥ 阈值。默认 `DefaultQuietHours = 6`（`server/internal/attemptoutcome/rules.go:30`）。

### 4.4 调度、结案与重开

- **配置**：`ATTEMPT_QUIET_HOURS` 默认 6，`<=0` 关闭整个机制；`ATTEMPT_CHECK_SECONDS` 默认 120，最小 10 秒（`server/main.go:649`、`:647`）。单活租约 `attempt-outcome`（`:648`）。
- **连接器内容**：核验只读第一方告警，同来源的连接器告警不改变结论；事件含连接器内容时记为证据不完整，转人工确认（`server/internal/attemptoutcome/verify.go:349`、`server/internal/attemptoutcome/verify.go:370-376`）。
- **结案前守卫**（`evaluateOne`，`server/internal/attemptoutcome/closer.go:200`）：人工接管/锁定（`ManuallyHeld`，`server/internal/attemptoutcome/rules.go:88`）、研判心跳近 2 分钟、已有 `containment`、正在运行绑定该事件的 AI 对话、告警水位（条数与最大结束时间）变化，均不结案。事务内重新加载并 CAS 后写 `closed`、`FormatResolution()`（含时间窗、目标、来源、账号、失败次数、安静时长）、`incident_attempt_verified` 审计（`server/internal/attemptoutcome/rules.go:33`）；先写 `auth_attempt_closures` 再提交，提交失败则回滚清理（`server/internal/attemptoutcome/closer.go:294`、`:305`）。
- **批量重开 `reopenVerified`**：每轮先清理超过 7 天观察期或已非 `closed+attempt_verified` 的索引行，再用 `auth_events (src_ip, ts)` 查同来源成功登录；命中则 CAS 改回 `open`，写 `evidence_at` 与 `urgent_at`（立即重研判），清结案与工作计划，落 `incident_attempt_reopened` 审计（`server/internal/attemptoutcome/closer.go:457`、`:928`、`server/internal/attemptoutcome/rules.go:34`）。
- **关联热路径重开 `ReopenForPendingAlerts`**：关联引擎 `batchTx` 在归并待处理告警前调用（`server/internal/correlate/engine.go:133`），只对 `auth_attempt_closures (src_ip, resolved_at)` 做点查，按来源 IP + 资产/组匹配近 7 天内 `attempt_verified` 结案并立即重开；连接器告警跳过，另建事件（`server/internal/attemptoutcome/closer.go:715`）。
- **入口加固待办**：每轮把"公网来源未得手"目标按（组、资产、目标服务）归并，`UpsertHardeningFindings` 生成/更新 `auth-hardening-<slug>` 键的 finding（`server/internal/attemptoutcome/findings.go:35`、`:54`）。近 7 天（`hardeningWindow`）内失败 ≥ `defaultMinHardeningFailures=5` 或来源 ≥ `defaultMinHardeningSources=2` 才建/更新；`severity` 默认 `medium`，失败 ≥ 200 或来源 ≥ 20 为 `high`（`server/internal/attemptoutcome/findings.go:297`）。人工标 `ignored` 的绝不重开或改写；已 `resolved` 的只统计处理完成后的新猜解（`:115`、`:122`）。

## 5. 运维待办（finding）的结案与复核

详见 [copilot](../04-ai/copilot.md) 与 [有限运维修复委托](../../server/internal/repairpolicy/README.md)。

- **人工状态**：`findings.Clean` / `Set` / `SetTx` 只接受 `open`/`resolved`/`ignored`，非 `open` 必须写 1–2000 字原因；`open` 会重置 AI 工作计划并刷新 `first_seen`；写 `finding_status` 审计（`server/internal/findings/findings.go:18`、`:31`、`:44`）。接口 `GET /api/findings`、`POST /api/findings/{id}/status`、`POST /api/findings/batch-status`。
- **AI 结案须独立复核**：`agentchat` `track` 标 `resolved` 时必须附 1–5 条本轮只读复查回执（`evidence_commands`），由 `findingreview.Reviewer.Review` 复核；未配置复核或证据不足保持 `open`（`server/internal/agentchat/findings.go:169`、`:184`、`server/internal/findingreview/review.go:156`）。通过后写 `status=resolved`、`resolved_by=commandgate.SystemActor`、`finding_ai_review` 审计（`server/internal/agentchat/findings.go:208`、`:214`）。
- **三种结案口径**（`findings.ResolutionKinds`，`server/internal/findings/work.go:314`）：
  - `repaired`（默认）：证明正确服务运行、原故障消失、挂载点/资源恢复安全余量；
  - `authorized`：管理员环境记忆（`memory.source=human`）、执行决定 `operator_decision` 或总控答复 `administrator_answers` 覆盖本待办所述主机与行为；
  - `subsided`：须列 1–10 条代表现象的规则 ID，服务端按近 `recurrenceLookback=30d` 的出现间隔计算安静期 = 最长间隔 × `quietFactor=3`，限制在 `[24h, 14d]`；该主机无任何记录则不通过（`server/internal/findingreview/review.go:84`、`:103`、`:123`）。
- **回复校验**：`validate` 要求 JSON 无额外字段；批准至少 1 条 `proofs`，`quote` 5–512 字节且须为对应指令真实 `stdout` 的连续原文，主机基本信息/echo 回显不算正面证据（`server/internal/findingreview/review.go:350`）。
- **修复委托**：`repairpolicy` 的 `VerifyDisk` 独立验证磁盘回收效果，执行成功不直接关单（`server/internal/repairpolicy/disk.go:207`、`server/internal/repairpolicy/README.md:46`）；管理员执行决定见 `findings.Delegate` / `RevokeDecision`（`server/internal/findings/decision.go:136`、`:228`）。

## 6. 人工接管、新证据重开与边界

| 场景 | 行为 | 源码 |
|---|---|---|
| 人工结案（任意终态） | 写 `resolution`、`resolved_by`、`resolved_at`、`resolution_source`；清 `closure_proposal`；`incident_status` 审计 | `server/internal/api/api.go:390`、`:450` |
| 人工重开 | `status=open`，清结案字段，写 `work.manual_owner=用户名`，清研判心跳与重试计数 | `server/internal/api/api.go:431` |
| 批量结案 | 锁行 `FOR UPDATE`；`ai_proposal` 备注同步给整批；AI 判恶意按误报/授权结案须 `confirm_malicious` | `server/internal/api/incidentbatch.go:250`、`:297`、`:302` |
| 人工锁定/接管 | `work.manual_lock`、`work.manual_owner` 非空，或 `owner=human` 且 `stage!=escalated`：禁止一切自动结案 | `server/internal/closurereview/contained.go:55`、`server/internal/attemptoutcome/rules.go:88` |
| 新证据并入 | 关联引擎推进 `evidence_at`（升级类另推进 `urgent_at`），并清 `closure_proposal` | `server/internal/correlate/engine.go:349`、`:352` |
| 已遏制结案重开 | 近 7 天 `closed+ai_review` 出现相关新告警/实体证据 → `open`，`evidence_at=now`，清 `work` | `server/internal/closurereview/contained_evidence.go:262` |
| 未得手结案重开 | 同来源成功登录（批量 7 天）或新告警命中来源 IP（热路径）→ `open`，`evidence_at`/`urgent_at=now` | `server/internal/attemptoutcome/closer.go:457`、`:715` |
| AI 结案建议 | `propose_close` 绑定会话与组，写 `closure_proposal`（含 `evidence_key`/`verdict_hash`）；`DELETE /api/incidents/{id}/closure-proposal` 忽略 | `server/internal/agentchat/closure.go:35`、`:74`、`server/internal/api/api.go:467` |

## 7. 接口、审计与准确度统计

### 7.1 相关接口

| 方法与路径 | 说明 | 源码 |
|---|---|---|
| `POST /api/incidents/{id}/status` | 人工结案/重开（`open`/`closed`/`authorized`/`false_positive`）；`note` 最多 2000 字 | `server/internal/api/api.go:197`、`:390` |
| `POST /api/incidents/batch-status` | 批量结案（同组权限校验） | `server/internal/api/incidentbatch.go:216` |
| `DELETE /api/incidents/{id}/closure-proposal` | 忽略 AI 结案建议 | `server/internal/api/api.go:199`、`:467` |
| `GET /api/incidents?status=review` | 待复核列表，`review.Needed()` 口径 | `server/internal/api/api.go:211` |
| `GET /api/stats`（含 `reviewIncidents`） | 总览待复核计数 | `server/internal/api/stats.go:87` |
| `GET /api/settings/ai/accuracy?days=90` | AI 准确度对照（admin；`days` 1–365，默认 90） | `server/internal/api/accuracy.go:66`、`:68` |
| `GET /api/findings`、`POST /api/findings/{id}/status`、`POST /api/findings/batch-status` | 运维待办列表与人工状态 | `server/internal/api/findings.go:47`、`:134`、`:173` |
| `GET/POST/DELETE /api/findings/{id}/decision` | 管理员执行决定 | `server/internal/api/finding_decisions.go:18`、`:33`、`:70` |

### 7.2 审计动作

| 审计 action | 触发 | 来源 |
|---|---|---|
| `incident_status` | 人工结案/重开、批量结案、全部噪声结案、`suppressclose`/`assetretire` | `server/internal/api/api.go:450`、`server/internal/closurereview/noise.go:132` |
| `incident_closure_ai_reviewed` | 结案审计每次模型结论（含 `snapshot=`、`approved=`、`mechanism=`、`decision=`、`rejected=`） | `server/internal/closurereview/review.go:921` |
| `incident_closure_handoff` | 结案审计转人工 | `server/internal/closurereview/stall.go:69` |
| `incident_contained_reopened` | 已遏制结案后新证据重开 | `server/internal/closurereview/contained_evidence.go:269` |
| `incident_attempt_verified` / `incident_attempt_reopened` | 未得手结案 / 重开 | `server/internal/attemptoutcome/rules.go:33`、`:34` |
| `finding_status` / `finding_ai_review` | 人工改待办 / 独立复核通过 | `server/internal/findings/findings.go:68`、`server/internal/agentchat/findings.go:214` |
| `incident_proposal_dismissed` | 忽略 AI 结案建议 | `server/internal/api/api.go:481` |

### 7.3 准确度统计与误报统计边界

`GET /api/settings/ai/accuracy` 只统计 `status IN ('closed','authorized','false_positive')`、有有效 `ai_verdict` 且已结案的事件（`server/internal/api/accuracy.go:47`）。结案方式 `kind`（`:50`）：`resolved_by='system'` 记 `auto`；`resolution_source='external_integration'` 记 `external`；其他非空来源记 `adopted`；来源为空记 `reviewed`（独立人工判断）。指标（`:56`）：

- `reviewed` 独立人工结案数；
- `aiBenign` / `missed`：AI 判良性中，人最终判 `closed`（非授权）为漏判；
- `aiAlarm` / `falseAlarm`：AI 判非良性中，人最终判 `false_positive` 为误判；
- `authorized` 单列，不计入漏判/误判；`adopted`、`auto` 只计数，不计入准确率分子分母。

响应含 `total`、`byModel`、`byRule`（按规则去重计数）、`missed`、`falseAlarms`（各最近 10 条，`server/internal/api/accuracy.go:129`）。

`fpstats` 误报统计更严格：只算 `resolution_source IS NULL` 且 `resolved_by` 为 `users` 表中 admin/analyst 真实账号的独立人工结论；`system` 自动结案、`ai_proposal`、以及任意非空来源（含 `ai_verdict`、`ai_review`、`ops_session`、`attempt_verified`、`external_integration`）均 fail-closed 排除（`server/internal/fpstats/fpstats.go:6`、`:172`、`:174`）。

### 7.4 数据字段（`server/ent/schema/incident.go`）

- `status`：`open`/`triaged`/`closed`/`authorized`/`false_positive`；`resolution`、`resolved_by`、`resolved_at`、`resolution_source`（`server/ent/schema/incident.go:26`、`:34`、`:39`）。
- 研判与证据版本：`triaged_at`、`triage_started_at`、`triage_heartbeat_at`、`evidence_at`、`urgent_at`、`triage_failures`、`triage_retry_at`（`server/ent/schema/incident.go:41`、`:47`、`:49`）。
- `closure_proposal` JSON：`status`、`note`、`session_id`、`report_id`、`at`、`evidence_key`、`verdict_hash`、`group_id`、`asset_ids`（`server/ent/schema/incident.go:55`、`:62`）。
- `work` JSON：`version`、`manual_owner`、`manual_lock`、`owner`、`stage`、`evidence_key`、`verdict_at`、`reason`、`wake_on` 等（`server/ent/schema/incident.go:82`）。
- 索引 `(status, work_next_check_at)`（`server/ent/schema/incident.go:98`）；事件联动消息由 `incidentstate.Record` 与状态修改同事务写入 `integration_events`（`server/internal/incidentstate/events.go:40`）。

## 8. 失败策略、边界与已知限制

- **拿不准就保留**：结案审计材料加载失败、模型错误、回复不合格、字段引用不符、快照变化、CAS 失败均保留事件；`attemptoutcome` 对存量事件、缺来源 IP、采集中断、分区退役、查询超时、其他告警一律 `incomplete` 不结案。
- **等待与转人工区分**：安静期不足、研判后新告警、研判在跑、模型未配置属于等待；确定结不掉才 `stall` 转人工，避免把等待写成"AI 无法自动结案"。
- **审计员可纠正失误**：同一快照最多再审一次；服务端驳回或格式不合格带 `server_feedback`（不进快照指纹）重审，第二次仍不过转人工（`server/internal/closurereview/review.go:814`、`server/internal/closurereview/stall.go:97`）。
- **良性结案的安静期与事实**：安静 1 小时只决定复核时机，不是良性证据；高危告警所在主机缺业务事实时既进不了良性结案也转人工提问。
- **已遏制结案不宣称恢复**：只证明已遏制，不解除/续期租约；新证据重开只覆盖 7 天内 `ai_review` 遏制结案，人工终态不受影响。
- **平台只读提案的可达性**：当前生产代码没有将普通事件告警回填为平台指令来源的路径，正例夹具通过不代表采集到自动结案的端到端可达。
- **未得手结案与误报统计**：写 `closed` 而非 `false_positive`，且 `resolution_source=attempt_verified` 不进独立人工统计，不会生成永久抑制草案。
- **自动结案均不绕过人工锁定**：`ManualOwner`/`ManualLock` 阻止所有自动路径；`work.owner=human, stage=escalated` 的系统升级不算人工接管。

## 9. 源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/review/review.go` | 复核统一谓词：`Needed`、`quiet`、`StaleBenign`、`SevereBenign`、`HandedOff`、`DecoyOnly`、`uncoveredSevere` |
| `server/internal/review/retriage.go` | 重研判口径：`Retriage`、`Urgent`、`newer` |
| `server/internal/closurereview/review.go` | 结案审计主流程：快照、分批判定、`rejection`、CAS、`Sweep`、退避、`Run` |
| `server/internal/closurereview/benign.go` | 普通良性门禁、分组分批、血缘、材料组装、`alertStall` |
| `server/internal/closurereview/group.go` | 同规则同主机告警归组（去易变字段） |
| `server/internal/closurereview/truncate.go` | 告警条数/批次上限、原始事件字段截断、研判结论裁剪 |
| `server/internal/closurereview/contained.go` | 已遏制威胁结案门禁、处置与回执校验、6 小时安静窗口、非核心判定 |
| `server/internal/closurereview/contained_evidence.go` | 锚点实体提取、安静窗口实体检索、`ReopenContained` |
| `server/internal/closurereview/ops.go` | 已登记运维会话结案：会话归并、钥匙/意图核验、`opsAlertAllowed` |
| `server/internal/closurereview/noise.go` | 规则/抑制/良性链噪声判定与 `closeNoise` |
| `server/internal/closurereview/stall.go` | 转人工、`HandoffPrefix`、`askHost`、驳回重审判定 |
| `server/internal/closurereview/missing.go` | `missing_facts` 核对并向总控提问 |
| `server/internal/closurereview/README.md` | 结案审计实际边界与已遏制结案说明 |
| `server/internal/attemptoutcome/rules.go` | 认证失败族规则白名单、来源标记、审计动作、人工接管口径 |
| `server/internal/attemptoutcome/verify.go` | 确定性核验：时间窗、采集完整、来源分类、成功/其他告警、结论优先级 |
| `server/internal/attemptoutcome/closer.go` | 单活扫描、结案、`auth_attempt_closures`、批量重开、热路径重开 |
| `server/internal/attemptoutcome/findings.go` | 公网入口加固待办归并（`auth-hardening-<slug>`） |
| `server/internal/authevents/authevents.go` | `auth_events` / `auth_attempt_closures` 建表、物化写入、清理 |
| `server/internal/janitor/autoclose.go` | 到期良性事件触发独立审计（`StaleBenign` + 当前提案） |
| `server/internal/findingreview/review.go` | 运维待办独立复核（repaired/authorized/subsided、引文校验） |
| `server/internal/findings/findings.go` | 待办人工状态校验与落库审计 |
| `server/internal/findings/decision.go` | 管理员执行决定的签发、校验与撤销 |
| `server/internal/findings/work.go` | 待办结案口径 `Resolution` / `ResolutionKinds` |
| `server/internal/repairpolicy/disk.go` | 磁盘回收效果独立验证（`VerifyDisk`） |
| `server/internal/api/api.go` | 事件列表筛选、人工结案/重开、忽略提案、`resolutionOf` |
| `server/internal/api/incidentbatch.go` | 批量结案与批量 `ai_proposal` 判定 |
| `server/internal/api/accuracy.go` | AI 准确度统计接口 |
| `server/internal/api/stats.go` | 总览 `reviewIncidents` 计数 |
| `server/internal/fpstats/fpstats.go` | 独立人工误报统计边界 |
| `server/internal/notify/severe_benign.go` | 高危良性与转人工每日汇总 |
| `server/internal/correlate/engine.go` | 关联事务内触发 `ReopenContained` 与 `ReopenForPendingAlerts` |
| `server/internal/incidentstate/events.go` | 结案状态变更联动事件落库 |
| `server/main.go` | `closure-review`、`attempt-outcome` 单活任务装配与默认环境变量 |
| `server/ent/schema/incident.go` | incident 结案、证据版本、提案与工作计划字段 |
