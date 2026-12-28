# 已遏制威胁结案

已遏制威胁结案是 `server/internal/closurereview` 的一条**无提案**自动结案路径（`contained` 分支）：服务端在事件已有可疑/恶意研判、全部告警均被成功处置且连续 6 小时无相关新证据时，把事件按 `status=closed`、`resolved_by=system`、`resolution_source=ai_review` 关闭。它只表示"本次威胁已被遏制"，**不宣称整体恢复或清除持久化，也不解除或续期处置租约**。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[自主响应与响应处置](autonomous-response.md)、[响应效果复核](verification.md)、[复核口径与自动结案](../03-detection/closure.md)、[AI 事件研判](../03-detection/triage.md)、[通知与待复核汇总](../03-detection/notify.md)、[服务端运行时与启动装配](../01-overview/runtime.md)。

## 1. 总览与组件职责

| 组件 | 位置 | 职责 |
|---|---|---|
| 独立结案审计员 `Reviewer` | `server/internal/closurereview/review.go:795` | 轮询 `triaged` 事件，按分支组装材料、调模型、事务落库；`Run` 默认 5 分钟一轮（`server/internal/closurereview/review.go:1059-1076`） |
| 遏制分支加载 `loadContained` | `server/internal/closurereview/contained.go:82` | 核对全部告警、处置状态/回执、核心资产、6 小时安静窗口、实体证据与材料上限 |
| 遏制提示词与材料结构 | `server/internal/closurereview/contained.go:20`、`server/internal/closurereview/contained.go:47-52` | 独立审计口径 `containedPrompt`；材料字段 `containments` / `receipts` / `quiet_since` / `quiet_hours` |
| 实体比对与重开 | `server/internal/closurereview/contained_evidence.go:59`、`server/internal/closurereview/contained_evidence.go:194` | 抽取锚点实体、SQL 定向查新证据；`ReopenContained` 在关联事务中重开 |
| 分级与等级复用 | `server/internal/containment/tier.go:32-60` | 核心资产判定复用 `containment.EffectiveTier` |
| 人工接管与工作状态 | `server/ent/schema/incident.go:88-90`、`server/internal/incidentwork/work.go:72-81` | `work.manual_owner` / `work.manual_lock` 区分明确人工接管与系统自动升级 |

## 2. 结案流程

```
triaged 事件（suspicious / malicious）
   │  Sweep 轮转（每轮分页 100 条，间隔默认 5 分钟）
   ▼
containedEligible(inc) ── 否 ──► 依次尝试提案 / 运维会话 / 良性分支，最后 verdictStall
   │ 是（loadWithRules 中优先级最高）
   ▼
loadContained(inc) ── ErrIneligible ──► 继续尝试后续分支
   │ 材料
   ▼
指纹 fingerprint(m) 查重（同快照最多再审一次，仅纠正性驳回）
   ▼
独立审计员（containedPrompt，Profile xdr-audit-closure）
   ▼
服务端 rejection 校验（事件覆盖 + 字段原值引用）
   ▼
Serializable 事务：重加载材料并比对指纹 → 条件更新 status=triaged → closed
   ▼
审计 incident_closure_ai_reviewed + 状态历史 + incidentwork.Refresh
   ▼
ReopenContained（关联批次开头）持续 7 天盯新增告警/匹配实体证据
```

### 2.1 进入条件（`systemReviewable` + `containedEligible`）

| 条件 | 判定 | 源码 |
|---|---|---|
| 状态与研判时刻 | `status=triaged`、`triaged_at` 非空且不早于 `created_at` | `server/internal/closurereview/contained.go:60-63` |
| 研判结论 | `ai_verdict.verdict` 为 `suspicious` 或 `malicious`，且 `VerdictHash` 非空 | `server/internal/closurereview/contained.go:72-80`、`server/internal/closurereview/review.go:329` |
| 研判后无新证据 | `evidence_at`、`urgent_at` 均不晚于 `triaged_at` | `server/internal/closurereview/contained.go:64-68` |
| 当前无研判在跑 | `triage_heartbeat_at` 为空或早于 2 分钟前 | `server/internal/closurereview/contained.go:69` |
| 无人接管/锁定 | `manuallyHeld` 为假（见第 4 节） | `server/internal/closurereview/contained.go:55-57` |

`loadWithRules` 中 contained 分支先于提案（`eligible`）、运维会话（`opsEligible`）、普通良性（`benignEligible`）检查（`server/internal/closurereview/review.go:487-509`）。返回 `ErrIneligible` 时继续回落后续分支；最终由 `verdictStall` 生成结论性原因（`server/internal/closurereview/review.go:513`）。

### 2.2 门禁明细（`loadContained`）

| 门禁 | 规则 | 源码 |
|---|---|---|
| 告警数量 | 1–20 条；0 条或 >20 条拒绝 | `server/internal/closurereview/contained.go:87` |
| 告警时间 | 每条告警 `ts` 与 `last_ts` 都不晚于 `triaged_at`；否则视为研判后新告警 | `server/internal/closurereview/contained.go:93` |
| 外部内容 | 事件含带 `integration_id` 的告警（第三方连接器或 AV 扫描集成）、或结论带 `external_evidence` 时，在进入本分支之前就转人工 | `server/internal/closurereview/review.go:475-486` |
| 告警归属 | 每条告警须有资产与原始事件 ID；告警资产不得为 core | `server/internal/closurereview/contained.go:93-98` |
| 处置覆盖 | 查询 `incident_id=inc.ID` 或 `alert_id IN 本事件告警` 的全部 `containments`；每条告警都必须被至少一条处置覆盖；处置若带 `incident_id` 必须等于本事件 | `server/internal/closurereview/contained.go:102`、`server/internal/closurereview/contained.go:109-111`、`server/internal/closurereview/contained.go:161-171` |
| 处置状态 | 只接受 `active` / `executed` / `expired` / `lifted`；`active` 还须 `expires_at > now` | `server/internal/closurereview/contained.go:112-117`、`server/ent/schema/containment.go:38-42` |
| 执行回执 | 必须有 `command_id`；对应 `commands` 存在、`status=succeeded`、`completed_at` 非空、指令资产与处置资产一致、`kind` 一致 | `server/internal/closurereview/contained.go:115-135` |
| 告警-处置资产匹配 | 若处置 `alert_id` 是本事件告警，则处置目标资产或来源资产之一须等于该告警资产 | `server/internal/closurereview/contained.go:154-160` |
| 非核心资产 | 告警资产、处置目标资产、`source_asset_id`（若存在）均须通过 `requireNonCore` | `server/internal/closurereview/contained.go:96`、`server/internal/closurereview/contained.go:140`、`server/internal/closurereview/contained.go:149` |
| 6 小时安静 | `quiet_since` 取全部处置的 `created_at`、回执 `completed_at`、`ended_at`（若存在）的最晚值；`now` 须不早于 `quiet_since+6h` | `server/internal/closurereview/contained.go:162-165`、`server/internal/closurereview/contained.go:173` |
| 相关资产无新告警 | 所有相关资产上任意第一方告警的 `ts` 或 `last_ts` 晚于 `quiet_since` 即拒绝（含去重告警的最近命中）；连接器告警不算 | `server/internal/closurereview/contained.go:177-183` |
| WAF 封锁不算证据 | `block_address` 的成功回执只是对方的说法：不覆盖告警、不进审计材料，事件只有它时不能按已遏制结案；它提前解除或到期后，安静窗口从结束时算。还在待审批、待确认或失败时照样拒绝 | `server/internal/closurereview/contained.go:119` |
| 原始事件 | 每条告警对应恰好 1 条原始事件、资产一致、`raw` 长度 ≥3 | `server/internal/closurereview/contained.go:185-194` |
| 实体级安静窗口 | 从全部锚点事件抽取实体，在相关资产上查 `ts > quiet_since` 的匹配事件（不含连接器事件）；实体缺失或无法抽取即拒绝 | `server/internal/closurereview/contained.go:195-201`、`server/internal/closurereview/contained_evidence.go:178-189` |
| 材料大小 | 序列化后 ≤ 64000 字节 | `server/internal/closurereview/contained.go:203` |

`containedEvidence` 固定写入 `QuietHours: 6`（`server/internal/closurereview/contained.go:106`）；`6*time.Hour` 为硬编码常量，没有对应环境变量。

### 2.3 核心资产判定（复用 `containment.EffectiveTier`）

`requireNonCore` 调用 `responsecontainment.EffectiveTier`，按以下优先级解析资产处置等级（`server/internal/containment/tier.go:32-60`）：

1. 资产运行 OpenXDR server（监听进程 `openxdr-server` 或容器名 `openxdr-server` / `openxdr-server-*`）→ `core`；
2. 人工锁定 `response_tier`（`locked_fields` 含 `response_tier`）→ 人工指定；
3. 所在区域 `zones.response_tier`；
4. 资产自身 `assets.response_tier`（AI 标注）；
5. 默认 `production`。

等级为 `core` 即拒绝；查询失败（如读区报错）原样返回错误，不降级放行，`Review` 记录错误并退避（`server/internal/closurereview/contained.go:222-230`、`server/internal/closurereview/review.go:998-1056`）。

### 2.4 实体匹配规则（安静窗口与重开共用）

`extractAnchorEntities` 从锚点原始事件抽取三类实体（`server/internal/closurereview/contained_evidence.go:59-122`）：

| 实体 | 来源字段 | 匹配方式 |
|---|---|---|
| 进程 GUID | `process_guid`、`parent_process_guid` | 新事件的 `process_guid` 或 `parent_process_guid` 命中任一 |
| 连接元组 | `conn_tuple` | 新事件 `conn_tuple` 相等 |
| 原文路径值 | `process.cmd_line`、`process.file.path`、`file.path`、`query.hostname`、`src_endpoint.ip`、`dst_endpoint.ip` | 在 `events.raw` JSON 上按对应路径取值 `IN`（`server/internal/closurereview/contained_evidence.go:32-39`、`server/internal/closurereview/contained_evidence.go:124-153`） |

全部锚点事件都至少含一个实体键（`allHaveKeys`）；否则 `quietEvidence` 返回 false，保守拒绝（`server/internal/closurereview/contained_evidence.go:176-188`）。

### 2.5 独立审计与服务端校验

- **独立提示词**：材料带 `contained` 字段时使用 `containedPrompt`，要求核对研判、攻击链、全部告警、处置与成功回执、6 小时安静窗口；处置与威胁不匹配、覆盖不全、横向影响未知、证据不足或任何疑问均拒绝；批准须引用全部原始事件及逐项可核验字段（`server/internal/closurereview/contained.go:20`、`server/internal/closurereview/contained.go:23-40`）。
- **运行时调用**：`ProfileID="xdr-audit-closure"`、`Feature="closure_review"`，按材料选择 `contained` 预设（`server/internal/closurereview/review.go:225-244`）。
- **回复格式**：`ParseDecision` 限制 `reason` 10–3000 字符、`positive_evidence` ≤4000、`event_ids` ≤60、`claims` ≤120；批准必须给出 ≥20 字节正面证据、非空 `event_ids` 与 `claims`（`server/internal/closurereview/review.go:296-327`）。
- **服务端驳回校验 `rejection`**（`server/internal/closurereview/review.go:681-764`）：contained 属 `serverScoped`（不要求提案来源链 `Basis`）；`event_ids` 须覆盖材料全部原始事件；每条事件至少一条 `claims`，字段在事件或原文中按原值逐字比对；字段不存在、被截断、值过短/过长或超长值抄错仅不计入覆盖，短值不符则整份驳回。
- **同快照重审**：快照指纹覆盖材料与提示词（`server/internal/closurereview/review.go:667-679`）；审计记录 `incident_closure_ai_reviewed` 中同一快照最多审两次，第二次附 `server_feedback`，仅服务端驳回批准或回复格式不合格可重审（`server/internal/closurereview/review.go:811-827`、`server/internal/closurereview/stall.go:96-109`）。
- **事务落库**：`LevelSerializable` 事务内重新加载材料并比对指纹（`server/internal/closurereview/review.go:855-864`）；以 `status=triaged AND triaged_at=旧值` 为条件更新，写入 `status=closed`、`resolved_by=system`、`resolution_source=ai_review`、`resolved_at=now`、`resolution="独立结案审计：…；正面证据：…；已遏制处置：…"`，清空 `closure_proposal`（`server/internal/closurereview/review.go:868-886`）；随后 `incidentwork.Refresh`、记录状态历史、写审计（`server/internal/closurereview/review.go:901-930`）。成功时**不改动任何 `containments` 行**。

### 2.6 审计、失败与转人工

| 情形 | 结果 | 源码 |
|---|---|---|
| 审计员批准且校验通过 | 结案；`resolution` 汇总处置 ID/kind/target/state | `server/internal/closurereview/contained.go:214-220`、`server/internal/closurereview/review.go:872-886` |
| 审计员拒绝 / 回复不合格 | 保持 `triaged`；不合格按 `invalidDecision` 处理；非纠正性失败尝试 `handoff` | `server/internal/closurereview/review.go:926-944`、`server/internal/closurereview/review.go:286-294` |
| 模型未配置或模型名为空 | 等待，不调模型、不改状态 | `server/internal/closurereview/review.go:828-833` |
| 模型调用出错 | 返回错误；`sweepOne` 记退避（首次 15 分钟、逐次翻倍、上限 6 小时）；连续 3 次失败视为服务整体不可用并结束本轮 | `server/internal/closurereview/review.go:949-966`、`server/internal/closurereview/review.go:998-1056` |
| 门禁不满足（`ErrIneligible`） | 不结案；等待类原因留待下轮；确定结不掉且事件处于 AI 静默自治（`owner=ai`、`stage=monitoring`）时转人工 | `server/internal/closurereview/review.go:805-807`、`server/internal/closurereview/stall.go:35-70` |
| 事务内指纹变化/并发改状态 | 放弃本次批准，保持事件现状 | `server/internal/closurereview/review.go:860-870` |

审计动作：`incident_closure_ai_reviewed`（`server/internal/closurereview/review.go:930`），操作者 `system:closure-review`（`server/internal/closurereview/review.go:47`）；转人工写 `incident_closure_handoff`（`server/internal/closurereview/stall.go:69`），原因前缀 `review.HandoffPrefix`（`server/internal/review/review.go:25`），待复核事件按通知门槛进入日报（`server/internal/notify/daily.go:138`）。

> 注意：`handoff` 只改写 `owner=ai AND stage=monitoring` 的事件（`server/internal/closurereview/stall.go:59-62`）。对恶意事件，工作计划通常已是 `owner=human`、`stage=escalated`（`server/internal/incidentwork/work.go:90-94`），因此拒绝/等待时保持 `triaged` 原样、每轮继续重审；若 `suspicious` 低危事件仍是 `owner=ai`，contained 门禁未过而回落到 `verdictStall` 时会被转人工（`server/internal/closurereview/review.go:513`、`server/internal/closurereview/review.go:516-534`）。

## 3. 已遏制威胁结案：处置租约独立与"只遏制不恢复"

- **不解除、不续期租约**：结案只更新事件，不改 `containments`；`active` 处置须在结案时仍有效（`expires_at > now`），`executed` / `expired` / `lifted` 均可接受（`server/internal/closurereview/contained.go:112-117`）。集成测试断言四种成功状态结案前后不变（`server/internal/closurereview/contained_integration_test.go:159-174`）。
- **租约自身由自主响应引擎维护**：到期由 `containment.Engine` 复核续期或解除（`server/internal/containment/review.go:93`、`server/internal/containment/containment.go:1003-1009`），与结案互不依赖。
- **不宣称整体恢复**：`containedPrompt` 明确只判断"威胁是否已被完整遏制"，不得宣称整体恢复或清除持久化（`server/internal/closurereview/contained.go:20`）。整体恢复 `closed` 路径（`verified_remediation_recovered`）仍保持保守，见 `server/internal/closurereview/README.md:42-51`。
- **原有安全闸门不变**：响应开关、指令签名、隔离放行清单、命令审批均未因结案路径改变（`server/internal/closurereview/README.md:53-61` 所列边界；响应侧细节见 [自主响应与响应处置](autonomous-response.md)）。

## 4. 人工接管、锁定与重开

### 4.1 `manual_owner` / `manual_lock`

`manuallyHeld` 判定（`server/internal/closurereview/contained.go:55-57`）：

- `work.manual_lock=true` → 禁止任何自动结案；
- `work.manual_owner` 非空 → 禁止自动结案；
- `work.owner=human` 且 `work.stage != "escalated"` → 视为人工处理中，禁止自动结案；
- **仅 `owner=human`、`stage=escalated`、无 `manual_owner` / `manual_lock`** 视为系统自动升级，不阻止结案（测试 `server/internal/closurereview/contained_test.go:26-41`）。

`incidentwork.Refresh` 会保留 `ManualOwner` / `ManualLock` 并在后续重算时把 `owner=human`、`stage=escalated`、原因写为"人工接管或锁定，保留人工决定权"（`server/internal/incidentwork/work.go:72-81`）。`ManualLock` 还会阻止 Copilot 修订研判结论，除非显式允许（`server/internal/triage/followup.go:26-27`、`server/internal/triage/followup.go:228-229`）。

当前生产代码中，`POST /api/incidents/{id}/status` 传 `open` 时写入 `manual_owner=当前用户名`（`server/internal/api/api.go:438-440`）；`manual_lock` 的独立 UI/写入端点尚未提供（`server/internal/closurereview/README.md:61` 亦注明"当前不增加独立锁定 UI"），当前主要由测试夹具与直接字段设置覆盖。

### 4.2 自动重开 `ReopenContained`

`ReopenContained` 在关联引擎每轮第一方批事务开头调用（`server/internal/correlate/engine.go:134`，关联默认间隔 `CORRELATE_INTERVAL_SECONDS=10`，`server/main.go:599-602`）。只扫描：

- `status=closed`、`resolution_source=ai_review`、`resolved_at` 非空且晚于 `now-7天` 的事件（`server/internal/closurereview/contained_evidence.go:25`、`server/internal/closurereview/contained_evidence.go:204-209`）。

对每个候选事件：

1. 收集相关资产 = 告警资产 + 处置目标资产 + 处置来源资产（去重），锚点 = 全部告警关联原始事件（`server/internal/closurereview/contained_evidence.go:217-245`）；
2. 任一相关资产上存在 `ts` 或 `last_ts` 晚于 `resolved_at` 的新第一方告警 → 重开（连接器的告警与事件不重开，另建事件）（`server/internal/closurereview/contained_evidence.go:249-252`）；
3. 否则按锚点实体（同 2.4 节）查相关资产上 `ts > resolved_at` 的匹配原始事件 → 命中即重开（`server/internal/closurereview/contained_evidence.go:253-263`、`server/internal/closurereview/contained_evidence.go:155-165`）；
4. 重开为 `open`：`evidence_at=now`，清空 `resolution` / `resolved_at` / `resolved_by` / `resolution_source` / `closure_proposal` / `work` / `work_next_check_at`，并以 `closed + resolved_at 旧值 + ai_review` 做 CAS（`server/internal/closurereview/contained_evidence.go:266`）；写审计 `incident_contained_reopened` 与状态历史（`server/internal/closurereview/contained_evidence.go:276-280`）。

**不误重开**：`ops_session` 结案使用独立来源标记与 `authorized` 状态，不在扫描范围（`server/internal/closurereview/ops.go:31-36`）；人工终态（`resolved_by != system`）不受影响；测试验证 1005 条无关正常事件不触发重开、超过 7 天窗口不再扫描（`server/internal/closurereview/contained_integration_test.go:210-253`、`server/internal/closurereview/contained_test.go:375`）。

### 4.3 人工重开

分析师在控制台对事件调用 `POST /api/incidents/{id}/status`（`server/internal/api/api.go:202`），状态置 `open` 时写入 `work={version:1, owner:"human", manual_owner:<用户名>}` 并清理结案字段与研判重试状态（`server/internal/api/api.go:438-440`）。此后 `manuallyHeld` 为真，`systemReviewable` 直接返回 false，禁止再次自动结案（`server/internal/closurereview/contained.go:55-63`）。人也可以随时把事件改回终态；批量结案走 `POST /api/incidents/batch-status`（`server/internal/api/api.go:198`、`server/internal/api/incidentbatch.go:217`）。

## 5. 来源标记与统计口径

| 字段/统计 | 取值与处理 | 源码 |
|---|---|---|
| 事件终态 | `status=closed`（属实已处置） | `server/internal/closurereview/review.go:878-880` |
| 结案人 | `resolved_by=system`（`review.ClosedBy`） | `server/internal/closurereview/review.go:886`、`server/internal/review/review.go:22` |
| 来源 | `resolution_source=ai_review` | `server/internal/closurereview/review.go:875`、`server/internal/closurereview/review.go:886` |
| AI 准确率统计 | `resolved_by='system'` 归入 `auto` 计数，不计入独立人工 `reviewed`（避免把 AI 自己的结论算进准确率） | `server/internal/api/accuracy.go:47-54` |
| 误报统计 / 抑制草案 | 非人工来源（任意非空 `resolution_source`，含 `ai_review`；`resolved_by=system`）不计入独立人工判断，不推动 `fpstats` 草案 | `server/internal/fpstats/fpstats.go:6-11`、`server/internal/fpstats/fpstats.go:170-174` |
| 与运维会话区分 | `ops_session` 用 `status=authorized` + `resolution_source=ops_session`，不进入误报统计，也不被 `ReopenContained` 扫描 | `server/internal/closurereview/ops.go:31-36`、`server/internal/closurereview/review.go:881-884` |
| 审计与界面 | 审计动作 `incident_closure_ai_reviewed`、`incident_contained_reopened`；控制台审计页已映射后者 | `server/internal/closurereview/review.go:930`、`server/internal/closurereview/contained_evidence.go:276`、`web/src/pages/AuditPage.tsx:115` |

## 6. 与 `closure.md`（复核口径与自动结案）的关系

`server/internal/closurereview` 是同一 `Reviewer` 下的多分支独立复核包；[复核口径与自动结案](../03-detection/closure.md) 描述统一复核口径与全部自动结案来源，本文只聚焦 contained 分支。

| 维度 | contained 分支 | 普通良性分支（`benign.go`） | 运维会话分支（`ops.go`） | 提案分支（`loadProposal`） |
|---|---|---|---|---|
| 研判结论 | `suspicious` / `malicious` | `benign` + 观察类动作 | 非 `malicious`，可 `suspicious`+observe | `benign` |
| 是否需要 Pi 提案 | 否 | 否 | 否 | 是（服务端绑定当前证据） |
| 额外前置 | 全部告警有处置 + 成功回执 + 6h 安静 | 安静 1h + 低危/主机事实 | 钥匙事实 + 事前运维意图 | 平台只读来源链 |
| 结案状态 | `closed` | `false_positive` | `authorized` | `false_positive` |
| 来源 | `ai_review` | `ai_review` | `ops_session` | `ai_review` |
| 被 `ReopenContained` 扫描 | 是（7 天内） | 否（`false_positive`） | 否（`authorized`） | 否（`false_positive`） |

共用机制：同一 `Review` 主循环（`server/internal/closurereview/review.go:795-946`）、同一快照指纹与重审规则、同一 `ParseDecision`/`rejection`、同一 Serializable 事务与 `incident_closure_ai_reviewed` 审计、同一 `closure-review` 单活租约（`server/main.go:327-338`；租约同时驱动 `AUTO_CLOSE_BENIGN_DAYS` 到期扫描，默认 7 天）。contained 分支在 `loadWithRules` 中先于其他分支判断（`server/internal/closurereview/review.go:487-492`），因为其研判结论为可疑/恶意，不会命中良性/运维分支的结论要求。

## 7. 失败策略、边界与已知限制

- **失败即保留**：缺回执、处置状态不符、告警未全覆盖、资产为 core、安静不足 6 小时、实体无法识别、材料超限、审计员不确定、服务端校验不过、并发快照变化，均保持事件打开（`server/internal/closurereview/contained.go:82-207`、`server/internal/closurereview/review.go:860-870`）。
- **安静窗口不是恢复证明**：`containedPrompt` 强调安静窗口本身不能证明遏制成功，审计员须核对处置与威胁的对应关系（`server/internal/closurereview/contained.go:20`）。
- **查询上限的文档漂移**：旧版 `server/internal/closurereview/README.md:57` 写"原始事件查询超过 1000 条或实体无法识别时拒绝"；当前 `loadContained` 代码实际只有告警 ≤20 条（`server/internal/closurereview/contained.go:87`）和材料 ≤64000 字节（`server/internal/closurereview/contained.go:203`）两个显式上限，实体匹配在 SQL 层 `Exist` 查询，无 1000 条截断逻辑（`server/internal/closurereview/contained_evidence.go:155-165`）。改门禁时以代码为准。
- **重开窗口 7 天**：`ReopenContained` 只扫描最近 7 天内 `ai_review` 结案的事件（`server/internal/closurereview/contained_evidence.go:25`、`server/internal/closurereview/contained_evidence.go:204-209`）；超过窗口的历史事件不再由该扫描重开。
- **实体无法识别即拒绝**：锚点事件缺少 GUID/连接/原文实体字段时 `quietEvidence` 返回 false（`server/internal/closurereview/contained_evidence.go:180-183`），宁可保留事件。
- **系统自动升级不算人工接管**：`owner=human`、`stage=escalated`、无 `manual_owner`/`manual_lock` 仍可被 contained 结案（`server/internal/closurereview/contained.go:55-57`、`server/internal/closurereview/contained_test.go:26-41`）；人工接管须靠 `manual_owner` 或 `manual_lock` 明确标记。
- **不解除租约**：结案后处置继续按自身 TTL/复核周期运行（`server/internal/closurereview/review.go:872-905`、`server/internal/containment/containment.go:1003-1009`）。
- **未验证项**：`manual_lock` 在生产 API 中未见独立写入端点（仅见测试与字段读取），若后续新增需同步本文第 4.1 节。

## 8. 配置与可调参数

| 项 | 默认/取值 | 位置 | 说明 |
|---|---|---|---|
| 审计轮询间隔 | `5m`（`Interval` 非正时兜底 5 分钟） | `server/internal/closurereview/review.go:126`、`server/internal/closurereview/review.go:1059-1063` | `main.go` 未单独暴露环境变量 |
| 单事件退避 | 15 分钟起翻倍，上限 6 小时 | `server/internal/closurereview/review.go:1036-1053` | 连续 3 次模型失败结束本轮 |
| 安静窗口 | 6 小时硬编码 | `server/internal/closurereview/contained.go:106`、`server/internal/closurereview/contained.go:173` | 材料 `quiet_hours=6` |
| 重开扫描窗口 | 7 天硬编码 | `server/internal/closurereview/contained_evidence.go:25` | 只扫 `closed + ai_review` |
| 告警/材料上限 | ≤20 条告警；≤64000 字节 | `server/internal/closurereview/contained.go:87`、`server/internal/closurereview/contained.go:203` | 超限拒绝 |
| 单活任务 | `closure-review` | `server/main.go:333` | 与 `AUTO_CLOSE_BENIGN_DAYS` 到期扫描共租约 |
| `AUTO_CLOSE_BENIGN_DAYS` | 默认 7；0 关闭到期扫描 | `server/main.go:327-338` | 仅影响良性到期扫描，不影响 contained 分支 |
| 模型配置 | 复用控制台/环境配置的模型与 `xdr-audit-closure` profile | `server/main.go:212`、`server/internal/closurereview/review.go:225-244` | 模型未配置时等待 |

## 9. 源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/closurereview/contained.go` | 遏制分支提示词、材料结构、`manuallyHeld` / `systemReviewable` / `containedEligible`、`loadContained` 全部门禁、`requireNonCore` |
| `server/internal/closurereview/contained_evidence.go` | 锚点实体抽取、SQL 实体谓词、`quietEvidence`、`ReopenContained` / `reopenContainedAt` 与重开审计 |
| `server/internal/closurereview/review.go` | `Reviewer` 主循环、分支调度、快照指纹、`ParseDecision`、`rejection`、Serializable 结案事务、审计与转人工 |
| `server/internal/closurereview/stall.go` | `stallError`、`settle`、`handoff`、`retryable` / `serverFeedback` / `auditReason` |
| `server/internal/closurereview/README.md` | 结案审计边界说明（含 contained 门禁摘要，部分细节以代码为准） |
| `server/internal/closurereview/contained_integration_test.go` | 结案/重开、排除项、fail-closed、成功状态、核心等级、无关事件洪泛测试 |
| `server/internal/closurereview/contained_test.go` | 资格判定、独立提示词、实体抽取与窗口测试 |
| `server/internal/containment/tier.go` | `EffectiveTier` 资产等级优先级（core 判定） |
| `server/internal/containment/containment.go` | 处置租约状态、到期续期/解除与对账 |
| `server/internal/incidentwork/work.go` | `IncidentWork` 计划：人工接管保留、自动 escalated 判定 |
| `server/internal/review/review.go` | `ClosedBy`、`HandoffPrefix`、`HandedOff`、待复核口径 |
| `server/internal/api/api.go` | 人工状态变更（重开写 `manual_owner`）、结案来源 `resolutionOf` |
| `server/internal/api/accuracy.go` | AI 准确率统计将 `resolved_by=system` 归入 `auto` |
| `server/internal/fpstats/fpstats.go` | 非人工来源排除出误报统计 |
| `server/internal/correlate/engine.go` | 关联批次开头调用 `ReopenContained` |
| `server/main.go` | `closureReviewer` 装配、`closure-review` 单活租约与 `AUTO_CLOSE_BENIGN_DAYS` |
| `server/ent/schema/incident.go` | `resolution` / `resolved_by` / `resolution_source`、`IncidentWork.manual_owner` / `manual_lock` |
| `server/ent/schema/containment.go` | 处置状态枚举（`active` / `executed` / `expired` / `lifted` 等）与字段 |
| `web/src/pages/AuditPage.tsx` | 审计动作 `incident_contained_reopened` 展示映射 |
