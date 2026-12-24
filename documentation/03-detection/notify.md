# 通知与待复核汇总

`server/internal/notify` 负责把研判后的 incident 推到群 Webhook（generic / 钉钉 / 飞书 / 企业微信），并把"需人工看"的事件、每日待答问题与运维紧急风险按统一口径通知出去。它不负责生成研判，也不决定结案；待复核口径来自 `server/internal/review`，通知器只消费该口径。源码入口：`server/internal/notify/notify.go:252`（`Run`）、`server/internal/notify/notify.go:297`（`sweep`）、`server/internal/notify/health.go:68`（`Health`）、`server/internal/notify/settings.go:45`（`Current`）。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[检测与降噪主链路](pipeline.md)、[AI 事件研判](triage.md)、[复核口径与自动结案](closure.md)、[命令执行闸门与审批](../04-ai/command-gate.md)、[自治总控](../04-ai/autonomy-controller.md)。

## 1. 总览与组件

`notify` 是集群单活后台任务（`server/main.go:1035-1041` 注册通知循环与用量检查），每个周期执行五件事（`server/internal/notify/notify.go:252`）：逐条 incident 扫描推送（`sweep`）、高危良性/转人工每日汇总（`severeBenignDigest`）、总控待答问题每日汇总（`questionDigest`）、运维紧急风险通知（`sweepFindings`）、渠道异常日志告警（`watch`）。另暴露 `Webhook.Send` 供任务报告、审批通知、失联、自动化、维护与集成回写等复用同一推送目标（`server/internal/notify/notify.go:749`）。

| 组件 | 职责 | 关键位置 |
|---|---|---|
| `Notifier` | 周期扫描、判定、节流、推送、落 `notified_at` | `server/internal/notify/notify.go:34` |
| `Settings` | 推送目标（`settings.notify`）、启用时刻、节流状态、健康状态读写 | `server/internal/notify/settings.go:35` |
| `Webhook` | 通用文本推送（`Send`）与"发送测试"（`SendTo`） | `server/internal/notify/notify.go:742` |
| `Health` / collector | 渠道健康 API 与 Prometheus 指标 | `server/internal/notify/health.go:46`、`server/internal/notify/health.go:170` |
| 每日汇总 | 高危良性/转人工、总控待答问题 | `server/internal/notify/severe_benign.go:24`、`server/internal/notify/questions.go:24` |
| 运维风险 | 持续磁盘/内存压力升级通知 | `server/internal/notify/finding.go:23` |
| `review` 口径 | 待复核、静默自治、高危良性、转人工、重研判 | `server/internal/review/review.go:19`、`server/internal/review/retriage.go:28` |

## 2. 推送流程（`sweep`）

### 2.1 周期与批次

`WEBHOOK_INTERVAL_SECONDS`（默认 30 秒，`server/main.go:1023`）驱动 `Run` 的 ticker；每个 tick 依次执行 `sweep`、`severeBenignDigest`、`questionDigest`、`sweepFindings`、`watch`（`server/internal/notify/notify.go:268-280`）。

`sweep` 流程（`server/internal/notify/notify.go:297`）：

1. 读取目标 `Settings.Current`；`URL` 为空则 `clearEnabled` 清掉启用时刻与节流状态后空转（`server/internal/notify/notify.go:302-304`）。
2. 从 `settings` 表加载 `notify.bursts` 节流状态（`server/internal/notify/notify.go:306`），并在 `n.start` 为空时读取或初始化 `notify.since`（`server/internal/notify/notify.go:310`）。
3. 按 `created_at, id` 升序分页查 `notified_at IS NULL` 且非纯诱饵观察的事件（`server/internal/notify/notify.go:324`），每页 50、最多 10 页（`server/internal/notify/notify.go:315-316`）。
4. 对每条事件组 `Message`（含最高告警级别、规则作者、AI 结论），调 `decide` 得初步结论；若结论可用且事件启用后创建、未结案，再用 `review.Needed` 校正（`server/internal/notify/notify.go:349-352`）：不需要人工处理 → 静默，原因记"AI 已接管持续跟进"；命中 `review.SevereBenign` → 不逐条推、进每日汇总（`server/internal/notify/notify.go:363-370`）。
5. `why == "wait"` 时跳过且不落标记（`server/internal/notify/notify.go:373`）；`!send` 或最高级别 `< MinSeverity` 时落 `notified_at`（`server/internal/notify/notify.go:376-380`）；命中节流则先存 `bursts` 再落标记（`server/internal/notify/notify.go:382-389`）；推送成功才落标记（`server/internal/notify/notify.go:393-402`）。
6. 一轮失败推送累计耗时达到 `failBudget`（30 秒，`server/internal/notify/notify.go:60`）即结束本轮，避免卡死拖住后续事件；最后 `flush` 到期节流窗口（`server/internal/notify/notify.go:413`）。

### 2.2 推送判定 `decide`

`server/internal/notify/notify.go:417` 的判定顺序：

| 条件 | 结果 | 依据 |
|---|---|---|
| `created_at` 早于 `notify.since` | 不推（历史不补发） | `server/internal/notify/notify.go:418-420` |
| 状态为 `closed` / `authorized` / `false_positive` | 不推（已人工处理） | `server/internal/notify/notify.go:422-425` |
| 结论不可用（无 `ai_verdict`、`status=open`、或 `review.IsUrgent`） | 等研判（`wait`），除非 AI 未启用、平台模型断服、`triage_failures >= 3` 或等待超时 | `server/internal/notify/notify.go:429-435`、`server/internal/notify/notify.go:456-483` |
| 需人工升级：`response_tier` 为 `contain`/`isolate`，或 `action_codes` 含 `review_response`/`collect_original_records` | 推（即使判良性） | `server/internal/notify/notify.go:448-454` |
| `verdict=benign` | 静默（高危无事实兜底者走每日汇总） | `server/internal/notify/notify.go:439-441` |
| `verdict=suspicious` 且最高级别 `< 4` | 静默（无需即时介入） | `server/internal/notify/notify.go:442-444` |
| 其余（`malicious`、高危可疑、无结论超时/失败） | 推 | `server/internal/notify/notify.go:445` |

每轮扫描按主键读一次共享的 `notify.ai` 状态（`server/internal/notify/ai.go:39`）。平台模型断服时，缺少可用结论的事件在当轮按原级别和节流规则推送，正文说明平台模型不可用。仅助手断服、平台已恢复或状态读取失败时，沿用通常的等待规则。

等研判上限由 `NOTIFY_TRIAGE_WAIT_MINUTES` 决定（控制台「运行参数」可改），默认 0 即跟随模型超时：`max(30, 2 × 模型请求超时秒数 / 60)` 分钟，超时取控制台「AI 模型」的生效值（`server/main.go:1028-1033`），等待起点：升级类证据从 `urgent_at` 算，其余从 `created_at` 算（`server/internal/notify/notify.go:472-478`）。结论可用条件为 `len(ai_verdict) > 0 && status != "open" && !review.IsUrgent`（`server/internal/notify/notify.go:480`）。只含连接器告警的事件等到超时，正文注明是受每小时名额限制。等待超时或失败 3 次时正文注明"未等结论先推送"（`server/internal/notify/notify.go:544-550`）。

### 2.3 同规则节流（burst）

同规则 15 分钟内只即时推第一条（`burstWindow`，`server/internal/notify/notify.go:64`），其余攒为汇总，窗口到期由 `flush` 合并推一条（`server/internal/notify/notify.go:173`）。规则键取标题 ` @ ` 之前的部分（`server/internal/notify/notify.go:81`）。含第三方连接器告警的事件不用标题（`connectorKey`，`server/internal/notify/notify.go:96-125`）：只含连接器告警的事件按集成合并，一个集成一个窗口；并入第一方事件的，按其中最高级的第一方规则名合并，既不进连接器的窗口，也不会占用连接器流量碰上的内置规则的窗口。`malicious` 或含 `review_response` 的紧急事件从不节流（`server/internal/notify/notify.go:129-133`）。单规则最多保留 20 条样本（`maxHeldMessages`，`server/internal/notify/notify.go:68`），超出只累计 `Overflow`；汇总正文最多列 20 行并给"待复核列表"链接（`server/internal/notify/notify.go:203`）。同时保留的窗口最多 200 个（`maxBursts`，`server/internal/notify/notify.go:71`），满了先淘汰最早的空窗口，攒着消息的不淘汰。状态落 `settings` 的 `notify.bursts`，重启/换节点不丢（`server/internal/notify/settings.go:124-151`）。

### 2.4 启用边界与重新推送

- `notify.since` 持久化：首次由控制台配置的保存时间（`settings.updated_at`）或当前时间确定；通知停用时删除，重新启用重新起算（`server/internal/notify/settings.go:85-122`）。
- 事件在结论翻转（`benign` → 非 `benign`）时由研判侧清 `notified_at`，下个周期重新判定推送：主研判 `server/internal/triage/engine.go:486`、增强 `server/internal/triage/enrichment.go:634`、跟进 `server/internal/triage/followup.go:337`。

## 3. 待复核口径与 review 的关系

通知器与列表、总览计数、自动结案共用 `server/internal/review` 的一套谓词，避免"总览说要看、通知却没推"：

| 谓词 | 语义 | 通知中的用法 |
|---|---|---|
| `review.Needed` | 未结案且超出静默自治范围（未研判、升级待重研判、恶意、高危可疑、需人工响应/补证、含人工诱饵观察） | 列表 `status=review`（`server/internal/api/api.go:211`）、总览 `reviewIncidents`（`server/internal/api/stats.go:87`）、通知最终是否推送（`server/internal/notify/notify.go:352`） |
| `review.SevereBenign` | 未结案、AI 判良性但含无主机事实兜底的高危/严重告警 | 不逐条推，进每日汇总（`server/internal/review/review.go:82`） |
| `review.HandedOff` | 结案审计结不掉、已转人工（`work.owner=human` 且原因带 `AI 无法自动结案：`） | 进每日汇总（`server/internal/review/review.go:68`） |
| `review.DecoyOnly` | 仅有诱饵观察告警 | 仅站内复核，不推送（`server/internal/review/review.go:92`、`server/internal/notify/notify.go:324`） |
| `review.IsUrgent` | 已研判后又并入升级类证据（`urgent_at > triaged_at`） | 旧结论不作数，通知等新结论（`server/internal/review/retriage.go:43`） |
| `review.StaleBenign` | 到期良性候选 | 交 `janitor` 自动结案复核，通知器不直接消费 |

待复核页默认筛选 `status=review`（`web/src/pages/IncidentsPage.tsx:40`），列表请求走后端 `review.Needed`；静默自治条件（`quiet`）与结案门禁详见 [复核口径与自动结案](closure.md)。

## 4. 每日汇总与群消息

### 4.1 高危良性待确认与转人工汇总

`severeBenignDigest`（`server/internal/notify/severe_benign.go:24`）每 24 小时至多一条（`severeBenignEvery`，`server/internal/notify/severe_benign.go:21`），上次推送时刻存 `settings` 的 `notify-severe-benign`（`server/internal/notify/severe_benign.go:18`）。依次列出以下三类，每类按创建时间从早到晚列出最多 20 条，附待复核列表链接。没有事件时不推送、不刷新时刻（`server/internal/notify/severe_benign.go:41-74`）。

- 缺少事实依据的高危良性事件。
- 结案审计已转人工的事件，排除第一类。
- 自创建已超过 72 小时、仍处于 `open` 或 `triaged`、`work.owner=human` 且结论为可疑或恶意的事件。排除已在第二类的事件和纯诱饵观察，不依赖原因文案或首次通知标记。

### 4.2 总控待答问题

`questionDigest`（`server/internal/notify/questions.go:24`）每天至多一条（`questionsEvery`，`server/internal/notify/questions.go:20`），时刻存 `notify-questions`（`server/internal/notify/questions.go:17`）。通过 `questions.Digest`（`server/internal/questions/digest.go:31`）取总数与按主题一行摘要（最多 20 条），正文只含类型、格式受限对象与影响面（域名去链接化，不含命令、证据原文与作答令牌），链接 `control?tab=questions`（`server/internal/notify/questions.go:60`）。当天无待答问题不发。待答问题协议见 [自治总控](../04-ai/autonomy-controller.md)。

### 4.3 运维紧急风险

`sweepFindings`（`server/internal/notify/finding.go:23`）只推服务端已核验的持续资源压力（`risk_kind` 为 `disk_pressure` / `memory_pressure`），要求 `version=2`、`escalated_at` 已设、`escalation_notified_at` 为空、观测与升级在 10 分钟内（`server/internal/notify/finding.go:39-41`）。发送前重验资产归组、快照 CAS、证据命令成功回执（`df -P /` 或 `free -b`，`server/internal/notify/finding.go:146`）；发送成功写 `escalation_notified_at`（`server/internal/notify/finding.go:88`）。`MinSeverity > 5` 时不发（`server/internal/notify/finding.go:34`）。升级时刻由 `server/internal/agentchat/finding_escalation.go:65` 在持续 10 分钟后写入。

### 4.4 AI 断服、恢复与用量突增

平台研判/审计与助手/定时任务分别按各自的主备列表判断。当某用途的候选全部尝试失败，且出现 HTTP 402、明确余额或配额耗尽、401/403 鉴权失败时，立即向现有 Webhook 发一次「AI 模型不可用」。通知只含固定原因、影响和「系统设置 → AI 模型」处理入口。普通 429、超时或网络瞬断本身不触发，备用接管成功也不触发。实际业务调用成功会恢复使用该模型的用途。所有受影响用途均恢复后，发一次恢复通知并报告从首次确认停摆到恢复的时长。空闲期不额外调用模型探测。

用量检查复用通知单活租约，每 30 分钟按 `DISPLAY_TZ` 汇总当天每次调用的 `max(input - cacheRead, 0) + output`，推理量已含在输出内。助手、任务按 UUIDv7 主键下界查会话消息，按 `created_at` 划分日期，其余用途查平台用量。达到绝对下限后才计算前 7 个完整自然日的基线，按时区和日期缓存在 `settings` 的 `notify.ai.baseline`，切主或重启后可复用（`server/internal/notify/ai_usage.go:32-103`）。当天合计超过前 7 个完整自然日中位数的 `AI_USAGE_SPIKE_MULTIPLE` 倍（默认 3，设 0 关闭），且达到 `AI_USAGE_SPIKE_MIN_TOKENS`（默认 5000 万），当天提醒一次，附占比最高的用途及 AI 用量页。无记录的日期按 0 计。两个阈值均在「系统设置 → 运行参数」调整，只影响提醒。

两类提醒均在 `settings` 的 `notify.ai` 行内同时记录状态和待发消息。各节点收到本地变化即尝试投递，集群锁串行发送，启动时及每分钟补发，成功回执后移除。未配置 Webhook 时直接出队，读取配置或投递失败时保留重试（`server/internal/notify/ai.go:145`）。用量提醒过期不跨日补发。断服与恢复保持顺序，Webhook 接收方可按 `Idempotency-Key` 去重。若接收方已处理、发送方尚未落库就崩溃或丢失回执，不支持幂等键的渠道可能重复收到同一条。

### 4.5 处置待审批与运维意图通知

- **处置待审批**：自主响应单活 `Tick` 末尾独立调用 `notifyPendingProposals`（`server/internal/containment/containment.go:131-139`、`server/internal/containment/verdict.go:473`），按当前状态扫描仍为 `proposed`、未过期、`signal=ai:verdict` 且所属事件仍处于活跃态（`open`/`triaged`，与 `reactVerdicts` 共用 `activeVerdictIncidents`，`server/internal/containment/verdict.go:69`）、当前结论为 `malicious` 的提议，减去 `settings` 键 `containment.proposal_notified` 中的已通知 ID 集合后按事件分组推送。进入每个事件发送前会重读最新事件与提议状态（已结案、改判或已被批准/驳回/过期的直接跳过不记账）；每轮至多发送 3 个事件（`maxProposalNoticesPerTick`，`server/internal/containment/verdict.go:467`），余下留待下轮继续。`suspicious` 事件的提议照常入库、可审批与超时作废，不推送群消息；后续若改判为恶意或进程在入库后尚未通知即重启，均由状态扫描自动补推。推送成功才写入已通知 ID 并顺带清理已离开 `proposed` 的旧 ID；发送失败本轮即停、下轮自动重试，且不阻塞对账与到期解除。推送正文每条一行写清动作、目标、影响与 `DISPLAY_TZ` 审批截止时刻（`server/internal/containment/verdict.go:599-685`），已退出的进程不写成仍在运行，外部连接器证据按 `review.External()` 判定。
- **运维意图登记**：`facts.Register` 在写入事务前查询同一登记人过去 30 天内未被人工结束（`ended_at IS NULL`）的历史登记（`server/internal/facts/facts.go:415-418`、`server/internal/facts/facts.go:529`）。同一登记人、同一钥匙指纹、同一来源地址与同一用途类别在 30 天内登记过本次全部主机且非事后补登时，只留审计不推送；首次登记、新钥匙、新来源、新组合、新用途类别、新主机、事后补登或历史查询失败均即时推送，正文说明推送原因、按 `DISPLAY_TZ` 展示截止时刻，集成身份显示集成名称而非 `integration:<id>`（`server/internal/facts/facts.go:441-452`、`server/internal/facts/facts.go:608`）。
- **通知正文时区**：处置待审批、运维意图、主机失联、agent 被停止与流量探针失联等通知正文均按 `DISPLAY_TZ`（`server/main.go:142` `triage.SetDisplayLocation`）格式化并附带时区偏移，避免容器默认 UTC 引起误读。

## 5. 内容格式与示例

### 5.1 推送目标与载荷

`Target` 字段：`url`、`format`（`generic`/`dingtalk`/`feishu`/`wecom`）、`linkBase`、`minSeverity`（0–5，0 全推，`server/internal/notify/settings.go:24`）。`payload` 包装（`server/internal/notify/notify.go:714`）：

- `generic`：直接发 `Message`（incident）或 `Text`（文本）。
- `dingtalk`/`wecom`：`{"msgtype":"text","text":{"content":"…"}}`。
- `feishu`：`{"msg_type":"text","content":{"text":"…"}}`。

`Message` 字段（`server/internal/notify/notify.go:489`）：`incidentId`、`createdAt`、`title`、`verdict`、`confidence`、`summary`、`actionCodes`、`queryTools`、`alertCount`、`maxSeverity`、`link`、`ruleAuthors`。

### 5.2 IM 文本模板示例

`text`（`server/internal/notify/notify.go:668`）拼出精简正文：

```
🚨【OpenXDR】Linux Webshell 特征 @ web
🤖 AI 判定: 🔴 恶意（置信度 88%）｜🔥 最高级别: 高危（告警 3 条）
📌 AI 摘要（模型判断）: 检测到可疑 PHP 写入与 Web 进程派生 shell…
🔍 AI 自治取证: 已自主完成 2 轮排查（进程血缘、原始事件）
⚡ 建议动作: 🛑 审核隔离/阻断响应 / 📥 补取原始记录
🏷️ 规则作者: SigmaHQ
🔗 处置直达: https://xdr.example.com/?incident=<uuid>
```

摘要经 `conciseHeadline` 压到 110 字（`server/internal/notify/notify.go:594`）；无 verdict 时首行用"🔔"、摘要标"状态说明"；级别文案为 信息/低危/中危/高危/严重（`server/internal/notify/notify.go:557-559`）。

通用文本 `Text{Title, Body, Link}`（`server/internal/notify/notify.go:735`）正文前加图标（标题含"紧急/失败/离线"用 🚨，否则 📋），末尾拼 `linkBase + path`。

### 5.3 发送与回执校验

`send`（`server/internal/notify/notify.go:792`）以 10 秒超时、不跟随重定向的 HTTP 客户端 POST JSON（`server/internal/notify/notify.go:252-257`）。HTTP 非 2xx 即失败（`server/internal/notify/notify.go:811`）；`dingtalk`/`wecom` 校验 `errcode=0`，`feishu` 校验 `code=0`（兼容 `StatusCode`，两者都有时均须 0，`server/internal/notify/notify.go:814-847`）；回执上限 64 KiB（`server/internal/notify/notify.go:818`）；`generic` 只约定 HTTP 2xx。错误经 `redact` 去掉带 token 的请求地址（`server/internal/notify/health.go:123`）。

## 6. 配置、接口与状态

### 6.1 环境变量（首次默认值）

| 变量 | 默认 | 说明 | 位置 |
|---|---|---|---|
| `WEBHOOK_URL` | 空 | 推送地址；控制台保存后以库为准 | `server/main.go:1014` |
| `WEBHOOK_FORMAT` | `generic` | generic/dingtalk/feishu/wecom | `server/main.go:1015` |
| `WEBHOOK_LINK_BASE` | 空 | 控制台链接前缀 | `server/main.go:1016` |
| `WEBHOOK_MIN_SEVERITY` | 0 | 最低推送级别，0 全推 | `server/main.go:1017` |
| `WEBHOOK_INTERVAL_SECONDS` | 30 | 扫描周期 | `server/main.go:1023` |
| `NOTIFY_TRIAGE_WAIT_MINUTES` | `0`（跟随模型超时） | 等研判结论上限 | `server/main.go:1028-1033` |

### 6.2 控制台设置与加密

`settings` 表按 key 存 JSON（`server/ent/schema/setting.go`）；通知键为 `notify`（`server/internal/notify/settings.go:15`）。读取优先级：库中保存值优先，从未保存才用环境变量默认（`server/internal/notify/settings.go:60-71`）。`Current` 在库读取失败或 JSON 损坏时沿用上次成功值，从不退回 `Default`（避免悄悄停掉通知），从没读到过则报错（`server/internal/notify/settings.go:45-58`）。`Save` 在 URL 或格式变化时清零连续失败计数（`server/internal/notify/settings.go:153-168`）。通知 URL/LinkBase 明文存库（其中可能带 token）；审计只记 `enabled/format/minSeverity`（`server/internal/api/settings.go:40-43`）。注意：AI 供应商密钥用 `HOST_CREDENTIAL_KEY` 加密，通知目标本身不走该加密（未在 `settings.go` 中封装）。

控制台 API（`/api/settings*` 为 `admin` 门槛，`server/internal/auth/auth.go:51`；`/api/notify/health` 为 `viewer`，积压按可见范围计）：

| 端点 | 作用 | 位置 |
|---|---|---|
| `GET /api/settings/notify` | 读当前目标 | `server/internal/api/settings.go:30` |
| `PUT /api/settings/notify` | 校验并保存（http(s)、禁云元数据地址、minSeverity 0–5、format 白名单） | `server/internal/api/settings.go:33`、`server/internal/api/settings.go:66` |
| `POST /api/settings/notify/test` | 用未保存配置发测试消息（不计健康） | `server/internal/api/settings.go:48` |
| `GET /api/notify/health` | 渠道健康与积压数（viewer，积压按可见范围） | `server/internal/api/notifyhealth.go:13` |

### 6.3 通知健康、看门狗与指标

- 发送结果存 `settings.notify.health`（`server/internal/notify/health.go:26`）：`lastSuccessAt`、`lastFailureAt`、`lastError`（去地址并截断 200 字）、`consecutiveFailures`（`server/internal/notify/health.go:38-44`、`server/internal/notify/health.go:98-138`）。
- `Health` 状态：`ok` / `unconfigured`（未配 URL）/ `failing`（连续失败 ≥ `FailingAfter=3`，`server/internal/notify/health.go:32`、`server/internal/notify/health.go:68-80`）；`pendingIncidents` 按 `Pending` 谓词计（未落 `notified_at`、非纯诱饵、`Needed`、非 `SevereBenign`、超过 `PendingAfter=15` 分钟、达到 `MinSeverity`，`server/internal/notify/health.go:29`、`server/internal/notify/health.go:59-66`）。
- `watch` 在渠道异常且有积压时打 WARN，最多每 `WarnEvery=10` 分钟一次（`server/internal/notify/health.go:35`、`server/internal/notify/health.go:141`）。
- Prometheus 指标：`openxdr_notify_configured`、`openxdr_notify_pending_incidents`、`openxdr_notify_consecutive_failures`、`openxdr_notify_last_success_timestamp_seconds`，抓取时现查库（`server/internal/notify/health.go:170-206`），在 `server/main.go:237` 注册。
- 前端 `NotifyBanner` 每 60 秒轮询健康接口，`status != ok` 且有积压时全局横幅提示，区分未配置与投递异常（`web/src/components/NotifyBanner.tsx:14-45`）。

### 6.4 事件字段

`incident` 表相关字段（`server/ent/schema/incident.go:29-57`）：`ai_verdict`、`notified_at`、`triaged_at`、`evidence_at`、`urgent_at`、`triage_failures`（默认 0）、`work`、`work_next_check_at`。`notified_at` 是"已处理（推送或静默）"标记，不等于送达。

## 7. 失败策略与限制

- **推送失败不落标记**，下周期重试；单轮失败耗时到 30 秒即结束本轮（`server/internal/notify/notify.go:60`、`server/internal/notify/notify.go:393-398`）。
- **配置读失败不静默停推**：`Current` 沿用上次目标，首次读不到返回错误；`Settings.Load` 仅用于展示（`server/internal/notify/settings.go:45-82`）。
- **重启/换节点安全**：启用时刻、节流样本、每日汇总时刻、健康状态均落库；`notify.since` 首次写入有并发冲突重读（`server/internal/notify/settings.go:85-116`）。
- **多节点近似计数**：任务报告、审批回退等也写 `notify.health`，并发可能丢一次计数，连续失败为近似值（`server/internal/notify/health.go:3-9`）。
- **不补发历史**：启用前创建的事件落标记不推；停用再启用重新起算。
- **不推送的例外**：纯诱饵观察仅站内复核；`SevereBenign`/`HandedOff` 仅每日汇总；`DecoyOnly` 同主机并入真实告警后按正常口径推（`server/internal/review/review.go:91`）。
- **webhook 地址泄露防护**：日志/健康/指标错误均去地址；审计不记 URL。
- **规模边界**：单轮最多 10×50 条 incident；每日汇总每类最多列 20 行；汇总在单次发送成功后才刷新时刻。
- **已知限制**：`Send` 的"发送测试"不计健康；`generic` 仅信 HTTP 2xx，不校验接收方业务回执；健康计数非严格一致。

## 8. 源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/notify/notify.go` | `Notifier`、sweep/decide、节流汇总、消息模板与载荷、`Webhook`、`send` 回执校验 |
| `server/internal/notify/settings.go` | `Target`/`Settings`，`settings` 表 `notify`/`notify.since`/`notify.bursts` 读写 |
| `server/internal/notify/health.go` | 健康状态、积压谓词、日志看门狗、Prometheus collector、错误脱敏 |
| `server/internal/notify/finding.go` | 运维紧急风险（磁盘/内存持续压力）通知与回执核验 |
| `server/internal/notify/questions.go` | 总控待答问题每日汇总 |
| `server/internal/notify/severe_benign.go` | 高危良性待确认与转人工事件每日汇总 |
| `server/internal/review/review.go` | 待复核、静默自治、高危良性、转人工、诱饵口径 |
| `server/internal/review/retriage.go` | 待重研判/升级证据判定 |
| `server/internal/api/settings.go` | `/api/settings/notify*` 配置与测试 |
| `server/internal/api/notifyhealth.go` | `/api/notify/health` |
| `server/internal/questions/digest.go` | 待答问题摘要数据源 |
| `server/internal/agentchat/finding_escalation.go` | 运维风险升级时刻写入 |
| `server/internal/liveness/liveness.go` | 主机失联/恢复经 `Webhook.Send` 通知 |
| `server/internal/feishuapproval/notify.go` | 审批通知优先飞书私聊，30 秒未送达回退 Webhook |
| `server/internal/automation/sweep.go` | 运维自动化停用通知 |
| `web/src/components/NotifyBanner.tsx` | 控制台通知健康横幅 |
| `web/src/pages/SettingsPage.tsx` | 通知设置与发送测试表单 |
