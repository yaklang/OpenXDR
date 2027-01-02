# 通知与待复核汇总

通知分即时和日报两档，共用控制台配置的 Webhook。即时档提示需要尽快核查的风险，日报每天按 `DISPLAY_TZ` 在 09:00 汇总新增待复核事件、待答问题和运维消息。最低告警级别对两档事件都生效。使用 generic 接收逐条事件的系统会收到更少的事件，需完整数据时请使用集成 API。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[检测与降噪主链路](pipeline.md)、[AI 事件研判](triage.md)、[复核口径与自动结案](closure.md)、[命令执行闸门与审批](../04-ai/command-gate.md)、[自治总控](../04-ai/autonomy-controller.md)。

## 1. 总览与组件

`notify` 是集群单活任务（`server/main.go:1092-1098`）。即时扫描和日报各有独立的定时循环，任一档重试都不会阻塞另一档。失联与恢复、采集异常与恢复、审批、维护停止、自动化停用、AI 停摆与恢复、用量突增、资源压力、紧急报告仍即时推送。

| 组件 | 职责 | 关键位置 |
|---|---|---|
| `Notifier` | 周期扫描、判定、推送、落 `notified_at` | `server/internal/notify/notify.go:36` |
| `Settings` | 推送目标（`settings.notify`）、启用时刻、日报与健康状态读写 | `server/internal/notify/settings.go:33` |
| `Webhook` | 即时发送 `Send`、日报暂存 `Later`、发送测试 `SendTo` | `server/internal/notify/notify.go:556` |
| `Health` / collector | 渠道健康 API 与 Prometheus 指标 | `server/internal/notify/health.go:47`、`server/internal/notify/health.go:197` |
| 每日汇总 | 待复核事件、待答问题、运维消息和处置提议计数 | `server/internal/notify/daily.go:75` |
| 运维风险 | 持续磁盘/内存/thin 池压力升级通知 | `server/internal/notify/finding.go:28` |
| `review` 口径 | 待复核、静默自治、高危良性、转人工、重研判 | `server/internal/review/review.go:19`、`server/internal/review/retriage.go:28` |

## 2. 推送流程（`sweep`）

### 2.1 周期与批次

`WEBHOOK_INTERVAL_SECONDS` 默认 30 秒。即时循环依次调用 `sweep`、`sweepFindings`、`watch`（`server/internal/notify/notify.go:64`）。日报循环按同一间隔检查到期时间（`server/internal/notify/daily.go:60`）。

`sweep`（`server/internal/notify/notify.go:109`）按以下顺序处理事件。

1. 读取推送目标。URL 为空时清除启用时刻和日报状态。启用时读取 `notify.since`。
2. 按创建时间、编号升序读取未落 `notified_at` 的事件，跳过纯诱饵观察，每轮最多 10 页，每页 50 条。
3. 汇总告警最高级别、规则作者和研判结论。等待研判的保留空标记。其余事件若低于最低级别或未达到即时条件，落标记后由日报按复核口径筛选。
4. 即时事件逐条推送，同一规则命中的不同事件也分别发送。成功后才落标记，累计失败耗时达到 30 秒时提前结束本轮。

### 2.2 推送判定 `decide`

启用前创建的历史事件和已处理的事件（`closed`、`authorized`、`false_positive`）不补发即时消息。新事件、重开或有升级证据待重研判时先等有效结论。未启用 AI、平台模型停摆、连续失败 3 次或等待超时则结束等待。仅助手停摆不影响研判等待（`server/internal/notify/notify.go:190`）。

`instant`（`server/internal/notify/notify.go:237`）决定事件档位。以下任一条件成立即走即时档。

- 判为恶意，或 `downgraded_from=malicious`。旧结论缺少这个字段时按无降级处理。
- `response_tier` 为 `contain` 或 `isolate`。单有建议动作码不触发即时通知。
- 判为可疑且最高告警级别为 5，或级别至少为 4 且涉及核心资产。任一关联告警资产经 `containment.EffectiveTier` 判为核心即算，查询失败按核心处理。
- 结束等待后仍无可用结论且最高告警级别至少为 4。平台模型停摆期间中低危事件不逐条推送。

等待上限由 `NOTIFY_TRIAGE_WAIT_MINUTES` 决定，默认 0 时取 `max(30, 2 × 模型请求超时秒数 / 60)` 分钟。升级类从 `urgent_at` 算，其余从 `created_at` 算。普通新证据处于冷却期时可沿用旧结论，升级证据不可沿用（`server/internal/notify/notify.go:270-280`）。

### 2.3 启用边界与重新推送

- `notify.since` 持久化：首次由控制台配置的保存时间（`settings.updated_at`）或当前时间确定；通知停用时删除，重新启用重新起算（`server/internal/notify/settings.go:84-120`）。
- 新结论的等级高于原来时，研判侧清 `notified_at`，下个周期重新判定推送；变轻或同级不清。等级依次为：良性、可疑、可疑且需立即知情（`downgraded_from` 为 `malicious`，或 `response_tier` 为 `contain`/`isolate`）、恶意（`verdictRank`，`server/internal/triage/engine.go:593`）。没有可用结论与可疑同级，所以没等到结论就先推过的，之后要求处置或判恶意会再推；升级后等不到新结论先推的同样按没有结论算。重开的事件看旧结论推没推过（`pushedBeforeReopen`）：推过的不为同等结论重推；没推就结案的（只落了静默标记）、重开后没等到结论先推的、查不到状态变更记录的，降低基线重新决定。主研判、深度增强与追问共用 `rearm`（`server/internal/triage/engine.go:612`）。
- 从读取事件到落标期间改判的（定性、`downgraded_from` 或 `response_tier` 变了），这一次不落 `notified_at`，日报也不会读到这次旧判定（`sameVerdict`，`server/internal/notify/notify.go:287`），下一轮按新结论重新决定；只改了摘要、置信度的照常落标记，不重推。

## 3. 待复核口径与 review 的关系

日报与列表、总览计数、自动结案共用 `server/internal/review` 的复核口径。

| 谓词 | 语义 | 通知中的用法 |
|---|---|---|
| `review.Needed` | 未结案且超出静默自治范围（未研判、升级待重研判、恶意、高危可疑、需人工响应/补证、含人工诱饵观察） | 列表 `status=review`（`server/internal/api/api.go:216`）、总览 `reviewIncidents`（`server/internal/api/stats.go:87`）、日报事件集合（`server/internal/notify/daily.go:139`） |
| `review.SevereBenign` | 未结案、AI 判良性但含无主机事实兜底的高危/严重告警 | 不逐条推，进每日汇总（`server/internal/review/review.go:82`） |
| `review.HandedOff` | 结案审计结不掉、已转人工（`work.owner=human` 且原因带 `AI 无法自动结案：`） | 进每日汇总（`server/internal/review/review.go:68`） |
| `review.DecoyOnly` | 仅有诱饵观察告警 | 仅站内复核，不推送（`server/internal/review/review.go:92`、`server/internal/notify/notify.go:124`） |
| `review.IsUrgent` | 已研判后又并入升级类证据（`urgent_at > triaged_at`） | 旧结论不作数，通知等新结论（`server/internal/review/retriage.go:43`） |
| `review.StaleBenign` | 到期良性候选 | 交 `janitor` 自动结案复核，通知器不直接消费 |

待复核页默认筛选 `status=review`（`web/src/pages/IncidentsPage.tsx:40`），列表请求走后端 `review.Needed`；静默自治条件（`quiet`）与结案门禁详见 [复核口径与自动结案](closure.md)。

## 4. 每日汇总与群消息

### 4.1 日报内容

只有新增待复核事件、新增待答问题、有效期内的待批提议或常设规矩自动执行以外的运维消息，才会让首行提示「今天需要你动手」。只有存量时首行写「今天不用动手」。新增待复核事件按「规则 @ 主机」合并，只截短规则名，保留主机和补充说明。新增待答问题只列编号、类型和受限对象标签，全部新增授权续期问题合计成一行（`授权续期｜N 批共 M 条授权即将到期`），不放证据、命令或作答令牌。每节最多 5 行，超出显示「另有 N 条」。末行列出待复核、待答和有效期内的待批提议总数。从第二份日报起，另列上次成功日报以来因审批超时作废的提议数，按 `ended_at` 统计，排除人工驳回和到期解除的处置。没有新增也发一行。交 AI 审批的 WAF 封锁不算待批提议，也不逐条通知，日报末尾报上次日报以来 WAF 回报封成了几个地址。

- 事件取 `review.Needed()` 中非纯诱饵、已落 `notified_at` 且达到最低级别的集合。包括缺事实的高危良性和转人工的事件。日报不重新判断即时档位。已即时推送但仍待复核的事件也在首次进入日报时提醒一次。
- 待答问题取状态为 `open` 的集合，按编号与上次成功发送的集合求差，算法与事件相同。结案或作答后从下一份快照移除，以后重开会再列。两次快照之间关闭又重开的同一编号仍算存量。
- 非停摆的定时任务失败、常设规矩执行和降级通过 `Webhook.Later` 原子追加，最多保留 200 条摘要，超出只计数。审批通知继续即时发送。

### 4.2 时间与重试

`settings` 的 `notify.daily` 一行保存最近成功的 09:00 时刻、事件和问题编号、暂存消息、溢出数及发送健康状态。升级后首份只报总数并记下存量。之后停机错过发送时间，恢复后补发最近一期。发送前取得集群锁并重读，发送成功才整体替换编号集合，同时只扣掉发送前读到的消息及溢出数，并发追加的留到下次（`server/internal/notify/daily.go:75`）。

失败在下轮重试。若接收方已处理而发送方未落库，可能重复发送。接收方可按 `Idempotency-Key: daily-YYYY-MM-DD` 去重。

### 4.3 运维紧急风险

`sweepFindings`（`server/internal/notify/finding.go:28`）只推服务端已核验的持续资源压力（`risk_kind` 为 `disk_pressure` / `memory_pressure` / `thin_pool_pressure`），要求 `version` 命中 `findings.SupportedWorkVersions`（`2` 或 `3`，`server/internal/findings/work.go:35`）、`escalated_at` 已设、`escalation_notified_at` 为空、观测与升级在 10 分钟内（`server/internal/notify/finding.go:44-47`），且未处于 24 小时已通知冷却期内（`risk_notified_at`，读到恢复后清零）。发送前重验资产归组、快照 CAS、证据命令成功回执（`df -P /`、`free -b` 或 `lvs --noheadings -o lv_attr,data_percent,metadata_percent -- <VG>/<LV>`，thin 池同时重验输出格式与阈值并在正文中写出资源名和实测数据/元数据百分比，`server/internal/notify/finding.go:158`）；发送成功写 `escalation_notified_at` 与 `risk_notified_at`（`server/internal/notify/finding.go:97`）。`MinSeverity > 5` 时不发（`server/internal/notify/finding.go:39`）。升级时刻由 `server/internal/agentchat/finding_escalation.go:170` 在持续 10 分钟后写入。

### 4.4 AI 断服、恢复与用量突增

平台研判/审计与助手/定时任务分别按各自的主备列表判断。当某用途的候选全部尝试失败，且出现 HTTP 402、明确余额或配额耗尽、401/403 鉴权失败时，立即向现有 Webhook 发一次「AI 模型不可用」。通知只含固定原因、影响和「系统设置 → AI 模型」处理入口。普通 429、超时或网络瞬断本身不触发，备用接管成功也不触发。实际业务调用成功会恢复使用该模型的用途。所有受影响用途均恢复后，发一次恢复通知并报告从首次确认停摆到恢复的时长。空闲期不额外调用模型探测。

用量检查复用通知单活租约，每 30 分钟按 `DISPLAY_TZ` 汇总当天每次调用的 `max(input - cacheRead, 0) + output`，推理量已含在输出内。助手、任务按 UUIDv7 主键下界查会话消息，按 `created_at` 划分日期，其余用途查平台用量。达到绝对下限后才计算前 7 个完整自然日的基线，按时区和日期缓存在 `settings` 的 `notify.ai.baseline`，切主或重启后可复用（`server/internal/notify/ai_usage.go:32-103`）。当天合计超过前 7 个完整自然日中位数的 `AI_USAGE_SPIKE_MULTIPLE` 倍（默认 3，设 0 关闭），且达到 `AI_USAGE_SPIKE_MIN_TOKENS`（默认 5000 万），当天提醒一次，附占比最高的用途及 AI 用量页。无记录的日期按 0 计。两个阈值均在「系统设置 → 运行参数」调整，只影响提醒。

两类提醒均在 `settings` 的 `notify.ai` 行内同时记录状态和待发消息。各节点收到本地变化即尝试投递，集群锁串行发送，启动时及每分钟补发，成功回执后移除。未配置 Webhook 时直接出队，读取配置或投递失败时保留重试（`server/internal/notify/ai.go:145`）。用量提醒过期不跨日补发。断服与恢复保持顺序，Webhook 接收方可按 `Idempotency-Key` 去重。若接收方已处理、发送方尚未落库就崩溃或丢失回执，不支持幂等键的渠道可能重复收到同一条。

### 4.5 处置待审批与运维意图通知

- **处置待审批**：自主响应单活 `Tick` 末尾独立调用 `notifyPendingProposals`（`server/internal/containment/containment.go:144-152`、`server/internal/containment/verdict.go:701`），按当前状态扫描仍为 `proposed`、未过期、`signal=ai:verdict` 且所属事件仍处于活跃态（`open`/`triaged`，与 `reactVerdicts` 共用 `activeVerdictIncidents`，`server/internal/containment/verdict.go:72`）、当前结论为 `malicious` 的提议，减去 `settings` 键 `containment.proposal_notified` 中的已通知 ID 集合后按事件分组推送。进入每个事件发送前会重读最新事件与提议状态（已结案、改判、等待期间进程退出自动作废或已被批准/驳回/过期的直接跳过不记账）；每轮至多发送 3 个事件（`maxProposalNoticesPerTick`，`server/internal/containment/verdict.go:695`），余下留待下轮继续。`suspicious` 事件的提议照常入库、可审批与超时作废，不推送群消息；后续若改判为恶意或进程在入库后尚未通知即重启，均由状态扫描自动补推。推送成功才写入已通知 ID 并顺带清理已离开 `proposed` 的旧 ID；发送失败本轮即停、下轮自动重试，且不阻塞对账与到期解除。推送正文每条一行写清动作、目标、影响与 `DISPLAY_TZ` 审批截止时刻（`server/internal/containment/verdict.go:827-924`），已退出的进程不写成仍在运行，外部连接器证据按 `review.External()` 判定。
- **运维意图登记**：`facts.Register` 在写入事务前查询同一登记人过去 30 天内未被人工结束（`ended_at IS NULL`）的历史登记（`server/internal/facts/facts.go:493-496`、`server/internal/facts/facts.go:607`）。同一登记人、同一钥匙指纹、同一来源地址与同一用途类别在 30 天内登记过本次全部主机且非事后补登时，只留审计不推送；首次登记、新钥匙、新来源、新组合、新用途类别、新主机、事后补登或历史查询失败均即时推送，正文说明推送原因、按 `DISPLAY_TZ` 展示截止时刻，集成身份显示集成名称而非 `integration:<id>`（`server/internal/facts/facts.go:519-530`、`server/internal/facts/facts.go:686`）。
- **通知正文时区**：处置待审批、运维意图、主机失联、agent 被停止与流量探针失联等通知正文均按 `DISPLAY_TZ`（`server/main.go:145` `triage.SetDisplayLocation`）格式化并附带时区偏移，避免容器默认 UTC 引起误读。

## 5. 内容格式与示例

### 5.1 推送目标与载荷

`Target` 字段：`url`、`format`（`generic`/`dingtalk`/`feishu`/`wecom`）、`linkBase`、`minSeverity`（0–5，0 全推，`server/internal/notify/settings.go:22`）。`payload` 包装（`server/internal/notify/notify.go:528`）：

- `generic`：直接发 `Message`（incident）或 `Text`（文本）。
- `dingtalk`/`wecom`：`{"msgtype":"text","text":{"content":"…"}}`。
- `feishu`：`{"msg_type":"text","content":{"text":"…"}}`。

`Message` 字段（`server/internal/notify/notify.go:309`）：`incidentId`、`createdAt`、`title`、`verdict`、`confidence`、`summary`、`actionCodes`、`queryTools`、`downgradedFrom`、`downgradeReason`、`alertCount`、`maxSeverity`、`link`、`ruleAuthors`。

### 5.2 IM 文本模板示例

`text`（`server/internal/notify/notify.go:463`）拼出精简正文：

```
🚨【OpenXDR】Linux Webshell 特征 @ web
🤖 AI 判定: 🔴 恶意（置信度 88%）｜🔥 最高等级: 高危（告警 3 条）
📌 AI 摘要（模型判断）: 检测到可疑 PHP 写入与 Web 进程派生 shell…
🔍 AI 自治取证: 已自主完成 2 轮排查
⚡ 建议动作: 🛑 审核隔离/阻断响应 / 📥 补取原始记录
🏷️ 规则作者: Florian Roth (Nextron Systems)
🔗 处置直达: https://xdr.example.com/?incident=<uuid>
```

结论未通过证据门控或对抗复核而被降级时（`downgraded_from` 非空），判定行之后另起一行说明，摘要改标为原判摘要：

```
⚖️ 原判良性，复核未通过，现按可疑处理。原因: 没有变更记录支撑
📌 原判摘要（未通过复核，仅供参考）: 运维例行操作，判良性。
```

良性结论只在最高级别 ≥4 时写“等级高”。规则作者是 DRL 1.1 对命中消息的要求，压成一行、同一人只写一次，自研规则不署名。摘要里写成两个字符的 `\n` 按换行处理，其后跟小写字母的视为路径不动。

摘要经 `conciseHeadline` 压到 110 字（`server/internal/notify/notify.go:400`）；无 verdict 时首行用"🔔"、摘要标"状态说明"；级别文案为 信息/低危/中危/高危/严重（`server/internal/notify/notify.go:367-369`）。

通用文本 `Text{Title, Body, Link}`（`server/internal/notify/notify.go:540`）正文前加图标（标题含"紧急/失败/离线"用 🚨，否则 📋），末尾拼 `linkBase + path`。

### 5.3 发送与回执校验

`send`（`server/internal/notify/notify.go:597`）以 10 秒超时、不跟随重定向的 HTTP 客户端 POST JSON（`server/internal/notify/notify.go:64-69`）。HTTP 非 2xx 即失败（`server/internal/notify/notify.go:616`）；`dingtalk`/`wecom` 校验 `errcode=0`，`feishu` 校验 `code=0`（兼容 `StatusCode`，两者都有时均须 0，`server/internal/notify/notify.go:619-652`）；回执上限 64 KiB（`server/internal/notify/notify.go:623`）；`generic` 只约定 HTTP 2xx。错误经 `redact` 去掉带 token 的请求地址（`server/internal/notify/health.go:150`）。

## 6. 配置、接口与状态

### 6.1 环境变量（首次默认值）

| 变量 | 默认 | 说明 | 位置 |
|---|---|---|---|
| `WEBHOOK_URL` | 空 | 推送地址；控制台保存后以库为准 | `server/main.go:1070` |
| `WEBHOOK_FORMAT` | `generic` | generic/dingtalk/feishu/wecom | `server/main.go:1071` |
| `WEBHOOK_LINK_BASE` | 空 | 控制台链接前缀 | `server/main.go:1072` |
| `WEBHOOK_MIN_SEVERITY` | 0 | 最低推送级别，0 全推 | `server/main.go:1073` |
| `WEBHOOK_INTERVAL_SECONDS` | 30 | 扫描周期 | `server/main.go:1079` |
| `NOTIFY_TRIAGE_WAIT_MINUTES` | `0`（跟随模型超时） | 等研判结论上限 | `server/main.go:1085-1090` |

### 6.2 控制台设置与加密

`settings` 表按 key 存 JSON（`server/ent/schema/setting.go`）；通知键为 `notify`（`server/internal/notify/settings.go:16`）。读取优先级：库中保存值优先，从未保存才用环境变量默认（`server/internal/notify/settings.go:59-70`）。`Current` 在库读取失败或 JSON 损坏时沿用上次成功值，从不退回 `Default`（避免悄悄停掉通知），从没读到过则报错（`server/internal/notify/settings.go:44-57`）。`Save` 在 URL 或格式变化时清零连续失败计数（`server/internal/notify/settings.go:123-141`）。通知 URL/LinkBase 明文存库（其中可能带 token）；审计只记 `enabled/format/minSeverity`（`server/internal/api/settings.go:40-43`）。注意：AI 供应商密钥用 `HOST_CREDENTIAL_KEY` 加密，通知目标本身不走该加密（未在 `settings.go` 中封装）。

控制台 API（`/api/settings*` 为 `admin` 门槛，`server/internal/auth/auth.go:51`；`/api/notify/health` 为 `viewer`，积压按可见范围计）：

| 端点 | 作用 | 位置 |
|---|---|---|
| `GET /api/settings/notify` | 读当前目标 | `server/internal/api/settings.go:30` |
| `PUT /api/settings/notify` | 校验并保存（http(s)、禁云元数据地址、minSeverity 0–5、format 白名单） | `server/internal/api/settings.go:33`、`server/internal/api/settings.go:66` |
| `POST /api/settings/notify/test` | 用未保存配置发测试消息（不计健康） | `server/internal/api/settings.go:48` |
| `GET /api/notify/health` | 渠道健康与积压数（viewer，积压按可见范围） | `server/internal/api/notifyhealth.go:13` |

### 6.3 通知健康、看门狗与指标

- 即时结果存 `notify.health`，日报结果存 `notify.daily` 的 `Health` 字段。两档分别累计连续失败数，健康接口和指标取较大值，成功时间取最近一次（`server/internal/notify/health.go:27`）：`lastSuccessAt`、`lastFailureAt`、`lastError`（去地址并截断 200 字）、`consecutiveFailures`（`server/internal/notify/health.go:39-45`、`server/internal/notify/health.go:122-165`）。
- `Health` 状态：`ok` / `unconfigured`（未配 URL）/ `failing`（连续失败 ≥ `FailingAfter=3`，`server/internal/notify/health.go:33`、`server/internal/notify/health.go:70-104`）；`pendingIncidents` 按 `Pending` 谓词计（未落 `notified_at`、非纯诱饵、`Needed`、非 `SevereBenign`、超过 `PendingAfter=15` 分钟、达到 `MinSeverity`，`server/internal/notify/health.go:30`、`server/internal/notify/health.go:61-68`）。
- `watch` 在渠道异常且有积压或日报连续失败时打 WARN，最多每 `WarnEvery=10` 分钟一次（`server/internal/notify/health.go:36`、`server/internal/notify/health.go:168`）。
- Prometheus 指标：`openxdr_notify_configured`、`openxdr_notify_pending_incidents`、`openxdr_notify_consecutive_failures`、`openxdr_notify_last_success_timestamp_seconds`，抓取时现查库（`server/internal/notify/health.go:197-233`），在 `server/main.go:259` 注册。
- 前端 `NotifyBanner` 每 60 秒轮询健康接口，`status != ok` 且有积压时全局横幅提示，区分未配置与投递异常（`web/src/components/NotifyBanner.tsx:14-45`）。

### 6.4 事件字段

`incident` 表相关字段（`server/ent/schema/incident.go:30-58`）：`ai_verdict`、`notified_at`、`triaged_at`、`evidence_at`、`urgent_at`、`triage_failures`（默认 0）、`work`、`work_next_check_at`。`notified_at` 是"已处理（推送或静默）"标记，不等于送达。

## 7. 失败策略与限制

- **推送失败不落标记**，下周期重试；单轮失败耗时到 30 秒即结束本轮（`server/internal/notify/notify.go:59`、`server/internal/notify/notify.go:164-169`）。
- **紧急报告失败会补发**：任务的紧急报告先在 `settings` 记一行 `schedule.report.<报告 id>`，由单活的调度循环发送，成功才删；失败、重启或换节点后下一轮继续，从新到旧发，任务调度出错也照发（`server/internal/schedule/scheduler.go:645`）。发出后、删行前崩溃会重发一次；未配置通知目标时直接删行，不补发；生成超过 24 小时仍没发出的删行并记警告，正文仍在控制台。
- **配置读失败不静默停推**：`Current` 沿用上次目标，首次读不到返回错误；`Settings.Load` 仅用于展示（`server/internal/notify/settings.go:44-81`）。
- **重启/换节点安全**：启用时刻、每日汇总时刻、健康状态均落库；`notify.since` 首次写入有并发冲突重读（`server/internal/notify/settings.go:84-114`）。
- **多节点近似计数**：任务报告、审批回退等也写 `notify.health`，并发可能丢一次计数，连续失败为近似值（`server/internal/notify/health.go:3-9`）。
- **不补发历史**：启用前创建的事件不即时推送；停用再启用重新起算。
- **不推送的例外**：纯诱饵观察仅站内复核；`DecoyOnly` 同主机并入真实告警后按正常口径推（`server/internal/review/review.go:91`）。
- **webhook 地址泄露防护**：日志/健康/指标错误均去地址；审计不记 URL。
- **规模边界**：单轮最多 10×50 条 incident；日报每节最多列 5 行；汇总在单次发送成功后才刷新时刻。
- **已知限制**：`Send` 的"发送测试"不计健康；`generic` 仅信 HTTP 2xx，不校验接收方业务回执；健康计数非严格一致。

## 8. 源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/notify/notify.go` | `Notifier`、sweep/decide、消息模板与载荷、`Webhook`、`send` 回执校验 |
| `server/internal/notify/settings.go` | `Target`/`Settings`，`settings` 表 `notify`/`notify.since`/`notify.daily` 读写 |
| `server/internal/notify/health.go` | 健康状态、积压谓词、日志看门狗、Prometheus collector、错误脱敏 |
| `server/internal/notify/finding.go` | 运维紧急风险（磁盘/内存持续压力）通知与回执核验 |
| `server/internal/notify/daily.go` | 日报汇总、消息暂存和投递确认 |
| `server/internal/review/review.go` | 待复核、静默自治、高危良性、转人工、诱饵口径 |
| `server/internal/review/retriage.go` | 待重研判/升级证据判定 |
| `server/internal/api/settings.go` | `/api/settings/notify*` 配置与测试 |
| `server/internal/api/notifyhealth.go` | `/api/notify/health` |
| `server/internal/questions/digest.go` | 待答问题对象标签 |
| `server/internal/agentchat/finding_escalation.go` | 运维风险升级时刻写入 |
| `server/internal/liveness/liveness.go` | 主机失联/恢复经 `Webhook.Send` 通知 |
| `server/internal/feishuapproval/notify.go` | 审批通知优先飞书私聊，30 秒未送达回退 Webhook |
| `server/internal/automation/sweep.go` | 运维自动化停用通知 |
| `web/src/components/NotifyBanner.tsx` | 控制台通知健康横幅 |
| `web/src/pages/SettingsPage.tsx` | 通知设置与发送测试表单 |
