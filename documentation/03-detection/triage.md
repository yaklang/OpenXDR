# AI 事件研判

AI 事件研判（`server/internal/triage`）对关联引擎产出的 incident 做两阶段 LLM 定性：先由带只读调查工具的研判员给出 Fast Verdict 落库，再对高危/恶意事件在后台做异步深度增强；结论写回 `incidents.ai_verdict`，状态推进到 `triaged`，并追加 `verdict_revisions` 修订链。结论驱动自主响应（`server/internal/containment/verdict.go`），人工结案口径与独立结案复核在 `review` / `closurereview`。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[检测与降噪主链路](pipeline.md)、[关联引擎](correlation.md)、[复核口径与自动结案](closure.md)、[AI 运行时](../04-ai/runtime.md)、[自主响应](../05-response/autonomous-response.md)、[检测证据与验证边界](evidence.md)、[数据模型](../01-overview/data-model.md)、[工具与发版](../07-platform/tooling.md)。

## 1. 总览与组件

`triage.Engine` 是整个子系统的装配体（`server/internal/triage/engine.go:95-140`）。`main.go` 的 `startTriage` 构造它（`server/main.go:953-970`），`triageEngine.Run` 以 `cluster.RunLeader` 单活任务启动（`server/main.go:340`）。

| 组件 | 文件 / 入口 | 职责 |
|---|---|---|
| 调度循环 `Run` / `batch` / `queue` | `server/internal/triage/engine.go:154`、`192`、`237` | 周期轮询、选批、失败退避、能力升级补查、自治跟进 |
| 单事件研判 `triageOne` | `server/internal/triage/engine.go:393` | 取上下文、调查、对抗复核、事务落库、修订与回调 |
| Solaris 研判会话 | `server/internal/triage/solaris.go:565`、`788` | 画像、会话复用、子专家委派、输出校验、模型容灾 |
| 上下文构建 | `server/internal/triage/engine.go:829`（`buildContextParts`） | 图谱、汇总、抽样明细、权威事实、记忆、变更、历史案例、运维待办 |
| 只读调查工具 | `server/internal/triage/tools.go:24`、`68` | 8 个受控工具、超时、错误语义、证据台账注入 |
| 服务端证据台账 | `server/internal/triage/ledger.go:40`、`server/internal/triage/evidence.go:118` | `query-N` 编号、字段值引用校验、观测项生成 |
| 出厂证据门控 | `server/internal/triage/settle_gate.go:58` | Solaris `CompletionGate` 零污染自检，Fail-Closed 降级 |
| 对抗复核 | `server/internal/triage/adversarial.go:294` | 高影响结论在干净上下文的独立反证复核 |
| 异步深度增强 | `server/internal/triage/enrichment.go:175`、`223` | Fast Verdict 后 ForkSession 跨主机/持久化/反证狩猎 |
| 结论建议目录 | `server/internal/triage/actions.go:16` | `action_codes` 白名单与文案生成 |
| 修订链与追问 | `server/internal/triage/revisions.go:38`、`server/internal/triage/followup.go:205` | `verdict_revisions`、Probe/Followup/ForkSeed |
| 执行记录 | `server/internal/triage/runs.go:193`、`server/internal/triage/running.go:27` | `triage_runs`、心跳、租约接管、错误码 |
| 兼容 LLM 客户端 | `server/internal/triage/llm.go:32`、`server/internal/triage/fallback.go:65` | OpenAI 兼容客户端（含自定义请求头）、模型/端点容灾（旧路径与测试） |
| 评测与回归 | `server/internal/triage/evaluation.go`、`triageeval/`、`cmd/triagecheck` | 离线快照评测、评分校准、JSONL 报告 |

装配要点：`llmFor` 按用途（`triage` / `annotate` / `containment` / `explain`）创建指向同一控制台配置的 `triage.LLM`（`server/main.go:218-219`、`924-936`）；`triageEngine.EndpointEvidence = chat.CollectEndpointEvidence`（`server/main.go:282`），`chat.Triage = triageEngine`（`server/main.go:283`）；`triageEngine.GroupPolicy = skillMgr.GroupPolicy`（`server/main.go:243`）；启动期 `triage.EnsureSolarisSurface(rt)` 注册画像与工具（`server/main.go:819`）。`OnVerdict` 字段存在（`server/internal/triage/engine.go:137`），当前 `main.go` 未赋值，自主响应由 `containment` 循环消费 `ai_verdict`（`server/internal/containment/verdict.go:76-107`）。

## 2. 两阶段研判总览

```
incident(open/新证据)
  │  triage.Run 每 AI_INTERVAL_SECONDS(默认30s) 一轮，每批 5 个
  ▼
┌────────────── Tier 1：快研判（同步，结果先落库先通知）──────────────┐
│ buildContext → Solaris xdr-triage-investigator/composite 会话       │
│   工具循环（只读，最多 8 工具 / 画像限额）→ CompletionGate 证据自检 │
│   → 高影响结论独立对抗复核 → 事务写 ai_verdict + triaged + 修订     │
└──────────────────────────────────────────────────────────────────────┘
  │ 非阻塞触发（TRIAGE_ASYNC_ENRICHMENT=true）
  ▼
┌────────────── Tier 2：异步深度增强（后台，并发上限 2）──────────────┐
│ ForkSession 零拷贝继承初判会话 → xdr-triage-enrichment 对话          │
│   跨主机同源扩散 / 二阶段持久化 / 反证 → 改判再过门控与对抗复核      │
│   → 同轮次才合入 ai_verdict（追加【深度增强核查】+ enrichment 元数据）│
└──────────────────────────────────────────────────────────────────────┘
```

- 两阶段开关默认全开：`TRIAGE_COMPLETION_GATE`、`TRIAGE_ASYNC_ENRICHMENT`、`TRIAGE_ADVERSARIAL_CHECK` 均按 `getenv(..., "true") == "true"` 读取（`server/main.go:962-964`）。
- `Enabled` 以 Solaris 运行时 `Runtime.Configured(ctx, false)` 或兼容 `LLM.Enabled()` 为准；模型可在控制台随时配置/撤掉，未配置的轮次直接跳过（`server/internal/triage/engine.go:143-151`、`149`）。
- 未启用 Solaris 时回退到旧 `toolLoop`（最多 6 轮，一次格式修正），该路径不跑门控与对抗复核（`server/internal/triage/engine.go:468-482`、`651-712`）。

## 3. 队列、冷却与优先级

### 3.1 重研判三时刻

incident 状态机：`open`（尚无可用结论：新事件、分析师重开）→ `triaged`；`closed` / `authorized` / `false_positive` 为终态（`server/ent/schema/incident.go:16-17`）。研判后再并入证据不改状态，只记 `evidence_at`（普通新证据）与 `urgent_at`（升级类：级别高于已有最高级别或首次出现的高危例外规则）（`server/ent/schema/incident.go:47-50`）。口径统一在 `review/retriage.go`：`Retriage` = `triaged` 且 `evidence_at > triaged_at`（`server/internal/review/retriage.go:28-30`）；`Urgent` = `triaged` 且 `urgent_at > triaged_at`（`server/internal/review/retriage.go:33-35`）；`triaged_at` 为空按「从未研判」比较，有新证据即待重研判（`server/internal/review/retriage.go:19-25`）。

`triaged_at` 记的是本次**开始取上下文的时刻**，再往前让 1 秒（`clockSkew`，`server/internal/triage/engine.go:195`、`446`）防节点间时钟差，研判期间并入的证据仍晚于它，不会被本轮吞掉。

### 3.2 每轮 5 个名额（`queue`）

常量：`batchSize=5`、`retriageSlots=1`、`agingStep=10min`、`maxQueuePriority=55`（`server/internal/triage/engine.go:180-186`）；`ready` = `triage_retry_at IS NULL OR <= now`（`server/internal/triage/engine.go:269`）。下表都不含只有第三方连接器或 AV 集成告警的事件，它们另走 `externalTurn`（见表后）。

| 队列 | 查询条件 | 排序 | 限额 |
|---|---|---|---|
| 新事件 `fresh` | `status=open` 且 ready | `LEAST(max(severity*10 + asset.criticality) + floor(等待秒/600), 55) DESC, created_at ASC` | 5 |
| 升级重研判 `urgent` | `review.Urgent()` 且 ready | `COALESCE(triaged_at, created_at)` 升序（等最久的先） | 5 |
| 普通重研判 `due` | `review.Retriage()` 且非 Urgent、ready、`triaged_at IS NULL OR <= now-Cooldown` | 同上 | 5 |
| 能力升级 | `capabilityDue(now, Cooldown)` | 同上 | 1（仅空余名额） |
| 自治跟进 | `incidentwork.Due(now)` 且非 `capabilityPending()` | `work_next_check_at ASC` | 1（仅空余名额） |

拼批逻辑（`server/internal/triage/engine.go:295-325`）：`again = urgent + due`，截到 `max(retriageSlots, batchSize-len(fresh))`；`queued = fresh[:min(len(fresh), batchSize-len(again))] + again`。即新事件占多数，重研判每轮至少 1 个名额，新事件不足 4 个时重研判补满；仍不满 5 个才追加能力升级（每批最多 1 条）与自治跟进（去重）。优先级 SQL 的 `agingStep` 为 600 秒，低危积压每等 10 分钟加 1 分、封顶 55（严重告警 50 + 核心资产 5），可追平新到高危。

- **只含连接器告警的事件**：每轮在上面 5 个名额之外至多再取 1 个，不占第一方名额；最近一小时这类事件的研判次数（含失败的尝试）达到 `CONNECTOR_TRIAGE_PER_HOUR`（默认 30，0 为不自动研判）就不再取。没取到的留在原状态等下一小时，不记失败（`server/internal/triage/engine.go:328-357`）。并入了第一方告警的事件按第一方排队。
- **冷却**：普通新证据距上次研判满 `AI_RETRIAGE_COOLDOWN_MINUTES`（默认 30，`server/main.go:967`）才重研判，期间告警只累积；升级类不等冷却。
- **防饿死**：新事件每轮多数名额，重研判每轮保底 1 个并按上次研判先后轮转；升级类受关联引擎上限约束（级别最多升 4 次 + 不同高危规则各一次，见关联引擎）。
- **每批 5 个、依次处理**：轮询周期不是完成时间，单个事件可能经过多轮模型调用与调查（`server/internal/triage/engine.go:202-232`）。

### 3.3 能力升级补查（`capability.go`）

`evidenceCapabilityVersion = 5`，触发标签 `capability_upgrade_v5`（`server/internal/triage/capability.go:23-24`）。`needsCapabilityUpgrade`：状态 `triaged`、非待重研判/升级、`ai_verdict.evidence_capability_version != 5`，且 `action_codes` 含 `collect_original_records` 或 `verify_source`（`server/internal/triage/capability.go:27-49`）。冷却到期后用空余名额补查，每批最多 1 条（`server/internal/triage/engine.go:301-307`）；同版本最多 3 次尝试（`capabilityMaxAttempts`），只统计 `trigger=capability_upgrade_v5` 且 `error_code` 不为 `inference_timeout` / `inference_unreachable` 的 run（`server/internal/triage/capability.go:30`、`69-83`）。耗尽后 `pauseExhaustedCapabilityWork` 把 AI 自治跟进转 `monitoring`，等新证据或能力变化（`server/internal/triage/capability.go:93-148`）。成功结论由 `withEvidenceCapability` 写入版本号（`server/internal/triage/capability.go:150-161`、`server/internal/triage/engine.go:483`）。

### 3.4 失败退避与推理慢

| 情形 | 记录 | 下一次排队 | 是否计失败 |
|---|---|---|---|
| 普通失败（模型报错、格式/引用无效、对抗复核调用失败、scope 变化） | `triage_failures+1` | `triage_retry_at = now + min(1m<<min(failures,10), 1h)`（`backoffBase=1m`、`backoffMax=1h`） | 是 |
| 推理超时（连上但客户端超时） | run `interrupted`，`error_code=inference_timeout` | `now + 1m`（`retryLater`），上下文不缩小 | 否（`server/internal/triage/engine.go:217-225`、`363-373`、`server/internal/triage/runs.go:268-274`） |
| 主备耗尽且余额不足、配额耗尽或鉴权失败 | run `failed`，`error_code=inference_unreachable`，保留待判状态及原结论，不消耗能力升级或缺证跟进次数 | 1 分钟后可重试，不缩减上下文。见 [断服告警](notify.md#44-ai-断服恢复与用量突增) | 否 |
| 连接推理服务失败 | run `failed`，`error_code=inference_unreachable` | 按普通失败退避 | 是 |
| 失败重试时上下文缩容 | `detailLimit=50`、`graphNodeLimit=60`，按 `min(failures,10)` 右移减半，最少 5 条 / 10 节点（`server/internal/triage/engine.go:788-793`、`826-828`） | — | — |

失败只退避它自己，同批后面照常（`server/internal/triage/engine.go:226-230`）。成功清零 `triage_failures` 并清 `triage_retry_at`（`server/internal/triage/engine.go:498`）。平台模型断服时，事件通知当轮就不再等结论。其他研判错误仍按连续失败 3 次处理（`server/internal/notify/notify.go:192-197`、`server/internal/notify/notify.go:203-204`）。

### 3.5 执行心跳与租约

`keepRunning` 每 15 秒刷新 `triage_heartbeat_at`，只更新 `triage_started_at = started` 的那次执行；`RunningTTL = 1m`（`server/internal/triage/running.go:13`、`27-61`）。领取新执行在 `beginRun` 事务内按 `triage_count`、状态 `open/triaged`、心跳为空或超过 1 分钟抢占，并先把该事件仍 `running` 的旧 run 标为 `interrupted` + `error_code=lease_replaced`（`server/internal/triage/runs.go:193-239`）。列表/详情 API 的 `triageStartedAt` 仅在心跳有效时返回（`server/internal/triage/running.go:16-24`、`server/internal/api/api.go:608`）。

## 4. 快研判执行流程

### 4.1 步骤

1. `beginRun` 创建 `triage_runs` 行（`status=running`，记录 `trigger`、`ready_at`、`model`），同事务登记执行身份（`server/internal/triage/runs.go:193-239`）。`trigger` 由 `runTrigger` 推导：`initial` / `reopened` / `urgent` / `capability_upgrade_v5` / `autonomy_followup` / `evidence`（`server/internal/triage/runs.go:162-190`）。
2. 记录事件资产与归组快照 `investigationMembership`（`server/internal/triage/scope.go:112-127`），取 `snapshot = started - 1s`。
3. `buildContextWithAlerts` 构建上下文与抽样告警（`server/internal/triage/engine.go:456`）。
4. 选执行路径：`Runtime.Configured` 时走 `investigateWithSolaris`，否则 `investigate`（旧 `toolLoop`）（`server/internal/triage/engine.go:395`、`465-479`）。
5. `verdict = e.withExternal(withEvidenceCapability(withModel(parseVerdict(...), actualModel)))`（`server/internal/triage/engine.go:483`）。
6. 事务落库：`lockInvestigationScope` 锁事件（`FOR UPDATE`）、既有告警与资产（`FOR SHARE`）并复核归组（`server/internal/triage/scope.go:178-203`）；条件更新 `ai_verdict`、`triaged_at=snapshot`、`triage_count+1`、`triage_failures=0`、清 `triage_retry_at`，`WHERE triage_started_at=started AND triage_count=count AND status IN (open,triaged)`（`server/internal/triage/engine.go:495-512`）；`open→triaged`（不覆盖研判期间已被人工结案的终态，`server/internal/triage/engine.go:513-517`）；`incidentwork.Refresh`、清过期结案建议、写 `incidentstate.Record(Triaged, origin system)`（`server/internal/triage/engine.go:522-532`）；`RecordVerdictRevision`（`triage` 或 `retriage`）；run 置 `succeeded`；提交（`server/internal/triage/engine.go:537-552`）。
7. 提交后：归档 `ai_session_bindings`（stage=`triage`，状态 `archived`）、发布 SSE `incident.updated`、调用 `OnVerdict`、非阻塞触发 `MaybeLaunchEnrichment`（`server/internal/triage/engine.go:553-576`）。
8. 结论等级比上次通知时高时清 `notified_at`，让通知重新决定推送，等级见 [重新推送](notify.md#23-启用边界与重新推送)（`server/internal/triage/engine.go:499-506`）。

若推理期间另一轮已提交，更新 `WHERE` 不命中按 `context.Canceled` 收尾，不写旧结论（`server/internal/triage/engine.go:494-511`）。

### 4.2 上下文构建（`buildContextParts`）

各段按阅读顺序拼给主研判：`head + graph + tally + retriage + details + ipInfo + cases + memories + facts + changes + assetWork + attempt`（`server/internal/triage/engine.go:818-820`）；给对抗复核的 `review()` 按权威度重排：`head + login + facts + changes + assetWork + attempt + cases + memories + retriage + tally + graph + ipInfo + details`（`server/internal/triage/engine.go:824-826`），便于尾部截断时先丢告警明细。`login` 与复核用的 `facts` 只在 `adversarialMaterial` 里生成，见 6.2。

| 段 | 来源与边界 | 源码 |
|---|---|---|
| 头 / 图谱 | 标题、创建时间；`compactGraph` 小图原样，超限优先保留 `lateral` 端点与 `asset` 节点，再保留非 alert 节点，最后 alert 叶子；标记 `truncated` / `dropped_nodes` / `dropped_edges` | `server/internal/triage/engine.go:853-858`、`1494-1580` |
| 告警汇总 | 按 `rule_id` 统计条数与累计命中（去重前），模型能看到同类重复次数 | `server/internal/triage/engine.go:1159-1183` |
| 重研判 | 此前次数、上次结论与摘要（300 字）、上次后新增（按 UUIDv7 主键 `>= triaged_at-1m` 过滤，规则汇总 + `max(limit/5,3)` 条明细）；能力升级时附调查指引 | `server/internal/triage/engine.go:1105-1155` |
| 告警明细 | 抽样 `sampleAlerts`，先取覆盖代表（每条规则、每台主机、每个容器各取级别最高中最新一条，容器取 `raw.container.uid`，无则 `name`），余下名额一半补级别最高、一半补最新；每条 raw 截 500 字符，标容器、可信自动化与健康检查来源、`detail` 依据 | `server/internal/triage/engine.go:930-1068`、`980-1019` |
| 公网地址背景 | `ipinfo` 缓存：离线库、PTR、VirusTotal（分开写，最多 20 条）；连接器告警报的代理转发前来源也在内，只有离线库归属 | `server/internal/triage/engine.go:1187-1315` |
| 未纳管地址是哪台设备 | 告警两端没纳管的地址按主机邻居表对出的虚拟机、纳管主机或网卡厂商，只在那条告警所在的组里查，几个组说法不同时不写，最多 20 行；名称加引号，注明只作线索、不代表已授权。判断见 [未纳管地址是哪台设备](../06-assets/asset-map.md#34-未纳管地址是哪台设备) | `server/internal/triage/engine.go:1215` |
| 历史案例 | 同规则或同主机、近 90 天、最多 8 条，要求有 `resolved_by`/`resolved_at`/非空 `resolution`，排除 `resolved_by=system` 与 `resolution_source` 非空；整个案例所有告警都须在当前资产范围；备注截 200 字 | `server/internal/triage/engine.go:1491-1579` |
| 长期记忆 | 告警资产所在组的 `memories.Of`，人工在前；`source=ai` 标明未经人工核实 | `server/internal/triage/engine.go:1340-1381` |
| 权威事实 / 运维意图 | `facts.Lookup`（最多 200 条，先匹配后限量，与登录身份、本主机对得上的排在全局决定前面），登录只认 `source=agent` 事件的 `login_session`（`AgentLogin` 校验地址与指纹，结案审计共用），其他来源事件体自称的登录对不上任何钥匙、通道与意图；`cite=true` 时累加事实引用计数 | `server/internal/triage/engine.go:1383-1456` |
| 外部变更记录 | 事件时间窗（前 6 小时至后 2 小时）关联的仓库提交，标注「仅作佐证，不是权威事实」 | `server/internal/triage/engine.go:1460-1487` |
| 涉事主机运维待办 | 近 14 天、最多 5 台资产、8 条 finding、100 个监听端口；含管理员执行决定（有效/撤销/窗口已过） | `server/internal/triage/assetwork.go:21-26`、`39-116` |
| 认证未得手 | 有认证失败类规则时渲染 `attemptoutcome.Verify(...).RenderTriageEvidence()` | `server/internal/triage/engine.go:897-925` |

抽样与挂事件都按 `(id, ts)` 探分区表主键，避免跨全部分区扫描（`server/internal/triage/engine.go:968-1025`）。

### 4.3 Solaris 会话、画像与委派

- 三个画像：`xdr-triage-investigator`（8 个工具，含 `collect_endpoint_evidence` 与 `ask_controller`；`MaxConcurrentTools=4`，后两者串行；限额 10 步 / 9 次模型调用 / 24 次工具调用；最大输出 8000；`MaxSettleBounces=1`）、`xdr-triage-composite`（限额 12 / 11 / 32；可委派 `xdr-triage-specialist`，`MaxDepth=1`、`MaxOpenChildren=3`、`AllowCommunication/AllowConfigure= false`）、`xdr-triage-specialist`（只读 6 个工具，限额 6 / 5 / 12，输出 4000，输出契约 `specialistFindingSchema`）（`server/internal/triage/solaris.go:25-33`、`267-334`）。
- 事件里有可回查流量的连接器告警时，主研判改用 `xdr-triage-investigator-traffic` / `xdr-triage-composite-traffic`：在原画像上只多一个串行工具 `query_traffic`、一段说明，步数、模型调用与工具调用上限各加 6（`server/internal/triage/traffic.go:206`）。其他事件的画像、工具与提示词不变，见 [5.2](#52-流量回查query_traffic)。
- **复合事件**判定：`incidents.graph` 有 `lateral` 边、或告警规则为 `xdr:internal-lateral-spray`、或告警涉及 ≥2 台资产 / ≥2 个容器（`server/internal/triage/composite.go:32-74`）；复合事件启用子专家并行排查，`conversation_spawn` 只允许 `xdr-triage-specialist` 且强制继承元数据与同一模型（`server/internal/triage/solaris.go:895-904`）。子专家完成结果经事件流采集并补录，共享同一 `evidenceLedger`（`server/internal/triage/solaris.go:1060-1152`）。
- 会话 ID：`triage-<incident>-<sha256(evidenceKey)[:6] hex>`（`server/internal/triage/composite.go:17-27`）；`evidenceKey` 取 `created_at` / `evidence_at` / `urgent_at` 最新时刻的纳秒（`server/internal/triage/endpoint_evidence.go:87-99`）。新证据换新会话，消除旧结论锚定；同一证据版本的 `autonomy_followup` 可原地复用（要求 `trigger=autonomy_followup`、`triage_failures=0`、已有 `ai_verdict`，并核对画像与资产组归属一致）（`server/internal/triage/solaris.go:589`、`887-938`）。
- 单组 L1' 策略仅在事件严格属于单一资产组时注入（跨组、未分组、含未归属告警均不注入；没有资产的连接器告警按自带的 `group_id` 算，`server/internal/triage/session_binding.go:30-48`、`server/internal/triage/solaris.go:692-712`）。按告警证据确定性钉选最多 2 个 L2 Skill（`domains/container-escape`、`domains/web-rce`、`domains/windows-ad`、`domains/linux-intrusion`）（`server/internal/triage/solaris.go:716-818`）。
- 单次候选模型超时 `max(目录请求超时, 180s)`（`server/internal/triage/solaris.go:546-557`）。候选模型按运行时顺序逐个尝试，失败或超时记冷却并切换下一个；全部超时返回 `LLMTransportError{Timeout}`，上游超时/断流也按推理慢处理（`server/internal/triage/solaris.go:596-690`）。模型路由、冷却与备用端点细节见 [AI 运行时](../04-ai/runtime.md)。
- 会话持久化绑定写入 `ai_session_bindings`（stage `triage`，状态 `active`/`archived`/`pruned`，过期按 `SOLARIS_SESSION_TTL_DAYS` 默认 14 天），供 Copilot Probe/Followup/Fork 与无锁 Trace 复用（`server/internal/triage/session_binding.go:51-108`、`server/main.go:961`）。

### 4.4 结论结构与校验

Solaris 输出契约 `triageVerdictSchema`：必填 `verdict`（`malicious|suspicious|benign`）、`confidence`（0–100）、`summary`（非空，两段：≤65 字一句话结论 + 取证依据与覆盖限制）、`kill_chain`（字符串数组）、`action_codes`（非空、目录内代码）；可选 `evidence_claims`（`{evidence_id, field, value}`）（`server/internal/triage/solaris.go:60-107`）。`additionalProperties: false`，当前**不含 `response_tier`**；旧结论可能带有该字段，降级/改判时主动删除（`server/internal/triage/adversarial.go:132`、`server/internal/triage/enrichment.go:720`），下游通知/复核/结案仍兼容读取（`server/internal/notify/notify.go:237-242`、`server/internal/review/review.go:44-49`）。

- **服务端校验** `evidenceLedger.BindVerdict`（`server/internal/triage/ledger.go:264-373`）：校验 verdict/confidence/summary/kill_chain，禁止 `error` 字段；`summary` 含「需确认来源」时禁止 `benign`（`server/internal/triage/ledger.go:295-298`）；有工具证据时必须提交非空 `evidence_claims`；逐项 `reflect.DeepEqual` 比对台账字段值；模型自填的 `query_evidence` / `evidence_observations` / `controller_questions` / `specialist_findings` 一律由服务端覆写。
- **建议代码**：`action_codes` 只能取 `actionDefinitions` 的 10 个代码（`verify_source`、`collect_original_records`、`trace_process`、`inspect_history`、`inspect_baseline`、`monitor`、`preserve_evidence`、`review_closure`、`review_response`、`hunt_related`）；不接受模型自写 `actions`；带 `Verdicts` 限定的代码必须与结论匹配；服务端按目录生成 `actions` 文案（`server/internal/triage/actions.go:16-64`）。`verify_source` 仅限 suspicious/malicious，`review_closure` 仅限 benign，`review_response` / `hunt_related` 仅限 malicious。
- **旧 LLM 路径**：`validateVerdict` 要求 `finish_reason` 为空或 `stop`、无 tool_calls、可取首个 `{` 到末个 `}` 的合法 JSON（`server/internal/triage/engine.go:717-745`）；解析失败存档 `{"error":"unparseable","raw":...}`（`server/internal/triage/engine.go:769-785`）。格式/引用无效时撤掉工具只修正一次（`server/internal/triage/engine.go:692-715`）。
- **结论元数据**：`model`（本次实际模型，`server/internal/triage/engine.go:756-767`）、`evidence_capability_version=5`、`query_evidence`、`evidence_observations`、`controller_questions`、`specialist_findings`、`external_evidence`（见下）；降级时带 `gate_downgraded` 或 `adversarial_downgraded` 标记，以及 `downgraded_from`、`downgrade_reason`（`server/internal/triage/adversarial.go:119-145`）。
- **`external_evidence`**：得出结论时模型看过第三方连接器或 AV 扫描集成提交的内容（`source=connector` 或 `source=av`），平台就写 `true`；没看过不写。只由平台写，模型输出里的同名字段（不分大小写）一律丢弃（`server/internal/triage/external.go:16-18`、`server/internal/triage/external.go:21-23`、`server/internal/triage/external.go:56-71`）。[自主响应](../05-response/autonomous-response.md)见到它只提出处置，不自动执行。
  - 记录点：事件原文交给模型的唯一出口 `brief`（`server/internal/triage/external.go:20-24`）；本事件与历史案例里有连接器告警（`server/internal/triage/external.go:46-54`、`server/internal/triage/engine.go:845`、`server/internal/triage/engine.go:1540-1542`）；工具返回的告警（`server/internal/triage/tools.go:342`）。一旦记下，本轮不再清除。
  - 标记随结论传递：重研判与追问会读到上次结论，继承它的标记（`server/internal/triage/engine.go:1115-1116`、`server/internal/triage/followup.go:302`）；深度增强期间看到的在合入时补上，沿用旧增强结果时一并带上（`server/internal/triage/enrichment.go:621-624`、`server/internal/triage/enrichment_reuse.go:204-206`）。
  - 事件含连接器告警时，提示词抬头注明标题与关系图标签可能是第三方自报的文字，未经平台核实（`server/internal/triage/engine.go:853-857`）；历史案例同样注明（`server/internal/triage/engine.go:1547-1549`）。
  - 没有这个字段的旧结论按没有处理；自主响应另查一遍事件里有没有连接器告警，不只看标记。

## 5. 调查工具与证据台账

### 5.1 工具全集（8 个，均为只读/受限）

工具定义在 `investigationTools`（`server/internal/triage/tools.go:24-51`），`ask_controller` 为全局共享工具（`server/internal/triage/solaris.go:263-271`、`server/internal/triage/ask_controller.go:28`）。超时：查库工具 15s，端点取证 30s（`server/internal/triage/tools.go:64`、`server/internal/triage/solaris.go:413-416`）。工具错误以 `{"status":"error","coverage":"unknown","error":...}` 回给模型，不中断研判、不作为阴性证据（`server/internal/triage/tools.go:120-123`、`server/internal/triage/solaris.go:473-478`）。

| 工具 | 参数与边界 | 返回上限 / 截断 | 源码 |
|---|---|---|---|
| `query_events` | `keyword` 必填；`hours` 默认 24（≤0 或 >168 回落 24）；`mode=indexed`（默认，字段值，不含纯 UUID/≥32 位十六进制）或 `raw`（完整原文）；限定本事件资产组；只查热表 | `eventsearch.Search(...,16)`，最多 15 条，每条正文 300 字节；`truncated = len>15 || !complete` | `server/internal/triage/tools.go:174-226` |
| `query_event_raw` | `event_id` 合法 UUID；本事件资产组内最近 168 小时热表 | 单条原文 4096 字节（含省略号），超限 `raw_truncated`；不返回 DNS 摘要 | `server/internal/triage/eventraw.go:15-60` |
| `query_event_context` | 仅 `event_id` + `keyword`（1–256 字节），参数 ≤2048；锚点须在本事件组、最近 168 小时且锚点主机有本事件告警；同主机锚点前后 15 分钟（钳到热表边界），raw 匹配 | 最多 15 条，每条 300 字节 | `server/internal/triage/eventcontext.go:20-90` |
| `process_lineage` | `process_guid` 合法 UUID；本事件组 | 祖先最多 10 层、子进程最多 10 条；每级原文去掉 `process.parent_process` 后 ≤4096 字节完整给出，超限才摘录并标 `raw_truncated`；`ancestors_truncated` / `children_truncated` / `missing_ancestor` | `server/internal/triage/tools.go:228-297`、`144-161` |
| `host_alerts` | `asset_id` 合法 UUID 且在调查范围；`days` 默认 7（≤0 或 >90 回落 7） | 最多 20 条（`ts/rule/severity/count`），附最近一次 agent 采集状态快照 | `server/internal/triage/tools.go:299-356`、`server/internal/triage/collection_evidence.go:10-39` |
| `process_baseline` | `asset_id` + 完整可执行路径（绝对路径/盘符/UNC，≤4096）；按资产与 `ueba.BaselinePaths` 查最早基线 | `baseline_status=recorded/unknown`，`baseline_first_recorded_at` 不是安装或实际首次执行时间 | `server/internal/triage/baseline_evidence.go:16-58` |
| `collect_endpoint_evidence` | `asset_id`、`template`（4 个固定枚举）、可选 `event_id`（`linux_process_snapshot` 不允许）；须受管 Linux、有资产组、在本事件里有第一方告警（连接器告警不算） | 合并 stdout/stderr ≤4096 字节，标 `truncated`、`command_id`、`exit_code`、`observed_at`、`from/to` | `server/internal/triage/endpoint_evidence.go:157-292`、`672-687` |
| `ask_controller` | `type`、`subject{kind,value}`（`key/ip/asset/domain/change`）、`question`、`change_key`（仅 change）；资产/变更值须在调查范围；单事件最多新开 3 个 open 问题（合并已有问题不计） | 已答返回 `facts` / `records` / `context`；未答返回 `question_ref`、`question_status=queued`、`merged`、`asked_count` | `server/internal/triage/ask_controller.go:23-198` |

**DNS 摘要字段**：`eventBrief` 对含 `raw.query` 的事件附 `dns`（`query`、`answers`、`requester`、`src_endpoint`、`dst_endpoint`、`process`、`container` 中 ≤2048 字节的字段），超限字段名记入 `dns_omitted`（`server/internal/triage/tools.go:128-141`、`387-397`）。

**证据台账**：每次工具返回分配 `query-N`，提取 `evidenceFields` 白名单与内容覆盖计数（`raw_truncated_records`、`dns_omitted_records`），事件级记录编号 `query-N/items-K` / `self_and_ancestors-K` / `children-K`，字段取自归一化列（`event_id`、`asset_id`、`ts`、`class`、`source`、`process_guid`、`parent_process_guid`、`raw_truncated`、`dns_omitted`）（`server/internal/triage/evidence.go:25-114`、`server/internal/triage/ledger.go:108-152`）。台账内联进工具结果 `evidence_id` / `evidence_facts` / `evidence_records`；模型提交 `evidence_claims` 时逐项核对字段存在且值一致，缺失字段不能当 `false`；通过后服务端生成 `evidence_observations`（只复述已匹配字段，带适用边界文案）（`server/internal/triage/observations.go:16-59`）。旧路径把台账以 `system` 消息注入（`server/internal/triage/engine.go:670-671`、`server/internal/triage/evidence.go:197-229`）。

**调查范围守卫**：所有工具由服务端绑定 `investigationID`，按事件全部告警资产当前归组派生范围（未分组资产单独处理；无资产归属直接拒绝，不退回全局搜索）（`server/internal/triage/scope.go:23-109`）。唯一例外是 `query_event_raw`：没认出资产的连接器告警，放行它自己关联的那几条事件；主机类与跨主机查询仍然拒绝（`server/internal/triage/scope.go:67-91`、`server/internal/triage/eventraw.go:29`）。每轮记录归组快照，模型调用前、工具内、落库事务前复核；工具实际返回或历史案例涉及的资产记录引用时归组，转组或删除即中止本轮（`server/internal/triage/scope.go:158-203`、`213-289`）。仍不覆盖两次检查间转组后又转回、历史案例读出后新增/改挂告警，以及提交后的历史结论撤销（`server/internal/triage/scope.go` 注释）。

**端点取证细节**（`collect_endpoint_evidence`）：命令模板固定（`ps -eo ...`、`journalctl ... -u ssh -u sshd`、包管理 unit + `tail -n 30 /var/log/dpkg.log /var/log/apt/history.log`、Docker `docker logs` / LXC `pct exec ... journalctl -u caddy -u nginx -u apache2 -u httpd`），`journalctl` 用 UTC 时间窗与 `@utc-v2` 修订标识（`server/internal/triage/endpoint_evidence.go:22-30`、`294-382`）。无锚点时用事件第一方告警的时间窗（前后 15 分钟，跨度钳到 2 小时）；容器身份只从关联 agent 原始事件的 `container.runtime/uid` 严格解析（Docker 12/64 位小写十六进制、LXC 数字 VMID），多容器/宿主机混有/缺原始事件一律拒绝（`server/internal/triage/endpoint_evidence.go:420-669`）。`agentchat.CollectEndpointEvidence` 用确定性 `CommandID`（含 evidenceKey、资产、模板修订与可选锚点）幂等查旧指令，pending/sent 等回执 17 秒；旧版 pending/sent/unknown 指令阻止新发；经 `Gate.Issue` 走 `commandgate` 只读校验、组权限、名单/AI 审计员与审计，总预算 25 秒、执行 15 秒（`server/internal/agentchat/endpoint_evidence.go:20-26`、`33-188`）。取回日志只是调查时刻快照，不证明事发时状态或操作获授权。

### 5.2 流量回查（`query_traffic`）

只在主研判里、且事件有可回查的外部流量告警时提供，是上面 8 个工具之外的第九个。地址、时间窗、组内流量源、并发、熔断与人工「查看流量」共用一套实现，见[从事件回查流量](../07-platform/integrations.md#12-从事件回查流量)。

- **什么时候给**：`TRAFFIC_LOOKUP_ENABLED` 打开、走 Solaris 路径，且事件里至少有一条连接器告警能定出地址与时间窗、组内有启用的流量源（`offerTraffic`，`server/internal/triage/traffic.go:147`）。可回查的告警连同地址与时间窗列进上下文，最多 20 条；告警带合格的 Community ID 时一并列出，提示模型先按它查记录。不收窄只返回窗口里最近 50 条，网关这类繁忙主机上基本是无关流量。首次研判与新证据、重开、加急、能力升级引起的重研判都给；`autonomy_followup`、Copilot 追问、深度增强、子专家和旧 LLM 路径都不给，只能看台账里已有的流量证据。
- **参数**：`alert_id`、`view`（`sessions` / `records`）必填，`peer`、`protocol`、`community_id` 可选。没有地址和时间参数，多传任何字段都会被拒绝。
- **次数**：每个模型的研判会话 6 次，查询前先扣，查失败也算（`takeTraffic`，`server/internal/triage/traffic.go:132`）。用完、或没有给工具的会话硬调时，只得到明确的拒绝，不查询、不进台账，研判照常继续。
  - 最初的设计是换模型重试不另给次数。但每个模型用新会话、新台账，看不到上一个模型查过的内容：主模型查满后失败，备用模型既没有证据也没有次数。因此改为次数跟着台账走。研判失败后由队列重跑，算新的一次，同样重新计。
  - 续用初判会话时先收起工具（`server/internal/triage/solaris.go:956`）：不能再查，但仍看得到初判时查过的内容，包括没进台账的明细。那些内容已经脱敏，留着对跟进有用；明细不进台账是为了控制体积，不是保密。
- **给模型看什么**：按协议取白名单字段（`trafficFields`，`server/internal/triage/traffic.go:98`），没列的协议只给条数；SQL、请求参数、正文、Cookie 和流量源自带的摘要都不给。路径去掉参数、片段与分号参数，主机名去掉用户信息，全部过脱敏。流量源名称同样过脱敏。单次回执约 8 KiB 封顶，只丢整条，条数记在 `not_shown`。`returned` 是数据源返回的总条数，没列协议的条数在 `unlisted_protocols`，观测项与结论卡都会写明。
- **进台账什么**：每次查询留一条状态（`result`、原因、流量源、地址、时间窗、筛选条件、返回条数、是否截断），每条记录留两端地址端口、协议、时间、字节与包数，以及定性要用的短字段：dns 名字 / 类型 / 结果，http 方法 / 主机 / 状态，tls SNI / 版本，ssh 主机指纹，smb 操作，kerberos 错误。单字段不超过 253 字节，整份台账约 16 KiB 封顶；超出的整条丢弃，条数记在 `ledger_dropped`（`recordTraffic`，`server/internal/triage/traffic.go:455`）。
  - 最初的设计是台账只存有限统计。只有统计时，「解析了哪个域名、访问了哪台主机」这类结论无从引用，对抗复核也核对不了，因此加了这组短字段。域名和主机名同样由对方控制，子域名里可能藏着口令或外传数据，所以限长、脱敏并标明外部自报。
  - 路径、User-Agent、DNS 应答、JA3 / JA4、ssh 版本、文件名与用户名只给当次研判看，不进台账、不能引用。结论若依赖路径，要引用告警自己的证据。
- **没查到不等于没有**：`result` 分四种，`found` 有返回；`empty` 只说明该数据源这段时间没有返回；`incomplete` 是没查完就返回空；`error` 是没查成。流量源入库也有延迟：会话要等断开，没等到应答的请求可能要等探针超时（约一分钟），攻击刚发生就研判时可能还查不到。服务端生成的观测项会带上这句限定和「第三方流量源自报，未经平台核实」（`server/internal/triage/traffic.go:534`），对抗复核材料同样标注。
- **`external_evidence`**：查到内容即标记。续用旧会话或深度增强恢复的台账里有流量证据时继续标记，不因为这一轮没调工具而丢掉（`server/internal/triage/solaris.go:944`、`server/internal/triage/enrichment.go:368`）。
- **耗时**：单次最多等 10 秒，连续失败 5 次后熔断，全部超时时一轮研判最多多花约 50 秒。流量源停机、繁忙或熔断都不影响研判完成。
- **审计**：研判的回查只记在 `triage_runs.tool_details`与会话轨迹里，不写审计日志；人工查询照旧写审计。`tool_details` 除耗时、条数、是否失败外，还记 `alert_id`、`view`、`result` 与原因代码（`server/internal/triage/solaris.go:523`），不记筛选值和返回内容；匿名遥测只取工具名与成败，不带这几项。

## 6. 证据完整度门控与对抗复核

### 6.1 出厂证据门控（`TRIAGE_COMPLETION_GATE`）

Solaris `CompletionGate`（`SettlePreset=evidence_gate`）在结论出厂前用 `TurnSettleContext.Probe` 复用前缀缓存做零污染自检（`server/internal/triage/settle_gate.go:53-58`、`280-323`）：

- **触发**：`verdict=malicious`，或 `verdict=benign` 且（置信度 ≥75 或事件含 severity ≥4 告警），或 `kill_chain` 非空；其余跳过并记 `skipped`（`server/internal/triage/settle_gate.go:79-88`）。子专家对话不走此门控（`server/internal/triage/settle_gate.go:67-70`）。
- **探针**：3 条硬红线——恶意/攻击链依据真实性、良性依据权威性（不得把外部变更记录或 `source=ai` 记忆当唯一依据、不得「需确认来源」仍判 benign）、建议与定性一致（`server/internal/triage/settle_gate.go:125-131`）。输出 schema：`pass`、`severity`（`none|minor|blocking`）、`findings`、`reason`（`server/internal/triage/settle_gate.go:19-44`）。`pass=true` 且 `severity=blocking` 视为解析失败（`server/internal/triage/settle_gate.go:349-351`）。`minor` 按通过（`server/internal/triage/settle_gate.go:145-156`）。
- **回弹与降级**：第 1 次 `blocking` 发 `SettleActionContinue` 定向回弹（`BounceCount=0`，`MaxSettleBounces=1`）；第 2 次仍 `blocking`、探针不可用/报错/非结构化，均 Fail-Closed 降级为 `suspicious`（`server/internal/triage/settle_gate.go:90-113`、`158-197`）。降级由 `downgradeHighImpactVerdict` 执行：`confidence` 封顶 55，清 `actions` 与 `response_tier`，`action_codes` 改 `verify_source`+`monitor` 并重生成文案，摘要追加说明，写 `gate_downgraded=true`，并写 `downgraded_from`（原判）与 `downgrade_reason`（原因）供通知使用；两者只由平台写入，新结论没有降级就不带（`server/internal/triage/adversarial.go:119-145`）。`gate_audit` 记入会话元数据（`server/internal/triage/solaris.go:1190-1204`）。
- **深度增强门控**：仅对 `verdict_changed=true` 的改判执行；未改判放行；第 1 次 blocking 回弹、第 2 次或失败记 `rejected`，由 `enforceEnrichmentGate` 撤销改判保留原结论（`server/internal/triage/settle_gate.go:203-275`、`server/internal/triage/enrichment.go:502-504`、`727-745`）。

### 6.2 高影响结论独立对抗复核（`TRIAGE_ADVERSARIAL_CHECK`）

- **触发**：`AdversarialCheckEnabled && Runtime != nil`，且结论为 `malicious`，或 `benign` 且事件含 severity ≥4 告警（按服务端告警表判定，查库出错按含高危处理，不依赖不可信文本）（`server/internal/triage/adversarial.go:70-101`、`157-159`）。
- **干净上下文**：画像 `xdr-triage-adversarial`，全新会话、零业务工具；只给候选结论（去掉整份台账与观测项）与服务端材料：被引用的台账条目（≤8000 字节，单值 ≤400 字符）+ 按权威度排序的 `contextParts.review()`（总材料 ≤24000 字节，尾部截断）（`server/internal/triage/adversarial.go:147-154`、`161-173`、`278-288`、`307-314`）。超时 60 秒、最多 2 次模型调用；输出 `confirmed` / `risk_flags` / `reason`（`server/internal/triage/adversarial.go:23-48`、`317-333`）。
- **登录归属**：复核材料单列触发告警的登录会话（用户、来源、公钥指纹、方式），只取 `source=agent` 事件的 `login_session`（agent 按 sshd 认证日志与审计会话号打标），并写明平台有没有另外收到同一主机、同一身份的 sshd 登录成功事件：每个身份用一条代表事件核对，查它之前 24 小时，另放宽 1 分钟时钟容差。命令行、日志正文和其他来源事件体里自称的登录一律不算。最多列 8 个身份；明细只是抽样、没有归属的告警、没列出的身份及其告警数都写在本节最前，全部没有归属时也明写。这一节只说明是谁登录的，不证明获授权（`server/internal/triage/review_material.go` 的 `loginPart`）。
- **权威事实**：一节最多 6000 字节，其中一半先留给与本次登录、本主机直接对上的事实（最相关的那条自己超过一半时放宽到容下它），不受候选引用影响；其余篇幅候选结论引用的 `F-` 编号优先，放不下的写明编号且不占篇幅。引用按编号独立核对（不在已取事实里的最多核对 20 个，没核对的写明个数）：因 200 条上限没取到但对得上的照常列入，没有与本事件主机或带公钥指纹的登录对上的单独列出，不存在、已失效或别的组的写明查不到。钥匙、通道与意图只跟带公钥指纹的登录核对，有不带指纹的登录时写明它没有参与核对。这些核对说明放在本节最前。模型只能影响排序，事实内容与是否相关都由服务端给（`reviewFacts`）。复核标准与降级规则不变。
- **结果**：`confirmed=false` 降级 `suspicious`（同上降级函数，标 `adversarial_downgraded`，写 `adversarial_audit` status `downgraded`）；`confirmed=true` 记 `passed`；**调用失败**返回错误，本次结论不落库，按失败退避重试，不当成永久降级（`server/internal/triage/adversarial.go:334-359`、`server/internal/triage/solaris.go:1174-1185`）。复核只用于 Solaris 路径。

## 7. 异步深度增强（`TRIAGE_ASYNC_ENRICHMENT`）

- **触发条件**：`canEnrich`（状态 `open/triaged` 且未 `ManualLock`），结论 `malicious`，或 `suspicious` 且事件为复合事件 / 含 severity ≥4 告警（`server/internal/triage/enrichment.go:138-164`）。Fast Verdict 提交后非阻塞 `go` 触发，并发信号量 `maxConcurrentEnrichments=2`；只含连接器告警的事件单独一路、并发 1，次数随研判名额受限（`server/internal/triage/enrichment.go:168-169`、`server/internal/triage/enrichment.go:205-208`），按 `enrich-<incident>-r<triage_count>` 去重（`server/internal/triage/enrichment.go:26-31`、`175-221`、`753-755`）；总超时 `max(3min, Runtime.RequestTimeout)`（`server/internal/triage/enrichment.go:215`）。
- **ForkSession**：复制初判会话为独立 enrichment 会话，先核对源会话元数据 `group_id` 与当前一致才对 root 对话提取 12 行交接摘要（`RunSafeProbe`，输出预算 4096），再创建 `enrichment` 对话（画像 `xdr-triage-enrichment`，输出上限 6000，硬上限 16 步 / 14 次模型调用 / 48 次工具调用，可委派子专家最多 2 路）（`server/internal/triage/enrichment.go:96-136`、`280-327`）。台账从初判 `ai_verdict` 恢复（`ledger.RestoreFromVerdict`，`server/internal/triage/ledger.go:61-104`）。
- **核查预算**：最多 20 次查询、8 轮带查询的模型调用（`server/internal/triage/enrichment_budget.go:13-14`），只约束主对话，子专家用自己的限额。每次工具回执的 `budget` 带余量（`server/internal/triage/enrichment_budget.go:32`）；用完后工具不再查询，只返回 `not_executed`（不进台账、不给 `evidence_id`）并要求立即提交，也不再接受新委派（`server/internal/triage/enrichment_budget.go:65`）。硬上限只兜底，撞上仍整轮作废（`server/internal/triage/enrichment.go:131-133`）。预算用完的结果由服务端写入 `enrichment.budget`、在摘要注明未查完，往轻里改的改判一律撤销（`server/internal/triage/enrichment_budget.go:77`）。
- **不重复跑**：取上下文前算证据指纹（`server/internal/triage/enrichment_reuse.go:39`）：普通规则看规则、主机、容器与级别；级别 ≥4、高危例外或资产不明的告警还要看事件内容（去掉进程号、临时端口等每次都变的字段）与折叠次数，另含 `urgent_at`（`server/internal/triage/enrichment_reuse.go:96`）。指纹看不出外部流量变没变，所以前后任一版结论用过流量证据就重跑（`server/internal/triage/enrichment_reuse.go:170`）。其余情况下，上次成功的增强指纹相同、定性相同、预算没用完且不超过 24 小时，就把那次的核查元数据与说明带进新结论（标 `reused`，不写修订记录），不再调用模型（`server/internal/triage/enrichment_reuse.go:157`、`server/internal/triage/enrichment_reuse.go:182`）。失败的不算跑过；查询失败、原始事件已清理或告警达到 2000 条时算不出指纹，照常重跑。
- **任务**：跨主机同源扩散狩猎（同组资产近 7 天）、事发窗后二阶段/持久化检查、对抗式反证；输出 schema 含 `verdict_changed`、`revised_verdict`、`revised_confidence`、`blast_radius`、`persistence_findings`、`counter_evidence`、`summary_addendum`、`evidence_ids`（`server/internal/triage/enrichment.go:33-94`）。校验器要求 `summary_addendum` 非空；改判时 `evidence_ids` 非空且都在台账中（`server/internal/triage/enrichment.go:390-430`）。
- **合入规则**：改判需过证据门控（`enforceEnrichmentGate`）与高影响改判的对抗复核（`reviewEnrichmentRevision`：复核不确认或失败则撤销改判、保留原结论，只追加说明）（`server/internal/triage/enrichment.go:512-567`）。提交事务要求 `triage_count == baseRound` 且仍 `canEnrich`（`server/internal/triage/enrichment.go:569-591`）。合并时：摘要追加 `【深度增强核查】`；改判按 `enrichmentDefaultActions` 重算 `action_codes`（benign→`review_closure`，suspicious→`verify_source,monitor`，malicious→`review_response,preserve_evidence`），删旧 `actions`/`response_tier`，suspicious/malicious→benign 记 `downgrade_source=enrichment`；改判时清掉 `downgraded_from`、`downgrade_reason`，未改判保留；`triaged_at` 不变，不重置冷却；改判后等级上升清 `notified_at`（`server/internal/triage/enrichment.go:631-641`、`698-723`）。写 `enrichment` 元数据与 `verdict_revisions`（source `enrichment`，note 说明扩散条数，带 `downgrade_source`），发 `verdict.revised` 遥测（`server/internal/triage/enrichment.go:599-689`）。

## 8. 修订链、人工锁定与 Copilot 追问

### 8.1 VerdictRevision

`verdict_revisions`（`server/ent/schema/verdictrevision.go:20-45`）字段：`incident_id`、`revision_no`（同事件唯一递增）、`source`（`triage`/`retriage`/`enrichment`/`copilot_followup`）、`actor`、`solaris_session_id`、`evidence_key`、`verdict`、`confidence`、`summary`、`verdict_json`、`change_summary`、`downgrade_source`、`created_at`。`RecordVerdictRevision` 查询上一版生成变更摘要（定性、置信度、新增取证条数、补充攻击链步数、备注；无变化按来源给默认文案），首版为「首次 AI 研判结论」（`server/internal/triage/revisions.go:38-113`）。`GET /api/incidents/{id}/revisions`（viewer）按 `revision_no DESC` 最多 50 条（`server/internal/api/ai_revisions.go:23-46`）。

### 8.2 ManualLock 与并发保护

- `IncidentWork.ManualLock` / `ManualOwner` 表示明确人工接管，与系统自动 `escalated` 区分（`server/ent/schema/incident.go:85-100`）。`FollowupIncident` 在 `ManualLock` 且 `allowManualLocked=false` 时返回 `ErrManualLocked`（`server/internal/triage/followup.go:27`、`228-230`、`323-325`）；`canEnrich` 在 `ManualLock` 时跳过增强（`server/internal/triage/enrichment.go:138-141`）；Copilot `dispatch_entity_session` 的 followup 固定 `allowLocked=false`（`server/internal/agentchat/copilot_dispatch.go:384-399`）。人工将事件改回 `open` 时写入 `ManualOwner`（`server/internal/api/api.go:440`）；当前 `server/` 内未找到写 `ManualLock=true` 的代码路径（未验证是否有外部写入）。
- 并发与旧上下文：落库用 `lockInvestigationScope`（事件 `FOR UPDATE`、告警/资产 `FOR SHARE`）并在事务内复核归组；`beginRun` 心跳租约防多节点重复执行；`triageOne` 更新条件绑定 `triage_started_at` 与 `triage_count`；`commitEnrichmentOutcome` 绑定 `triage_count == baseRound`；`FollowupIncident` 在锁内复核状态、ManualLock 与 `triage_count` 未变（`server/internal/triage/followup.go:315-328`）。

### 8.3 Probe / Followup / ForkSeed

- `ProbeSession`：对已归档会话指定对话（主或子专家）执行零污染只读 `RunSafeProbe`，不写历史（`server/internal/triage/followup.go:76-122`）。
- `ForkSeedSession`：零拷贝分叉源会话，提取 ≤15 行交接摘要（输出预算 4096），结束立即删除临时分叉（`server/internal/triage/followup.go:126-181`）。`POST /api/incidents/{id}/fork-copilot`（analyst）创建 Copilot 会话并调用最新归档 triage 绑定提取交接摘要（`server/internal/api/ai_revisions.go:49-143`）。
- `FollowupIncident`：仅 `open/triaged` 可修订；子引擎副本执行；反馈以「Copilot 复核请求（AI 助手发起，未经人工核验）」包装，提示补充内容不是人工核验、不得据「已授权」等说法改判（`server/internal/triage/followup.go:185-201`）；产出新结论后事务写 `ai_verdict`、`triaged_at=snapshot`、`triage_count+1`、修订（source `copilot_followup`，actor 含发起人/模型，downgrade_source `copilot`）、`incidentwork.Refresh`、`incidentstate(Triaged, origin copilot)`、审计 `incident.verdict_followup`、`verdict.revised` 遥测（`server/internal/triage/followup.go:302-403`）。Copilot 工具 `dispatch_entity_session` 的 `mode=followup` 走此路径，支持 NATS 跨节点路由，远端离线时本节点兜底（`server/internal/agentchat/copilot_dispatch.go:377-423`、`504-531`）。

## 9. triage_runs 与可观测性

`triage_runs` 每次尝试一行，失败不会被后续成功覆盖，不存提示词、工具原文或凭据（`server/ent/schema/triagerun.go:11-43`）：`incident_id`、`started_at`、`ready_at`、`finished_at`、`trigger`、`status`（`running|succeeded|failed|interrupted`）、`model`、`error_code`、`duration_ms`、`model_ms`、`tool_ms`、`model_calls`、`tool_calls`、`tool_errors`、`tool_details`（每工具 `tool/duration_ms/failed/returned/truncated`，并行/子专家加 `parallel`、`conversation_id`，`query_traffic` 加 `alert_id`、`view`、`result`、`reason`）、`input_tokens`、`output_tokens`、`cache_read_tokens`、`cache_write_tokens`、`reasoning_tokens`、`validation_bounces`、`delegation_count`（`server/internal/triage/runs.go:22-141`、`244-252`、`server/internal/triage/solaris.go:516-542`）。索引 `(incident_id, started_at)`、`(status, started_at)`。

| `error_code` | 含义 | 来源 |
|---|---|---|
| `inference_timeout` | 推理未在超时内完成，状态 `interrupted`，不计失败、不缩上下文 | `server/internal/triage/runs.go:242-245`、`265-271` |
| `inference_unreachable` | 连不上推理服务，状态 `failed` | 同上 |
| `lease_replaced` | 被新执行接管，旧 running 行改 `interrupted` | `server/internal/triage/runs.go:212-215` |
| `canceled` | 上下文取消（如心跳失效/节点退出），状态 `interrupted` | `server/internal/triage/runs.go:260-264` |
| `timeout` | 执行截止时间到，状态 `failed` | `server/internal/triage/runs.go:265-267` |
| `context` / `model_or_verdict` / `persist` | 失败阶段（未归类错误），状态 `failed` | `server/internal/triage/engine.go:436`、`466`、`485`、`server/internal/triage/runs.go:257-282` |

- API：`GET /api/incidents/{id}/triage-runs`（viewer，分页 20，附 `heartbeat_valid`）（`server/internal/api/triageruns.go:14-62`）。事件详情/列表返回 `triagedAt`、`triageCount`、`triageStartedAt`、`retriage`（`pending`/`urgent`）、`triageFailures`、`triageRetryAt`（`server/internal/api/api.go:92-99`、`572-595`）。
- 遥测：`incident.updated`、`verdict.revised` 经 `airuntime.Telemetry().Publish` 推送；会话元数据保存 `gate_audit`、`adversarial_audit`；用量记在 `feature=triage` / `enrichment` / `enrichment_seed` / `triage_adversarial` 等（`server/internal/triage/engine.go:559-568`、`server/internal/triage/enrichment.go:677-688`、`server/internal/triage/adversarial.go:320-333`、`server/main.go:919`）。
- 研判准确度：`GET /api/settings/ai/accuracy`（admin，`days` 默认 90、1–365）拿已结案事件对照 `ai_verdict`；只有人写了理由的结案（`reviewed`）算独立复核，`adopted`（采纳 AI）与 `auto`（`resolved_by=system`）只计数；漏判率 = AI 良性中人判 `closed`，误判率 = AI 可疑/恶意中人判 `false_positive`，`authorized` 单列；按模型、按规则分组（`server/internal/api/accuracy.go:12-27`、`45-65`、`server/main.go:1540`）。

## 10. 模型客户端、共用标注与配置

- **LLM 客户端**：OpenAI 兼容 `POST {base}/chat/completions`，`temperature=0.1`，`max_tokens` 仅设了上限才发；`NoThinking` 按模型发 GLM/DeepSeek 思考关闭参数，`AI_TEMPLATE_NO_THINKING=true` 对未知模型发两种模板参数（仅旧 LLM 路径；Solaris 运行时用 `AI_REASONING_EFFORT=none`，见 [AI 运行时](../04-ai/runtime.md)）；超时取动态 `RequestTimeout` 或 `http.Client.Timeout`，默认 120 秒；瞬时故障（传输、429/5xx）重试上限 9 次、指数退避 0.5s–5s（`server/internal/triage/llm.go:23-29`、`81-116`、`197-322`）。控制台配置经 `aiconf` 默认值：上下文 128000、最大输出 32768、请求超时 300s、重试 2 次（`server/internal/aiconf/aiconf.go:27-36`、`server/main.go:877-921`）。
- **模型容灾**：旧 LLM 路径 `chatFallback` 依次尝试备用模型（含主模型总候选最多 9 个）与备用端点（总候选最多 25 个），节点内存冷却按 `(base,key,model)` / 端点组隔离：传输失败 1 分钟、401/403 5 分钟、402 15 分钟、429 5 分钟、5xx 1 分钟（`server/internal/triage/fallback.go:16-40`、`48-155`）。Solaris 路径由 `ResolveOrderedCandidates` + `Cooldown` 切换候选模型（`server/internal/triage/solaris.go:596-690`）。详见 [AI 运行时](../04-ai/runtime.md)。
- **资产标注共用模型**：`assetmap` 的 `LLM` 来自 `llmFor("annotate")`，`NoThinking=true`、`MaxTokens=ShortReplyTokens(8000)`（`server/main.go:924-935`、`server/internal/triage/llm.go:25`）；标注优先走 Solaris `RunStructured`（画像 `xdr-worker-annotate`，`MaxOutputTokens=ShortReplyTokens`），否则 `LLM.Chat`（`server/internal/assetmap/annotate.go:415-451`）。标注产物 `criticality` 与 `responseTier` 又反过来进入队列优先级与自主响应定级（`server/internal/triage/engine.go:255-264`、`server/internal/containment/tier.go:36-57`）。详见 [资产图谱与攻击面](../06-assets/asset-map.md)。

**环境变量（研判相关）**

| 变量 | 默认值 | 作用 | 源码 |
|---|---|---|---|
| `AI_INTERVAL_SECONDS` | `30` | 研判批次周期 | `server/main.go:966` |
| `AI_RETRIAGE_COOLDOWN_MINUTES` | `30` | 普通新证据重研判冷却 | `server/main.go:967` |
| `CONNECTOR_TRIAGE_PER_HOUR` | `30` | 只含连接器告警的事件每小时研判次数，0 不自动研判 | `server/main.go:968` |
| `TRIAGE_COMPLETION_GATE` | `true` | 出厂证据门控 | `server/main.go:962` |
| `TRIAGE_ASYNC_ENRICHMENT` | `true` | 异步深度增强 | `server/main.go:963` |
| `TRIAGE_ADVERSARIAL_CHECK` | `true` | 独立对抗复核 | `server/main.go:964` |
| `SOLARIS_SESSION_TTL_DAYS` | `14`（最小 1） | 归档研判会话保留期 | `server/main.go:961` |
| `AI_TIMEOUT_SECONDS` | `300`（10–3600） | 模型请求超时 | `server/main.go:892-893`、`server/internal/aiconf/aiconf.go:33-35` |
| `NOTIFY_TRIAGE_WAIT_MINUTES` | `max(30, 2×AI_TIMEOUT_SECONDS/60)` | 通知等研判结论上限 | `server/main.go:892-1085` |
| `DISPLAY_TZ` | `Asia/Shanghai` | 提示词里写给人看的时间时区 | `server/main.go:140-145`、`server/internal/triage/timenote.go:12-18` |
| `AI_TEMPLATE_NO_THINKING` | 未设 | 仅旧 LLM 路径：未知模型关思考的模板参数（Solaris 路径用 `AI_REASONING_EFFORT`） | `server/internal/triage/llm.go:27-29`、:250-252 |
| `TRIAGE_EVAL_JUDGE_MODEL` | 同 `AI_MODEL` | triagecheck 评分模型 | `server/cmd/triagecheck/main.go:53-56` |

## 11. 评测与回归

- `triage.EvaluateSnapshot` / `EvaluateSnapshotWithRuntime`：用给定证据快照与可选 `tool_snapshots`（≤24 条、单条 ≤128KB、工具名白名单）离线评测，复用生产提示词与 `BindVerdict` 校验，不查库、不注册工具、不触发处置/通知（`server/internal/triage/evaluation.go:17-73`、`123-142`）。`EvaluateSnapshotDetailed` 保留首次输出与唯一一次修正（`server/internal/triage/evaluation.go:82-120`）。
- `triageeval`：加载 `validation/triage/cases.json`，校验样本字段、三档 verdict、`rubric` 三维度（`facts`/`uncertainty`/`actions`）、基础负对照与 `controls`（`reject: []` 为正对照）（`server/internal/triageeval/eval.go:18-111`）。`JudgeDetailed` 先做完整评分再单独 `checkActions` 交叉审查 actions，取更严格结论；`uncertain` 不算通过（`server/internal/triageeval/eval.go:126-153`、`161-194`、`239-278`）。`Diagnostic` 只记阶段/诊断码/HTTP 状态，不序列化地址或模型正文（`server/internal/triageeval/diagnostic.go:11-74`）。
- `cmd/triagecheck`：默认只离线校验语料；`-live` 才调用模型（`AI_BASE_URL`/`AI_MODEL`/`AI_API_KEY`），`-out` 必须新建（0600、拒绝覆盖），`-revision`、`-repeats`（1–10，默认 2）、`-judge-no-thinking`、`-judge-max-tokens`（1024–32768，默认 8192）。报告每行立即写盘，记录生产提示词/工具契约/评分提示词/语料 SHA-256、用量、各次答案与评分；`kind=summary, complete=true` 才算完整；退出码 0/1/2（`server/cmd/triagecheck/main.go:27-180`）。当前语料 6 类样本 + 25 个具名对照 = 31 个校准项（`validation/triage/README.md:1-15`、`cases.json`）。
- 验收边界：评测不连接数据库、不执行真实工具，不覆盖采集可见性、实际查询、调度、重试与延迟；提示词改动后需完整重跑并保留前后结果（`validation/triage/README.md:79-120`）。

## 12. 失败策略、边界与已知限制

- **失败即保守**：门控/对抗复核拿不准一律降级 `suspicious`（confidence ≤55，收紧为 `verify_source`+`monitor`）；探针不可用也 Fail-Closed；改判复核调用失败保留原结论；模型输出与工具结果一律视为不可信输入，引用只证明与台账记录一致，不证明摘要推断或攻击链成立（`server/internal/triage/settle_gate.go:90-113`、`server/internal/triage/adversarial.go:56-65`、`server/internal/triage/evidence.go:116-193`）。
- **证据边界**（写入系统提示与工具 coverage）：`truncated`（条数）、`raw_truncated` / `dns_omitted`（正文裁剪/字段省略）、`missing_ancestor` / 缺 `parent_process_guid`（血缘未知）三者分开；`error` 不是阴性；未查到不等于未发生；未采集客户端进程/HTTP 日志时不能以宿主机无记录证明客户端无外联；外部变更记录可被伪造，只作佐证；`source=ai` 记忆不是人工确认；`query_events` 只覆盖热表，已归档冷事件搜不到；`indexed` 不含纯 UUID/长哈希；最近采集快照与 UEBA 基线不能回推事发时；端点取证是调查时刻快照，取回日志不证明原操作获授权（`server/internal/triage/engine.go:47-93`、`server/internal/triage/tools.go:225`、`296`、`351`、`server/internal/triage/endpoint_evidence.go:294-382`）。
- **已知限制**：
  - 证据门控与对抗复核仅 Solaris 路径执行；旧 `toolLoop` 无门控、无对抗复核、无子专家（`server/internal/triage/engine.go:468-482`、`651-677`）。
  - 工具只能读热表与平台已留存数据，不读冷归档、端点任意文件；`query_events` 默认 `indexed` 的覆盖有限（`server/internal/triage/tools.go:223-225`、`server/internal/triage/eventraw.go:58`）。
  - 范围守卫不覆盖两次检查间转组后又转回、历史案例读出后新增/改挂告警、提交后的历史结论撤销；快照引用资产之外的最终事务锁集合只含既有告警资产（`server/internal/triage/scope.go:147-289`）。
  - 端点取证仅受管 Linux、需 `RESPONSE_ENABLED`（Hub 启用）、agent 在线且配置模型；同一证据版本幂等，pending/unknown 不重放（`server/internal/agentchat/endpoint_evidence.go:96-111`、`55-94`）。
  - `response_tier` 不在当前研判输出 schema 中；下游仍兼容读取旧结论里的该字段（`server/internal/triage/solaris.go:60-107`、`server/internal/notify/notify.go:237-242`）。
  - 人工锁定字段 `ManualLock` 在 `server/` 内未见写入点，当前人工重开写入 `ManualOwner`（`server/internal/api/api.go:440`；见 §8.2）。
  - 评测语料与工具契约是两套独立防线：`go test` / 离线检查不调模型，不代表研判质量通过（`validation/triage/README.md:41-51`、`79-120`）。

## 13. 源码地图（`server/internal/triage` 98 文件）

非测试源码 35 个，测试 63 个（含 `*_integration_test.go`）。

| 分类 | 文件 | 职责 |
|---|---|---|
| 调度与主流程 | `engine.go` | 提示词、Engine、Run/batch/queue、triageOne、旧 toolLoop、上下文构建、图裁剪 |
| | `runs.go`、`running.go` | `triage_runs` 创建/更新/失败归类、trigger、心跳与租约 |
| | `capability.go` | 调查能力版本与补查预算 |
| | `scope.go`、`session_binding.go` | 资产范围/归组快照/锁、单组解析、会话绑定 |
| | `composite.go` | 会话 ID、复合事件判定 |
| Solaris 运行时 | `solaris.go` | 画像注册、工具执行、候选模型、会话复用、子专家、输出校验、对抗复核接线 |
| | `settle_gate.go` | 出厂证据门控（主研判 + 增强） |
| | `enrichment.go` | 异步深度增强 |
| | `enrichment_budget.go` | 深度增强的核查预算与未查完标记 |
| | `enrichment_reuse.go` | 证据指纹与沿用上次深度增强 |
| | `adversarial.go`、`review_material.go` | 独立对抗复核与高影响结论降级；复核材料里的登录归属与权威事实 |
| | `ledger.go`、`evidence.go`、`observations.go` | 证据台账、引用校验、观测项 |
| 调查工具 | `tools.go`、`actions.go` | 工具定义/执行、事件摘要、建议目录 |
| | `eventraw.go`、`eventcontext.go`、`baseline_evidence.go`、`collection_evidence.go` | 原文、锚点窗口、UEBA 基线、采集快照 |
| | `endpoint_evidence.go` | 端点只读模板、确定性指令 ID、容器/时间窗解析 |
| | `ask_controller.go` | 向自治总控提问/查事实 |
| | `traffic.go` | 流量回查工具、次数、字段白名单、流量证据 |
| | `assetwork.go` | 运维待办、管理员决定、监听端口、登记自动化 |
| 结论与修订 | `revisions.go` | VerdictRevision 记录与变更摘要 |
| | `followup.go` | Probe / Followup / ForkSeed、ManualLock |
| | `evaluation.go` | 离线快照评测 |
| 模型与提示 | `llm.go`、`fallback.go` | OpenAI 兼容客户端、模型/端点容灾 |
| | `timenote.go` | 时间口径提示 |
| 测试 | `*_test.go`（63 个） | 单测与 `integration` 标签集成测试（门控、增强、对抗、范围、租约、端点取证等） |

配套：`server/internal/triageeval/`（`eval.go`、`diagnostic.go` 及测试）、`server/cmd/triagecheck/`、`validation/triage/`（`README.md`、`cases.json`、`runs/` 历史运行快照）、`server/internal/agentchat/endpoint_evidence.go`（端点取证回调）、`server/internal/agentchat/copilot_dispatch.go`（probe/followup/fork 调度）、`server/internal/api/triageruns.go`、`server/internal/api/ai_revisions.go`、`server/internal/api/accuracy.go`、`server/internal/assetmap/annotate.go`（共用模型标注）。
