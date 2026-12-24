# 行为基线检测

行为基线检测是一组"先学习正常、再发现新变化"的合成检测与来源归属机制：UEBA 首次出现（新进程）、外联心跳（新的规律公网外联）、已知自动化（运维 SSH 自动化与容器健康检查）、平台指令归属（cmdorigin），以及围绕采集端存活与失联的 liveness。它们大多以单活后台任务（`cluster.RunLeader`）扫描事件表，命中后直接写 `alerts` 表并复用同一套关联、研判、抑制与通知通路；已知自动化与平台指令则给告警打归属标记，让来源已知的告警不进关联与研判。入口在 `server/main.go:560`（`startAnalytics`）、`server/main.go:1046`（`startLiveness`）、`server/main.go:1059`（`startAutomation`）与 `server/internal/ingest/processor.go:331`。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[检测与降噪主链路](pipeline.md)、[误报抑制与良性链](suppress.md)、[关联引擎](correlation.md)、[AI 事件研判](triage.md)、[事件模型](../01-overview/events.md)、[端点采集 agent](../02-collection/agent.md)、[冷归档](../07-platform/archive.md)。

## 1. 总览

| 机制 | 合成规则 / 标记 | 严重度 | 源码包 | 运行形态 | 默认开关 |
|---|---|---|---|---|---|
| UEBA 首次出现 | `xdr:new-process` | 2（low） | `server/internal/ueba` | 单活 `ueba` | 始终启用 |
| 外联心跳 | `xdr:beacon` | 3（medium） | `server/internal/beacon` | 单活 `beacon` | `BEACON_ENABLED=1` |
| 已知自动化 | `alerts.automation_id` / `automation_watch` | 沿用原规则 | `server/internal/automation` | 采集时核对 + 单活 `automation` | `AUTOMATION_AUTO_ENABLED=true`（仅自动识别） |
| 平台指令归属 | `alerts.command_id` | 沿用原规则 | `server/internal/cmdorigin` | 采集时核对 | 始终启用 |
| 容器健康检查 | `alerts.healthcheck` | 沿用原规则 | `agent` 打标 + `automation.Healthcheck` | 采集时核对 | 始终启用 |
| agent 失联 / 停止 | `xdr:agent-stopped` 与失联通知 | 4（high） | `server/internal/liveness` | 单活 `liveness` | 始终启用 |
| 平台节点自检 | `xdr:core-agent-silent`、`xdr:control-plane-change` | 4 / 3–5 | `server/internal/selfwatch` | 单活 `selfwatch` | 始终启用（Patroni 项需 `SELFWATCH_PATRONI_URL`） |

合成规则 ID 统一登记在 `server/internal/sigma/engine.go:748`–`776`，标题见同文件 `syntheticTitles`（`server/internal/sigma/engine.go:778`）。Sigma `level` 到 severity 的映射为 informational=1、low=2、medium=3、high=4、critical=5（`server/internal/sigma/engine.go:140`）。

## 2. UEBA 首次出现（`server/internal/ueba`）

只做"新进程首次出现"一种检测（包注释 `server/internal/ueba/engine.go:1`–`6`）：基线是 `(资产, 可执行文件路径)`，首次入表即首次出现，之后同一组合不再触发。

### 2.1 基线表与路径规范化

- 表 `process_baselines`：`id`、`asset_id`、`exe_path`、`first_seen`，唯一索引 `(asset_id, exe_path)`（`server/ent/schema/processbaseline.go:18`–`28`）。
- 路径规范化 `canonicalPath`（`server/internal/ueba/engine.go:293`）：`/bin/`、`/sbin/`、`/lib/`、`/lib64/` 归到 `/usr/...`，避免 merged-usr 系统上同一文件算两次首次出现。
- 临时目录 `tempDirs`（`server/internal/ueba/engine.go:310`）：`/tmp/`、`/var/tmp/` 下各级目录名中的长数字串、长十六进制串（`randomPart`，`server/internal/ueba/engine.go:306`）归为 `N`，文件名不动；同一程序换个随机目录重跑不算首次出现。
- 查库时同时用 `BaselinePaths`（`server/internal/ueba/engine.go:329`）查规范路径与旧版路径，兼容合并前写入的基线。

### 2.2 扫描、游标与事务

- 单活任务名 `ueba`，间隔 `UEBA_INTERVAL_SECONDS`（默认 30 秒），学习期 `UEBA_LEARNING_DAYS`（默认 7 天）（`server/main.go:576`–`584`）。
- 只扫 `class_uid=1007` 且有资产的事件（`server/internal/ueba/engine.go:106`–`117`），按 `(ts, id)` 升序翻页，每批 1000 条（`server/internal/ueba/engine.go:30`）；同 ts 跨批不跳过。
- 每轮从上一轮上界往回看 `lateWindow` 10 分钟（`server/internal/ueba/engine.go:35`、`server/internal/ueba/engine.go:84`），迟到入库的事件仍会被看到；回看重读的组合已在基线里，不重复告警。events 没有入库序列，**晚到超过 10 分钟的仍会漏看**（方向是少报首次出现）。
- 启动游标从基线表最晚 `first_seen` 恢复；空表视为首次启用，从当前时刻开始，不回放历史（`server/internal/ueba/engine.go:55`–`65`）。
- 批内同一组合保留最早事件；已知组合从候选中剔除；基线插入与告警写入在**同一事务**提交（`server/internal/ueba/engine.go:235`–`250`），整轮成功才推进游标，失败下一轮从原起点重读，靠基线差集保持幂等（`server/internal/ueba/engine.go:81`–`97`）。
- 平台指令拉起的进程不进基线也不告警：`commanded` 经 `cmdorigin.Of` 数据库核对（`server/internal/ueba/engine.go:259`–`270`），AI 或人下发指令跑过的新程序不该让以后别人再跑时变成"见过的"。

### 2.3 学习期、抑制与告警

- 学习期按资产从**该资产基线最早的 `first_seen`** 起算；事件时间距起算不足 `LearningPeriod` 只学不报（`server/internal/ueba/engine.go:167`–`199`）。新资产、新部署、服务重启自然先安静学习，无需额外状态。
- 告警前做抑制检查：`Suppress.NeedsLineage()` 时解析多跳祖先血缘（`server/internal/ueba/engine.go:208`–`214`），命中 `suppress.SuppressedWithLineage` 则只落基线不出告警（见 [误报抑制与良性链](suppress.md)）。
- 合成告警 `xdr:new-process`（`server/internal/sigma/engine.go:751`），severity=2，`ts`/`last_ts` 取事件时间，`event_id` 指向进程事件（`server/internal/ueba/engine.go:223`–`231`）。
- 可信自动化与健康检查：新程序照常学进基线；`ev.Source=="agent"` 时用 `automation.Of` 查登录归属，用 `automation.Healthcheck` 标健康检查（`server/internal/ueba/engine.go:215`–`225`）。挂到来源上的告警不进关联，高危例外仍进研判（见第 4 节）。
- 告警照常进关联管道、可被抑制；`detail` 为空，关联与研判按事件原文判断。

### 2.4 限制

- 只认可执行文件路径，不认命令行、哈希、父进程、用户；同名路径换内容看不出来。
- 平台指令进程不进基线，所以指令执行过的新程序之后由普通进程首次运行时仍会报一次（设计意图：不让指令污染基线）。
- 晚到超过 10 分钟的事件漏看；非 merged-usr 老系统上 `/bin/x` 与 `/usr/bin/x` 不再区分。

## 3. 外联心跳（`server/internal/beacon`）

C2 心跳的典型样子是同一进程隔近似固定间隔反复连同一个公网目的地。监控、NTP、软件更新检查本来就很规律，因此只报**新出现的**规律公网外联；见过的心跳记进基线，资产接入满学习期后新出现的才告警。

### 3.1 规律判定（`server/internal/beacon/beacon.go`）

`Periodic`（`server/internal/beacon/beacon.go:42`）对一组按时间排序的连接时刻求间隔统计，全部满足才算心跳（常量 `server/internal/beacon/beacon.go:18`–`30`）：

| 常量 | 值 | 含义 |
|---|---|---|
| `MinHits` | 8 | 窗口内至少 8 次连接 |
| `MinSpan` | 1 小时 | 首末跨度至少 1 小时 |
| `MinGap` | 50 秒 | 间隔中位数下限（agent 60 秒采样，留 10 秒抖动） |
| `MaxGap` | 90 分钟 | 间隔中位数上限（更长在 12 小时窗口凑不够 8 次） |
| `MaxSpread` | 0.2 | 间隔四分位距 ÷ 中位数上限，越小越像定时器 |

- 只认公网目的地：`Public`（`server/internal/beacon/beacon.go:74`）要求 global unicast、非私有、非 `100.64.0.0/10`（CGNAT/Tailscale，`server/internal/beacon/beacon.go:83`）。
- 外联身份 `Flow` 是 `容器|进程|目的端口`（`server/internal/beacon/beacon.go:97`），目的地址与域名只写进告警详情（`Describe`，`server/internal/beacon/beacon.go:102`）。按地址当身份会因中继换地址、带不带域名而每天多出"新心跳"；代价是注入进本来就规律连同一端口的进程看不出来。
- agent 侧采样：同一 `(对端地址, 端口)` 60 秒内只报一次（`SAMPLE_WINDOW`，`agent/src/collector/netwatch.rs:20`；Windows 按进程各算各的），所以更密的连接看起来都像每分钟一次。

### 3.2 学习期与基线

- 表 `beacon_baselines`：`id`、`asset_id`、`flow`、`first_seen`，唯一索引 `(asset_id, flow)`（`server/ent/schema/beaconbaseline.go:19`–`29`）。
- 学习期 `BEACON_LEARNING_DAYS`（默认 7 天）按**资产接入时间** `assets.first_seen` 计算（`server/internal/beacon/engine.go:148`–`157`、`server/internal/beacon/engine.go:333`–`341`），不按基线最早一条——平时没有规律外联的干净主机进不了基线，它冒出的第一条心跳恰恰最可疑。
- 首次启用（基线为空）：从 `now − LearningPeriod` 回放库中历史，`quietUntil=now`，只学不报（`server/internal/beacon/engine.go:132`–`146`、`server/internal/beacon/engine.go:329`–`332`）；有历史数据的资产上线即过学习期。之后重启从 `now − Window` 接着看，重复由基线唯一索引挡住。
- 单活任务名 `beacon`（`server/main.go:588`–`598`）；`BEACON_ENABLED` 默认 1，为 0 时不启动引擎。窗口 `BEACON_WINDOW_HOURS` 默认 12，间隔 `BEACON_INTERVAL_SECONDS` 默认 300。

### 3.3 扫描、失败回滚与归档闸门

- 扫描 SQL 只读 `class_uid=4001`、`source='agent'`、有资产、`connection_info.direction='outbound'` 的事件（`server/internal/beacon/engine.go:177`–`182`），每批 5000 条（`server/internal/beacon/engine.go:20`），上界固定 `now − lateGrace`（30 秒，`server/internal/beacon/engine.go:25`），避免游标越过仍在写入的尾巴（`server/internal/beacon/engine.go:161`–`168`）。
- 平台指令拉起的连接经 `cmdorigin.Of` 核对后跳过（`server/internal/beacon/engine.go:214`–`227`）。
- 内存中每条 flow 只保留窗口内连接时刻，`prune` 丢弃窗口外时刻与空 flow（`server/internal/beacon/engine.go:292`–`303`）。
- 新出现的规律外联：`INSERT ... ON CONFLICT (asset_id, flow) DO NOTHING RETURNING id`（`server/internal/beacon/engine.go:316`–`317`）。`mine` 区分"本实例写过但告警步骤失败"与"别的实例写过"：后者不再报，前者重试补告警（`server/internal/beacon/engine.go:309`–`327`）。
- 一批的副作用成功才推进游标；失败时按快照回滚本批对 flow 状态的追加，下轮重读本批（`server/internal/beacon/engine.go:229`–`288`）。
- 每轮成功（含全部副作用提交）后写 `settings[archive.beacon.scan]`：`through` 为扫描上界、`at`、`rev` 为 `learning=…,window=…` 配置指纹（`server/internal/beacon/engine.go:32`–`63`、`server/internal/beacon/engine.go:123`–`128`）。冷归档切换闸门据此判断 beacon 消费进度：标记缺失、载荷损坏、指纹与当前 `BEACON_LEARNING_DAYS`/`BEACON_WINDOW_HOURS` 不一致都按 unknown 拒绝（`server/internal/eventarchive/guard.go:152`–`164`、`server/internal/eventarchive/guard.go:297`–`322`），失败方向偏保守；详见 [冷归档](../07-platform/archive.md)。

### 3.4 告警与限制

- 告警 `xdr:beacon`（`server/internal/sigma/engine.go:754`），severity=3，`count` 为窗口内连接次数，`detail` 由 `Conn.Describe` 生成一行人读依据（谁、约多久一次、连哪、几次、离散度），`ts`/`last_ts` 取最后一次连接时间（`server/internal/beacon/engine.go:348`–`358`）。告警前走 `Suppress.Suppressed`（单事件、无血缘），可被抑制。
- 研判上下文、事件页与 AI 组只读视图通过 `alerts.detail` 展示依据（见 [AI 事件研判](triage.md)）。
- 限制：agent 60 秒采样把更密连接压成每分钟一次，基线挡住已知目标；周期长于 90 分钟的窗口内凑不够 8 次；注入进本来就规律连同一端口的进程看不出来；只认 agent 上报的 4001 事件，探针/外部来源不参与。

## 4. 已知自动化（`server/internal/automation`）

运维脚本与第三方 AI 运维插件常经 SSH 登录主机跑 `uname`、读 `os-release`、用 `/dev/tcp` 探端口，命中反弹 shell、侦察、端口探测等规则。它们的命令行每次不同、复发归并合不上。已知自动化（代码与接口仍叫 trusted source）按**登录身份**认出这类自动化，处理口径与平台指令一致；docker 容器健康检查是另一类已知自动化，共用同一套告警字段与高危例外。

### 4.1 登录归属与命中条件

- agent 把 sshd 认证成功日志里的用户、来源地址、公钥指纹（及 `key_type`、`auth_method`、审计会话号 `uid`）挂到该登录会话所有进程上，事件顶层写 `login_session`（`agent/src/collector/sshsession.rs:52`、`agent/src/collector/mod.rs:1007`）；进程、文件事件带登录归属（`agent/src/collector/mod.rs:1007`、`agent/src/collector/fswatch.rs:1525`），网络与 DNS 事件不带。出处按 journald 内核凭据核对，会话归属按 `/proc/<pid>/sessionid`，只支持 Linux 主机直接 SSH 登录；认不出就不标，告警照常（多告警而非漏告警）。
- server 侧 `Session` 读取 `login_session.user/src_ip/key_fp/auth_method`，`src_ip` 与 `key_fp` 至少有一个（`server/internal/automation/automation.go:46`–`54`）。
- 命中 `Source.Matches`（`server/internal/automation/automation.go:65`–`84`）：登记条件中非空项全部满足；`key_fingerprint`、`source_cidr` 至少有一个（只按用户名谁都能冒充）；来源地址解析不了（sshd 开 `UseDNS` 记成主机名）按不匹配。
- `Of`（`server/internal/automation/automation.go:88`–`118`）：按资产所在组取未撤销且 `expires_at > 事件时间` 的条目，按 `created_at` 取最早一条命中，并累加 `matched_count`、更新 `last_matched_at`。**只对 agent 上报的事件调用**（`server/internal/ingest/processor.go` 与 UEBA 均有 `source=="agent"` 判断）；平台指令优先——`from.command != nil` 时不再查可信来源（`server/internal/ingest/processor.go:331`–`339`）。
- 识别条件校验 `Criteria.Normalize`（`server/internal/automation/automation.go:245`–`275`）：指纹形如 `SHA256:<43 位 base64>`；只填网段时 IPv4 不宽于 /24、IPv6 不宽于 /64（`minBits`，`server/internal/automation/automation.go:277`）；用户名不超过 64 字且无空白；有效期上限 `MaxDays=365`（`server/internal/automation/automation.go:234`）。不提供按命令行或进程名放行。

### 4.2 告警挂接、去重与高危例外

- `processor.go` 对每条命中查来源（`server/internal/ingest/processor.go:331`–`339`），写入 `alerts.automation_id`、`automation_watch`、`healthcheck`、`command_id`（`server/internal/ingest/processor.go:486`–`489`）；字段定义见 `server/ent/schema/alert.go:28`–`35`。
- 单独去重：去重指纹追加 `|auto:<来源ID>`、`|healthcheck`、`|cmd:<指令ID>`（`server/internal/ingest/processor.go:521`–`546`），否则之后同规则的真实命中会被并进已知来源告警里跟着不进关联。
- 高危例外 `automation.Watch`（`server/internal/automation/automation.go:154`–`176`）：情报命中（`intel:` 前缀）、`syntheticWatch` 列名的合成规则（爆破得手、内部横向喷洒、控制面变更、核心节点 agent 失联、agent 被停止、审计篡改、SSH 新钥匙，`server/internal/automation/automation.go:142`–`150`），或规则带高危战术/技术：
  - 战术 `credential-access`、`defense-impairment`、`impact`；技术前缀 `T1003`、`T1070`、`T1562`、`T1485`、`T1486`、`T1490`、`T1098.004`（`server/internal/automation/automation.go:124`–`133`）。
  - 低/中危（severity ≤ 3）且规则声明的全部技术都在窄列表 `T1222`、`T1553`、`T1565`、`T1070.006` 内时豁免，避免常规 chmod、更新根证书、改通用配置被当高危（`server/internal/automation/automation.go:134`–`139`、`server/internal/automation/automation.go:179`–`206`）。
  - 在规则目录里找不到的规则 `Watch` 兜底为高危（拿不准不放过），`KnownCritical` 不算（供关联判断复发归并，`server/internal/automation/automation.go:159`–`164`）。
- 挂接与排除：`Counted()` 定义"进关联与态势统计"的告警为 `(automation_id IS NULL AND NOT healthcheck) OR automation_watch`（`server/internal/automation/automation.go:218`）。关联只取 `incident_id IS NULL`、`command_id IS NULL`、`Counted()`（`server/internal/correlate/engine.go:124`）；总览统计同样排除（`server/internal/api/stats.go:96`、`server/internal/api/stats.go:123`）；自主响应快路径排除 `command_id`、`healthcheck` 与非 `noTrustSignals` 的 `automation_id`（`server/internal/containment/containment.go:568`），研判结论驱动的处置排除三者（`server/internal/containment/verdict.go:159`）。关联还以 `KnownCritical` 判断"高危不被吸收"（`server/internal/correlate/engine.go:148`）。
- 高危例外标 `automation_watch=true`，照常进关联、研判与推送；研判明细注明来源（`server/internal/triage/engine.go:1034`–`1037`），控制台 `AutomationTag` / `HealthcheckTag` 以橙色标注（`web/src/components/AutomationTag.tsx:7`、`web/src/components/AutomationTag.tsx:22`）。

### 4.3 自动识别

后台单活任务 `automation`（`server/main.go:1059-1085`，默认每 300 秒一轮），`Auto.Sweep` 顺序执行：收登录 → 评估 → 按结论停用 → 识别与续期（受总开关控制）→ 通知（`server/internal/automation/sweep.go:73`–`95`）。

**登录台账 `ssh_logins`**（`server/ent/schema/sshlogin.go:19`–`40`）：每轮增量扫新到的、带 `login_session` 的 3002 事件，游标存 `settings[automation.login_cursor]`，每轮往回多看 10 分钟、按事件 ID 去重、每段 6 小时（`server/internal/automation/sweep.go:98`–`102`、`server/internal/automation/sweep.go:106`–`143`），只留 `WindowDays+1` 天内。晚于游标 10 分钟以上才到的登录（离线攒批）不进台账，只少算，方向保守。

**识别单位与判断顺序**（`Assess`，`server/internal/automation/auto.go:162`–`270`；`reason`，`server/internal/automation/auto.go:272`–`292`）：按 `组 + 用户 + 公钥指纹 + 来源地址` 分组（非公钥登录按用户+地址），同一把钥匙从工作站和脚本机登录分开判断。原因常量顺序即判断顺序（`server/internal/automation/auto.go:48`–`59`）：

| 原因 | 条件 |
|---|---|
| `no_key` | 不是公钥登录（无指纹） |
| `public` | 来源不全在内网（私有、回环、`100.64.0.0/10`，`allInternal`，`server/internal/automation/auto.go:424`） |
| `scattered` | 多个来源地址不在同一个 /24（IPv6 /64），`commonPrefix`（`server/internal/automation/auto.go:396`） |
| `flagged` | 回看期（`max(WindowDays, TTLDays)`）内该身份任一告警被判属实、恶意或可疑 |
| `irregular` | 窗口内登录天数 `< MinDays` 或次数 `< MinLogins` |
| `quiet` | 窗口内没触发过告警 |
| `pending` | 有告警未进事件、事件未研判或重开待重新研判；高危事件（最高 severity ≥ 4）的 AI 良性结论不作数（`review.Severity`，`server/internal/review/review.go:19`） |
| `few_verdicts` | 人工误报事件 0 个且 AI 良性事件 `< AIBenign`（人工误报 1 个即可；系统自动结案与直接采纳 AI 结论按 AI 结论算） |
| `eligible` | 全部满足 |

**结论分类**（`classify`，`server/internal/automation/auto.go:128`–`159`）：已挂在来源上且非高危例外的告警为 neutral（不算证据）；`authorized` 为 neutral；`closed` 判 bad；`false_positive` 由系统结案（`review.ClosedBy`）或有 `resolution_source` 算 aiBenign，否则 humanBenign；AI 结论 `malicious`/`suspicious` 为 bad；`benign` 仅在 `status=triaged` 且事件最高 severity `< 4` 时算 aiBenign。

**生效、续期与停用**：

- 新建：标 `origin=auto`、名 `用户@地址`、有效期 `TTLDays`、写 `evidence`（窗口天数、登录天数/次数/主机数、地址、人工误报与 AI 良性事件数），审计 `trusted_source_auto_created`（`server/internal/automation/sweep.go:283`–`296`）。组内已有生效的人工条目覆盖全部来源地址、或人停用/删除过覆盖它的人工条目时跳过（`covered`，`server/internal/automation/sweep.go:260`–`281`）。
- 续期：登录仍规律（`Renewable`：`eligible/quiet/pending/few_verdicts`，`server/internal/automation/auto.go:99`–`105`），且同一来源网段、到期前 24 小时内才续期（一天至多一次），审计 `trusted_source_auto_renewed`（`server/internal/automation/sweep.go:248`–`253`、`server/internal/automation/sweep.go:299`–`313`）。已过期后重新满足全部条件复用同一条，审计 `trusted_source_auto_revived`。固定（`pinned`）的条目不续期、不改条件；人停用/删除过的、系统因结论停用的不自动加回（`server/internal/automation/sweep.go:237`–`239`）。
- 自动停用：生效条目（含固定条目与人工登记条目，只看 `confirmed_at` 或人工登记 `created_at` 之后的结论）的告警若被判 bad，或同一钥匙+用户从别处登录被判 bad，即停用（`revoked_by=system`、`revoke_cause=verdict`、记 `revoke_incident_id`），并把该来源在窗口内尚未进事件的告警改为 `automation_watch=true` 重新送关联与研判，审计 `trusted_source_auto_revoked`（`server/internal/automation/sweep.go:148`–`195`）。人重新启用系统停用的条目会写 `confirmed_at` 并自动固定（`server/internal/api/trustedsources.go:419`–`427`）。
- 通知：`notify` 按 `notice` 字段取待发条目（`server/internal/automation/sweep.go:321`–`379`）。**以代码为准**：目前只有 `revoke` 会写 `notice=revoked`（`server/internal/automation/sweep.go:177`），`notify` 也只对 `revoked` 调推送（`server/internal/automation/sweep.go:363`–`369`）；`create`/`renew` 未写 `notice=identified`，`NoticeIdentified` 常量与 `message` 的识别文案在遍历列表里但当前新识别只落审计、不推送。停用推送失败不清标记，下轮重试；未配推送目标时只落审计。
- 总开关 `AUTOMATION_AUTO_ENABLED=false`：`identify` 不执行，但收登录、按结论停用与通知照常（`server/internal/automation/sweep.go:89`–`94`）。
- 配置参数见 `server/main.go:1062-1073` 与第 7.2 节；除轮询周期外都可在控制台「系统设置 → 运行参数」修改，改了任务按新值重建；`MinDays > WindowDays` 时按 `WindowDays` 算（`server/main.go:1071`）。

### 4.4 手动登记、调整与 API

组管理员可登记、调整、停用、启用、删除；组内成员可查看。手动登记不影响自动识别对高危例外的判断，但人工条目同样会被"告警被判 bad"自动停用（只看登记后结论）。

| 方法 | 路径 | 权限 | 行为 | 审计 |
|---|---|---|---|---|
| GET | `/api/trusted-sources` | viewer（组范围） | 列出未删除条目（最多 500，可按 `groupId` 过滤） | — |
| POST | `/api/trusted-sources` | 组 admin | 校验名称 1–100 字、说明 ≤1000 字、有效期 1–365 天、条件 `Normalize` | `trusted_source_created` |
| POST | `/api/trusted-sources/{id}/revoke` | 组 admin | 停用（已停用返回 409），即时生效 | `trusted_source_revoked` |
| PATCH | `/api/trusted-sources/{id}` | 组 admin | 改名/说明/有效期/`pinned`/`enabled`；启用已撤销条目须未过期，系统停用过的自动固定 | `trusted_source_updated` / `trusted_source_enabled` / `trusted_source_revoked` |
| DELETE | `/api/trusted-sources/{id}` | 组 admin | 隐藏并停用（保留记录，自动识别记得被否决过） | `trusted_source_deleted` |
| GET | `/api/trusted-sources/candidates?groupId=` | 组 admin | 用同一套 `Assess` 解释近期 SSH 登录为什么（没）被识别；额外原因 `covered` / `declined` / `disabled`，最多 100 条 | — |

路由定义在 `server/internal/api/trustedsources.go:135`–`371`（candidates 的原始连接路由挂在 `server/main.go:342`），候选逻辑在 `server/internal/api/trustedsources.go:446`–`510`。控制台页面 `/trusted-sources` 见 `web/src/App.tsx:120`、`web/src/app/nav.tsx:61`；告警与事件列表的 `automation` / `healthcheck` 标注见 `server/internal/api/api.go:116`–`118`、`server/internal/api/trustedsources.go:86`。

### 4.5 容器健康检查

dockerd 每隔几秒在容器里执行配置好的 `HEALTHCHECK` 命令（如 `nc -z 127.0.0.1 4822`、`timeout 3 bash -c '</dev/tcp/...'`），命中端口扫描、`/dev/tcp` 探测等规则。

- agent 侧（Linux，`healthcheck_of`，`agent/src/collector/mod.rs:661`–`696`，父进程是否在容器外见 `parent_outside` 698–738）：只认 `runtime=="docker"`；命令行与容器 `Healthcheck.Test` 逐字相同且父进程在容器外，或健康检查进程的后代/原地 exec。`healthcheck_cmd` 还原 `CMD` 与 `CMD-SHELL`（默认 `/bin/sh -c`），`NONE` 或读不到配置返回空（`agent/src/collector/container.rs:310`–`332`）；结果缓存 60 秒（`agent/src/collector/container.rs:263`）、最多 4096 项（`agent/src/collector/container.rs:14`、`281`），docker 数据目录按 daemon.json → dockerd 参数 → `/var/lib/docker` 识别（`agent/src/collector/container.rs:207`）。非 Linux 不打标（`agent/src/collector/mod.rs:740`）。
- 事件上 `container.healthcheck=true`（`agent/src/collector/registry.rs:29`–`37`）；server `automation.Healthcheck` 要求 `container.healthcheck==true` 且 `container.runtime=="docker"`（`server/internal/automation/automation.go:225`–`229`）。
- 处理口径与可信来源完全相同：`alerts.healthcheck=true`、去重追加 `|healthcheck`、不进关联与研判、不计态势统计；高危例外（`automation.Watch`）标 `automation_watch=true` 照常进关联、研判与推送；UEBA 首次出现同样标注（`server/internal/ueba/engine.go:225`）；平台指令优先。只信 agent 上报的事件（processor 与 UEBA 都判 `source=="agent"`）；时序、爆破得手、心跳等合成告警不走这条路径。
- 与周期折叠的交互：agent 周期行为折叠键含 `runtime:uid:healthcheck`（`agent/src/collector/periodic.rs:56`–`68`），折叠命令行中的长十六进制串（≥16）与纯数字（≥5）归一为 `#`（`agent/src/collector/periodic.rs:77`–`98`），使 docker 健康检查每次随机 runc/exec 命令行也能攒到阈值（10 分钟 20 次，`agent/src/collector/periodic.rs:21`–`23`）；汇总事件保留 `container.healthcheck`（`agent/src/collector/periodic.rs:186`）。平台指令拉起的进程从不折叠（`agent/src/collector/mod.rs:823`–`832`），折叠开关 `collapsePeriodic` 默认开启（`agent/src/collector/config.rs:41`）。
- 限制：旧 agent 不打标，server 照常告警；命令含未配置健康检查、配置缓存尚未落盘、父进程说不清时不标（认不出就照常告警）；Windows 与 podman/containerd 等非 docker runtime 不打标。

## 5. 平台指令触发的告警（`server/internal/cmdorigin`）

平台自己下发的指令（人工或 AI 的 exec）在主机上跑巡检、取证命令，常命中侦察、端口探测类规则。agent 给指令拉起的进程树打指令 ID，server 核对后把告警挂到指令上。

### 5.1 agent 打标

- 执行指令时设置环境变量 `OPENXDR_COMMAND_ID=<cmd.id>`（`agent/src/respond/exec.rs:30`，常量 `agent/src/collector/mod.rs:113`）。进程采集只认 **agent 直接子进程**上的该变量（`command_env`，`agent/src/collector/mod.rs:564`；非 Linux 返回空，`agent/src/collector/mod.rs:586`），后代沿父进程注册表继承，`sh`/`bash` 未 exec 的子 shell 顺着未登记父进程向上追最多 4 层（`command_of`，`agent/src/collector/mod.rs:533`–`562`）。Windows 读不到别的进程环境变量，暂不打标。
- 进程、文件、网络、DNS 事件带 `platform_command.uid`（`agent/src/collector/mod.rs:1004`、`agent/src/collector/fswatch.rs:1575`、`agent/src/collector/netwatch.rs:118`、`agent/src/collector/dnswatch.rs:701`）；退出事件沿用注册表记录。周期折叠不折平台指令进程（`agent/src/collector/mod.rs:823`–`832`）。

### 5.2 server 核对

`cmdorigin.Of`（`server/internal/cmdorigin/cmdorigin.go:36`–`59`）不盲信标记：

- 读 `raw.platform_command.uid`（`Tag`，`server/internal/cmdorigin/cmdorigin.go:62`）。
- 指令须满足：`commands.id=$1 AND asset_id=$2 AND kind='exec'`，`created_at ≤ 事件时间 + 1 分钟`，且 `completed_at IS NULL OR completed_at + Linger ≥ 事件时间`，其中 `Linger=1 小时`（`server/internal/cmdorigin/cmdorigin.go:26`、`server/internal/cmdorigin/cmdorigin.go:48`–`51`）。
- 核对不上返回 nil，事件当没有标记照常告警——标记只能让告警挂到指令上，不能让它消失。

### 5.3 宿主机观测的 LXC 事件

宿主机 agent 从外面看到的 LXC 进程（server 改归到 LXC 资产并带 `observed_by`）没有标记，因为指令由容器里的 agent 执行。此类事件只认确定性对得上的：进程就是 `sh -c <指令原文>`（父进程路径 basename 为 `openxdr-agent`，`shellLine`，`server/internal/cmdorigin/cmdorigin.go:112`）且与这台资产上同一时段的 exec 指令 `cmd` 逐字相同，`created_at ≤ ts+1 分钟`、`completed_at + 1 分钟 ≥ ts`；或沿父进程追溯最多 6 代（`maxAncestors`，`server/internal/cmdorigin/cmdorigin.go:33`）找到这样的 sh，父进程启动事件按 `process_guid` + `class_uid=1007` 在 `[ts−Linger, ts+1 分钟]` 内查（`viaShell`，`server/internal/cmdorigin/cmdorigin.go:70`–`109`）。

### 5.4 告警处理与边界

- 主处理路径 `server/internal/ingest/processor.go:331` 核对后写 `alerts.command_id`，去重指纹追加 `|cmd:<ID>`（`server/internal/ingest/processor.go:536`–`538`），不进关联（`server/internal/correlate/engine.go:124`）、不计态势统计（`server/internal/api/stats.go:96`）、不进自主响应快路径（`server/internal/containment/containment.go:568`）与研判结论处置（`server/internal/containment/verdict.go:159`）。
- 其它告警路径：时序告警（`server/internal/ingest/temporal_alert.go:62`）、爆破得手（`server/internal/ingest/auth_sequence.go:73`）核对 `command_id`；内部横向喷洒用 `knownOrigin` 把平台指令/已知自动化/健康检查的入站事件排除在"被告警命中的入站"之外（`server/internal/ingest/lateral_spray.go:142`–`147`）。
- UEBA 与心跳用 `cmdorigin.Of` 排除指令拉起的进程与连接（`server/internal/ueba/engine.go:259`、`server/internal/beacon/engine.go:222`）。
- 查询视图 `alerts` / `alert_events` 暴露 `command_id`（`server/internal/queryrole/queryrole.go:230`–`241`），AI 组只读视图可排除；资产详情的指令列表按规则汇总（见 [REST API](../07-platform/api.md)）。
- 限制：直接 `kill <pid>` 等看不到环境变量的场景靠规则与失联兜底；核对窗口外（指令结束超过 1 小时的后代）的进程不归属；`sh -c` 原文匹配只适用于宿主机观测的 LXC 形态。

## 6. agent 被停止与失联（`server/internal/liveness`、`rules/*openxdr_agent*`）

拿下主机后先停 agent 是常见动作；只看"多久没心跳"分不开被停、断网与关机。目标是"动了就被看见、看见就高优先级"，不追求挡住 root/管理员。

### 6.1 失联巡视

`Watcher.Run`（`server/internal/liveness/liveness.go:33`–`57`）启动先等满 `SilentAfter`（`AGENT_SILENT_MINUTES`，默认 10 分钟，`server/main.go:1050`），避免 server 重启期间把整片主机误报失联；之后每 `Interval`（1 分钟，`server/main.go:1046`–`1054`）依次执行 `sweep`、`sweepHealth`、`sweepSensorHealth`。

- `sweep`（`server/internal/liveness/liveness.go:59`–`122`）：失联 = 有 `agent_id`、未下线/未停机保留、`silent_since` 为空、`last_seen < now − SilentAfter`；恢复 = `silent_since` 非空且 `last_seen ≥ deadline`。
- 失联主机按最后一份 `collector_health` 的 `stopping` 区分：`stopping` 非空、`shutdown=false` 且 `last_seen − receivedAt ≤ 1 分钟`（`stopFresh`，`server/internal/liveness/stopped.go:24`、`server/internal/liveness/stopped.go:39`–`49`）判"agent 被单独停止"；`shutdown=true` 归入普通失联并在通知中注明关机；没有 `stopping` 或告知之后指令通道又刷过 1 分钟以上心跳的，按普通失联（`server/internal/liveness/stopped.go:39`–`45`）。
- 被停止（`stopped`，`server/internal/liveness/stopped.go:72`–`93`）：先落告警再推送，最后设 `silent_since`。告警 `xdr:agent-stopped`（`server/internal/sigma/engine.go:770`），severity=4，`ts`/`last_ts` 取服务端收到告知时刻 `receivedAt`（防主机调表，`server/internal/liveness/stopped.go:33`–`35`、`server/internal/liveness/stopped.go:51`），正文写发送方、信号、系统状态并提示核对运维意图、维护窗口或平台指令（`server/internal/liveness/stopped.go:103`–`108`）。同一次停止（停止时刻之后已有该规则告警）不重复落，推送失败重试也不重复（`server/internal/liveness/stopped.go:97`–`101`）。推送标题「N 台主机 agent 被停止」。
- 普通失联：推送「N 台主机失联」（关机行注明），推送成功后才写 `silent_since`；推送失败下轮重试（`server/internal/liveness/liveness.go:86`–`105`）。恢复：推送「N 台主机恢复」后清 `silent_since`，中断时长按 `silent_since − SilentAfter` 起算（`server/internal/liveness/liveness.go:107`–`120`）。
- 平台发起的卸载（控制台「卸载 agent」）：平台先把主机下线，之后 agent 停止上报与卸载事件被拒收，不触发 `xdr:agent-stopped`；本机直接卸载仍照常告警（见 [自主响应](../05-response/autonomous-response.md)）。
- `xdr:agent-stopped` 与 `xdr:core-agent-silent` 均列入已知自动化高危例外 `syntheticWatch`（`server/internal/automation/automation.go:142`–`150`），从运维自动化来源来的也照常研判。

### 6.2 停止告知

- agent 收到 SIGTERM/SIGINT（Windows 为 CTRL_C/CTRL_BREAK）时记下发信号方（`agent/src/stop.rs:19`–`64`）；`describe` 读发送方 comm（≤256 字节，控制字符替换为 `?`），发送方是 systemd（pid 1）时查询 `systemctl is-system-running` 与 `is-active shutdown.target`（每条至多 500ms）；`stopping` 为 `stopping` 或 `shutdown.target` 为 `active/activating` 才判 `shutdown=true`，`degraded` 不算关机（`agent/src/stop.rs:67`–`116`、`agent/src/stop.rs:98`、`agent/src/stop.rs:113`）。
- 停止前最后一次健康快照带 `stopping` 字段（`agent/src/main.rs:253`–`262`、`agent/src/health.rs:73`–`82`），平时快照不带；agent 健康上报每 15 秒一次、单次超时 5 秒（`agent/src/health.rs:303`–`316`）。
- server `grpcsvc` 严格校验（`server/internal/grpcsvc/health.go:67`–`83`）：信号只认 `SIGTERM`、`SIGINT`、`CTRL_C`、`CTRL_BREAK`；`atUnixMs` 与 `reportedUnixMs` 相差 ≤ 5 分钟；`senderComm` ≤ 256、`systemState` ≤ 64 且可打印；不合格整份拒绝（`server/internal/grpcsvc/health.go:144`–`158`）。快照另校验 `reportedUnixMs` 与服务端相差 ≤ 5 分钟、组件名与状态枚举、`reason` ≤ 256 且仅 `degraded` 可带、`rebuilds>0` 须有 `reason`（`server/internal/grpcsvc/health.go:114`–`142`）。通过后随 `collector_health` 落 `assets.collector_health`，资产列表接口带 `collectorHealth` 与 `silentSince`（`server/internal/api/api.go:519`–`521`）。

### 6.3 规则联动与平台节点自检

- 规则：`lnx_openxdr_agent_stop`（high，T1562.001/T1489，`rules/lnx_openxdr_agent_stop.yml:31`）、`lnx_openxdr_agent_removal`（high，`rules/lnx_openxdr_agent_removal.yml:25`）、`lnx_openxdr_agent_unit_tamper`（medium，file_event，`rules/lnx_openxdr_agent_unit_tamper.yml:30`）、`win_openxdr_agent_task_stop`（high，`rules/win_openxdr_agent_task_stop.yml:40`）。语料见 `validation/openxdr_agent_tamper.yml`；平台指令拉起的命中由 cmdorigin 挂到指令上，运维停服交研判结合运维意图与维护窗口判断。`systemctl restart`、自动升级、维护重启会在失联阈值内回来，等不到判定。
- 平台节点自检 `selfwatch`（单活，每 1 分钟，`server/main.go:227`–`229`）：跑着 `openxdr-server` 的资产（`containment.RunsServer`）agent 超过 5 分钟未上报判 `xdr:core-agent-silent`（`server/internal/selfwatch/selfwatch.go:38`、`server/internal/selfwatch/selfwatch.go:153`–`181`），severity=4，同一台一小时内只报一次；配了 `SELFWATCH_PATRONI_URL` 时另比对 Patroni 动态配置，变更出 `xdr:control-plane-change`（危险项 5 级、其余 3 级，`server/internal/selfwatch/selfwatch.go:71`–`142`）。两者与失联巡视各自独立。
- 局限：SIGKILL（`kill -9`、`systemctl kill -s KILL`）、Windows 计划任务 `/end` 与 `taskkill /f` 是强杀，收不到信号，没有停止告知，靠命令规则与普通失联兜底；停止告知是 agent 自报，root 可伪造或不发，只用于把失联往"更可疑"方向区分、不用于豁免；规则看不到的手法（改二进制、`chmod -x`、改 `/etc/openxdr/agent.env`）只能靠失联兜底。

### 6.4 采集健康、探针健康与 agent 活性检测

`liveness.Watcher` 除失联外还巡视采集降级与探针状态（`server/internal/liveness/health.go`）：

- **采集健康**（`sweepHealth`，`server/internal/liveness/health.go:108`–`165`）：只看有 agent、未下线/未停机保留、未失联、有 `collector_health` 的资产；快照 `receivedAt` 超过 5 分钟（`healthStale`，`server/internal/liveness/health.go:21`）不评估。问题项（`healthProblems`，`server/internal/liveness/health.go:51`–`98`）：`capabilities` 中状态为 `degraded`/`unavailable` 的组件（带路径、原因、已自动重建次数）、`writeBlocked`、近一小时丢事件（单轮增量 `delta ≥ COLLECTOR_DROP_ALERT`，默认 1000，`server/main.go:1052`；置 `health_dropped_at`，粘滞 1 小时，`dropSticky`，`server/internal/liveness/health.go:24`、`server/internal/liveness/health.go:130`–`140`）、时钟偏差 ≥ 1 分钟（`clockSkewThreshold`，`server/internal/liveness/health.go:27`）。
- 问题集合签名 `signature` 只含问题键（不含重建次数、偏差秒数），存入 `assets.health_problem`；签名变化才推送「N 台主机采集异常」或「N 台主机采集恢复正常」，推送成功后才落标记，失败下轮重试（`notifyChanges`，`server/internal/liveness/health.go:174`–`207`）。
- **探针健康**（`sensorProblems` / `sweepSensorHealth`，`server/internal/liveness/health.go:222`–`279`）：探针没有指令通道心跳，`sensor_health.receivedAt` 超过 5 分钟即判失联；抓包 `unavailable`，或 `degraded` 且存活线程少于总数 / 近一小时丢包超过 0.1%。结果存 `assets.sensor_problem`，与采集异常共用通知标题。
- **agent 活性检测**（`agent/src/collector/liveness.rs`）：给"正常主机必然持续有事件"的通道记最近原始事件时刻，静默到阈值先自检（进程拉起并登记自检 pid、网络回环自连、文件改自检目录文件），自检也看不到就降级并带原因，事件恢复即撤掉（`agent/src/collector/liveness.rs:1`–`30`）。阈值（`agent/src/collector/liveness.rs:55`–`80`）：进程静默 2 分钟自检 / 5 分钟降级；网络 2 分钟 / 10 分钟；文件 10 分钟 / 30 分钟；巡检间隔 30 秒（`agent/src/collector/liveness.rs:84`）。降级后按退避（1、5、15、60 分钟）自动重建采集实例，重建后自检通过即恢复并累计 `recoveries`（`agent/src/collector/liveness.rs:102`–`110`、`agent/src/collector/liveness.rs:152`–`209`）。
- 快照字段 `capabilities.<name>` 含 `path`、`state`、可选 `reason`、`rebuilds`（本轮静默已重建次数，只跟 `reason`）、`recoveries`（本次运行累计恢复次数）（`agent/src/health.rs:24`–`41`、`agent/src/health.rs:255`–`271`）；`grpcsvc` 与 `liveness` 校验/展示见上。控制台 `CollectorHealth` 展示降级原因、重建与恢复次数（`web/src/components/CollectorHealth.tsx:48`）。

## 7. 数据表、接口与配置

### 7.1 数据表

| 表 | 关键字段与约束 | 写入方 |
|---|---|---|
| `process_baselines` | `asset_id`, `exe_path`, `first_seen`；唯一 `(asset_id, exe_path)` | `server/internal/ueba/engine.go:235` |
| `beacon_baselines` | `asset_id`, `flow`, `first_seen`；唯一 `(asset_id, flow)` | `server/internal/beacon/engine.go:316` |
| `trusted_sources` | 见 `server/ent/schema/trustedsource.go:24`–`86`；`origin` 默认 `manual`；部分唯一索引 `(group_id, key_fingerprint, login_user) WHERE origin='auto'`；`pinned`、`evidence`、`notice`、`revoke_cause`、`revoke_incident_id`、`confirmed_at`、`deleted_at` | API 与 `server/internal/automation/sweep.go` |
| `ssh_logins` | 事件 ID 主键，`ts`, `group_id`, `asset_id`, `login_user`, `src_ip`, `auth_method`, `key_fp`, `key_type`, `recorded_at`；索引 `(group_id, ts)`、`(asset_id, ts)`、`(ts)`（`server/ent/schema/sshlogin.go:19`–`40`） | `server/internal/automation/sweep.go:119` |
| `alerts`（新增列） | `command_id`、`automation_id`、`automation_watch`、`healthcheck`（`server/ent/schema/alert.go:28`–`35`），索引 `command_id`、`automation_id` | `server/internal/ingest/processor.go:487`、UEBA/心跳 |
| `assets`（状态列） | `collector_health`、`sensor_health`、`silent_since`、`health_problem`、`sensor_problem`、`health_dropped`、`health_dropped_at`（`server/ent/schema/asset.go:34`–`65`） | `grpcsvc`、`liveness` |
| `settings` | `automation.login_cursor`（登录台账游标）、`archive.beacon.scan`（心跳扫描完成标记） | `automation/sweep.go`、`beacon/engine.go` |

### 7.2 环境变量

| 变量 | 默认 | 含义与源码 |
|---|---|---|
| `UEBA_LEARNING_DAYS` | 7 | 首次出现按资产学习期（`server/main.go:581`） |
| `UEBA_INTERVAL_SECONDS` | 30 | UEBA 扫描间隔（`server/main.go:582`） |
| `BEACON_ENABLED` | 1 | 1 启用外联心跳引擎，0 关闭（`server/main.go:589`） |
| `BEACON_LEARNING_DAYS` | 7 | 心跳学习期，按资产 `first_seen`（`server/main.go:594`） |
| `BEACON_WINDOW_HOURS` | 12 | 心跳统计窗口（`server/main.go:595`） |
| `BEACON_INTERVAL_SECONDS` | 300 | 心跳扫描间隔（`server/main.go:596`） |
| `AGENT_SILENT_MINUTES` | 10 | agent 失联阈值（`server/main.go:1050`） |
| `COLLECTOR_DROP_ALERT` | 1000 | 单轮丢弃事件达到该数判采集异常；0 不看丢事件（`server/main.go:1052`） |
| `SELFWATCH_PATRONI_URL` | 空 | 配置后 selfwatch 比对 Patroni 动态配置（`server/main.go:228`） |
| `AUTOMATION_AUTO_ENABLED` | true | 自动识别总开关，`false` 仍停用与通知（`server/main.go:1064`） |
| `AUTOMATION_AUTO_WINDOW_DAYS` | 7 | 登录规律与告警结论统计窗口（`server/main.go:1065`） |
| `AUTOMATION_AUTO_MIN_DAYS` / `_MIN_LOGINS` | 3 / 20 | 窗口内至少登录天数 / 次数（`server/main.go:1066-1067`） |
| `AUTOMATION_AUTO_AI_BENIGN` | 3 | 无人工误报时至少 AI 良性事件数（`server/main.go:1068`） |
| `AUTOMATION_AUTO_TTL_DAYS` | 30 | 自动识别有效期，1–365（`server/main.go:1069`） |
| `AUTOMATION_AUTO_INTERVAL_SECONDS` | 300 | 识别、续期、停用周期（`server/main.go:1075`） |

除轮询周期外的取值范围由运行参数注册表校验，环境变量越界拒绝启动；轮询周期非正数退回默认（`server/main.go:1075-1078`）。归档闸门读取 `BEACON_LEARNING_DAYS` / `BEACON_WINDOW_HOURS` 按"数值+单位"解析（默认 7d/12h，`server/internal/eventarchive/guard.go:152`–`164`、`server/internal/eventarchive/guard.go:205`）；`BEACON_ENABLED` 目前只在 `server/main.go:589` 判断是否启动引擎，闸门不看它。旧版全量配置表见 [部署手册](../deployment.md)。

### 7.3 查询视图与前端标注

- AI 组只读视图 `alerts` / `alert_events` 带 `command_id`、`automation_id`、`automation_watch`、`healthcheck`（`server/internal/queryrole/queryrole.go:230`–`241`）；`trusted_sources` 视图只含本组条目（`server/internal/queryrole/queryrole.go:199`–`202`）。威胁统计口径排除非例外的已知来源（`(automation_id IS NULL AND NOT healthcheck) OR automation_watch`，见 `Counted()`）。
- 事件列表与事件页标注来源（`server/internal/api/events.go:225`、`web/src/pages/EventsPage.tsx:232`），事件详情告警行带 `automation` / `healthcheck`（`server/internal/api/api.go:102`–`121`），控制台以青色「已知自动化」或橙色「高危例外」标签展示（`web/src/components/AutomationTag.tsx:7`–`34`）。
- 资产列表带 `silentSince`、`collectorHealth`、`sensorHealth`（`server/internal/api/api.go:508`–`570`），前端离线徽标与采集健康组件据此展示。

## 8. 失败策略、边界与已知限制

| 机制 | 失败/边界行为 |
|---|---|
| UEBA | 整轮成功才推进游标；事务失败重读；晚到 >10 分钟漏看；指令进程不入基线；只认 exe 路径 |
| 心跳 | 失败回滚内存 flow、游标不推进；`mine` 防失败批次被跳过；归档标记缺失/指纹不一致按 unknown 拒绝；BEACON_ENABLED=0 时闸门仍看 beacon 项 |
| 已知自动化 | 指纹与网段至少其一；公网来源不自动识别；自动条目在告警判 bad 时立即停用（固定条目同样）；人否决过的不自动加回；识别条件只认登录事实；高危例外不按 severity 阈值；只认 agent 上报事件；网络/DNS 事件无登录归属；`NoticeIdentified` 当前未写入（新识别只落审计） |
| 健康检查 | 只认 docker runtime 与 agent 上报；旧 agent 不打标；认不出不标、照常告警；合成告警不走此路径 |
| 平台指令 | 不盲信标记，须核对指令资产、类型、时间窗（结束后 1 小时）；核对不上照常告警；Windows 不打标；LXC 只认 `sh -c` 原文 |
| 失联 | 启动先等满阈值；通知先于落标记，失败重试；停止告警按停止时刻去重；SIGKILL/强杀无告知；root 可伪造告知；被停止/关机/普通失联三分口径 |
| 采集健康 | 快照过期不评估；签名不变不重复推送；丢弃数重启归零从零起算；推送成功才落标记 |
| agent 活性 | 静默才自检，自检进程/连接/文件只在 agent 内识别、不上报；重建先停旧再起新；`rebuilds` 不改变通知签名避免刷屏；`recoveries` 展示在采集健康页 |

## 9. 源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/ueba/engine.go` | 首次出现扫描、路径规范化、学习期、基线+告警事务、指令排除 |
| `server/internal/beacon/beacon.go` | 心跳规律判定 `Periodic`、公网过滤、flow 身份与详情文案 |
| `server/internal/beacon/engine.go` | 心跳增量扫描、内存窗口、基线唯一索引、重试回滚、归档扫描标记 |
| `server/internal/automation/automation.go` | `login_session` 解析、`Source.Matches`、`Of`、`Watch`/`KnownCritical`、`Counted`、`Healthcheck`、条件规范化 |
| `server/internal/automation/sweep.go` | 自动识别主循环：收登录台账、评估、停用、新建/续期、通知 |
| `server/internal/automation/auto.go` | 自动识别配置与默认值、`Assess`、结论分类、原因判定、网段/内网判断 |
| `server/internal/cmdorigin/cmdorigin.go` | 指令标记核对、`Linger`、宿主机观测 LXC 的 `sh -c` 追溯 |
| `server/internal/liveness/liveness.go` | 失联/恢复巡视与通知 |
| `server/internal/liveness/stopped.go` | 停止告知判定、`xdr:agent-stopped` 告警与去重 |
| `server/internal/liveness/health.go` | 采集健康、丢事件、时钟偏差、探针健康巡视与通知 |
| `server/internal/selfwatch/selfwatch.go` | 平台节点 agent 失联与 Patroni 动态配置变更 |
| `server/internal/ingest/processor.go` | 告警来源归属、去重指纹、`alerts` 字段写入（`server/internal/ingest/processor.go:331`–`546`） |
| `server/internal/ingest/temporal_alert.go`、`auth_sequence.go`、`lateral_spray.go` | 时序/爆破/横向喷洒的指令与已知来源核对 |
| `server/internal/grpcsvc/health.go` | 采集健康快照与停止告知校验 |
| `server/internal/api/trustedsources.go` | 可信来源 REST API、候选解释、告警/事件来源标注 |
| `server/internal/queryrole/queryrole.go` | 组只读视图（含 `alerts`、`trusted_sources`） |
| `server/ent/schema/processbaseline.go`、`beaconbaseline.go`、`trustedsource.go`、`sshlogin.go`、`alert.go`、`asset.go` | 行为基线相关表结构 |
| `agent/src/collector/sshsession.rs` | SSH 登录会话归属（审计会话号关联） |
| `agent/src/collector/liveness.rs`、`health.rs` | 采集活性自检/重建/恢复与健康快照 |
| `agent/src/collector/container.rs`、`mod.rs` | docker HEALTHCHECK 识别、进程/指令/登录打标、周期折叠 |
| `agent/src/collector/periodic.rs` | 周期行为折叠与健康检查键 |
| `agent/src/stop.rs`、`respond/exec.rs` | 停止告知、指令环境变量 |
| `rules/lnx_openxdr_agent_*.yml`、`rules/win_openxdr_agent_task_stop.yml` | agent 停用/卸载/unit 篡改/计划任务规则 |
| `validation/openxdr_agent_tamper.yml` | agent 被停、被卸、unit 被改的验证语料 |
| `web/src/pages/TrustedSourcesPage.tsx`、`web/src/components/AutomationTag.tsx`、`web/src/components/CollectorHealth.tsx` | 控制台已知自动化页、来源标签、采集健康展示 |
