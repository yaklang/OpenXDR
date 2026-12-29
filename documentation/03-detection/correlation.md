# 关联引擎与跨主机攻击

`server/internal/correlate` 是 OpenXDR 降噪链路的"组织层"：它周期性地把尚未归属的告警（`alerts.incident_id IS NULL`）聚合成 `incidents`，并用事件图（`incidents.graph`）保存主机、进程、连接、文件与告警之间的关系。它位于检测主链路之后、AI 研判与通知之前；跨容器、跨主机、跨组的攻击能否成为一条可读的攻击故事，主要由这里决定。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[检测与降噪主链路](pipeline.md)、[AI 事件研判](triage.md)、[通知与待复核汇总](notify.md)、[复核口径与自动结案](closure.md)、[事件模型](../01-overview/events.md)、[资产图谱](../06-assets/asset-map.md)、[自主响应](../05-response/autonomous-response.md)。

## 1. 总览

### 1.1 组件与职责

`correlate.Engine` 只有一组字段（`server/internal/correlate/engine.go:42-57`），由 `server/main.go` 装配并以单活任务运行：

| 字段 | 含义 | 环境变量与默认值 |
|---|---|---|
| `DB` / `SQL` | ent 客户端与原始 `*sql.DB`（后者传给认证未得手重开逻辑） | 代码注入 |
| `Rules` | `sigma.Catalog`，用于规则标题、`automation.KnownCritical` / `automation.Watch` 判定 | 代码注入 |
| `Window` | 同桶时间窗、横向回看窗 | `CORRELATE_WINDOW_MINUTES`，默认 `30` 分钟（`server/main.go:600`） |
| `Interval` | 批次周期 | `CORRELATE_INTERVAL_SECONDS`，默认 `10` 秒（`server/main.go:601`） |
| `MaxGraphNodes` | 单个事件图节点上限 | `CORRELATE_MAX_GRAPH_NODES`，默认 `500`（`server/main.go:602`） |
| `RecurSpan` | 复发并回的最长跨度（从 incident 创建起算），`0` 关闭 | `CORRELATE_RECUR_HOURS`，默认 `24` 小时（`server/main.go:603`） |
| `RecurCoarse` | 进程类告警是否允许粗键复发 | `CORRELATE_RECUR_COARSE`，默认 `1`（开启）（`server/main.go:604`） |

装配代码在 `server/main.go:595-607`：`go cluster.RunLeader(ctx, db, "correlate", correlator.Run)`，即集群中同一时刻只有一个节点执行关联批次；多节点并发由 PostgreSQL 事务与单活租约保证。

### 1.2 周期、批处理与事务

- `Run` 用 `time.NewTicker(e.Interval)` 驱动，每轮调用 `batch(ctx)`；批次失败只记日志 `关联批次失败`，下一轮继续（`server/internal/correlate/engine.go:59-72`）。
- 每轮分两批、各自一个事务：先归并第一方告警（最多 500 条），再归并带 `integration_id` 的告警（第三方连接器或 AV 扫描集成，最多 200 条）。两批名额分开，连接器积压再多也不推迟第一方（`server/internal/correlate/engine.go:74-91`）。
- 每批对 `errIncidentClosed` 最多重试一次：该批事务回滚后重跑（`server/internal/correlate/engine.go:93-102`）。`errIncidentClosed` 表示更新 incident 时 `WHERE status IN ('open','triaged')` 命中 0 行，即并发被结案或改状态（`server/internal/correlate/engine.go:383-419`）。
- 每批在一个 ent 事务内完成：第一方批开头执行 `closurereview.ReopenContained`（连接器批不执行），查询待归属告警，执行 `attemptoutcome.ReopenForPendingAlerts`，逐条归属、建图、更新 incident，最后写 `incidentstate` 联动事件并提交（`server/internal/correlate/engine.go:104-152`、`server/internal/correlate/engine.go:374-429`）。
- 待归属告警查询：`incident_id IS NULL`、`command_id IS NULL`、`automation.Counted()`，再按 `integration_id` 是否为空分批，按 `ts ASC, id ASC` 排序（`server/internal/correlate/engine.go:140-146`）。`automation.Counted` 的语义是"不是可信自动化、不是容器健康检查，或属于高危例外 `automation_watch`"（`server/internal/automation/automation.go:217-220`）；因此平台指令告警与普通可信自动化/健康检查告警不进关联，高危例外照常进。
- 批次内的归属状态（桶锚点、批内已归属告警、事件图、标题/级别、证据与升级标记、批内复发缓存等）只活在当前批次（`server/internal/correlate/engine.go:157-201`）；跨批次通过数据库回查保持同一口径。测试 `campaign_integration_test.go` 对每个场景分别跑"每条告警一批"和"全部一批"两种边界，断言结论一致（`server/internal/correlate/campaign_integration_test.go:20-21`、`server/internal/correlate/campaign_integration_test.go:85-89`）。

### 1.3 一次批次的处理步骤

```
ReopenContained（最近 7 天 ai_review 结案的已遏制事件，仅第一方批）
  → 取未归属告警（第一方批最多 500 条，连接器批最多 200 条；按 ts, id 升序）
  → ReopenForPendingAlerts（认证未得手结案的新告警重开）
  → 逐条告警：
      计算归属桶 correlationBucket、高危标记 high、复发键 recurKeys
      按优先级寻找已有 incident（血缘 → 受害方横向 → 批内同桶窗 → 库内同桶窗
                              → 批内复发 → 库内复发 → 源主机侧横向）
      找不到则新建 incident（graph={}，标题=告警标题 @ 主机名）
      更新最高级别/标题/升级标记/窗口锚点/新证据与升级标记/批内缓存
      attach 告警到事件图；有 lateralFrom 时补 lateral 边
  → 对每个 incident：告警挂 incident_id、保存图、写 evidence_at/urgent_at、
     标题、清 notified_at，写 incidentstate 联动事件
```

`ReopenContained` 只处理最近 7 天内 `status=closed` 且 `resolution_source=ai_review` 的事件，按锚点实体或新增告警判断是否重开（`server/internal/closurereview/contained_evidence.go:191-257`）；`ReopenForPendingAlerts` 按待归属告警中的 IP 点查 `auth_attempt_closures`，在 7 天窗口内重开认证未得手结案，连接器告警不触发重开（`server/internal/attemptoutcome/closer.go:720-788`）。

## 2. 归属桶与高危判定

### 2.1 归属桶（`correlationBucket`）

桶决定"时间窗内什么算同一个故事"，与库内回查谓词 `bucketScope` 同口径（`server/internal/correlate/window.go:45-90`）：

| 告警情形 | 桶键 | 说明 |
|---|---|---|
| 平台自身规则（`xdr:control-plane-change`、`xdr:core-agent-silent`、`xdr:audit-tamper`） | `selfwatch\|<规则>\|<资产或 nil>` | 独立分桶，不混进宿主机日常运维（`server/internal/correlate/window.go:39-54`） |
| 有 `asset_id` | `<资产>\|<container.uid>` | 容器取事件的 `container.uid`，宿主机自身为空串；同一宿主机不同容器互不撑腰（`server/internal/correlate/window.go:25-37`、`server/internal/correlate/window.go:55-57`） |
| 无资产且 `integration_id` 非空（连接器告警） | `connector\|<集成 ID>\|<metadata.correlation_scope>` | 归并范围由平台入库时写入；缺失时用告警自身 ID，各自成单，不进 `unknown` 桶（`server/internal/correlate/window.go:58-60`、`server/internal/correlate/connector.go:13-28`） |
| 无资产且 `source=suricata` | `suricata\|<metadata.suricata_scope>` | `suricata_scope` 为空时退化为 `suricata\|<alert_id>`，即该条告警自成一桶（`server/internal/correlate/window.go:61-63`、`server/internal/correlate/suricata.go:9-24`） |
| 其余无资产告警 | 全局 `unknown` 桶（`uuid.Nil.String()`） | 除 Suricata 与连接器外的来源共用（`server/internal/correlate/window.go:64`） |

`bucketScope` 在数据库侧复现同一分组：有资产的按 `asset_id` 与 `inContainer(containerOf(al))` 过滤；`inContainer` 用 `(event_id, ts)` 点查 `events.raw->'container'->>'uid'`，利用 events 按天分区只碰一个分区；无事件或时间对不上的合成告警按宿主机算（`server/internal/correlate/window.go:67-105`）。Suricata 无资产桶用 JSON 路径 `metadata.suricata_scope` 等值过滤（`server/internal/correlate/window.go:84-88`）。连接器无资产桶按集成与 `metadata.correlation_scope` 过滤，并限定 `ts <= al.Ts + Window`：连接器事件可以晚到几天，不把旧事并进今天的 incident（`server/internal/correlate/window.go:79-83`）。

### 2.2 高危与"有意义告警"

- **高危（`high`）**：`severity >= 4` 或 `automation.KnownCritical` 为真（`server/internal/correlate/engine.go:209`）。`KnownCritical` 只认确知高危：`intel:` 前缀、`syntheticWatch` 中列名的合成规则（含 `xdr:internal-lateral-spray`、`xdr:bruteforce-success`、`xdr:control-plane-change`、`xdr:core-agent-silent`、`xdr:agent-stopped`、`xdr:audit-tamper`、`xdr:new-ssh-key`），以及规则库中带高危战术/技术且未被低中危常规豁免的规则；查不到的规则不算高危（`server/internal/automation/automation.go:120-176`）。
- **高危不被吸收**：高危告警经血缘、横向、时间窗并入时，不挂到 AI 当前结论为 `benign` 的 incident（`server/internal/correlate/engine.go:247-267`、`server/internal/correlate/window.go:129-131`）；复发只认精确键，不按粗键（`server/internal/correlate/engine.go:226-230`）。精确实体的复发仍可并回良性 incident——同一 IOC/同一命令行是 AI 看过的同一件事。
- **"有意义告警"（`renews`）**：`severity >= 3` 或 `KnownCritical`，用于推进时间窗锚点（`server/internal/correlate/engine.go:165-179`）。低危重复只并入、不续期，避免健康检查、巡检噪声把 incident 拖成"黑洞"。连接器告警不给含第一方告警的 incident 续期（`hasOwn`），只给纯连接器的续期，否则它能一直挂在第一方事件上反复引发重研判。
- **`Watch` 与 `KnownCritical` 的区别**：`urgent` 判定使用 `automation.Watch`（查不到的规则按高危兜底），`high` 判定使用 `automation.KnownCritical`（查不到的规则不算高危）；两者见 `server/internal/automation/automation.go:152-176`。

## 3. 关联优先级与机制

每条告警按下面的顺序寻找归属；前面的机制成功即停止，失败（含查询错误）继续下一个，全部落空则新建 incident（`server/internal/correlate/engine.go:244-285`）。

| 顺序 | 机制 | 入口 | 是否跨时间窗 | 关键约束 |
|---|---|---|---|---|
| 1 | 进程血缘 | `findByLineage`（`server/internal/correlate/engine.go:496-529`） | 是 | 最多上溯 `maxLineageDepth = 16` 层（`server/internal/correlate/engine.go:33-34`） |
| 2 | 受害方横向 | `lateralSource` + `findPeer`（`server/internal/correlate/window.go:164-220`） | 窗内 `Window` | 允许跨组；源主机 incident 取窗内最高级别未结案、非良性 |
| 3 | 批内同桶缓存 | `windows[bucket]`（`server/internal/correlate/engine.go:254-255`） | 窗内 | 与库内 `findWindow` 同口径 |
| 4 | 库内同桶时间窗 | `findWindow`（`server/internal/correlate/window.go:107-149`） | 窗内 | 每次最多比对 200 条告警（`server/internal/correlate/window.go:22-23`） |
| 5 | 批内复发缓存 | `byEntity`（`server/internal/correlate/engine.go:258-259`） | `RecurSpan` | 需 `RecurSpan > 0` 且有资产/实体键 |
| 6 | 库内复发 | `findRecurrence`（`server/internal/correlate/recur.go:164-191`） | `RecurSpan` | 每次最多比对 100 条候选（`server/internal/correlate/recur.go:18-20`） |
| 7 | 同一网站的外部告警 | `findSite`（`server/internal/correlate/engine.go:262-263`） | `RecurSpan` | 只用于没认出资产、带网站名的 `ext:` 告警，见 3.9 |
| 8 | 源主机侧横向 | `findByLateral`（`server/internal/correlate/engine.go:531-570`） | 窗内 | 仅同组；仅前面几步都落空时查 |

### 3.1 进程血缘（`findByLineage`）

- 要求告警挂有事件且 `parent_process_guid` 非空；从父进程 GUID 开始逐级上溯（`server/internal/correlate/engine.go:498-505`）。
- 每一级先查"该 GUID 的进程自己触发过告警、且该告警已归属 `open/triaged` incident"；找到即返回该 incident。中间进程没触发过告警也能继续上溯，因为会查询 `process_guid = 当前 GUID` 且 `parent_process_guid` 非空的事件，取它的父 GUID（`server/internal/correlate/engine.go:506-527`）。
- 超过 16 层或无事件/无父 GUID 返回 `errNoLineage`；`high` 告警找到的 incident 若为 `benign` 则跳过（`server/internal/correlate/engine.go:247`）。
- 边界：中间进程查询 `First(ctx)` 未指定排序；同一 `process_guid` 存在多条事件时取哪一条由数据库决定（`server/internal/correlate/engine.go:520-526`）。

### 3.2 受害方横向（`lateralSource` + `findPeer`）

**源主机识别**（`server/internal/correlate/window.go:201-220`）：

- 内部横向喷洒合成告警（`xdr:internal-lateral-spray`）的源头就是告警所在主机自己（`server/internal/correlate/window.go:208-210`）。
- 其余告警取事件的对端地址 `authfields.PeerIP`：class 3002 与 100001 取 `src_endpoint.ip`（经 `SourceIP` 归一化），class 4001 仅在 `connection_info.direction == "inbound"` 时取 `src_endpoint.ip`（`server/internal/authfields/source_ip.go:72-91`）。
- 用 `addressOwners` 建立"唯一属主地址 → 资产"表：多台主机共用的地址（如 docker 网桥 `172.17.0.1`）被标记为 shared 并删除，不认；地址经 `authfields.CanonicalIP` 归一（去 zone、Unmap、排除未指定/组播/广播）（`server/internal/correlate/window.go:222-244`、`server/internal/authfields/source_ip.go:13-23`）。
- 源资产必须存在且不等于本告警资产。
- 连接器告警不作受害方证据：这一步会跨组并案，而连接器只对自己的授权组负责（`server/internal/correlate/window.go:200-207`）。

**源主机 incident 选取**（`findPeer`，`server/internal/correlate/window.go:164-199`）：

- 在 `[at - Window, at]` 内、源资产上的、已归属 `open/triaged` 且 `ai_verdict->>'verdict' <> 'benign'` 的告警中，按 `severity DESC, ts DESC` 取第一条，返回其 incident（`server/internal/correlate/window.go:181-194`）。
- 批内尚未落库的候选由 `byPeer` 提供（`server/internal/correlate/engine.go:312-314`），过滤时间窗与良性后，按"级别更高、同级更新"比较，与库内结果取更优者（`server/internal/correlate/window.go:172-198`）。
- **不按容器分桶**：容器内连接是采集盲区，受害方只看得到宿主机地址，源头可能是主机上任一容器；按级别挑避免宿主机长期巡检噪声盖过同时段的攻击（`server/internal/correlate/window.go:164-166`）。

**横向边与标记**：若源资产不是本告警资产，`lateralFrom = src`，稍后在图上添加 `asset:<源> → asset:<受害>` 的 `lateral` 边（`server/internal/correlate/engine.go:249-253`、`server/internal/correlate/engine.go:366-370`）。跨组同样成立：`addressOwners` 不按组过滤。

### 3.3 同桶时间窗（批内缓存 + `findWindow`）

- 窗口锚点是"有意义的告警"或 incident 的第一条告警；批内只对非 `xdr:internal-lateral-spray` 告警维护锚点，换 incident 时清空锚点；只有 `fresh`（新建 incident 的第一条）或 `renews(al)` 才推进锚点（`server/internal/correlate/engine.go:297-311`）。
- 批内判定：`al.Ts` 不早于锚点且 `al.Ts.Sub(anchor) <= Window`，且非"高危 + 良性 incident"（`server/internal/correlate/engine.go:254-255`）。
- 库内 `findWindow`：取同桶、非 `xdr:internal-lateral-spray`、`ts >= al.Ts - Window`、已归属 `open/triaged` 的告警，按 `ts DESC` 最多 200 条；逐条向前：
  - 高危且 incident 为良性 → 跳过；
  - 该告警满足 `renews` → 返回其 incident；
  - 否则若 incident 第一条告警不早于 `since`（`startedSince` 查询该 incident 是否有 `ts < since` 的告警，查询失败按否算）→ 返回其 incident；
  - 否则继续；都不满足返回 `errNoWindow`（`server/internal/correlate/window.go:107-155`）。
- 200 条上限是保守取舍：一个桶半小时内超过 200 条告警时，更早的锚点看不到，按新建处理，不会错并（`server/internal/correlate/window.go:22-23`）。
- 批内缓存与库内回查同口径，使批次边界不改变关联语义（`server/internal/correlate/engine.go:154-156`）。

### 3.4 复发归并（`recurKeys` + `findRecurrence`）

**实体键**（`server/internal/correlate/recur.go:24-105`）：同一资产、同一规则下"同一件事又来了"的判定。无事件返回空键，空键不并。

| 事件类别 | 精确键 `exact` | 备注 |
|---|---|---|
| 规则 ID 以 `intel:` 开头 | `"ioc"` | 情报规则的 `rule_id` 自带 IOC，规则相同即实体相同 |
| class 4003 DNS | `query.hostname` 小写 | 取不到为空 |
| class 4001 网络 | `dst_endpoint.ip`；`direction == "inbound"` 时取 `src_endpoint.ip` | 入站 src 是对端；出站与 sensor 对端在 dst |
| class 1001 文件 | `file.path` | |
| class 1007 进程 | `<用户>\|<父进程映像>\|<映像>\x00<完整命令行>` | 映像按 `normPath` 归一；用户取 `event.Username` |
| 其它/无实体 | 空串 | 不做复发归并 |

- 所有非空键前都拼接容器前缀 `<container.uid>\|<container.name>\|`：容器是独立主机（如 PVE 上的 LXC），同机不同容器不并（`server/internal/correlate/recur.go:100-104`）。
- `normPath`：Windows 盘符路径转小写；`/bin/`、`/sbin/`、`/lib/`、`/lib64/` 前缀改写为 `/usr`（merged-usr 归一）（`server/internal/correlate/recur.go:147-158`）。
- **粗键 `coarse`**（`server/internal/correlate/recur.go:107-120`）：仅进程类告警有。粗键去掉命令行，由"执行用户 + 父进程映像 + 映像"组成；映像是解释器/命令包装器时不给粗键（返回空）；`xdr:new-process` 的粗键再去掉映像，只保留"用户 + 父进程映像"（`server/internal/correlate/recur.go:112-120`）。
- **解释器/包装器名单**：shell（`sh/bash/dash/zsh/ksh/busybox` 等）、脚本语言（`python/perl/ruby/node/php/lua/awk` 等）、Windows 脚本宿主与代理（`powershell/pwsh/cmd/wscript/cscript/mshta/rundll32/regsvr32/msiexec/wmic`）、命令包装器（`env/timeout/nohup/sudo/su/doas/setsid/xargs/nice/chroot/nsenter/unshare/flock/watch/script/time/ssh` 等）；比较前去掉 `.exe` 与尾部版本数字点（如 `python3.12 → python`）（`server/internal/correlate/recur.go:122-145`）。
- **配置开关**：`CORRELATE_RECUR_COARSE=0` 时所有粗键置空；高危告警强制禁用粗键（`server/internal/correlate/engine.go:211-230`）。
- **批内缓存**：`byEntity[entity]` 与 `byEntity[coarseEntity]` 记录批内最近归属的 incident；命中条件 `al.Ts.Sub(cached.CreatedAt) <= RecurSpan`；仅当 `RecurSpan > 0` 时写入缓存（`server/internal/correlate/engine.go:258-259`、`server/internal/correlate/engine.go:349-357`）。
- **库内回查 `findRecurrence`**（`server/internal/correlate/recur.go:164-191`）：要求 `RecurSpan > 0`、有资产、精确键非空；查同资产、同规则、`incident` 为 `open/triaged` 且 `created_at >= al.Ts - RecurSpan` 的告警，按 `ts DESC` 最多 100 条；逐条重算 `recurKeys`，`k == key` 或（`coarse != ""` 且 `c == coarse`）即返回。已结案 incident 不重开；候选超过 100 条比不到则新建。
- **新证据判定 `seenIn`**（`server/internal/correlate/recur.go:193-212`）：只看精确键——粗键并进来的是同类另一件事（命令行不同、新冒出的程序），要重新研判。

### 3.5 源主机侧横向（`findByLateral`）

只在前面六步都失败时调用，用于"本机没有故事可归、但源主机侧连接记录显示别的主机连过来"的场景（`server/internal/correlate/engine.go:264-267`、`server/internal/correlate/engine.go:531-570`）：

- 要求本机资产存在；取同组其它资产（本机无组则取 `group_id IS NULL` 的资产）作为候选对端；**只在同组内找**，跨组横向只认受害方证据（`server/internal/correlate/engine.go:535-547`）。
- 对本机资产的每个 IP，在 `[al.Ts - Window, al.Ts]` 内查候选对端资产的事件，条件 `conn_tuple` 包含 `">" + ip + ":"`，按 `ts DESC` 最多 5 条（`server/internal/correlate/engine.go:548-559`）。
- 对每条事件的归属资产调用 `findPeer`（对端 incident 取法同受害方横向）；命中即返回 incident 与对端资产，用于画 `lateral` 边（`server/internal/correlate/engine.go:563-568`）。
- 目的端匹配依赖 `conn_tuple` 的 `>` 方向约定；未命中、查询错误或对端没有 open incident 时返回 `errNoLateral`（`server/internal/correlate/engine.go:535-537`、`server/internal/correlate/engine.go:569`）。

### 3.6 Suricata 告警分桶

- Suricata 信封在 `metadata.suricata_scope` 写入 `<group_id>\|<observer>\|<attacker>`，`PartitionKey` 为 `suricata\|<scope>`（`server/internal/ingest/suricata.go:17-34`）。
- 无资产的 Suricata 告警按该 scope 分桶；同一组、同一探针、同一攻击方地址的告警落进同一桶，不会混入全局 `unknown` 桶。`suricata_scope` 为空时 `externalScope` 返回告警自身 ID，即每条自成一桶（`server/internal/correlate/suricata.go:9-24`）。
- 有资产的 Suricata 告警与端点告警一样按 `<资产>\|<容器>` 分桶；`suricataHit` 在接收时间距事件不超过 5 分钟时，按当前 IP 租约唯一匹配两端资产，否则不归属；规则标了 `target` 时只归属该端（`server/internal/ingest/suricata.go:36-70`）。
- 测试覆盖：HTTP 告警与端点告警归入同一 incident，重传不重复（`server/internal/correlate/suricata_integration_test.go:28-83`）；东西向告警两端各一条也在同一批经横向归入同一 incident（`server/internal/correlate/suricata_integration_test.go:85-120`）。
- 标题：`suricata:` 与 `ext:` 前缀规则的告警标题取 `alert.Detail` 并压成一行（前者由 `suricataHit` 写入 `signature（gid/sid/rev）`，后者是连接器报来的标题，`server/internal/correlate/connector.go:73-79`），其余取 `Rules.TitleOf`，查不到用 `rule_id`（`server/internal/correlate/suricata.go:26-31`、`server/internal/ingest/suricata.go:57`、`server/internal/correlate/engine.go:623-628`）。

连接器告警认出资产后与端点告警一样按 `<资产>\|<容器>` 分桶，可以并进同一 incident；没认出的按 2.1 的连接器桶归并，同一集成、同一发起方的告警落在一起，同一网站上的同一条规则再按 3.9 归并。

### 3.7 跨组可见性与联动事件

- 受害方横向允许跨组，但关联不扩大可见范围。告警归哪个组只有一个口径：有资产的跟着资产当前的组，没有资产的用告警自带的 `group_id`（目前只有连接器告警有），两样都没有才算未归属；资产未分组时不回退到 `group_id`（`server/internal/alertscope/scope.go:16-33`）。REST 作用域 `scope.incident()` 要求 incident 至少有一条告警，且**全部告警**都归在用户可访问的组内；有一条未归属或属于别组，非 admin 用户就看不到该 incident（`server/internal/alertscope/scope.go:35-38`、`server/internal/api/scope.go:89-96`、`server/internal/api/scope.go:98-113`）。
- 列表/详情展示的 `group_id` 取该 incident 最早一条带资产或 `group_id` 的告警的组（`server/internal/api/api.go:622-665`）；`incidentstate` 联动事件记录所有告警归属组的去重列表（`server/internal/incidentstate/events.go:40-70`）。
- 会话/联动的归属检查同样按组重查（`server/internal/agentchat/subjects.go:259`）。外部联动订阅与工单可见性沿用同一"覆盖全部告警"口径（见 [外部系统集成](../07-platform/integrations.md)）。

### 3.8 合成告警与跨主机 campaign

当前没有独立的 `campaign` 表、`risk_score` 字段或攻击活动聚合层；跨主机 campaign 由"受害方横向 + 合成告警"在 incident 层表达。`syntheticWatch` 列名的平台合成规则见 `server/internal/automation/automation.go:141-150`；与关联直接相关的是：

| 规则 ID | 产生位置 | 级别 | 关联行为 |
|---|---|---|---|
| `xdr:internal-lateral-spray` | `server/internal/ingest/lateral_spray.go`（入库处理器调用点 `server/internal/ingest/processor.go:388-394`） | `5`（`server/internal/ingest/lateral_spray.go:77`） | 落在源主机、不挂事件；`lateralSource` 把源头视为源主机自身，经 `findPeer`/时间窗并进源主机 incident；不作时间窗锚点（`server/internal/correlate/engine.go:299`、`server/internal/correlate/window.go:114`） |
| `xdr:bruteforce-success` | 入库处理器（爆破得手回查） | `5`（见 [检测主链路](pipeline.md)） | 列入 `syntheticWatch`，按高危处理 |
| `xdr:new-process` | `server/internal/ueba` | 规则定义见 `server/internal/sigma/engine.go:750-751` | 低危合成告警，粗键特殊（`server/internal/correlate/recur.go:107-120`） |
| `xdr:control-plane-change` / `xdr:core-agent-silent` / `xdr:audit-tamper` | 平台自身监控 | 见各包 | `platformSelfRule` 独立桶（`server/internal/correlate/window.go:39-43`） |
| `xdr:agent-stopped`、`xdr:new-ssh-key` | liveness / sshkeys 等 | 见各包 | 列入 `syntheticWatch`，来自可信来源仍进关联 |

**内部横向喷洒（`xdr:internal-lateral-spray`）**（`server/internal/ingest/lateral_spray.go:19-117`）：

- 触发证据：一条事件的对端地址（`authfields.PeerIP`）唯一属于另一台纳管主机（`addressOwner` 要求 `assets.ip_addrs ? $ip` 恰好 1 条，`server/internal/ingest/lateral_spray.go:119-138`），且本机资产非空、源不是本机；事件要么产出了计入关联的告警（`alerted`），要么是 class 3002 登录失败（`status_id=2`）；平台指令、已知自动化、容器健康检查来源的登录不计；syslog 不认证发送方，其事件照常出告警但不作喷洒证据（`server/internal/ingest/lateral_spray.go:37-56`、`server/internal/ingest/lateral_spray.go:140-148`）。
- 证据写入 `lateral_evidence(event_id, src_asset, victim_asset, ts, src_ip)`，`ON CONFLICT DO NOTHING`；每次写入顺手删除同一源主机 24 小时前的证据；同一源主机在事务锁 `lateral-spray\|<src_asset>` 下串行（`server/internal/ingest/lateral_spray.go:30-35`、`server/internal/ingest/lateral_spray.go:57-66`）。
- 阈值：以触发事件为终点回看 **60 分钟**，不同受害主机 **≥ 3 台**（常量，不开配置）；同时要求不被抑制（`server/internal/ingest/lateral_spray.go:30-35`、`server/internal/ingest/lateral_spray.go:67-74`）。
- 告警：`rule_id=xdr:internal-lateral-spray`、severity=5、落在源主机、**不挂事件**（避免把别组受害方事件原文带进源主机所在组）；detail 列出"首次达到阈值前 60 分钟以来"的受害主机地址与次数，只列地址不列主机名（`server/internal/ingest/lateral_spray.go:75-117`）。
- 回放断言：2026-11-02 Prowl 事件中，dev-2 的第一条失败触发唯一一条喷洒告警；后续 00:22 的两台受害主机累加计数，最终 `count=14`、detail 列出 5 台主机地址（`server/internal/correlate/campaign_replay_integration_test.go:244-268`）。喷洒告警也进入自主响应的确定性信号（见 [自主响应](../05-response/autonomous-response.md)）。

### 3.9 同一网站的外部告警（`findSite`）

公网扫描的访客各来一两次，来源各不相同。只按发起方归并时，同一网站上的同一条规则每来一个访客就开一起事件，而这类事件没有主机可查，研判也说不出更多。

- **适用**：没有资产、规则 ID 以 `ext:` 开头、事件带 `metadata.site_scope`（组、集成与网站名，平台入库时写入）的告警（`server/internal/correlate/site.go:24-36`）。没有网站名的只按 2.1 的发起方范围归并。
- **先看来源，再看网站**：同一发起方在时间窗内的告警仍先归在一起，不论网站和规则；时间窗里没有的才按网站找。
- **并回**：这类告警新开事件时，把组、集成、规则与网站的摘要写进 `incidents.site_key`、告警时刻写进 `site_ts`，之后不再改（`server/internal/correlate/site.go:39-42`）。后来的告警找 `site_key` 相同的 `open/triaged` 事件，要求本条不早于 `site_ts`、相隔不超过 `RecurSpan`；有几起时取 `site_ts` 最近的（`server/internal/correlate/site.go:47-61`）。经来源时间窗并进来的别的网站不会再把后来的访客带进去，补报的旧告警也不会改变事件是谁开的。`CORRELATE_RECUR_HOURS=0` 时不生效。
- **窗口**：有 `site_ts` 的事件，不续期的低危告警以它为窗口起点，补报的更早告警不改变起点；批内与库里回查口径相同（`server/internal/correlate/engine.go:303-305`、`server/internal/correlate/window.go:137-141`）。
- **高危不并进良性**：来源可能是另一个人，所以与精确实体的复发不同，高危告警不并进 AI 已判 `benign` 的事件。写回时再核一次，选定之后被并发改判良性的整批回滚重来（`server/internal/correlate/engine.go:283-285`、`server/internal/correlate/engine.go:387-389`）。
- **新证据**：事件里已有这条规则在这个网站上同级或更高的告警，再来不算新证据；级别升高、第一次打到别的网站仍算（`server/internal/correlate/site.go:66-77`）。 并进来时事件正在研判的，高危告警也记为新证据：这一轮没看到它，研判完再看一遍（`server/internal/correlate/engine.go:411-419`）。
- **网站名可伪造**：它多半取自访客写的 Host 头。乱写网站名只会各开各的，与不归并时一样；照着真网站名写则并进那个网站的事件，告警条数与来源都还在。

## 4. 事件图（`incidents.graph`）

### 4.1 结构与节点/边

`incidents.graph` 是 JSONB，Go 结构见 `server/internal/correlate/graph.go:5-60`：`nodes[{id,type,label}]`、`edges[{from,to,rel}]`、`overflow`（节点触顶后未进图的告警数）。`parseGraph` 解析失败返回空图；`raw()` 保证 `nodes`/`edges` 序列化为 `[]` 而非 `null`；`ensureNode` / `ensureEdge` 按 ID / (from,to,rel) 去重。

实际节点类型与边类型（`server/internal/correlate/engine.go:572-739`；`server/internal/correlate/graph.go:5-7` 的注释只列了早期类型，以 `eventNode` 为准）：

| 元素 | ID / 标签 | 生成规则 |
|---|---|---|
| `asset` 节点 | `asset:<asset_id>`，标签为 hostname（缺失时 `unknown`） | 告警有 `asset_id` 时创建（`server/internal/correlate/engine.go:579-587`） |
| `alert` 节点 | `alert:<alert_id>`，标签为 `alertTitle(al)` | 每条告警创建（`server/internal/correlate/engine.go:589-590`） |
| `process` 节点 | `process:<process_guid>`；标签 `name (pid)`，容器内前缀 `容器名/` 或 `runtime uid/` | 端点事件的进程节点；父进程节点同规则（`server/internal/correlate/engine.go:601-608`、`server/internal/correlate/engine.go:715-739`） |
| `connection` 节点 | `conn:<conn_tuple>`（无五元组时 `event:<event_id>`）；标签优先 `DNS <hostname>`，其次 TLS SNI、`dst hostname:port`、`dst ip:port`，兜底 `connection` | class 4001/4003、`source=suricata` 或带端点的连接器 2004（`server/internal/correlate/engine.go:638-655`、`server/internal/correlate/engine.go:683-713`） |
| `file` 节点 | `file:<path>`，标签为路径 | 无进程上下文的文件事件（class 1001、`process.name` 为空、`file.path` 非空）（`server/internal/correlate/engine.go:657-681`） |
| `finding` 节点 | `event:<event_id>`，标签为连接器报来的检测标题（压成一行，缺失时 `finding`） | 连接器 2004 且没有任何端点 IP；有端点的画 `connection`（`server/internal/correlate/engine.go:640-648`、`server/internal/correlate/connector.go:47-71`） |
| 其它事件节点 | `event:<event_id>` 或 `process:<guid>`，标签 `processLabel` | 兜底（`server/internal/correlate/engine.go:657-664`） |

边关系：`hosts`（资产 → 进程/连接/文件/外部发现）、`triggered`（事件节点 → 告警节点；无事件时资产 → 告警节点）、`spawned`（父进程 → 子进程）、`lateral`（源资产 → 受害资产）（`server/internal/correlate/engine.go:592-611`、`server/internal/correlate/engine.go:366-370`）。

### 4.2 挂接、重挂与节点上限

- `attach` 每条告警调用一次。若 `len(g.Nodes) >= MaxGraphNodes`，只做 `g.Overflow++` 并返回，不再添加节点/边；`Overflow` 按告警条数累加（`server/internal/correlate/engine.go:572-577`）。
- 正常挂接时先建资产节点、告警节点；有事件则建事件节点、资产→事件 `hosts`、事件→告警 `triggered`；有 `parent_process_guid` 则建父进程节点、父→子 `spawned`、资产→父 `hosts`。无事件但有资产时直接建资产→告警 `triggered`（`server/internal/correlate/engine.go:579-611`）。
- 父进程标签由 `processName` 查 `events` 中该 GUID 的第一条事件生成；查不到用 `"process"`（`server/internal/correlate/engine.go:614-621`）。
- 横向边在 `attach` 之后添加，且要求 `lateralFrom != nil`、告警有资产、`len(g.Nodes) < MaxGraphNodes`（`server/internal/correlate/engine.go:366-370`）。若 `attach` 恰好把节点数顶到上限，横向边会被跳过（节点已满时不再加边）。
- 节点与边都按 ID 去重；同一进程/连接/文件的多条告警共用一个节点（`server/internal/correlate/graph.go:44-60`、`server/internal/correlate/engine.go:638-639`）。
- 重挂：告警的 `incident_id` 只写一次（`server/internal/correlate/engine.go:376-381`）；已归属告警不会在后续批次被迁移到别的 incident。关联只选 `incident_id IS NULL` 的告警。

### 4.3 告警标题、级别与 incident 更新

- 标题格式：`<告警标题> @ <hostname>`；无资产时，平台自身规则（`platformSelfRule`）不拼 `@ unknown`，其余拼 `@ unknown`（`server/internal/correlate/engine.go:434-443`）。告警标题对 `suricata:`、`ext:` 取 `Detail`，其余取规则目录标题或 `rule_id`（`server/internal/correlate/suricata.go:26-31`、`server/internal/correlate/engine.go:623-628`）。
- 新 incident 以 `graph={}`、标题为第一条告警标题创建，`status` 取 schema 默认 `open`（`server/internal/correlate/engine.go:268-285`、`server/ent/schema/incident.go`）。
- incident 本身没有 `severity` 字段；列表/详情的最高级别由告警计算（`server/internal/api/api.go:348-357`、`server/internal/api/api.go:387`）。关联引擎在批内维护 `maxSev`：新 incident 取首条告警级别；已有 incident 首次遇到时从库查 `MAX(severity)`（`server/internal/correlate/engine.go:286-290`、`server/internal/correlate/engine.go:481-494`）。
- 当告警 `severity > maxSev` 时视为升级：更新 `maxSev`、把标题改为该告警标题、记 `escalate` 并在保存时清空 `notified_at`，使通知按新级别/新结论重新评估（`server/internal/correlate/engine.go:291-296`、`server/internal/correlate/engine.go:396-401`）。同级告警不改标题。
- 保存更新时，非新建 incident 追加 `WHERE status IN ('open','triaged')`；命中 0 行返回 `errIncidentClosed` 触发整批重试（`server/internal/correlate/engine.go:383-419`）。新 incident 的 `graph` 先写空对象，再随本批 `graphs[incID]` 写回（`server/internal/correlate/engine.go:270-273`、`server/internal/correlate/engine.go:383`）。
- 写回顺序：先更新告警 `incident_id`，再记 `evidence_at`/`urgent_at`，保证研判按"证据时刻晚于取上下文时刻"能认出没看过的新证据（`server/internal/correlate/engine.go:374-395`）。

### 4.4 新证据、升级与联动事件

- 普通规则按"（规则, 资产）"认新证据：`novel()` 检查 `pairs[pairKey]`（批内）与 `pairIn`（库内）——同一 incident 里这台资产上这条规则已有告警，再来多少条、换什么命令行/域名都不算新证据；资产不明时照常算，连接器告警例外，同一 incident 内按规则认。`ext:` 规则不在规则库里，会被高危例外兜底算高危，没认出资产时每来一条都算新证据；带网站名的改按规则、网站与级别认，见 3.9（`server/internal/correlate/engine.go:315-348`、`server/internal/correlate/engine.go:471-479`）。
- 高危例外规则（`crit = automation.Watch`）按实体认：`seen[seenKey]` 与 `seenIn` 只认精确键；换了实体（新命令行、新域名）要重新定性（`server/internal/correlate/engine.go:325-344`、`server/internal/correlate/recur.go:193-212`）。
- 「规则已经见过」按来源区分：`originRule` 把集成 ID 拼进规则键，`sameRule` 是同口径的库内条件（`server/internal/correlate/connector.go:30-45`）。连接器先报过的规则，第一方随后命中时仍算新证据；复发归并也只在同一来源内进行（`server/internal/correlate/engine.go:217-219`、`server/internal/correlate/recur.go:171`）。
- `evidence_at`：当 `inc.Status != "triaged"` 或 `novel()` 为真时置为 `now`，同时清空 `closure_proposal`（`server/internal/correlate/engine.go:345-347`、`server/internal/correlate/engine.go:390-392`）。新证据不改 `status`；研判引擎按 `evidence_at > triaged_at` 识别待重研判（`server/internal/review/retriage.go:19-30`）。
- `urgent_at`：当级别升高（`escalated`），或该 incident 头一回出现一条高危例外规则（`crit(al.RuleID)` 且批内 `ruleIn`/库内 `ruleIn` 均无）时置为 `now`；连接器告警只记普通新证据，不置 `urgent_at`，规则名和级别都由对方说了算，不能靠它绕过冷却（`server/internal/correlate/engine.go:327-330`、`server/internal/correlate/engine.go:393-395`、`server/internal/correlate/engine.go:465-469`）。`urgent_at > triaged_at` 的 incident 立即重研判、不等冷却；普通新证据要等 `AI_RETRIAGE_COOLDOWN_MINUTES`（默认 `30` 分钟）（`server/internal/review/retriage.go:32-45`、`server/main.go:967`、`server/internal/triage/engine.go:236-297`）。
- 联动事件：新建 incident 记 `incident.created`；收到新证据记 `incident.evidence_updated`；两者均以 `Origin{Kind:"system"}` 在同一事务写 `incidentstate.Record`，递增 `integration_revision` 并写 `integration_events`（`server/internal/correlate/engine.go:421-428`、`server/internal/incidentstate/events.go:17-22`、`server/internal/incidentstate/events.go:40-70`）。

## 5. 跨主机攻击设计要点（Prowl 复盘）

### 5.1 2026-11-02 Prowl 跳板事件

设计复盘存档在 [09-history/attack-campaign-design.md](../09-history/attack-campaign-design.md)；回放语料与断言见 [回放语料说明](../../validation/campaign/README.md) 与 [2026-11-02-prowl-pivot.json](../../validation/campaign/2026-11-02-prowl-pivot.json)。

| 实际发生 | 旧实现断点 | 现实现 |
|---|---|---|
| 外部人员拿 Prowl 攻防平台（`lab-host`，`10.66.1.170`）弱口令，攻陷靶机容器 `4f173e0d45b0` 作跳板，对其他纳管主机 SSH 口令喷洒、经内部服务读仓库 | 跳板容器约 280 条告警并进 11-01 的 lab-host 噪声 incident；每台受害主机各自成"可疑" incident；无人收到通知 | 按"资产 + 容器"分桶；受害方横向并进源主机 incident；`xdr:internal-lateral-spray` 升级到 5 级；研判明细抽样改进；通知渠道看门狗 |
| 跳板一台一台换着打：23:10 node2、23:11 node1、23:30 dev-2；00:22 还有 openxdr-test-linux、app-c-v2 | 10 分钟窗口凑不齐三台；横向只认源主机自己的连接且限同组 | 60 分钟、≥3 台阈值；受害方证据（登录失败来源是纳管主机）允许跨组；图上画 `lateral` 边 |
| 宿主机巡检噪声每 5 分钟一次、持续续期 | 时间窗被低危噪声无限延长 | 只有 `severity >= 3` 或确知高危例外推进锚点；低危只并入不续期 |

### 5.2 已实现的设计要点

1. **按实体分桶**：同资产时间窗归并键从"资产"改为"资产 + 容器"；宿主机自身告警仍按资产（`server/internal/correlate/window.go:45-65`）。
2. **高危不被吸收**：级别 ≥ 4 或确知高危例外的告警，血缘/横向/时间窗都不挂到 AI 已判良性的 incident；复发只认精确实体、不按粗键（`server/internal/correlate/engine.go:206-230`、`server/internal/correlate/engine.go:247-267`）。
3. **只由有意义的告警续期**：锚点由 `renews` 或 incident 首条告警推进；内部横向喷洒没有事件、不当锚点（`server/internal/correlate/engine.go:155-166`、`server/internal/correlate/engine.go:297-311`、`server/internal/correlate/window.go:114`）。
4. **受害方横向**：用 `authfields.PeerIP` 取登录来源/入站对端，唯一属主的纳管地址即认定横向，允许跨组，排在本机时间窗之前；源主机 incident 取窗内最高级别未结案、非良性者（`server/internal/correlate/window.go:164-220`、`server/internal/correlate/engine.go:247-255`）。
5. **内网喷洒合成告警**：60 分钟 ≥3 台受害主机 → `xdr:internal-lateral-spray`（5 级、源主机、无事件、detail 列地址与次数），走现有升级、立即重研判与推送通路（`server/internal/ingest/lateral_spray.go:19-117`）。
6. **研判明细抽样**：`detailLimit=50`、`minDetailLimit=5`、`graphNodeLimit=60`、`minGraphNodes=10`；失败次数每增 1 减半（`shift = min(TriageFailures, 10)`），最少保留 5/10。代表告警覆盖"每条规则、每台主机、每个容器"各取级别最高中最新的一条，再按"一半级别最高、一半最新"补齐，按时间正序呈现；汇总段按规则给出全部条数，避免只看明细误判（`server/internal/triage/engine.go:787-793`、`server/internal/triage/engine.go:828-895`、`server/internal/triage/engine.go:927-982`）。图给模型看时用 `compactGraph` 裁剪：优先保留全部 `lateral` 端点与 `asset` 节点，其次保留最新非 `alert` 节点，最后保留 `alert` 叶子；截断时标记 `truncated`/`dropped_nodes`/`dropped_edges`（`server/internal/triage/engine.go:1594-1681`）。复合事件（含 `lateral` 边、≥2 资产、≥2 容器、或含喷洒规则）切换 `xdr-triage-composite` 配置，可按需派生最多 3 个只读子专家（`server/internal/triage/composite.go:29-74`、`server/internal/triage/solaris.go:27-28`、`server/internal/triage/solaris.go:221-224`、`server/internal/triage/solaris.go:562-586`）。
7. **通知渠道看门狗**：推送目标为空或连续失败时持续暴露状态，避免"积着没人知道"。`Health` 状态为 `ok` / `unconfigured` / `failing`；`PendingAfter=15` 分钟、`FailingAfter=3` 次、`WarnEvery=10` 分钟；`Pending` 口径为未落投递标记、非纯诱饵观察、`review.Needed`、非 `review.SevereBenign`、创建早于 `now-15m`、且最高告警达到 `minSeverity`（`server/internal/notify/health.go:27-104`、`server/internal/review/review.go:18-19`、`server/internal/review/review.go:81-84`、`server/internal/review/review.go:119-122`）。Prometheus 指标：`openxdr_notify_configured`、`openxdr_notify_pending_incidents`、`openxdr_notify_consecutive_failures`、`openxdr_notify_last_success_timestamp_seconds`（`server/internal/notify/health.go:195-202`）；控制台接口见 `server/internal/api/notifyhealth.go:11-18`，细节见 [通知与待复核汇总](notify.md)。

### 5.3 回放验收（`TestCampaignReplayProwlPivot`）

- 测试用真实入库处理器 + 仓库规则与时序规则 + 关联引擎 + 自主响应，回放 `validation/campaign/2026-11-02-prowl-pivot.json`；事件按真实时刻逐条入库，每过一分钟跑一次 `eng.batch`（`server/internal/correlate/campaign_replay_integration_test.go:68-91`、`server/internal/correlate/campaign_replay_integration_test.go:150-185`）。
- 断言：跳板容器两段活动（18 点与 22 点后，相隔近 4 小时）各自成 incident，都不进宿主机噪声 incident；宿主机自身告警留在噪声 incident（`server/internal/correlate/campaign_replay_integration_test.go:193-218`）。受害主机告警经受害方证据并进当时跳板所在 incident，图上各有 `asset:<lab-host> → asset:<victim>` 的 `lateral` 边（`server/internal/correlate/campaign_replay_integration_test.go:219-243`）。恰好一条喷洒告警、落在 lab-host、在攻击 incident 内，`count=14`，detail 列 5 台地址（`server/internal/correlate/campaign_replay_integration_test.go:244-268`）。攻击 incident 最高级别 5、`review.IsUrgent` 为真、`notified_at` 已清、进入 `review.Needed`（`server/internal/correlate/campaign_replay_integration_test.go:269-278`）。
- 同一回放还验证自主响应：喷洒告警出现后 5 秒内隔离 lab-host、在各受害主机封禁 `10.66.1.170`（`server/internal/correlate/campaign_replay_integration_test.go:179-191`），衔接 [自主响应](../05-response/autonomous-response.md)。
- 设计稿中的 P1（攻击活动层、incident 风险评分、确定性底线）与 P2（容器网络命名空间 eBPF 归属、网关日志接入）在当前代码中未发现独立实现（未验证）；[roadmap](../09-history/roadmap.md) 记有后续方向。

## 6. 边界与限制

| 限制 | 具体表现与源码 |
|---|---|
| 巧合连接 | 源主机侧横向只在前面机制全落空时查，且只看同组、每 IP 最近 5 条连接；任何对端 open incident 都可能被选中（`server/internal/correlate/engine.go:531-570`）。受害方横向靠登录/入站对端地址，仍可能被 VPN 出口、共享 NAT 地址误判（`server/internal/correlate/window.go:201-244`） |
| 多主机共用地址 | docker 网桥等共享 IP 在 `addressOwners` 中被删除，不认作源主机；好处是不误并，代价是容器网桥后的真实源认不出（`server/internal/correlate/window.go:222-244`） |
| 跨组可见性 | 跨组 incident 只有 admin 或覆盖全部告警归属组的用户可见；各组只看到归在本组的告警，看不到整条故事（`server/internal/api/scope.go:89-96`）。既无资产又无 `group_id` 的告警使非 admin 不可见 |
| 迟到事件 | 待归属告警按 `ts ASC` 取前 500 条；超量时后续批次处理。已结案 incident 不会因普通迟到告警重开；仅 `ReopenContained`（7 天内 `ai_review` 结案）与 `ReopenForPendingAlerts`（7 天内认证未得手结案）会重开（`server/internal/correlate/engine.go:140-152`、`server/internal/closurereview/contained_evidence.go:191-257`、`server/internal/attemptoutcome/closer.go:720-788`）。时间窗回查最多 200 条、复发最多 100 条，超限按新建处理，不会错并（`server/internal/correlate/window.go:22-23`、`server/internal/correlate/recur.go:18-20`） |
| 批次与并发 | 关联为单活任务；并发结案导致 `errIncidentClosed` 时整批回滚重跑一次；仍失败则下一周期重试（`server/internal/correlate/engine.go:74-128`）。批次边界不改变结论由 `bothBatchings` 测试保证（`server/internal/correlate/campaign_integration_test.go:20-21`、`server/internal/correlate/campaign_integration_test.go:85-89`） |
| 图与溢出 | 节点上限默认 500；触顶后只累加 `overflow`，不再加节点，横向边在节点已满时被跳过（`server/internal/correlate/engine.go:366-370`、`server/internal/correlate/engine.go:572-577`）。`overflow` 按告警条数计，不等于丢掉的节点数；给模型看的 `compactGraph` 另有 `dropped_nodes`/`dropped_edges`（`server/internal/triage/engine.go:1594-1681`） |
| 无按用户维度关联 | 关联键不含用户名/身份；仅登录事件的 `username` 进入进程复发键（`server/internal/correlate/recur.go:87-95`），没有跨主机同用户聚合实现 |
| 无独立 campaign / 风险层 | 仓库中无 `campaign` 实体或 `risk_score` 字段；跨主机故事只到 incident 层（`rg` 未见对应实现） |
| 喷洒检测边界 | 仅入库处理器路径有；来源按地址认，NAT 后主机/地址漂移认不出；源主机上的平台指令拉起 ssh 失败在受害方看不出来源，照常计数；只靠 syslog 接入、没装 agent 的主机不计入受害主机（`server/internal/ingest/lateral_spray.go:19-29`） |
| 血缘上溯细节 | 中间进程查询 `First` 未排序，同 GUID 多条事件时取哪条不确定；最多 16 层（`server/internal/correlate/engine.go:33-34`、`server/internal/correlate/engine.go:520-526`） |
| 查询错误策略 | 血缘/横向/时间窗/复发查询失败均按"未命中"继续下一机制，最坏新建 incident；`ruleIn`/`pairIn` 失败按"没有"算，宁可多研判一次也不把高危压进冷却（`server/internal/correlate/engine.go:247-267`、`server/internal/correlate/engine.go:465-479`）；批次内数据库写错误则整批回滚 |
| 通知看门狗边界 | 连续失败数是近似值（多节点同时写可能丢一次计数）；未配置目标期间不落投递标记，配置后启用前的不补发（`server/internal/notify/health.go:3-6`、`server/internal/notify/health.go:58-67`） |

**`graphqueue` 与 `incidents.graph` 的区别**：`server/internal/graphqueue` 的 `assetmap_queue` 记录"已入库但尚未物化到**资产图谱**的事件"（只针对 class 4001/5001/5020），用于 `assetmap` 增量物化与核对；模式存于 `settings` 的 `assetmap.delivery`（`legacy` / `requested` / `queue`），并带事件删除触发器清理待办（`server/internal/graphqueue/queue.go:1-62`）。它与 `correlate` 写 `incidents.graph` 的事件关系图是两套独立机制：前者是资产图谱的投递队列，后者是单个 incident 的告警/进程/连接/横向边图，二者没有共享表或代码路径。详见 [资产图谱](../06-assets/asset-map.md)。

## 7. 源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/correlate/engine.go` | `Engine` 定义、周期批次与事务、归属优先级主循环、事件图挂接与标签、标题/级别/证据/升级更新、`findByLineage`、`findByLateral`、`attach`、`eventNode`/`connLabel`/`processLabel` |
| `server/internal/correlate/window.go` | 归属桶 `correlationBucket`/`bucketScope`/`inContainer`、平台自身规则、同桶时间窗 `findWindow`/`startedSince`、受害方横向 `lateralSource`/`findPeer`、唯一地址属主 `addressOwners`、良性判定 |
| `server/internal/correlate/recur.go` | 复发实体键 `recurKeys`、粗键 `coarseKey`、解释器名单、路径归一 `normPath`、`findRecurrence`、`seenIn` |
| `server/internal/correlate/suricata.go` | 无资产 Suricata 告警的 `externalScope` 与告警标题 `alertTitle` |
| `server/internal/correlate/connector.go` | 连接器告警的归并范围 `connectorScope`、来源区分 `originRule`/`sameRule`、图节点 `connectorNode`、标题 `externalTitle`/`oneLine` |
| `server/internal/correlate/site.go` | 没认出资产的外部告警按网站归并：`siteScope`、`siteKey`、`findSite`、`siteNovel` |
| `server/internal/alertscope/scope.go` | 告警归组的唯一口径 `Group`/`In`/`Incident` |
| `server/internal/correlate/graph.go` | `Graph`/`Node`/`Edge` JSON 结构、`parseGraph`/`raw`、节点与边去重 |
| `server/internal/correlate/*_test.go` | 集成与单测：批次边界、容器分桶、低危不续期、高危跳过良性、受害方横向、Suricata 东西向、Prowl 回放、重研判等 |
| `server/internal/ingest/lateral_spray.go` | 内部横向喷洒证据表、60 分钟/3 台阈值、合成告警与 detail |
| `server/internal/ingest/suricata.go` | Suricata 信封 `suricata_scope`、资产归属与标题 detail |
| `server/internal/ingest/processor.go` | 入库处理器调用 `lateralSpray`（`server/internal/ingest/processor.go:388-394`）及告警来源排除 |
| `server/internal/authfields/source_ip.go` | 对端 IP 提取 `PeerIP` 与地址归一 `CanonicalIP` |
| `server/internal/automation/automation.go` | 高危例外 `Watch`/`KnownCritical`、`syntheticWatch`、`Counted` |
| `server/internal/sigma/engine.go` | 平台合成规则常量（`RuleLateralSpray`、`RuleNewProcess` 等）与标题 |
| `server/internal/triage/engine.go` | 研判上下文抽样（`detailLimit`/`representatives`/`compactGraph`）、重研判队列与冷却 |
| `server/internal/triage/composite.go` | `isCompositeIncident` 判定（横向边/多资产/多容器/喷洒规则） |
| `server/internal/triage/solaris.go` | 复合事件配置 `xdr-triage-composite` 与子专家 `xdr-triage-specialist` |
| `server/internal/review/retriage.go` | 待重研判 `Retriage` 与立即重研判 `Urgent` 口径 |
| `server/internal/review/review.go` | 需人工复核 `Needed`、`SevereBenign`、`Severe` 等统一口径 |
| `server/internal/notify/health.go` | 通知渠道看门狗、`Pending` 口径与 Prometheus 指标 |
| `server/internal/closurereview/contained_evidence.go` | 关联事务开头重开最近 7 天 `ai_review` 已遏制结案 |
| `server/internal/attemptoutcome/closer.go` | 关联事务开头重开认证未得手结案 |
| `server/internal/incidentstate/events.go` | 与 incident 修改同事务的联动事件 `incident.created`/`incident.evidence_updated` |
| `server/internal/api/scope.go` | 跨组 incident 可见性谓词 `scope.incident` |
| `server/internal/api/api.go` | incident 列表/详情（返回 `graph`）、`incidentGroups` 展示组、最高级别计算 |
| `server/internal/api/incidentbatch.go` | 待复核事件按规则+主机归并、批量结案 |
| `server/internal/graphqueue/queue.go` | 资产图谱物化投递队列（与 `incidents.graph` 无关） |
| `server/main.go` | `correlate.Engine` 装配与 `CORRELATE_*` 环境变量默认值、`correlate` 单活任务、通知看门狗指标注册 |
| `validation/campaign/` | Prowl 事件回放语料与说明 |
| `server/ent/schema/incident.go`、`server/ent/schema/alert.go` | `incidents` / `alerts` 字段与关系（`graph`、`evidence_at`、`urgent_at`、`notified_at` 等） |
