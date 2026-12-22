# events 按天分区

OpenXDR 把原始事件表 `events` 做成 PostgreSQL 原生范围分区表（按 `ts` 的 UTC 日切分），
以整分区退役替代逐行 `DELETE` 清理，并在老库上提供可续跑、可回滚的在线迁移工具。
代码入口：`server/internal/eventpart`（建表、ent 共存、预建、退役、分区重建、迁移核心）、
`server/cmd/eventpartition`（迁移命令行）、`server/internal/eventsearch`（关键词检索索引）、
`server/internal/janitor`（保留期编排与逐行兜底清理）。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[数据模型与存储](../01-overview/data-model.md)、
> [冷归档](archive.md)、[集群与可观测性](cluster.md)、[事件模型](../01-overview/events.md)、
> [服务端运行时](../01-overview/runtime.md)、[部署](../deployment.md)。

## 1. 总览与分区布局

`events` 是 `PARTITION BY RANGE (ts)` 的分区父表（`server/internal/eventpart/schema.go:127`），
分区边界一律按 **UTC 零点**（`server/internal/eventpart/partitions.go:30`、`server/internal/eventpart/partitions.go:44`）。

```
events (PARTITION BY RANGE (ts))
├── events_pYYYYMMDD   日分区 [当日 00:00Z, 次日 00:00Z)
├── events_aYYYYMM     月归档分区 [月初, 已退役上界)：只装过保留期但仍被引用的事件
└── events_default     默认分区：没有对应日分区的时间戳（兜底，不丢数据）
```

| 常量 / 约定 | 值 | 源码 |
|---|---|---|
| 父表名 `Parent` | `events` | `server/internal/eventpart/schema.go:19` |
| 日分区名 | `events_p` + `YYYYMMDD`（UTC） | `server/internal/eventpart/partitions.go:44` |
| 月归档名 | `events_a` + `YYYYMM`（UTC） | `server/internal/eventpart/partitions.go:47` |
| 默认分区名 | `events_default` | `server/internal/eventpart/partitions.go:17` |
| 预建提前量 `PremakeDays` | `7`（`EnsureDays` 含首尾共 8 天：今天至今天+7） | `server/internal/eventpart/partitions.go:19`、`server/internal/eventpart/partitions.go:105` |
| 分区 DDL 锁等待 `LockTimeout` | `3s` | `server/internal/eventpart/partitions.go:21` |
| 退役拿父表排他锁总时长 | `30s`，每 `100ms` 重试一次（`NOWAIT`） | `server/internal/eventpart/partitions.go:25`、`server/internal/eventpart/partitions.go:28` |

按天而不是按周：保留期本身按天配置（`RETENTION_DAYS`），按周会多留最多一周数据；日分区粒度更小，
单分区建索引、VACUUM 与退役复制都更快，带 `ts` 的查询裁剪也更细。代价是不带 `ts` 的按 `id` 查询要探所有分区
（见第 8 节）。

## 2. 表结构、主键与索引

- **主键 `(id, ts)`**（`server/internal/eventpart/schema.go:130`）。分区表的唯一约束必须包含分区键，
  单列 `id` 主键建不起来。
- **列清单**固定为 `id, ts, class_uid, source, process_guid, parent_process_guid, username, conn_tuple, raw, asset_id`
  （`Columns`，`server/internal/eventpart/schema.go:22`；DDL 见 `columnDDL`，`server/internal/eventpart/schema.go:24`）。
  与 ent 生成的 `events` 列一致，由 `server/internal/eventpart/schema_test.go:14` 守着。
- **外键**：`events_assets_events`（`asset_id → assets(id) ON DELETE SET NULL`）保留在父表上，
  分区表**引用**别的表不受限制（`server/internal/eventpart/schema.go:131`）。
- **二级索引**（`server/internal/eventpart/schema.go:28`，与 `server/ent/schema/event.go:41` 同名同列）：

| 索引 | 定义 | 用途 |
|---|---|---|
| `event_ts` | `btree (ts)` | 时间范围裁剪与排序 |
| `event_asset_id_ts` | `btree (asset_id, ts)` | 按资产 + 时间查询 |
| `event_process_creation_guid` | `btree (process_guid) WHERE class_uid = 1007 AND process_guid IS NOT NULL` | 资产图谱按进程 GUID 查启动事件 |
| `event_process_guid_ts` | `btree (process_guid, ts) WHERE process_guid IS NOT NULL` | 按进程回溯并按时间取最早 |
| `event_parent_process_guid` | `btree (parent_process_guid)` | 父进程回溯 |
| `event_conn_tuple_ts` | `btree (conn_tuple, ts) WHERE conn_tuple IS NOT NULL` | 日志关联按连接取最早事件 |

新库不再单独创建单列 `event_process_guid(process_guid)`；老库的清理见第 9 节。
关键词检索索引 `events_search_trgm` 不在 `eventpart.indexes` 里，由 server 启动时另建（需要 `pg_trgm`），
见 [关键词检索索引](#9-关键词检索索引)。

- **入库幂等**：事件 ID 由来源稳定字段算出且都含时间戳，同一 `id` 必然同一 `ts`，
  `(id, ts)` 唯一与 `id` 唯一等价；入库用 `INSERT ... ON CONFLICT DO NOTHING`，迁移前后同一份代码。
- **分区裁剪**：带 `ts` 条件的查询（ent 的 `TsGTE/TsLT` 或 SQL 参数比较）会在计划期/执行期裁剪分区；
  AI 组视图按名字引用 `public.events`，分区表对查询透明，时间条件可下推进 `security_barrier` 视图。

## 3. ent 自动迁移与分区表共存

server 每次启动在 schema 单活锁内跑 `migrateSchema`（`server/main.go:465`、`server/main.go:473`），
第一项就是 `eventpart.Migrate(ctx, client, db)`（`server/main.go:474`）。测试库 `testdb` 也走同一入口
（`server/internal/testdb/testdb.go:72`）。

**问题**：ent 的 `client.Schema.Create` 会按单列主键对 `events` 做 diff，Atlas 会报分区键不能删，
或去补指向 `events` 的外键。

**做法**：

- `eventpart.SchemaOption` 是 ent 的 diff hook（`server/internal/eventpart/schema.go:40`）：
  比对**之前**调用 `hideEvents`（`server/internal/eventpart/schema.go:48`），把 `events` 表与所有指向它的外键
  从「现状」「目标」两边都拿掉。ent 从此不碰 `events`；老库上仍在的外键也不会被当成多余删掉。
- `eventpart.Migrate`（`server/internal/eventpart/schema.go:59`）= `client.Schema.Create(ctx, SchemaOption)` + events 建表：
  - 库里没有 `events`（`relkind == ""`）：在事务里建父表、默认分区与二级索引（`createParent`，`server/internal/eventpart/schema.go:111`），
    挂触发器并预建日分区；预建失败直接报错。
  - 已是普通表（`relkind == "r"`，迁移前的老库）：原样返回，不挂触发器、不补索引、不预建，由 `cmd/eventpartition` 迁移。
  - 已是分区表（`relkind == "p"`）：补齐删除触发器并预建；预建失败只告警，交给后台维护重试，期间新事件落默认分区
    （`server/internal/eventpart/schema.go:78`）。
- **所有** `Schema.Create` 调用都必须带 `eventpart.SchemaOption`。
- 代价：给 ent 的 `Event` 加字段时 ent 不会自动加列，必须同步改 `Columns` / `columnDDL`
  （`server/internal/eventpart/schema.go:22`、`server/internal/eventpart/schema.go:24`），并对已有库
  `ALTER TABLE events ADD COLUMN ...`（作用于分区表会传到所有分区）；`schema_test.go` 会在漏改时失败。

## 4. 指向 events 的引用：触发器替代外键

分区表不能被单列外键引用（被引用端需有只含 `id` 的唯一约束）。老库原本有 8 个外键指向 `events(id)`，
迁移切换时全部去掉，语义改由触发器（逐行删除）与退役流程（删分区）显式承担：

| 引用 | 原约束 | 分区表上的处理 |
|---|---|---|
| `alerts.event_id` | `ON DELETE SET NULL` | 无外键。保留期不删被告警引用的事件（退役时钉住）；手工删事件不置空，读侧 JOIN 不到等价于 NULL |
| `temporal_evidence.event_id` | `NO ACTION DEFERRABLE INITIALLY DEFERRED` | 约束触发器 `openxdr_events_evidence`：提交时检查，仍是证据则拒绝删除；同一语句随锚点级联删除照常通过 |
| `temporal_detections.anchor_id` | `ON DELETE CASCADE` | `openxdr_events_release` 触发器级联删除；退役时 `alert_id` 非空的锚点钉住 |
| `temporal_matches.event_id` | `ON DELETE CASCADE` | 同上（触发器 / 退役显式清理） |
| `temporal_candidates.event_id` | `ON DELETE CASCADE` | 同上 |
| `identity_observations.event_id` | `ON DELETE CASCADE` | 同上 |
| `identity_local_snapshots.event_id` | `ON DELETE CASCADE` | 同上 |
| `temporal_evaluation_gaps.event_id` | `ON DELETE CASCADE` | **不再随事件清理**：按自身 `created_at` 的独立保留期由 `temporal.PruneGaps` 清理（`TEMPORAL_GAP_RETENTION_DAYS`，默认 30 天） |

此外 `assetmap_queue.event_id` 没有外键：普通表上由 `graphqueue.EnsureSchema` 挂的
`openxdr_assetmap_release` 触发器清理（仅 `class_uid IN (4001,5001,5020)`，`server/internal/graphqueue/queue.go:32`、`server/internal/graphqueue/queue.go:41`）；
分区表上由 `openxdr_events_release` 与退役差集清理接手（`server/internal/eventpart/schema.go:164`）。

实现位置（`server/internal/eventpart/schema.go`）：

- `releaseFunctions`（`:155`）定义两个函数：`openxdr_events_release`（删派生行：`temporal_matches`、`temporal_candidates`、
  `temporal_detections`、`identity_observations`、`assetmap_queue`、`identity_local_snapshots`）与
  `openxdr_events_evidence`（证据保护，`RAISE EXCEPTION` 使用 `foreign_key_violation`，`:168`）。
- `derived` 清单（`:177`）是退役时显式清理的同一份派生表（不含 `temporal_evaluation_gaps`）。
- `EnsureReleaseTrigger`（`:197`）在父表上挂 `AFTER DELETE` 行级触发器与 `CONSTRAINT ... DEFERRABLE INITIALLY DEFERRED` 触发器；
  行级触发器自动克隆到所有现有与以后的分区。`DropReleaseTrigger`（`:214`）用于迁移回滚时摘掉。
- 搬运行（默认分区 → 新分区）时事务内 `SET LOCAL openxdr.moving_rows = 'on'`（`server/internal/eventpart/schema.go:146`），
  两个触发器在 `skipWhenMoving` 下直接返回，不当作删除（`:148`）。
- `PinnedIDs`（`:192`）是**钉住**口径：`alerts.event_id`、`temporal_evidence.event_id`、
  `temporal_detections.anchor_id WHERE alert_id IS NOT NULL`；冷归档（`server/internal/eventarchive/scan.go:60`、
  `server/internal/eventarchive/swap.go:404`）复用同一常量。

没有外键的只读引用不受影响：`alert_events` 视图、身份图 JOIN、响应核验按 id 读取等。

## 5. 预建分区与默认分区

- 单活后台任务 `event-partitions`：`&eventpart.Maintainer{DB: db, Interval: time.Hour}` 经
  `cluster.RunLeader` 启动（`server/main.go:617`、`server/main.go:618`）。`Maintainer.Run` 启动即跑一轮，
  之后每小时一次（`server/internal/eventpart/maintain.go:17`、`server/internal/eventpart/maintain.go:30`）；
  `events` 还不是分区表时什么都不做，迁移切换后下一轮自动接手，无需重启。
- `EnsureDays(ctx, db, parent, from, days)`（`server/internal/eventpart/partitions.go:99`）确保
  `[from, from+days]` 每天都有日分区，返回新建个数。
- `attachDay`（`server/internal/eventpart/partitions.go:118`）用「建独立表 `LIKE parent INCLUDING DEFAULTS` →
  把默认分区里该日的行搬过去 → `ATTACH PARTITION`」而不是 `CREATE TABLE ... PARTITION OF`：
  `ATTACH` 只对父表加 `SHARE UPDATE EXCLUSIVE`，不阻塞读写；默认分区已有该日行时直接建分区会失败。
  先 `LOCK events_default IN SHARE ROW EXCLUSIVE` 再 `ATTACH`（写入方先父表后叶子，两边锁不成环）；
  整事务 `lock_timeout = 3s`（`LockTimeout`），等不到下一轮重试。
- 默认分区兜底所有没有日分区的时间戳：时钟错乱的未来/远古时间、server 停机超过预建范围期间的事件、
  已退役范围之前的远古迟到事件。数据不丢；预建到该日时自动搬进日分区。默认分区里近一天有写入时，
  维护任务打告警日志（`server/internal/eventpart/maintain.go:47`）。
- 新分区继承父表索引与触发器（集成测试 `server/internal/eventpart/partition_integration_test.go:142` 验证）。

## 6. 保留期：退役分区

janitor 每轮（`RETENTION_INTERVAL_MINUTES`，默认 60，`server/main.go:602`）执行
`retireExpired(ctx, retireCutoff(now, Retention))`（`server/internal/janitor/janitor.go:67`）。

- 截止点 = `now - max(RETENTION_DAYS, 27h)`：`retireGuard = 24h + temporal.LateGrace + 1h`，
  `LateGrace = 2h`（`server/internal/janitor/janitor.go:149`、`server/internal/janitor/janitor.go:151`、
  `server/internal/temporal/postgres.go:323`）。时序证据只引用最大窗口 24h + 迟到余量 2h 内的事件，
  再留 1 小时处理耗时；`RETENTION_DAYS` 配得再短也不会退役仍可能被新证据引用的日子。
- `RETENTION_DAYS=0` 时 janitor 的退役与逐行清理都不跑（`server/internal/janitor/janitor.go:56`、`:66`），
  但 `event-partitions` 仍按天预建分区（`server/main.go:616` 注释）。
- `eventpart.Retire(ctx, db, cutoff)`（`server/internal/eventpart/partitions.go:157`）按日升序退役
  **上界不晚于 cutoff** 的日分区；`janitor.retireExpired` 先按同一判定列出日子（`retireWindowDays`，`server/internal/janitor/janitor.go:376`），
  逐日取同日生命周期排他锁（`retireOneDay`，`:351`）后只退役该日（以次日零点为上界）。
- 生命周期锁：key 为 `openxdr:lifecycle:<UTC 日>`（`server/internal/eventpart/rewrite.go:22`、`:25`），
  引用写入者（入库/时序）取事务级共享锁（`server/internal/ingest/processor.go:366`、`server/internal/temporal/postgres.go:275`），
  退役/重写/到期清理取排他锁（`server/internal/eventpart/rewrite.go:73`、`:81`）；多日操作按 UTC 日升序取锁防死锁。

**`retireDay` 一个事务**（`server/internal/eventpart/partitions.go:184`）：

1. `SET LOCAL lock_timeout='3s'`；`LOCK 日分区 IN SHARE MODE`：读照常，迟到写入该日的事务等待，钉住集合在删除前不再变化；
2. 新建暂存表 `events_aYYYYMM_next`（`LIKE events INCLUDING DEFAULTS`），复制该日被 `PinnedIDs` 钉住的行；
3. 按 `derived` 清单删掉「该日有、暂存表没有」的派生状态行（原 CASCADE 口径）；
4. 默认分区里落在 `[月初, 次日零点)` 的行搬进暂存表（`moving_rows` 跳过触发器）；已有同月归档分区整体并入暂存表；
5. `cloneIndexes`（`:295`）在暂存表上建好主键与父表同构索引（ATTACH 时直接挂上，不在排他锁里现建）；
6. `lockParent`（`:263`）在单一 SAVEPOINT 里 `LOCK TABLE events IN ACCESS EXCLUSIVE MODE NOWAIT` 反复试
   （冲突 `ROLLBACK TO SAVEPOINT`，最多试 `parentLockWait=30s`，每 100ms 一次），不排队阻塞后来的读写；
7. `DETACH` 日分区与旧归档 → `DROP` 旧表 → 暂存表改名为 `events_aYYYYMM` → `ATTACH` 为 `[月初, 次日零点)`。

退役后，迟到写入已退役范围的事件按分区路由落入月归档分区（集成测试 `server/internal/eventpart/partition_integration_test.go:225`）；
重复退役无事可做。`Retire` 本身不取生命周期锁（裸语义供测试与迁移使用），由 janitor 逐日包锁。

**逐行清理只碰归档与默认分区**：`janitor.sweep`（`server/internal/janitor/janitor.go:155`）把截止点收紧到
`eventpart.OldestDaily`（`server/internal/eventpart/partitions.go:147`）的下界——只清最老日分区之前的行
（归档、默认分区里的迟到事件/引用已解除证据），日分区内过期行留给整体退役；生产路径按 UTC 日取生命周期排他锁后分批删
（`sweepDayLocked`，`:182`；`batchSize = 10000`，`server/internal/janitor/janitor.go:36`）。
归档分区的最早热日边界也被 `attemptoutcome` 用于判断核验窗口是否已超出保留期
（`server/internal/attemptoutcome/verify.go:1382`、`:1394`）。

## 7. 分区重建（冷归档 swap 复用）

`eventpart.RewriteDay` / `RewriteDayGuarded`（`server/internal/eventpart/rewrite.go:153`、`:175`）把某个日分区重建为
只保留 `keepSelect` 选出的行，供冷归档 swap 使用（`server/internal/eventarchive/swap.go:208`）。要点：

- 只认独立日分区；行在 `events_default` 时直接报错，要求先 `EnsureDays`（`server/internal/eventpart/rewrite.go:190`）；
- 事务内 `SHARE` 锁日分区、`keepSelect` 必须是单条只读查询（`checkKeepSelect`，`:350`，只读事务试执行兜底）；
- 暂存表 `events_pYYYYMMDD_rewrite` 复制保留行，独立核对保留集计数，不符即中止、原分区不动；
- 按 `derived` 清单清理派生状态（`RewriteHooks.DerivedSkip` 可逐表跳过）；
- `DETACH → DROP → RENAME → ATTACH` 同一事务，DDL 失败整体回滚；无行可删返回 `ErrNothingToRewrite`（`:87`）；
- `RewriteDayGuarded` 额外取 `openxdr:eventpart:rewrite:<UTC 日>` 的 try 锁（并发重写立即拒绝）与同日生命周期排他锁，
  并在复制后、替换前两次调用 `Verify`、同事务 `Record` 记账。

冷归档的完整生命周期见 [冷归档](archive.md)。

## 8. 按 ts 的裁剪与按 id 的代价

- 带 `ts` 条件的路径使用参数化比较，计划期或执行器启动时裁剪：事件检索 `server/internal/api/events.go:149`、
  总览计数、研判工具、关联、UEBA、资产图谱游标、爆破检测、响应核验、身份 API、`cmd/backtest` 等。
- 不带 `ts`、按 `id` 回查的路径要探全部分区（行为正确，代价随分区数线性增长）：入库事务内按 id 回读事件
  （`temporal.Observe`、`identity.Observe*`）、`eventai` 按 `process_guid`/`conn_tuple` 查关联事件、
  `alert_events` 视图（主键 `(id, ts)` 前导列是 `id`，每分区一次索引探查）。50 个上下分区量级下仍是毫秒级。

## 9. 关键词检索索引

控制台事件检索与研判工具 `query_events` 的关键词走 `events_search_trgm`：
`gin (openxdr_event_search_text(raw) gin_trgm_ops)`（`server/internal/eventsearch/eventsearch.go:26`、`:68`）。

- **索引表达式**：`openxdr_event_search_text(raw)` 把 JSON 里的标量值（string/number/boolean）拼成一串，
  并排除长度 ≥ 32 的 UUID 与 32 位以上十六进制串（进程 uid、文件哈希）。旧索引 `events_raw_trgm` 对整个
  `raw::text` 切三元组，字段名、JSON 标点与高熵串都进索引；新索引只索引字段值。
- **口径**：字段名与 JSON 结构不再能搜到；关键词只由十六进制字符与连字符组成且含字母或连字符时（UUID、哈希片段），
  `Keyword` 回退 `raw::text` 匹配（`hexish`，`server/internal/eventsearch/eventsearch.go:85`、`:94`），结果不漏、不走索引；
  纯数字按值匹配。`ValuesKeyword`（`:97`）显式按值匹配、`RawKeyword`（`:100`）显式搜原文。
  匹配谓词与索引表达式同一处定义（`Predicate`，`:103`）；`scan`（`:107`）故意不匹配索引表达式，用于已按时间收窄的小范围逐行过滤。
- **三档检索**（`server/internal/eventsearch/search.go:20`、`:29`）：最近 `recentRows=10000` 行逐行过滤 →
  trgm 索引限时 `indexBudget=5s`（且不超过总时限 1/4）→ 最近 `wideRows=200000` 行逐行过滤；总时限
  `budget=20s`（调用方有期限时最多用剩余时间 2/3）。只有覆盖整个时间窗口才返回 `complete=true`，否则标记不完整。
  调用方：控制台 `server/internal/api/events.go:186`（`Keyword`）；研判 `server/internal/triage/tools.go:192`（`ValuesKeyword`/`RawKeyword`）、
  `server/internal/triage/eventcontext.go:71`（`RawKeyword`）。
- **启动行为**（`eventsearch.Ensure`，`server/internal/eventsearch/eventsearch.go:45`，在 `server/main.go:477` 调用）：
  1. 执行 `CREATE EXTENSION IF NOT EXISTS pg_trgm` 与 `CREATE OR REPLACE FUNCTION openxdr_event_search_text`；
     权限不足只告警降级（检索仍可用，只是慢）。
  2. 若**已存在旧索引** `events_raw_trgm`，启动时**不现建**新索引（大表上建 GIN 要数小时且挡写入），
     `byValue` 置为「新索引有效」与否（此时为 false，沿用 `raw::text` 口径）。
  3. 若旧索引不存在，执行 `CREATE INDEX IF NOT EXISTS events_search_trgm ON events USING gin (...)`
     （新库此时为空表；分区父表上直接建索引会为现有分区建子索引）。
  4. 按 `pg_index.indisvalid` 决定匹配口径（`validIndex`，`:79`）；新索引有效且旧索引仍在时，日志提示可删除
     `events_raw_trgm`（`:54`），并指向本文。
- **老库手工建新索引**：先升级 server（启动建出函数），在主库事务外：
  普通表 `CREATE INDEX CONCURRENTLY events_search_trgm ON events USING gin (openxdr_event_search_text(raw) gin_trgm_ops)`；
  分区表先在父表 `CREATE INDEX events_search_trgm ON ONLY events USING gin (...)`，再对每个子表
  `CREATE INDEX CONCURRENTLY` 同构索引并 `ALTER INDEX events_search_trgm ATTACH PARTITION <子表索引>`。
  确认 `indisvalid` 后滚动重启 server；日志出现「events_search_trgm 已可用，可以删除旧检索索引」后再删旧索引
  （普通表 `DROP INDEX CONCURRENTLY events_raw_trgm`，分区表带 `lock_timeout` 直接 `DROP INDEX`）。
  别在新索引有效前删旧索引：两个都没有时启动会在前台现建新索引。
- 分区表上的 `events_search_trgm` 由 server 启动建在父表上，新分区 ATTACH 时自动获得同构子索引；
  它不在 `eventpart.indexes` 里，因此**在线迁移的 `prepare` 不预建它**，`index` 步骤只按老表既有索引（含老表上的 trgm 索引）重建。

### 普通表重复 GUID 索引清理

`event_process_guid_ts(process_guid, ts) WHERE process_guid IS NOT NULL` 覆盖应用的非空 GUID 等值、批量与时间排序查询，
新库不再单独建单列 `event_process_guid(process_guid)`；`event_process_creation_guid` 与父进程索引仍保留。

老普通表不会在启动时自动删索引。先升级全部 server、确认联合索引 valid/ready，再由 DBA 在**普通 events 表**执行
`deploy/ha/drop-redundant-process-index.sql`（脚本核对 `relkind='r'`、联合索引列/谓词/有效性、旧索引定义，
`lock_timeout='5s'`、`statement_timeout='2min'`，`DROP INDEX CONCURRENTLY`，不删事件；分区父索引不支持并发删除，脚本会拒绝）。
迁移工具会保留老表既有索引，需清理的普通表应在分区迁移之前处理。完成后确认 `to_regclass('public.event_process_guid') IS NULL`。
该脚本的守卫由 `server/internal/eventpart/index_cleanup_integration_test.go:13` 验证（分区父表拒绝、缺替代索引拒绝、
谓词收窄的联合索引拒绝、正确联合索引可删且重复执行安全、事件数不变）；
`server/internal/eventpart/process_index_integration_test.go:13` 验证去掉冗余索引后 GUID 查询结果正确且计划使用 `(process_guid, ts)` 联合索引。

## 10. 在线迁移（老库）

新部署直接是分区表，无需迁移。老库用 `server/cmd/eventpartition`：

```
DATABASE_URL=... eventpartition [-pgdata 数据目录] [-confirm] <步骤>
```

| 参数 | 默认值 | 说明 | 源码 |
|---|---|---|---|
| `-pgdata` | 空 | 数据库数据目录；`prepare`/`copy`/`index` 必须给，用于核对磁盘余量 | `server/cmd/eventpartition/main.go:32` |
| `-confirm` | `false` | 会改库的步骤必须加，否则拒绝（无演练模式） | `server/cmd/eventpartition/main.go:33`、`server/internal/eventpart/migration.go:96` |
| `-retention-days` | `30` | 与 server 的 `RETENTION_DAYS` 一致；更早的事件建成月归档分区 | `server/cmd/eventpartition/main.go:34` |
| `-chunk` | `1h` | `copy` 每批覆盖的事件时间跨度 | `server/cmd/eventpartition/main.go:35` |
| `-pause` | `0` | `copy` 每批间停顿 | `server/cmd/eventpartition/main.go:36` |
| `-lock-timeout` | `5s` | `prepare`/`switch`/`rollback`/`finish` 等锁上限，超时整步放弃 | `server/cmd/eventpartition/main.go:37` |
| `-day` | 空 | `repair` 只修这一天（`YYYY-MM-DD`，UTC） | `server/cmd/eventpartition/main.go:38` |

`Migrator.Run`（`server/internal/eventpart/migration.go:86`）：未知步骤报错；除 `check`、`verify` 外必须 `-confirm`；
取 advisory lock `openxdr:event-partition-migration`（`pg_try_advisory_lock(hashtext(...))`，另一进程在跑则报错）；
检查执行身份必须是 `events` 的属主（`requireOwner`，`:121`，否则新表/函数归错人，server 写入会被拒）；
然后执行对应步骤。`-pgdata` 用 `statfs` 读取非特权用户可用剩余字节（`server/cmd/eventpartition/main.go:64`）。

| 步骤 | 只读 | 做什么 | 可中断 / 重跑 |
|---|---|---|---|
| `check` | 是 | 阶段、表大小、预计耗时、空间需求与余量、前置条件 | 随时 |
| `prepare` | 否 | 一个事务：状态表 `event_partition_migration`、`events_next`（主键/外键/默认分区/初始日与归档分区，暂不建二级索引）、老表镜像触发器 | 原子；失败无残留 |
| `copy` | 否 | 按 `-chunk` 分批 `INSERT ... SELECT ... ON CONFLICT DO NOTHING`，每批提交并推进游标；空段跳到下一条记录的小时 | Ctrl-C 后重跑从游标续传 |
| `index` | 否 | 按老表二级索引在 `events_next` 各分区 `CREATE INDEX CONCURRENTLY` 并挂父索引；最后 `ANALYZE` | 失败留下的无效索引重跑时删掉重建 |
| `verify` | 是（写状态表） | 同一 REPEATABLE READ 只读快照逐日比对行数与 id 摘要；一致才进入 verified | 随时 |
| `repair` | 否 | 按日删新表多出的行、补老表有而新表缺的行（可 `-day`）；之后必须重新 `verify` | 可重跑 |
| `switch` | 否 | 一个短事务切换（见下） | 锁等不到整体回滚，可重跑 |
| `rollback` | 否 | 切回老表（见第 12 节） | 锁等不到可重跑 |
| `finish` | 否 | 删 `events_old`、镜像函数，阶段 `finished`，不可再回滚 | — |
| `abort` | 否 | 切换前放弃：摘镜像、删 `events_next`、镜像函数与状态表 | — |

**状态与阶段**（`server/internal/eventpart/migration.go:27`、`:37`）：状态表 `event_partition_migration` 单行（`id=1`），
记录 `phase`、`retention_days`、`copy_from`、`copy_to`、`cursor`、`copied`、`verified_trigger`、`foreign_keys`、`updated_at`。
阶段：`copying → copied → indexed → verified → switched → finished`；`repair` 在 `verified` 时把阶段退回 `indexed`；
`rollback` 回到 `indexed` 并清空 `verified_trigger`；`abort` 删状态表。

**前置检查 `preflight`**（`server/internal/eventpart/migration.go:310`）：PostgreSQL ≥ 13（分区表上的行级与约束触发器）；
`events` 是普通表；`events_next`/`events_old` 不存在；列定义与预期完全一致；索引全部非唯一且名称加 `_next`/`_old` 后 ≤ 63 字节；
`events` 上没有物化视图、publication、policy 或触发器（放行 `openxdr_assetmap_release`，它随老表改名/回滚，由分区触发器接手）。
`check` 还会按经验速率（30–80 MB/s 等）打印预计耗时，但 `check` 本身只读；`events` 已是分区表时 `check` 以非零退出并提示不需要迁移
（`server/cmd/eventpartition/check_integration_test.go:15`）。

**空间**：迁移期间新旧两份并存，需求 = 老表（含索引与 TOAST）× `SpaceFactor=1.2`（新表一份 + 两成 WAL/临时文件），
减去 `events_next` 已占空间；`prepare`/`copy`/`index` 开始前用 `-pgdata` 核对，不足或未给 `-pgdata` 直接拒绝
（`ensureSpace`，`server/internal/eventpart/migration.go:196`；`space`，`:210`）。主备两台都要留出同样余量。

**追平新写入**：`prepare` 在老表上挂 `openxdr_events_mirror` 行级触发器（`mirrorFunction`，`server/internal/eventpart/migration.go:48`；
`server/internal/eventpart/migration.go:422`），老表增删改在同一事务内同步到 `events_next`（`ON CONFLICT DO NOTHING` 去重）；
`moving_rows` 期间跳过。任何快照里两表一致，回填只需覆盖触发器生效前的行。唯一竞争是「回填读到一行、随即被删除」留下残行，
`verify` 的逐日摘要会发现，`repair` 修掉。

**初始分区**（`nextPartitions`，`server/internal/eventpart/migration.go:436`）：`firstDaily = 今天 - retentionDays`；
早于它的历史数据按月建归档分区 `[月初, 下月初/首个日分区)`；从 `firstDaily` 到今天+7 按日建分区。
预建范围外的时间戳（如未来 40 天）落默认分区（迁移全流程测试 `server/internal/eventpart/migration_integration_test.go:232`）。

**`copy` 续跑**（`:455`）：首次运行以 `min(ts)` 向下取整到小时为 `copy_from`、`max(ts)+1µs` 为 `copy_to`、游标置 `copy_from`；
每批一个事务，`INSERT ... ON CONFLICT DO NOTHING` 并更新 `cursor`/`copied`；空段查下一行跳到其小时；每 10 秒打印游标、速率与预计剩余；
`events` 为空直接置 `copied`。`-pause` 在批间让出 IO。

**`index`**（`:567`）：对老表每个非主键索引，先在 `ONLY events_next` 上建父索引（名加 `_next`），
再对每个分区 `CREATE INDEX CONCURRENTLY`（子索引名 `truncateName(分区名 + "_" + 去掉 "event_" 前缀的索引名)`，`:596`）并
`ALTER INDEX parent ATTACH PARTITION child`（`:639`）；已挂上的跳过，无效的 `DROP INDEX CONCURRENTLY` 后重建；全部挂上确认父索引
`indisvalid` 后 `ANALYZE events_next`。`indexMethod`（`server/internal/eventpart/partitions.go:329`）从 `pg_get_indexdef`
取 `USING` 之后部分，唯一索引直接拒绝。

**`verify`**（`:724`）：切换前比较 `events` 与 `events_next` 全量；切换后比较 `events_old` 与 `events`，
且只比对最老日分区之后的日子（已退役日分区整体删除、不经镜像同步，老表多出数据是预期的）。
`compare`（`:693`）在同一 `REPEATABLE READ` 只读事务内按 UTC 日统计 `count(*)` 与 `sum(hashtextextended(id::text, 0))`
（`dailySums`，`:673`）；镜像触发器必须存在且启用（`mirrorOID`，`:776`）。不一致返回错误并列出日子；
若阶段为 `indexed`/`verified` 且一致，记 `verified` 与 `verified_trigger`。`repair`（`:786`）按日删新表多出的行、补缺行，
`verified` 阶段会退回 `indexed`，必须重新 `verify`。

**`switch` 事务**（`switchOver`，`:927`；停写窗口就是它）：

1. 校验阶段 `verified`，镜像触发器 OID 与 `verify` 时记录的一致且启用（被改动/停用则要求重新 repair/verify）；
2. 确保 `events_next` 的日分区预建；
3. 事务 `lock_timeout`（默认 5s）内 `LOCK events` 与 `events_next` `ACCESS EXCLUSIVE`（拿不到整体放弃，可重跑）；
4. 核对两表最近 1 小时行数一致；
5. 取依赖 `events` 的普通视图（`dependentViews`，`:840`；非普通视图报错）与指向 `events` 的外键（`referencingKeys`，`:1023`）；
6. 删除指向老表的外键并保存到状态表 `foreign_keys`；
7. 摘掉老表镜像触发器；`events → events_old`（索引加 `_old`）；`events_next → events`（索引去掉 `_next`，主键约束改名走 `RENAME CONSTRAINT`）；
8. 按原定义 `CREATE OR REPLACE VIEW` 重绑视图（保留 `reloptions`，如 `security_barrier`）；
9. `EnsureReleaseTrigger` 挂删除级联与证据保护触发器；
10. 在新表 `events` 上挂反向镜像（→ `events_old`，供回滚）；状态写 `switched` 并提交。

停写窗口只有目录操作、一小时计数与少量小表校验。切换后 server 下一轮维护自动接手预建与退役；观察无误后 `finish`，有问题 `rollback`。
`finish`（`:1114`）删除 `events_old`、镜像触发器与 `openxdr_events_mirror()` 函数；`abort`（`:1150`）只在切换前可用，摘触发器、删
`events_next`、函数与状态表，老表原样不动。同一时间只允许一个迁移进程（advisory lock）。

## 11. 生产执行步骤（Patroni 一主一同步副本）

正式执行前，先在备份恢复的副本上跑完整流程量出实际耗时。

1. **先升级全部 server 到本版本**并确认 `/readyz`。旧版本在切换后会因 `ON CONFLICT (id)` 与不带 hook 的 `Schema.Create` 失败；
   必须在 `switch` 前全部换掉，之后也不能回退旧版本。
2. 把 `eventpartition` 二进制拷进主库与备库容器，两边各跑 `check -pgdata $PGDATA`。**执行身份必须是 `events` 属主**（server 连接用户）；
   以超级用户连接时在连接串加 `role=<属主>`，例如 `DATABASE_URL="postgres:///openxdr?host=/var/run/postgresql&role=openxdr"`。
3. 低峰期 `prepare -confirm -retention-days <与 RETENTION_DAYS 一致>`（只短暂锁老表写入）。
4. `copy -confirm`，IO 紧张加 `-pause 200ms`；关注复制延迟与 `pg_wal`；可随时 Ctrl-C 续传。
5. `index -confirm`；关注 `pg_index.indisvalid`（无效索引会被重跑清理）。
6. 低峰期 `verify`（两表全扫、持长快照会推迟 VACUUM）；不一致则 `repair -confirm` 再 `verify`。
7. 低峰期 `switch -confirm`；拿不到锁换个时间重跑。
8. 观察 1–3 天：日志出现「预建事件分区」「退役过期事件分区」；切换后 `verify`（只比对仍在日分区内的日子）一致；检索、AI 查询、告警详情正常。
9. `finish -confirm` 删除 `events_old`，释放约一倍空间。

**旧普通表缺索引**：`eventpart.Migrate` 对普通表不改索引，升级前应先在主库事务外 `CREATE INDEX CONCURRENTLY` 补建
`event_process_guid_ts`、`event_conn_tuple_ts`、`event_process_creation_guid`（见第 2 节定义；`CREATE INDEX CONCURRENTLY` 前设
`lock_timeout='5s'`），核对 `indisvalid` 后再滚动发布；并发建索引完成前不要重启 server。迁移的 `index` 步骤会照老表已有索引重建。

## 12. 回滚

- **`switch` 之前**：`abort -confirm`，老表从头到尾未动（只多过一个镜像触发器）。
- **`switch` 之后、`finish` 之前**：`rollback -confirm`（`server/internal/eventpart/migration.go:1043`）。反向镜像让 `events_old`
  一直与新表同步；回滚在短事务内：取两表 `ACCESS EXCLUSIVE` → 摘新表镜像与删除触发器 → 改名还原（索引后缀还原）→
  保存的外键以 `NOT VALID` 加回 → 视图重绑 → 老表挂回 `events_next` 镜像 → 阶段回 `indexed`、清空 `verified_trigger`；
  提交后在事务外逐个 `VALIDATE CONSTRAINT`，不长时间锁表。退役期间整体删掉的日分区在老表里仍有完整数据（多出过期事件，
  老 janitor 会照常逐行清掉）；回滚后可以 `abort`，或 `verify → repair → switch` 再来（退役删掉的日子会显示差异，`repair` 补回）。
- **`finish` 之后**：`events_old` 已删，无工具化回滚；server 也不能回退到旧版本。只能从备份恢复。

## 13. 失败策略、边界与已知限制

- **去掉外键后的完整性**靠触发器与退役流程保证；绕过它们的操作（直接对分区 `TRUNCATE`/`DROP`、`session_replication_role = replica`）
  不会级联也不会保护证据。`temporal_evaluation_gaps` 不随事件删除，按自身保留期清理（`TEMPORAL_GAP_RETENTION_DAYS=0` 关闭）。
- **父表排他锁**：默认分区存在时不能 `DETACH CONCURRENTLY`，退役要短暂拿父表 `ACCESS EXCLUSIVE`；不排队等锁，而是在 SAVEPOINT 里
  `NOWAIT` 每 100ms 试一次、最多 30s；一直有长查询时本轮失败、过期数据多留一轮，日志报「退役过期事件分区失败」。
- **日分区 SHARE 锁**：退役复制证据（整分区扫一遍）期间迟到写入该日的事件等待；与写迟到事件的事务可能死锁，PG 中止一方
  （入库事务由 JetStream 重投，退役下一轮重来），不产生错误数据。
- **月归档分区每次退役整体重建**，大小取决于当月被告警/证据引用的事件量；引用很多的月份更慢（仍不持父表排他锁）。
- **分区 DDL 锁等待 3s**：`attachDay` 等不到下一轮；`retireDay` 等不到整体回滚重来。预建落后时新事件暂落默认分区，
  由维护任务在后续预建时搬回；近一天默认分区有写入会打告警。
- **不带 `ts` 的按 id 查询**代价随分区数增长；50 个上下的分区数在 PostgreSQL 16 下可接受。
- **迁移期间**写放大（镜像）；`verify` 的长快照推迟 VACUUM；`switch` 要求全部 server 已是新版本；同步备库需要同样磁盘与 WAL 余量，
  复制延迟会拖慢主库提交。`prepare` 后每行写入多一次镜像写入，直到 `finish`。
- **索引**：分区父索引不支持 `DROP INDEX CONCURRENTLY`，清理脚本只适用于普通表；新库与迁移后的库索引集合由
  `server/internal/eventpart/schema_test.go` 与迁移集成测试守住；老库新增部分索引需手工在线建，启动不会补。
- **关键词检索**：`events_search_trgm` 依赖 `pg_trgm` 扩展与数据库权限，建不了时降级为 `raw::text` 匹配或全表扫；
  UUID/哈希类关键词回退全文匹配不走索引；检索三档任一档超时返回不完整标记；旧索引与新索引同时缺失时启动会前台建新索引。

## 14. 源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/eventpart/schema.go` | 父表 DDL、`SchemaOption`、`Migrate`、删除级联/证据保护触发器、`PinnedIDs`、`derived` 清单 |
| `server/internal/eventpart/partitions.go` | 分区命名、`EnsureDays`/`attachDay`、`OldestDaily`、`Retire`/`retireDay`、`lockParent`、索引克隆 |
| `server/internal/eventpart/maintain.go` | `event-partitions` 单活维护：启动与每小时预建、默认分区近一天告警 |
| `server/internal/eventpart/migration.go` | 在线迁移各步（check/prepare/copy/index/verify/repair/switch/rollback/finish/abort）、状态表、镜像、空间与属主校验 |
| `server/internal/eventpart/rewrite.go` | 日分区重建 `RewriteDay`/`RewriteDayGuarded`、同日生命周期锁、`keepSelect` 校验 |
| `server/internal/eventpart/export_test.go` | 测试辅助 `SetParentLockWait`（缩短退役拿锁尝试时长） |
| `server/internal/eventpart/schema_test.go` | ent 列/索引与分区表 DDL 一致性、隐藏 events 与外键、命名与 `indexMethod` |
| `server/internal/eventpart/partition_integration_test.go` | 新库分区、预建搬默认分区、退役保证据/清派生、触发器替代外键、父表锁不排队 |
| `server/internal/eventpart/migration_integration_test.go` | 在线迁移全流程、续跑、残行修复、切换/回滚/收尾、属主校验 |
| `server/internal/eventpart/index_cleanup_integration_test.go` | 冗余 GUID 索引清理脚本守卫 |
| `server/internal/eventpart/process_index_integration_test.go` | 去掉冗余索引后 GUID 查询与执行计划 |
| `server/cmd/eventpartition/main.go` | 迁移 CLI：参数、`DATABASE_URL`、`-pgdata` 余量读取、信号取消 |
| `server/internal/eventsearch/eventsearch.go` | 检索函数与 `events_search_trgm`、启动 `Ensure`、匹配口径与谓词 |
| `server/internal/eventsearch/search.go` | 三档关键词检索与时限/完整性判定 |
| `server/internal/janitor/janitor.go` | 保留期编排：退役截止点（27h 保护）、逐日生命周期锁退役、归档/默认分区逐行清理 |
| `server/internal/testdb/testdb.go` | 测试库经 `eventpart.Migrate` 建分区表、清表时拆残留月归档 |
| `server/ent/schema/event.go` | `Event` 字段与索引定义（新增字段/索引须同步 `eventpart`） |
| `server/main.go` | 启动装配：schema 锁内 `eventpart.Migrate` + `eventsearch.Ensure`、janitor 与 `event-partitions` 单活 |
| `deploy/ha/drop-redundant-process-index.sql` | 普通表冗余 `event_process_guid` 索引的受保护并发清理脚本 |
| `server/internal/eventarchive/swap.go` | 冷归档 swap 调用 `RewriteDayGuarded`、复用 `PinnedIDs` |
| `server/internal/attemptoutcome/verify.go` | 用 `OldestDaily` 判断核验窗口是否超出保留期 |
