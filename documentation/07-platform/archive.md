# 冷归档

冷归档把过期但仍有取证价值的事件从热表移出、压成不可变冷块长期保留，并在查询与调查入口按需透明读取。它是 `events` 按天分区退役（见 [分区](partitioning.md)）之外的另一条保留路径：分区退役整片丢弃，冷归档则保留逐事件副本、可按 ID 定位、可整日还原，还能在分区被切走后挡住重传。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[分区](partitioning.md)、[集群与可观测性](cluster.md)、[检测链路](../03-detection/pipeline.md)、[事件模型](../01-overview/events.md)、[运维工具](tooling.md)、[冷归档等规模演练记录](../09-history/archive-rehearsal-2026-10-30.md)。

代码分布在 `server/internal/eventarchive`（冷块编解码、影子构建、对拍、度量、定位、单日切换与还原、状态汇总）、`server/internal/eventpart`（分区重写与同日生命周期锁、`PinnedIDs`）、`server/internal/ingest`（重传判重接线）、`server/cmd/eventarchive`（命令行）。

## 1. 阶段划分与状态

| 阶段 | 做什么 | 状态 |
|---|---|---|
| **A 影子归档** | 只读 `events`，把候选事件编码成冷块写进新表，块 + locator + run 计数同事务，逐事件对拍 | 已实现 |
| **B1 冷热读取** | `/api/events` 先查热表，再按同参数与同组权限查冷块，合流去重；覆盖缺口进响应体 `coverage` | 已实现 |
| **B2 定位与物化** | locator 索引按事件 ID 定位（`Locate` / `Exists`）、证据物化（`Materialize`）、归档边界（`Boundary`） | 已实现 |
| **C 单日切换与恢复** | `plan` → `swap` → `restore`：把已验证 run 覆盖的一天重建成只保留「钉住 + 非归档口径 + 无冷副本」的行；重传判重接线 | 已实现（**只在测试库验证**，生产启用前须单日试点） |
| **P0–P6 加固** | 基线反例、批量恢复、locator、原子切换、消费者闸门、查询闭环、生命周期 | 已实现（见第 12 节） |
| **P7 等规模演练** | 260 万行单日实测（shadow 25.7s、swap 37.7s、restore 123.1s、Exists 未命中 p50=2.5ms） | 已完成，见 [演练记录](../09-history/archive-rehearsal-2026-10-30.md) |
| 后续修订 R1–R6 | 同日生命周期锁、restore 会话锁与记录、beacon 扫描完成标记、locator 完成标记、解读覆盖契约版本、gap 清理断链 | 已实现 |
| 冷块自动回收 | 按策略自动清理冷块 | 未实现（现按 run 手工删） |

阶段 A 的铁律：**不改动、删除或切换 `events` 的任何一行**，不 `DETACH`/`ATTACH`/`DROP` 分区，不调用 `eventpart.Retire`，不给 `events` 加外键或触发器。写入只发生在三张新表：`event_archive_chunks`、`event_archive_runs`、`event_archive_locator`（`server/internal/eventarchive/schema.go:25`）。唯一例外是 `Materialize`：往 `events` 插入一条原本只在冷块里的事件（`ON CONFLICT DO NOTHING`），不删不改既有行。阶段 C 是**唯一会删数据**的环节，任何一条闸门不满足就拒绝执行。

## 2. 冷块格式

一块冷块 = 头部 + 载荷。头部在库里是 `event_archive_chunks` 的列；导出或单独存档时 `Block.MarshalBinary` 拼回字节布局（`server/internal/eventarchive/chunk.go:179`），读端 `DecodeBlock` 可独立解码（`server/internal/eventarchive/chunk.go:194`）：

```
magic(8) "OXDRARC1" | format(1) | codec(1) | count(4, BE) | plainLen(8, BE) | plainSHA256(32) | payload
```

| 字段 | 含义 |
|---|---|
| `magic` | 固定 `OXDRARC1`（`server/internal/eventarchive/chunk.go:29`） |
| `format` | 格式版本，当前只有 `FormatV1 = 1`（`server/internal/eventarchive/chunk.go:31`）；不能识别的版本直接拒绝 |
| `codec` | `0` = 原文（`CodecPlain`）；`1` = zstd（`CodecZstd`，`klauspost/compress/zstd`，`EncodeAll`、并发 1、级别 1；`server/internal/eventarchive/chunk.go:34`、`:98`） |
| `count` | 块内事件条数 |
| `plainLen` | 解压后明文字节数 |
| `plainSHA256` | 明文的 SHA-256，用于发现载荷损坏 |
| `payload` | zstd frame 或未压缩明文 |

载荷是逐行 JSON（`\n` 分隔、末行不带 `\n`），每行一条事件，字段顺序由 `Event` 声明顺序固定（`server/internal/eventarchive/chunk.go:63`），因此同输入两次编码字节完全一致。字段与 `events` 公共列一一对应：`id`、`ts`（RFC3339Nano、UTC）、`class_uid`、`source`、`asset_id`、`process_guid`、`parent_process_guid`、`username`、`conn_tuple`、`raw`（原样写入 jsonb 文本，不重新压紧转义，避免对拍字节漂移）。可空列写 `null`。压缩压不小（已压缩数据、太短块）时退化 `codec=0` 存原文（`server/internal/eventarchive/chunk.go:144` `seal`）。

**读的硬上限**（都在解压前判断，不按头部声明的大小分配内存）：

| 上限 | 值 | 行为 |
|---|---|---|
| `plainLen` | 16 MiB（`MaxPlainLen`，`server/internal/eventarchive/chunk.go:39`） | 超出直接报错；zstd 解码器也设了 `WithDecoderMaxMemory` 同上限（`server/internal/eventarchive/chunk.go:112`） |
| `count` | 8192（`MaxCount`，`server/internal/eventarchive/chunk.go:41`） | 超出直接报错 |
| 单条事件 | 4 MiB（`MaxEventBytes`，`server/internal/eventarchive/chunk.go:43`） | 构建时跳过并计数，不进冷块；swap 时该行留热 |

解压后核对 `sha256(明文)` 与 `plainLen`，再按 `\n` 切行反序列化并核对条数；任一项不符即返回错误与 `nil`，**不返回部分结果**。空块不允许写入。头部布局冻结：ID Bloom filter 不进字节布局，它是块的一条可空列 `id_bloom`；P2 起读取走 locator，Bloom 仅作随行过滤元数据（`BloomBits=10`、3 个 hash、最小 64 B、8 字节对齐，`server/internal/eventarchive/chunk.go:49`）。

## 3. 三张新表

`EnsureSchema`（`server/internal/eventarchive/schema.go:83`）以 `CREATE TABLE IF NOT EXISTS` 幂等建三张表，老库补加可空列 `id_bloom`：

```
event_archive_chunks(id pk, run_id, seq, day, class_uid, source, first_ts, last_ts,
                     event_count, format, codec, plain_len, payload_len, plain_sha256,
                     payload, id_bloom, created_at, UNIQUE(run_id, seq))
  索引：(day, class_uid, source)、(first_ts, last_ts)
event_archive_runs(id pk, started_at, finished_at, status, day_from, day_to, classes, sources,
                   scanned, archived, pinned_skipped, chunks, error, detail)
event_archive_locator(event_id, chunk_id → chunks.id ON DELETE CASCADE, PRIMARY KEY (event_id, chunk_id))
  索引：(chunk_id)
```

- **没有任何指向 `events` 的外键或触发器**：冷归档与 `events` 只有「某一轮扫描时读到过」的关系，由 `run_id` + 对拍证明。
- `status` 常量：`building`（构建结束、等对拍）→ `verified`（对拍通过，`detail.verified_at` 记时间）；构建或对拍出错记 `failed`，原因写 `error`（`server/internal/eventarchive/schema.go:11`）。`verified` 是**粘性资格**：通过过一次就保持，冷块之后被改坏不会自动回退。
- `detail` 记构建明细（`scanned`、首末 ts、`oversized` / `oversized_ids`（最多 20 个 id）、封块阈值）与逐日切换记录 `days.<UTC 日>`、恢复记录 `days.<UTC 日>.restore`。
- 重叠副本合法（多次 shadow 同一范围各一个新 `run_id`，locator 每 run 每块各一行）。

## 4. 影子归档（阶段 A）

```
DATABASE_URL=... eventarchive shadow -from 2026-09-01 -to 2026-09-14 [-classes 4001,4003] \
    [-sources agent,sensor] [-chunk-events 2048] [-chunk-bytes 1048576] -confirm
```

1. 不加 `-confirm` 直接拒绝（`server/internal/eventarchive/shadow.go:149`，没有演练模式）。
2. 建 run 行，`status=building`（`server/internal/eventarchive/shadow.go:44`）。
3. 只读扫描 `events`：`ts >= from AND ts < to+1d`、`class_uid = ANY(classes)`、`source = ANY(sources)`，排除被钉住的事件（`id NOT IN (eventpart.PinnedIDs)`，`server/internal/eventarchive/scan.go:65-67`）。
4. 按 `ChunkEvents`（默认 2048）或 `ChunkBytes`（默认 1 MiB 未压缩）封块（`server/internal/eventarchive/shadow.go:18`）；每块一个事务写 `event_archive_chunks`、该块 locator 行、累加 run 的 `archived`/`chunks`（`writeChunk`，`server/internal/eventarchive/shadow.go:331`），三者同生共死。
5. 扫描结束写 `scanned` / `pinned_skipped` / `detail` / `finished_at`，`status` 保持 `building`，等 `verify`。

**pin 排除先于归档判定**：被 `alerts.event_id`、`temporal_evidence.event_id`、`temporal_detections.anchor_id`（`alert_id` 非空）引用的事件不归档，计入 `pinned_skipped`；直接复用 `eventpart.PinnedIDs`（`server/internal/eventpart/schema.go:194`）。

**分组与封块**：分块以 `(day, class_uid, source)` 为界；按 `(类别, 来源)` 分组、组内 `ORDER BY ts, id` keyset 分页流式读取（每批 `scanBatch=1000`，`server/internal/eventarchive/scan.go:20`、`:98`），内存里只有一批事件加正在封的块。**超大事件**：单条编码后超过 `ChunkBytes` 时单独成块；超过 4 MiB 时跳过并记 `oversized` 与 id（最多 20 个），swap 时留热。**一致性**：整个扫描固定在一个只读 `REPEATABLE READ` 事务快照里（`server/internal/eventarchive/scan.go:72`），不给 `events` 加锁；构建结束核对 `scanned == archived + pinned_skipped + oversized`，对不上就让这轮 `failed`（`server/internal/eventarchive/shadow.go:70`）。**口径固定**：未给 `-sources` 时在构建开始时把来源清单固定写入 run 行，`verify` 用同一份重查。

## 5. 对拍

```
DATABASE_URL=... eventarchive verify -run <uuid>
```

1. 先核 run 自己的账：`chunks` / `archived` 与 `event_archive_chunks` 实际行数、条数一致；`failed` 的 run 不能对拍（`server/internal/eventarchive/verify.go:111`）。
2. 按 run 的 `day_from/day_to/classes/sources` 只读重查候选集（同样排除 pin），与按 `seq` 解码出的事件**逐事件全字段比对**（含 `raw` 逐字节）。
3. 每块自洽：`event_count` 与解出条数、块内同属一个 `(日, 类别, 来源)`、`first_ts`/`last_ts` 与首末条一致、块内 ts 不回退。
4. **locator 成员集合校验**（`checkLocatorMembers`，`server/internal/eventarchive/verify.go:257`）：块解码成员集合必须与 `event_archive_locator` 中该块的成员集合**精确相等**；缺行、多行、错指块都报错。
5. 全部一致才把 run 置 `verified` 并写 `detail.verified_at`（`server/internal/eventarchive/verify.go:171`）。

错误分三类：`events` 里多出候选或冷块里多出事件 → `ErrCandidatesChanged`（`server/internal/eventarchive/verify.go:19`，带首个差异 id）；字段/SHA/解压/locator 集合不符 → 字段级差异或「冷块已损坏 / 数据不一致」，不误报成候选集变化。单条超 4 MiB 的事件两边同规则跳过。P2 之前写的、没有 locator 行的老块必须先进 `backfill-locator`。

## 6. 空间度量与报告口径

```
DATABASE_URL=... eventarchive report -run <uuid>
```

`Measure`（`server/internal/eventarchive/report.go:65`）全部数字来自真实查询：归档前（被归档事件在 `events` 里的条数、整行字节 `sum(pg_column_size(t.*))`、所在日分区整分区大小）与归档后（`sum(plain_len)`、`sum(payload_len)`、压缩比 `plain_len/payload_len`、`event_archive_chunks` 表 + TOAST + 索引总大小、runs 表大小）。`Report.String` 输出（`server/internal/eventarchive/report.go:198`）。

口径注意：

- `sum(pg_column_size(t.*))` 是 jsonb 二进制行宽，`plain_len` 是 JSON 文本字节数，两者不是同一分母；压缩比只按 `plain_len/payload_len`。
- 日分区大小是**整分区口径**（含当天未归档类别与全部索引），与冷归档表不是同一批事件，只作量级参考。
- **节省量不得按 run 相加**：同一事件被多个 run 归档时，热表只省一份，冷块按份数付成本；`report` 按 run 各自报数（都会数到这批事件）。跨 run 汇总节省须按事件 id 去重后只计一份，成本照实相加。
- 阶段 A 后 `events` 行仍在，归档前后两个数可并列看；阶段 C 的 `swap` 才真正释放空间。`report` / `status` 要解码全部冷块，耗时与归档条数成正比，大 run 低峰期跑。

## 7. 冷热读取（阶段 B1 / P5）

**开关**：`EVENT_ARCHIVE_READ=1` 才把 `*sql.DB` 交给 `/api/events` 与 related/explain 调查入口，默认关闭（`server/main.go:1419` `archiveConn`）。开启时启动阶段先跑 `EnsureSchema`，失败只告警并降级为「没有冷层」；关闭但库里有冷块时启动日志告警。**swap 之前必须在全部节点开启 `EVENT_ARCHIVE_READ=1`**。

### 7.1 `eventarchive.Query`

```go
Query(ctx context.Context, db *sql.DB, f Filter) ([]Event, Coverage, error)
```

`Filter`（`server/internal/eventarchive/query.go:36`）与 `Coverage`（`server/internal/eventarchive/query.go:49`）：

| 条件 | 含义 |
|---|---|
| `From` / `To` | 按 `ts`，左闭右开 |
| `AssetIDs` | **nil 不限**（全局 admin）；**非 nil 受限**：`asset_id` 为 NULL 或不在集合里一律丢弃，空切片表示「一无所见」 |
| `Classes` / `Sources` | 空表示不限 |
| `IDs` | 按事件 ID 精确定位，可与其它条件叠加 |
| `Before` / `Username` / `Fields` | 分页边界、用户名、字段筛选（与热表同一组参数） |
| `Limit` | `<=0` 用 1000（`defaultLimit`，`server/internal/eventarchive/query.go:22`） |

- 候选块按元数据收窄（`first_ts`/`last_ts` 与窗口相交、`class_uid`、`source`，`chunkWhere` `server/internal/eventarchive/query.go:448`），解压后逐事件精确匹配；结果 `(ts, id)` 倒序、去重，最多 `Limit` 条。
- **预算**：单次最多解压 200 块（`maxScannedChunks`，`server/internal/eventarchive/query.go:26`）。`Coverage` 区分 `Truncated`（命中超 `Limit` 或预算没扫完）与 `ScanIncomplete`（还有候选块因预算没解压），两者可同时为真。
- **块损坏**：头部/SHA/条数/块内自洽任一不符，`Query` 整体返回错误并带块 id；表不存在返回 `ErrNoSchema`（`server/internal/eventarchive/query.go:76`，部署状态）；表在但无块返回空结果不报错（`server/internal/eventarchive/query.go:128`）。

### 7.2 `/api/events` 对象契约

响应体 `eventsResponse`：`{from, to, items, truncated, coverage, nextCursor}`（`server/internal/api/events.go:54`）。

| 字段 | 类型 | 含义 |
|---|---|---|
| `items` | 数组 | 热表行与冷块事件合流去重，按 `(ts, id)` 倒序，最多 `limit` 条；行字段 `id`/`ts`/`classUid`/`source`/`assetId`/`username`/`connTuple`/`raw`/`automation`（可省略） |
| `truncated` | bool | **纯条数信号**：返回条数达到 `limit`；与扫描是否完整无关，可与 `coverage.scan_complete=true` 同时为真 |
| `coverage` | 对象 | `hot_searched` / `cold_searched` / `scan_complete` / `reason`（`server/internal/api/events.go:47`） |
| `nextCursor` | 字符串 | 仅 `truncated && coverage.scan_complete` 时给出，base64 编码 `ts\|id` |

`reason` 枚举（`server/internal/api/events.go:65`）：`hot_keyword_degraded`（热表关键词检索超时，优先级最高）、`keyword_not_searched`（关键词不搜冷块）、`no_archive_schema`（冷读开着但未建表）、`scan_incomplete`（预算耗尽，`cold_searched=true`）、`before_archive`（窗口整体早于最早冷块）；空串 = 无缺口。块损坏直接 `500` 带块 id，不走 `reason`。归档表在但无冷块时不报缺口。

合流规则（`archiveEvents`，`server/internal/api/events.go:275`）：热表行优先（带告警与自动化信息），冷块补入，按 `(ts, id)` 去重、倒序、截到 `limit`；冷查询的 `To` 补 1ns（热表 `ts <= to`，冷查询左闭右开）。组权限复用 `visibleAssets`（admin 不限；非 admin 仅可见资产，`asset_id` 为 NULL 的冷事件只有 admin 能看）。`X-Archive-Coverage`（`chunks=N;matched=M;truncated=0\|1` 或 `skipped=…`）与 `X-Truncated` 是调试摘要，**真源是响应体 `coverage`**；`matched` 是冷层命中数（含与热表重复），不是合流后新增条数。

### 7.3 调查入口的冷层口径（阶段 P5）

- **related / explain（`/api/events/{id}/related|explain`）**：`loadEventHotOrCold` 先查热表，查不到按 id 经 `Locate` 读冷事件（`server/internal/api/eventai.go:205`、`:223`），**只读**——不自动物化、不自动 pin；权限同 `/api/events`，越权与不存在同报 `404`；`ErrNoSchema` / `ErrLocatorIncomplete` 时 `404` 并在响应体说明「冷层状态未知」，块损坏如实 `500`。响应 `archive.target_from_archive`（目标是否来自冷层）与 `archive.candidates_hot_only=true`（关联候选恒只查热表，`server/internal/eventai/eventai.go:173`）；发给模型的输入固定追加 `CandidatesHotOnlyNote`（`server/internal/eventai/eventai.go:177`）；解读缓存键带覆盖契约版本 `cov1`（`server/internal/api/eventai.go:118`）。
- **Pi 的 SQL query 工具**：每次结果带静态范围声明 `coverage{tables:["events","alert_events"], hot_only:true, note}`（`server/internal/agentchat/query.go:147`）；queryrole 的组视图同样只覆盖热表（`server/internal/queryrole/queryrole.go:227`、`:236`）。
- **triage 调查工具**：`query_events` 等工具的 `coverage` 文本明示只覆盖热表与保留范围（`server/internal/triage/tools.go:225`、`server/internal/triage/eventcontext.go:88`、`server/internal/triage/eventraw.go:58`）。
- **前端**：事件页零结果且 `coverage.reason` 非空时展示 warning 级提示（关键词缺口附恢复指引），有结果但覆盖不完整时展示 info 级提示（`web/src/pages/EventsPage.tsx:158`）；AI 抽屉显示目标冷层来源与候选边界（`web/src/components/EventAIDrawer.tsx:138`）。

## 8. 按 ID 定位与证据物化（阶段 B2）

### 8.1 locator 索引与 R4 完成标记

`event_archive_locator` 是「事件 id → 块」索引：主键 `(event_id, chunk_id)` 让按 id 定位从扫全部块元数据变成一次 btree 探查；`chunk_id` 索引服务按块查成员（对拍集合校验与覆盖性推导）。locator 行与块 INSERT 在同一事务（`writeChunk`），块删除时 `ON DELETE CASCADE` 连带消失；「在 locator 里」=「有这个块的冷副本」——swap 的删除依据用的就是这一点。

老块（P2 前无 locator 行）用 `backfill-locator` 一次性回填（`BackfillLocator`，`server/internal/eventarchive/backfill.go:141`）：列出缺行块 → 逐块 load/Decode/check → 每块单事务 `INSERT` locator（不加 `ON CONFLICT`）→ 收尾核对反连接 `chunks LEFT JOIN locator WHERE l IS NULL` 数量为 0。幂等、不要求热行存在、块级失败回滚、重跑只处理剩余块。前提：并发新块写入必须已走 `writeChunk` 原子新路径，旧版本写入进程须先退出。

**R4 完成标记**：`settings[archive.locator.complete]`（键 `archive.locator.complete`，`server/internal/eventarchive/backfill.go:44`）。回填收尾核验通过才发布 `true`；标记为 `true` 时 `Locate`/`Exists` 未命中只需读这一个键即可断言「确定不存在」，不再全库反连接（3.8 万块规模下每次未命中全扫曾使延迟线性劣化）。标记缺失/`false`/读不懂时退回反连接判定，发现缺行块报 `ErrLocatorIncomplete`。手工增删 locator 行不会使标记失效，**动过 locator 必须重跑 `backfill-locator` 校正**。

### 8.2 `Locate` / `Exists` / `Boundary`

```go
Locate(ctx context.Context, db *sql.DB, id uuid.UUID) (Event, bool, error)
LocateTx(ctx context.Context, tx *sql.Tx, id uuid.UUID) (Event, bool, error)
Exists(ctx context.Context, db *sql.DB, id uuid.UUID) (bool, error)
Boundary(ctx context.Context, db *sql.DB) (last time.Time, ok bool, err error)
```

| 情形 | 返回 |
|---|---|
| 命中 | `found=true` + 事件（跨 run 多副本内容一致，命中任一副本即可；块自洽仍校验） |
| 索引未命中，且完成标记为 `true` 或反连接无缺行块 | `found=false, err=nil`：**确定**冷层没有 |
| 索引未命中，标记未发布且仍有缺行块 | `ErrLocatorIncomplete`（`server/internal/eventarchive/lookup.go:38`）：**无法确认**，不得当 `false` 用 |
| 索引行指向的块解不出该 id | 错误（locator 与载荷不一致），不返回 `found=false` |
| 块损坏 / 冷归档表不存在 | 错误（后者 `ErrNoSchema`） |

`Locate`（`server/internal/eventarchive/lookup.go:54`）先探查 locator 候选块，再逐块 load/Decode/check 精确比对 id。`Boundary`（`server/internal/eventarchive/lookup.go:164`）返回 `max(last_ts)` 与是否已有冷块，是接入判重时间闸门的唯一依据；只读一条聚合、不缓存。`LocateTx` 在调用方事务快照内定位，供 R1 引用补链使用。

### 8.3 `Materialize` 与引用补链

`Materialize`（`server/internal/eventarchive/lookup.go:195`）把一条冷事件物化回 `events`：单事务 `INSERT ... ON CONFLICT DO NOTHING`（`insertEventTx`，`server/internal/eventarchive/lookup.go:223`），幂等；R1 起取该事件归属日的**共享生命周期锁**（`eventpart.LifecycleLockShared`），与同日 swap/retire 的排他锁互斥。冷层没有返回 `(false, nil)`；索引覆盖不完整时返回 `ErrLocatorIncomplete`。`asset_id` 指向已删除资产时外键报错、整条回滚，不静默改写成 NULL。不经过检测器、不产告警、不改派生表、不回写冷块。

`EnsureHotEvents`（`server/internal/eventarchive/lookup.go:252`）是 R1 引用补链：调用方须已持共享生命周期锁；热行在则照常写引用，不在则经 `LocateTx` 定位并同事务物化回热表；冷层也没有或定位状态说不清则让引用事务失败，**不提交悬空引用**。

## 9. 单日切换与恢复（阶段 C）

同一批事件在 `events` 与冷块各有一份后，阶段 C 才把它们从热表移走、真正释放空间。先看计划（`plan`），再动数据（`swap`），可回滚（`restore`）。

```go
Plan(ctx, db, runID, day) (SwapPlan, error)        // 只读
Swap(ctx, db, runID, day) (SwapPlan, error)        // 重建该日分区（会删行）
Restore(ctx, db, runID, day) (int64, error)        // 把该日冷事件批量物化回 events（幂等）
```

`SwapPlan`（`server/internal/eventarchive/swap.go:39`）：`Day`、`Archived`（口径内未 pin 行数，事务外估计）、`KeepPinned`、`KeepOther`、`Total`、`Guard`（P4 只读评估）、`Kept`/`Dropped`（swap 事务内实测）。

### 10.1 集合定义：删什么、留什么

```
H = 本次锁定的当日日分区热事件集合
C = 本 run/day 已验证冷块对应的原始事件集合（= 该日该 run 的 locator 成员）
S = 本 run 的类别、来源范围
P = 本次受保护的证据事件集合（PinnedIDs，事务内重读）

D = H ∩ C ∩ S − P      # 本次实际删除集
K = H − D              # 本次实际保留集
```

保留口径 `keepSelect`（`server/internal/eventarchive/swap.go:436`）与归档口径共用 `scopePredicate`，三条判定互补穷尽：

| 行 | 条件 | 去向 |
|---|---|---|
| 被 pin（`id IN (PinnedIDs)`，锁内重读） | 证据保护 | 留热 |
| 口径外（非本 run 类别/来源） | 不属于本次归档 | 留热 |
| **没有本 run 冷副本**（不在 locator 里） | shadow 之后到达，或单条超 4 MiB 未进冷块 | 留热 |
| 口径内 ∧ 未 pin ∧ 有本 run 冷副本 | D | 移出热表 |

事务外 `coldCount` 预检只把「计划移出 N、实际移出 M」的差额写进 `detail.days` 的 `note`，不再阻断；**plan 是观察值，不是冻结快照**。事务内核对后无可删行时明确报「无需切换」（`ErrNothingToRewrite`）。

### 10.2 拒绝条件（任一不满足就拒绝，一个字节都不动）

| 条件 | 为什么 |
|---|---|
| run 不存在，或 `status != verified` | 没对拍通过的归档不能当删除依据（`server/internal/eventarchive/swap.go:149`） |
| `day` 不在 run 的 `day_from..day_to` 内 | 范围外的一天没有「本 run 的归档」可言 |
| 该日没有独立日分区（行在 `events_default`） | 本流程不碰默认分区，要求先 `EnsureDays`；退役后同日再 swap 也拒绝（`server/internal/eventarchive/swap.go:567`） |
| `Plan.Archived == 0` | 口径内连一个候选都没有 |
| P4 切换闸门不放行 | 见 10.3；拒绝信息带日结束、有效下限数值与各消费者原因（`server/internal/eventarchive/guard.go:400`） |
| 同日分区重写已被另一操作持有（advisory try 锁） | 见 10.4 |

## 10.3 P4 切换闸门：MIN_AGE 有效下限与消费者追平

swap 把一天移出热表前要过两道只读闸门（`Guard`，`server/internal/eventarchive/guard.go:100`；`Plan` 附带评估供人核对，`Swap` 据此拒绝）。

**有效下限（年龄项）**：`日结束 ≤ now − effective`，其中 `effective = max(适用项)`：

```
min-age    EVENT_ARCHIVE_MIN_AGE_DAYS（默认 14 天），运营下限，总是适用（server/internal/eventarchive/guard.go:33、:35）
temporal   max(规则目录实际最大窗口, 24h) + LateGrace(2h) + pruneSlack(10min)
           （规则目录读不到时退保守常量 24h + LateGrace + 1h，与 janitor retireGuard 同口径；guard.go:176）
beacon     max(BEACON_LEARNING_DAYS, BEACON_WINDOW_HOURS)（默认 7d / 12h），仅口径含 4001+agent（guard.go:47-50）
assetmap   7 天无游标回填常量（assetmap.backfill），仅口径含 4001/5001/5020（guard.go:45）
```

年龄判定用**日结束**（次日零点，`DayEnd`），不是日开始；各项是否适用由 `scopeIntersects`（`server/internal/eventarchive/guard.go:219`）判定。配置值解析失败直接报错，不静默退默认（`minAgeDays`，`server/internal/eventarchive/guard.go:192`）。`EVENT_ARCHIVE_MIN_AGE_DAYS=0` 只绕运营下限，temporal 边界与消费进度仍生效。

**消费者追平（进度项）**：口径相交的消费者都要有越过待切日的**持久**进度（`ConsumedThrough`，`server/internal/eventarchive/guard.go:295`；`checkConsumption`，`:370`），`Through` 须 `≥ DayEnd`：

| 消费者 | 进度来源 | 证明 | 不证明 |
|---|---|---|---|
| beacon | `settings[archive.beacon.scan]`（R3，`server/internal/eventarchive/progress.go:27`、`:53`），载荷 `{through, at, rev}`；`rev` 为 `learning=…,window=…` 指纹（`server/internal/eventarchive/progress.go:45`） | `ts ≤ through` 的 4001/agent 事件已全部读过且基线/告警副作用已提交；空区间也推进 | `through` 之后的迟到事件；重启游标回退（重复告警由基线唯一性挡住） |
| assetmap | `settings[assetmap.cursor]`（jsonb `{"ts":…,"id":…}`，与事件同事务落库） | 4001/5001/5020 已物化进资产画像与依赖边到该时间 | 游标之后的事件；无 settings 行时是否从未跑过 |
| ueba | `process_baselines` 的 `max(first_seen)` | 1007 至少被读到该时间 | 精确游标（批次无新组合时落后，按它拒绝是保守方向） |
| automation | `ssh_logins` 的 `max(ts)` | 近窗口内有登录被收进过 `ssh_logins` | 非登录的 3002 事件；窗口外行已删 |

**unknown 的方向是拒绝**：任一相关消费者没有持久进度可读（或 beacon 标记损坏、`rev` 与当前环境变量不一致）就拒绝切换。`EVENT_ARCHIVE_MIN_AGE_DAYS` 默认 14（`server/internal/eventarchive/guard.go:35`）；`BEACON_LEARNING_DAYS` / `BEACON_WINDOW_HOURS` 默认 7 / 12（`server/main.go:594`、`:595`）。

### 10.4 事务边界与并发

`Swap`（`server/internal/eventarchive/swap.go:143`）经 `eventpart.RewriteDayGuarded`（`server/internal/eventpart/rewrite.go:175`）在**单个事务**里完成：

1. `SET LOCAL lock_timeout='3s'`（`eventpart.LockTimeout`，`server/internal/eventpart/partitions.go:21`）；先取 **advisory try 锁** `pg_try_advisory_xact_lock(hashtext('openxdr:eventpart:rewrite:'||day))`（`server/internal/eventpart/rewrite.go:216`），同一分区并发重写第二个立即明确拒绝；再取**同日生命周期排他锁** `pg_advisory_xact_lock(hashtext(LifecycleLockKey(day)))`（`server/internal/eventpart/rewrite.go:229`），与引用写入事务的共享锁互斥（R1）。
2. 对日分区 `LOCK TABLE … IN SHARE MODE`（读照常，该日迟到写入等待）。
3. 建暂存表 `events_pYYYYMMDD_rewrite` → 复制保留行 → `cloneIndexes`（`server/internal/eventpart/partitions.go:294`，不在排他锁窗口建索引）。
4. **锁内集合校验 `swapVerify`**（`server/internal/eventarchive/swap.go:460`，复制后与分区替换前各跑一次）：事务内重读 P；确定 D（口径 ∧ 未 pin ∧ 在本 run locator 里）；核对暂存表 == H − D；断言 D ⊆ locator。任一步失败整体回滚。
5. 派生状态按 10.5 决策表清理；`DETACH → DROP → RENAME → ATTACH` 同一事务。
6. **逐日记账与分区替换同一事务**（`recordSwapDay`，`server/internal/eventarchive/swap.go:597`）。

PostgreSQL DDL 事务性保证任何一步失败都整体回滚；终检把并发 pin 的竞态窗口压缩到 `[终检, commit]`。`retire` 不取 per 分区 try 锁，与 swap 由分区 DDL 锁顺序串行化。生命周期锁 key 为 `openxdr:lifecycle:<UTC 日>`（`eventpart.LifecycleLockKey`，`server/internal/eventpart/rewrite.go:25`），多日操作按 UTC 日升序取锁避免成环。

## 10.5 派生状态决策表

重写的派生清理只删「随本次切换被移出热表」的事件对应的派生行；保留行的派生行不动。swap 与 retire 口径不同（V09）：

| 表 | swap 是否清 | 依据 |
|---|---|---|
| `temporal_matches` | 清 | 默认口径 4001/4003 不产生行（no-op）；扩到 3002 前重新评审 |
| `temporal_candidates` | 清 | Guard 的 temporal 项保证被删候选已超出所有在线版本的求值范围（安全条件是「已失效」，不依赖异步 Prune 已执行） |
| `temporal_evaluation_gaps` | **不清** | 诊断记录，有真实读者 `GET /api/temporal-gaps`；swap 顺带删会让缺口清单在保留期前静默缩水。R6：这类 gap 由 janitor 按 gap 自身 `created_at` 的诊断保留期（`TEMPORAL_GAP_RETENTION_DAYS`，默认 30 天，0 关闭；`server/main.go:608`、`server/internal/janitor/janitor.go:430`）清理，不 JOIN `events`；仍留在日分区里的事件的 gap 照旧随 retire 差集清理 |
| `temporal_detections` | 清 | 已出告警的检测锚点在 `PinnedIDs` 里被保留；能删的只有被抑制（`alert_id NULL`）的检测，与 retire 同口径 |
| `identity_observations` / `identity_local_snapshots` | 清 | 默认口径下 no-op；读者 JOIN `events`，扩口径前重新评审 |

实现：`swapDerivedSkip` 只跳过 `temporal_evaluation_gaps`（`server/internal/eventarchive/guard.go:458`），经 `RewriteHooks.DerivedSkip`（`server/internal/eventpart/rewrite.go:124`、`:289`）注入；retire 走默认清单。

### 10.6 逐日记录：`detail.days` 与对账

每个 run 的 `detail.days.<UTC 日>` 记当天实际切换结果：

```json
{"swapped_at":"…RFC3339…","kept":N,"dropped":M,"run_day_verified":true,"note":"预检差额说明（可省略）"}
```

写入用 `jsonb_set` 合并进 `{days}` 对象（同 run 多日互不覆盖，重复切换同一日覆盖该日记录），与分区替换**同一事务**提交。对账：`status -run` 排出逐日记录；`kept + dropped` 对照该日分区切换前后行数，`dropped` 对照该日该 run 的 `sum(event_count)`，`kept` 对照分区现存行数。

### 10.7 restore：批量物化，不是精确撤销

`Restore`（`server/internal/eventarchive/swap.go:237`）的目标是该 run/day 的 **C 集合**（全部冷块成员），不是某次 swap 的 D：`swap 后 H−D`，`restore 后 (H−D) ∪ C`。

- **按块批量物化**：每块 load/Decode/check 一次，随后单事务用一条 typed unnest 的 `INSERT … ON CONFLICT DO NOTHING` 写回整块（`insertEvents`，`server/internal/eventarchive/swap.go:339`，10 列，参数个数与块内条数无关）。已在热表的行跳过并如实计数。
- **块级原子**：当前块解码、校验或写入失败只回滚该块，此前已提交块保留；返回 `(已插入数, 错误)` 两者同时有效（部分完成），错误带块 id 与原因；重跑靠主键幂等继续，无需进度账本。
- **R2 会话锁与记录**：整次恢复持有同日**会话级排他生命周期锁**（专用连接，`LockDaySessionExclusive`，`server/internal/eventarchive/lifecycle.go:47`），从枚举块到最后一块提交 + 完成记录全程；每块前 `Alive` 确认锁连接仍在（`server/internal/eventarchive/lifecycle.go:64`），连接断开后续块立即中止；`Release` 先显式 unlock 再 close（`server/internal/eventarchive/lifecycle.go:81`）。`detail.days.<day>.restore` 记 `running` / `done` / `failed`、`inserted`、`failed_chunk`、`note`（`server/internal/eventarchive/swap.go:615`、`:628`）。
- 不经过检测器、不产告警、不改派生表、不回写冷块。`asset_id` 指向已删除资产时该块整块回滚，错误含外键与块 id，不静默改写；其余已完成块保留。
- 规模实测：单日 260 万行 restore 123.1s（≈19,000 行/s）、swap 37.7s（见 [演练记录](../09-history/archive-rehearsal-2026-10-30.md)）；换环境须重测。

### 10.8 三类校验分开 + `status`

| 类别 | 含义 |
|---|---|
| 构建期对拍（`verify`） | `run.status == verified`，粘性资格：证明对拍那一刻冷块与热表逐字段一致，不证明此后仍一致 |
| 冷副本自校验（现在时刻） | 逐块 Decode + 头部/摘要核对 + locator 成员集合核对；证明此刻块自洽、索引对得上块，不证明与热表一致 |
| 操作记录（`detail.days`） | 证明那一天真的切过、事务内实测多少，不证明冷块当前健康 |

`RunState`（`server/internal/eventarchive/state.go:73`）只读汇总三者，CLI `status -run` 打印（`server/internal/eventarchive/state.go:131`）。典型组合：verified + 自校验通过 + 已操作 = 正常；verified + 自校验失败 + 已操作 = 对拍后冷块被改坏（`status` 不回退）；verified + 通过 + 无操作 = 可切未切；building + 通过 = 未对拍，不能作删除依据。自校验要解压整个 run，大 run 低峰期跑。

### 10.9 生命周期：swap → retire → restore 的规范顺序

```
日分区仍存在： shadow → verify → plan → swap → 可选 restore
                                    ↓
热保留期到期：                      retire（eventpart.Retire，janitor 同一入口）
                                    ↓
日分区已不存在：               可选 restore（按当前分区路由）
```

不变量（P6 逐条验证，`server/internal/eventarchive/p6_lifecycle_integration_test.go`）：

- **同一天要 swap 必须在 retire 前完成**；retire 不无限等待 shadow/swap。
- 没赶上 retire 的热行不能再靠 shadow 恢复（行已随分区消失），已有冷副本仍可读。
- **退役后同日再 swap 明确拒绝**；**retire 后 restore 仍允许**：恢复行按当前分区路由，覆盖该日的月归档分区 `events_aYYYYMM` 优先，无覆盖分区时落 `events_default`。
- **restore 不撤销退役、不重置热保留期**：恢复行带原始 `ts` 回来，janitor 下一轮保留期清理会再次删除非 pin 行，被 pin 的行保留。
- **swap 后该日再次 shadow 不重复归档**；两个 run 主动覆盖同一天形成的重叠副本合法，但重叠副本计入成本、节省不重复计算。
- 删除冷块前须确认它不是所需原始事件的**唯一副本**；locator 随块 `CASCADE`。restore 成功不是删冷块的理由。

## 10.10 重传判重接线（EVENT_ARCHIVE_DEDUP）

`swap` 把行移出热表后，`INSERT ... ON CONFLICT DO NOTHING` 看不到它们：迟到或重传的老事件会被当成新事件重新入库、重新检测。第一方通过 `EVENT_ARCHIVE_DEDUP=1` 开启冷层判重（`server/main.go:1100`；`Processor.Archive` 默认 `nil`，`server/internal/ingest/processor.go:46`）。

连接器独立于此开关，事务内按归档边界查询 `LocateTx`。命中冷层时跳过，`ErrLocatorIncomplete` 记警告并累计 `openxdr_archive_dedup_failopen_total{stage="lookup"}` 后照常入库，其他错误回滚重试（`server/internal/ingest/processor.go:195-206`、`server/internal/ingest/connector.go:127-138`）。

第一方判重遵循以下规则。

- **依赖方向**：`ingest` 定义最小接口 `ingest.ArchiveDedup`（`Archived` + `ArchiveBoundary`，`server/internal/ingest/archive.go:25`），适配器在 `main.go`；`eventarchive` 不知道自己在被谁调用。
- **时间闸门 + 60 秒缓存**：只有 `envelope.Timestamp <= 归档中最晚的 last_ts` 才查冷层；边界走 `CachedArchive` 的 60 秒 TTL（`DefaultArchiveBoundaryTTL`，`server/internal/ingest/archive.go:34`；`NewCachedArchive`，`:59`）。`Archived` 不缓存（单条存在性正是要判定的结果）。边界缓存放在 `ingest` 侧，冷读、覆盖度统计、证据物化不复用会过期的边界。
- **插入点：先查后插，紧接在 `INSERT ... ON CONFLICT` 之前**（`server/internal/ingest/processor.go:244`、`:249`；`archivedBefore` 见 `server/internal/ingest/archive.go:115`）。命中冷层按重复处理（`stored=false`，不入库、不检测、不产告警）。不选「插入后再删」：检测副作用已发生，删行回滚不了它们。
- **失败策略：fail-open**。`Archived` 报错（块损坏、`ErrLocatorIncomplete`、库不可用）或边界读不到时照常入库并继续检测——把「无法确认」当「已归档」会永久丢掉真实事件；重复告警最多由告警去重窗口吸收。每次 fail-open 计入 `openxdr_archive_dedup_failopen_total{stage}`（`stage` 为 `boundary` 或 `lookup`，`server/internal/telemetry/metrics.go:50`、`:51`），日志按同原因每分钟一条限流（`server/internal/ingest/archive.go:144`、`:161` `archiveWarn`）。冷归档表不存在同样 fail-open。多节点各自缓存边界，切换后最多 60 秒内重放刚切走的事件可能重新入库（不丢事件）。
- **这条判重实际覆盖哪些事件**：被 `alerts` / 时序证据钉住的事件不进冷块、也不被 swap 移走，其重放仍由 `ON CONFLICT` 挡住；真正依赖冷层判重的是「归档时没有告警」的旧事件。

**运营不变式**：

1. **一旦开始用 `eventarchive swap` 切走分区，server 的 `EVENT_ARCHIVE_DEDUP` 必须为 `1`**，否则重放会重复入库、重复告警。
2. **`EVENT_ARCHIVE_READ` 同样必须有效**（`server/main.go:1419`）：已有切走数据的部署不能靠关闭读取悄悄变成「查询完整」。CLI 的 swap 成功输出会提醒（`server/cmd/eventarchive/main.go:352`），但 CLI 读不到 server 的环境变量。
3. 两者相互独立：一个管 `/api/events` 与调查入口的冷读，一个管接入判重，各开各的。

## 11. 命令行速查

```
DATABASE_URL=... eventarchive <子命令>

  ensure-schema                                     建三张冷归档表（幂等）
  shadow -from YYYY-MM-DD -to YYYY-MM-DD [选项] -confirm
                                                    影子归档：只读 events 写冷块（会写库）
       -classes 4001,4003     归档类别（默认 4001,4003）
       -sources agent,sensor  来源（默认范围内全部）
       -chunk-events 2048     单块事件条数上限
       -chunk-bytes 1048576   单块未压缩明文字节上限
  verify -run <uuid>                               重扫对拍，通过后置 verified
  status -run <uuid>                               三类状态分层（只读；自校验要解压全部块）
  backfill-locator [-confirm]                      报告缺口块数；-confirm 才逐块回填 locator 行
                                                    （一次性迁移，幂等；成功后发布完成标记）
  report -run <uuid>                               归档前后大小、压缩比与含索引对比
  locate -id <uuid>                                按事件 ID 找一条冷事件（只读）
  materialize -id <uuid> -confirm                  把一条冷事件物化回 events（幂等，不产告警）
  plan -run <uuid> -day YYYY-MM-DD                 单日切换计划（只读估计，实际以事务内实测为准）
  swap -run <uuid> -day YYYY-MM-DD -confirm        重建该日分区（唯一删数据的环节）
  restore -run <uuid> -day YYYY-MM-DD -confirm     把该日冷事件批量物化回 events（幂等，块级事务）
```

入口 `server/cmd/eventarchive/main.go:90`（`run`）。`shadow` / `materialize` / `swap` / `restore` / `backfill-locator` 会写库，不加 `-confirm` 直接拒绝（没有演练模式）；`verify` 只改 run 状态列；`ensure-schema` 只建表；`locate` / `plan` / `status` 只读。失败一律非零退出码。与其他运维命令一样，二进制要放进能连到主库的环境里跑（需 `DATABASE_URL`）。

## 12. 配置与环境变量

| 变量 | 默认 | 作用 | 位置 |
|---|---|---|---|
| `EVENT_ARCHIVE_READ` | 关（非 `1` 即关） | 开启冷热读取与调查入口按 ID 查冷层；启动先 `EnsureSchema`，失败降级为无冷层 | `server/main.go:1419` |
| `EVENT_ARCHIVE_DEDUP` | 关（非 `1` 即关） | 开启接入路径冷层重传判重；启动时探一次边界写日志 | `server/main.go:1100` |
| `EVENT_ARCHIVE_MIN_AGE_DAYS` | 14 | P4 切换年龄项运营下限；非法非负天数直接报错 | `server/internal/eventarchive/guard.go:33` |
| `BEACON_LEARNING_DAYS` | 7 | beacon 有效下限与扫描完成标记指纹 | `server/main.go:594`、`server/internal/eventarchive/guard.go:49` |
| `BEACON_WINDOW_HOURS` | 12 | 同上 | `server/main.go:595`、`server/internal/eventarchive/guard.go:50` |
| `TEMPORAL_GAP_RETENTION_DAYS` | 30（0 关闭） | R6：janitor 按 `created_at` 清理 swap 移出事件的 gap | `server/main.go:608`、`server/internal/janitor/janitor.go:430` |
| `RULES_PATH` / `TEMPORAL_RULES_PATH` | `../rules` / 空 | Guard 读取时序规则最大窗口；读不到退保守常量 | `server/internal/eventarchive/guard.go:176` |
| `DATABASE_URL` | 必填 | CLI 连接主库 | `server/cmd/eventarchive/main.go:48` 附近（`main`） |

数据库侧的持久键（都在 `settings` 表）：`archive.beacon.scan`（beacon 扫描完成标记，`{through,at,rev}`）、`assetmap.cursor`（资产图谱游标）、`archive.locator.complete`（locator 覆盖完成标记，bool）。`Server` 不写冷归档，所有冷归档写入仍走 CLI（或接入判重只读）。

## 13. 已验证的内容

单元测试（无 DB）：冷块编解码（`server/internal/eventarchive/chunk_test.go`：全字段往返、空块拒绝、头部篡改必报错、截断、超上限先拒绝后解码、不可压退化 `codec=0`、两次编码字节一致）；冷查询（`query_test.go`：过滤边界、`AssetIDs` nil/空集合语义、去重倒序、`Limit`、坏块整体报错、200 块预算、两种缺口区分）；Bloom（`lookup_test.go`：零漏报、假阳性与对齐处理）。

集成测试（专用库，`-tags integration`）按阶段：P0 基线/反例（`p0_baseline`、`p0_counterexamples`）；P1 批量恢复（`p1_batch_restore`：NULL vs 空串、最大块、块级失败与重跑）；P2 locator（`p2_locator`：三者原子、集合校验、回填幂等、跨 run 多副本、索引执行计划）；P3 原子切换（`p3_swap_guards`：pin 竞态、swap/swap、swap/restore、swap/retire、失败回滚、逐日记录）；P4 闸门（`p4_guards`：min-age 有效下限、0 时 temporal 边界仍生效、消费者 unknown 拒绝与追平放行、派生表逐项按决策表）；P5 覆盖度（`p5_coverage`、`api/events_archive`、`api/eventai` 相关）；P6 生命周期（`p6_lifecycle`：T21 完整链、T22 多日记录、退役后再 swap 拒绝、restore 双路由、重叠 run、资产外键显式失败、RunState 三态）；R1/R2（`r12_lifecycle_lock`：生命周期锁、restore 块间隙互斥、连接死亡）、R3/R4（`r34_guard_probe`：beacon 标记、locator 完成标记）、R6（`r56_coverage_gap`：gap 清理全链路）；读取与判重（`query_*`、`swap_integration`、ingest 的 `archive_*`）。

## 14. 已知限制与后续

- **冷块不是 WORM**：摘要与载荷同库同行，有写权限者可同时改掉两者；SHA256 只覆盖意外损坏，不提供防篡改证明。取证级防篡改（WORM/签名链/跨块哈希链）是独立后续。
- **冷保留与容量预算没有自动化**：无自动清理器；试点必须先明确冷数据保留范围、最大占用与到达上限停止归档的操作规则。按 run 手工删块（`DELETE FROM event_archive_chunks WHERE run_id=…`，locator 随块 CASCADE）前须确认不是唯一副本。
- **容量与延迟数据来自演练**：260 万行单日净节省 ≈934 MB/日（≈0.36 MB/千行归档事件）、压缩 15.48×、swap 持锁 37.7s、restore 123.1s，但**空载容器、无并发业务负载**；WAL 未逐项记录（P1 中型实测 45 万行 restore 产 1.85 GB WAL，等规模外推 ≈10.7 GB）；生产锁等待与并发延迟须在试点时重测（P7/V15 门禁）。详见 [演练记录](../09-history/archive-rehearsal-2026-10-30.md)。
- **审计缺失**：冷读、物化、切换、还原都没有独立审计事件；有操作结果记录（`run.detail` / `detail.days`）与正确性证明，但「谁在什么时候做了什么」没有。审计产品化是独立后续。
- **外部 SQL 直查组视图只覆盖热表**：Pi 的 query 与 queryrole 组视图都不含冷数据（每次结果带静态声明）；关键词检索不进冷层（`reason=keyword_not_searched`）。扩大覆盖需独立设计（冷层关键词索引 / 组视图扩展），当前如实声明缺口。
- **`temporal_evaluation_gaps` 按诊断时间清理（R6）**：swap 不清；retire 只能清仍留在日分区里的事件的 gap；已 swap 移出的事件的 gap 由 janitor 按 gap 自身 `created_at` 与 `TEMPORAL_GAP_RETENTION_DAYS`（默认 30 天，0 关闭）清理，不 JOIN `events`。
- **阶段 C 只在测试库验证过**：切换是分区 DDL（父表排他锁窗口在 `DETACH`/`ATTACH` 期间），需低峰窗口、先 `verify`、消费者追平；生产试点前按单日试点顺序执行。
- **重叠副本**：同一条事件多轮 run 归档时 `Locate` 返回先解到的副本，不比较副本差异；每副本一致性由各自 run 的对拍负责。节省量不得按 run 相加（第 6 节）。
- **`report` / `status` 要解码全部冷块**：耗时与归档条数成正比，大 run 低峰期跑。
- **`X-Archive-Coverage` / `X-Truncated` 头是调试摘要**：真源是响应体 `coverage`；调试期结束后头会移除。
- **边界缓存 60 秒**：各节点独立；切换/新归档后最多 60 秒内重放仍可能被判成新事件（不会丢事件）。按 run 删块会让边界回退，也落在缓存滞后窗口里。
- **locator 完成标记的手工风险**：任何人手工增删 locator 行而不重跑 `backfill-locator`，标记不会自动失效，未命中仍答「确定不存在」（`server/internal/eventarchive/backfill.go:39` 附近注释）。

## 15. 源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/eventarchive/chunk.go` | 冷块 `Event`/`Block`、`EncodeBlock`/`seal`、`DecodeBlock`、头部校验、zstd 单例、ID Bloom |
| `server/internal/eventarchive/schema.go` | 三张表 DDL、`EnsureSchema`、run 状态常量 |
| `server/internal/eventarchive/shadow.go` | `Shadow` 影子构建、封块阈值、`shadowWriter`、`writeChunk` 原子写块/locator/计数 |
| `server/internal/eventarchive/scan.go` | 固定口径 `plan`、`scanCandidates`（REPEATABLE READ 快照）、`scanGroup` keyset 分页 |
| `server/internal/eventarchive/verify.go` | `Verify` 逐事件对拍、`checkLocatorMembers`、`ErrCandidatesChanged` |
| `server/internal/eventarchive/report.go` | `Measure` 空间度量、`Report.String` 口径输出 |
| `server/internal/eventarchive/query.go` | `Filter`/`Coverage`/`Query`、预算 `maxScannedChunks`、`ArchiveExtent`、`ErrNoSchema` |
| `server/internal/eventarchive/lookup.go` | `Locate`/`LocateTx`/`Exists`/`Boundary`/`Materialize`/`EnsureHotEvents`、`ErrLocatorIncomplete` |
| `server/internal/eventarchive/backfill.go` | `BackfillLocator`、`LocatorMissing`、`settings[archive.locator.complete]` |
| `server/internal/eventarchive/swap.go` | `Plan`/`Swap`/`Restore`、`keepSelect`、`swapVerify`、`insertEvents`、`detail.days` 记录 |
| `server/internal/eventarchive/guard.go` | P4 `Guard` 有效下限与消费者追平、`ConsumedThrough`、`swapDerivedSkip`、`refusal` |
| `server/internal/eventarchive/progress.go` | R3 beacon 扫描完成标记 `BeaconScanKey`/`RecordBeaconScan`/`BeaconScanRev` |
| `server/internal/eventarchive/lifecycle.go` | 同日会话级排他生命周期锁 `LockDaySessionExclusive`/`DayLockGuard`/`Alive`/`Release` |
| `server/internal/eventarchive/state.go` | `RunState` 三类状态分层汇总、`RunStateReport.String` |
| `server/internal/eventarchive/*_integration_test.go` | P0–P6、R1/R2、R3/R4、R6 集成测试与回归 |
| `server/internal/eventpart/rewrite.go` | `RewriteDay`/`RewriteDayGuarded`、生命周期锁、`DerivedSkip`、暂存重写 |
| `server/internal/eventpart/schema.go` | `PinnedIDs`（告警/时序证据/锚点共用口径）、派生清理清单 |
| `server/internal/eventpart/partitions.go` | `DailyName`、`ArchiveName`、`Retire`、`LockTimeout`、`cloneIndexes` |
| `server/internal/ingest/archive.go` | `ArchiveDedup` 接口、`CachedArchive` 60s TTL、`archivedBefore` fail-open 与日志限流 |
| `server/internal/ingest/processor.go` | `Processor.Archive` 字段、`store` 先查冷层再 `INSERT` |
| `server/internal/api/events.go` | `/api/events` 对象契约、`coverage` 原因枚举、`archiveEvents` 冷热合流、`visibleAssets` |
| `server/internal/api/eventai.go` | related/explain 冷事件定位（`loadColdEvent`）、`archive` 边界、`cov1` 缓存版本 |
| `server/internal/eventai/eventai.go` | `HotOnlyCoverage`、`CandidatesHotOnlyNote` |
| `server/internal/agentchat/query.go` | Pi SQL query 的静态 `queryCoverage` 声明 |
| `server/internal/queryrole/queryrole.go` | 组视图 `events` / `alert_events`（只覆盖热表） |
| `server/internal/janitor/janitor.go` | `sweepTemporalGaps`（R6 按诊断期清理 gap） |
| `server/internal/telemetry/metrics.go` | `openxdr_archive_dedup_failopen_total{stage}` 指标 |
| `server/main.go` | `EVENT_ARCHIVE_READ`/`EVENT_ARCHIVE_DEDUP` 接线、`archiveConn`、`archiveDedup` 适配器、beacon/gap 环境变量 |
| `server/cmd/eventarchive/main.go` | 冷归档 CLI 全部子命令与 `-confirm` 约束 |
| `web/src/pages/EventsPage.tsx`、`web/src/components/EventAIDrawer.tsx` | 覆盖缺口提示与冷层来源展示 |
