# 时序检测

时序检测（`server/internal/temporal`）在单事件 Sigma 命中之上做跨事件计数、严格序列与窗口共现，补出「先失败爆破再侦察」「下载执行后写持久化」这类链路告警。它由 `TEMPORAL_RULES_PATH` 显式开启、默认关闭，**已实现并接入 `ingest.Processor`**（不是旧文档标注的「开发中」）。入口为 `server/internal/temporal/`，接入点在 `server/internal/ingest/processor.go:258` 与 `server/internal/ingest/temporal_alert.go:22`。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[检测链路](pipeline.md)、[Sigma 规则引擎](sigma.md)、[事件模型](../01-overview/events.md)、[数据模型](../01-overview/data-model.md)、[REST API](../07-platform/api.md)、[冷归档](../07-platform/archive.md)、[分区表](../07-platform/partitioning.md)、[部署](../deployment.md)。

## 1. 总览与状态

| 维度 | 现状 | 源码依据 |
|---|---|---|
| 启用方式 | 未设 `TEMPORAL_RULES_PATH` 时完全不生效，走原单事件路径；设置后整批严格加载基础+时序规则 | `server/detection_rules.go:11`、`server/main.go:176` |
| 失败策略 | 首次加载失败直接 `os.Exit(1)`；运行期重载失败保留旧快照 | `server/main.go:178`、`server/internal/temporal/catalog.go:63` |
| 规则目录 | 仓库带 `temporal-rules/` 共 **28 条**（7 `event_count` / 20 `sequence` / 1 `temporal`），随镜像拷贝但不默认启用 | `temporal-rules/`、`server/Dockerfile:51` |
| 信号输入 | `rules/signals/` 共 **7 条** `openxdr_signal: true` 规则，不单独告警 | `rules/signals/`、`server/internal/sigma/engine.go:193` |
| 持久状态 | PostgreSQL 表 `temporal_rule_snapshots` / `temporal_candidates` / `temporal_detections` / `temporal_evidence` / `temporal_evaluation_gaps` | `server/internal/temporal/postgres.go:21` |
| 清理 | 候选由单活任务清理；缺口由 janitor 按 `TEMPORAL_GAP_RETENTION_DAYS`；无引用归档随 `RETENTION_DAYS` | `server/main.go:196`、`server/main.go:606`、`server/internal/janitor/janitor.go:81` |
| 接口 | `GET /api/temporal-gaps`、`GET /api/temporal-rule-snapshots[/{revision}]` | `server/main.go:1441` |
| 可观测 | `openxdr_temporal_skipped_total{reason}` 指标 | `server/internal/telemetry/metrics.go:39` |

> 文档漂移提示：`temporal-rules/README.md:167` 仍写「22 条规则」，实际目录 28 条；`validation/temporal/README.md:21` 写「81 个回放用例」，实际 `cases.json` 87 例 + `auth-burst-cases.json` 54 例（共 141 例）。`server/Dockerfile:51` 注释仍写「开发中」，按代码已接线可用。

数据流：

```text
事件入库事务（ingest.Processor.store）
  ├─ snapshot.EvaluateBase + Overlay 自定义命中 ──┐
  ├─ snapshot.CandidateRules（叠加 EvaluateSignals）┤ 仅被时序规则引用的规则 ID
  └─ snapshot.Observe(tx, event_id, ids)
        ├─ 读 events/asset/group → Scope（asset/account/asset_source_ip）
        ├─ 迟到检查（>2h 记 late 缺口）→ 候选写入 temporal_candidates
        ├─ 回查 [t-最大窗口, t+最大窗口] 候选 → Rule.Evaluate → 仅记录终点 ≥ 本事件的新命中
        ├─ 写 temporal_detections / temporal_evidence（幂等）
        └─ 返回 Match → p.temporalAlert 合成告警、回填 detections.alert_id
```

## 2. 规则格式

时序规则是 OpenXDR 自有 YAML 契约（不宣称兼容 Sigma correlation），字段由 `server/internal/temporal/rule.go:36` 定义，`Compile` 用 `KnownFields(true)` 拒绝未知字段并要求单文档（`server/internal/temporal/rule.go:51`）。

```yaml
id: temporal:linux-account-auth-burst
title: 同账号短时跨主机登录失败集中出现
author: OpenXDR
kind: event_count
group_by: account
within: 10m
rules: [9c4e6b2d-8f13-47a5-9e07-3d5a8c1f6b42]
threshold: 5
min_assets: 2
level: high
```

| 字段 | 约束 | 源码 |
|---|---|---|
| `id` | 非空；不得与基础规则 ID 冲突；不得用保留前缀 `xdr:` | `server/internal/temporal/rule.go:66` |
| `title` | 省略时回退为 `id` | `server/internal/temporal/rule.go:120` |
| `author` | 可空，去首尾空白 | `server/internal/temporal/rule.go:123` |
| `kind` | `event_count` / `sequence` / `temporal` | `server/internal/temporal/rule.go:81` |
| `within` | Go duration，1 秒至 24 小时 | `server/internal/temporal/rule.go:62` |
| `rules` | 引用当前基础规则快照中存在的 ID，否则拒绝 | `server/internal/temporal/rule.go:115` |
| `threshold` | 仅 `event_count` 必填，2–10000 | `server/internal/temporal/rule.go:83` |
| `group_by` | `asset`（默认）、`account`、`asset_source_ip` | `server/internal/temporal/rule.go:74` |
| `min_assets` | 仅 `event_count`，1–100 默认 1；>1 必须 `group_by: account` 且 ≤ `threshold` | `server/internal/temporal/rule.go:99` |
| `level` | 省略默认 `medium`(3)；`informational`=1、`low`=2、`medium`=3、`high`=4、`critical`=5；未知值拒绝 | `server/internal/temporal/rule.go:69` |

三类规则语义：

| kind | `rules` 形态 | 命中条件 | 源码 |
|---|---|---|---|
| `event_count` | 恰好 1 条，可重复阈值计数 | 窗口内命中该规则的事件数 ≥ `threshold`，且不同资产数 ≥ `min_assets` | `server/internal/temporal/evaluate.go:121`、`:164` |
| `sequence` | 2–8 步，可重复同一 ID（如失败×5） | 按 `rules` 顺序找到严格递增时间的前序事件，终点命中最后一步 | `server/internal/temporal/evaluate.go:144`、`:177` |
| `temporal` | 2–8 条**互不相同**的基础规则 | 窗口内每条规则各由一个不同事件命中，不论先后、允许同时间戳 | `server/internal/temporal/evaluate.go:137`、`:188` |

`group_by` 对应实体（`Scope{Group, Entity}`）：

| 取值 | 实体构造 | 说明 |
|---|---|---|
| `asset` | 资产 UUID 字符串 | 同组同资产；默认 |
| `account` | `account:<小写去空白 username>`（`AccountEntity`） | 同组同账号跨资产累计；只认事件 `username` 列，不做域前缀/UPN 互认；空用户名记 `no_account` |
| `asset_source_ip` | `asset-source-ip:<资产UUID>\|<规范化来源IP>`（`AssetSourceIPEntity`） | 同组同资产同来源 IP；来源由 `authfields.SourceIP(raw)` 取；不同来源不凑阈值，告警仍按资产合并 |

## 3. 加载、快照与热重载

配置项（均来自 `server/main.go`）：

| 环境变量 | 默认 | 说明 |
|---|---|---|
| `RULES_PATH` | `../rules` | 基础 Sigma 规则目录 | `server/main.go:176` |
| `TEMPORAL_RULES_PATH` | 空（关闭） | 时序规则目录或符号链接；设置后进入严格快照模式 | `server/main.go:178` |
| `RULES_RELOAD_SECONDS` | 30 | 整批重载周期（秒），≤0 不重载 | `server/main.go:177`、`server/internal/temporal/catalog.go:64` |
| `TEMPORAL_GAP_RETENTION_DAYS` | 30 | 缺口诊断保留天数，0 关闭；与 `RETENTION_DAYS` 独立 | `server/main.go:606`、`server/internal/janitor/janitor.go:45` |

- **两种模式**：`TEMPORAL_RULES_PATH` 为空时 `loadDetectionRules` 用宽松的 `sigma.LoadDir`（坏规则跳过），返回 `nil` 时序 Store；非空时构造 `temporal.Store` 并 `Reload`，使用 `sigma.LoadDirStrict` 整批拒绝任何加载失败或重复 ID（`server/detection_rules.go:11`、`server/internal/sigma/snapshot.go:12`）。
- **原子快照**：`Snapshot` 私有持有基础 `*sigma.Engine`、时序 `[]*Rule`、引用集合、最大窗口、归档与版本哈希，调用者无法只热更一半（`server/internal/temporal/snapshot.go:22`）。`Store` 以 `atomic.Pointer[Snapshot]` 发布；`Reload` 失败不覆盖旧快照，版本相同不切换（`server/internal/temporal/snapshot.go:188`、`:193`）。`Watch` 周期重载并记录版本变更（`server/internal/temporal/catalog.go:63`）。
- **一次事件一个快照**：`ProcessBatch` 在整批事务开始时取一次 `Temporal.Current()`，若配置了时序但无有效快照直接报错，不退回空规则（`server/internal/ingest/processor.go:106`）。
- **版本哈希**：`sha256(base.Revision() + 按 ID 排序的 len:id:digest)`，只取内容，不含目录名；回滚到内容相同的目录得到同一 revision（`server/internal/temporal/snapshot.go:175`、`server/internal/sigma/snapshot.go:37`）。
- **最大窗口**：快照内所有规则 `within` 的最大值 `MaxWindow()`，决定候选回查与清理范围（`server/internal/temporal/snapshot.go:163`、`:34`）。
- **归档**：快照序列化成格式 1 文档 `{format, revision, base, temporal}`（规则原文），`RestoreArchive` 可重编译并校验哈希；`ViewArchive` 只校验与解析时序规则、不编译基础规则（`server/internal/temporal/archive.go:18`、`:29`、`:101`）。

### 不可变版本目录发布

原地逐文件修改无法保证整目录来自同一次发布；生产使用不可变版本目录 + 符号链接切换（`server/internal/temporal/snapshot.go:82`）：

```text
/opt/openxdr/temporal-rules/
  v-20261020-1/
    linux-auth-burst.yml
    SHA256SUMS            # 最后写：sha256sum *.yml > SHA256SUMS
  current -> v-20261020-1
```

- 每次加载先把 `RULES_PATH` 与 `TEMPORAL_RULES_PATH` 各自 `EvalSymlinks` 成实际目录，再整批读取，同一次加载不会混读新旧目录（`server/internal/temporal/snapshot.go:87`、`:99`）。
- `TEMPORAL_RULES_PATH` 本身是符号链接时，目标目录**必须**带 `SHA256SUMS`；缺失即报「可能尚未写完」（`server/internal/temporal/snapshot.go:114`）。普通目录（非链接）不强制清单，但带了同样逐一核对。
- 清单为 `sha256sum` 文本格式 `<十六进制摘要>  <相对路径>`，只允许 `.yml`/`.yaml`；格式错、重复项、摘要不符、目录中有未列出的规则文件、清单列出的文件缺失，全部整批拒绝（`server/internal/temporal/snapshot.go:139`、`:171`、`:222`）。
- 发布步骤：写完新目录与清单后原子替换链接 `ln -s v-<新> current.tmp && mv -T current.tmp current`；下个重载周期整体切换，失败保留旧快照。HA 发布脚本 `deploy/ha/release.sh:91` 以「排序后全部 yml 内容哈希前 12 位」命名 `v-<哈希>`、写 `SHA256SUMS`、原子切换 `current` 并保留最近 5 个版本；compose 只读挂载整个 `temporal-rules/` 到 `/temporal-rules`，`.env` 设 `TEMPORAL_RULES_PATH=/temporal-rules/current`（`./docker-compose.ha-node.yml:166`、`deploy/ha/README.md:115`）。
- 基础规则目录不要求清单，但基础与时序规则必须成套发布；时序规则引用缺失的基础规则整批拒绝。
- `./docker-compose.yml:53` 仅透传 `TEMPORAL_RULES_PATH`，默认空；`server/Dockerfile:52` 将 `temporal-rules/` 拷入镜像 `/opt/openxdr/temporal-rules`，需显式设变量才启用。

## 4. 求值语义

`Rule.Evaluate(events)` 是纯函数（`server/internal/temporal/evaluate.go:55`）：

1. 校验 `events` 非空身份/时间/Scope、`min_assets>1` 时必须有 `Asset`；同事件 ID 内容冲突直接报错；去重后按 `(Time, ID)` 排序（`server/internal/temporal/evaluate.go:64`、`:75`、`:112`）。
2. 输入超过 **10000 条**直接报错，不截断求值（`server/internal/temporal/evaluate.go:59`）。
3. 对每个 `Scope` 分组、每个可作为终点的事件（`anchors`：`event_count`/`sequence` 只认最后一步规则，`temporal` 任一引用规则），在 `[anchor.Time - within, anchor.Time]` 内取前序（`server/internal/temporal/evaluate.go:91`、`:177`）。
4. 只在**条件恰好越过的那一刻**出命中：
   - `event_count`：前序已满足计数或资产数则不出；加上终点才满足才出。持续爆破窗口内只命中一次（`server/internal/temporal/evaluate.go:128`、`:132`）。同时间戳事件计入计数（窗口左闭右闭，终点由 UUID 排序稳定选取，`server/internal/temporal/evaluate.go:123`）。
   - `sequence`：前序按严格递增时间依次匹配步骤，**同时间戳不算先后**；`e.Time.Before(anchor.Time)` 且严格 `After(previous)` 才采纳（`server/internal/temporal/evaluate.go:147`）。
   - `temporal`：用二分图增广路匹配给每条引用规则分配不同事件，允许同一时刻；每条规则最多取最早 k 个候选保证确定性；前序已凑齐则不出命中（`server/internal/temporal/evaluate.go:137`、`:184`）。
5. 命中返回 `Match{Severity, RuleID, Anchor, Time, Scope, Evidence}`，Evidence 为有序事件 UUID 列表；`Snapshot.Evaluate` 按 `group_by` 过滤并写入 `Revision`（`server/internal/temporal/snapshot.go:49`）。

持久路径（`Snapshot.Observe`，`server/internal/temporal/postgres.go:111`）：

- 必须在事件与告警共用事务内调用；组和资产从数据库读取，`SELECT ... FOR SHARE` 锁资产行固定归属，无资产或无组记 `unscoped`（`:117`、`:127`、`:130`）。
- 事件基础命中 ID 必须都在当前快照基础规则中，未知则报错（`:137`）。
- **迟到余量** `LateGrace = 2h`：事件时间早于 `now() - 2h` 时不在残缺窗口上求值，写 `late` 缺口并跳过（`:146`、`:323`）。agent 离线更久的事件照常入库与单事件检测。
- 三个维度分别按 `Relevant(groupBy, ruleIDs)` 判断是否需要加锁/回查：账号维度无用户名记 `no_account`；来源维度无来源 IP 记 `no_source_ip`（`:169`、`:174`）。
- 锁顺序固定：先资产级 `pg_advisory_xact_lock("temporal|<revision>|<asset>")`，再账号级 `"temporal|<revision>|<group>|<account>"`，事务至多各持一个，不成环（`:179`）。
- 候选写入 `temporal_candidates`，`ON CONFLICT (revision,event_id) DO UPDATE SET rules=existing.rules WHERE ... RETURNING`：同版本同事件重投内容不一致即报错（`:198`）。
- 回查查询 `[e.Time - 快照最大窗口, e.Time + 快照最大窗口]` 的**全部**候选，按 `(ts, event_id)` 排序 `LIMIT 10001`；超 10000 记 `candidate_limit` 缺口（`candidate_count_lower_bound=10001`），不求值且不阻塞队列（`:231`、`:258`）。
- 求值后只记录 `match.Time >= e.Time` 的命中（更早终点到达时已求值落库），`temporal_detections` 以 `(revision,rule_id,anchor_id)` 幂等插入，返回实际新增的命中（`:283`、`:292`）。
- 每个新命中先确认锚点与证据事件仍在热表（`assertHotReferences`），写 `temporal_evidence` 外键关系（`:305`、`:308`）。引用写入前取事件 UTC 日的共享生命周期锁（`eventpart.LifecycleLockShared`）；处理批入口 `lockReferenceDays` 按 `±max(10min, MaxWindow)` 一次取齐（`server/internal/ingest/processor.go:356`、`server/internal/temporal/postgres.go:275`）。
- 求值发生在 Overlay `DropDisabled` 之前：被禁用的内置基础规则命中仍参与时序候选与命中，只是不再单独出告警（`server/internal/ingest/processor.go:250`、`:269`）。

## 5. 存储表与约束

`EnsureSchema` 由 `ingest.EnsureSchema` 调用（`server/internal/ingest/processor.go:75`、`server/internal/temporal/postgres.go:21`）：

| 表 | 主键 | 关键列 | 说明 |
|---|---|---|---|
| `temporal_rule_snapshots` | `revision` | `document jsonb`、`created_at` | 实际参与编译的规则原文归档（格式 1），首次处理该版本时写入 |
| `temporal_candidates` | `(revision,event_id)` | `asset_id`、`group_id`、`ts`、`rules jsonb`、`account`、`source_entity` | 仅被时序规则引用的基础/信号命中；`account` 与 `source_entity` 为可空规范化实体；索引覆盖窗口、账号、来源、ts、event_id |
| `temporal_detections` | `(revision,rule_id,anchor_id)` | `group_id`、`entity`、`evidence jsonb`、`alert_id` | 命中记录；`alert_id` 后加，FK `alerts(id) ON DELETE CASCADE`，可空（被抑制的命中不绑告警） |
| `temporal_evidence` | `(revision,rule_id,anchor_id,event_id)` | — | 前序证据外键，FK 指向 `temporal_detections` 级联删除；锚点自身不重复写入 |
| `temporal_evaluation_gaps` | `(revision,event_id)` | `asset_id`、`group_id`、`reason`、`candidate_count_lower_bound`、`window_from/to`、`created_at` | 只记录 `late` 与 `candidate_limit` 两类持久缺口 |

- 资产换组触发器 `openxdr_temporal_scope`：`assets.group_id` 变更时删除该资产全部候选，避免 A→B→A 复用旧序列（`server/internal/temporal/postgres.go:78`）。
- `temporal_candidates` / `temporal_detections` / `temporal_evaluation_gaps` 对 `temporal_rule_snapshots(revision)` 有 `ON DELETE RESTRICT` 外键（以 `NOT VALID` 方式补挂，不伪造旧数据，`:63`）。
- `temporal_candidates.asset_id`、`temporal_evaluation_gaps.asset_id` 对 `assets(id) ON DELETE CASCADE`；`temporal_candidates.event_id` 等事件列不建外键（分区表限制）。
- 事件删除/分区退役联动（`server/internal/eventpart/schema.go:155`）：逐行删除触发器清理 `temporal_candidates`、`temporal_detections`；若事件仍是 `temporal_evidence` 证据则拒绝删除（`:170`）。`temporal_evaluation_gaps` 刻意不随事件删，按自身 `created_at` 保留期清理。
- 事件保留保护 `PinnedIDs`：`alerts.event_id`、`temporal_evidence.event_id`、已出告警的 `temporal_detections.anchor_id` 不随保留期清理（`server/internal/eventpart/schema.go:190`）。
- 冷归档切换闸门的时序下限：`max(实际最大窗口, 24h) + LateGrace(2h) + pruneSlack(10m)`；规则目录读不到退回保守 `24h + LateGrace + 1h`（`server/internal/eventarchive/guard.go:41`、`:148`、`:176`）。

> 注意区分：`temporal_matches(rule_id, event_id)` 由 `ingest.EnsureSchema` 建表（`server/internal/ingest/processor.go:57`），但**不是** `temporal` 包写入的，它用于内置认证序列 `xdr:bruteforce-success` 的持久幂等（`server/internal/ingest/auth_sequence.go:29`、`:53`）。

## 6. 告警合成与 rule_id

时序命中在 `p.temporalAlert` 合成告警（`server/internal/ingest/temporal_alert.go:22`）：

- **绑定终点**：告警绑定终点事件及其资产；先取终点日共享锁并 `EnsureHotEvents` 物化冷事件，再读 `events` 原文与 `username`（`:29`、`:39`）。
- **实体校验**：`asset` 维度实体必须等于终点资产 UUID；`account` 维度允许跨资产；`asset_source_ip` 校验来源实体与终点原文一致，告警分区键取资产 ID、说明记「首个来源 IP `<ip>`」（`:44`、`:50`）。
- **抑制与归属**：用终点原文与资产调用 `Suppress.Suppressed(ruleID, asset, raw, ts)`，命中则不出告警；`cmdorigin.Of` 归属平台指令（`:59`、`:62`）。
- **去重指纹**：`Envelope.FingerprintSuffix = "|temporal:<revision>|group:<groupID>"`（`:37`）；`alertFingerprint` 拼成 `ruleID|PartitionKey|temporal:...`（`server/internal/ingest/processor.go:456`）。因此同版本同组内：`account` 维度按账号实体合并跨主机命中，`asset_source_ip` 维度按资产合并多个来源（计数累加、说明记首个来源），`asset` 维度按资产合并。
- **等级与标题**：告警等级取自规则 `level` 映射；`rule_id` 即时序规则 ID（仓库规则统一 `temporal:<name>`，`xdr:` 前缀保留给合成规则，编译时禁止时序规则使用）。规则页与标题查询经 `temporal.Store.TitleOf/AuthorOf`（`server/internal/temporal/catalog.go:37`、`:49`）。
- **回填版本关联**：`UPDATE temporal_detections SET alert_id = <去重后告警 ID>`（`server/internal/ingest/temporal_alert.go:71`），供「查看命中时规则」与按告警查版本；一条告警只对应一个版本（指纹含 revision）。
- **进入统一链路**：时序告警与单事件告警同表，之后照常参与去重计数、关联、研判与通知；不自动触发额外处置（`temporal-rules/README.md`）。`p.temporalAlert` 返回 `created` 计入告警数（`server/internal/ingest/processor.go:323`）。

## 7. 信号规则

信号规则是「只在链路里才有意义、单独看全是噪声」的基础规则：在 Sigma 顶层加 OpenXDR 扩展字段 `openxdr_signal: true`，`level` 必须为 `informational`，放 `rules/signals/`（目录只是约定，语义只看字段，随 `RULES_PATH` 递归加载）。

- **编译约束**：字段只接受字面 `true`，`false`/字符串或非 `informational` 级别都拒绝加载（`server/internal/sigma/engine.go:883`）；编译成 `Rule.Signal`（`server/internal/sigma/engine.go:193`）。
- **不单独告警**：`Engine.Evaluate` 只返回非信号规则；`EvaluateSignals` 只返回信号规则（`server/internal/sigma/engine.go:642`、`:646`）。所有出告警的路径都看不到信号；未启用 `TEMPORAL_RULES_PATH` 时信号完全不生效。
- **候选过滤**：`Snapshot.CandidateRules` 把告警规则命中与 `EvaluateSignals` 命中合并，只保留被时序规则实际引用的 ID；未被引用的信号不落候选（`server/internal/temporal/snapshot.go:208`）。
- **控制台约束**：自定义规则不支持 `openxdr_signal`（`server/internal/sigma/overlay.go:135`）；规则页给信号打「时序信号」标记；信号与时序规则不可单独开关（`server/internal/api/customrules_import.go:389`）；ATT&CK 覆盖矩阵不计信号规则（`server/internal/api/attack.go:44`）；`/api/rules` 返回 `signal` 字段（`server/internal/api/rules.go:34`）。
- **回测与对拍**：单事件回测统计信号命中并标「信号，不告警」；`detectcheck` 技术对拍在基础命中缺失时可回退 `EvaluateSignals`（`server/cmd/detectcheck/main.go:143`）。

仓库 `rules/signals/` 共 7 条（均 `level: informational`）：

| 文件 | 规则 ID | 用途 / 被引用处 |
|---|---|---|
| `lnx_signal_download_tool.yml` | `9fbc3a0d-...` | curl/wget 启动（排除写文件、上传、回环）→ `linux-download-pipe-shell` |
| `lnx_signal_shell_stdin.yml` | `fa68888c-...` | 读 stdin 的 shell → `linux-download-pipe-shell` |
| `lnx_signal_login_success.yml` | `2f49ad83-...` | Linux 成功登录 → `linux-bruteforce-success-recon` |
| `win_signal_login_success.yml` | `a2ebc770-...` | Windows 登录成功（排除 RDP 类型 10）→ `wazuh-gap-windows-fail-success` |
| `win_signal_rdp_success.yml` | `76ea3896-...` | Windows RDP 成功 → `wazuh-gap-windows-fail-rdp` |
| `app_signal_mysql_auth_failure.yml` | `f60746a0-...` | MySQL 认证失败 → `wazuh-gap-mysql-fail-burst` |
| `app_signal_postgres_auth_failure.yml` | `2291148d-...` | PostgreSQL 认证失败 → `wazuh-gap-postgres-fail-burst` |

## 8. 回测

新时序规则上线前用 `server/cmd/backtest` 在生产只读副本上回测命中量与候选峰值（`server/cmd/backtest/main.go:18`）：

```sh
cd server
DATABASE_URL=<只读副本> TEMPORAL_RULES_PATH=../temporal-rules \
  go run ./cmd/backtest -from 2026-10-01T00:00:00Z -to 2026-10-04T00:00:00Z [-samples 3] ../rules
```

- **进入时序模式**：设置 `TEMPORAL_RULES_PATH` 即走 `temporalMain`，位置参数是配套基础规则目录；基础与时序按 `LoadSnapshot` 整批严格加载，任一错误直接退出（`server/cmd/backtest/main.go:75`、`server/cmd/backtest/temporal.go:209`）。
- **参数**：`-from`/`-to` 为 RFC3339，缺省为最近 `-days` 天（默认 3）到当前；`-samples` 默认 3；`-candidates` 与时序模式不兼容（`server/cmd/backtest/main.go:61`、`:71`）。`-from`/`-to` 在非时序模式下设置会被拒绝（`:82`）。
- **读取口径**：只读事务，按小时分段（每段 `READ ONLY`），按 `(ts,id)` 排序读取；只查时序引用基础规则涉及的 `class_uid`（引用规则不限类别则全量）；副本冲突（SQLSTATE `40001`）每段最多重试 5 次，整段成功后才喂入回放状态（`server/cmd/backtest/temporal.go:249`、`:268`、`:274`）。
- **回放口径**：纯内存按事件时间顺序匹配基础规则（含信号）→ 候选 → 同一 `Snapshot.Evaluate` 与实体口径；平台指令拉起的事件不计；归组取资产**当前**组；不模拟到达顺序、迟到余量与候选清理，因此不会出现 `late`；候选上限按到达终点时已见窗口判断（`server/cmd/backtest/temporal.go:87`、`:101`）。
- **输出**：版本哈希、每条时序规则的命中数/级别/维度/前 10 分布/样例证据事件 ID；覆盖缺口计数（`unscoped` / `no_account` / `no_source_ip` / `candidate_limit`）；每条被引用基础规则（信号单独标「信号」）的候选数与每天均值；各维度单实体窗口候选峰值（线上 Observe 回查前后各一个最大窗口，最坏约为峰值两倍，用于对照 10000 上限）（`server/cmd/backtest/temporal.go:290`、`:343`）。
- **回放语料**：`validation/temporal/cases.json`（87 例）与 `auth-burst-cases.json`（54 例）由 `TestRepositoryTemporalCorpus` 回放，每例先经基础规则原文匹配再转换候选，中途用 `RestoreArchive` 重建快照核对规则 ID、终点与完整证据（`server/internal/temporal/corpus_test.go:18`、`validation/temporal/README.md`）。数据库专项见 `server/internal/ingest/temporal*_integration_test.go`。

## 9. 覆盖缺口

`Observation.Skipped` 去重记录本事件未完成时序求值的原因，提交后逐项计入 `openxdr_temporal_skipped_total{reason}`（`server/internal/temporal/postgres.go:94`、`server/internal/ingest/processor.go:163`、`server/internal/telemetry/metrics.go:56`）：

| reason | 触发条件 | 是否写 `temporal_evaluation_gaps` | 源码 |
|---|---|---|---|
| `unscoped` | 事件无资产，或资产无组/组为空 | 否 | `server/internal/temporal/postgres.go:122`、`:130` |
| `no_account` | 账号维度规则相关，但事件 `username` 为空 | 否 | `server/internal/temporal/postgres.go:175` |
| `no_source_ip` | 来源维度规则相关，但取不到规范化来源 IP | 否 | `server/internal/temporal/postgres.go:170` |
| `late` | 事件时间早于 `now() - LateGrace(2h)` | 是，`candidate_count_lower_bound=0`，窗口 `±MaxWindow` | `server/internal/temporal/postgres.go:149` |
| `candidate_limit` | 回查窗口候选 > 10000 条 | 是，下限 10001，窗口 `±MaxWindow` | `server/internal/temporal/postgres.go:258` |

- 容量缺口与事件、基础告警、候选同事务提交，避免永久阻塞队列分片；写缺口失败则整事务回滚由队列重试（`server/internal/temporal/postgres.go:259`）。
- 缺口不会自动消除、重投不补检；窗口降到上限内后可继续求值但旧缺口仍在。缺口是诊断记录，按自身 `created_at` 保留（默认 30 天），不随事件退役/删除走（`server/internal/janitor/janitor.go:426`、`server/internal/eventpart/schema.go:159`）。

### 缺口查询接口

`GET /api/temporal-gaps?assetId=<UUID>` 返回 `{items, truncated}`（`server/internal/api/temporal_gaps.go:26`）：

| 参数 | 约束 / 默认 | 说明 |
|---|---|---|
| `assetId` | 必填 UUID | 缺失或无效返回 400 |
| `from` / `to` | RFC3339Nano，默认最近 24 小时 | 筛选缺口 `created_at`（诊断时间），不是事件时间；`from > to` 返回 400 |
| `limit` | 默认 100，范围 1–200 | 多读一条判断 `truncated` |

- 需登录；权限单条 SQL 判定：全局 `admin`，或用户同时是缺口历史 `group_id` 与资产当前 `group_id` 的 `viewer/analyst/admin` 成员；未分组资产仅全局管理员可读（`server/internal/api/temporal_gaps.go:63`）。
- 排序 `created_at DESC, revision DESC, event_id DESC`；每条含 `revision`、`eventId`、`assetId`、`groupId`、`reason`、`candidateCountLowerBound`、`windowFrom`、`windowTo`、`createdAt`。
- 只读、无副作用，不触发补检；空列表不代表覆盖完整。
- 前端「资产详情 → 检测缺口」标签页调用该接口（`web/src/components/TemporalGaps.tsx:10`、`web/src/api.ts:632`）：时间范围 1/6/24/72/168 小时（默认 24）、每 15 秒刷新、`limit=200`、前端分页 10 条、`gcTime: 0`；迟到缺口数量显示「—」，其余显示「≥ 下限」；有缺口时展示警示条。

### 历史规则版本接口

- `GET /api/temporal-rule-snapshots?limit=&alertId=`：列出最近版本（`limit` 默认 20，1–100），返回 `revision`、`createdAt`、`format`、`baseRuleCount`、`temporalRules`（`server/internal/api/temporal_rules.go:27`、`:35`）。带 `alertId` 时只返回调用者可见告警所绑定的版本（全局 admin 或告警资产所在组成员），看不到的按不存在处理（`:57`）。
- `GET /api/temporal-rule-snapshots/{revision}?rule=<ID>`：经 `temporal.ViewArchive` 校验哈希后返回当时时序规则原文、元数据及引用的基础规则原文；`rule` 过滤无匹配 404，版本不存在 404，归档被改动/格式不支持 500（`server/internal/api/temporal_rules.go:88`、`:104`、`:110`）。
- 只有全局 `admin` / `analyst` 可读，角色每次从库里取，降权立即生效（`server/internal/api/temporal_rules.go:133`）。
- 告警详情中的「查看命中时规则」入口：`TemporalRuleAtAlert` 先按 `alertId` 查版本，再取该版本规则原文（`web/src/components/TemporalRuleAtAlert.tsx:11`、`web/src/pages/IncidentDetailPage.tsx:256`）；单事件告警、旧版本（无 `alert_id`）或 viewer 不显示入口。

## 10. 清理与生命周期

| 对象 | 清理者 | 保留口径 | 源码 |
|---|---|---|---|
| `temporal_candidates` | `Store.PruneLoop`，集群单活 `temporal-candidates`，每 5 分钟一批 10000 条、删满继续 | 当前版本：`ts < now() - (MaxWindow + LateGrace 2h + pruneSlack 10m)`；其他版本：`ts < now() - (24h + 2h + 10m)`；数据库时钟 | `server/main.go:196`、`server/internal/temporal/catalog.go:89`、`server/internal/temporal/postgres.go:326`、`:332` |
| `temporal_evaluation_gaps` | janitor `sweepTemporalGaps` → `temporal.PruneGaps` | `created_at < now() - TEMPORAL_GAP_RETENTION_DAYS`（默认 30 天，0 关闭），与 `RETENTION_DAYS` 独立 | `server/internal/janitor/janitor.go:426`、`server/internal/temporal/postgres.go:347` |
| `temporal_rule_snapshots` | janitor `PruneArchives`（`RETENTION_DAYS > 0` 时，按 `RETENTION_INTERVAL_MINUTES` 周期） | `created_at < now() - Retention` 且无候选/命中/缺口引用；每轮最多 1000，`FOR UPDATE OF s SKIP LOCKED` 跳过使用中版本 | `server/internal/janitor/janitor.go:81`、`server/internal/temporal/archive.go:178` |
| `temporal_detections` / `temporal_evidence` | 随告警删除级联（`alert_id` FK）或随锚点/证据事件删除 | 已绑告警的锚点与证据被 `PinnedIDs` 钉住；被抑制命中可随过期终点释放证据 | `server/internal/eventpart/schema.go:162`、`:170`、`:190` |

- 候选删除不影响已落库命中、`temporal_evidence` 与原始事件；被删版本的归档随后可被 `PruneArchives` 释放（`server/internal/temporal/postgres.go:331`）。
- 归档写入时先 `FOR KEY SHARE` 检查已存在，再 `INSERT ... ON CONFLICT DO NOTHING`（`server/internal/temporal/archive.go:164`）；与 `PruneArchives` 的 `FOR UPDATE SKIP LOCKED` 互斥。
- 候选清理与 `RETENTION_DAYS` 无关：它决定候选表规模，不删原始事件或证据（`server/main.go:197`）。

## 11. 仓库规则清单概要（`temporal-rules/`，28 条）

7 条 `event_count`、20 条 `sequence`、1 条 `temporal`；窗口均 ≤ 15 分钟；除 `windows-recon-burst` 为 `medium` 外均为 `high`。各条理由、阈值与已知误报见 [`temporal-rules/README.md`](../../temporal-rules/README.md)。

| 组 | 规则 ID | 类型 / 维度 / 窗口 | 说明 |
|---|---|---|---|
| 认证与侦察 | `temporal:linux-auth-burst` | 计数 / asset / 5m ≥5 | 同主机失败认证集中 |
| 认证与侦察 | `temporal:linux-account-auth-burst` | 计数 / account / 10m ≥5，`min_assets: 2` | 同账号跨主机失败 |
| 认证与侦察 | `temporal:linux-bruteforce-then-recon` | 序列 / account / 10m | 失败×5 → 侦察 |
| 认证与侦察 | `temporal:linux-bruteforce-success-recon` | 序列 / account / 10m | 失败×5 → 成功信号 → 侦察 |
| 认证与侦察 | `temporal:windows-recon-burst` | 计数 / asset / 2m ≥6 | Windows 密集侦察 |
| 认证与侦察 | `temporal:wazuh-gap-sshd-fail-burst` | 计数 / asset_source_ip / 2m ≥10 | syslog sshd 同源失败 |
| 认证与侦察 | `temporal:wazuh-gap-windows-fail-burst` | 计数 / asset_source_ip / 2m ≥10 | Windows 同源失败 |
| 认证与侦察 | `temporal:wazuh-gap-mysql-fail-burst` | 计数 / asset / 2m ≥10 | MySQL 信号计数 |
| 认证与侦察 | `temporal:wazuh-gap-postgres-fail-burst` | 计数 / asset / 2m ≥10 | PostgreSQL 信号计数 |
| 认证与侦察 | `temporal:wazuh-gap-windows-fail-success` | 序列 / account / 10m | 失败×5 → 登录成功信号 |
| 认证与侦察 | `temporal:wazuh-gap-windows-fail-rdp` | 序列 / account / 10m | 失败×5 → RDP 成功信号 |
| 下载后持久化 | `temporal:linux-download-sensitive-file` | 序列 / asset / 10m | 下载执行 → 敏感文件变更 |
| 下载后持久化 | `temporal:linux-download-systemd-unit` | 序列 / asset / 10m | 下载执行 → systemd 单元 |
| 下载后持久化 | `temporal:linux-download-shell-rc` | 序列 / asset / 10m | 下载执行 → shell rc |
| 下载后持久化 | `temporal:windows-lolbin-download-autostart` | 序列 / asset / 15m | LOLBin 下载 → 自启动注册表 |
| 下载后持久化 | `temporal:windows-lolbin-download-scheduled-task` | 序列 / asset / 15m | LOLBin 下载 → 计划任务 |
| 管道下载 | `temporal:linux-download-pipe-shell` | 共现 / asset / 5s | 下载工具 + 读 stdin shell 信号 |
| 凭据读取后 | `temporal:linux-shadow-read-archive` | 序列 / asset / 15m | 读 shadow → 打包 |
| 凭据读取后 | `temporal:linux-shadow-read-upload` | 序列 / asset / 15m | 读 shadow → 上传 |
| 凭据读取后 | `temporal:linux-ssh-key-read-archive` | 序列 / asset / 15m | 读私钥 → 打包 |
| 凭据读取后 | `temporal:linux-ssh-key-read-upload` | 序列 / asset / 15m | 读私钥 → 上传 |
| 凭据读取后 | `temporal:linux-ssh-key-read-suspicious-outbound` | 序列 / asset / 15m | 读私钥 → 可疑外联 |
| 凭据读取后 | `temporal:credential-dump-suspicious-outbound` | 序列 / asset / 15m | 转储凭据 → 可疑外联（跨 OS） |
| 防御削弱后 | `temporal:linux-history-tamper-download-exec` | 序列 / asset / 15m | 清历史 → 下载执行 |
| 防御削弱后 | `temporal:linux-audit-rules-cleared-download-exec` | 序列 / asset / 15m | 清 audit 规则 → 下载执行 |
| 防御削弱后 | `temporal:linux-syslog-cleared-download-exec` | 序列 / asset / 15m | 清 syslog → 下载执行 |
| 防御削弱后 | `temporal:linux-security-disabled-shm-exec` | 序列 / asset / 15m | 关防护 → /dev/shm 执行 |
| 防御削弱后 | `temporal:windows-defender-exclusion-lolbin-download` | 序列 / asset / 15m | Defender 排除 → LOLBin 下载 |

## 12. 边界与已知限制

1. **只证明同组同实体内的时间先后**，不证明同一进程/会话因果；严格序列在同时间戳事件上不成立，兄弟进程场景需用 `temporal` 共现（`temporal-rules/README.md`）。
2. **一步一条基础规则**：`rules` 每步只能引用一条基础规则；不支持「任一基础规则」、不支持按不同取值计数（如不同命令种类）、不做 `group_by: parent`（`temporal-rules/README.md`）。
3. **合成告警不进候选**：UEBA 等 `xdr:*` 合成告警不是 Sigma 基础规则，不能作为时序步骤引用；`Compile` 也禁止时序规则使用 `xdr:` 前缀（`server/internal/temporal/rule.go:66`）。
4. **窗口与容量**：单规则窗口 1s–24h；线上回查按快照**最大窗口**双向展开，候选 >10000 时记 `candidate_limit` 并不求值，无授权补检入口；缺口保留期过后自动清理，不是永久审计。
5. **迟到语义**：超过 `LateGrace=2h` 的事件只做单事件检测，不参与时序关联；`late` 缺口不自动消失。
6. **账号归一化**：仅 `strings.ToLower(strings.TrimSpace(username))`，不做域前缀/UPN 互认；无用户名即 `no_account`（`server/internal/temporal/evaluate.go:16`）。
7. **归档兼容**：`RestoreArchive` 支持格式 1；未来编译语义变化需处理格式兼容。旧库升级补挂的版本外键为 `NOT VALID`，历史孤立引用需单独审计（`server/internal/temporal/archive.go:40`、`server/internal/temporal/postgres.go:63`）。
8. **规则目录与状态**：仓库 `temporal-rules/README.md` 仍称「实验性」、正文写 22 条（实际 28 条），`server/Dockerfile:51` 注释写「开发中」；代码路径已完整接线，需显式设置 `TEMPORAL_RULES_PATH` 启用。
9. **规则页展示**：`/api/rules` 把时序规则作为 `Kind` 非空的 `sigma.Rule` 列出（`server/internal/temporal/catalog.go:20`、`server/internal/api/rules.go:95`），标题按最新快照取；历史版本通过归档接口查询。

## 13. 源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/temporal/rule.go` | 时序规则 YAML 定义与 `Compile` 校验（kind/window/group_by/min_assets/引用） |
| `server/internal/temporal/evaluate.go` | 纯函数求值：计数/严格序列/共现、越过阈值语义、二分图证据匹配、账号实体规范化 |
| `server/internal/temporal/snapshot.go` | `LoadSnapshot`、`SHA256SUMS` 校验、符号链接版本目录、`Store.Reload`、`CandidateRules` |
| `server/internal/temporal/catalog.go` | `sigma.Catalog` 适配（`Evaluate`/`Rules`/`TitleOf`/`AuthorOf`）、`Watch`、`PruneLoop` |
| `server/internal/temporal/postgres.go` | `EnsureSchema`、`Observe`/`observeScope`、缺口与候选、迟到/容量、`PruneCandidates`/`PruneGaps`、热表核对 |
| `server/internal/temporal/archive.go` | 规则版本归档 `persistArchive`、`RestoreArchive`、`ViewArchive`、`PruneArchives` |
| `server/internal/temporal/source_ip.go` | `asset-source-ip:` 实体构造与判断 |
| `server/internal/ingest/processor.go` | 事务内调用 `CandidateRules`/`Observe`、生命周期锁、`temporalAlert` 循环、告警指纹 |
| `server/internal/ingest/temporal_alert.go` | 时序命中 → 告警合成、实体校验、抑制、去重指纹、回填 `alert_id` |
| `server/internal/ingest/auth_sequence.go` | 内置 `xdr:bruteforce-success` 使用 `temporal_matches` 幂等（非 temporal 包） |
| `server/detection_rules.go` | 按 `TEMPORAL_RULES_PATH` 选择宽松/严格加载并启动重载 |
| `server/internal/sigma/snapshot.go`、`server/internal/sigma/engine.go` | `LoadDirStrict`、基础快照版本；`Signal` 与 `EvaluateSignals` |
| `server/internal/api/temporal_gaps.go`、`server/internal/api/temporal_rules.go` | 缺口查询与历史规则版本接口 |
| `server/internal/api/rules.go`、`server/internal/api/attack.go`、`server/internal/api/customrules_import.go` | 规则列表字段、信号标记/锁定、ATT&CK 跳过信号 |
| `server/internal/telemetry/metrics.go` | `openxdr_temporal_skipped_total{reason}` |
| `server/internal/janitor/janitor.go` | 缺口保留期清理、无引用归档清理 |
| `server/internal/eventpart/schema.go`、`server/internal/eventarchive/guard.go` | 事件删除/退役联动、证据保护、归档切换的时序窗口下限 |
| `server/cmd/backtest/temporal.go`、`server/cmd/backtest/main.go` | 时序回测模式、只读分段回放与报告 |
| `server/cmd/detectcheck/main.go` | 技术对拍可回退 `EvaluateSignals` |
| `temporal-rules/`、`rules/signals/`、`validation/temporal/` | 28 条时序规则、7 条信号规则、回放语料与说明 |
| `deploy/ha/release.sh`、`deploy/ha/README.md`、`docker-compose.ha-node.yml` | 不可变版本目录发布、`current` 切换、只读挂载 |
| `web/src/components/TemporalGaps.tsx`、`web/src/components/TemporalRuleAtAlert.tsx` | 资产详情缺口列表、告警「查看命中时规则」弹窗 |
