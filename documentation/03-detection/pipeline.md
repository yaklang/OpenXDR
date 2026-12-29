# 检测与降噪主链路

本文描述事件从接入到告警、再到 incident 的完整处理链：接入路径如何归一化成稳定信封、JetStream 队列与幂等、Sigma 与威胁情报求值、抑制与持久去重、合成告警源，以及告警/incident 的状态机与异步单活循环。入口集中在 `server/internal/ingest/processor.go`、`server/internal/eventbus/bus.go`、`server/internal/grpcsvc/`、`server/internal/syslog/` 与 `server/main.go`。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[事件模型](../01-overview/events.md)、[服务端运行时](../01-overview/runtime.md)、[Sigma 规则引擎](sigma.md)、[时序检测](temporal.md)、[关联引擎](correlation.md)、[误报抑制](suppress.md)、[行为基线](behavior.md)、[AI 研判](triage.md)、[复核与自动结案](closure.md)、[通知](notify.md)、[队列与集群](../07-platform/cluster.md)。

## 处理链总览

```
接入路径（归一化 + 资产归属）
  agent  gRPC ReportEvents ──┐
  sensor gRPC ReportFlows  ──┤
  syslog UDP/TCP            ──┼─▶ ingest.Envelope（稳定 ID、partition_key、原始 JSON）
  suricata / ntopng/nProbe  ──┤          │
  AV 扫描结论（av:write）   ──┤          │
  authentik 轮询             ──┘          ▼
                               eventbus.Bus（NATS_URL 空=Direct 直连；否则 JetStream 分片）
                                              │ 按 partition_key 哈希分片 openxdr.events.<shard>
                                              ▼
                               Processor.ProcessBatch（整批一个 ReadCommitted 事务）
                                 1. Envelope.Validate + lockReferenceDays（±窗口共享生命周期锁）
                                 2. flowAsset（流量再次核对组/资产） / suricataHit / avHit（AV 结论归属、非 clean 生成 hit）
                                 3. store（逐条）：
                                    a. 认证同身份 advisory 锁；冷归档判重 archivedBefore
                                    b. INSERT INTO events ON CONFLICT DO NOTHING（主键幂等）
                                    c. graphqueue / authevents / identity / sshkeys 观测
                                    d. Sigma 基础规则 + 自定义 Overlay（+ 时序候选 Observe）
                                    e. intel.Detections 合并命中序列
                                    f. cmdorigin / automation / healthcheck 来源判定
                                    g. 抑制检查（不占去重槽位）→ upsertAlert（指纹 advisory 锁 + alert_dedup_state 窗口）
                                    h. authSequence（爆破得手）/ lateralSpray（横向喷洒）/ temporalAlert
                                 4. Commit；成功才计入指标
                                              ▼
                               alerts 表（count/last_ts 累加）──▶ correlate 单活循环 ▶ incidents
                                                                         │
          异步单活循环（cluster.RunLeader）：triage、notify、ueba、beacon、janitor、fpstats、
          suppressreview、closurereview、attemptoutcome、suppressclose、automation、liveness、
          containment、selfwatch 等
```

逐步说明：

1. **接入归一化**：各接入点只做来源核验、字段归一化、资产归属与稳定 ID 计算，不跑检测（`server/internal/ingest/envelope.go:19-20`）。
2. **信封校验**：`Envelope.Validate` 校验版本（`EnvelopeVersion = 1`）、必填字段、来源专属元数据与合法 JSON（`server/internal/ingest/envelope.go:43-79`）。
3. **幂等落库**：`events` 表 `INSERT ... ON CONFLICT DO NOTHING`，已存在（`RowsAffected==0`）即返回 `stored=false`，不重复产生告警（`server/internal/ingest/processor.go:258-269`）。
4. **检测**：Sigma 基础规则（+ 控制台自定义 Overlay）求值，再与情报命中合并成统一的 `intel.Hit` 序列（`server/internal/ingest/processor.go:312-345`）。
5. **抑制**：命中被抑制规则时直接 `continue`，不进入告警去重（`server/internal/ingest/processor.go:365-368`）。
6. **告警与去重**：`upsertAlert` 按指纹在事务内串行，窗口内累加 `count`/`last_ts`，窗口外新建 `alerts` 行并更新 `alert_dedup_state`（`server/internal/ingest/processor.go:441-520`）。
7. **异步循环**：关联、研判、通知、行为基线、清理、审计与自动结案各自以 `cluster.RunLeader` 单活运行（`server/main.go:594-690`、`server/main.go:333-340` 等）。

## 各接入路径差异

所有路径最终都产出 `ingest.Envelope` 并调用 `eventbus.Bus.Publish` / `PublishBatch`。信封字段（`server/internal/ingest/envelope.go:21-41`）：`Version`、`ID`、`PartitionKey`、`Timestamp`、`ClassUID`、`Source`、`AssetID`、`AssetOS`、`ProcessGUID`、`ParentProcessGUID`、`Username`、`ConnTuple`、`FingerprintSuffix`、`Raw`、`Flow`、`Suricata`、`AV`、`AVEvent`。

### 稳定 ID 与 partition_key

`StableID(parts ...string)` 对以 NUL 分隔的稳定字段做 SHA-256，取前 16 字节并设置私有 UUID 位型（version 8），使 JetStream 重投、网关重试、agent 重连重放得到同一 ID，最终由数据库主键幂等（`server/internal/ingest/envelope.go:81-95`）。`partition_key` 决定分片：有资产时是 `asset_id`，否则退到 `agent_id`、源 IP 或来源组合键；同一实体的事件因此落到同一分片消费者串行处理。

| 接入路径 | Source | ClassUID | 稳定 ID 组成 | partition_key | 资产归属 | 入口 |
|---|---|---|---|---|---|---|
| agent（gRPC） | `agent` | agent 上报值 | agent_id、ts、class_uid、process_guid、parent_guid、conn_tuple、raw | 资产 ID，未归属用 agent_id | 按 `agent_id` 查未退役资产，流内缓存 | `server/internal/grpcsvc/agent.go:320` |
| sensor（gRPC） | `sensor` | `4001` 网络、`4003` DNS | sensor_id、start/end ns、conn_tuple、raw | 资产 ID，未归属用 `SrcIp` | 源 IP 优先，否则目的 IP（内存缓存索引） | `server/internal/grpcsvc/sensor.go:108` |
| syslog（UDP+TCP） | `syslog` | `100001` | `syslog`、origin、ts、app、procid、清洗后正文 | 资产 ID，未归属用 hostname/源 IP | 源 IP 优先；受信转发器或未命中 IP 时按 hostname | `server/internal/syslog/server.go:232` |
| Suricata EVE（HTTP） | `suricata` | `2004` | `suricata`、group、observer、raw | `suricata\|<group>\|<observer>\|<attacker>`，归属后改资产 ID | 消费时按组内 IP 唯一匹配，±5 分钟闸门 | `server/internal/ingest/suricata.go:19` |
| AV 扫描结论（HTTP） | `av` | `2004` | `av`、group、observer、`CanonicalID`（eventId 或字段确定性拼出） | `av\|<group>\|<observer>\|<AssetKey>`，归属后改资产 ID | 消费时组内主机名优先、IP 其次，恰好一台才归属 | `server/internal/av/eve.go:239`、`server/internal/ingest/av.go:18` |
| flowinput（ntopng/nProbe） | `ntopng` / `nprobe` | `4001` | source、group、observer、raw | `source\|group\|observer`，归属后改资产 ID | 消费时 `flowAsset` 再核对 | `server/internal/ingest/flow.go:12` |
| 通用连接器（HTTP） | `connector` | `2004` / `4001` / `4003` | `connector`、集成 ID、`metadata.uid`、时间、原始行摘要 | `connector\|<集成 ID>\|<源 IP、设备或事件 ID>`，归属后改资产 ID | 消费时在授权组内按设备、源、目的依次匹配，迟到超过 10 分钟不归属 | `server/internal/ingest/connector.go:37` |
| Authentik 登录 | `authentik` | `3002` | `authentik`、事件 PK | 资产 ID | 挂到 `AUTHENTIK_ASSET` 主机 | `server/internal/authentik/events.go:228` |

### agent：`grpcsvc` → 发布

- `ReportEvents` 单流串行处理，定时 flush（`server/internal/grpcsvc/agent.go:155-191`）；`handle` 先按 `agent_id` 核验证书身份（首次出现），再解析资产、清洗 raw（`server/internal/grpcsvc/agent.go:246-287`）。
- `publish` 计算 `StableID` 并组装信封（`server/internal/grpcsvc/agent.go:320-352`）；`FingerprintSuffix` 仅对文件事件（class_uid 1001）附加 `|路径`，避免同规则命中不同文件被合并（`server/internal/grpcsvc/agent.go:307-317`）。
- 攒批：达到 `eventbus.BatchSize(Events)` 或 256 KiB 即 `flush`，断流前尽力 flush 已收事件（`server/internal/grpcsvc/agent.go:232-243`、`server/internal/grpcsvc/agent.go:348-350`）。

### sensor：4001 / 4003 与资产归属

- `enqueue` 按是否带 `DnsQuery` 选择 `4003`（DNS）或 `4001`（网络），清洗 raw 后计算稳定 ID（`server/internal/grpcsvc/sensor.go:118-137`）。
- `assetIPIndex` 缓存 `IP → 资产` 索引，只选未退役资产；查库失败保留旧缓存，避免抖动导致归属全丢（`server/internal/grpcsvc/sensor.go:150-199`）。
- `flowAsset`：源 IP 是纳管资产归源；否则归目的 IP（公网打入反代网关的会话归网关），两头都不是则留空（`server/internal/grpcsvc/sensor.go:201-209`）。
- 事件体按 OCSF 约定构造，规则可直接写 `network.dst_endpoint.port` 等点路径（`server/internal/grpcsvc/sensor.go:219-225`）。

### syslog：100001、主机名/源 IP 归属与受信转发器

- `ClassApplicationActivity = 100001`（`server/internal/syslog/server.go:27`）；UDP+TCP 同收，RFC5424 与 RFC3164 按 PRI 后是否 `1 ` 区分（`server/internal/syslog/parse.go:37-57`）；缺失字段留空不猜，RFC3164 年份按当前年补、超前 24 小时回退去年（`server/internal/syslog/parse.go:86-101`）。
- 正文经 `redact.String` 脱敏后构造 OCSF 事件体；`withAuditFields` 解析 auditd 的独立 SYSCALL/CONFIG_CHANGE 记录，`withAuthSource` 归一 SSH 日志来源，保留认证/审计证据（`server/internal/syslog/server.go:232-245`）。
- 归属优先级（`server/internal/syslog/server.go:310-331`）：源 IP 是资产且不是受信转发器 → 归源 IP；否则按报文 hostname 匹配；两者都对不上留空并计 `unassigned`。`SYSLOG_TRUSTED_RELAYS` 为逗号分隔 IP/CIDR，单个 IP 按 /32 或 /128（`server/internal/syslog/server.go:338-361`）；配置无效直接启动失败（`server/main.go:1286-1290`）。
- 未配 `SYSLOG_ADDR` 时不监听（`server/main.go:1291-1297`）；状态经 `GET /api/ingestion/syslog` 暴露（`server/main.go:376`）。

### Suricata EVE 接入

- 仅经集成 API `POST /api/integration/v1/suricata/events`（需 `suricata:write`、恰好授权一个组），来源组来自授权、报文内身份字段不采信（`server/internal/integration/service.go:178`、`server/internal/integration/service.go:317-332`）。
- `Accept` 限 256 KiB，解析成功且队列确认持久接收才回 202，失败回 503 让来源重传（`server/internal/suricata/http.go:11-33`）。详见 [Suricata 接入](../02-collection/suricata.md)。
- 告警规则 ID 为 `suricata:<gid>:<sid>`，严重度 `5 - min(signature severity, 4)`（`server/internal/suricata/eve.go:120-124`）。
- 消费时 `suricataHit` 重新核对：信封与原始 EVE 的时间/conn_tuple/class_uid 不一致即报错；接收距事件超过 5 分钟不归属；标了 `target` 只归属该端，否则两端各自唯一匹配资产时拆成两份证据（目的端用派生稳定 ID）（`server/internal/ingest/suricata.go:40-87`）。组内某 IP 在事件时刻恰好对应一台在线资产才归属，重复 IP 不猜（`server/internal/ingest/suricata.go:90-100`）。

### AV 扫描结论接入（`av:write`）

- 仅经集成 API `POST /api/integration/v1/av/events`（需 `av:write`、恰好授权一个组），单条 JSON ≤256 KiB，202 表示队列已接收（`server/internal/integration/service.go:179`、:332-333、`server/internal/av/http.go:15`）。
- `av.Parse` 校验并规范化：`verdict` 仅 `malicious`/`suspicious`/`clean`，哈希与 TLSH（70 位十六进制，可带 `T1`）归一（`server/internal/av/eve.go:76`、:157）；`AVEnvelope` 生成稳定 ID 与指纹后缀（`server/internal/ingest/av.go:18`）。
- 消费事务内 `avHit` 核对时间与 `class_uid`，按组匹配资产；`clean` 只落事件，`malicious` / `suspicious` 产出 `av:<engine>:<signature>` 命中（级别 4 / 3，`server/internal/av/eve.go:199`、:211）；告警带 `integration_id` 与 `group_id`（取自集成凭据，`server/internal/ingest/processor.go:502-505`），按第三方证据只提出处置。详见 [文件检测与 AV](av.md)。

### flowinput（ntopng / nProbe）

- 入口 `POST /api/integration/v1/flows/ntopng/events` 与 `.../flows/nprobe/events`（`flows:write`）（`server/internal/integration/service.go:181`、`server/internal/integration/service.go:248`）。
- `flowinput.Parse` 归一化标签式 JSON：IP 取 `IPV4_*`/`IPV6_*`（排除 unspecified/multicast），协议号转名，时间支持 `FLOW_START_MILLISECONDS`/`FLOW_START_SEC` 及 ntopng 的 `FIRST_SWITCHED`，保留原始 JSON 并按键排序保证重传幂等（`server/internal/flowinput/flow.go:35-115`）。
- 消费时 `flowAsset` 重新解析并核对时间/conn_tuple/class_uid 一致，接收偏差超过 ±5 分钟不归属，按发起端优先、再目的端归属（`server/internal/ingest/flow.go:27-57`）。详见 [外部系统集成](../07-platform/integrations.md)。

### 通用连接器事件

- 入口 `POST /api/integration/v1/events`（`events:write`、恰好授权一个组），默认关闭，由 `CONNECTOR_INGEST_ENABLED` 开启（`server/internal/integration/events.go:169-257`）。先查连接器通道积压（超过 1000 条消息或近 60 秒无成功采样回 429 `backpressure`）。读完正文、解析前扣 `max(行数, ceil(字节数/2048))`，最多 512，无效批次也扣（`server/internal/integration/events.go:183-231`）。
- 接入节点只解析、投影和发布；消费端 `prepareEvents` 按来源分发，连接器走 `connectorHit`（`server/internal/ingest/processor.go:203-222`、`server/internal/ingest/connector.go:56-108`）。
- 迟到重传不依赖 `EVENT_ARCHIVE_DEDUP`：事件时间落在归档边界内时直接查归档定位，已归档的不再落库、不再产出告警。仅 `ErrLocatorIncomplete` 记日志和指标后放行，其他定位错误回滚重试（`server/internal/ingest/processor.go:204-213`、`server/internal/ingest/connector.go:144-155`）。
- 事件模型见 [事件模型](../01-overview/events.md#通用连接器事件200440014003)，对接方法见 [编写连接器](../07-platform/connector-guide.md)。

### Authentik 登录事件

- 需 `AUTHENTIK_URL`（https）与 `AUTHENTIK_RESPONSE_TOKEN`，并指定 `AUTHENTIK_ASSET`；总线为 nil 时跳过（`server/main.go:1220-1228`、`server/main.go:1203-1209`）。单机直连模式 `NewDirect` 也返回非 nil 总线，因此直连下同样轮询并直接发布。
- `envelope` 把 Authentik 事件映射为 `ClassUID=3002`、`Source="authentik"`，ID 为 `StableID("authentik", ev.PK)`（`server/internal/authentik/events.go:228-261`）。单活循环 `authentik-events` 定时拉取（`server/main.go:1230`）。

### events.Publish 与信封

- `Direct.Publish` 同步调用 `Processor.Process`，失败计 `publish` 失败并返回（`server/internal/eventbus/bus.go:87-94`）。
- `JetStream.Publish` 序列化后按 `partition_key` 选分片发布，消息头 `Nats-Msg-Id` 设事件 ID（`server/internal/eventbus/bus.go:300-325`）。
- `Validate` 额外要求：流量信封必须带可信 `Flow` 来源（group/observer/received），非流量事件不得携带；Suricata 同理（`server/internal/ingest/envelope.go:43-68`）。

## 队列、批处理、幂等与失败重试

### JetStream 与直连

- `NATS_URL` 为空时使用 `eventbus.NewDirect` 单机直连（`server/main.go:1176-1183`）；配置后建 JetStream stream `OPENXDR_EVENTS`（WorkQueuePolicy、FileStorage、`DiscardNew`），按 `QUEUE_SHARDS` 建队列消费者 `ingest-<shard>`（`server/internal/eventbus/bus.go:24-33`、`server/internal/eventbus/bus.go:146-181`）。
- 参数约束：`QUEUE_BATCH_SIZE` 1..64，`QUEUE_SHARDS` 1..256，`QUEUE_REPLICAS` 1..5，`QUEUE_MAX_BYTES_GB` > 0，`QUEUE_MAX_AGE_HOURS` 必须为 0（已确认未处理事件不能按时间过期）；分片数与既有 stream 描述不一致、或试图在线缩小容量时拒绝启动（`server/internal/eventbus/bus.go:115-173`）。
- 分片映射为 FNV-32a 取模（`server/internal/eventbus/bus.go:523-527`）；消费者 `MaxAckPending(1)`，每分片串行处理（`server/internal/eventbus/bus.go:188-213`）。消费者上下文 30 秒超时（`server/internal/eventbus/bus.go:236`）。
- 通用连接器事件不进分片，单独走主题 `openxdr.events.connector` 与消费者 `ingest-connector`，全集群串行（`server/internal/eventbus/bus.go:507-521`）。批处理超时后按原顺序逐条重做，每条有独立的 30 秒时限。单条超时或数据库故障仍按整批重投，不设投递次数上限（`server/internal/eventbus/bus.go:230-252`、`server/internal/eventbus/bus.go:278-298`）。

### 批处理

- 批消息上限 `MaxBatchSize = 64`（`server/internal/eventbus/batch.go:12`）；`PublishBatch` 仅在 `QUEUE_BATCH_SIZE > 1` 的 JetStream 上攒批，按相同 `partition_key`、批大小与单条消息大小上限（`maxBatchBytes = 256 KiB`，且不超过 `MaxPayload-512`，含逗号分隔）分组（`server/internal/eventbus/batch.go:12-13`、`server/internal/eventbus/batch.go:44-114`）。
- 连接器事件不看 `QUEUE_BATCH_SIZE` 与 `partition_key`，固定最多 64 条一批（`server/internal/eventbus/batch.go:100-114`）。
- `decodeMessage` 校验批内第一方事件 `partition_key` 一致，且不与连接器事件混批（`server/internal/eventbus/batch.go:116-142`）。
- `ProcessBatch` 把整批放进一个 `ReadCommitted` 事务，任一事件失败整批回滚（`server/internal/ingest/processor.go:107-176`）；指标只在提交成功后计数，单事件耗时不含批内其他事件与提交，整批另记 `Batch`（`server/internal/ingest/processor.go:177-200`）。

### 幂等、毒消息与重试

- **幂等**：`events` 主键（分区表为 `(id, ts)`）由稳定 ID 保证；`INSERT ... ON CONFLICT DO NOTHING` 命中即跳过后续检测（`server/internal/ingest/processor.go:257-269`）。冷归档切走分区后，`EVENT_ARCHIVE_DEDUP=1` 启用 `archivedBefore` 先查后插判重（`server/internal/ingest/processor.go:233-255`、`server/main.go:1155-1175`），详见 [冷归档](../07-platform/archive.md)。
- **毒消息**：`ingest.ErrInvalid` 和 SQLSTATE 22 类（如 jsonb 拒收 NUL 的 22P05）视为数据本身非法；整批失败时 `dropPoison` 逐条重做，好的照常入库、坏的丢弃并记 `poison` 指标，避免无限 Nak 卡死 `MaxAckPending(1)` 的分片（`server/internal/eventbus/bus.go:269-298`）。sensor 在入队前清洗 NUL 与凭据，StableID 也基于清洗后的 raw（`server/internal/grpcsvc/sensor.go:123-131`）；agent 的 `Raw` 经 `sanitizeRawJSON` 清洗，但 StableID 用清洗前的 raw（`server/internal/grpcsvc/agent.go:336-344`）；syslog 只对 `Content` 做凭据脱敏，StableID 基于脱敏后的 `Content`（`server/internal/syslog/server.go:232-260`）。
- **重试**：`natsretry.Default` 为首次 100ms、上限 1s、总预算 5s（`server/internal/natsretry/retry.go:17`）；只重试能证明「流未收下」的错误（无响应、raft not leader、集群非 leader 10009），超时等不确定错误交来源重投（`server/internal/eventbus/bus.go:312-408`、`server/internal/natsretry/retry.go:21`）。消费失败按 `NakWithDelay(1s)` 重投（`server/internal/eventbus/bus.go:247-250`）。详见 [队列与集群](../07-platform/cluster.md)。
- **关闭**：`Close` 排空订阅与 NATS，最多等待 10 秒，避免 DB 先于消费者关闭（`server/internal/eventbus/bus.go:424-437`）。

### 积压与指标

`monitor` 每 10 秒采样（`server/internal/eventbus/bus.go:440-488`）：逐个轮转分片读取 `ConsumerInfo`，把 `NumPending + NumAckPending` 写入 `SetQueuePending` 与采样时间戳；`unhealthyReplicas` 按 stream leader 应答与副本 `Current && !Offline` 计算不健康副本数（`server/internal/eventbus/bus.go:490-505`）。指标定义见 `server/internal/telemetry/metrics.go:56-110`（`Processed`、`Batch`、`Published`、`PublishFailed`、`Failed`、`TemporalSkipped`、`ArchiveFailOpen` 及队列 gauge）。

## 检测求值：Sigma、情报与自定义规则

- 事件先落库，再对 `Raw` 解析为 map 并注入 actor（`sigma.WithActor(raw, e.Username)`）（`server/internal/ingest/processor.go:298-308`）。
- 配置了时序规则时，`snapshot.EvaluateBase` 求值基础规则，再叠加 `sigma.Overlay.EvaluateCustom`；时序候选由 `snapshot.CandidateRules` + `snapshot.Observe` 在同一事务内记录（`server/internal/ingest/processor.go:312-332`）。被禁用的内置规则在时序拿到完整命中后才由 `DropDisabled` 去掉（`server/internal/ingest/processor.go:333-336`）。
- 未配置时序规则时直接调用 `p.Rules.Evaluate`（`server/internal/ingest/processor.go:318-320`）。
- 情报：`intel.Detections(baseHits, iocs)` 把 Sigma 命中（`Hit{RuleID, Severity}`）与情报命中合并为有序命中序列（`server/internal/ingest/processor.go:337-342`、`server/internal/intel/store.go:28-39`）。情报命中的规则 ID 为 `intel:<kind>:<value>`（kind 为 `ip` / `domain` / `hash` / `fuzzy`）（`server/internal/intel/store.go:223`）；`sigma.TitleOf` 对无规则文件的情报 ID 生成可读标题（`server/internal/sigma/engine.go:798-816`）。 落在情报白名单（IP 网段、域名及其子域、精确哈希或 TLSH 模糊哈希，`server/internal/intel/store.go:324`）里的值撞上情报不出命中，只累加白名单条目的计数，见 [部署与使用手册](../deployment.md#33-内置-ioc-与订阅源)。
- Suricata 与连接器派生的 `external *intel.Hit` 直接追加到命中序列（`server/internal/ingest/processor.go:343-345`）。
- 连接器事件只做单事件检测。情报命中按级别降序、规则 ID 升序取前 8，提交后记录超限日志，按省略的命中数累计 `openxdr_pipeline_failures_total{stage="connector_intel_truncated"}`（`server/internal/ingest/processor.go:182-193`、`server/internal/ingest/connector.go:21-29`）。求值前删掉 `unmapped`（`server/internal/ingest/processor.go:302`），不写时序候选（`server/internal/ingest/processor.go:322-332`），不认平台指令与已知自动化标记（`server/internal/ingest/processor.go:346-358`），也不进爆破得手与横向喷洒（`server/internal/ingest/processor.go:380-382`）。
- 自定义规则：`startCustomRules` 构造 `sigma.Overlay{Base: base}` 与 `customrule.Loader`，读库失败先只用规则目录，按 `RULES_RELOAD_SECONDS` 周期热加载（`server/main.go:991-1000`）。详见 [Sigma 规则引擎](sigma.md)。

### 合成检测与时序告警

- 时序规则命中由 `temporalAlert` 落告警：锚点事件重读后校验实体归属，来源 IP 维度告警仍按资产去重、账号维度按账号实体去重；指纹附加 `|temporal:<revision>|group:<groupID>`（`server/internal/ingest/temporal_alert.go:22-73`）。时序规则 YAML 的 `id` 形如 `temporal:windows-recon-burst`（`temporal-rules/windows-recon-burst.yml:1`）；`group_by` 支持 `asset`（默认）/`account`/`asset_source_ip`（`server/internal/temporal/rule.go:29-34`）。详见 [时序检测](temporal.md)。

## 抑制（server/internal/suppress）

- 加载：`suppress.New(client, SUPPRESSION_RELOAD_SECONDS)`，启动时在 `builtin-suppressions` 锁内 `SyncBuiltins` 同步 `rules/benign-chains`，随后后台 `Run` 周期重载与计数回写（`server/main.go:155`、`server/main.go:194-204`）。
- 判断：`SuppressedWithLineage(ruleID, assetID, raw, lineage, now)` 通过 `CoveringWithLineage` 依次匹配显式条目与通配条目，命中时累加内存计数（`server/internal/suppress/store.go:156-182`）；过期条目跳过；内置良性链额外受低危/高危类别硬闸门约束（`server/internal/suppress/store.go:186-212`）。`Flush` 把累计命中次数回写数据库（`server/internal/suppress/store.go:228-235`）。
- 血缘：仅当存在生效规则引用 `ancestor.*` 条件（`NeedsLineage`）时才在事务内 `ResolveLineage` 回查多跳父进程（`server/internal/ingest/processor.go:359-362`、`server/internal/suppress/conditions.go:273-275`）。
- **不占去重槽位**：被抑制的命中直接 `continue`，既不入 `alerts` 也不更新 `alert_dedup_state`（`server/internal/ingest/processor.go:365-368`）。
- 时序、爆破得手与横向喷洒各自在 `upsertAlert` 前调用 `Suppressed`（`server/internal/ingest/temporal_alert.go:59-61`、`server/internal/ingest/auth_sequence.go:70`、`server/internal/ingest/lateral_spray.go:72`）。
- 误报统计 `fpstats` 生成抑制草案交 `suppressreview` AI 审计员评审；`suppressclose` 在抑制生效后回溯结案。详见 [误报抑制](suppress.md)。

## 持久去重与告警落库

### 状态表

`ingest.EnsureSchema` 在 schema 锁内建表（`server/internal/ingest/processor.go:54-100`）：

| 表 | 主键/索引 | 用途 |
|---|---|---|
| `alert_dedup_state` | `fingerprint` 主键（超过 1024 字节的保留开头加 SHA-256 摘要）；`last_ts` 索引 | 指纹 → 当前 `alert_id`、`first_ts`、`last_ts` |
| `temporal_matches` | `(rule_id, event_id)` 主键；`event_id` 索引 | 认证序列（爆破得手）已消费命中占位，防迟到回看重复告警（仅 `auth_sequence.go` 读写） |
| `lateral_evidence` | `event_id` 主键；`(src_asset, ts)` 索引；含 `src_ip` | 内部横向喷洒受害方证据 |
| `temporal_detections` / `temporal_evidence` | 见 `server/internal/temporal/postgres.go:45-61` | 时序命中及证据（含 `alert_id` 回填） |
| `connector_event_alerts` | `(event_id, alert_id)` 主键；`alert_id`、`ts` 索引 | 连接器事件产出或折叠进了哪些告警，供 `GET /api/integration/v1/events/{id}` 回查（`server/internal/ingest/processor.go:79-87`） |

### 指纹与窗口

- 指纹：`ruleID + "|" + partition_key + fingerprintSuffix`；爆破得手再附 `|username`；平台指令附 `|cmd:<id>`；已知自动化附 `|auto:<id>`；健康检查附 `|healthcheck`；连接器事件附 `|connector:<集成 ID>`，不与第一方告警合并计数（`server/internal/ingest/processor.go:545-579`）。
- 并发：同一指纹用 `pg_advisory_xact_lock(hashtextextended(fingerprint,0))` 在事务内串行，集群多节点不竞争（`server/internal/ingest/processor.go:456-460`）。
- 窗口：默认 `ALERT_DEDUP_WINDOW_MINUTES`（默认 5 分钟，`server/main.go:255`）；`xdr:internal-lateral-spray` 使用独立 `SprayWindow = 60min`（`server/internal/ingest/processor.go:470-474`、`server/internal/ingest/lateral_spray.go:31`）。
- 命中窗口内（`e.Timestamp >= first` 且 `e.Timestamp - first < window`）且原告警所属 incident 未结案（非 `closed`/`authorized`/`false_positive`）：`alerts.count+1`、`last_ts=GREATEST(...)`，更新 `alert_dedup_state.last_ts`，并返回 `created=false`（`server/internal/ingest/processor.go:475-494`）。
- 已结案（`closed`/`authorized`/`false_positive`）时打破去重，建新告警重新进关联与研判（`server/internal/ingest/processor.go:475-476`）。
- 并入新证据时，若 incident 已研判且命中晚于 `triaged_at`，或首次研判进行中（`open` 且 `triage_started_at` 非空），置 `evidence_at=now()`、清 `closure_proposal`，让研判重看（`server/internal/ingest/processor.go:480-488`）。

### 告警落库

窗口外新建：`alerts` 字段 `id`（UUIDv7）、`ts`、`rule_id`、`severity`、`event_id`、`asset_id`、`count=1`、`last_ts=ts`、`command_id`、`automation_id`、`automation_watch`、`healthcheck`、`detail`、`integration_id`、`group_id`（后两列只有连接器与 AV 扫描集成告警非空，取自接入凭据）；随后 `INSERT INTO alert_dedup_state ... ON CONFLICT(fingerprint) DO UPDATE`（`server/internal/ingest/processor.go:506-516`、`server/ent/schema/alert.go:18-42`）。`alerts` 索引含 `incident_id`、`(asset_id, ts)`、`command_id`、`automation_id`、`(group_id, ts)`（`server/ent/schema/alert.go:53-61`）。无事件的合成告警（横向喷洒）跳过事件引用检查（`server/internal/ingest/processor.go:447-455`）。

## 合成告警源全表

| 规则 ID | 级别 | 产生位置 | 触发条件 |
|---|---|---|---|
| `xdr:bruteforce-success` | 5 | `server/internal/ingest/auth_sequence.go:22` | 同资产同用户 10 分钟内 ≥5 次失败（`status_id=2`）后出现成功（`status_id=1`）；失败迟到时向后回看 10 分钟内的成功事件；`temporal_matches` 占位防重复；指纹附用户名（`server/internal/ingest/processor.go:564-566`） |
| `xdr:internal-lateral-spray` | 5 | `server/internal/ingest/lateral_spray.go:39` | 同一源主机地址 60 分钟内在 ≥3 台其他纳管主机出现登录失败或计入关联的告警（syslog 来源不计）；告警落源主机、无事件；去重窗口 60 分钟；证据保留 24 小时（`server/internal/ingest/lateral_spray.go:30-35`、`server/internal/ingest/lateral_spray.go:67-82`） |
| `xdr:new-process` | 由 UEBA 引擎定 | `server/internal/ueba` | 学习期满资产上首次出现的可执行文件（常量见 `server/internal/sigma/engine.go:750-751`） |
| `xdr:beacon` | 由 beacon 引擎定 | `server/internal/beacon` | 学习期满资产上新出现的规律公网外联（常量见 `server/internal/sigma/engine.go:753-754`） |
| `xdr:control-plane-change` | 见 `server/internal/selfwatch/selfwatch.go:128` | selfwatch | Patroni 动态配置（DCS）变更 |
| `xdr:core-agent-silent` | 4 | `server/internal/selfwatch/selfwatch.go:175` | 运行 server 的核心节点 agent 不再上报 |
| `xdr:agent-stopped` | 4 | `server/internal/liveness/stopped.go:107` | agent 带停止告知后未回来且非主机关机 |
| `xdr:audit-tamper` | 5 | `server/internal/auditchain` | 审计链断开/被改/被删（`server/internal/auditchain/auditchain.go:6`） |
| `xdr:new-ssh-key` | 4 | `server/internal/sshkeys/sshkeys.go:624` | sshkeys | 已有盘点基线的资产新增 SSH 授权钥匙 |
| `temporal:<rule-id>` | 规则 YAML `level` | `server/internal/ingest/temporal_alert.go:22` | 时序规则（event_count / sequence）命中 |
| `suricata:<gid>:<sid>` | `5-min(sev,4)` | `server/internal/ingest/suricata.go:57` | Suricata EVE 告警 |
| `intel:<kind>:<value>` | 情报条目级别 | `server/internal/intel/store.go:223` | IP / 域名 / 文件哈希情报碰撞；TLSH 模糊命中为 `intel:fuzzy:<tlsh>`（`server/internal/intel/store.go:282`） |
| `av:<engine>:<signature>` | 4（malicious）/ 3（suspicious） | `server/internal/ingest/av.go:91` | AV 扫描结论非 clean（`server/internal/av/eve.go:199`）；告警带 `integration_id`，只提出隔离 |

`sigma.syntheticTitles` 为上述无规则文件的合成规则登记中文标题（`server/internal/sigma/engine.go:778-788`）；`automation.syntheticWatch` 把它们列入高危例外（`server/internal/automation/automation.go:142-150`）。

## 平台指令触发的告警（server/internal/cmdorigin）

- agent 给执行平台指令拉起的进程及后代打 `raw.platform_command.uid`；server 不盲信：要求 `commands` 表中确实存在该指令、发给同一资产、`kind='exec'`、创建时间不晚于事件 1 分钟、指令完成后再宽限 `Linger = 1h`（`server/internal/cmdorigin/cmdorigin.go:25-59`）。
- 宿主机 agent 从外部看到的 LXC 进程没有标记：仅当事件带 `observed_by` 时，沿父进程最多追溯 `maxAncestors = 6` 代，确认是 `openxdr-agent` 拉起的 `sh -c <指令原文>` 且与同一时段 exec 指令逐字一致（`server/internal/cmdorigin/cmdorigin.go:32-45`、`server/internal/cmdorigin/cmdorigin.go:70-110`）。
- 核对通过的告警写入 `alerts.command_id` 并在指纹附加 `|cmd:<id>`，与真实命中分开去重；这类告警照常留痕但不进关联与研判，也不计入横向喷洒的 `alerted`（`server/internal/ingest/processor.go:348-378`、`server/internal/ingest/processor.go:567-570`）。

## 已知自动化（server/internal/automation）

- 登记的可信自动化来源（`TrustedSource`）按 SSH 登录归属（公钥指纹、来源 CIDR、登录用户）匹配登录会话（`server/internal/automation/automation.go:46-139`）；`Of` 返回命中的来源 ID。
- 平台指令优先于已知自动化：只有 `from.command == nil` 且来源为 `agent` 时才判定自动化（`server/internal/ingest/processor.go:351-357`）。
- `Watch(ruleID, rules)`：情报命中、`syntheticWatch` 列名合成规则、规则库中标为高危战术/技术的规则仍进关联与研判；低中级（severity 1–3）且仅常规低危技术的规则不算高危；查不到的规则按「拿不准就放过」算高危（`server/internal/automation/automation.go:152-215`）。`KnownCritical` 只认确知高危（`server/internal/automation/automation.go:159-164`）。
- 告警写 `automation_id`、`automation_watch`，指纹附 `|auto:<id>`；`Counted()` 谓词用于筛选进关联与态势统计的告警（`server/internal/automation/automation.go:217-220`、`server/internal/ingest/processor.go:571-574`）。
- 后台 `Auto.Run` 单活循环按登录规律与告警结论自动识别、续期、停用；`MaxDays = 365` 为有效期上限（`server/internal/automation/automation.go:233-234`、`server/main.go:1117-1143`）。配置默认值见 `automation.DefaultConfig()`，取值范围由运行参数注册表校验（有效期 1–365，其余从 1 起，环境变量越界拒绝启动），`MinDays > WindowDays` 时按 `WindowDays` 算（`server/main.go:1129`）。详见 [行为基线检测](behavior.md)。

## 容器健康检查

- 判定：事件体 `container.healthcheck == true` 且 `container.runtime == "docker"`（`server/internal/automation/automation.go:222-229`）；标记来自 agent 对 HEALTHCHECK 进程及后代的识别，仅对 `Source == "agent"` 的事件判定（`server/internal/ingest/processor.go:352-357`）。
- 告警写 `healthcheck=true`，指纹附 `|healthcheck`；不进关联与研判，也不计入横向喷洒的 `alerted`，但高危例外（`hitFrom.watch`）仍进（`server/internal/ingest/processor.go:369-378`、`server/internal/ingest/processor.go:575-577`）。
- `automation.Counted()` 把健康检查告警排除出关联统计，除非 `automation_watch=true`（`server/internal/automation/automation.go:218-220`）。

## 告警与 incident 状态机

### 字段要点

`incidents`（`server/ent/schema/incident.go:25-62`）：`status`（默认 `open`）、`graph`、`ai_verdict`、`title`、`notified_at`、`resolution` / `resolved_by` / `resolved_at` / `resolution_source`、`triaged_at`、`triage_started_at` / `triage_heartbeat_at`、`triage_count`、`evidence_at`、`urgent_at`、`triage_failures` / `triage_retry_at`、`closure_proposal`、`work` / `work_next_check_at`；索引 `(status, work_next_check_at)`。

### 状态机

```
           correlate 新建（默认 open）
                    │
                    ▼
 open ──AI 研判完成──▶ triaged ──人工/AI 结案──▶ closed（属实已处置）
  ▲                     │                         authorized（授权活动）
  │                     │                         false_positive（误报/良性）
  │                     │
  └──新证据重开（closed 且来源为 ai_review 或 attempt_verified 的结案可由新证据重开）
```

- 状态语义见 `server/ent/schema/incident.go:16-18`：`open` 无可用结论（新建、分析师重开）→ `triaged`；`closed` / `authorized` / `false_positive` 为终态。
- 关联引擎新建 incident 时默认 `open`（`server/internal/correlate/engine.go:270-273`）；窗口只并入未结案的 `open`/`triaged` incident（`server/internal/correlate/window.go:117`）。
- `resolution_source` 取值：空=人工填写；`ai_verdict`=采纳 AI 研判理由；`ai_proposal`=原样采纳 AI 结案建议；自动复核结案记 `ai_review`（`server/ent/schema/incident.go:38-40`、`server/internal/closurereview/review.go:874-886`）；另有 `suppression`（`server/internal/suppressclose/close.go:35`）、`attempt_verified`（`server/internal/attemptoutcome/rules.go:25`）、`asset_retired`（`server/internal/assetretire/retire.go:47`）、`external_integration`（`server/internal/integration/tickets.go:275`）、`ops_session`（`server/internal/closurereview/ops.go:36`）。
- `closed` 且 `resolution_source=ai_review` 的已遏制结案，出现新证据时可由 `contained_evidence` 重开为 `open` 并清空结案字段（`server/internal/closurereview/contained_evidence.go:266-283`）；`closed` 且 `resolution_source=attempt_verified` 的认证未得手结案，出现同源新告警时由 `attemptoutcome` 重开为 `open` 并记 `evidence_at`/`urgent_at`（`server/internal/attemptoutcome/closer.go:941-983`）。

### 重研判与 urgent

- 统一口径在 `server/internal/review/retriage.go`：`Retriage()` 谓词为 `status=triaged` 且 `evidence_at > triaged_at`；`Urgent()` 为 `status=triaged` 且 `urgent_at > triaged_at`（`server/internal/review/retriage.go:28-44`）。
- 关联引擎对升级类证据（级别高于 incident 已有最高级别，或该 incident 首次出现的高危例外规则）记 `urgent_at`；普通新证据只记 `evidence_at`（`server/internal/correlate/engine.go:291-346`）。
- 研判队列：`urgent` 不等冷却、排最前；普通 `Retriage` 需距上次研判满 `AI_RETRIAGE_COOLDOWN_MINUTES`（默认 30 分钟）；至少留 `retriageSlots=1` 个名额给重研判；只含连接器告警的事件另占至多 1 个名额，受 `CONNECTOR_TRIAGE_PER_HOUR` 限额（`server/internal/triage/engine.go:180-182`、`server/internal/triage/engine.go:238-296`）。详见 [AI 研判](triage.md)。

### ManualLock 与人工接管

- `IncidentWork`（`server/ent/schema/incident.go:86-100`）含 `ManualOwner`、`ManualLock`、`Owner`、`Stage` 等；人工接管时 API 设 `Owner="human"`、`ManualOwner=用户名` 并清空结案与重试字段（`server/internal/api/api.go:440`）。
- `ManualLock` 为真时，Copilot 自动覆写研判结论返回 `ErrManualLocked`（`server/internal/triage/followup.go:26-27`、`server/internal/triage/followup.go:228-229`）；异步增强跳过锁定事件（`server/internal/triage/enrichment.go:140`）。
- 自动结案复核 `manuallyHeld`：`ManualLock`、`ManualOwner` 非空、或 `Owner=="human" && Stage!="escalated"` 均视为人工接管，禁止自动结案（`server/internal/closurereview/contained.go:55-57`）。详见 [复核与自动结案](closure.md)。

### 去重与关联关系

`alert_dedup_state.fingerprint → alert_id`；窗口内新命中只累加原告警 `count`/`last_ts`；窗口外（或原告警 incident 已结案）新建 `alerts` 行并覆盖 `alert_dedup_state`。`alerts.incident_id` 由关联引擎回填；去重只影响告警行复用，不改变 incident 归属。

## 异步单活循环

全部经 `cluster.RunLeader` 单活，单文件租约计数 `leaderLeases = 36`（`server/main.go:476-478`）。主要循环：

| 循环（租约名） | 周期/默认 | 职责 | 入口 |
|---|---|---|---|
| `correlate` | 10s | 告警关联成 incident，写 evidence_at/urgent_at | `server/main.go:604` |
| `triage` | 30s | 两阶段 AI 研判、重研判与失败退避 | `server/main.go:340` |
| `notify` | 30s | Webhook 通知，等研判结论上限 | `server/main.go:1094` |
| `ueba` | 30s | 首次出现检测（先学习后告警） | `server/main.go:617` |
| `beacon` | 300s | 外联心跳检测 | `server/main.go:632` |
| `janitor` | 60m | 原始事件保留期清理、低危良性自动结案辅助、AI 会话目录清理 | `server/main.go:640`、`server/main.go:646` |
| `event-partitions` | 1h | events 按天分区预建与退役 | `server/main.go:653` |
| `fp-stats` | 6h | 误报统计与抑制草案生成 | `server/main.go:656` |
| `suppression-review` | 单活循环 | AI 审计员评审抑制草案 | `server/main.go:697` |
| `suppression-retro-close` | 10m | 抑制生效后回溯结案 | `server/main.go:671` |
| `closure-review` | 单活循环 | 良性/已遏制自动结案独立复核 | `server/main.go:333` |
| `attempt-outcome` | 120s | 认证失败族未得手确定性核验与结案 | `server/main.go:682` |
| `asset-retire-close` | 1m | 退役资产未结事件兜底结案 | `server/main.go:679` |
| `liveness` | 1m | agent 静默/丢事件告警 | `server/main.go:1111` |
| `automation` | 300s | 已知自动化自动识别、续期、停用 | `server/main.go:1148` |
| `selfwatch` | 1m | 平台控制面与核心节点 agent 监控 | `server/main.go:249` |
| `containment` | 5s | 自主响应（需 `RESPONSE_ENABLED=true`） | `server/main.go:1062` |
| `auditchain` | 5s | 审计链封存（需签名私钥） | `server/main.go:979` |
| `intel-feeds` | 6h | 情报订阅拉取 | `server/main.go:588` |
| `temporal-candidates` | 5m | 过期时序候选清理 | `server/main.go:207` |

其他单活：`identity-directories`、`identity-maintenance`、`identity-graph`（`server/main.go:564-573`）、`assetmap`、`ipinfo`（`server/main.go:935`、`server/main.go:948`）、`authentik-events`（`server/main.go:1230`）、`change-records`（`server/main.go:443`）、`questions-renewal`（`server/main.go:339`）、`standing-rules`（`server/main.go:356`）、`feishu-approval`（`server/main.go:355`）、`maintenance`（`server/main.go:1270`）、`schedule`（`server/main.go:1442`）、`vuln-sync`（`server/main.go:1548`）、`command-verification`（仅 `RESPONSE_ENABLED` 未启用时，每 30s 跑 `response.RunAutoVerification`，`server/main.go:1021-1025`）。

## server 环境变量全清单（server/main.go）

以下以 `server/main.go` 的 `getenv`/`getenvInt`/`parseAIEnvInt` 及各包 `os.Getenv` 实际读取为准；标 ★ 的行是运行参数注册表（`server/internal/runparam/registry.go:52`）里的项，控制台「系统设置 → 运行参数」可改，环境变量设了即锁定（见 [deployment.md](../deployment.md#运行参数控制台可改)）。`getenv(key, def)` 空值取默认（`server/main.go:1726-1731`）；`getenvInt` 解析失败取默认（`server/main.go:1733-1738`）；`parseAIEnvInt` 格式错误或越界直接退出启动（`server/main.go:853-875`）。

### 数据库、队列与日志

| 变量 | 默认值 | 用途 |
|---|---|---|
| `DATABASE_URL` | `postgres://openxdr:openxdr@localhost:5432/openxdr?sslmode=disable` | Postgres 连接（`server/main.go:149`） |
| `DB_MAX_OPEN_CONNS` | `leaderLeases(37) + QUEUE_SHARDS(32) + 32 = 101`（实际按租约与分片计算） | 连接池上限（`server/main.go:490`） |
| `DB_MAX_IDLE_CONNS` | `40` | 空闲连接上限，不大于 maxOpen（`server/main.go:491-494`） |
| `DB_CONN_MAX_LIFETIME` | `30m` | 连接最长存活，非法值回退默认（`server/main.go:497`） |
| `NATS_URL` | 空（单机直连） | NATS 集群地址，配置后启用 JetStream（`server/main.go:1179-1183`） |
| `QUEUE_SHARDS` | `32` | 分片数 1..256（`server/main.go:1185`） |
| `QUEUE_REPLICAS` | `1` | stream 副本数 1..5（`server/main.go:1185`） |
| `QUEUE_MAX_BYTES_GB` | `20` | 流容量上限（`server/main.go:1186`） |
| `QUEUE_MAX_AGE_HOURS` | `0` | 必须为 0（`server/main.go:1187`） |
| `QUEUE_BATCH_SIZE` | `1` | 批大小 1..64（`server/main.go:1187`） |
| `LOG_LEVEL` | `info` | `debug`/`warn`/`error`（`server/main.go:1676-1683`） |
| `LOG_FORMAT` | `text` | `json` 输出 JSON 日志（`server/main.go:1685-1689`） |
| `DISPLAY_TZ` | `Asia/Shanghai` | AI 展示时区，证据仍为 UTC（`server/main.go:140`） |

### HTTP、gRPC、TLS 与接入

| 变量 | 默认值 | 用途 |
|---|---|---|
| `HTTP_ADDR` | `:8080` | REST 监听（`server/main.go:274`） |
| `GRPC_ADDR` | `:8081` | agent/sensor gRPC 监听（`server/main.go:1303`） |
| `TLS_CA_FILE` / `TLS_CERT_FILE` / `TLS_KEY_FILE` | 空 | gRPC mTLS，三者须同配；全空为明文（`server/internal/grpcsvc/tls.go:17-19`） |
| `TLS_CA_KEY_FILE` | 空 | 签发主机证书用的 CA 私钥（`server/internal/enroll/enroll.go:89`） |
| `TRUSTED_PROXIES` | 空 | 反代可信地址，用于还原客户端 IP；非法则退出（`server/main.go:463-467`） |
| `TRUSTED_ORIGINS` | 空 | CSRF 允许的源（`server/internal/auth/csrf.go:16`） |
| `SYSLOG_ADDR` | 空（不启用） | syslog UDP+TCP 监听（`server/main.go:1293`） |
| `SYSLOG_TRUSTED_RELAYS` | 空 | 受信转发器 IP/CIDR，逗号分隔；非法则退出（`server/main.go:1286-1290`） |
| `AGENT_SILENT_MINUTES` | `10` | agent 静默判定分钟数（`server/main.go:1108`） |
| `COLLECTOR_DROP_ALERT` | `1000` | 采集端丢事件告警阈值（`server/main.go:1110`） |
| `AGENT_DIST_DIR` | 空 | agent 安装包目录（`server/main.go:1320`） |
| `AGENT_AUTO_UPGRADE` | 默认开启（`"false"` 关闭） | 自动升级开关（`server/main.go:1321`） |
| `ENROLL_PUBLIC_URL` / `ENROLL_GRPC_URL` / `ENROLL_SSH_ENABLED` | 空 / 空 / `false` | 主机在线接入与 SSH 纳管（`server/main.go:1535`、`server/internal/enroll/enroll.go:88`） |

### 规则、检测与抑制

| 变量 | 默认值 | 用途 |
|---|---|---|
| `RULES_PATH` | `../rules` | Sigma 规则目录（`server/main.go:185`） |
| `RULES_RELOAD_SECONDS` | `30` | 规则与自定义规则热重载周期（`server/main.go:186`） |
| `TEMPORAL_RULES_PATH` | 空 | 时序规则目录（`server/main.go:187`） |
| `ALERT_DEDUP_WINDOW_MINUTES` | `5` | 告警去重窗口（`server/main.go:255`） |
| `SUPPRESSION_RELOAD_SECONDS` | `30` | 抑制重载与计数回写周期（`server/main.go:155`） |
| `INTEL_RELOAD_SECONDS` | `30` | 情报重载与计数回写周期（`server/main.go:578`） |
| `INTEL_FEED_INTERVAL_HOURS` | `6` | 公开情报源拉取周期（`server/main.go:587`） |
| `FP_SUPPRESS_MIN_COUNT` | `5`（0 关闭） | 误报统计生成草案的最少次数（`server/main.go:657`） |
| `FP_SUPPRESS_MIN_RATIO` | `90` | 误报率门槛（%）（`server/main.go:662`） |
| `FP_SUPPRESS_WINDOW_DAYS` | `30` | 统计窗口（`server/main.go:663`） |
| `FP_SUPPRESS_DAYS` | `30`（夹在 1..90） | 草案建议有效期（`server/main.go:664`） |
| `FP_SUPPRESS_COOLDOWN_DAYS` | `30` | 被拒后冷却期（`server/main.go:665`） |
| `FP_SUPPRESS_INTERVAL_HOURS` | `6` | 误报统计周期（`server/main.go:666`） |
| `SUPPRESSION_RETRO_CLOSE_MINUTES` | `10`（0 关闭） | 抑制回溯结案周期（`server/main.go:672`） |
| `EVENT_ARCHIVE_DEDUP` | 空（`1` 开启） | 冷归档重传判重（`server/main.go:1159`） |
| `EVENT_ARCHIVE_READ` | 空（`1` 开启） | 冷归档读接口开关（`server/main.go:1480`） |
| `RETENTION_DAYS` | `30`（0 不清） | 原始事件保留期（`server/main.go:642`） |
| `RETENTION_INTERVAL_MINUTES` | `60` | 保留期清理周期（`server/main.go:637`） |
| `TEMPORAL_GAP_RETENTION_DAYS` | `30` | 时序缺口保留期（`server/main.go:642`） |
| `ATTEMPT_QUIET_HOURS` | `6`（0 关闭） | 认证未得手结案静默期（`server/main.go:683`） |
| `ATTEMPT_CHECK_SECONDS` | `120` | 认证结果核验周期（`server/main.go:681`） |
| `AUTO_CLOSE_BENIGN_DAYS` | `7`（0 关闭） | 良性事件到期复核天数（`server/main.go:327`） |

### 关联、行为基线与通知

| 变量 | 默认值 | 用途 |
|---|---|---|
| ★ `CORRELATE_WINDOW_MINUTES` | `30` | 关联时间窗（`server/main.go:600`） |
| `CORRELATE_INTERVAL_SECONDS` | `10` | 关联批次周期（`server/main.go:601`） |
| ★ `CORRELATE_MAX_GRAPH_NODES` | `500` | 事件图节点上限（`server/main.go:602`） |
| ★ `CORRELATE_RECUR_HOURS` | `24` | 复发归并跨度（`server/main.go:603`） |
| ★ `CORRELATE_RECUR_COARSE` | `1` | 进程类告警按粗键归并复发，0 仅完整命令行（`server/main.go:604`） |
| ★ `UEBA_LEARNING_DAYS` | `7` | 首次出现学习期（`server/main.go:615`） |
| `UEBA_INTERVAL_SECONDS` | `30` | UEBA 批次周期（`server/main.go:616`） |
| ★ `BEACON_ENABLED` | `1`（0 关闭） | 外联心跳检测开关（`server/main.go:623`） |
| `BEACON_LEARNING_DAYS` | `7` | 外联心跳学习期（`server/main.go:628`） |
| `BEACON_WINDOW_HOURS` | `12` | 规律判定窗口（`server/main.go:629`） |
| `BEACON_INTERVAL_SECONDS` | `300` | 外联心跳批次周期（`server/main.go:630`） |
| ★ `AUTOMATION_AUTO_ENABLED` | `true`（`"false"` 关闭） | 已知自动化自动识别总开关（`server/main.go:1122`） |
| ★ `AUTOMATION_AUTO_WINDOW_DAYS` / `_MIN_DAYS` / `_MIN_LOGINS` / `_AI_BENIGN` / `_TTL_DAYS` | 取 `automation.DefaultConfig()` | 自动识别参数，控制台「运行参数」可改；从 1 起，TTL 上限 365（`server/main.go:1120-1131`） |
| `AUTOMATION_AUTO_INTERVAL_SECONDS` | `300` | 自动识别周期（`server/main.go:1133`） |
| `WEBHOOK_URL` | 空（不启用） | 通知地址（`server/main.go:1071`） |
| `WEBHOOK_FORMAT` | `generic` | `generic` / `dingtalk` / `feishu` / `wecom`（`server/main.go:1072`） |
| `WEBHOOK_LINK_BASE` | 空 | 控制台链接前缀（`server/main.go:1073`） |
| `WEBHOOK_MIN_SEVERITY` | `0`（全推） | 通知最低严重度（`server/main.go:1074`） |
| `WEBHOOK_INTERVAL_SECONDS` | `30` | 通知扫描周期（`server/main.go:1080`） |
| ★ `NOTIFY_TRIAGE_WAIT_MINUTES` | `max(30, 2*AI_TIMEOUT_SECONDS/60)` | 通知等研判结论上限（`server/main.go:892-1087`） |
| ★ `AI_USAGE_SPIKE_MULTIPLE` / `AI_USAGE_SPIKE_MIN_TOKENS` | `3` / `50000000` | AI 用量突增提醒的倍数与绝对下限（`server/main.go:1096`） |

### AI、研判与外部查询

| 变量 | 默认值 | 用途 |
|---|---|---|
| `AI_BASE_URL` | `http://localhost:11434/v1` | OpenAI 兼容端点（`server/main.go:900`） |
| `AI_PROTOCOL` / `AI_API_KEY` | 空 | 协议与 Bearer key（`server/main.go:900`） |
| `AI_MODEL` / `PI_MODEL` / `AI_REASONING_EFFORT` | 空 | 研判模型、Pi 会话模型、推理强度（`server/main.go:901`） |
| `AI_CONTEXT_WINDOW`（兼容 `PI_CONTEXT_WINDOW`） | `aiconf.DefaultContextWindow` | 上下文窗口，0 视为默认（`server/main.go:879-880`） |
| `AI_MAX_OUTPUT_TOKENS`（兼容 `PI_MAX_OUTPUT_TOKENS`） | `aiconf.DefaultMaxOutputTokens` | 最大输出，低于下限夹紧（`server/main.go:881-887`） |
| `AI_TIMEOUT_SECONDS` | `aiconf.DefaultRequestTimeoutSeconds` | 单次请求超时（`server/main.go:892-893`） |
| `AI_MAX_RETRIES` | `aiconf.DefaultMaxRetries` | 请求重试次数（`server/main.go:894-895`） |
| `AI_OUTPUT_LIMIT_FIELD` | `max_tokens` | 输出上限字段名（`server/main.go:795`） |
| `AI_USE_ENV_PROXY` | 关闭（`true`/`1` 开启） | 是否读取环境代理（`server/main.go:796`） |
| `AI_VISION_MODEL` | 空 | 文档导入视觉模型（`server/main.go:784`） |
| `AI_INTERVAL_SECONDS` | `30` | 研判批次周期（`server/main.go:966`） |
| `AI_RETRIAGE_COOLDOWN_MINUTES` | `30` | 普通重研判冷却（`server/main.go:967`） |
| `CONNECTOR_TRIAGE_PER_HOUR` | `30` | 只含连接器告警的事件每小时研判次数，0 不自动研判（`server/main.go:968`） |
| `TRIAGE_COMPLETION_GATE` | `true` | 证据完整度门禁（`server/main.go:962`） |
| `TRIAGE_ASYNC_ENRICHMENT` | `true` | 异步深度增强（`server/main.go:963`） |
| `TRIAGE_ADVERSARIAL_CHECK` | `true` | 高影响结论对抗复核（`server/main.go:964`） |
| `SOLARIS_DATA_DIR` | `./data/solaris` | 进程内 AI 会话目录（`server/main.go:783`） |
| `NODE_ID` | 空（首次生成并持久化） | 会话节点标识，多节点路由与遥测用（`server/main.go:793`） |
| `AI_TEMPLATE_NO_THINKING` | 空（`"true"` 开启） | 仅旧 LLM 路径（Solaris 运行时未配置时的回退、测试连接等）：对不认识的模型名关闭思考时同时下发 DeepSeek 与 GLM/Qwen 模板参数；Solaris 路径用 `AI_REASONING_EFFORT=none`（`server/internal/triage/llm.go:27-29`、`server/internal/triage/llm.go:250-252`） |
| ★ `SOLARIS_SESSION_TTL_DAYS` | `14`（最小 1） | 已结束会话保留天数（`server/main.go:961`） |
| ★ `SOLARIS_SESSION_MAX_MB` | `2048` | 会话目录软上限（MiB）（`server/main.go:648`） |
| `SCHEDULE_MAX_RUNNING` | `aiconf.DefaultTaskMaxRunning` | 定时任务并发上限（`server/main.go:896-897`） |
| ★ `PI_TIMEOUT_SECONDS` | `14400` | 会话与定时任务超时（`server/main.go:1400`） |
| ★ `PI_APPROVAL_TIMEOUT_SECONDS` | `600` | 命令审批等待超时（`server/main.go:1400`） |
| ★ `PI_GROUP_DAILY_TOKENS` | `0` | 组每日 token 上限（`server/main.go:1405`） |
| ★ `PI_MAX_TURNS` | `500` | 会话最大轮数（`server/main.go:1405`） |
| `PI_HISTORY_FOLD_KB` | `64` | 旧会话历史回读折叠阈值（`server/main.go:1408`） |
| `PI_QUERY_DATABASE_URLS` | 空 | 组 UUID → 只读 DSN 的 JSON（`server/main.go:1351-1356`） |
| ★ `TASK_DELEGATION_MIN_ASSETS` | `10`（`0` 表示关闭） | 定时任务委派子巡检员的最少资产数（`server/main.go:1395-1399`） |
| `THREATBOOK_API_KEY` / `VT_API_KEY` | 空 | 外部情报查询密钥（`server/main.go:904-905`） |
| `VT_ALERT_MIN_ENGINES` | `3` | VT 告警最少引擎数（`server/main.go:905`） |
| ★ `THREATBOOK_PER_MINUTE` / `THREATBOOK_PER_DAY` | `5` / `100` | ThreatBook 查询限速（`server/main.go:367`） |
| `IPINFO_PTR` | `true` | 公网地址反向解析（`server/main.go:905`） |
| ★ `VT_PER_MINUTE` / `VT_PER_DAY` / `IPINFO_TTL_DAYS` | `4` / `500` / `7` | 地址背景补全限速与缓存 TTL；`VT_PER_MINUTE` / `VT_PER_DAY` 同时约束 `POST /api/intel/vt/lookup` 文件查询（`server/main.go:369-372`、`server/main.go:943`） |
| ★ `INTEL_CONFIRM_TTL_DAYS` | `90`（1–3650） | 结案 / AI 研判确认写入 IOC 的有效期（`server/internal/runparam/registry.go:129`） |
| ★ `INTEL_CONFIRM_AI_ENABLED` | `false` | AI 判恶意时自动确认写入 IOC（默认关，`server/internal/runparam/registry.go:130`） |
| ★ `FUZZY_MATCH_THRESHOLD` | `30`（0–200） | TLSH 模糊哈希匹配与模糊白名单距离阈值（`server/internal/runparam/registry.go:131`） |
| `IPDB_DIR` | 空 | 离线 IP 归属库目录（`server/main.go:938`） |
| ★ `ASSET_ANNOTATE_REFRESH_HOURS` | `24` | 资产图谱 AI 标注刷新周期（`server/main.go:931`） |

### 响应、自主响应与外部集成

| 变量 | 默认值 | 用途 |
|---|---|---|
| `RESPONSE_ENABLED` | `false`（`"true"` 开启） | 响应处置总开关（`server/main.go:223`） |
| `ISOLATION_ALLOW` | 空（未配则隔离被 agent 拒绝） | 隔离放行地址，逗号分隔（`server/main.go:1694-1708`） |
| `COMMAND_SIGNING_KEY_FILE` | 空 | 指令签名私钥，同时决定审计链是否启用（`server/main.go:1773`、`server/main.go:973-977`） |
| `CONTAINMENT_ENABLED` / `CONTAINMENT_SCOPE` | 空（控制台配置） | 自主响应开关与范围锁定值（`server/main.go:1006`） |
| `EXECUTOR_RESPONSE_ENABLED` | `false` | 外部执行器（WAF）封锁开关（`server/main.go:1011`） |
| `CONTAINMENT_TTL_HOURS` | `24` | 自动处置租约 TTL（`server/main.go:1031`） |
| `CONTAINMENT_MAX_PER_HOUR` | `10` | 每小时自动处置上限（`server/main.go:1032`） |
| `CONTAINMENT_EDGE_HOSTS` | 空 | 边界网关主机名，逗号或空格分隔（`server/main.go:1052`） |
| `AUTO_RESPONSE_ENABLED` | `true`（`"false"` 全等批准） | 高置信恶意结论自动处置（`server/main.go:1039`） |
| `AUTO_RESPONSE_MIN_CONFIDENCE` | `90` | 自动处置置信度门槛（`server/main.go:1040`） |
| `RESPONSE_PROPOSE_MIN_CONFIDENCE` | `70` | 提出处置等批准的置信度门槛（`server/main.go:1041`） |
| `RESPONSE_PROPOSAL_TTL_HOURS` | `4` | 待审批处置有效期（`server/main.go:1042`） |
| `AUTO_RESPONSE_EXEMPT` | 空 | 只提出不自动处置的主机名（`server/main.go:1043`） |
| `AUTHENTIK_URL` / `AUTHENTIK_RESPONSE_TOKEN` | 空 | Authentik 处置客户端，URL 须 https（`server/main.go:1203-1209`） |
| `AUTHENTIK_PROTECTED` / `AUTHENTIK_ASSET` | 空 | 永不停用账号清单、SSO 事件挂载资产（`server/main.go:1216-1221`） |
| `HOST_CREDENTIAL_KEY` | 空 | 主机凭据加密主密钥（`server/main.go:841`、`server/main.go:1590`） |
| `INTEGRATION_WEBHOOK_ALLOW` | 空 | 集成出站白名单锁定值（`server/main.go:433`） |
| `DECEPTION_ENABLED` | 空（控制台配置） | 诱饵开关（`server/main.go:388`） |
| `DECOY_DIST_DIR` | 空 | 诱饵安装包目录（`server/main.go:1554`） |
| `DYGK_CONTROL_SOCKET` | 空 | 欺骗引擎控制通道（`server/main.go:469`） |

### 调度、维护、身份与目录

| 变量 | 默认值 | 用途 |
|---|---|---|
| `TASKS_PATH` | `../tasks` | 预设任务目录（`server/main.go:1430`） |
| `SCHEDULE_INTERVAL_SECONDS` | `30` | 定时任务扫描周期（`server/main.go:1431`） |
| `SCHEDULE_SPREAD_MINUTES` | `15` | 错峰窗口（`server/main.go:1427`） |
| `CHROMIUM_PATH` | `chromium` | 报告 PDF 渲染浏览器（`server/main.go:1425`） |
| `SANDBOX_URL` / `SANDBOX_KEY` / `SANDBOX_CA_FILE` | 空 | 离线断网沙箱客户端；URL 为空不启用（`server/main.go:1369-1384`） |
| `MAINTENANCE_WINDOW` / `MAINTENANCE_TZ` / `MAINTENANCE_EXCLUDE` | 空 / `Asia/Shanghai` / 空 | 维护窗口配置（`server/main.go:1237-1260`） |
| `PATRONI_RESTAPI_PASSWORD` / `MAINTENANCE_PATRONI_USER` | 空 / `patroni-admin` | Patroni 维护切换（`server/main.go:1244-1245`） |
| `SELFWATCH_PATRONI_URL` | 空 | 配置后 selfwatch 监控 Patroni DCS（`server/main.go:250`） |
| `IDENTITY_SOURCES_JSON` | 空 | 目录同步来源配置（`server/main.go:554`） |
| `IDENTITY_RUN_RETENTION_DAYS` | `30`（0..3650） | 目录同步运行记录保留（`server/main.go:569-572`） |
| `CHANGE_SYNC_INTERVAL_SECONDS` | `300`（最小 30） | 外部变更源同步周期（`server/main.go:441`） |
| `VULN_SYNC_HOURS` / `VULN_OSV_URL` / `VULN_DIR` | `24` / `vuln.DefaultBaseURL` / 空 | 软件漏洞 OSV 同步（`server/main.go:1545-1547`） |
| `ADMIN_PASSWORD` | 空（随机生成打印一次） | 初始 admin 密码（`server/internal/auth/auth.go:164`） |
| `TELEMETRY_ENDPOINT` / `TELEMETRY_INTERVAL_SECONDS` / `TELEMETRY_DISABLED` | 空 / `600` / 空（仅 `"true"` 锁定） | 匿名遥测接收地址（控制台可覆盖；不内置，都为空时不能开启）、leader 上传循环间隔、`true` 时硬关闭（`server/main.go:395`、`server/internal/telemetry/upload/service.go:67`、`server/internal/telemetry/upload/store.go:115`）；详见 [匿名使用遥测](../07-platform/telemetry.md) |

采集端环境变量见 [端点采集 agent](../02-collection/agent.md) 与 [流量探针 sensor](../02-collection/sensor.md)；日志接入配置见 [部署与使用手册](../deployment.md#日志接入)。

## 失败策略、边界与已知限制

- **整批事务**：`ProcessBatch` 任一环节出错整批回滚。连接器批处理超时或有非法数据时逐条重做，仅丢弃确认非法的行，暂时性 DB 错误原样重投（`server/internal/ingest/processor.go:107-176`、`server/internal/eventbus/bus.go:271-298`）。
- **拿不准就拒绝**：信封字段不一致（时间/conn_tuple/class_uid）报错；Suricata/flow 资产在 ±5 分钟外不猜归属；组内 IP 对应多台资产不归属（`server/internal/ingest/suricata.go:54-66`、`server/internal/ingest/flow.go:41-48`、`server/internal/ingest/suricata.go:89-100`）。
- **时序规则配置但无有效快照**时 `ProcessBatch` 返回错误，事件不落库（`server/internal/ingest/processor.go:121-127`）。
- **告警窗口**：指纹粒度到规则+主机（+文件路径等后缀），同主机同规则窗口内换命令行仍合并；高危规则靠 `evidence_at` 触发重研判，而非新告警（`server/internal/ingest/processor.go:480-488`）。
- **无事件的合成告警**（横向喷洒）不绑定 `event_id`；受害主机 detail 只列地址不列主机名，避免跨组泄露（`server/internal/ingest/lateral_spray.go:75-87`）。
- **单机直连**没有持久队列与跨节点重放能力；`NATS_URL` 未配时跨节点指令路由为 nil（`server/main.go:1180-1183`）。
- **Authentik 事件**：`startAuthentik` 仅在总线为 nil 时不接入；单机直连总线非 nil，照常轮询发布（`server/main.go:1225-1228`）。

## 源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/ingest/envelope.go` | 稳定信封契约、校验、`StableID` 确定性 UUID |
| `server/internal/ingest/processor.go` | 批事务处理、落库、Sigma/情报求值、抑制、去重、告警落库、指纹 |
| `server/internal/ingest/auth_sequence.go` | 爆破得手（`xdr:bruteforce-success`）序列检测 |
| `server/internal/ingest/lateral_spray.go` | 内部横向喷洒（`xdr:internal-lateral-spray`）与证据表 |
| `server/internal/ingest/temporal_alert.go` | 时序命中转告警与去重 |
| `server/internal/ingest/flow.go` / `server/internal/ingest/suricata.go` / `server/internal/ingest/av.go` | 流量、Suricata 与 AV 信封、消费时资产归属与命中 |
| `server/internal/eventbus/bus.go` / `batch.go` / `retry.go` | 直连与 JetStream、分片、批处理、毒消息、队列监控 |
| `server/internal/natsretry/retry.go` | NATS 选主瞬断有界重试策略 |
| `server/internal/grpcsvc/agent.go` / `sensor.go` | agent/sensor gRPC 上报接入与发布 |
| `server/internal/syslog/` | syslog 解析、归属、受信转发器、auditd/SSH 字段归一 |
| `server/internal/flowinput/`、`server/internal/suricata/`、`server/internal/authentik/` | 各外部来源归一化与接入 |
| `server/internal/intel/store.go` | 情报碰撞与 `intel:<kind>:<value>` 命中（含 TLSH 模糊哈希与白名单） |
| `server/internal/sigma/engine.go` | Sigma 规则求值与合成规则常量/标题 |
| `server/internal/suppress/` | 抑制规则加载、血缘条件、命中计数 |
| `server/internal/automation/` | 已知自动化识别、Watch 高危例外、健康检查判定 |
| `server/internal/cmdorigin/` | 平台指令来源核对（标记 + shell 追溯） |
| `server/internal/review/retriage.go` | 重研判与 urgent 统一口径 |
| `server/ent/schema/alert.go` / `incident.go` | alerts 与 incidents 字段、状态与工作结构 |
| `server/internal/correlate/` | 告警关联成 incident、evidence_at/urgent_at |
| `server/internal/telemetry/metrics.go` | 处理、发布、队列积压与失败指标 |
| `server/main.go` | 启动装配、单活循环接线与全部环境变量 |
