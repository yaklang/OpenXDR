# 队列、集群与可观测性

OpenXDR 的事件处理有单机直连与 NATS JetStream 集群两种形态；多节点时用 PostgreSQL advisory lock 维持后台任务单活，用 NATS request/reply 路由跨节点响应指令与 AI 会话，用 Prometheus 指标和 `/healthz`、`/readyz` 暴露健康状态。本文面向部署多节点、排查队列积压、重投、节点故障与观测告警的人，以当前代码为准说明实际机制、默认值、失败策略与边界。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[服务端运行时](../01-overview/runtime.md)、[检测主链路](../03-detection/pipeline.md)、[自主响应](../05-response/autonomous-response.md)、[events 分区](partitioning.md)、[冷归档](archive.md)、[跨宿主机高可用](../../deploy/ha/README.md)。

## 1. 架构形态与组件

### 1.1 单机直连 vs JetStream

`server/main.go` 的 `startEventBus` 根据 `NATS_URL` 决定事件传输形态（`server/main.go:1139-1194`）：

| 形态 | 触发条件 | 传输实现 | 跨节点能力 |
|---|---|---|---|
| 单机直连 | `NATS_URL` 为空（默认） | `eventbus.NewDirect` 在进程内同步调用 `ingest.Processor`（`server/internal/eventbus/bus.go:78-96`、`server/main.go:1170-1176`） | 无事件队列；无指令/会话路由器（`hub.Router == nil`） |
| JetStream 集群 | 配置 `NATS_URL`（多个地址逗号分隔） | `eventbus.NewJetStream` 发布到持久流，多个 server 以 durable consumer 消费；同时创建 `response.NATSRouter`（`server/main.go:1178-1193`） | 跨节点消费、指令路由、AI 会话路由 |

- 两种形态共用同一个 `ingest.Processor`，规则、情报、抑制、去重与落库语义不因部署形态改变（`server/main.go:1145-1148`）。
- 配置了 `NATS_URL` 但 `NewJetStream` 或 `NewNATSRouter` 初始化失败时，server 直接退出（`server/main.go:1182-1190`），不会悄悄退回单机直连。
- `NATS_URL` 还被 `aiskills`（热同步技能/策略）与 `airuntime.NewSessionNodeRouter` 读取（`server/main.go:167`、`server/main.go:302`）。会话路由器初始化失败只告警并降级为本地直调（`server/main.go:302-310`）；技能管理器初始化失败也只告警跳过（`server/main.go:167-176`）。
- 单机直连下 `Direct.Publish` 的 `Ready()` 恒为 `true`（`server/internal/eventbus/bus.go:95`），`/readyz` 只看数据库；JetStream 下还要求 NATS 已连接且全部分片消费者有效（`server/internal/eventbus/bus.go:410-422`）。

### 1.2 事件从接入到消费

```
agent/sensor/syslog/flowinput/suricata
        │  归一化 + 资产归属 + 计算稳定 UUID + PartitionKey
        ▼
eventbus.Bus.Publish / PublishBatch
        ├─ Direct：同步调用 ingest.Processor.ProcessBatch
        └─ JetStream：FNV-1a 哈希 PartitionKey → 分片 subject openxdr.events.<shard>
                        stream OPENXDR_EVENTS（WorkQueue + FileStorage）
                        durable consumer ingest-<shard>（每分片 MaxAckPending=1）
                        通用连接器另走 openxdr.events.connector / ingest-connector
                        消费端 ProcessBatch → ACK / NAK 延迟重投 / Term
        ▼
PostgreSQL：events（稳定 ID 主键幂等）→ 规则/情报/时序 → 告警去重 → alerts/incidents
```

各接入路径的 `PartitionKey` 选择（决定分片与告警指纹）：

| 来源 | PartitionKey | 源码 |
|---|---|---|
| agent | 归属到资产时用 `asset_id`，否则用 `agent_id` | `server/internal/grpcsvc/agent.go:319-322` |
| sensor | 归属到资产时用 `asset_id`，否则用源 IP `SrcIp` | `server/internal/grpcsvc/sensor.go:126-129` |
| syslog | 归属到资产时用 `asset_id`，否则用主机名或来源 IP | `server/internal/syslog/server.go:250-253` |
| ntopng/nProbe flow | 来源 + 接入组 + observer（无资产时） | `server/internal/ingest/flow.go:21-22` |
| Suricata EVE | `suricata` 前缀 + 归属范围 | `server/internal/ingest/suricata.go:29-30` |
| 通用连接器 | 归属到资产后用 `asset_id`；入队时用 `connector` 前缀 + 集成 ID + 源 IP（没有则设备，再没有用事件 ID）；不决定分片，连接器走独立通道 | `server/internal/ingest/connector.go:41-50` |

## 2. JetStream 队列配置与一致性

### 2.1 环境变量与校验

默认值与参数校验（`server/main.go:1178-1181`、`server/internal/eventbus/bus.go:115-130`）：

| 变量 | 默认 | 合法范围 / 约束 | 含义 |
|---|---|---|---|
| `NATS_URL` | 空 | 非空时启用 JetStream | NATS 客户端地址，支持逗号分隔多地址 |
| `QUEUE_SHARDS` | `32` | `1..256`，启动时与已有 stream 描述比对，不一致拒绝启动 | 分片数（即 durable consumer 数） |
| `QUEUE_REPLICAS` | `1` | `1..5`；三节点生产设 `3` | stream 副本数 |
| `QUEUE_MAX_BYTES_GB` | `20` | 必须大于 0（按 GiB 换算字节） | stream 最大占用；在线缩容被拒绝 |
| `QUEUE_MAX_AGE_HOURS` | `0` | 必须为 `0`，非零直接拒绝启动 | 未处理事件不按时间过期 |
| `QUEUE_BATCH_SIZE` | `1` | `1..64` | 同资产批消息最大事件数；`1` 表示旧单事件格式 |

连接参数：`nats.MaxReconnects(-1)` 无限重连、`ReconnectWait(1s)`、`PublishAsyncMaxPending(4096)`（`server/internal/eventbus/bus.go:131-141`）。实例名由主机名与 PID 组成（`eventbus.InstanceName`，`server/internal/eventbus/bus.go:529`）。

### 2.2 Stream 与消费者

Stream 配置见 `server/internal/eventbus/bus.go:146-173`：

| 配置项 | 值 | 说明 |
|---|---|---|
| 名称 / 主题 | `OPENXDR_EVENTS` / `openxdr.events.*` | 常量 `streamName`、`subjectAll`（`server/internal/eventbus/bus.go:24-33`） |
| Retention | `nats.WorkQueuePolicy` | 已 ACK 消息删除；长期证据仍在 PostgreSQL |
| Storage | `nats.FileStorage` | 文件持久化 |
| Replicas | `QUEUE_REPLICAS` | 集群副本数 |
| MaxBytes / MaxAge | `QUEUE_MAX_BYTES_GB` / `QUEUE_MAX_AGE_HOURS` | 容量满由 DiscardNew 拒收；默认不过期 |
| Discard | `nats.DiscardNew` | 已确认旧消息不为新消息腾空间 |

启动时的 stream 校验与迁移（`server/internal/eventbus/bus.go:157-173`）：

- 不存在则 `AddStream`；已存在且描述中的分片数与本次不一致则报错退出（`server/internal/eventbus/bus.go:163-165`）。
- 拒绝在线缩小容量：新 `MaxBytes` 小于现有配置，或当前已用字节已超过新上限，均报错（`server/internal/eventbus/bus.go:166-168`）；需要停写维护窗口核对积压后调整。
- 其余情况 `UpdateStream` 应用新配置；保留策略变更不清空积压（`server/internal/eventbus/bus.go:169`）。

每个分片与连接器通道各创建一个 durable 队列订阅（`server/internal/eventbus/bus.go:175-181`、`server/internal/eventbus/bus.go:188-213`）：

- 分片编号以两位十六进制表示：`00`、`01`…；subject 为 `openxdr.events.<shard>`，durable 与队列组名均为 `ingest-<shard>`（`server/internal/eventbus/bus.go:188-213`）。
- **连接器通道**：通用连接器事件不进分片，发到 `openxdr.events.connector`，由 durable `ingest-connector` 消费，全集群一次只处理一条消息（`server/internal/eventbus/bus.go:507-521`）。它不占第一方分片，积压再多也不拖慢 agent；代价是连接器吞吐不随 `QUEUE_SHARDS` 增加。
- 消费者由 `subscribe` 显式创建（`AckExplicit`、`MaxAckPending(1)`、`DeliverAll`，投递主题 `openxdr.deliver.<通道>`），已有的直接绑定；订阅只用 `Bind` + `ManualAck`（`server/internal/eventbus/bus.go:188-213`）。`MaxAckPending(1)` 保证同一分片内上一条处理完成（ACK/NAK/Term）后才投下一条，同资产顺序由分片保证。
- 不让客户端库顺手建消费者：库建的消费者会在建它的节点正常退出时被删掉，其他节点从此收不到、`Ready()` 却仍为真。旧版节点退出时仍会这样删，所以每 10 秒采样时若发现消费者没了或换了投递主题，本节点会重建并重新订阅（`detached`，`server/internal/eventbus/bus.go:216-221`）。消息留在流里，不丢。
- 代码未显式设置 `AckWait`，沿用 nats-server 默认；单条消息处理上下文超时为 30 秒（`server/internal/eventbus/bus.go:236`）。
- 分片映射用 FNV-1a 32 位哈希后取模（`shardOf`，`server/internal/eventbus/bus.go:523-527`）。
- 消费者只接受单事件或批消息；解码失败记 `openxdr_pipeline_failures_total{stage="decode"}` 并 `msg.Term()` 永久丢弃（`server/internal/eventbus/bus.go:224-229`）。

### 2.3 批处理（`QUEUE_BATCH_SIZE`）

`batch.go` 只合并**相邻且同 PartitionKey** 的事件，数量上限 64、编码后字节上限 256 KiB（`server/internal/eventbus/batch.go:12-13`、`server/internal/eventbus/batch.go:59-114`）：

- 单条批消息上限取 `min(256 KiB, nats.MaxPayload - 512)`（`server/internal/eventbus/batch.go:71`）；`deploy/nats.conf:1` 将 `max_payload` 设为 `4MB`。
- 第一方只有相邻同资产事件合并；超限或资产切换即切分（`server/internal/eventbus/batch.go:74-77`）。
- 连接器事件不受 `QUEUE_BATCH_SIZE` 约束，不分资产，固定最多 64 条一批（`server/internal/eventbus/batch.go:100-114`）：消费这条通道的节点都认得批消息。
- 只有一条时仍按单事件发布；多条时以 JSON 数组发布，消息 ID 为 `StableID("queue-batch-v1", body)`（`server/internal/eventbus/batch.go:78-90`）。
- 消费端 `decodeMessage` 兼容单事件与数组；数组必须 1..64 条、全部通过 `Validate()`、且 `PartitionKey` 相同（连接器事件除外，但不能与第一方混批），否则解码失败并 Term（`server/internal/eventbus/batch.go:116-141`）。
- 多条批消息由 `Processor.ProcessBatch` 在**同一事务**内处理并提交整批事件与派生状态（`server/internal/eventbus/batch.go:143-152`、`server/internal/ingest/processor.go:104-199`）。
- agent 上报流在满批、2 秒定时刷新或流结束时发布；sensor 按 `BatchSize` 或 256 KiB 阈值调用 `PublishBatch`（`server/internal/grpcsvc/agent.go:226-234`、`server/internal/grpcsvc/agent.go:342-343`、`server/internal/grpcsvc/sensor.go:138-146`、`deploy/ha/README.md:188`）。
- 两阶段启用：先保持 `QUEUE_BATCH_SIZE=1` 升级所有节点，确认旧消费者退出后再统一设为 `64`。回退到不认识批消息的旧版本前，必须把所有发布节点恢复为 `1` 并等各分片 `num_pending=0`、`num_ack_pending=0`；否则旧消费者会把批消息当非法信封终止处理（`deploy/ha/README.md:183-198`）。
- 通用连接器接入：全部节点升级后才能开 `CONNECTOR_INGEST_ENABLED`。旧节点不消费连接器通道，消息留在队列里等新节点；回退前先关掉开关并等 `shard="connector"` 归零，见 [安全边界清单](security.md#10-安全边界清单)。

### 2.4 幂等与告警去重

- 投递语义是 **at-least-once**，不是 exactly-once。接入端用来源稳定字段经 SHA-256 派生确定性 UUID v8（`ingest.StableID`，`server/internal/ingest/envelope.go:81-95`）；agent/sensor/syslog 的 ID 组成见 `server/internal/grpcsvc/agent.go:330-332`、`server/internal/grpcsvc/sensor.go:130-131`、`server/internal/syslog/server.go:254`。
- 落库用 `INSERT INTO events ... ON CONFLICT DO NOTHING`；`RowsAffected()==0` 视为重复事件，不再执行检测派生（`server/internal/ingest/processor.go:255-267`）。分区表主键为 `(id, ts)`，老表为 `id`（`server/internal/ingest/processor.go:256`）。
- 同一认证身份（资产 + 用户名）在事务内用 `pg_advisory_xact_lock("auth-sequence|...")` 串行（`server/internal/ingest/processor.go:223-230`）；内部横向喷洒按来源 IP 另加事务锁（`server/internal/ingest/lateral_spray.go:57`）。
- 告警去重状态在 `alert_dedup_state` 表（建表见 `server/internal/ingest/processor.go:54-60`）。同一告警指纹在事务内取 `pg_advisory_xact_lock(fingerprint)` 串行，窗口判断与计数更新不会跨节点竞争（`server/internal/ingest/processor.go:449-487`）。
- 指纹默认由「规则 ID + PartitionKey + 指纹后缀」组成；爆破得手再拼用户名，平台指令/已知自动化/健康检查各有后缀（`server/internal/ingest/processor.go:534-556`）。去重窗口由 `ALERT_DEDUP_WINDOW_MINUTES` 控制，默认 5 分钟（`server/main.go:272`、`server/internal/ingest/processor.go:464-469`）；原 incident 已 `closed` / `authorized` / `false_positive` 时打破窗口新建告警（`server/internal/ingest/processor.go:468-469`）。
- 已启用冷归档重传判重时，`archivedBefore` 在插入前检查（`server/internal/ingest/processor.go:231-253`）；详见 [冷归档](archive.md)。

### 2.5 失败与重投策略

| 场景 | 行为 | 源码 |
|---|---|---|
| 单条消息处理返回错误 | 记 `stage="process"` 失败，`NakWithDelay(1s)` 重投；已提交的事件按 ID 去重 | `server/internal/eventbus/bus.go:236-250`、`server/internal/ingest/processor.go:109-113` |
| 连接器多事件批处理超时 | 逐条重做，每条独立限时 30 秒，处理期间每 10 秒发送 `InProgress`。单条超时或数据库故障仍整批重投，不按投递次数丢弃 | `server/internal/eventbus/bus.go:230-252`、`server/internal/eventbus/bus.go:256-298` |
| 数据本身不合法（`ingest.ErrInvalid` 或 SQLSTATE 22 类，如 jsonb 拒收 NUL 的 22P05） | 批消息逐条重做：好事件照常入库（按 ID 幂等），仍报数据错误的丢弃并记 `stage="poison"`，避免无限 NAK 卡死 `MaxAckPending=1` 的分片 | `server/internal/eventbus/bus.go:269-298` |
| 解码失败 | `Failed("decode")` + `Term()`，不重投 | `server/internal/eventbus/bus.go:224-229` |
| 发布时流已满（`DiscardNew`） | 发布报错，由来源端保留本地缓存并重试；服务端不淘汰已确认消息 | `server/internal/eventbus/bus.go:155` |
| 非数据类的持久错误 | 会持续 NAK 重投并阻塞该分片（`MaxAckPending=1`）；需要人工处理 | `server/internal/eventbus/bus.go:238-274`、`server/internal/eventbus/bus.go:193-197` |
| NATS 发布瞬断 | 仅重试能证明未入队的错误；超时交给来源端重投，稳定 ID 兜底幂等 | `server/internal/eventbus/bus.go:316-408` |

`QUEUE_MAX_AGE_HOURS` 默认且必须为 0：未处理事件不会按时间过期；旧配置显式设成非零值时新 server 拒绝启动（`server/internal/eventbus/bus.go:128-130`）。`DiscardNew` 满队列时拒绝新发布而非丢弃旧消息（`server/internal/eventbus/bus.go:155`）。

## 3. 集群单活与数据库连接

### 3.1 PostgreSQL advisory lock 租约

`server/internal/cluster/leader.go` 实现两类互斥：

| 函数 | 锁语义 | 用途 | 关键行为 |
|---|---|---|---|
| `RunLeader(ctx, db, name, run)` | 会话级 `pg_try_advisory_lock(hashtextextended('openxdr:'+name, 0))` | 长期后台循环单活 | 锁绑定独占 `sql.Conn`；拿到锁后启动 `run(workerCtx)`；每 5 秒 `PingContext`（超时 5 秒）检查租约连接；连接失效则取消任务、尝试解锁、1 秒后重试；拿不到锁每 5 秒重试（`server/internal/cluster/leader.go:36-91`） |
| `WithLock(ctx, db, name, fn)` | 会话级阻塞 `pg_advisory_lock(hashtextextended(...))` | 短事务型集群操作（schema 迁移、初始化） | 独占连接、持锁执行 `fn`、`defer` 解锁（`server/internal/cluster/leader.go:22-34`） |

- 锁名统一加前缀 `openxdr:`，用 `hashtextextended` 映射为 64 位锁键（`server/internal/cluster/leader.go:17`、`server/internal/cluster/leader.go:29`、`server/internal/cluster/leader.go:46`）。
- `unlockTimeout = 5s`：释放锁设超时，避免数据库网络半开时无限阻塞停机或切主（`server/internal/cluster/leader.go:11-20`）。
- `RunLeader` 只在任务退出、上下文取消或 ping 失败时取消 worker 并释放锁；节点宕机时连接断开，PostgreSQL 自动释放会话锁，其他节点随后接管。
- 连接池中的 `leaderLeases = 35` 是本文件 `cluster.RunLeader` 调用数（含按配置才启动的任务），每个拿到租约的节点每个任务长期占一条连接；`TestLeaderLeasesMatchMain` 核对常量与调用数一致（`server/main.go:489-491`、`server/pool_test.go:9-16`）。
- `WithLock` 用于：`schema` 建表与模块迁移（`server/main.go:512`）、`bootstrap` 管理员初始化（`server/main.go:286`）、`builtin-suppressions` 内置良性链同步（`server/main.go:193`）、`feishu-schema` 飞书表结构（`server/main.go:367`）。`openStore` 先 `cluster.OpenDB` 再取 `schema` 锁执行 `migrateSchema`（`server/main.go:493-517`）。

### 3.2 数据库连接池与只读实例防护

- 默认连接池上限 `DB_MAX_OPEN_CONNS = leaderLeases + QUEUE_SHARDS + 32`：35 条任务租约 + 每分片一个并发写入 + 32 条给 API 与各任务查询（`server/main.go:500-503`）。按默认 `QUEUE_SHARDS=32` 计算为 **99**；`server/main.go:501` 的行内注释同写「默认 99」，与 `leaderLeases=35` 一致。多节点部署时，各节点上限之和不得超过 PostgreSQL `max_connections`（`server/main.go:502`、`deploy/ha/README.md:220-221`）。
- `DB_MAX_IDLE_CONNS` 默认 40，超过 `DB_MAX_OPEN_CONNS` 时被截到上限；`DB_CONN_MAX_LIFETIME` 默认 30 分钟（`server/main.go:504-510`）。
- `cluster.OpenDB` 用 `pgx` 建池并设 `ValidateConnect = pgconn.ValidateConnectTargetSessionAttrsReadWrite`：新建连接查 `transaction_read_only`，只读备库当场拒绝，由调用方重试（`server/internal/cluster/open.go:11-24`）。这防止切主时代理尚未摘除旧主、旧主已降级为备库时仍连上只读实例；advisory lock 在备库上也能拿到，因此仅靠锁不能防双主（`server/internal/cluster/open.go:11-16`）。
- HA 中每个应用节点的 HAProxy 在 `127.0.0.1:15432` 只转发 Patroni primary，并在节点被摘除时用 `on-marked-down shutdown-sessions` 断开旧连接（`deploy/ha/haproxy.cfg:10-22`、`deploy/ha/README.md:11-12`）。

### 3.3 单活任务清单（35 个）

完整启动顺序与接线见 [服务端运行时](../01-overview/runtime.md)。以下任务均由 `cluster.RunLeader` 启动（行号均为 `server/main.go`）：

| 任务名 | 位置 | 任务名 | 位置 |
|---|---|---|---|
| `temporal-candidates` | `server/main.go:206` | `selfwatch` | `server/main.go:266` |
| `closure-review` | `server/main.go:350` | `questions-renewal` | `server/main.go:356` |
| `triage` | `server/main.go:357` | `feishu-approval` | `server/main.go:372` |
| `standing-rules` | `server/main.go:373` | `change-records` | `server/main.go:456` |
| `identity-directories` | `server/main.go:577` | `identity-maintenance` | `server/main.go:586` |
| `identity-graph` | `server/main.go:586` | `intel-feeds` | `server/main.go:601` |
| `correlate` | `server/main.go:617` | `ueba` | `server/main.go:630` |
| `beacon` | `server/main.go:645` | `janitor` | `server/main.go:653` |
| `event-partitions` | `server/main.go:666` | `fp-stats` | `server/main.go:669` |
| `suppression-retro-close` | `server/main.go:684` | `asset-retire-close` | `server/main.go:692` |
| `attempt-outcome` | `server/main.go:698` | `suppression-review` | `server/main.go:713` |
| `assetmap` | `server/main.go:950` | `ipinfo` | `server/main.go:963` |
| `auditchain` | `server/main.go:992` | `command-verification` | `server/main.go:1028` |
| `containment` | `server/main.go:1058` | `notify` | `server/main.go:1088` |
| `liveness` | `server/main.go:1105` | `automation` | `server/main.go:1142` |
| `authentik-events` | `server/main.go:1224` | `maintenance` | `server/main.go:1264` |
| `schedule` | `server/main.go:1436` | `vuln-sync` | `server/main.go:1541` |
| `telemetry-upload` | `server/main.go:436` | | |

另有匿名遥测上传单活任务 `telemetry-upload`（`cluster.RunLeader`，`leaderLeases` 相应由 34 增为 35）：仅当控制台开启遥测且昨日在 `telemetry_uploads` 无 `sent` 记录时，按 `TELEMETRY_INTERVAL_SECONDS`（默认 600 秒）周期检查并补传，详见 [匿名使用遥测](telemetry.md)。

## 4. 故障恢复与跨节点路由

### 4.1 故障场景与行为

| 故障 | 系统行为 | 边界 / 注意事项 |
|---|---|---|
| server 节点宕机或重启 | HAProxy `/readyz` 健康检查摘除节点；HTTP 轮询/粘性会话重投，gRPC `leastconn` 重连；JetStream 其余节点继续消费分片；租约连接断开后其他节点接管单活任务 | 入口恢复不是零中断；Keepalived 实测恢复窗口约 30 秒，客户端需重连（`deploy/ha/README.md:141-144`） |
| 事务提交前进程被杀 | 消息未 ACK，重投后重做；稳定 ID 使 `events` 最多一条，告警去重由 `alert_dedup_state` 吸收重复 | 投递 at-least-once；指标 `duplicate="true"` 记录幂等丢弃（`server/internal/telemetry/metrics.go:75-99`） |
| 告警已提交但 ACK 丢失 | 重投同事件时 `ON CONFLICT DO NOTHING` 返回 duplicate，不再触发检测派生 | 见 `server/internal/ingest/processor.go:256-267` |
| PostgreSQL 主库切换 | Patroni 晋升同步副本；HAProxy 断开旧主会话；`cluster.OpenDB` 拒绝新连到只读备库的连接；advisory lock 在新主上重新获取 | 旧主网络半开时，`unlockTimeout` 5 秒、ping 每 5 秒避免长期阻塞；生产曾出现连接打满与同步提交等待，记录见 `deploy/ha/README.md:213-221` |
| NATS 单节点宕机（3 副本） | 2/3 仍保有 quorum，可继续发布与消费；恢复后副本追平 | 连续 5 分钟 `openxdr_queue_replicas_unhealthy > 0` 告警（`deploy/cluster/openxdr-alerts.yml:22-27`） |
| NATS 选主瞬断 | 事件发布与指令投递对「肯定未收下」的错误做有界重试；其余按原错误处理 | 见下节「选主瞬断」 |
| 独立 witness 故障 | 两 PVE 节点仍可运行，但架构只容忍一个 PVE 故障，不容忍 PVE 与 witness 同时故障 | witness 承载 etcd DCS 与第三个 JetStream 副本（`deploy/ha/README.md:146-147`、`deploy/ha/README.md:152-154`） |
| 事件队列 Leader 落到异地 witness | 同步发布、逐条消费确认可能叠加 WAN 往返延迟 | 用 `server/cmd/queueleader` 人工预览/回迁，不自动重选循环（`deploy/ha/README.md:150-170`） |
| AI 会话属主节点下线 | 跨节点会话请求返回 `ErrNodeOffline`，调用方降级到数据库快照 | `server/internal/airuntime/session_router.go:17-18`、`server/internal/airuntime/session_router.go:185-187` |

### 选主瞬断

JetStream 流 leader 切换的一两秒内，server 用 `natsretry` 做有界重试，不把瞬断错误直接抛给 agent/sensor 断开上报连接，也不把指令立刻判成 `unknown`（`server/internal/natsretry/retry.go:1-2`）。

重试策略 `natsretry.Default`：首次等待 100ms，逐次翻倍到 1s 封顶；从首次尝试起算，下一次尝试会晚于 5 秒总预算就不再等；预算耗尽或 ctx 结束返回**最后一次操作错误**，不用 ctx 错误掩盖真实原因（`server/internal/natsretry/retry.go:10-36`）。只有调用方传入的 `undelivered` 判定为「对端肯定没收下」的错误才重试，其余立即返回（`server/internal/natsretry/retry.go:19-27`）。

| 路径 | 重试的错误 | 依据 | 源码 |
|---|---|---|---|
| 事件发布 | `ErrNoStreamResponse` / `ErrNoResponders` | 流 leader 只在当选后订阅主题，选主空档没有订阅者，NATS 直接回 no responders，消息没进任何副本 | `server/internal/eventbus/bus.go:391-408` |
| 事件发布 | 503 `raft: not leader`、10009 集群非 leader | 旧 leader 已卸任，raft 提案被拒，没有写入日志 | `server/internal/eventbus/bus.go:327-407` |
| 指令投递 | `ErrNoResponders` | 服务端查不到订阅才回此状态，没有交给任何节点（agent 重连换节点空档） | `server/internal/response/router.go:134-141` |
| 指令投递 | 持有订阅的节点回 `errConnGone`（agent 指令连接已失效） | 同一队列组只投一个成员，它没把指令放进通道（旧连接尚未退订） | `server/internal/response/router.go:104-141` |
| 跨节点 AI 会话 | `ErrNoResponders` | 目标节点没有订阅 `openxdr.ai.node.<nodeID>` | `server/internal/airuntime/session_router.go:178-187` |

其它错误照原样处理：

- 事件发布超时等「可能已写入」的错误不重试，直接返回给来源端；即便误判，`Nats-Msg-Id` 去重窗口与事件稳定 ID 主键也保证重发不产生重复事件（`server/internal/eventbus/bus.go:316`、`server/internal/eventbus/bus.go:397-398`）。
- 指令投递超时、连接中断等可能已下发的失败不重试；`Hub` 按 `deliveryConfirmedFailed` 判断：离线或远端明确拒收记 `failed`，其余记 `unknown` 并禁止自动重试（`server/internal/response/router.go:143-147`、`server/internal/response/hub.go:257-271`）。
- 重试超限后返回最后一次错误，判定口径与重试前相同（`server/internal/natsretry/retry.go:20`）。
- 事件发布瞬断的集成测试见 `server/internal/eventbus/bus_integration_test.go:41`；时序/退避测试见 `server/internal/natsretry/timing_test.go:12`。

### 4.2 跨节点响应指令路由

配置 `NATS_URL` 后，`response.NATSRouter` 挂到 `Hub.Router`（`server/main.go:1186-1191`）：

- agent 在某个 server 建立 gRPC 指令流时，`Attach` 注册队列订阅 `openxdr.commands.<agentID>`（队列组 `agent-<agentID>`）与在线探测订阅 `openxdr.presence.<agentID>`（队列组 `presence-<agentID>`），并广播 `openxdr.evict.<agentID>` 让同 agent 在其他节点的残留订阅退订、关闭旧通道（`server/internal/response/router.go:48-97`）。
- 投递 `Deliver` 用 NATS request/reply 发到 `openxdr.commands.<agentID>`；单次请求超时 10 秒（`natsRequestTimeout`），注册后 flush 超时 5 秒（`natsFlushTimeout`）（`server/internal/response/router.go:39-44`、`server/internal/response/router.go:106-132`）。
- 远端订阅者收到后调用本地 `deliver`：成功回 `ok`；失败回错误文本；无法解码回 `invalid`（`server/internal/response/router.go:52-63`）。
- 单机直连（`Hub.Router == nil`）且本地未找到 agent 通道时，指令记 `failed`「agent 未连接指令通道」（`server/internal/response/hub.go:254-256`）。
- 跨节点投递成功后 `Hub.mark` 只把 `pending` 改为 `sent`，防止快速回执先到后又被改回 `sent`（`server/internal/response/hub.go:405-416`）；写入通道失败记 `unknown` 交人核实，不重放（`server/internal/response/hub.go:451-455`）。`ErrDeliveryUnknown` 语义：已尝试投递，调用方不能当未执行而重试（`server/internal/response/hub.go:33-34`）。

### 4.3 跨节点 AI 会话路由

- `airuntime.SessionNodeRouter` 在配置 `NATS_URL` 时连接 NATS，本节点订阅 `openxdr.ai.node.<nodeID>`；`natsURL` 为空时退化为纯本地执行（`server/internal/airuntime/session_router.go:59-79`、`server/internal/airuntime/session_router.go:81-134`）。
- 请求操作类型包括 `probe`、`inspect`、`artifact`、`followup`、`fork_seed`；属主节点在独立 goroutine 中处理，处理上限 3 分钟（`remoteHandleTimeout`）（`server/internal/airuntime/session_router.go:20-32`、`server/internal/airuntime/session_router.go:44-45`、`server/internal/airuntime/session_router.go:108-127`）。
- 调用方若没有显式 deadline，兜底设为 `remoteHandleTimeout + 15s`，避免属主节点收下请求后宕机导致永久等待（`server/internal/airuntime/session_router.go:171-176`）。
- 目标节点为空或即本节点时零网络开销本地调用；无 `NATS_URL` 而目标是远端时返回 `ErrNodeOffline`（`server/internal/airuntime/session_router.go:142-165`）。
- 与 HAProxy 的配合：AI 会话归属创建它的节点，HAProxy HTTP 后端用 `cookie OPENXDR_NODE insert indirect nocache httponly` 固定同一浏览器到同一节点，避免写请求落到另一台产生 409；节点下线时 cookie 失效自动改投另一台（`deploy/ha/haproxy.cfg:24-41`）。

### 4.4 事件队列 Leader 回迁

独立 witness 也是 JetStream 数据副本，可能当选事件流或 ingest 消费者 Leader；异地 WAN 延迟会拖慢同步发布与逐条确认（`deploy/ha/README.md:150-154`）。`server/cmd/queueleader` 用于把指定来源持有的 Leader 迁回已同步在线节点：

- 默认 `-url nats://127.0.0.1:4222`、`-from openxdr-witness`、`-to` 必填、默认只预览，`-apply` 才执行（`server/cmd/queueleader/main.go:23-28`）。
- 只操作事件流 `OPENXDR_EVENTS` 及其 ingest 消费者（各分片与 `ingest-connector`）：先校验目标副本已同步且在线，再对 stream 与各 consumer 发 `$JS.API.STREAM.LEADER.STEPDOWN.*` / `$JS.API.CONSUMER.LEADER.STEPDOWN.*`，逐个确认新 Leader；请求超时不自动重发（`server/cmd/queueleader/main.go:16`、`server/cmd/queueleader/main.go:48-64`、`server/cmd/queueleader/main.go:141`、`deploy/ha/README.md:167-170`）。
- 不改变副本数量、消息、消费者游标或保留策略，也不禁止故障后的重新选举（`deploy/ha/README.md:167-170`）。
- 验收同时看真实 Leader、Agent 本地缓存、服务端 pending、消费速率、最新入库事件时间与采集丢弃计数；迁移后集中补传可能暂时抬高 pending，不能只据此判定回退（`deploy/ha/README.md:172-173`）。

### 4.5 优雅停机

- 收到 SIGINT/SIGTERM 后 `serveUntilDone` 用 15 秒上下文依次排空 HTTP、等待 AI 会话收尾、等定时任务收尾（超时告警）、`GracefulStop` gRPC（超时则 `Stop`）（`server/main.go:1634-1662`）。
- `eventbus.JetStream.Close` 停止采样，`Drain` 各分片订阅与 NATS 连接，最多等 10 秒让在途回调与 ACK 排空，避免数据库先于消费者关闭（`server/internal/eventbus/bus.go:424-438`）。
- `main` 中 `defer events.Close()`、`router.Close()` 在 `client.Close()` 之后注册（后进先出），因此事件队列先于数据库关闭（`server/main.go:150`、`server/main.go:278-282`）。
- 集群 Compose 与 HA Compose 都给 server 设 `stop_grace_period: 30s`，让进行中的定时任务把运行记成 interrupted 交给接手节点重跑（`./docker-compose.cluster.yml:1-2`、`./docker-compose.ha-node.yml:46-47`）。

## 5. 高可用拓扑

跨宿主机高可用模板见 [跨宿主机高可用](../../deploy/ha/README.md)，面向两个 PVE 故障域 + 独立 witness，入口 VIP；任一 PVE 整机失联后，剩余 PostgreSQL 副本可晋升，JetStream 仍保有 2/3 quorum，VIP 漂移到存活节点（`deploy/ha/README.md:3-6`）。

| 组件 | 模板 / 入口 | 关键行为 |
|---|---|---|
| PostgreSQL + Patroni | `deploy/ha/patroni.yml`、`deploy/ha/haproxy.cfg:10-22` | 两个 PostgreSQL 16 数据节点，同步复制（`synchronous_mode: true`、`synchronous_node_count: 1`、`synchronous_mode_strict: false`，`deploy/ha/patroni.yml:32-34`）；DCS 为 witness 上的 etcd3（mTLS，`deploy/ha/patroni.yml:17-23`）；本机 HAProxy 在 `127.0.0.1:15432` 按 `HEAD /primary` 只转发主库并 `shutdown-sessions`（`deploy/ha/haproxy.cfg:10-22`）；server `DATABASE_URL` 指向 `127.0.0.1:15432`（`./docker-compose.ha-node.yml:63`） |
| NATS JetStream | `deploy/ha/nats.conf`、`deploy/ha/witness-nats.conf` | 三节点集群：两个应用节点 + witness，mTLS route、route 口令与 TLS 校验、`advertise` 显式地址（`deploy/ha/nats.conf:1-33`、`deploy/ha/witness-nats.conf:1-35`）；应用只连本机 `127.0.0.1:4222`（`./docker-compose.ha-node.yml:64`）；`store_dir` 持久化、`max_file_store: 20GB`、`sync_interval: 1s` |
| Witness | `deploy/ha/witness-compose.yml`、`deploy/ha/systemd/` | 同时运行 etcd（DCS）与第三个 JetStream 节点，只接收 `2379/tcp` 与 `6222/tcp`（`deploy/ha/witness-compose.yml:1-30`、`deploy/ha/README.md:4-6`）；可用 Compose 或受限 systemd 单元部署（`deploy/ha/README.md:46-52`） |
| Keepalived | `deploy/ha/keepalived.conf`、`deploy/ha/render.py` | VRRP 持有入口 VIP；健康脚本探测本机 `http://127.0.0.1:8080/readyz`（interval 2s、timeout 3s、fall 2、rise 2、weight -40）；单播 VRRP、`node1` 默认 MASTER/150、`node2` BACKUP/140（`deploy/ha/keepalived.conf:6-35`、`deploy/ha/render.py:65-66`） |
| HAProxy | `deploy/ha/haproxy.cfg` | HTTP `:8080` 轮询 + 会话粘性 cookie，检查 `/readyz`；gRPC `:8081` `leastconn`；外部拒绝 `/metrics`（`deploy/ha/haproxy.cfg:24-53`）；server 在节点内监听 `18080`/`18081`（`./docker-compose.ha-node.yml:65-66`） |
| 监控 | `deploy/ha/prometheus.yml`、`deploy/ha/openxdr-ha-alerts.yml` | 两个 Prometheus 各自抓取两端 OpenXDR（`18080`）、Patroni（`8008/metrics`）与本机 NATS exporter（`7777`）（`deploy/ha/prometheus.yml:8-18`）；额外 HA 告警见下文 |
| DYGK 引擎 | `deploy/ha/dygk.md` | 独立 DYGK 引擎为单实例，不自动变成 HA；滚动发布脚本检测到 `docker-compose.dygk.yml` 时自动合并（`deploy/ha/README.md:111-113`） |

### 5.1 初始化、升级与安全边界

- 初始化：`generate-certs.sh` 生成 HA PKI → 环境变量导出密钥 → `render.py --node node1 --witness <addr>` 渲染 `patroni.yml`、`nats.conf`、`keepalived.conf` 等 → `prepare-runtime.sh` → 安装 `guard.sh` 与 `openxdr-guard@node` → Compose 启动（`deploy/ha/README.md:17-33`）。
- 密钥校验：`OPENXDR_PASSWORD`、`NATS_ROUTE_PASSWORD` 只允许 URL-safe 字符 `A-Z a-z 0-9 . _ ~ -`；`VRRP_PASSWORD` 只允许 1–8 位字母或数字；密码不得包含模板分隔符 `__`（`deploy/ha/render.py:47-54`、`deploy/ha/README.md:40-42`）。
- 安全边界（2026-11-03 内网横向教训，`deploy/ha/README.md:59-76`）：Patroni REST 写接口启用 Basic 认证（只读接口免口令）；`pg_hba` 写在本地 `postgresql.pg_hba` 防止经 DCS 改写；数据库口令改走只读文件而非环境变量；patroni 容器只挂 HA CA 与 etcd 客户端证书；`guard.sh` 在宿主机限制 5432/8008/6222 来源（node）与 2379/6222 来源（witness）（`deploy/ha/patroni.yml:10-15`、`deploy/ha/patroni.yml:65-82`、`deploy/ha/guard.sh:21-30`、`deploy/ha/README.md:64-70`）。
- 边界限制：Patroni 与 PostgreSQL 同镜像同 `postgres` 用户运行，拿到超级用户并可执行 `COPY ... FROM PROGRAM` 的人可读 `patroni.yml` 与 etcd 私钥，真正防线是 pg_hba + 防火墙 + REST 认证（`deploy/ha/README.md:72-76`）。
- 升级：`deploy/ha/release.sh` 本地构建 server/web 镜像并推送规则、任务与时序规则；先升不持有 VIP 的节点（通过 `ip -4 -o addr` 检测 VIP，双持或双无都中止），`readyz` 通过再升另一台，失败即停（`deploy/ha/release.sh:38-58`、`deploy/ha/release.sh:75-77`、`deploy/ha/release.sh:115-121`、`deploy/ha/README.md:99-109`）。时序规则按内容哈希发布不可变版本目录并原子切换 `current` 链接，保留最近 5 个版本（`deploy/ha/README.md:115-118`）。
- 备份恢复：`deploy/ha/backup.py` 从主库做一致性逻辑快照（角色、运行时配置、数据库），`verify-backup.py` 在无网络独立容器恢复验收；不含 NATS 队列与节点独有配置，不是完整集群恢复验收（`deploy/ha/backup-recovery.md:1-30`）。容量处理顺序见 `deploy/ha/backup-recovery.md:32-37`。
- 验收：一主一同步副本、stream `replicas=3` 且三 peer current、`/readyz` 与 agent 上报成功、逐台停节点验证 VIP 漂移/晋升/事件持续增长、恢复后副本追平与 Prometheus targets 全绿（`deploy/ha/README.md:133-147`）。
- 数据库调优记录：2026-10-30 `shared_buffers` 调为 `1GB`（`deploy/ha/README.md:200-211`）；2026-11-11 连接打满后改 `max_connections=300`、`synchronous_commit=remote_write`（`deploy/ha/README.md:213-221`）。这些是生产实测记录，不是所有安装的默认值。

## 健康与指标

### 6.1 健康检查端点

`publicMux` 在登录中间件之外暴露 `/metrics`、`/healthz`、`/readyz` 与免登录接入端点（`server/main.go:1578-1631`）：

| 端点 | 语义 | 源码 |
|---|---|---|
| `GET /healthz` | 进程存活，固定返回 `ok` | `server/main.go:1621` |
| `GET /readyz` | `db.PingContext` 成功且 `events.Ready()` 为真返回 200 `ready`；否则 503 `not ready` | `server/main.go:1622-1628` |
| `GET /metrics` | 自定义 Prometheus registry 的文本指标 | `server/main.go:1616`、`server/internal/telemetry/metrics.go:112-113` |

- `events.Ready()`：单机直连恒为 true；JetStream 要求 NATS 已连接、订阅数等于分片数且每个订阅有效（`server/internal/eventbus/bus.go:410-422`）。
- `/metrics` 在 `publicMux` 中不要求登录；集群与 HA 的 HAProxy 都用 `http-request deny if { path_beg /metrics }` 拒绝外部经代理访问，Prometheus 直接抓各 server（`deploy/cluster/haproxy.cfg:14`、`deploy/ha/haproxy.cfg:28`、`deploy/cluster/prometheus.yml:8-13`、`deploy/ha/prometheus.yml:9-11`）。因此直接暴露 server 端口时需自行用网络策略保护 `/metrics`。
- `/readyz` 被 HAProxy 用作 HTTP 后端健康检查，也被 Keepalived 用作 VIP 漂移依据（`deploy/cluster/haproxy.cfg:19-20`、`deploy/ha/haproxy.cfg:33-34`、`deploy/ha/keepalived.conf:6-13`）。

### 6.2 Prometheus 指标全表

自定义 registry 还注册 Go 运行时与进程采集器（`server/main.go:273-276`），以及下列业务指标：

| 指标 | 类型 | 标签 | 含义 / 口径 | 源码 |
|---|---|---|---|---|
| `openxdr_temporal_skipped_total` | CounterVec | `reason` | 时序检测未覆盖的事件数 | `server/internal/telemetry/metrics.go:39`、`server/internal/telemetry/metrics.go:56` |
| `openxdr_events_published_total` | CounterVec | `source` | 成功发布到处理管线的事件数 | `server/internal/telemetry/metrics.go:40`、`server/internal/telemetry/metrics.go:62` |
| `openxdr_events_processed_total` | CounterVec | `source`、`duplicate` | 处理完成事件数；`duplicate=true` 为幂等丢弃 | `server/internal/telemetry/metrics.go:41`、`server/internal/telemetry/metrics.go:75-99` |
| `openxdr_pipeline_failures_total` | CounterVec | `stage` | 管线失败数；stage 含 `publish`、`process`、`decode`、`poison` 等。`connector_intel_truncated` 按提交后省略的情报命中条数计 | `server/internal/telemetry/metrics.go:42`、`server/internal/telemetry/metrics.go:63-64`、`server/internal/eventbus/bus.go:226`、`server/internal/eventbus/bus.go:289` |
| `openxdr_alerts_created_total` | CounterVec | `source` | 新建告警数 | `server/internal/telemetry/metrics.go:43`、`server/internal/telemetry/metrics.go:81` |
| `openxdr_event_processing_seconds` | HistogramVec | `source` | 单事件处理耗时（不含等待同批其他事件与提交），默认桶 | `server/internal/telemetry/metrics.go:44`、`server/internal/telemetry/metrics.go:82`、`server/internal/ingest/processor.go:175-179` |
| `openxdr_event_batch_seconds` | Histogram | 无 | 整批入库事务耗时（含取锁与提交），默认桶 | `server/internal/telemetry/metrics.go:45`、`server/internal/telemetry/metrics.go:100-102` |
| `openxdr_event_batch_size` | Histogram | 无 | 每批入库事件数；桶 `1,2,4,8,16,32,64,128` | `server/internal/telemetry/metrics.go:46`、`server/internal/telemetry/metrics.go:101` |
| `openxdr_queue_pending_messages` | GaugeVec | `shard` | JetStream 各通道待处理消息数 = `NumPending + NumAckPending`；`shard` 为两位十六进制分片号，另有 `connector` | `server/internal/telemetry/metrics.go:47`、`server/internal/eventbus/bus.go:472-487` |
| `openxdr_queue_sample_timestamp_seconds` | GaugeVec | `shard` | 分片最近一次成功采样 Unix 时间；0 表示尚未成功 | `server/internal/telemetry/metrics.go:48`、`server/internal/eventbus/bus.go:175`、`server/internal/eventbus/bus.go:487` |
| `openxdr_queue_replicas_unhealthy` | Gauge | 无 | 事件流不在同步状态的副本数；流信息取不到时等于配置的副本总数 | `server/internal/telemetry/metrics.go:49`、`server/internal/eventbus/bus.go:490-505` |
| `openxdr_archive_dedup_failopen_total` | CounterVec | `stage`（`boundary`、`lookup`） | 冷归档重传判重拿不准而按未归档继续入库的事件数 | `server/internal/telemetry/metrics.go:50`、`server/internal/telemetry/metrics.go:58-60` |
| `openxdr_collector_capability_problem_hosts` | GaugeVec | `capability`、`state`、`silent` | 采集能力降级/不可用的在线主机数；抓取时现查数据库，5 分钟快照、`degraded`/`unavailable`；`silent=true` 表示通道开着却持续无事件 | `server/internal/telemetry/collector_health.go:14-21`、`server/internal/telemetry/collector_health.go:30-37` |
| `openxdr_integration_deliveries` | GaugeVec | `status` | 保留期内集成投递记录数（数据库全局快照） | `server/internal/telemetry/integration.go:19`、`server/internal/telemetry/integration.go:39` |
| `openxdr_integration_attempts_retained` | GaugeVec | `result` | 保留期内投递尝试数，非永久累计值 | `server/internal/telemetry/integration.go:20`、`server/internal/telemetry/integration.go:40` |
| `openxdr_integration_oldest_pending_seconds` | Gauge | 无 | 最老 `pending`/`sending` 记录的等待秒数 | `server/internal/telemetry/integration.go:21`、`server/internal/telemetry/integration.go:62` |
| `openxdr_integration_metrics_up` | Gauge | 无 | 集成队列指标查询是否成功（1/0） | `server/internal/telemetry/integration.go:22`、`server/internal/telemetry/integration.go:67-71` |
| `openxdr_integration_rate_limited_total` | CounterVec | `kind`（`all`、`write`、`events`、`backpressure`） | 集成 API 被限流或背压拒绝的请求数；进程内累计，重启清零 | `server/internal/integration/service.go:30-31`、`server/internal/integration/service.go:254-267` |
| `openxdr_notify_configured` | Gauge | 无 | 通知推送目标是否已配置（1/0） | `server/internal/notify/health.go:199`、`server/internal/notify/health.go:222-229` |
| `openxdr_notify_pending_incidents` | Gauge | 无 | 需人工处理、创建超过 15 分钟仍未推送的事件数 | `server/internal/notify/health.go:200`、`server/internal/notify/health.go:230` |
| `openxdr_notify_consecutive_failures` | Gauge | 无 | 即时与日报两档中较大的连续发送失败次数 | `server/internal/notify/health.go:201`、`server/internal/notify/health.go:231` |
| `openxdr_notify_last_success_timestamp_seconds` | Gauge | 无 | 最近一次推送成功 Unix 时间，0 表示从未成功 | `server/internal/notify/health.go:202`、`server/internal/notify/health.go:226-232` |
| `openxdr_audit_sealed_seq` | GaugeFunc | 无 | 审计链已封存最大编号；查询出错为 -1，用于发现尾部审计被删 | `server/main.go:993-1000`、`deploy/ha/openxdr-ha-alerts.yml:22-30` |

口径与采样细节：

- 队列采样协程每 10 秒执行一轮，整轮共用 5 秒上下文（`server/internal/eventbus/bus.go:440-488`）。每轮先查 stream 副本健康，再轮转查询各分片 consumer；流查询失败按全部副本不健康计；某分片查询失败或本轮超时则保留上次待办值，不视为实时零积压；下一轮从上次位置继续，避免后面的分片长期得不到更新（`server/internal/eventbus/bus.go:455-488`、`deploy/ha/README.md:174-177`）。
- `openxdr_queue_sample_timestamp_seconds` 用于判断指标年龄：`time() - timestamp`；0 表示从未采样成功（`deploy/ha/README.md:176-177`）。
- `openxdr_collector_capability_problem_hosts`、`openxdr_notify_*`、集成队列指标都在抓取时现查数据库，各节点报同一份快照；聚合时通常用 `max` 而非 `sum`，单个节点查询失败不让整个 `/metrics` 失败（`server/internal/telemetry/collector_health.go:23-24`、`server/internal/telemetry/collector_health.go:44-48`、`server/internal/notify/health.go:189-190`、`server/internal/notify/health.go:216-220`、`server/internal/telemetry/integration.go:31-71`）。
- HTTP `/jsz` 的本地副本视图可能不同于 Leader 状态，排障需结合 JetStream API 与实际 Leader 的监控输出，不能仅凭从节点本地视图判断整个集群失去同步（`deploy/ha/README.md:179-180`）。
- 连接器通道超过 1000 条消息或最近 60 秒没有成功采样时，对连接器回 `429 backpressure`。启动后尚无采样时，首次请求先单独采样一次，最多等 1 秒（`server/internal/eventbus/bus.go:60-76`）。积压门槛为 1000 条（`server/internal/integration/events.go:29-30`），通常到不了 `OpenXDRQueueBacklog` 的 10000；看它是否堵住要直接看 `shard="connector"` 的待处理数和 `openxdr_integration_rate_limited_total{kind="backpressure"}`。
- 启用 `QUEUE_BATCH_SIZE` 后（连接器通道始终如此），队列指标计数的是**消息**，一条消息可能包含多个事件，不能直接把消息消费速率当事件吞吐（`deploy/ha/README.md:192`）。

### 6.3 Prometheus 告警规则与 Grafana

集群告警（`deploy/cluster/openxdr-alerts.yml:4-45`）：

| 告警 | 条件 | for | 级别 |
|---|---|---|---|
| `OpenXDRNodeDown` | `up{job="openxdr"} == 0` | 1m | critical |
| `OpenXDRQueueBacklog` | `max by (shard) (openxdr_queue_pending_messages) > 10000` | 5m | warning |
| `OpenXDRConnectorBacklog` | `sum(increase(openxdr_integration_rate_limited_total{kind="backpressure"}[10m])) > 0` | 15m | warning |
| `OpenXDRQueueReplicaUnhealthy` | `max(openxdr_queue_replicas_unhealthy) > 0` | 5m | critical |
| `OpenXDRPipelineFailures` | `sum(rate(openxdr_pipeline_failures_total{stage!="connector_intel_truncated"}[5m])) > 0` | 2m | warning |
| `OpenXDRProcessingLatency` | 处理耗时 P95 超过 1 秒 | 5m | warning |
| `OpenXDRCollectorSilent` | `max by (capability) (openxdr_collector_capability_problem_hosts{silent="true"}) > 0` | 5m | warning |

HA 追加告警（`deploy/ha/openxdr-ha-alerts.yml:4-30`）：`OpenXDRHostLost`（`up{job="openxdr"} == 0`，1m）、`PatroniMemberLost`（`up{job="patroni"} == 0`，1m）、`PostgreSQLNoPrimary`（`sum(patroni_primary) < 1`，30s）、`OpenXDRAuditChainShrunk`（当前最大封存编号小于过去 1 天最大值，2m）。

- 规则只负责判定；集群与 HA Compose 都没有配置 Alertmanager，需要接到外部监控/Alertmanager 才有人收到通知（`./docker-compose.cluster.yml:144-165`、`deploy/cluster/openxdr-alerts.yml:1-2`）。
- 指标抓取：集群模板 `deploy/cluster/prometheus.yml:1-13` 每 15 秒抓取三个 server 与 `nats-exporter:7777`；HA 模板 `deploy/ha/prometheus.yml:1-18` 抓取两端 OpenXDR、Patroni 与本机 nats-exporter，并加载两份告警规则。
- Grafana 预置面板「OpenXDR 集群处理链」（`deploy/cluster/grafana/dashboards/openxdr.json:16`），含事件发布速率、处理速率、队列分片积压、处理耗时 P95、失败速率、新告警速率六个面板（`deploy/cluster/grafana/dashboards/openxdr.json:5-10`）。
- NATS 自身的 JetStream、存储、连接与路由状态由 `natsio/prometheus-nats-exporter:0.17.3` 提供，参数 `-varz -jsz=all`（`./docker-compose.cluster.yml:138-142`、`./docker-compose.ha-node.yml:197-202`）。

### 6.4 日志

- 日志使用 Go `log/slog` 输出到 stdout；`LOG_LEVEL` 支持 `debug`、`info`、`warn`、`error`，默认 `info`；未识别的值落回 `info`（`server/main.go:1664-1673`）。
- `LOG_FORMAT=json` 时使用 JSON handler，否则使用 text handler；比较是精确匹配 `json`（`server/main.go:1674-1679`）。集群 Compose 与 HA Compose 均设 `LOG_FORMAT: json`（`./docker-compose.cluster.yml:24`、`./docker-compose.ha-node.yml:73`）。
- HA 节点把 server/web 日志驱动设为 `journald`，容器重建后旧日志仍可查询（`deploy/ha/docker-compose.logs.yml:1-9`）。集中归档见 [业务日志跨发布留存](../../deploy/ha/logs/README.md)：通过受限 SSH 拉取两节点 journal，SQLite 按 `(host, cursor)` 去重，默认保留 7 天且限制约 2 GiB 活跃页，先到先退役；归档前 journal 已丢或游标失效时服务报错，不声称日志完整（`deploy/ha/logs/README.md:1-11`）。

## 7. 部署模板要点

### 7.1 `deploy/nats.conf` 与三节点 Compose

- `deploy/nats.conf`：`max_payload: 4MB`、`jetstream.store_dir: /data`、`max_file_store: 20GB`、`sync_interval: 1s`（`deploy/nats.conf:1-12`）。`max_file_store` 与默认 `QUEUE_MAX_BYTES_GB=20` 对齐：不设时 NATS 每次重启按所在分区空闲空间的 75% 重算上限，同盘 PostgreSQL 增长把空闲压到约 26.7 GiB 以下后会以 `insufficient storage resources available (10047)` 拒绝恢复事件流（`deploy/nats.conf:5-7`）；调大 `QUEUE_MAX_BYTES_GB` 超过 20 或用外部 NATS 时须同步提高 `max_file_store`，存储不足的启动报错会给出请求容量与账户上限（`server/internal/eventbus/bus.go:341-368`）。默认落盘间隔为 2 分钟；Agent 收到 ACK 即删本地缓存，若副本所在机器同时断电，已确认事件可能丢失这段窗口。`1s` 把窗口缩到约 1 秒；`always` 每条确认前落盘，生产实测把单流吞吐压到约三分之一、16 并发封顶约 1500 条/秒，并与同盘 PostgreSQL 争抢 fsync（`deploy/nats.conf:2-4`）。外部 NATS 必须自行设置 `sync_interval` 与 `max_payload`（`deploy/nats.conf:1-12`、`deploy/ha/nats.conf:1-10`）。
- 三节点示例 `docker-compose.cluster.yml`：3×NATS JetStream（`nats1`/`nats2`/`nats3`，`deploy/nats.conf` 挂载，`QUEUE_REPLICAS: 3`）、3×server、1×PostgreSQL、HAProxy、web、Prometheus、Grafana、nats-exporter（`./docker-compose.cluster.yml:18-22`、`./docker-compose.cluster.yml:89-100`、`./docker-compose.cluster.yml:115-165`）。入口：Web `:5173`、REST `:8080`、gRPC `:8081`、Prometheus `:9090`、Grafana `:3000`。
- 示例 PostgreSQL 为单节点，仅用于本机验收；生产必须把 `DATABASE_URL` 指向 Patroni、CloudNativePG 或云厂商高可用 PostgreSQL（`./docker-compose.cluster.yml:75-87`）。
- `deploy/cluster/haproxy.cfg`：HTTP `:8080` 轮询三节点并检查 `/readyz`，拒绝 `/metrics`；gRPC `:8081` TCP 模式 `leastconn`（`deploy/cluster/haproxy.cfg:10-37`）。
- syslog 示例只在 `server1:5514` 暴露 UDP/TCP；HAProxy 只承载 HTTP/gRPC，生产应另配四层负载均衡的健康检查或独立 syslog gateway（`./docker-compose.cluster.yml:102-109`、`deploy/ha/haproxy.cfg:1-53`）。

### 7.2 `deploy/cluster`、`deploy/ha` 与 `deploy/operations`

| 文件 | 职责 |
|---|---|
| `deploy/cluster/prometheus.yml` | 集群模板抓取配置：每 15 秒抓三个 server 与 nats-exporter，加载 `openxdr-alerts.yml` |
| `deploy/cluster/openxdr-alerts.yml` | 集群告警规则：节点离线、队列积压、副本不同步、处理失败、P95 延迟、采集静默 |
| `deploy/cluster/haproxy.cfg` | 集群模板 HTTP/gRPC 负载均衡，HTTP 健康检查 `/readyz` |
| `deploy/cluster/grafana/` | 预置数据源、dashboard 提供与「OpenXDR 集群处理链」面板 |
| `deploy/ha/nats.conf`、`witness-nats.conf` | 三节点 NATS mTLS route 模板（应用节点 / witness），含 `advertise` 与 `sync_interval: 1s` |
| `deploy/ha/patroni.yml` | Patroni + PostgreSQL 模板：REST 认证、etcd3 DCS、同步复制、本地 `pg_hba` |
| `deploy/ha/haproxy.cfg` | 应用节点本机 HAProxy：`127.0.0.1:15432` 只转发主库；HTTP 粘性 cookie；gRPC `leastconn` |
| `deploy/ha/keepalived.conf` | VIP 持有与 `/readyz` 健康脚本（模板变量由 `render.py` 渲染） |
| `deploy/ha/prometheus.yml`、`openxdr-ha-alerts.yml` | HA 抓取两端 OpenXDR/Patroni/NATS exporter；节点、Patroni、无主库、审计链倒退告警 |
| `deploy/ha/render.py`、`generate-certs.sh`、`prepare-runtime.sh` | HA PKI 生成、模板渲染与运行时目录准备 |
| `deploy/ha/guard.sh`、`systemd/openxdr-guard@.service` | 宿主机 iptables/ip6tables 来源限制：node 5432/8008/6222，witness 2379/6222 |
| `deploy/ha/release.sh` | 两节点滚动发布：先升无 VIP 节点、校验 `/readyz`、失败即停，支持 `pre-<标签>` 回滚 |
| `deploy/ha/witness-compose.yml`、`systemd/openxdr-*-witness.service` | witness 上 etcd + NATS 的 Compose 或受限 systemd 部署 |
| `deploy/ha/backup.py`、`verify-backup.py`、`backup-recovery.md` | 节点外逻辑备份与独立容器恢复验收 |
| `deploy/ha/logs/` | journald 持久日志与受限 SSH 集中归档 |
| `deploy/operations/registry-access.nft`、`registry-access.service` | 把容器 Registry 的 `tcp/5000` 入口限制到已核实消费者（本机 + 示例地址），其余 drop；`nft` 规则在 `docker.service` 之前加载，服务停止时删除表（`deploy/operations/registry-access.nft:1-9`、`deploy/operations/registry-access.service:1-12`） |

## 8. 已知限制

1. **at-least-once，不是 exactly-once**：重投与来源重试可能多次到达；靠稳定 ID 主键、`ON CONFLICT DO NOTHING` 与 `alert_dedup_state` 事务锁保证结果幂等（`server/internal/ingest/processor.go:255-267`、`server/internal/ingest/processor.go:449-487`）。
2. **分片并行度等于 `QUEUE_SHARDS`**：每分片 `MaxAckPending=1`，同分片严格串行；默认 32 个分片。通用连接器另占一条串行通道，不计入分片数。提高 `MaxAckPending` 会破坏同资产顺序（`deploy/ha/README.md:154`、`server/internal/eventbus/bus.go:193-197`）。
3. **非数据类的持久错误会卡分片**：`dropPoison` 只丢弃已确认的数据错误（`ingest.ErrInvalid` 或 SQLSTATE 22 类）；其它永久性错误会无限 NAK 重投并阻塞该分片，需要修复代码或人工处理（`server/internal/eventbus/bus.go:238-274`）。
4. **解码失败的坏消息直接 Term 丢弃**：不重投，只留日志与 `stage="decode"` 指标（`server/internal/eventbus/bus.go:224-229`）。
5. **容量与保留不可在线缩减**：`QUEUE_MAX_AGE_HOURS` 必须为 0；缩小 `QUEUE_MAX_BYTES_GB`、改分片数都会被拒绝启动或拒绝更新；需停写、核对并排空积压后人工维护（`server/internal/eventbus/bus.go:128-130`、`server/internal/eventbus/bus.go:163-168`）。
6. **满队列依赖来源端缓存**：`DiscardNew` 满时拒收新事件，不淘汰已确认消息；Agent 本地缓存与补传覆盖不到的操作员手删、磁盘损坏或旧采集端无缓存情形不在保证内（`server/internal/eventbus/bus.go:155`）。
7. **批消息回退需排空**：旧服务端不认识批消息会把数组当非法信封 Term；回退前必须所有发布节点恢复 `QUEUE_BATCH_SIZE=1` 且各分片 `num_pending=0`、`num_ack_pending=0`（`deploy/ha/README.md:194-198`）。
8. **指标有采样延迟与陈旧值**：队列指标每 10 秒一轮、整轮 5 秒超时；查询失败保留上次值；`openxdr_queue_sample_timestamp_seconds` 用于识别陈旧（`server/internal/eventbus/bus.go:440-488`、`deploy/ha/README.md:174-177`）。
9. **告警规则不自带通知**：Compose 无 Alertmanager；HA 的 Keepalived 恢复窗口约 30 秒，不是零中断（`./docker-compose.cluster.yml:144-165`、`deploy/ha/README.md:141-144`）。
10. **HA 容错边界**：两 PVE + 独立 witness 的架构容忍一个 PVE 故障，不容忍 PVE 与 witness 同时故障；witness 异地时可能拖慢 JetStream Leader，需要人工回迁（`deploy/ha/README.md:146-154`）。
11. **连接池默认值**：代码 `leaderLeases = 35`、默认 `DB_MAX_OPEN_CONNS = 35 + QUEUE_SHARDS + 32`（默认 99），`server/main.go:501` 注释同写 99；多节点上限之和必须不超过数据库 `max_connections`（`server/main.go:491-503`、`deploy/ha/README.md:213-221`）。
12. **跨节点路由依赖同一 NATS**：指令、会话、技能同步与事件队列共用 `NATS_URL`；NATS 启动不可用时事件队列与指令路由初始化失败即退出，会话路由器则告警降级本地（`server/main.go:1182-1190`、`server/main.go:302-310`、`server/main.go:167-176`）。
13. **AI 会话有属主**：会话归属创建它的节点，跨节点调用失败降级数据库快照；HAProxy 用粘性 cookie 固定浏览器，节点下线后需要重连或降级（`deploy/ha/haproxy.cfg:36-38`、`server/internal/airuntime/session_router.go:17-18`）。
14. **`/metrics` 自身无认证**：依赖 HAProxy 拒绝外部访问或网络隔离；直接暴露 server 端口时 `/metrics` 可被任意读取（`server/main.go:1616`、`deploy/ha/haproxy.cfg:28`）。

## 源码地图

| 路径 | 职责 |
|---|---|
| `server/main.go` | 启动装配：事件总线选择、NATS 路由接线、35 个 `cluster.RunLeader` 任务、连接池、`publicMux` 健康/指标端点、日志格式与优雅停机 |
| `server/internal/eventbus/bus.go` | `Direct` 与 `JetStream` 传输、stream/consumer 配置、分片哈希、发布重试、poison 处理、队列采样与副本健康 |
| `server/internal/eventbus/batch.go` | 同资产批消息编码/解码、上限与事务批处理入口 |
| `server/internal/natsretry/retry.go` | 有界退避重试策略 `Policy` 与默认参数，只重试可证明未收下的错误 |
| `server/internal/cluster/leader.go` | PostgreSQL advisory lock 单活租约 `RunLeader` 与短事务互斥 `WithLock` |
| `server/internal/cluster/open.go` | 只连可写主库的连接池 `OpenDB`（拒绝只读实例） |
| `server/internal/ingest/envelope.go` | 队列事件信封契约、校验与确定性 `StableID` |
| `server/internal/ingest/processor.go` | `ProcessBatch` 事务、事件 `ON CONFLICT` 幂等、告警指纹/去重状态/事务 advisory lock |
| `server/internal/response/router.go` | 跨节点指令 `NATSRouter`：队列订阅、在线探测、evict 广播、request/reply 与未下发判定 |
| `server/internal/response/hub.go` | 指令 `Hub`：本地/跨节点投递、`sent`/`failed`/`unknown` 状态与 `ErrDeliveryUnknown` 语义 |
| `server/internal/airuntime/session_router.go` | 跨节点 Solaris 会话路由 `SessionNodeRouter` 与 `ErrNodeOffline` |
| `server/internal/telemetry/metrics.go` | 处理链与队列 Prometheus 指标定义、注册与 `/metrics` handler |
| `server/internal/telemetry/collector_health.go` | 采集能力问题主机数指标（抓取时现查数据库） |
| `server/internal/telemetry/integration.go` | 集成队列投递/尝试/最老待发/查询健康指标 |
| `server/internal/notify/health.go` | 通知健康四项指标与告警判定 |
| `server/internal/integration/service.go` | 集成 API 限流计数器 `openxdr_integration_rate_limited_total` |
| `server/cmd/queueleader/main.go` | 事件流与 ingest 消费者 Leader 预览/回迁工具 |
| `server/pool_test.go` | `leaderLeases` 与 `main.go` 中 `cluster.RunLeader` 调用数一致性测试 |
| `deploy/nats.conf`、`deploy/ha/nats.conf`、`deploy/ha/witness-nats.conf` | 单机/三节点/witness NATS JetStream 配置模板 |
| `deploy/cluster/` | 集群 Prometheus、告警、HAProxy、Grafana 模板 |
| `deploy/ha/` | 跨宿主机高可用模板：Patroni、HAProxy、Keepalived、witness、guard、发布脚本、备份与日志归档 |
| `deploy/operations/` | 运维加固模板：Registry 入口限制 |
| `./docker-compose.cluster.yml`、`./docker-compose.ha-node.yml` | 三节点验收编排与跨宿主机 HA 节点编排 |
| `deploy/ha/README.md`、`deploy/ha/backup-recovery.md`、`deploy/ha/logs/README.md`、`deploy/ha/dygk.md` | HA 初始化/安全边界/升级/验收、备份恢复、日志归档与 DYGK 部署说明 |
