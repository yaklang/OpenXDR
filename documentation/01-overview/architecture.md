# 系统架构总览

OpenXDR 是开源的自治 XDR：EDR + SIEM + 全流量分析。核心理念是"一万条告警进，三个真事件出"——采集端把异构遥测归一化成事件，服务端经队列、检测、降噪、关联、AI 研判与独立复核，最终只留下值得处置的 incident，并可由确定性信号或研判结论驱动带签名的真实处置。

本文面向第一次了解系统、或做跨模块改动前的读者，给出组件与端口、端到端数据流、降噪链路、关键设计决策、身份与安全边界、完整模块地图与运行形态；子系统细节见文末相关文档。源码入口：`server/main.go:137`、`agent/src/main.rs:36`、`sensor/src/main.rs:67`。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[事件模型](events.md)、[运行时与启动装配](runtime.md)、[数据模型与存储](data-model.md)、[检测与降噪主链路](../03-detection/pipeline.md)、[端点采集 agent](../02-collection/agent.md)、[队列、集群与可观测性](../07-platform/cluster.md)、[认证与平台自保](../07-platform/security.md)、[AI 运行时](../04-ai/runtime.md)、[自主响应与响应处置](../05-response/autonomous-response.md)。

## 1. 核心理念与组件总览

平台由三类职责组成：**采集端**（agent / sensor / syslog / 外部集成）只负责产生可信遥测；**server** 统一负责归一化补齐、持久队列、检测降噪、关联研判、响应与审计；**控制台** 是人的审阅与推翻入口。所有降噪决策都为减少误报而不静默丢证据服务。

| 组件 | 技术 | 监听 / 连接 | 职责 |
|---|---|---|---|
| agent | Rust（edition 2024） | 不监听；主动连 server gRPC，本机状态端点 Unix socket `/run/openxdr-agent.sock`（Windows 命名管道） | 端点采集（Linux / Windows）、主机资源、状态健康、升级、响应执行 |
| sensor | Rust（edition 2024） | 不监听；主动连 server gRPC | 全流量会话元数据：Linux AF_PACKET / AF_XDP，Windows Packet Monitor；不存 PCAP |
| server | Go 1.26 + Ent | `:8080` HTTP（`HTTP_ADDR`）、`:8081` gRPC（`GRPC_ADDR`）、可选 syslog `SYSLOG_ADDR` | 接入、事件队列消费、检测、关联、研判、自主响应、REST API、审计、单活后台任务 |
| web | React 19 + Vite + antd 6 | nginx `:80`，compose 映射 `5173:80` | 管理控制台，AI 助手（Orchestrator Copilot）为主入口，按路由懒加载 |
| NATS JetStream | NATS 2.11-alpine | 容器内 `:4222`，监控 `127.0.0.1:8222`；集群 route `:6222` | 持久事件队列 `OPENXDR_EVENTS`、按资产分片、跨节点指令路由 |
| PostgreSQL | PostgreSQL 16-alpine | 容器内 `:5432` | 事实存储、持久去重状态、单活任务租约、事件分区表 |
| syslog 接入 | 内嵌于 server | 可选；compose 覆盖层把宿主机 `514` 映射到容器 `5514` | RFC3164 / RFC5424 接入，归一化为私有 class 100001 |
| 欺骗引擎（DYGK） | 独立容器，compose profile `dygk` | 默认仅宿主回环 `18080-18179`；Unix 控制通道 `/run/openxdr/deception/control.sock` | 托管 HTTP / 文件 / 模拟 Shell / SSH 诱饵，平台下发配置、实例、身份与租约 |
| 诱饵运行端 | Go 二进制 `decoyhost` / `decoyunit` / `sshdecoy` | 按登记回环或指定内网地址 | 独立部署的 SSH、HTTP、文件诱饵与模拟 Shell |
| 离线沙箱 sandboxd | Go 守护进程 + Docker 镜像 | 默认 `:8090`，`POST /exec`，Bearer + TLS | 按需执行离线数据处理（`--network=none`、零凭据、只读一次性容器） |
| 项目主页 pages | React + Vite + Tailwind | 静态站，仅 GitHub Pages | 项目主页，与产品代码无关 |

单机编排 `docker-compose.yml` 起 nats、postgres、server、web，可选 `deception`（profile `dygk`）；`docker-compose.syslog.yml` 叠加 syslog 端口。集群编排 `docker-compose.cluster.yml` 为 3 个 NATS + 3 个 server + HAProxy + Prometheus / Grafana；HA 编排 `docker-compose.ha-node.yml` 与 `witness-compose.yml` 见 [跨宿主机高可用](../../deploy/ha/README.md) 与 [队列、集群与可观测性](../07-platform/cluster.md)。部署细节见 [部署与使用手册](../deployment.md)。

## 2. 端到端数据流

```
agent (Rust)                  sensor (Rust)            syslog / 外部集成
进程·文件·认证·网络·DNS       全流量会话元数据          RFC3164/5424、ntopng/nProbe flow、Suricata EVE、Authentik
(agent 侧完成 OCSF 归一化)     (server 侧归一化)         (server 侧归一化)
   │ gRPC ReportEvents           │ gRPC ReportFlows        │ UDP/TCP 或 HTTP /api/integration/v1
   ▼                             ▼                          ▼
┌──────────── 接入节点（任意 server 节点）─────────────────────────────┐
│ 清洗 NUL/凭据、资产归属、稳定 event_id（StableID）、partition_key    │
│ 统一封装 ingest.Envelope → 发布到事件总线                            │
│   有 NATS_URL：JetStream OPENXDR_EVENTS 按 partition_key 分片        │
│   无 NATS_URL：Direct 进程内直连 Processor                          │
└───────────────────────────────┬─────────────────────────────────────┘
                                ▼  每分片 durable consumer（MaxAckPending=1）
┌──────────── ingest worker（任意 server 节点，每分片顺序消费）────────┐
│ 单事务：INSERT events ON CONFLICT DO NOTHING（事件幂等，按 id,ts 分区）│
│  ① 认证事件物化 / 身份观测 / SSH 钥匙（旁路副作用）                  │
│  ② sigma 规则求值 + 时序候选 + 自定义规则 Overlay + intel 碰撞       │
│  ③ 来源识别：cmdorigin（平台指令）→ automation（可信自动化）→ 健康检查 │
│  ④ suppress 抑制（规则×资产×条件×进程血缘，命中计数）                 │
│  ⑤ alert_dedup_state 窗口去重（同指纹合并 count / last_ts）          │
│  ⑥ 合成告警：auth_sequence 爆破得手、lateral_spray 内部横向喷洒      │
│  ⑦ 时序命中 temporalAlert；事务提交才 ACK，重投由事件 ID 幂等吸收      │
└───────────────────────────────┬─────────────────────────────────────┘
                                ▼  PostgreSQL（共享强一致状态）
┌──────────── 单活后台任务（cluster.RunLeader：advisory lock 租约）────┐
│ correlate：未归属告警 → incident（血缘 → 受害方横向 → 时间窗 → 复发 → 连接横向）│
│ triage：两阶段 AI 研判（快结论 + 异步增强、证据门禁、对抗复核、修订链）│
│ containment：快路径确定性信号 + 慢路径 response_tier 分级处置          │
│ response.Hub：Ed25519 签名指令 → agent 执行 → 回执落库 → 效果复核      │
│ notify：研判后 incident → webhook；review：统一"需人看"口径            │
│ closurereview：良性与已遏制事件独立复核结案；新证据重开               │
│ janitor：分区退役、归档会话清理；eventpart：预建/退役日分区            │
└───────────────────────────────┬─────────────────────────────────────┘
                                ▼
web (React)：总览 / 事件 / 资产图谱 / 规则 / 自主响应 / 审计 / Copilot 悬浮入口

旁路（各自单活或随事务触发）：
  ueba 新进程首次出现 → 合成告警 xdr:new-process；beacon 周期外联 → xdr:beacon
  automation 自动识别运维自动化；cmdorigin 识别平台指令；liveness 失联与采集健康
  eventai 日志"问 AI"；assetmap 资产图谱物化；vuln OSV 同步；changerecords 外部变更
  auditchain 审计封存；selfwatch 平台自身监控；maintenance 夜间维护；schedule 预设任务
```

### 2.1 各接入路径的归一化位置

| 路径 | 归一化位置 | class_uid | 来源字段 `source` | 幂等键 | 源码 |
|---|---|---|---|---|---|
| agent 事件 | agent 侧已是 OCSF 风格，server 清洗并补资产 | 由 agent 上报 | `agent` | `StableID(agent_id, ts, class, process_guid, parent, conn_tuple, raw)` | `server/internal/grpcsvc/agent.go:314`、`server/internal/grpcsvc/agent.go:330` |
| sensor 会话 | server 侧 `flowRaw` 转 OCSF | 4001 网络活动 / 4003 DNS（有 `DnsQuery`） | `sensor` | `StableID(sensor_id, start, end, conn_tuple, raw)` | `server/internal/grpcsvc/sensor.go:108`、`server/internal/grpcsvc/sensor.go:221` |
| syslog | server 侧解析并归一化 | 私有 100001 | `syslog` | `StableID("syslog", origin, ts, app, pid, content)` | `server/internal/syslog/server.go:27`、`server/internal/syslog/server.go:232` |
| ntopng / nProbe flow | server 侧 `FlowEnvelope` | 4001 | `ntopng` / `nprobe` | `StableID(source, group, observer, raw)`；消费时复核组与资产 | `server/internal/ingest/flow.go:12`、`server/internal/ingest/flow.go:22` |
| Suricata EVE | server 侧 `SuricataEnvelope`；告警转为 `suricata:<gid>:<sid>` 情报式命中 | 2004 | `suricata` | `StableID("suricata", group, observer, raw)`；目标端派生 ID | `server/internal/ingest/suricata.go:19`、`server/internal/ingest/suricata.go:30` |

agent 事件的 `partition_key` 为 `asset_id`（未归属时为 `agent_id`），sensor 为资产或源 IP，syslog 为资产或 hostname，保证同资产事件落同一分片、顺序消费。事件信封 `ingest.Envelope` 含 `version=1`、`id`、`partition_key`、`timestamp`、`class_uid`、`source`、`asset_id`、`asset_os`、`process_guid`、`parent_process_guid`、`username`、`conn_tuple`、`fingerprint_suffix`、`raw`、`flow_origin`、`suricata`、`connector`、`av` 来源凭证；`Validate` 校验流量/Suricata/连接器/AV 信封必须携带可信来源且不得混用（`server/internal/ingest/envelope.go:21`、`server/internal/ingest/envelope.go:43-68`、`server/internal/ingest/envelope.go:83`）。

### 2.2 队列与消费语义

- NATS 未配置（`NATS_URL` 为空）时用 `eventbus.Direct` 同步直调 `Processor`，单机可用（`server/main.go:1144`、`server/internal/eventbus/bus.go:83`）。
- 配置 NATS 时创建 stream `OPENXDR_EVENTS`（WorkQueuePolicy、FileStorage、DiscardNew），主题 `openxdr.events.*`；分片数 `QUEUE_SHARDS` 默认 32（1..256），副本 `QUEUE_REPLICAS` 默认 1（1..5），容量 `QUEUE_MAX_BYTES_GB` 默认 20，`QUEUE_MAX_AGE_HOURS` 必须为 0（已确认未处理的事件不能按时间过期），批大小 `QUEUE_BATCH_SIZE` 默认 1（1..64）（`server/internal/eventbus/bus.go:25`、`server/internal/eventbus/bus.go:115`、`server/main.go:1182`）。
- 每个分片一个 durable consumer `ingest-<shard>`，`AckExplicit`、`MaxAckPending(1)`、`DeliverAll`；处理成功才 ACK，失败 `NakWithDelay(1s)`；`ingest.ErrInvalid` 和 SQLSTATE 22 类数据错误按毒丸处理，逐条重做后丢弃坏条、保留同批好条，避免卡死分片；通用连接器事件不进分片，单独走 `openxdr.events.connector` 与 `ingest-connector`，批处理超时也逐条重做，数据库故障继续重投（`server/internal/eventbus/bus.go:223-253`、`server/internal/eventbus/bus.go:177`、`server/internal/eventbus/bus.go:271`）。
- 分片发布遇 NATS 选主瞬断由 `natsretry` 有界重试，只重试调用方能证明对端未收下的错误（`server/internal/eventbus/bus.go:312`、`server/internal/natsretry/retry.go`）。

### 2.3 单事务检测与落库（ingest）

`Processor.ProcessBatch` 对整批事件在同一个 `READ COMMITTED` 事务内提交事件与全部派生状态（`server/internal/ingest/processor.go:107`、`server/internal/ingest/processor.go:225`）：

1. 事务开头 `lockReferenceDays` 按 UTC 日升序取共享生命周期锁，与同日分区 `swap` / 退役 / 到期清理互斥（`server/internal/ingest/processor.go:428`）。
2. 认证事件先按 `(资产, 用户名)` 取事务级 advisory lock 串行化，避免失败与成功互不可见（`server/internal/ingest/processor.go:225`）。
3. 冷归档判重（`EVENT_ARCHIVE_DEDUP=1` 才启用）：分区已被切走的事件在 `INSERT` 前先查归档，命中即不入库（`server/main.go:1156`）。
4. `INSERT INTO events ... ON CONFLICT DO NOTHING`；插入成功才触发后续检测与观测。图队列 `graphqueue.Capture`、认证事件 `authevents.Record`、身份 `identity.Observe*`、SSH 钥匙 `sshkeys.RecordLogin` 同事务写入。
5. 规则求值：有时序快照时用 `snapshot.EvaluateBase` + `Overlay.EvaluateCustom`，否则 `Catalog.Evaluate`；时序候选 `snapshot.Observe`；被禁用内置规则 `DropDisabled`；情报碰撞并入命中列表（`server/internal/ingest/processor.go:308`、`server/internal/ingest/processor.go:337-342`）。
6. 命中后识别来源：平台指令优先（`cmdorigin.Of`），其次可信自动化（`automation.Of`）与容器健康检查；非 watch 类来源的告警不参加关联与研判（`server/internal/ingest/processor.go:348`）。
7. 抑制：`suppress.SuppressedWithLineage`（需要时解析多跳进程血缘）；未抑制的命中进入 `upsertAlert`（`server/internal/ingest/processor.go:360`、`server/internal/ingest/processor.go:441`）。
8. 去重：表 `alert_dedup_state(fingerprint PK, alert_id, first_ts, last_ts)`；窗口 `ALERT_DEDUP_WINDOW_MINUTES` 默认 5 分钟内同指纹告警合并，更新 `last_ts` 与 `count`，不新建告警（`server/internal/ingest/processor.go:54`、`server/internal/ingest/processor.go:545`、`server/main.go:255`）。
9. 同事务追加合成告警：`authSequence`（爆破得手 `xdr:bruteforce-success`）、`lateralSpray`（内部横向喷洒 `xdr:internal-lateral-spray`）、时序命中 `temporalAlert`（`server/internal/ingest/auth_sequence.go:22`、`server/internal/ingest/lateral_spray.go:39`、`server/internal/ingest/temporal_alert.go:22`）。

## 3. 降噪链路

"四道闸"是核心骨架，当前实现扩展为更完整的多级降噪：

| 层级 | 机制 | 消掉什么 | 关键实现 |
|---|---|---|---|
| 1 去重 | 窗口内同指纹告警合并计数（默认 5 分钟） | 扫描、爆破造成的重复风暴 | `server/internal/ingest/processor.go:441` |
| 2 抑制 / 良性链 | 分析师抑制（规则×资产×条件×血缘）与内置良性链；命中计数持续累加；内置链只放行 severity ≤ 3 的规则 | 已知误报源，绝不静默 | `server/internal/suppress/store.go:157`、`server/internal/suppress/builtin.go:28` |
| 3 已知来源 | 平台指令拉起的进程挂到指令、可信自动化挂到条目、容器健康检查归并，不进关联与研判；高危例外照常研判 | 运维脚本与平台自身动作 | `server/internal/cmdorigin/cmdorigin.go:36`、`server/internal/automation/sweep.go:73` |
| 4 关联 | 告警按实体归并成 incident；血缘 > 受害方横向 > 同资产时间窗 > 复发 > 连接横向 | 碎片告警 → 攻击故事 | `server/internal/correlate/engine.go:247` |
| 5 研判 | LLM 只看聚合后的 incident 与只读调查工具；三档结论 + 置信度；证据门禁、对抗复核 | 噪声定性、缺证结论 | `server/internal/triage/engine.go:95` |
| 6 复核 / 结案 | 统一"需人看"口径；良性/已遏制事件由独立 `closurereview` 审计后结案；新证据重开；AI 来源不计独立人工统计 | 挂住事件与草率结案 | `server/internal/review/review.go:19`、`server/internal/closurereview/review.go:1` |

补充降噪器：`ueba`（学习期后新进程首次出现，合成低危 `xdr:new-process`）、`beacon`（规律公网外联，`xdr:beacon`）、`fpstats`（反复判误报生成抑制草案）、`suppressreview`（AI 审计员评审草案）、`suppressclose`（抑制生效后回溯结案）、`attemptoutcome`（认证失败族"真实攻击未得手"核验与结案）。

告警与 incident 状态：告警随去重更新 `count/last_ts`；incident 由关联创建、研判推进到 `triaged`、可被 `closed`（含 `resolved_by` 与 `resolution_source`）；新证据可将已结案 incident 重开为 `open`。高危及以上的统一复核阈值 `review.Severity = 4`，系统自动结案来源标记 `review.ClosedBy = "system"`（`server/internal/review/review.go:19`、`server/internal/review/review.go:22`、`server/internal/review/review.go:28`）。详细字段见 [数据模型](data-model.md)。

## 4. 关键设计决策

| 决策 | 做法与依据 |
|---|---|
| 规则命中与情报命中同管线 | IOC 碰撞产出 `intel:<kind>:<value>` 形式的 rule_id，与 Sigma 命中共享抑制、去重、关联、研判；没有第二套告警逻辑（`server/internal/intel/store.go:28`、`server/internal/intel/store.go:223`） |
| 匹配热路径在内存，幂等与去重在 DB 事务 | 规则、抑制、情报在各节点内存原子快照求值并周期热加载；事件主键、去重状态、租约必须经过共享 PostgreSQL（`server/internal/sigma/engine.go:644`、`server/internal/ingest/processor.go:107`） |
| 最终一致 vs 强一致 | 规则（默认 30s）、抑制（默认 30s）、情报（默认 30s）允许节点间短暂不一致；事件 ID、告警去重、单活任务租约用共享强一致状态（`server/main.go:185`、`server/main.go:577`） |
| 关联优先级 | 进程血缘（跨时间窗，`findByLineage`）> 受害方横向证据（`findPeer`）> 同归属桶时间窗（`findWindow`）> 同实体复发（`findRecurrence`）> 源主机连接横向（`findByLateral`）；高危告警不被已判良性的旧 incident 吸收（`server/internal/correlate/engine.go:247`） |
| 事件不可变、告警可变 | 原始事件只增不改；告警 `count/last_ts` 随去重更新；incident 状态与图随关联/研判演进；清理只删无引用的过期事件（`server/internal/janitor/aisessions.go`） |
| 采集端降级而非失败 | Linux 进程采集 eBPF → netlink proc connector → 轮询逐级回落；Windows ETW → 轮询；网络、退出码、文件监控各自独立降级；上报堵塞丢弃并计数，不反压采集（`agent/src/collector/mod.rs:3`、`agent/src/collector/linux.rs:5`） |
| 拿不准就拒绝 | 未实现修饰符直接判规则不兼容；TLS 三变量必须同时配置，否则报错不降级明文；坏配置拒绝启动；自主响应配置损坏按关闭；容器/WSL2 中 netlink 不可用主动退轮询（`server/internal/sigma/engine.go:996`、`server/internal/grpcsvc/tls.go:25`、`server/internal/containment/config.go:49-59`） |
| AI 边界 | 研判与 Copilot/定时任务统一走进程内 Solaris Go SDK（`airuntime`）；triage 仅只读调查工具 + 证据门禁 + `ManualLock`；exec 绑定组权限、名单、AI 审计员评审与硬拒绝清单；模型输出与工具结果视为不可信输入（`server/internal/triage/engine.go:112`、`server/internal/triage/followup.go:26`） |
| 危险能力默认关闭 | `RESPONSE_ENABLED` 默认 false；指令真执行无演练；`COMMAND_SIGNING_KEY_FILE` 端到端 Ed25519 签名；`ISOLATION_ALLOW` 隔离自保；自主响应 `CONTAINMENT_ENABLED` 默认关、默认仅 `lab`；一小时内处置上限熔断（`server/internal/response/hub.go:43`、`server/internal/containment/containment.go:122`、`server/internal/containment/containment.go:918`） |
| 单活 lease | 后台循环用 PostgreSQL advisory lock（`pg_try_advisory_lock(hashtextextended("openxdr:"+name,0))`）独占连接；连接失效立即取消任务、其他节点 5s 轮询接管；`leaderLeases = 36`（`server/internal/cluster/leader.go:38`、`server/main.go:478`） |

## 5. 身份与安全边界

### 5.1 采集端与 mTLS

- gRPC 默认明文仅限本机调试；`TLS_CA_FILE` / `TLS_CERT_FILE` / `TLS_KEY_FILE` 三个都配齐才启用 mTLS，配一半直接报错；服务端 `RequireAndVerifyClientCert`、最低 TLS 1.3（`server/internal/grpcsvc/tls.go:16`、`server/internal/grpcsvc/tls.go:25`）。
- 证书身份绑定：CN `host:<hostname>` 的 agent 证书只能以该主机注册、上报、认领指令；`sensor:<hostname>` 只能走探针通道；`Interceptors` 在所有 RPC 之前核对证书用途，agent 与 sensor 通道互不通用（`server/internal/grpcsvc/identity.go:35`、`server/internal/grpcsvc/identity.go:66`、`server/internal/grpcsvc/identity.go:79`）。
- 通用证书不受限；按主机签发后即可消除冒充面。`verifyAgentID` 校验声称的 `agent_id` 属于证书绑定主机并拒绝已下线资产（`server/internal/grpcsvc/identity.go:105`）。

### 5.2 控制台认证、RBAC 与审计

- 会话为不透明 token，Cookie `openxdr_session`，库里只存 SHA-256，删行即吊销；TTL 7 天（`server/internal/auth/auth.go:33`、`server/internal/auth/auth.go:218`）。
- 三角色 `viewer(1) / analyst(2) / admin(3)`，集中式 `minRole(method, path)` 表：`/api/system-integrations`、`/api/users`、`/api/audit`、`/api/settings` 等 admin；GET 默认 viewer；其余写操作默认 analyst，部分按组权限在 handler 内二次校验（`server/internal/auth/auth.go:41`、`server/internal/auth/auth.go:47`）。
- 登录失败按源 IP 指数退避：免费 5 次，30s 起、移位封顶 7（约 64 分钟），map 上限 10000 键；用户不存在用 dummy bcrypt 哈希陪跑（`server/internal/auth/throttle.go:14`、`server/internal/auth/auth.go:270`）。
- 跨源写保护由 `protectOrigin` 统一判定 `Sec-Fetch-Site` / Origin 与 Host，可信来源来自 `TRUSTED_ORIGINS` 与 `ENROLL_PUBLIC_URL`（`server/internal/auth/csrf.go:14`）。
- 经反向代理时 `realip.Middleware` 按 `TRUSTED_PROXIES` 还原客户端地址，登录退避与审计按真人计（`server/main.go:468`）。
- 操作审计 `audit.Log` / `audit.System` 落库；`auditchain` 单活任务把未封存审计按 `(ts,id)` 编号并用 HMAC 链封存，链密钥由指令签名私钥派生、不在库里，篡改或删中间条目产生 5 级 `xdr:audit-tamper`（`server/internal/auditchain/auditchain.go:39`、`server/internal/auditchain/auditchain.go:53`）。

### 5.3 响应指令、凭据与外部集成

- 响应指令由 `Hub.seal` 装入 `SignedCommand`（绑定指令 ID、目标 agent、签发时间、动作参数），Ed25519 签名带域分隔前缀 `openxdr-command-v1\0`，有效期 1 小时；agent 侧 TOFU 固定公钥验签（`server/internal/response/sign.go:20`、`server/internal/response/sign.go:55`）。
- 主机凭据（文档导入、SSH 纳管、集成 Token 等）用 `HOST_CREDENTIAL_KEY` 派生密钥 AES-GCM 加密；密钥必须是 base64 编码的 32 字节，未配置则不能保存凭据（`server/internal/hostimport/vault.go:24`、`server/internal/hostimport/vault.go:34`、`server/internal/hostimport/vault.go:52`）。
- 外部集成 API `/api/integration/v1/` 使用独立身份与作用域（`assets:read`、`incidents:read`、`tickets:write`、`incidents:resolve`、`suricata:write`、`flows:write`、`av:write`、`events:write`、`intents:write`、`actions:execute`、`intel:read`），Token 只存 SHA-256、可吊销并带过期时间；不使用浏览器用户上下文（`server/internal/integration/service.go:34`、`server/internal/integration/service.go:58`）。
- 在线接入 `/api/enroll/` 免登录、靠令牌注册；`/api/decoy-runtime/`、`/api/deception-runtime/` 按诱饵开关闸门；`/metrics` 与 `/healthz`、`/readyz` 由 `publicMux` 在认证中间件之外挂载（`server/main.go:1581`）。

## 6. 完整模块地图

### 6.1 server/internal（91 个顶层包，另有 4 个内嵌子包）

| 包 | 职责 | 源码入口 |
|---|---|---|
| **接入与归一化** | | |
| `grpcsvc` | agent / sensor gRPC 注册、事件上报、指令通道、回执、健康、TLS 身份、sanitize | `server/internal/grpcsvc/agent.go` |
| `syslog` | RFC3164/5424 UDP+TCP 接入与归一化，受信转发器归属 | `server/internal/syslog/server.go` |
| `suricata` | EVE 告警解析与 HTTP 接收，不执行 Suricata 规则 | `server/internal/suricata/eve.go` |
| `flowinput` | ntopng / nProbe 标签式 JSON 流量归一化 | `server/internal/flowinput/flow.go` |
| `ingest` | 事件信封、幂等处理器、去重、时序告警、认证序列、横向喷洒、flow/suricata 信封 | `server/internal/ingest/processor.go` |
| `enroll` | 主机在线接入：安装命令、令牌、证书签发、安装包分发 | `server/internal/enroll/dist.go` |
| `hostimport` | 运维文档提取主机与凭据、凭据加密保管 | `server/internal/hostimport/analyze.go` |
| **队列、分区、归档与检索** | | |
| `eventbus` | Direct 直连 / JetStream 分片 durable 队列、批量发布、毒丸处理、积压指标 | `server/internal/eventbus/bus.go` |
| `eventpart` | events 按 ts 日分区：建表、ent 共存、预建、退役、在线迁移 | `server/internal/eventpart/schema.go` |
| `eventarchive` | 冷归档：自校验冷块、影子归档、冷热读取与恢复 | `server/internal/eventarchive/backfill.go` |
| `eventsearch` | 事件关键词检索（trgm 索引与匹配谓词同源） | `server/internal/eventsearch/eventsearch.go` |
| `graphqueue` | 已入库未物化到资产图谱的事件队列 | `server/internal/graphqueue/queue.go` |
| `telemetry` | Prometheus 处理链、队列、采集端健康、集成积压指标 | `server/internal/telemetry/collector_health.go` |
| `telemetry/payload` | 匿名遥测脱敏载荷类型、22 条清洗规则、自检、schema 校验 | `server/internal/telemetry/payload/scrub.go` |
| `telemetry/upload` | 匿名遥测同意配置、按层采集、单活上传循环与发送前自检 | `server/internal/telemetry/upload/service.go` |
| `cluster` | PostgreSQL advisory lock 单活任务租约与短事务锁 | `server/internal/cluster/leader.go` |
| `natsretry` | NATS 选主瞬断的有界重试 | `server/internal/natsretry/retry.go` |
| **检测引擎** | | |
| `sigma` | Sigma 规则编译与求值、修饰符/条件、class 分桶、热重载、`Overlay`、ATT&CK 映射 | `server/internal/sigma/engine.go` |
| `customrule` | 控制台自定义 Sigma 规则读写与各节点热加载 | `server/internal/customrule/customrule.go` |
| `temporal` | 时序检测快照、候选观察、命中、不可变版本目录 | `server/internal/temporal/rule.go` |
| `intel` | 威胁情报内存索引、IOC 碰撞（含 TLSH 模糊哈希与哈希/模糊白名单）、结案/AI 确认写入与撤销、情报订阅与定时重载 | `server/internal/intel/store.go` |
| `suppress` | 误报抑制闸门、内置良性链、条件与血缘匹配、命中计数 | `server/internal/suppress/store.go` |
| `fpstats` | 误报统计 → 抑制草案（单活） | `server/internal/fpstats/fpstats.go` |
| `suppressreview` | AI 审计员评审抑制草案（当场评审 + 单活兜底） | `server/internal/suppressreview/review.go` |
| `suppressclose` | 抑制生效后回溯结案 | `server/internal/suppressclose/close.go` |
| `ueba` | 行为基线：新进程首次出现（先学习后告警） | `server/internal/ueba/engine.go` |
| `beacon` | 外联心跳检测（周期公网外联） | `server/internal/beacon/engine.go` |
| `automation` | 已知运维自动化识别、续期、停用与高危例外 | `server/internal/automation/sweep.go` |
| `cmdorigin` | 平台指令拉起的进程树打标与告警归属 | `server/internal/cmdorigin/cmdorigin.go` |
| `decoy` | 诱饵部署与观察复核策略、事件规则前缀 | `server/internal/decoy/catalog.go` |
| `av` | AV 扫描结论解析校验（ClamAV/YARA）、规范化、规则 ID 与稳定身份、单条 HTTP 接入 | `server/internal/av/eve.go` |
| `vtlookup` | VirusTotal 文件报告查询客户端、跨节点缓存与额度、advisory lock | `server/internal/vtlookup/service.go` |
| **关联、研判与结案** | | |
| `correlate` | 告警 → incident 归并、实体图、横向/复发/时间窗、Suricata 关联 | `server/internal/correlate/engine.go` |
| `triage` | 两阶段 AI 研判、证据完整度门禁、只读调查工具、对抗复核、修订链 | `server/internal/triage/engine.go` |
| `triageeval` | 脱敏证据快照评测 | `server/internal/triageeval/diagnostic.go` |
| `closurereview` | 良性误报与已遏制威胁独立复核结案、新证据重开 | `server/internal/closurereview/review.go` |
| `review` | "需要人看"统一口径：通知、待复核、自动结案共用 | `server/internal/review/review.go` |
| `attemptoutcome` | 认证失败族"真实攻击未得手"核验、结案、重开与加固归并 | `server/internal/attemptoutcome/closer.go` |
| `incidentstate` | 与 incident 修改同事务的对外状态事件 | `server/internal/incidentstate/events.go` |
| `incidentwork` | 自治责任、后续调查预算、唤醒条件、人工接管锁 | `server/internal/incidentwork/predicates.go` |
| `liveness` | 主机失联巡视、采集健康与丢事件告警 | `server/internal/liveness/liveness.go` |
| `notify` | 研判后 incident webhook 通知、待复核汇总、通知健康 | `server/internal/notify/notify.go` |
| `eventai` | 日志检索"问 AI"：确定性线索捞取相关日志 | `server/internal/eventai/eventai.go` |
| `findingreview` | 运维待办修复结论独立复核 | `server/internal/findingreview/evidence.go` |
| `findings` | 运维待办人工状态变更、能力与计划快照 | `server/internal/findings/capabilities.go` |
| **AI 运行时与 Copilot** | | |
| `airuntime` | 进程内 Solaris Go SDK 运行时、多节点会话路由、SSE 遥测、脱敏、usage | `server/internal/airuntime/runtime.go` |
| `aiskills` | 全局/组 L1' 策略与 L2/L3 技能库、NATS 热同步 | `server/internal/aiskills/defaults.go` |
| `aiconf` | 控制台可改的 AI 与外部情报查询配置（加密存储、优先级） | `server/internal/aiconf/aiconf.go` |
| `runparam` | 运营参数注册表与存储（控制台「运行参数」、环境变量锁定、审计） | `server/internal/runparam/registry.go` |
| `modelroute` | 候选模型端点（地址、凭据、模型整组切换） | `server/internal/modelroute/route.go` |
| `aijob` | 后台模型调用落库与异步执行 | `server/internal/aijob/aijob.go` |
| `agentchat` | Orchestrator Copilot、工具路由、定时任务会话、后台运行/停止 | `server/internal/agentchat/solaris.go` |
| `sandboxexec` | 调用离线 sandboxd（`POST /exec`） | `server/internal/sandboxexec/client.go` |
| `memories` | 组内长期记忆读取与校验 | `server/internal/memories/memories.go` |
| `report` | Markdown → HTML → PDF 报告渲染 | `server/internal/report/format.go` |
| `schedule` | `tasks/*.yml` 预设任务按组定时调度 | `server/internal/schedule/scheduler.go` |
| `piruntime` | 仅保留会话层共享请求/事件/工具/回调契约类型 | `server/internal/piruntime/runtime.go` |
| `queryrole` | 每组只读数据库身份（组专属视图）自动开通 | `server/internal/queryrole/queryrole.go` |
| **命令闸门、自治与修复** | | |
| `commandgate` | 人工与 AI exec 组权限、命令名单、硬拒绝清单、审批与审计 | `server/internal/commandgate/defaults.go` |
| `commandreview` | AI 审计员评审 AI 发起且命中名单的命令 | `server/internal/commandreview/evidence.go` |
| `feishuapproval` | 飞书私聊绑定审批人，复用命令审批闸门 | `server/internal/feishuapproval/api.go` |
| `repairpolicy` | 管理员有限修复委托、有效期、冷却、一次性预留 | `server/internal/repairpolicy/capabilities.go` |
| `repaircmd` | 磁盘回收与无损压缩封闭命令语法 | `server/internal/repaircmd/reclaim.go` |
| `standingrules` | 自治总控常设规矩：内置种子、参数校验、待办匹配、三档执行 | `server/internal/standingrules/catalog.go` |
| `questions` | 自治总控提问协议 P2：合并待答问题、作答写回、续期与每日汇总 | `server/internal/questions/answer.go` |
| `facts` | 权威事实与运维意图（归属/授权先查这里） | `server/internal/facts/facts.go` |
| `maintenance` | 夜间维护窗口逐台装安全更新与重启确认 | `server/internal/maintenance/maintenance.go` |
| `selfwatch` | 平台自身节点监控（agent 掉线、Patroni） | `server/internal/selfwatch/evidence.go` |
| `janitor` | 原始事件保留清理、良性到期、AI 会话目录 TTL/LRU 清理 | `server/internal/janitor/aisessions.go` |
| **资产、身份、漏洞与变更** | | |
| `assetmap` | 资产图谱与攻击面：设备清单物化、依赖边、区域/暴露、AI 标注 | `server/internal/assetmap/annotate.go` |
| `assetretire` | 主机下线（退役）与恢复 | `server/internal/assetretire/retire.go` |
| `identity` | 登录归一化、全局身份图、目录账号候选 | `server/internal/identity/graph.go` |
| `authentik` | Authentik SSO 登录事件接入与账号停用 | `server/internal/authentik/account.go` |
| `authevents` | 认证失败族事件实时物化为精简行 | `server/internal/authevents/authevents.go` |
| `authfields` | 仅从已知认证字段/严格 SSH 日志格式提取来源 | `server/internal/authfields/source_ip.go` |
| `sshkeys` | SSH 授权钥匙盘点快照、登录记录交叉比对 | `server/internal/sshkeys/sshkeys.go` |
| `changerecords` | 外部代码/配置仓库增量变更记录与资产匹配 | `server/internal/changerecords/github.go` |
| `vuln` | 软件清单对 OSV 漏洞库、版本比较、暴露标注 | `server/internal/vuln/cvss.go` |
| `ipdb` | 离线 mmdb IP 归属库（AS、组织、国家） | `server/internal/ipdb/ipdb.go` |
| `hostres` | 主机资源指标校验与过期判定 | `server/internal/hostres/hostres.go` |
| `threatbook` | 微步 IP 情报查询（限速、不直接驱动处置） | `server/internal/threatbook/client.go` |
| `api`（`avrules.go`、`vtlookup.go`） | 平台 AV 规则 CRUD 与审计、`POST /api/intel/vt/lookup` | `server/internal/api/avrules.go` |
| **平台 API、认证、审计与集成** | | |
| `api` | REST API 处理器、分析状态操作、设置、AI 路由、诱饵与集成 API | `server/internal/api/api.go` |
| `auth` | 登录会话、RBAC、登录限速、跨源写保护 | `server/internal/auth/auth.go` |
| `audit` | 操作审计（谁、何时、从哪里、做了什么） | `server/internal/audit/audit.go` |
| `auditchain` | 审计 HMAC 封存链与校验、篡改告警 | `server/internal/auditchain/auditchain.go` |
| `integration` | 外部系统集成身份、作用域、只读 API、订阅投递、工单回写 | `server/internal/integration/service.go` |
| **响应与处置** | | |
| `response` | 响应指令 Hub、Ed25519 签名、跨节点 NATS 路由、回执、效果复核 | `server/internal/response/hub.go` |
| `containment` | 自主响应引擎：快/慢路径、租约、分级、熔断、边界网关、SSO 停用 | `server/internal/containment/containment.go` |
| **基础横切** | | |
| `clockskew` | 有界墙钟偏斜容差与统一数据库时钟读取 | `server/internal/clockskew/clockskew.go` |
| `realip` | 按 `TRUSTED_PROXIES` 还原客户端地址 | `server/internal/realip/realip.go` |
| `redact` | 入库前抹掉事件文本里的凭据 | `server/internal/redact/redact.go` |
| `worklimit` | 昂贵子进程有界等待与并发限制 | `server/internal/worklimit/limit.go` |
| `testdb` | 集成测试共享 Postgres 连接与清表（仅 `integration` tag） | `server/internal/testdb/testdb.go` |

### 6.2 server/cmd 工具（22 个）

| 工具 | 职责 |
|---|---|
| `sigmacheck` | Sigma 规则兼容检查，`--strict` 为 CI 关卡 |
| `detectcheck` | 检测回归对拍（`validation/` 语料） |
| `backtest` | 只读回放真实事件做时序回测 |
| `triagecheck` | 研判脱敏回归集核验（`-live` 调模型） |
| `gencerts` | 生成 mTLS 证书与指令签名密钥 |
| `eventpartition` | 老库普通 events 在线迁移为按天分区 |
| `eventarchive` | 冷归档 CLI（归档、恢复、swap 等） |
| `integrationexec` | 集成测试按包独立库并行执行器 |
| `ingestload` | 用测试机身份发送有界合成事件压测接入 |
| `compressbench` | 事件批次压缩算法字节成本与吞吐测量 |
| `ipdb` | 离线 IP 归属库拉取与校验替换 |
| `suricata-import` | Suricata EVE alert 顺序导入 |
| `sandboxd` | 离线数据处理沙箱守护进程（`GET /healthz`、`POST /exec`） |
| `queueleader` | 复现 JetStream 选主瞬断的测试工具 |
| `graphaudit` / `graphrebuild` | 资产图谱只读核对 / 从原始网络事件重建 |
| `signrelease` | 发版签名向量校验（与 `agent/src/upgrade.rs` 共用） |
| `decoyhost` / `decoyunit` / `sshdecoy` | 诱饵载体运行、systemd unit 生成、SSH 诱饵独立运行 |
| `telemetryd` | 自建遥测接收端（`POST /v1/batches`、`DELETE /v1/install/{id}`、`GET /healthz`、`GET /v1/stats`） |
| `avscanner` | 集中 AV 扫描节点：ClamAV + YARA 扫描、平台规则轮询、上游 YARA 同步、`POST /scan` 上报 | `server/cmd/avscanner/main.go` |

### 6.3 server/deception（独立欺骗引擎模块）

- `contract`：能力、白名单事实、运行认证与租约契约；`Version = "0.1.0"`、`ProtocolVersion = 1`、`LeaseTTL = 90s`（`server/deception/contract/version.go:5`）。
- `native`：迁出的 SSH、HTTP 兼容、Linux 文件监视、有限模拟 Shell 与行为测试（`server/deception/native/ssh.go` 等）。
- `sdk`：控制通道客户端、托管状态、令牌文件与租约（`server/deception/sdk/client.go`）。
- `runner`：原生与 SSH 运行器（`server/deception/runner/native.go`、`server/deception/runner/ssh.go`）。
- `sshdecoy`：独立 SSH 诱饵服务与配置档（`server/deception/sshdecoy/server.go`）。
- `cmd/decoyhost`、`cmd/sshdecoy`：独立运行入口（`server/deception/cmd/decoyhost/main.go:10`、`server/deception/cmd/sshdecoy/main.go:9`）。
- 平台侧控制面在 `server/internal/api/deception*.go`；引擎编排与部署见 [独立欺骗引擎](../08-deception/engine.md)、[多载体诱饵](../08-deception/multi-carrier-decoys.md)、[DYGK README](../../integrations/dygk/README.md)。

### 6.4 采集端、控制台与其他顶层目录

| 路径 | 模块与职责 |
|---|---|
| `agent/src/collector` | 平台差异封装：Linux eBPF / netlink / 轮询、Windows ETW / 轮询、文件监控（文件活动附 SHA-256/TLSH）、持久化点快照、认证与 PowerShell、网络/DNS、容器、内核模块、设备清单、周期折叠、主机资源（`agent/src/collector/mod.rs`） |
| `agent/src/respond` | 响应指令验签与执行：结束进程、隔离主机/容器、封禁 IP、隔离文件、本机文件扫描 `scan_file`、账户、卸载、执行拦截（`agent/src/respond/mod.rs`） |
| `agent/src/{delivery,spool,enroll,health,status,status_proto,upgrade,tls,receipts,process_identity,tray}` | 上报与本地 spool、注册接入、健康/资源、状态端点（Unix socket / Windows 命名管道）、自动升级、指令回执、托盘 `openxdr-tray` |
| `sensor/src/capture` | 抓包后端 trait：Linux `afpacket`（默认）/ `afxdp`（`--features xdp`）、Windows `pktmon`（`sensor/src/capture/mod.rs:3`） |
| `sensor/src/{flow,decode,proto_id,x509,report,health,enroll,upgrade,tls,main}` | 五元组流聚合老化、协议识别（DNS/TLS SNI/JA3/JA3S/HTTP/证书）、迷你 DER、上报压缩与状态 |
| `web/src` | 控制台：`App.tsx` 路由（`web/src/App.tsx:84`，按路由懒加载）、`app/` 布局/导航/Copilot/主题/引导、`components/`、`pages/`、`welcome/`、`api.ts`、`i18n.tsx` 双语字典 |
| `pages/src` | 项目主页（React + Tailwind，独立部署到 GitHub Pages，与产品代码无关） |
| `proto/` | `agent.proto`、`sensor.proto`；Go 生成物在 `server/pb/`，Rust 构建时由 `protoc-bin-vendored` 生成 |
| `rules/` | 自带 Sigma 规则、`sigmahq/`、`falco/`、`signals/`（信号规则）、`benign-chains/`（内置良性链）、`titles.zh.json` |
| `temporal-rules/` | 时序规则 YAML（见 [时序检测](../03-detection/temporal.md)） |
| `validation/` | 检测验证语料、`replay/` 实机回放矩阵与脚本（见 [检测证据](../03-detection/evidence.md)、[工具与发版](../07-platform/tooling.md)） |
| `tasks/` | 21 个预设任务 YAML，由 `schedule` 按组定时拉起 |
| `schema/001_init.sql` | 设计参考 DDL；实际表结构以 `server/ent/schema/`（52 个文件、69 个实体）为准 |
| `integrations/` | `dygk/` 独立欺骗引擎 Web 连接器与镜像；`flows/` ntopng/nProbe 导入脚本与说明 |
| `deploy/` | `install/` 一行安装与发布编排、`ha/` 高可用模板、`cluster/` 监控配置、`sandbox/`、`decoy/`、`av/`（独立 AV 扫描节点编排）、`nats.conf`、`operations/`、`pi-query/`、`kei-intent/`、`pilot/` |

### 6.5 启动装配与单活任务

`server/main.go` 按固定顺序装配：`openStore`（schema 锁内建表与迁移，`server/main.go:481`、`server/main.go:507`）→ 目录同步 → 抑制与 AI 运行时 → 情报 → 规则加载与自定义 Overlay → 内置良性链同步 → 资产图谱 → 响应 Hub → 研判 → 通知 → 自主响应 → 审计链 → 事件总线 → syslog → Authentik → 认证引导 → HTTP 路由与 `publicMux` → gRPC → 优雅退出（`serveUntilDone`，`server/main.go:1640`）。全部 `start*` 函数、`leaderLeases = 36` 个 `cluster.RunLeader` 单活任务、连接池默认值（`leaderLeases + QUEUE_SHARDS + 32`，默认 100）与 `publicMux` 路由见 [运行时与启动装配](runtime.md)。

## 7. 运行形态

| 形态 | 编排 / 拓扑 | 要点 |
|---|---|---|
| 单机 | `docker-compose.yml`（nats、postgres、server、web） | NATS 单节点、PostgreSQL 单库；`QUEUE_SHARDS` 默认 32、`QUEUE_REPLICAS=1`；可选 `docker-compose.syslog.yml`、`--profile dygk` |
| 集群 | `docker-compose.cluster.yml` | 3 个 NATS（route 6222，`QUEUE_REPLICAS=3`）、3 个 server、HAProxy 入口、`nats-exporter` + Prometheus + Grafana；任一节点均可接入、消费分片、接管单活任务 |
| 高可用 | `docker-compose.ha-node.yml` + `witness-compose.yml` | 双 PVE 故障域：Patroni 管理 PostgreSQL 16 同步复制、本机 HAProxy `127.0.0.1:15432` 只转 primary、三节点 JetStream mTLS、Keepalived 按 `/readyz` 持 VIP、独立 witness 跑 etcd DCS 与第三个 NATS 节点；详见 [HA README](../../deploy/ha/README.md) 与 [队列、集群与可观测性](../07-platform/cluster.md) |
| 多节点约束 | 会话归属创建节点 | AI 会话按节点粘滞（HAProxy `OPENXDR_NODE` cookie）；`SOLARIS_DATA_DIR` 需持久卷；多节点 `COMMAND_SIGNING_KEY_FILE` 与 `HOST_CREDENTIAL_KEY` 必须相同；各节点连接池之和不超过 PostgreSQL `max_connections` |
| 离线沙箱 | 独立主机 + `sandboxd` + `deploy/sandbox/Dockerfile` | 配置 `SANDBOX_URL` / `SANDBOX_KEY` / `SANDBOX_CA_FILE` 启用；容器 `--network none`、只读、零凭据，执行完 `docker rm -f`；见 [deploy/sandbox README](../../deploy/sandbox/README.md) |

## 8. 技术栈与版本

| 层 | 技术 / 版本（以仓库清单为准） |
|---|---|
| server | Go 1.26.0、Ent v0.14.6、pgx v5.10.0、nats.go v1.46.1、Solaris Go SDK v2.0.1、Prometheus client v1.23.2、robfig/cron v3、Lark SDK v3 |
| 采集端 | Rust edition 2024；agent 可选 `ebpf`（aya 0.13）、sensor 可选 `xdp`；Windows 交叉编译 clippy 守护 ETW / Packet Monitor |
| 控制台 | React 19.2、TypeScript ~6.0、Vite 8.3、antd 6.6、react-router 8、TanStack Query 5、three / @react-three、motion、oxlint 1.75 |
| 主页 | React 19、Vite 7、Tailwind 4（仅 GitHub Pages） |
| 基础设施 | NATS 2.11-alpine（JetStream）、PostgreSQL 16-alpine、HAProxy 3.2-alpine、Patroni 4.1.4、Prometheus v3.7.3、Grafana 12.2.1 |
| 沙箱镜像 | debian:bookworm-slim（bash、jq、python3、bsdextrautils、procps，非 root UID 10010） |

## 9. 失败策略、边界与已知限制

- **队列积压与毒丸**：分片 `MaxAckPending(1)` 保证分片内顺序，但坏消息不丢弃会卡死分片，因此逐条重做后只丢弃返回 `ingest.ErrInvalid` 或 SQLSTATE 22 类错误的记录；`QUEUE_MAX_AGE_HOURS` 必须为 0，积压事件不按时间过期。
- **事件与引用**：events 为按天分区表，指向事件的列不建外键，删除级联由 `eventpart` 触发器与分区退役负责；引用生命周期锁 `lockReferenceDays` 防止与 swap/退役竞争（`server/internal/ingest/processor.go:428`）。
- **最终一致窗口**：规则、抑制、情报默认 30s 热加载；多节点在窗口内可能用不同版本求值；`EVENT_ARCHIVE_DEDUP` 与 `EVENT_ARCHIVE_READ` 默认关闭且相互独立。
- **AI 未配置**：`triage` 每轮检查 `Enabled`，模型未配则跳过；研判结论受证据完整度门禁、对抗复核（Fail-Closed）与 `ManualLock` 约束，缺证或审计失败不得结案。
- **单活接管**：租约连接失效后任务立即取消、其他节点 5s 轮询接管；同一任务可能经历一次中断重跑，依赖任务自身幂等。
- **自主响应边界**：`RESPONSE_ENABLED=false` 时 Hub 拒绝一切指令，`CONTAINMENT_ENABLED=true` 也不启动自主响应；`CONTAINMENT_SCOPE` 默认 `lab`；配置损坏按关闭处理；熔断达上限只记录不执行；处置等级优先级为"运行 server 的资产一律核心 > 人工锁定 > 区域 > AI 定级 > 默认生产"（`server/internal/containment/tier.go:25`）。
- **采集端边界**：容器/WSL2 中 netlink 可能因 pid 命名空间错位，agent 主动退回轮询；轮询会漏短命进程；AF_XDP 仅入向且需驱动支持；sensor 仅 TLS ≤ 1.2 可见证书元数据，TLS 1.3 证书加密。
- **主机资源指标**：选配默认关闭，server 只存每台最新一份，不写事件表；坏样本只丢样本不影响健康。
- **沙箱与欺骗引擎**：sandboxd 只承接按需离线数据处理，不承载推理循环；DYGK 的 `running` 是运行端回报，不证明 DNS/入口代理/防火墙已打通；外部入口状态明确标记"未验证"。
- **文档基线**：`ARCH.md` 是目标架构讨论稿（Redis/MQ、多网关），当前实现以 NATS JetStream + PostgreSQL 为准；`schema/001_init.sql` 仅为设计参考。
