# 总览

`01-overview` 是新文档系统的入口分部，回答"OpenXDR 由什么组成、数据怎么流动、事件长什么样、状态存在哪里、服务端如何启动"。第一次接触项目、或改动前需要建立全局图景时从这里开始；各子系统的实现细节由 02–08 分部展开。源码入口为 `server/main.go:136`、`agent/src/main.rs:36`、`sensor/src/main.rs:67`。

> 基线：v0.7.0（2026-12-16），以当前代码为准。返回 [文档总索引](../README.md)。相关：[安装](../install.md)、[部署与使用手册](../deployment.md)、[AGENTS.md](../../AGENTS.md)。

## 本节文档

| 文档 | 讲什么 | 什么时候读 |
|---|---|---|
| [architecture.md](architecture.md) | 系统架构总览：组件与端口、端到端数据流、降噪链路、关键设计决策、身份与安全边界、全部 91 个 `server/internal` 包与 agent / sensor / web / `server/deception` / `server/cmd` 模块地图、运行形态与技术栈 | 第一次了解系统；跨模块改动或评估新能力前 |
| [runtime.md](runtime.md) | 服务端运行时与启动装配：`server/main.go` 启动顺序、全部 `start*` 装配函数、35 个 `cluster.RunLeader` 单活任务（含匿名遥测 `telemetry-upload`）、HTTP / gRPC / syslog 路由装配（含 `/api/settings/telemetry`）、`/metrics` 与健康、优雅退出、`eventbus` 单机直连与 JetStream | 改 server 启动、后台任务或接入层；排查启动失败与退出排空 |
| [events.md](events.md) | 事件模型参考：`events` 公共列、class_uid 总表与各类事件 raw JSON schema、实体标识（`process_guid` / `conn_tuple`）、gRPC 契约、flow / syslog / Suricata 事件、生命周期字段 | 写或改检测规则；改 agent / sensor 事件字段；写查询或对拍语料 |
| [data-model.md](data-model.md) | 数据模型与存储：52 个 Ent schema 文件对应的 69 个实体、原生 SQL 表（`events` 分区表、`alert_dedup_state`、`temporal_*` 等）、索引、保留与级联策略、启动建表顺序 | 改表结构、写 SQL、理解数据生命周期或排查数据缺失 |
| [glossary.md](glossary.md) | 术语与速查：核心概念（事件 / 告警 / incident / 研判 / 抑制 / 结案等）、缩写、class_uid 与端口 / 数据表速查、按问题找文档 | 第一次读文档；对齐术语或快速查常量 |

## 本域源码地图

| 路径 | 职责 |
|---|---|
| `server/main.go` | 唯一进程入口：`main()`（`server/main.go:136`）、HTTP `HTTP_ADDR` 默认 `:8080`（`server/main.go:291`）、gRPC `GRPC_ADDR` 默认 `:8081`（`server/main.go:1297`）、35 个单活任务（`server/main.go:491`） |
| `server/internal/` | 91 个业务包，按处理链排列；逐包职责见 [architecture.md](architecture.md) 第 6 节 |
| `server/internal/ingest/` | 事件信封与主处理链：`ProcessBatch`（`server/internal/ingest/processor.go:105`）在同一事务提交事件与派生状态 |
| `server/internal/eventbus/` | 队列抽象：未配 `NATS_URL` 走 `NewDirect`（`server/internal/eventbus/bus.go:83`），否则 JetStream 分片（`server/internal/eventbus/bus.go:115`） |
| `server/internal/cluster/` | 基于 PostgreSQL advisory lock 的单活租约 `RunLeader`（`server/internal/cluster/leader.go:38`） |
| `server/internal/eventpart/` | `events` 按天分区：建表、预建、退役与在线迁移 `Migrate`（`server/internal/eventpart/schema.go:59`） |
| `server/internal/grpcsvc/`、`server/pb/`、`proto/` | gRPC 接入服务（`server/internal/grpcsvc/agent.go:30`）与契约 `AgentService`（`proto/agent.proto:9`）、`SensorService`（`proto/sensor.proto:10`） |
| `server/internal/api/` | REST 路由装配 `Handler`（`server/internal/api/api.go:136`）与按域拆分的处理文件 |
| `server/ent/schema/`、`schema/` | 52 个 Ent schema 文件（69 个实体，生成物在 `server/ent/`）；`schema/001_init.sql` 仅为设计参考 DDL |
| `server/cmd/` | 22 个命令行工具（规则检查、检测对拍、分区迁移、冷归档、沙箱等），全表见 [工具与发版](../07-platform/tooling.md) |
| `agent/`、`sensor/` | Rust 采集端与流量探针（`agent/src/main.rs:36`、`sensor/src/main.rs:67`） |
| `web/` | React 管理控制台源码（入口 `web/src/main.tsx`、`web/src/App.tsx`） |
| `rules/`、`temporal-rules/`、`validation/` | 内置 Sigma 规则、时序规则与检测验证语料 |
| `deploy/`、`tasks/`、`integrations/` | 编排与安装脚本、Copilot 预设任务、DYGK 等集成 |

## 边界与相邻分部

本分部只写**全局视图与跨分部契约**：组件总览、端到端数据流、事件 schema、数据模型、服务端启动装配、术语。**不写**单个子系统的内部机制、日常运维操作步骤与规则编写细节。

| 主题 | 去哪里读 |
|---|---|
| 端点采集 agent、流量探针 sensor、接入证书与 Suricata | [02-collection — 采集与接入](../02-collection/README.md) |
| 检测主链路、Sigma / 时序 / 关联 / 抑制 / 行为基线 / 研判 / 结案 / 通知 | [03-detection — 检测、降噪与研判](../03-detection/README.md) |
| AI 运行时、Copilot 与会话、命令闸门、自治总控 | [04-ai — AI 运行时与自治](../04-ai/README.md) |
| 自主响应、响应指令与签名、效果复核、已遏制威胁结案 | [05-response — 响应与处置](../05-response/README.md) |
| 资产图谱、身份来源、软件漏洞、外部变更 | [06-assets — 资产、身份、漏洞与变更](../06-assets/README.md) |
| REST API、外部集成、集群与可观测性、分区 / 归档、安全、控制台、工具与发版 | [07-platform — 平台、接口与运维](../07-platform/README.md) |
| 诱饵与独立欺骗引擎（DYGK） | [08-deception — 诱饵防御](../08-deception/README.md) |
| 历史设计稿、验收与实验记录 | [09-history — 历史与实验记录](../09-history/README.md) |
| 安装、升级与日常部署操作 | [安装](../install.md)、[部署与使用手册](../deployment.md) |

## 阅读顺序建议

1. **第一次了解系统**：[architecture.md](architecture.md) → [events.md](events.md) → [data-model.md](data-model.md) → [检测与降噪主链路](../03-detection/pipeline.md) → [AI 事件研判](../03-detection/triage.md)。
2. **写或改检测规则**：[events.md](events.md)（字段与 class_uid）→ [Sigma 规则引擎与规则体系](../03-detection/sigma.md) → [时序检测](../03-detection/temporal.md) → [检测证据与验证边界](../03-detection/evidence.md)。
3. **改采集端或事件格式**：[events.md](events.md)（raw schema 与实体标识）→ [端点采集 agent](../02-collection/agent.md) / [流量探针 sensor](../02-collection/sensor.md) → [检测与降噪主链路](../03-detection/pipeline.md)。
4. **查事件、告警与存储**：[events.md](events.md) → [data-model.md](data-model.md) → [REST API 参考](../07-platform/api.md) → [事件按天分区](../07-platform/partitioning.md) / [冷归档](../07-platform/archive.md)。
5. **部署、运维与排障**：[部署与使用手册](../deployment.md) → [服务端运行时与启动装配](runtime.md) → [队列、集群与可观测性](../07-platform/cluster.md) → [认证、RBAC、审计与平台自保](../07-platform/security.md)。

## 相关链接

- [文档总索引](../README.md) · [安装](../install.md) · [部署与使用手册](../deployment.md)
- [项目 README](../../README.md) · [AGENTS.md](../../AGENTS.md) · [CHANGELOG.md](../../CHANGELOG.md) · [ARCH.md](../../ARCH.md)（目标架构讨论稿，不代表当前实现）
- [术语与速查](glossary.md)

## 源码地图

| 入口 | 职责与行号 |
|---|---|
| `server/main.go:136`、`server/main.go:291`、`server/main.go:1297` | `main()` 启动装配、HTTP `:8080`、gRPC `:8081` |
| `server/main.go:491` | `leaderLeases = 35`（单活任务数） |
| `server/internal/ingest/processor.go:105` | `ProcessBatch` 单事务事件处理 |
| `server/internal/eventbus/bus.go:83`、`server/internal/eventbus/bus.go:115` | 单机直连 `NewDirect` 与 JetStream `NewJetStream` |
| `server/internal/cluster/leader.go:38` | `RunLeader` 单活租约 |
| `server/internal/eventpart/schema.go:59` | `Migrate` 分区表迁移 |
| `server/internal/sigma/engine.go:468` | `LoadDir` 加载 Sigma 规则目录 |
| `server/internal/triage/engine.go:146`、`server/internal/triage/engine.go:385` | 研判循环 `Run` 与单 incident 研判 `triageOne` |
| `server/internal/correlate/engine.go:57` | 关联引擎循环 `Engine.Run` |
| `server/internal/containment/containment.go:114` | 自主响应循环 `Engine.Run` |
| `server/internal/response/hub.go:62`、`server/internal/response/sign.go:55` | 响应 Hub 与指令签名 `seal` |
| `server/internal/airuntime/runtime.go:195` | `New` 构造进程内 AI 运行时 |
| `server/internal/assetmap/engine.go:57` | 资产图谱循环 `Engine.Run` |
| `server/internal/api/api.go:136` | `Handler` REST 路由装配 |
| `server/internal/grpcsvc/agent.go:30` | gRPC 接入 `Server` |
| `proto/agent.proto:9`、`proto/sensor.proto:10` | `AgentService`、`SensorService` 契约 |
| `agent/src/main.rs:36`、`sensor/src/main.rs:67` | agent / sensor 进程入口 |
| `web/src/main.tsx`、`web/src/App.tsx` | 控制台入口与路由 |
