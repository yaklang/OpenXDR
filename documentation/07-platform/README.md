# 平台、接口与运维

本分部覆盖 OpenXDR 服务端面向外部的接口面与日常运维面：控制台 REST API 与 RBAC、外部系统集成、认证/审计/平台自保、事件队列与集群、`events` 分区与冷归档、管理控制台前端，以及规则/验证/命令行工具/CI 与发版流程。它回答「谁能调什么接口、数据存在哪、进程怎么跑起来、坏了怎么查、代码怎么改怎么发」；单个检测与响应子系统的内部机制由 02–06 分部展开。

> 基线：v0.7.0（2026-12-16），以当前代码为准。返回 [文档总索引](../README.md)。相关：[安装](../install.md)、[部署与使用手册](../deployment.md)。

## 本节文档

| 文档 | 讲什么 | 什么时候读 |
|---|---|---|
| [REST API 参考](api.md) | `:8080` 控制台 REST API 全量端点：路由装配与免登录前缀、认证与最低角色、按功能域（事件/告警、incident、资产、规则、响应、AI、欺骗、用户等）的路径/参数/响应、对接示例、失败策略与限制 | 对接控制台接口或写自动化脚本；排查 401/403/405/409；新增端点前 |
| [外部系统集成](integrations.md) | 集成身份与 Bearer Token、`/api/integration/v1` 全端点（资产、事件、工单回写、resolution、flows、suricata、av、events、intents）、事件订阅游标与可靠投递、出站白名单、flowinput（ntopng/nProbe）、资产导出、OpenAPI 契约与差异 | 接第三方 SOAR/SIEM/工单；配置集成 Token 或订阅；排查出站被拒 |
| [编写连接器](connector-guide.md)（英文） | 把第三方产品的检测与遥测以 OCSF 1.10.0 子集送进来：前置条件、可直接运行的示例、字段、归属、重传、限额与错误处理、升级回退、自查清单 | 写或接入第三方连接器 |
| [认证、RBAC、审计与平台自保](security.md) | 会话 cookie 与 CSRF、登录限速、路径级 RBAC 与组角色、操作审计与 HMAC 哈希链防篡改（链密钥由 Ed25519 签名私钥派生）、`selfwatch` 平台自监控、夜间 `maintenance`、`realip` 地址还原、`clockskew`、`redact` 脱敏、主密钥与加密落库、外部情报查询边界 | 改认证/权限/审计；做安全加固或审计追溯；排查登录、403 或审计链校验失败 |
| [队列、集群与可观测性](cluster.md) | `eventbus` 单机直连与 NATS JetStream 分片队列、幂等与重试、故障恢复、`cluster.RunLeader` advisory lock 单活租约与选主瞬断、Prometheus 指标与 `/metrics`、`/healthz` 与 `/readyz`、告警与 HA 拓扑（见 [deploy/ha/README.md](../../deploy/ha/README.md)） | 多节点部署或扩容；排查事件积压、重复处理、单活任务双跑、指标缺失 |
| [events 按天分区](partitioning.md) | `events` 按 UTC 日范围分区、主键与索引、ent 自动迁移共存、触发器替代外键、预建/退役/重建、关键词检索索引 `eventsearch`、老库在线迁移 `cmd/eventpartition`、Patroni 执行步骤与回滚 | 改 `events` 表结构或保留期；迁移老库；排查查询不走分区裁剪 |
| [冷归档](archive.md) | 冷块编解码与三张表、影子归档与逐事件对拍、冷热读取与覆盖缺口、按 ID 定位物化、单日切换/恢复与 P4 闸门、派生状态决策表、`EVENT_ARCHIVE_DEDUP` 重传判重、CLI 与环境变量 | 需要超保留期取证或还原；运维 `cmd/eventarchive`；排查冷热查询不一致 |
| [管理控制台](console.md) | `web/` React 19 + TS + Vite + antd 6 架构、路由与页面全表、布局导航、悬浮 Copilot、`api.ts` 约定、i18n、主题、首次引导、构建/nginx/开发代理、`pages/` 主页 | 改前端页面或路由；排查控制台白屏、代理或构建问题 |
| [规则、验证、工具与发版](tooling.md) | 仓库顶层结构、`rules/` 与 `validation/` 体系、`server/cmd` 22 个工具、本地构建与测试命令、CI 关卡与 Release 流水线、容器编排、开发约定 | 写规则或跑验证；发版；新成员上手构建与 CI |
| [匿名使用遥测](telemetry.md) | 可选的使用数据上传：默认关、按层勾选、整装级 + admin 同意、七层载荷（画像/检测/响应/采集/AI 用量/结构化样本/脱敏文本样本）、分桶与假名化、22 条文本清洗与自检、`telemetry_uploads`、单活上传循环、自建接收端 `cmd/telemetryd`、环境变量与控制台 | 审计产品行为、误报漏报与采集健康；启用或撤销遥测；自建接收端；改 `telemetry/` 或 `api/telemetry.go` |
| [文档维护与同步更新](doc-maintenance.md) | 改代码时哪些文档必须同步：改动 → 文档映射表、行号漂移处理、校验脚本 `documentation/tools/check_docs.py` 用法、PR 清单 | 改任何代码/配置/接口/界面/CI 前；PR 提交前 |

## 本域源码地图

| 路径 | 职责 |
|---|---|
| `server/main.go` | 进程入口与装配：`main()`（`server/main.go:136`）、`HTTP_ADDR` 默认 `:8080`（`server/main.go:291`）、`GRPC_ADDR` 默认 `:8081`（`server/main.go:1294`）、路由与中间件挂接（`server/main.go:474`）、`publicMux` 免登录前缀与 `/metrics` `/healthz` `/readyz`（`server/main.go:1575`、`server/main.go:1613-1619`）、`startEventBus` 与 `NATS_URL`（`server/main.go:1136`、`server/main.go:1170`）、`EVENT_ARCHIVE_DEDUP`（`server/main.go:1150`） |
| `server/internal/api/` | REST 路由装配 `Handler`（`server/internal/api/api.go:136`）与 81 个非测试 Go 源文件按域拆分（另有 `api.go` 路由装配） |
| `server/internal/auth/` | 会话认证、CSRF、登录限速、RBAC：`Middleware`（`server/internal/auth/auth.go:182`）、`Allowed`（`server/internal/auth/auth.go:123`）、`Bootstrap`（`server/internal/auth/auth.go:154`） |
| `server/internal/audit/`、`auditchain/` | 操作审计 `Log`（`server/internal/audit/audit.go:30`）；审计哈希链封存与 `Verify`（`server/internal/auditchain/auditchain.go:168`） |
| `server/internal/selfwatch/`、`maintenance/`、`realip/`、`clockskew/`、`redact/` | 平台自监控 `Watch.Run`（`server/internal/selfwatch/selfwatch.go:56`）；夜间维护 `Runner.Run`（`server/internal/maintenance/maintenance.go:180`）；客户端地址还原 `Middleware`（`server/internal/realip/realip.go:42`）；数据库时钟 `DBNow`（`server/internal/clockskew/clockskew.go:28`）；凭据脱敏 `String`（`server/internal/redact/redact.go:31`） |
| `server/internal/eventbus/`、`cluster/`、`telemetry/`、`natsretry/`、`worklimit/` | 队列：`NewDirect`（`server/internal/eventbus/bus.go:83`）与 `NewJetStream`（`server/internal/eventbus/bus.go:115`）；单活租约 `RunLeader`（`server/internal/cluster/leader.go:38`）；指标 `Handler`（`server/internal/telemetry/metrics.go:112`）；NATS 选主瞬断重试与并发限流 |
| `server/internal/telemetry/payload/`、`upload/`、`server/internal/api/telemetry.go`、`server/cmd/telemetryd/` | 匿名遥测：载荷类型、分桶、假名化、`ScrubText`、`SelfScan`、`Validate` 与内嵌 JSON Schema（`server/internal/telemetry/payload/`）；设置存储与盐、按层采集、抽样封顶、上传、leader 循环、`telemetry_uploads` 建表、撤销（`server/internal/telemetry/upload/`）；控制台设置接口与审计（`server/internal/api/telemetry.go`）；自建接收端 `telemetryd`（`server/cmd/telemetryd/`）；详见 [匿名使用遥测](telemetry.md) |
| `server/internal/eventpart/`、`eventsearch/`、`eventarchive/`、`janitor/` | `events` 分区与在线迁移 `Migrate`（`server/internal/eventpart/schema.go:59`）；关键词检索 `Search`（`server/internal/eventsearch/search.go:29`）与 `Ensure`（`server/internal/eventsearch/eventsearch.go:45`）；冷归档 `Shadow`（`server/internal/eventarchive/shadow.go:44`）、`Query`（`server/internal/eventarchive/query.go:128`）、`Swap`（`server/internal/eventarchive/swap.go:143`）；保留期编排 |
| `server/internal/integration/`、`flowinput/`、`incidentstate/`、`threatbook/`、`ipdb/`、`hostimport/` | 集成服务 `Handler`（`server/internal/integration/service.go:158`）与 `/api/integration/v1` 路由（`server/internal/integration/service.go:160-172`，含 `/av/events` 与 `/av/rules`，`server/internal/integration/service.go:167-168`）；流量归一化 `Parse`（`server/internal/flowinput/flow.go:35`）；incident 状态事件 `Record`（`server/internal/incidentstate/events.go:40`）；微步查询 `Query`（`server/internal/threatbook/client.go:49`）；离线 IP 库；主机文档导入与凭据加密 `Vault`（`server/internal/hostimport/vault.go:21`） |
| `server/internal/feishuapproval/` | 飞书审批通知接线 `ApprovalNotifier`（`server/internal/feishuapproval/notify.go:22`） |
| `server/cmd/eventpartition/`、`eventarchive/`、`signrelease/`、`telemetryd/` 等 | 命令行：分区迁移 `main`（`server/cmd/eventpartition/main.go:31`）、冷归档 `main`（`server/cmd/eventarchive/main.go:44`）、安装包签名 `main`（`server/cmd/signrelease/main.go:32`）、遥测接收端 `telemetryd`；全部工具见 [工具与发版](tooling.md) |
| `web/` | 管理控制台：入口 `web/src/main.tsx`、路由 `createBrowserRouter`（`web/src/App.tsx:84`）、`App`（`web/src/App.tsx:134`）、接口封装 `web/src/api.ts`（`fetch` 示例 `web/src/api.ts:182`）、`web/src/pages/`（29 个页面 `.tsx` 文件，另有 `TasksPage.module.css`）、`web/Dockerfile` |
| `documentation/openapi/integration-v1.yaml`、`.github/workflows/`、`deploy/` | 集成 OpenAPI 契约；CI（`.github/workflows/ci.yml:115` 起 server 等 job）与 Release（`.github/workflows/release.yml:1`）；HA 与编排脚本（[deploy/ha/README.md](../../deploy/ha/README.md)） |

## 边界与相邻分部

本分部只写**对外接口、平台基础设施与运维/工程流程**；不写检测算法、采集端内部机制与 AI 提示/工具实现。

| 主题 | 归属 |
|---|---|
| 系统架构总览、服务启动装配与全部单活任务、事件模型与 class_uid、数据表全貌 | [01-overview](../01-overview/README.md)：[架构](../01-overview/architecture.md)、[运行时](../01-overview/runtime.md)、[事件模型](../01-overview/events.md)、[数据模型](../01-overview/data-model.md) |
| 采集端 agent / sensor、接入注册与证书、Suricata 采集侧、主机导入与 SSH 纳管 | [02-collection](../02-collection/README.md)：[agent](../02-collection/agent.md)、[sensor](../02-collection/sensor.md)、[enrollment](../02-collection/enrollment.md)、[suricata](../02-collection/suricata.md) |
| 检测与降噪主链路、Sigma/时序/关联/抑制/研判/结案/通知 | [03-detection](../03-detection/README.md)：[主链路](../03-detection/pipeline.md)、[研判](../03-detection/triage.md) |
| AI 运行时、Copilot 会话与工具、命令闸门与审批（含飞书私聊审批）、自治总控 | [04-ai](../04-ai/README.md)：[运行时](../04-ai/runtime.md)、[Copilot](../04-ai/copilot.md)、[命令闸门](../04-ai/command-gate.md) |
| 响应处置指令与签名、效果复核、已遏制威胁结案 | [05-response](../05-response/README.md)：[自主响应](../05-response/autonomous-response.md)、[复核](../05-response/verification.md) |
| 资产图谱、身份来源、软件漏洞（OSV 同步细节）、外部变更与生命周期 | [06-assets](../06-assets/README.md)：[资产图谱](../06-assets/asset-map.md)、[身份](../06-assets/identity.md)、[漏洞](../06-assets/vulns.md) |
| 诱饵与独立欺骗引擎（DYGK） | [08-deception](../08-deception/README.md) |
| 历史设计稿与验收记录 | [09-history](../09-history/README.md) |
| 安装、升级与日常部署操作步骤 | [安装](../install.md)、[部署与使用手册](../deployment.md) |

## 阅读顺序建议

1. **对接 API 或写集成**：[REST API 参考](api.md) 的「总体约定」→ [认证、RBAC 与审计](security.md)（Token/角色/审计）→ [外部系统集成](integrations.md) → [编写连接器](connector-guide.md)（要写入事件时）→ OpenAPI 契约 [integration-v1.yaml](../openapi/integration-v1.yaml)。
2. **部署、扩容与运维排障**：[部署与使用手册](../deployment.md) → [队列、集群与可观测性](cluster.md) → [events 按天分区](partitioning.md) → [冷归档](archive.md)；生产拓扑与备份见 [deploy/ha/README.md](../../deploy/ha/README.md)。
3. **改控制台页面**：[管理控制台](console.md) → [REST API 参考](api.md) → [认证与安全](security.md)；本地约定见 [web/README.md](../../web/README.md)。
4. **安全加固与审计追溯**：[认证、RBAC、审计与平台自保](security.md) → [REST API 参考](api.md) 的「用户、审计与入职」→ [外部系统集成](integrations.md) 的「出站白名单与地址校验」。
5. **写规则、跑验证、发版**：[规则、验证、工具与发版](tooling.md) → [Sigma 规则引擎与规则体系](../03-detection/sigma.md) → [检测证据与验证边界](../03-detection/evidence.md)。

## 相关链接

- [文档总索引](../README.md)
- [安装](../install.md)
- [部署与使用手册](../deployment.md)
- [AGENTS.md](../../AGENTS.md)（构建、测试与 CI 约定）
