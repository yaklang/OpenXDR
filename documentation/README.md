# OpenXDR 文档

OpenXDR 是开源的 XDR 平台（EDR + SIEM + 全流量分析），核心理念是「一万条告警进，三个真事件出」：
agent 与流量探针把事件送入 server，经确定性检测、降噪、关联收敛成 incident，再由 AI 研判、自主响应与复核结案。
本目录是 OpenXDR 的新文档系统（v2 编号分部），面向平台使用者、集成方和接手开发的工程师（人或 AI）；
关键结论以当前源码为依据，并标注 `完整仓库相对路径:行号`。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[install.md](install.md)、[deployment.md](deployment.md)、[AGENTS.md](../AGENTS.md)、[CHANGELOG](../CHANGELOG.md)。

## 1. 入口与根级文档

| 文档 | 内容 | 什么时候读 |
|---|---|---|
| [install.md](install.md) | 一行安装：准备、安装、核对、接上 AI 与主机、升级备份、常见问题；同时写给人和 AI agent | 第一次安装、升级 |
| [deployment.md](deployment.md) | 部署与使用手册：启动、接入主机、日志与情报、抑制与处置、mTLS、配置项全表、外部系统集成 API | 部署、接入主机、查配置项 |
| [AGENTS.md](../AGENTS.md) | AI 编码代理工作指南：架构与运行时、构建与测试命令、CI 关卡、代码组织、开发约定、安全注意事项 | 用 AI 改代码前；新成员查构建与约定 |
| [CHANGELOG.md](../CHANGELOG.md) | 版本变更与升级前注意事项（v0.7.0 条目见 `CHANGELOG.md:48`） | 升级前、查某版本变化 |
| [ARCH.md](../ARCH.md) | 目标架构讨论稿（`ARCH.md:1`）：Redis/MQ、多网关等演进方向，**不代表当前实现** | 了解演进方向；不要当现状引用 |

## 2. 写作约定

- **以代码为准**：写结论前读源码确认，关键结论标 `路径:行号`（如 `server/internal/ingest/processor.go:54`），能写函数名时一并写。
- **区分实现与设计**：已接线运行的写「已实现」，只有设计稿/实验的写「设计/实验」；当前实现是 NATS JetStream + PostgreSQL（`server/internal/eventbus/bus.go:115`、`server/main.go:148`），不是 `ARCH.md` 的目标形态。
- **失败策略**：拿不准就拒绝或降级，绝不静默产出错误数据；文档写清边界、默认值与失败路径。
- **不猜测**：拿不准的行为写「（未验证）」；实现变更时同步更新文档。
- **链接**：只链 `documentation/` 路径与仓库真实文件；历史稿在 `09-history/`，正文不引用已删除的旧 `docs/` 目录。
- **改代码就同步文档**：行为、配置、接口、界面或 CI 变化须在同一 PR 更新对应篇目；改动 → 文档映射、行号漂移处理与校验脚本见 [07-platform/doc-maintenance.md](07-platform/doc-maintenance.md)。

## 3. 系统速览（速查）

| 组件 | 技术栈与规模 | 源码 |
|---|---|---|
| server | Go 1.26.0（`server/go.mod:3`）、Ent ORM 0.14.6（`server/go.mod:7`）、Solaris Go SDK v2.0.1（`server/go.mod:8`）；91 个 `internal` 包（`documentation/01-overview/architecture.md:165`）、35 个单活任务（`server/main.go:491`） | `server/` |
| 接入端口 | HTTP `:8080`（`HTTP_ADDR`，`server/main.go:291`）、gRPC `:8081`（`GRPC_ADDR`，`server/main.go:1297`）、syslog 需配 `SYSLOG_ADDR`（`server/main.go:1287`，未配则告警不启用，`server/internal/syslog/server.go:74`） | `server/main.go` |
| agent / sensor | Rust edition 2024（`agent/Cargo.toml:4`、`sensor/Cargo.toml:4`）；eBPF/AF_XDP 为可选特性 | `agent/`、`sensor/` |
| web | React 19.2 + antd 6.6 + react-router 8.4 + TypeScript 6 + Vite 8（`web/package.json:19`、`web/package.json:16`、`web/package.json:22`、`web/package.json:34`、`web/package.json:35`） | `web/` |
| 数据 | 52 个 Ent schema 文件、69 个 Ent 实体（`documentation/01-overview/data-model.md:43`）；UUID 主键默认 v7（`server/ent/schema/asset.go:13`）；events 按天分区由 `eventpart` 维护（`server/internal/eventpart/schema.go:40`） | `server/ent/schema/`、`server/internal/eventpart/` |
| 规则与工具 | `rules/`（内置 + `sigmahq/`、`falco/`、`signals/`、`benign-chains/`）、`temporal-rules/`、`validation/`；`server/cmd/` 22 个工具（`sigmacheck`、`detectcheck`、`backtest`、`eventpartition`、`eventarchive`、`sandboxd`、`avscanner`、`telemetryd` 等） | `rules/`、`server/cmd/` |
| 默认值 | `RETENTION_DAYS` 默认 30（`deploy/install/docker-compose.yml:100`）；当前版本 v0.7.0（`README.md:80`） | `deploy/install/` |

## 4. 文档地图

九个编号分部各有 `README.md` 导航页（本节文档表、本域源码地图、边界与相邻分部、阅读顺序）；
各分部标题即链接到该分部 README。

### [01-overview — 总览](01-overview/README.md)
| 文档 | 内容 | 什么时候读 |
|---|---|---|
| [architecture.md](01-overview/architecture.md) | 系统架构总览：组件与端口、端到端数据流、降噪链路、关键设计决策、身份与安全边界、完整模块地图 | 第一次了解系统；跨模块改动前 |
| [runtime.md](01-overview/runtime.md) | 服务端运行时与启动装配：`main.go` 启动顺序、`start*` 函数、35 个 `cluster.RunLeader` 单活任务、HTTP/gRPC/syslog 路由装配、健康与指标、优雅退出、eventbus、cluster 租约、telemetry | 改 server 启动、后台任务或接入层前 |
| [events.md](01-overview/events.md) | 事件模型参考：OCSF 风格事件与 class_uid 总表、各类事件字段 schema、实体标识、gRPC 契约、flow/syslog/Suricata 事件 | 写/改检测规则；改事件格式；写查询 |
| [data-model.md](01-overview/data-model.md) | 数据模型与存储：69 个 Ent 实体、原生 SQL 表（events 分区表、`alert_dedup_state` 等）、索引、生命周期、迁移 | 改表结构、写查询、理解数据生命周期 |
| [glossary.md](01-overview/glossary.md) | 术语与速查：核心概念、缩写、class_uid / 端口 / 数据表速查 | 第一次读文档；对齐概念 |

### [02-collection — 采集与接入](02-collection/README.md)
| 文档 | 内容 | 什么时候读 |
|---|---|---|
| [agent.md](02-collection/agent.md) | 端点采集 agent：注册与上报、spool、健康、升级、Linux/Windows 采集路径与降级链、配置开关全表、主机资源指标、容器归属 | 改 `agent/`；评估采集覆盖面 |
| [sensor.md](02-collection/sensor.md) | 流量探针 sensor：AF_PACKET / AF_XDP / Packet Monitor、流聚合老化、DNS/TLS/JA3/HTTP/证书解析、上报压缩 | 改 `sensor/`；评估流量分析覆盖面 |
| [enrollment.md](02-collection/enrollment.md) | 主机在线接入：enroll 令牌、一行安装、mTLS 证书签发、hostimport 文档导入与凭据加密、sshkeys、安装包发布签名 | 纳管主机；导入含密码或私钥的文档 |
| [suricata.md](02-collection/suricata.md) | Suricata EVE alert 接入：来源密钥、资产归属、重传、导入与验证 | 接入外部网络检测告警 |

### [03-detection — 检测、降噪与研判](03-detection/README.md)
| 文档 | 内容 | 什么时候读 |
|---|---|---|
| [pipeline.md](03-detection/pipeline.md) | 检测与降噪主链路：接入→信封→幂等→Sigma/情报→抑制→去重→告警→异步循环、各接入路径差异、合成告警源、状态机、server 环境变量全清单 | 改检测链路前 |
| [sigma.md](03-detection/sigma.md) | Sigma 规则引擎与规则体系：修饰符/条件/字段映射能力边界、求值与热重载、Overlay 自定义规则、规则目录、ATT&CK 映射、sigmacheck | 写规则、改 sigma 引擎 |
| [temporal.md](03-detection/temporal.md) | 时序检测：计数与序列规则、加载约束、求值与存储、信号规则、回测、缺口查询、不可变版本目录发布 | 写时序规则；改 temporal |
| [correlation.md](03-detection/correlation.md) | 关联引擎与跨主机攻击：进程血缘、时间窗、横向、复发、资产+容器、Suricata、连接横向、跨主机分桶 | 改关联逻辑前 |
| [suppress.md](03-detection/suppress.md) | 误报抑制与良性链：条件抑制、内置良性链、fpstats 草案、suppressreview AI 审计员、suppressclose 回溯结案 | 改抑制或误报统计流程 |
| [behavior.md](03-detection/behavior.md) | 行为基线检测：UEBA 首次出现、beacon 外联心跳、automation 已知自动化、cmdorigin 平台指令、liveness 失联、容器健康检查 | 改行为基线或旁路检测 |
| [triage.md](03-detection/triage.md) | AI 事件研判：两阶段研判、证据完整度门禁、只读调查工具、对抗复核、修订链、`triage_runs`、优先级队列、失败策略 | 改 triage/研判逻辑 |
| [closure.md](03-detection/closure.md) | 复核口径与自动结案：review 统一口径、良性结案、认证未得手 attemptoutcome、已遏制结案门禁、人工接管、新证据重开 | 改自动结案或复核口径 |
| [notify.md](03-detection/notify.md) | 通知与待复核汇总：Webhook 格式、通知条件与重试、通知健康、待复核口径 | 改通知或汇总 |
| [av.md](03-detection/av.md) | 文件检测与 AV 接入：文件活动 SHA-256/TLSH、`scan_file` 本机扫描、集中扫描节点 `avscanner`、AV 集成 API 与告警、TLSH 模糊哈希与白名单、确认写入 IOC、AV 规则下发、VirusTotal 文件查询 | 接入 AV 扫描节点；查文件哈希情报；改 AV 规则或 `scan_file` |
| [evidence.md](03-detection/evidence.md) | 检测证据与验证边界：补充规则依赖事件、同源 IP、Sysmon/NTLM/auditd 证据前提与已知缺口 | 启用新增检测或核对事件输入 |

### [04-ai — AI 运行时与自治](04-ai/README.md)
| 文档 | 内容 | 什么时候读 |
|---|---|---|
| [runtime.md](04-ai/runtime.md) | AI 运行时：进程内 Solaris Go SDK、会话与轮次、跨节点路由、SSE 遥测、模型配置与多模型容灾、aiskills、queryrole、aijob、AI 环境变量 | 配置 AI；改 `airuntime`、`aiskills`、`aiconf`、`modelroute` |
| [copilot.md](04-ai/copilot.md) | Orchestrator Copilot 与会话：工具路由、预算、findings 与有限修复、预设任务、报告、离线沙箱、eventai、长期记忆 | 改 Copilot、定时任务、待办、修复、沙箱或报告 |
| [command-gate.md](04-ai/command-gate.md) | 命令执行闸门与审批：组权限与命令名单、硬拒绝清单、冷却期、AI 审计员 commandreview、人工审批、飞书私聊审批、审计 | 改 exec 权限、审批或飞书审批 |
| [autonomy-controller.md](04-ai/autonomy-controller.md) | 自治总控：权威事实 facts、运维意图、常设规矩 standingrules、提问协议 questions、长期记忆 memories | 改事实、规矩或提问协议 |

### [05-response — 响应与处置](05-response/README.md)
| 文档 | 内容 | 什么时候读 |
|---|---|---|
| [autonomous-response.md](05-response/autonomous-response.md) | 自主响应与响应处置：指令协议与 agent respond、Ed25519 签名、Hub、快路径/慢路径分级处置、租约 TTL、熔断、边界网关、SSO 停用、闸门与配置总表 | 改自动响应、处置指令或控制面安全前 |
| [verification.md](05-response/verification.md) | 响应效果复核：人工/系统/AI 核验、来源分离、证据边界、API 与权限 | 改处置回执、效果核验或相关 API |
| [contained-closure.md](05-response/contained-closure.md) | 已遏制威胁结案：结案门禁、独立复核、人工接管与锁定、新证据重开、处置租约独立 | 改已遏制结案门禁或评估结案边界 |

### [06-assets — 资产、身份、漏洞与变更](06-assets/README.md)
| 文档 | 内容 | 什么时候读 |
|---|---|---|
| [asset-map.md](06-assets/asset-map.md) | 资产图谱与攻击面：设备清单物化、依赖边、区域与暴露判定、风险分、AI 标注、graphqueue、离线归属库、接口 | 看资产关系与暴露面；改 `assetmap` 或 agent inventory |
| [identity.md](06-assets/identity.md) | 身份来源与关联：Linux/Windows 登录归一化、本地账号快照、全局身份图、目录同步（Keycloak/Entra/Authentik/AD-LDAP）、sshkeys | 接入身份来源；改 `identity` |
| [vulns.md](06-assets/vulns.md) | 软件漏洞：软件清单、OSV 同步、版本比较、暴露服务标注、限制 | 看主机漏洞；改 `vuln` 或 agent 软件清单 |
| [changes.md](06-assets/changes.md) | 外部变更记录与资产生命周期：GitHub 变更源同步与匹配、assetretire 退役/卸载/停机保留、主机资源指标视图 | 接外部变更源、管理资产下线 |

### [07-platform — 平台、接口与运维](07-platform/README.md)
| 文档 | 内容 | 什么时候读 |
|---|---|---|
| [api.md](07-platform/api.md) | REST API 参考：认证与 RBAC、按域分组的全量端点、参数/响应、权限、错误、外部只读 API、对接示例 | 对接外部系统；改 `server/internal/api` |
| [integrations.md](07-platform/integrations.md) | 外部系统集成：集成身份与 Token、`/api/integration/v1` 全端点、资产导出、事件订阅与游标、工单回写、ntopng/nProbe flowinput、OpenAPI 契约 | 对接 CMDB、工单、流量源 |
| [connector-guide.md](07-platform/connector-guide.md) | 编写连接器（英文）：OCSF 1.10.0 事件写入的示例、字段、重传、限额与错误处理 | 把第三方产品的检测与遥测送进来 |
| [security.md](07-platform/security.md) | 认证、RBAC、审计与平台自保：会话/CSRF/限速、audit 与防篡改审计链、selfwatch、maintenance、realip、凭据与外部查询边界 | 改认证、审计或平台安全 |
| [cluster.md](07-platform/cluster.md) | 队列、集群与可观测性：JetStream 分片与幂等、故障恢复、advisory lease 单活、Prometheus 指标、HA 拓扑 | 部署多节点；排查积压、重投与节点故障 |
| [partitioning.md](07-platform/partitioning.md) | events 按天分区：主键与引用、ent 共存、预建与退役、在线迁移与回滚、关键词检索索引 | 改 events 表结构或保留期；执行分区迁移 |
| [archive.md](07-platform/archive.md) | 冷归档：冷块格式、影子归档、冷热读取、按 ID 定位、单日切换闸门与恢复、生命周期、CLI 速查 | 归档/切换/恢复操作；容量与保留规划；改冷归档代码 |
| [console.md](07-platform/console.md) | 管理控制台：技术栈、路由与页面清单、布局与导航、Copilot 悬浮入口、i18n、API 客户端、主题、首次引导 | 改 `web/` |
| [telemetry.md](07-platform/telemetry.md) | 匿名使用遥测：默认关闭、按层勾选、整装级 + admin 同意、七层载荷、分桶与假名化、文本清洗与自检、`telemetry_uploads`、单活上传循环、`cmd/telemetryd`、控制台与配置 | 启用或撤销遥测；自建接收端；改 `telemetry/` 或遥测接口 |
| [tooling.md](07-platform/tooling.md) | 规则、验证、工具与发版：`rules/` 与 `validation/` 体系、`server/cmd` 工具、构建与测试命令、CI 关卡、release 流程、部署目录与容器 | 贡献代码/规则、发版、跑验证 |
| [doc-maintenance.md](07-platform/doc-maintenance.md) | 文档维护与同步更新：改动 → 文档映射表、改文档步骤、行号漂移处理、校验脚本 `documentation/tools/check_docs.py`、PR 清单 | 改代码/配置/接口/界面/CI 前；PR 提交前 |

### [08-deception — 诱饵防御](08-deception/README.md)
| 文档 | 内容 | 什么时候读 |
|---|---|---|
| [ssh-decoy.md](08-deception/ssh-decoy.md) | SSH 诱饵：独立服务、Banner、标记核实、事件与运行策略、实验边界 | 做授权诱骗实验；改 `sshdecoy` |
| [multi-carrier-decoys.md](08-deception/multi-carrier-decoys.md) | 多载体诱饵：载体登记、HTTP/HTML、文件打开监视、模拟 Shell、认证事件回传、控制台远程安装 | 布放与验收通用诱饵 |
| [decoy-defense.md](08-deception/decoy-defense.md) | 三层诱饵防御：策略来源、暂停注入、输出填充、事件契约、接入边界 | 开发/验收三层诱饵防御 |
| [engine.md](08-deception/engine.md) | 独立欺骗引擎（DYGK）：版本化协议、原生/SSH runner、SDK、远程安装与升级、`integrations/dygk` | 部署或更新 DYGK 与原生诱饵运行包 |

### [09-history — 历史与实验记录](09-history/README.md)
| 文档 | 内容 | 什么时候读 |
|---|---|---|
| [roadmap.md](09-history/roadmap.md) | 路线图与各方向实现/部署/验收状态、当前优先级与完成条件 | 决定「接下来做什么」之前 |
| [ai-native.md](09-history/ai-native.md) | AI 原生架构早期设计稿（历史参考；现行以 [04-ai/runtime.md](04-ai/runtime.md) 为准） | 了解早期 AI 原生演进背景 |
| [xdr-foundations.md](09-history/xdr-foundations.md) | XDR 基础能力补齐阶段汇总：采集可靠性、跨事件检测、身份关联与响应闭环边界 | 核对基础能力实现与验收边界 |
| [ingestion-capacity.md](09-history/ingestion-capacity.md) | 入库容量验证：有界 mTLS 合成流量、逐轮停止阈值与落库对账 | 扩大纳管或验证吞吐前 |
| [archive-rehearsal-2026-10-30.md](09-history/archive-rehearsal-2026-10-30.md) | 冷归档等规模演练记录（260 万行单日）：全链路耗时、空间账、Guard 反向验证 | 容量规划取数；换环境后对照重测 |
| [production-data-repair-20261030.md](09-history/production-data-repair-20261030.md) | 2026-10-30 生产数据修复记录 | 了解历史数据修复 |
| [ssh-decoy/ssh-decoy-evaluation.md](09-history/ssh-decoy/ssh-decoy-evaluation.md) | SSH 诱饵评估第 1 轮（及 round2–round10 共 10 篇） | 核对诱饵实验证据 |
| [attack-campaign-design.md](09-history/attack-campaign-design.md) | 跨主机攻击关联与升级设计（Prowl 跳板复盘、按实体分桶、横向、合成告警） | 了解关联机制取舍 |
| [autonomous-response-design.md](09-history/autonomous-response-design.md) | 自主响应与自身防护设计稿（分期、租约、熔断、指令签名） | 了解自主响应演进 |
| [autonomy-controller-design.md](09-history/autonomy-controller-design.md) | 自治总控设计稿（事实库、运维意图、常设规矩、提问协议；P3 待做） | 了解总控设计背景 |
| [contained-incident-closure.md](09-history/contained-incident-closure.md) | 已遏制事件自动结案设计要点 | 了解已遏制结案来源 |
| [deception-engine-design.md](09-history/deception-engine-design.md) | 与 DYGK 独立欺骗引擎接入设计稿（协议、迁移、升级） | 了解欺骗引擎演进 |
| [detection-evidence.md](09-history/detection-evidence.md) | 补充检测规则与证据采集（Sysmon/NTLM/auditd、来源 IP） | 了解补充规则来源 |
| [feishu-approvals.md](09-history/feishu-approvals.md) | 飞书私聊命令审批设计说明 | 了解飞书审批来源 |
| [model-fallback.md](09-history/model-fallback.md) | 多模型与备用 API 服务自动切换设计（冷却表已过时） | 了解模型容灾演进 |
| [open-integrations-design.md](09-history/open-integrations-design.md) | 资产导出与系统联动设计稿（集成身份、API、事件订阅、工单回写） | 了解集成设计背景 |

## 5. 按任务找文档

| 任务 | 先读 | 再读 | 参考 |
|---|---|---|---|
| 第一次了解系统 | [01-overview/architecture.md](01-overview/architecture.md) | [01-overview/events.md](01-overview/events.md)、[01-overview/runtime.md](01-overview/runtime.md) | [01-overview/glossary.md](01-overview/glossary.md)、[deployment.md](deployment.md) |
| 改采集端 | [02-collection/agent.md](02-collection/agent.md) 或 [02-collection/sensor.md](02-collection/sensor.md) | [01-overview/events.md](01-overview/events.md) | [03-detection/sigma.md](03-detection/sigma.md)、[07-platform/tooling.md](07-platform/tooling.md) |
| 写规则 | [01-overview/events.md](01-overview/events.md) | [03-detection/sigma.md](03-detection/sigma.md)、[03-detection/temporal.md](03-detection/temporal.md) | [03-detection/evidence.md](03-detection/evidence.md)、[07-platform/tooling.md](07-platform/tooling.md) |
| 改检测与研判 | [03-detection/pipeline.md](03-detection/pipeline.md) | [03-detection/sigma.md](03-detection/sigma.md)、[03-detection/correlation.md](03-detection/correlation.md)、[03-detection/triage.md](03-detection/triage.md) | [03-detection/suppress.md](03-detection/suppress.md)、[03-detection/behavior.md](03-detection/behavior.md)、[03-detection/closure.md](03-detection/closure.md) |
| 改 AI | [04-ai/runtime.md](04-ai/runtime.md) | [04-ai/copilot.md](04-ai/copilot.md)、[04-ai/command-gate.md](04-ai/command-gate.md) | [04-ai/autonomy-controller.md](04-ai/autonomy-controller.md)、[03-detection/triage.md](03-detection/triage.md) |
| 改处置 | [05-response/autonomous-response.md](05-response/autonomous-response.md) | [05-response/verification.md](05-response/verification.md) | [05-response/contained-closure.md](05-response/contained-closure.md)、[04-ai/command-gate.md](04-ai/command-gate.md) |
| 对接外部系统 | [07-platform/integrations.md](07-platform/integrations.md) | [07-platform/api.md](07-platform/api.md) | [02-collection/suricata.md](02-collection/suricata.md)、[06-assets/changes.md](06-assets/changes.md) |
| 部署与运维 | [install.md](install.md)、[deployment.md](deployment.md) | [07-platform/cluster.md](07-platform/cluster.md)、[07-platform/security.md](07-platform/security.md) | [07-platform/partitioning.md](07-platform/partitioning.md)、[07-platform/archive.md](07-platform/archive.md)、[06-assets/asset-map.md](06-assets/asset-map.md) |
| 做诱饵 | [08-deception/ssh-decoy.md](08-deception/ssh-decoy.md) | [08-deception/multi-carrier-decoys.md](08-deception/multi-carrier-decoys.md)、[08-deception/decoy-defense.md](08-deception/decoy-defense.md) | [08-deception/engine.md](08-deception/engine.md)、[../integrations/dygk/README.md](../integrations/dygk/README.md) |
| 查历史 | [09-history/roadmap.md](09-history/roadmap.md) | [09-history/xdr-foundations.md](09-history/xdr-foundations.md)、[09-history/ai-native.md](09-history/ai-native.md) | [09-history/ingestion-capacity.md](09-history/ingestion-capacity.md)、[09-history/archive-rehearsal-2026-10-30.md](09-history/archive-rehearsal-2026-10-30.md)、[09-history/ssh-decoy/ssh-decoy-evaluation.md](09-history/ssh-decoy/ssh-decoy-evaluation.md) |

## 6. 推荐阅读顺序

1. **新人上手**：本页 → [deployment.md](deployment.md) → [01-overview/architecture.md](01-overview/architecture.md) → [01-overview/events.md](01-overview/events.md) → [01-overview/runtime.md](01-overview/runtime.md)
2. **改采集端**：[02-collection/agent.md](02-collection/agent.md) / [02-collection/sensor.md](02-collection/sensor.md) → [01-overview/events.md](01-overview/events.md) → [03-detection/sigma.md](03-detection/sigma.md)
3. **写规则**：[01-overview/events.md](01-overview/events.md) → [03-detection/sigma.md](03-detection/sigma.md) → [03-detection/temporal.md](03-detection/temporal.md) → [07-platform/tooling.md](07-platform/tooling.md)
4. **改检测与研判**：[03-detection/pipeline.md](03-detection/pipeline.md) → [03-detection/correlation.md](03-detection/correlation.md) → [03-detection/triage.md](03-detection/triage.md) → [03-detection/closure.md](03-detection/closure.md)
5. **改 AI 与处置**：[04-ai/runtime.md](04-ai/runtime.md) → [04-ai/copilot.md](04-ai/copilot.md) → [04-ai/command-gate.md](04-ai/command-gate.md) → [05-response/autonomous-response.md](05-response/autonomous-response.md)
6. **部署与运维**：[install.md](install.md) → [deployment.md](deployment.md) → [07-platform/cluster.md](07-platform/cluster.md) → [07-platform/security.md](07-platform/security.md) → [07-platform/partitioning.md](07-platform/partitioning.md) / [07-platform/archive.md](07-platform/archive.md)

## 7. 文档与代码的对应关系

| 主题 | 文档 | 代码 |
|---|---|---|
| 系统总览与启动 | [01-overview/architecture.md](01-overview/architecture.md)、[01-overview/runtime.md](01-overview/runtime.md) | `server/main.go`、`server/internal/{cluster,eventbus,telemetry,worklimit,redact,natsretry}` |
| 端点采集 | [02-collection/agent.md](02-collection/agent.md) | `agent/src/`（`collector/`、`respond/`、`spool.rs`、`upgrade.rs`） |
| 流量探针 | [02-collection/sensor.md](02-collection/sensor.md) | `sensor/src/`（`capture/`、`decode.rs`、`flow.rs`、`x509.rs`） |
| 事件 schema 与契约 | [01-overview/events.md](01-overview/events.md) | `proto/`、`agent/src/collector/mod.rs`、`server/internal/grpcsvc/` |
| 数据模型与分区 | [01-overview/data-model.md](01-overview/data-model.md)、[07-platform/partitioning.md](07-platform/partitioning.md) | `server/ent/schema/`、`server/internal/{eventpart,eventsearch}`、`server/cmd/eventpartition` |
| 检测与降噪管线 | [03-detection/pipeline.md](03-detection/pipeline.md) | `server/internal/{ingest,sigma,customrule,intel,suppress,correlate,temporal,ueba,beacon,automation,cmdorigin}` |
| 文件检测与 AV | [03-detection/av.md](03-detection/av.md) | `server/internal/{av,vtlookup}`、`server/cmd/avscanner`、`server/internal/{intel,containment,suppressreview}`、`agent/src/respond/scan.rs`、`deploy/av/` |
| 研判与结案 | [03-detection/triage.md](03-detection/triage.md)、[03-detection/closure.md](03-detection/closure.md) | `server/internal/{triage,closurereview,attemptoutcome,review,suppressreview,suppressclose,fpstats,notify}` |
| AI 运行时与会话 | [04-ai/runtime.md](04-ai/runtime.md)、[04-ai/copilot.md](04-ai/copilot.md) | `server/internal/{airuntime,aiskills,aiconf,modelroute,agentchat,eventai,sandboxexec,schedule,report,findings,memories}` |
| 自治总控与命令闸门 | [04-ai/autonomy-controller.md](04-ai/autonomy-controller.md)、[04-ai/command-gate.md](04-ai/command-gate.md) | `server/internal/{facts,standingrules,questions,commandgate,commandreview,feishuapproval,repairpolicy,repaircmd}` |
| 响应处置 | [05-response/autonomous-response.md](05-response/autonomous-response.md)、[05-response/verification.md](05-response/verification.md) | `server/internal/{response,containment}`、`agent/src/respond/` |
| 资产、身份与漏洞 | [06-assets/asset-map.md](06-assets/asset-map.md)、[06-assets/identity.md](06-assets/identity.md)、[06-assets/vulns.md](06-assets/vulns.md) | `server/internal/{assetmap,graphqueue,identity,authentik,sshkeys,vuln,changerecords,assetretire,hostres}` |
| 接口与集成 | [07-platform/api.md](07-platform/api.md)、[07-platform/integrations.md](07-platform/integrations.md) | `server/internal/{api,auth,integration,flowinput}`、`documentation/openapi/integration-v1.yaml` |
| 安全、审计与集群 | [07-platform/security.md](07-platform/security.md)、[07-platform/cluster.md](07-platform/cluster.md) | `server/internal/{auth,audit,auditchain,selfwatch,maintenance,cluster}`、`deploy/ha/` |
| 冷归档与检索 | [07-platform/archive.md](07-platform/archive.md) | `server/internal/{eventarchive,eventsearch}`、`server/cmd/eventarchive` |
| 管理控制台 | [07-platform/console.md](07-platform/console.md) | `web/src/`（`pages/`、`components/`、`api.ts`、`i18n.tsx`） |
| 诱饵防御 | [08-deception/ssh-decoy.md](08-deception/ssh-decoy.md)、[08-deception/engine.md](08-deception/engine.md) | `server/internal/decoy`、`server/deception/`、`integrations/dygk/`、`agent/src/` |
| 配置项 | [deployment.md](deployment.md) 配置表、[03-detection/pipeline.md](03-detection/pipeline.md) 环境变量总表、[04-ai/runtime.md](04-ai/runtime.md) | `server/main.go` 与各包 `os.Getenv` |
| 文档维护 | [07-platform/doc-maintenance.md](07-platform/doc-maintenance.md)、[07-platform/tooling.md](07-platform/tooling.md)、`CONTRIBUTING.md`、`AGENTS.md` | `documentation/tools/check_docs.py`、`.github/workflows/ci.yml` 的 `docs` job |

## 8. 仓库其他位置的文档

- [deploy/ha/README.md](../deploy/ha/README.md)：跨宿主机高可用部署（Patroni + 三节点 JetStream + Keepalived VIP，`deploy/ha/README.md:1`）。
- [integrations/dygk/README.md](../integrations/dygk/README.md)：DYGK 独立欺骗引擎的启动、配置与升级（`integrations/dygk/README.md:1`）。
- [validation/README.md](../validation/README.md)：检测验证语料总览与 `detectcheck` 用法（`validation/README.md:1`）。
- [validation/replay/README.md](../validation/replay/README.md)：实机回放验证矩阵（`validation/replay/README.md:1`）。
- [deploy/sandbox/README.md](../deploy/sandbox/README.md)：离线数据处理沙箱 `sandboxd` 部署（`POST /exec`，`server/cmd/sandboxd/main.go:306`；`--network=none` 见 `server/cmd/sandboxd/main.go:155`）。
- [deploy/av/README.md](../deploy/av/README.md)：集中 AV 扫描节点（ClamAV + YARA）部署与一键编排（`deploy/av/README.md:18`）。
- [deploy/decoy/README.md](../deploy/decoy/README.md)：诱饵部署与验收说明。
- [deploy/install/RELEASE_NOTES.md](../deploy/install/RELEASE_NOTES.md)：发布说明与一行安装脚本。
- [deploy/install/docker-compose.yml](../deploy/install/docker-compose.yml)：单机编排与默认环境变量（如 `RETENTION_DAYS`，`deploy/install/docker-compose.yml:100`）。

## 9. 历史文档与旧版存档去向

旧版 `docs/`（v0.7.0 及之前）已整体删除：现行文档全部在 `documentation/` 按 01–09 编号分部组织。
其中 16 篇历史/实验记录与 9 篇设计稿保留原文迁入 [09-history/](09-history/README.md)（迁移时只修正链接），
其余已由新树对应篇目取代（旧 `detection.md` 拆为 03-detection 多篇，旧 `collection.md` 拆为 02-collection 的 agent/sensor）；
旧文档里的包名、路径与「开发中」状态已有漂移，以新树与源码为准。旧版图片与 `documentation/images/` 字节一致、OpenAPI 契约仅 Suricata 说明链接一处不同，
均只保留新树一份。

## 10. 源码地图

| 路径 | 职责 | 关键入口 |
|---|---|---|
| `server/main.go` | 启动装配：`DATABASE_URL`（`server/main.go:148`）、HTTP `:8080`（`server/main.go:291`）、gRPC `:8081`（`server/main.go:1297`）、syslog（`server/main.go:1287`）、`publicMux` 外层路由（`server/main.go:474`）、35 个单活任务（`server/main.go:491`） | `main()` |
| `server/internal/{grpcsvc,syslog,suricata,flowinput,ingest}` | 接入与归一化、幂等处理器、去重（`alert_dedup_state` 建表 `server/internal/ingest/processor.go:54`、查表 `server/internal/ingest/processor.go:458`） | `server/internal/grpcsvc/agent.go:149`、`server/internal/syslog/server.go:72` |
| `server/internal/{eventbus,eventpart,eventarchive,eventsearch,cluster,natsretry}` | JetStream 分片队列（`server/internal/eventbus/bus.go:115`）、advisory lock 单活（`server/internal/cluster/leader.go:38`）、events 分区（`server/internal/eventpart/schema.go:40`）、冷归档与检索 | `server/internal/eventarchive/backfill.go`、`server/internal/eventsearch/eventsearch.go` |
| `server/internal/{sigma,customrule,intel,suppress,fpstats,suppressreview,suppressclose,correlate,temporal,ueba,beacon,automation,cmdorigin,av,vtlookup}` | 规则求值（`server/internal/sigma/engine.go:644`）、自定义规则、情报、抑制与审计、关联、时序与行为基线 | `server/internal/suppress/store.go`、`server/internal/correlate/engine.go` |
| `server/internal/{triage,review,closurereview,attemptoutcome,notify}` | AI 研判（`server/internal/triage/engine.go:145`）、统一复核口径、自动结案、通知 | `server/internal/closurereview/review.go`、`server/internal/attemptoutcome/closer.go` |
| `server/internal/{airuntime,aiskills,aiconf,modelroute,agentchat,eventai,sandboxexec,schedule,report,findings,memories,facts,standingrules,questions,commandgate,commandreview,feishuapproval,repairpolicy,repaircmd}` | 进程内 AI 运行时与模型容灾、Copilot 会话与工具、自治总控、命令闸门与审批、预设任务与报告 | `server/internal/airuntime/runtime.go`、`server/internal/agentchat/ask.go` |
| `server/internal/{response,containment}` | 响应指令与 Ed25519 签名、Hub 投递、自主响应引擎（`server/internal/containment/containment.go:116`）、效果核验 | `server/internal/response/sign.go`、`server/internal/response/hub.go` |
| `server/internal/{assetmap,graphqueue,vuln,changerecords,assetretire,hostres,identity,authentik,sshkeys}` | 资产图谱与攻击面、漏洞、变更记录、资产生命周期、身份图与目录同步 | `server/internal/assetmap/engine.go`、`server/internal/identity/graph.go` |
| `server/internal/{api,auth,audit,auditchain,selfwatch,maintenance,queryrole,telemetry,integration,enroll,hostimport}` | REST API 与认证中间件（`server/internal/auth/auth.go:182`）、审计与防篡改链、集成、在线接入 | `server/internal/api/api.go`、`server/internal/enroll/dist.go` |
| `server/ent/schema/` | 52 个 schema 文件、69 个 Ent 实体；UUID 主键默认 v7（`server/ent/schema/asset.go:13`） | 见 [01-overview/data-model.md](01-overview/data-model.md) |
| `server/cmd/` | 22 个工具：`eventpartition`、`eventarchive`（`server/cmd/eventarchive/main.go:1`）、`sigmacheck`、`detectcheck`、`backtest`、`gencerts`、`sandboxd`（`POST /exec`，`server/cmd/sandboxd/main.go:306`）、`triagecheck`、`signrelease`、`graphaudit`、`graphrebuild`、`ingestload`、`compressbench`、`queueleader`、`ipdb`、`integrationexec`、`suricata-import`、`decoyhost`、`decoyunit`、`sshdecoy`、`telemetryd`、`avscanner` | 见 [07-platform/tooling.md](07-platform/tooling.md) |
| `agent/src/` | 端点采集：`collector/`、`respond/`、`delivery.rs`、`spool.rs`、`health.rs`、`upgrade.rs`、`tray/` | `agent/src/main.rs:36` |
| `sensor/src/` | 流量探针：`capture/`、`decode.rs`、`flow.rs`、`x509.rs`、`report.rs`、`enroll.rs`、`upgrade.rs` | `sensor/src/main.rs:67` |
| `web/src/` | 管理控制台：`pages/`、`components/`、`app/`、`api.ts`、`i18n.tsx`；路由入口 `createBrowserRouter`（`web/src/App.tsx:84`） | `web/src/App.tsx` |
| `proto/` | gRPC 契约 `agent.proto`、`sensor.proto` | `proto/agent.proto`、`proto/sensor.proto` |
| `rules/`、`temporal-rules/` | Sigma 兼容规则（内置 + `sigmahq/`、`falco/`、`signals/`、`benign-chains/`）与时序规则 | [03-detection/sigma.md](03-detection/sigma.md)、[03-detection/temporal.md](03-detection/temporal.md) |
| `validation/` | 检测验证语料、回放脚本与实机验证矩阵 | [validation/README.md](../validation/README.md)、[validation/replay/README.md](../validation/replay/README.md) |
| `server/deception/`、`integrations/dygk/` | 独立欺骗引擎 DYGK（原生/SSH runner、SDK、协议）与部署包 | [integrations/dygk/README.md](../integrations/dygk/README.md) |
| `deploy/`、`tasks/` | 安装与编排（单机/HA/诱饵/沙箱/操作）、21 个预设任务（`tasks/daily-host-inspection.yml:1`） | [deployment.md](deployment.md) |
| `pages/` | 项目主页（仅 GitHub Pages 部署），与产品代码无关 | `pages/` |
| `schema/`、`documentation/`、`documentation/tools/` | 设计参考 DDL；文档树（本目录，含 `09-history/` 历史稿）；文档校验脚本 `check_docs.py` | `schema/001_init.sql`、本页、[doc-maintenance.md](07-platform/doc-maintenance.md) |
