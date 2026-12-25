# 检测、降噪与研判

本分部覆盖事件入库之后到形成可读结论的整条检测链路：单事件 Sigma 与威胁情报求值、时序与行为基线检测、误报抑制与持久去重、告警关联成 incident、AI 两阶段研判、复核口径与自动结案、通知推送，以及检测证据的验证边界。入口集中在 `server/internal/ingest/processor.go:105`（`ProcessBatch`）、`server/main.go:607`（`startAnalytics` 装配的关联/基线单活任务）与 `server/main.go:357`（`triage` 单活任务）。

> 基线：v0.7.0（2026-12-16），以当前代码为准。返回 [文档总索引](../README.md)。相关：[安装](../install.md)、[部署与使用手册](../deployment.md)。

## 本节文档

| 文档 | 讲什么 | 什么时候读 |
|---|---|---|
| [检测与降噪主链路](pipeline.md) | 接入→信封→JetStream→幂等→Sigma/情报→抑制→去重→告警→异步单活循环；各接入路径差异、合成告警源全表、告警/incident 状态机、server 环境变量全清单 | 第一次理解告警怎么产生；排查告警为何没产生、为何重复或误报；改处理链 |
| [Sigma 规则引擎与规则体系](sigma.md) | 单事件规则引擎能力边界、修饰符/条件/字段映射、求值与热重载、Overlay 自定义规则、规则目录与 ATT&CK 映射、sigmacheck | 写或改规则；排查规则不加载；核对某技术是否真覆盖 |
| [时序检测](temporal.md) | `TEMPORAL_RULES_PATH` 显式开启的跨事件计数/序列/窗口共现规则、加载快照与热重载、求值、存储表、信号规则、回测、缺口查询、不可变版本目录发布 | 配时序规则；写跨事件规则；看回测与覆盖缺口 |
| [关联引擎与跨主机攻击](correlation.md) | `correlate` 血缘/时间窗/横向/复发/资产+容器/Suricata/连接横向，跨主机分桶，事件图与 Prowl 复盘，边界与限制 | 调关联窗口或复发；排查 incident 没关联上或串案 |
| [误报抑制与良性链](suppress.md) | `suppress` 条件抑制与内置良性链、`fpstats` 草案、`suppressreview` AI 审计员、`suppressclose` 回溯结案，以及与去重/研判/结案/通知的交互 | 新增或审批抑制；误报统计为何没出草案；抑制过度导致漏报 |
| [行为基线检测](behavior.md) | UEBA 首次出现、beacon 外联心跳、`automation` 已知自动化、`cmdorigin` 平台指令归属、容器健康检查、`liveness` 失联与停止 | 调学习期与阈值；排查合成告警；理解告警为何不进关联与研判 |
| [AI 事件研判](triage.md) | 两阶段研判（快研判+异步深度增强）、证据完整度门禁、8 个只读调查工具、对抗复核、`verdict_revisions` 修订链、`triage_runs`、优先级队列与失败策略 | 调研判模型/门禁/并发；研判没跑、重复跑或结论被降级 |
| [复核口径与自动结案](closure.md) | `review` 统一口径、良性结案与 `closurereview`、认证未得手 `attemptoutcome`、已遏制威胁结案、运维待办复核、人工接管/新证据重开、结案来源与准确度 | 改自动结案或复核口径；排查事件为何未结案、为何转人工 |
| [通知与待复核汇总](notify.md) | `notify` Webhook 格式（generic/钉钉/飞书/企微）、待复核口径消费、高危良性每日汇总、通知健康与严重度阈值 | 配 Webhook 或排查通知未发出/过多；核对待复核计数 |
| [检测证据与验证边界](evidence.md) | 规则清单与依赖事件、同源 IP 关联、Sysmon/NTLM/auditd 采集前提、信号与时序规则、合成对拍 vs 实机回放 vs 生产验收、已知缺口 | 核对新增检测的输入前提；判断某技术是真覆盖还是纸面覆盖 |
| [av.md](av.md) | 文件检测与 AV 接入：文件活动 SHA-256/TLSH、`scan_file` 本机扫描、集中扫描节点 `avscanner`、AV 集成 API（`av:write`）与告警、TLSH 模糊哈希与白名单、确认写入 IOC 与撤销、AV 规则下发、VirusTotal 文件查询 | 接入 ClamAV/YARA 扫描节点；查文件哈希情报；改 AV 规则或文件检测链路 |

## 本域源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/ingest/` | 主处理链：`processor.go`（`ProcessBatch` `server/internal/ingest/processor.go:105`、`store` `server/internal/ingest/processor.go:223`、`upsertAlert` `server/internal/ingest/processor.go:434`）、`lateral_spray.go` 横向喷洒、`auth_sequence.go` 爆破得手、`temporal_alert.go` 时序告警落库、`archive.go` 冷归档判重 |
| `server/internal/eventbus/` | 队列抽象：`NATS_URL` 为空走 Direct，否则 JetStream 分片（`server/internal/eventbus/bus.go:83`、`server/internal/eventbus/bus.go:115`） |
| `server/internal/sigma/` | 单事件 Sigma 引擎、Overlay、ATT&CK 标签解析、合成规则 ID 登记（`server/internal/sigma/engine.go:748`） |
| `server/internal/customrule/` | 控制台自定义规则（`custom_rules`）与内置规则启停（`settings.disabled_rules`）热加载 |
| `server/internal/temporal/` | 时序规则编译/求值/快照与 PostgreSQL 存储（`server/internal/temporal/evaluate.go:55`） |
| `server/internal/intel/` | 威胁情报碰撞（IP/域名/文件哈希、TLSH 模糊哈希与哈希/模糊白名单）、确认写入 IOC 与撤销、订阅源拉取（`server/internal/intel/store.go:27`、`server/internal/intel/store.go:183`、`server/internal/intel/confirm.go:39`） |
| `server/internal/av/`、`vtlookup/`、`server/cmd/avscanner/` | AV 结论解析与接入（`server/internal/av/eve.go:69`）、VirusTotal 文件查询缓存与额度（`server/internal/vtlookup/service.go:46`）、集中扫描节点（`server/cmd/avscanner/main.go:131`） |
| `server/internal/suppress/`、`fpstats/`、`suppressreview/`、`suppressclose/` | 抑制匹配与良性链、误报统计草案、AI 审计员评审、抑制回溯结案 |
| `server/internal/correlate/` | 告警关联、复发并回、事件图（`server/internal/correlate/engine.go:57`） |
| `server/internal/ueba/`、`beacon/`、`automation/`、`cmdorigin/`、`liveness/` | 首次出现基线、外联心跳、已知自动化识别、平台指令归属、采集端静默与停止 |
| `server/internal/triage/`、`triageeval/` | 两阶段研判、只读调查工具（`server/internal/triage/tools.go:24`）、修订链、评测 |
| `agent/src/collector/hash.rs`、`agent/src/respond/scan.rs` | 文件活动与进程 exe 哈希（SHA-256/TLSH）、本机 `scan_file`（`agent/src/respond/scan.rs:81`） |
| `server/internal/review/`、`closurereview/`、`attemptoutcome/`、`findingreview/`、`janitor/autoclose.go` | 复核统一口径、良性/已遏制/未得手自动结案、运维待办复核 |
| `server/internal/incidentstate/`、`incidentwork/` | incident 状态变更事件与自治计划刷新 |
| `server/internal/notify/` | Webhook 推送、每日汇总、通知健康（`server/internal/notify/notify.go:261`） |
| `server/main.go`、`server/detection_rules.go` | 规则装载（`RULES_PATH`，`server/main.go:184`）与检测域单活任务装配（`server/main.go:607`、`server/main.go:357`、`server/main.go:1088`） |
| `rules/`、`temporal-rules/` | 规则目录：自研 87 条；`sigmahq/` 128、`falco/` 13、`signals/` 7、`benign-chains/` 11；`temporal-rules/` 28 条（默认不启用） |
| `validation/`、`server/cmd/{sigmacheck,detectcheck,backtest,triagecheck}/` | 验证语料与规则检查、回放对拍、真实事件回测、研判回归工具 |

## 边界与相邻分部

| 主题 | 归属 |
|---|---|
| 事件字段、class_uid 全表、数据表结构、服务启动装配 | [01-overview](../01-overview/README.md)：[事件模型](../01-overview/events.md)、[数据模型](../01-overview/data-model.md)、[运行时](../01-overview/runtime.md) |
| 采集端实现、接入注册与证书、Suricata 采集侧、enroll/SSH 纳管 | [02-collection](../02-collection/README.md)：[agent](../02-collection/agent.md)、[sensor](../02-collection/sensor.md)、[enrollment](../02-collection/enrollment.md)、[suricata](../02-collection/suricata.md) |
| AI 运行时、Copilot 会话与工具、命令闸门、自治总控 | [04-ai](../04-ai/README.md)：[AI 运行时](../04-ai/runtime.md)、[Copilot](../04-ai/copilot.md) |
| 响应动作与指令签名、效果复核、已遏制威胁结案（响应侧） | [05-response](../05-response/README.md)：[自主响应](../05-response/autonomous-response.md)、[已遏制威胁结案](../05-response/contained-closure.md) |
| 资产图谱、身份来源、漏洞、外部变更 | [06-assets](../06-assets/README.md)：[资产图谱](../06-assets/asset-map.md) |
| REST API、集群与队列运维、分区/归档、安全、控制台、工具与发版 | [07-platform](../07-platform/README.md)：[工具与发版](../07-platform/tooling.md)、[队列与集群](../07-platform/cluster.md) |
| 诱饵与欺骗防御 | [08-deception](../08-deception/README.md) |
| 历史设计稿与验收记录 | [09-history](../09-history/README.md) |

## 阅读顺序建议

1. **先看全局**：从 [检测与降噪主链路](pipeline.md) 的「处理链总览」和「告警与 incident 状态机」入手，再按需跳到 [Sigma 规则引擎](sigma.md)、[关联引擎](correlation.md)、[AI 事件研判](triage.md)。
2. **写或改规则**：[Sigma 规则引擎与规则体系](sigma.md) → [检测证据与验证边界](evidence.md) → 跨事件规则看 [时序检测](temporal.md) → 工具与 CI 看 [规则、验证、工具与发版](../07-platform/tooling.md)（社区规则见 `rules/sigmahq/README.md`）。
3. **降噪调优（误报多/漏报）**：[误报抑制与良性链](suppress.md) → [行为基线检测](behavior.md) → [关联引擎](correlation.md) → [AI 事件研判](triage.md) → [复核口径与自动结案](closure.md)。
4. **排查某条告警/事件**：[检测与降噪主链路](pipeline.md)（去重、抑制、状态机）→ [AI 事件研判](triage.md) → [通知与待复核汇总](notify.md) → [复核口径与自动结案](closure.md)。
5. **部署与配置**：[检测与降噪主链路](pipeline.md#server-环境变量全清单servermaingo) → [部署与使用手册](../deployment.md) → [安装](../install.md)；时序规则目录说明见 `temporal-rules/README.md`。

## 相关链接

- 总索引：[文档总索引](../README.md)
- 安装：[install.md](../install.md)
- 部署与使用：[deployment.md](../deployment.md)
- 规则与验证体系：[validation/README.md](../../validation/README.md)、[rules/benign-chains/README.md](../../rules/benign-chains/README.md)
