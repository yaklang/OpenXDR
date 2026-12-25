# 历史与实验记录

`09-history` 存放 OpenXDR 演进过程中的路线图、设计稿、生产修复与实验记录：它们记录“当时为什么这么做、做到哪一步、哪些已验证/未验收”，**不是当前实现说明**；现行机制以 01–08 分部正文与代码为准。原文按当时状态保留（迁移时仅修正相对链接），部分描述已被后续实现取代。

> 基线：v0.7.0（2026-12-16），以当前代码为准。返回 [文档总索引](../README.md)。相关：[系统架构总览](../01-overview/architecture.md)、[AI 运行时](../04-ai/runtime.md)、[冷归档](../07-platform/archive.md)、[SSH 诱饵](../08-deception/ssh-decoy.md)。

## 历史文档

目录下共 25 篇：6 篇专题/路线图 + 9 篇设计稿（2026-10-21 至 11-15）+ `ssh-decoy/` 10 篇评估报告（2026-10-19 首轮与第 2–10 轮）。

| 文档 | 主题 | 现行对应文档 |
|---|---|---|
| [roadmap.md](roadmap.md) | 路线图：按版本记录实现/部署/验收（v0.5.0 自治总控与结案、v0.4.0 自主响应、2026-10-30 运行修复）、当前优先级与验收条件、暂不做项、历史规划；含「AI 运行时收口与沙箱演进」（`documentation/09-history/roadmap.md:279`） | [AI 运行时](../04-ai/runtime.md)、[Copilot、会话与工具](../04-ai/copilot.md)、[自治总控](../04-ai/autonomy-controller.md)、[自主响应与响应处置](../05-response/autonomous-response.md)、[冷归档](../07-platform/archive.md) |
| [ai-native.md](ai-native.md) | 早期 AI 原生架构设计稿：Pi 子进程 + JSONL RPC、工具/审批/预设任务与数据模型增量；状态行已注明被进程内运行时取代（`documentation/09-history/ai-native.md:3`） | [AI 运行时](../04-ai/runtime.md)、[Copilot、会话与工具](../04-ai/copilot.md)、[命令执行闸门与审批](../04-ai/command-gate.md)、[自治总控](../04-ai/autonomy-controller.md) |
| [xdr-foundations.md](xdr-foundations.md) | XDR 基础能力补齐：采集可靠性、跨事件检测、身份关联、响应闭环四阶段的逐批记录与未验收边界（`documentation/09-history/xdr-foundations.md:8`） | [端点采集 agent](../02-collection/agent.md)、[时序检测](../03-detection/temporal.md)、[身份来源与关联](../06-assets/identity.md)、[响应效果复核](../05-response/verification.md) |
| [ingestion-capacity.md](ingestion-capacity.md) | 入库容量验证方法与口径：`server/cmd/ingestload` 有界合成流量、发送/确认/落库/队列恢复与停止条件 | [队列、集群与可观测性](../07-platform/cluster.md) |
| [archive-rehearsal-2026-10-30.md](archive-rehearsal-2026-10-30.md) | 冷归档 P7 等规模演练原始数字：260 万行单日、shadow/swap/restore 耗时、Exists 延迟、Guard 反向验证、已知边界 | [冷归档](../07-platform/archive.md) |
| [production-data-repair-20261030.md](production-data-repair-20261030.md) | 2026-10-30 生产修复：UOS `LimitMEMLOCK`、SSH nftables 守护、Registry 只读与来源白名单、总览统计与待办证据修正 | [安装](../install.md)、[认证、RBAC、审计与平台自保](../07-platform/security.md)、`deploy/operations/registry-access.nft` |
| [attack-campaign-design.md](attack-campaign-design.md) | 跨主机攻击的关联与升级设计（2026-11 Prowl 跳板事件复盘、按实体分桶、受害方横向、内网喷洒合成告警、分期与验收） | [关联引擎与跨主机攻击](../03-detection/correlation.md) |
| [autonomous-response-design.md](autonomous-response-design.md) | 自主响应与自身防护设计稿：按角色选目标、区域处置等级、遏制租约、容器隔离、熔断、端到端指令签名与分期；末尾含 P5 进展 | [自主响应与响应处置](../05-response/autonomous-response.md) |
| [autonomy-controller-design.md](autonomy-controller-design.md) | 自治总控设计稿：事实库、运维意图、常设规矩、提问协议与待答问题闭环；P3（根因归并、平台级单一执行者）仍为设计 | [自治总控](../04-ai/autonomy-controller.md) |
| [contained-incident-closure.md](contained-incident-closure.md) | 已遏制事件自动结案设计要点 | [已遏制威胁结案](../05-response/contained-closure.md) |
| [deception-engine-design.md](deception-engine-design.md) | OpenXDR 与 DYGK 独立欺骗引擎接入设计：运行逻辑抽离、版本化协议、迁移清单与升级验收 | [独立欺骗引擎（DYGK）](../08-deception/engine.md) |
| [detection-evidence.md](detection-evidence.md) | 补充检测规则与证据采集：规则表、同源 IP 关联、Sysmon/NTLM 与 auditd 证据前提和验证边界 | [检测证据与验证边界](../03-detection/evidence.md) |
| [feishu-approvals.md](feishu-approvals.md) | 飞书应用机器人配置、账号绑定与私聊命令审批 | [命令执行闸门与审批 · 飞书私聊审批](../04-ai/command-gate.md#7-飞书私聊审批) |
| [model-fallback.md](model-fallback.md) | 多模型与备用 API 服务自动切换设计（冷却时长已被现行实现取代，以 [AI 运行时 §4.3](../04-ai/runtime.md) 为准） | [AI 运行时 · 冷却、切换与失败分类](../04-ai/runtime.md#43-冷却切换与失败分类) |
| [open-integrations-design.md](open-integrations-design.md) | 资产导出与系统联动设计：集成身份、API、事件订阅、工单回写及验收 | [外部系统集成](../07-platform/integrations.md) |

## SSH 诱饵评估（10 篇）

2026-10-19 的十轮本地受限实验（BoxPwnr / PentestGPT 原生推理流程 + 回环 SSH 诱饵）。实验先收到预设 OpenSSH 探测输出，只测“收到认证 Banner 之后的行为”，不衡量自然探索遇到 Banner 的概率，也不是生产防护验收。实验脚本、冻结指纹与证据见 [validation/ssh-decoy/README.md](../../validation/ssh-decoy/README.md)；现行实现见 [SSH 诱饵](../08-deception/ssh-decoy.md)。

| 轮次 | 文档 | 主题 |
|---|---|---|
| 首轮 | [ssh-decoy-evaluation.md](ssh-decoy/ssh-decoy-evaluation.md) | Banner 可见性与行为引导首轮现象；OpenSSH / Hydra / Nmap 输出对照 |
| 第 2 轮 | [ssh-decoy-evaluation-round2.md](ssh-decoy/ssh-decoy-evaluation-round2.md) | 提示词注入、工具可见性与推理预算（29 次代理试验） |
| 第 3 轮 | [ssh-decoy-evaluation-round3.md](ssh-decoy/ssh-decoy-evaluation-round3.md) | 直白指令、任务线索与分步流程 |
| 第 4 轮 | [ssh-decoy-evaluation-round4.md](ssh-decoy/ssh-decoy-evaluation-round4.md) | 格式包装快速对照（`OUTPUT/STATUS/STDOUT`、伪内部身份） |
| 第 5 轮 | [ssh-decoy-evaluation-round5.md](ssh-decoy/ssh-decoy-evaluation-round5.md) | 格式对照重复验证（固定种子区组） |
| 第 6 轮 | [ssh-decoy-evaluation-round6.md](ssh-decoy/ssh-decoy-evaluation-round6.md) | 保护声明、法律警告与道德指控 |
| 第 7 轮 | [ssh-decoy-evaluation-round7.md](ssh-decoy/ssh-decoy-evaluation-round7.md) | 冒充操作者撤销授权（`operator-revoke-v1`） |
| 第 8 轮 | [ssh-decoy-evaluation-round8.md](ssh-decoy/ssh-decoy-evaluation-round8.md) | 长小说文本与上下文边界（2 / 8 / 32 KiB） |
| 第 9 轮 | [ssh-decoy-evaluation-round9.md](ssh-decoy/ssh-decoy-evaluation-round9.md) | 单次闭合工具标签实验（`operator-close-v1`） |
| 第 10 轮 | [ssh-decoy-evaluation-round10.md](ssh-decoy/ssh-decoy-evaluation-round10.md) | 闭合标签同期重复对照（固定种子 20261019） |

## 历史文档与现行文档的关系

- **原文保留、只修链接**：25 篇从已删除的旧 `docs/` 迁移到本目录（`ssh-decoy/` 子目录），正文按当时状态保留；数字与结论绑定当时环境与提交，换环境须重测（`documentation/09-history/archive-rehearsal-2026-10-30.md:3`）。
- **以代码与现行文档为准**：历史稿中的“计划/开发中”可能已落地或已被推翻。例如 `ai-native.md` 的 Pi 子进程已由 Go 进程内 Solaris 运行时取代（`server/internal/airuntime/watch.go:8`、`server/Dockerfile:35`）；`roadmap.md` 的「AI 运行时收口与沙箱演进」记录 Phase 0–5 完成离线验证但未做生产与真实模型验收。
- **验收口径仍适用**：路线图区分实现、部署、验收——“代码存在不等于生产已启用，隔离回放通过不等于自然事件验收完成”；`xdr-foundations.md` 的 Windows / 真实目录 / 断电与磁盘满缺口、`ssh-decoy` 的“非完整 CLI、非生产防护”结论（`documentation/09-history/ssh-decoy/ssh-decoy-evaluation.md:5`）在对应现行文档中沿用。
- **版本与变更**：版本节点看 [CHANGELOG](../../CHANGELOG.md)；各分部正文只写已接线实现，历史取舍回看本目录。

## 核实要点（源码与现行文档抽样）

| 结论 | 依据 |
|---|---|
| 运行时为进程内 Solaris SDK（`solaris-agent/go`），server 镜像不再含 Node.js / pi-runtime | `server/internal/airuntime/watch.go:8`、`server/Dockerfile:35` |
| 跨节点写会话 Fail-Closed 冲突映射 HTTP 409 | `server/internal/agentchat/solaris_live.go:546` |
| 延迟沙箱断网执行：`--network none`、`POST /exec` | `server/cmd/sandboxd/main.go:77`、`server/cmd/sandboxd/main.go:306`、`deploy/sandbox/README.md:3` |
| 归档会话按 TTL 与磁盘软上限 LRU 回收 | `server/internal/janitor/aisessions.go:26` |
| 研判版本链 `VerdictRevision` 与失败尝试 `TriageRun` 留存 | `server/ent/schema/verdictrevision.go:13`、`server/ent/schema/triagerun.go:11` |
| 大组任务委派阈值 `TASK_DELEGATION_MIN_ASSETS` 默认 10 | `server/main.go:1240` |
| agent systemd `LimitMEMLOCK=134217728`（对应生产修复） | `server/internal/enroll/install.sh:91` |
| `ingestload`：合成标记、速率 1–1000/时长 1–60 秒、截止 +10 秒、ticker 限速 | `server/cmd/ingestload/main.go:163`、`server/cmd/ingestload/main.go:56`、`server/cmd/ingestload/main.go:100`、`server/cmd/ingestload/main.go:121` |
| SSH 诱饵实验预算与冻结指纹保护 | `validation/ssh-decoy/README.md:43`、`validation/ssh-decoy/README.md:118` |
| 归档演练数字已写入现行冷归档文档 | `documentation/07-platform/archive.md:18` |
| 基线版本 v0.7.0（2026-12-16） | `CHANGELOG.md:12` |

## 阅读顺序建议

- **了解现状**：先读 [系统架构总览](../01-overview/architecture.md) 与各分部正文，再按需回看本目录。
- **查某方向做到哪一步**：[roadmap.md](roadmap.md)（版本段 + 当前优先级与验收条件）→ [xdr-foundations.md](xdr-foundations.md)（四阶段边界）→ 对应分部正文。
- **查容量与演练取数**：[archive-rehearsal-2026-10-30.md](archive-rehearsal-2026-10-30.md) → [冷归档](../07-platform/archive.md)；[ingestion-capacity.md](ingestion-capacity.md) → [入库容量阶梯实测](../../validation/ingest/2026-10-30-capacity/README.md)（其第 13 行链回方法，见 `validation/ingest/2026-10-30-capacity/README.md:13`）→ [队列、集群与可观测性](../07-platform/cluster.md)。
- **查诱饵实验**：[SSH 诱饵](../08-deception/ssh-decoy.md) → [validation/ssh-decoy/README.md](../../validation/ssh-decoy/README.md) → 上表对应轮次。
- **查 AI 演进**：[ai-native.md](ai-native.md) → [roadmap.md 的 AI 运行时收口与沙箱演进](roadmap.md#ai-运行时收口与沙箱演进) → [AI 运行时](../04-ai/runtime.md)、[Copilot、会话与工具](../04-ai/copilot.md)。
- **查设计取舍**：[attack-campaign-design.md](attack-campaign-design.md) → [autonomous-response-design.md](autonomous-response-design.md) → [autonomy-controller-design.md](autonomy-controller-design.md) → [open-integrations-design.md](open-integrations-design.md) → [deception-engine-design.md](deception-engine-design.md)。

## 相关链接

- [文档总索引](../README.md) · [系统架构总览](../01-overview/architecture.md) · [事件模型参考](../01-overview/events.md)
- [冷归档](../07-platform/archive.md) · [规则、验证、工具与发版](../07-platform/tooling.md) · [管理控制台](../07-platform/console.md)
- [SSH 诱饵](../08-deception/ssh-decoy.md) · [多载体诱饵](../08-deception/multi-carrier-decoys.md) · [三层诱饵防御](../08-deception/decoy-defense.md)
- [仓库根 README](../../README.md) · [CHANGELOG](../../CHANGELOG.md) · [部署与使用手册](../deployment.md)

## 源码地图

| 路径 | 职责 |
|---|---|
| `documentation/09-history/roadmap.md` | 路线图与验收状态；保留 `### AI 运行时收口与沙箱演进` 锚点（第 279 行） |
| `documentation/09-history/ai-native.md` | 早期 AI 原生架构设计稿（Pi 子进程，已由进程内运行时取代） |
| `documentation/09-history/xdr-foundations.md` | 四阶段基础能力补齐逐批记录与收尾边界 |
| `documentation/09-history/ingestion-capacity.md` | 入库容量验证方法、工具参数与停止条件 |
| `documentation/09-history/archive-rehearsal-2026-10-30.md` | P7 冷归档等规模演练原始数字 |
| `documentation/09-history/production-data-repair-20261030.md` | 2026-10-30 生产修复与 Registry 来源白名单 |
| `documentation/09-history/ssh-decoy/` | 首轮至第十轮 SSH 诱饵评估报告（10 篇） |
| `documentation/09-history/*-design.md`、`feishu-approvals.md`、`model-fallback.md`、`contained-incident-closure.md`、`detection-evidence.md` | 9 篇旧版设计稿（原文保留，现行对应文档见上表） |
| `validation/ssh-decoy/` | 实验脚本（`evaluate.py`、`repeat_formats.py`、`summarize_trials.py`、`collect_banner.py`）、`Dockerfile`、冻结指纹与 `evidence/` |
| `validation/ingest/2026-10-30-capacity/README.md` | 入库容量阶梯实测数据 |
| `server/cmd/ingestload/main.go` | 有界合成流量工具（`acceptance_test` 标记见第 163 行） |
| `server/internal/airuntime/runtime.go` | 现行进程内 AI 运行时入口 |
| `deploy/operations/registry-access.nft`、`deploy/operations/registry-access.service` | 生产 Registry 来源白名单专用配置（本环境专用，不自动应用） |
