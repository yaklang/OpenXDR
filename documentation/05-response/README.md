# 响应与处置

响应与处置是 OpenXDR 中唯一能改变被监控主机状态的功能域：平台把签名指令经 `response.Hub` 下发到 agent 执行（结束进程、主机/容器隔离、网络封锁、文件隔离、账号锁定、执行拦截、卸载等），由 `containment` 引擎把自主决定记成可审计、可撤回的租约，并对处置效果做独立复核与已遏制威胁结案。源码入口在 `server/internal/response/`、`server/internal/containment/`、`server/internal/closurereview/` 与 `agent/src/respond/`。

> 基线：v0.7.0（2026-12-16），以当前代码为准。返回 [文档总索引](../README.md)。相关：[安装](../install.md)、[部署与使用手册](../deployment.md)。

## 本节文档

| 文档 | 讲什么 | 什么时候读 |
|---|---|---|
| [自主响应与响应处置](autonomous-response.md) | 指令协议与 16 种 `CommandKind`、目标校验与平台保护、`response.Hub`/NATS 路由、指令状态与回执、agent respond 执行与幂等、Ed25519 端到端签名、`containment` 快路径信号与慢路径研判分级处置、处置等级、租约/到期 AI 复核/解除、熔断、边界网关、SSO 停用、待审批、自动响应钩子与闸门总表、夜间维护/selfwatch/auditchain、API 与页面、P5 进展与限制 | 改自动响应、处置指令或控制面安全前；排查指令未下发、租约未解除、熔断或平台保护 |
| [响应效果复核](verification.md) | 执行回执（`succeeded`/`unknown`）与复核结论（`effective`/`ineffective`/`inconclusive`）的来源分离、人工/系统自动/AI 会话三条复核路径、`kill_process` 确定性证据判定（fail-closed）、自动核验巡检、Agent 持久回执队列与独立 ACK、HTTP API 与权限、数据模型与限制 | 改处置回执、效果核验、`command_verifications` 或相关 API；判断某次处置是否真生效 |
| [已遏制威胁结案](contained-closure.md) | `closurereview` 的 `contained` 无提案自动结案分支：进入条件与 `loadContained` 全部门禁、核心资产判定、锚点实体匹配、6 小时安静窗口、独立审计与服务端校验、失败转人工、处置租约独立、`manual_owner`/`manual_lock`、`ReopenContained` 与人工重开、来源标记与统计口径、配置与限制 | 改已遏制结案门禁或评估结案边界；排查已遏制事件为何未结案/为何被重开 |

## 本域源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/response/` | `hub.go`：`Hub` 建单/封口/单机通道/状态与回执、`Kinds` 映射（`server/internal/response/hub.go:43`、`server/internal/response/hub.go:364`、`scan_file` 在 `server/internal/response/hub.go:383`）；`router.go`：跨节点 NATS 投递与 presence；`sign.go`：Ed25519 签名信封、`LoadSigner`（`server/internal/response/sign.go:26`）；`target.go`：`NormalizeTarget`、`ProtectedAddrs`、`TargetKinds`（含 `scan_file`，`server/internal/response/target.go:27`）；`verification.go`：效果复核与自动核验（`server/internal/response/verification.go:421`、`server/internal/response/verification.go:478`） |
| `server/internal/containment/` | 自主响应引擎：`containment.go`（`Tick` `server/internal/containment/containment.go:132`、`Reconcile`、`fuse`、`expire`）、`signals.go`（快路径信号 `SignalRules` `server/internal/containment/signals.go:48`）、`verdict.go`（慢路径 `VerdictPolicy` `server/internal/containment/verdict.go:38`、`Approve`/`Decline`）、`tier.go`（`EffectiveTier` `server/internal/containment/tier.go:32`）、`review.go`（租约到期 AI 复核，`maxLease = 7d` `server/internal/containment/review.go:19`）、`lift.go`、`cleared.go`、`edge.go`、`sso.go`、`config.go`（开关/范围，`settings` 表 + 环境变量锁定 `server/internal/containment/config.go:19`）、`status.go`、`channel.go` |
| `server/internal/closurereview/` | 独立结案审计员 `Reviewer`（`server/internal/closurereview/review.go:795`、5 分钟一轮 `server/internal/closurereview/review.go:1056`）；已遏制分支 `contained.go`（`loadContained` `server/internal/closurereview/contained.go:82`、6 小时安静窗口 `server/internal/closurereview/contained.go:106`）与 `contained_evidence.go`（`ReopenContained` `server/internal/closurereview/contained_evidence.go:194`、7 天重开窗口 `server/internal/closurereview/contained_evidence.go:26`）；包内说明 `server/internal/closurereview/README.md` |
| `server/internal/attemptoutcome/` | 认证未得手（attempt outcome）核验与结案支撑：`verify.go`（`Verify` `server/internal/attemptoutcome/verify.go:321`）、`closer.go`、`rules.go`、`findings.go` |
| `server/internal/authentik/`、`server/internal/maintenance/`、`server/internal/selfwatch/`、`server/internal/auditchain/` | SSO 账号停用/恢复；夜间维护与 Patroni 交接（`server/internal/maintenance/maintenance.go:1`）；平台自身监控（`server/internal/selfwatch/selfwatch.go:56`）；审计哈希链封存与校验（`server/internal/auditchain/auditchain.go:53`） |
| `server/internal/grpcsvc/commands.go`、`command_receipts.go` | agent 双向指令流、注册下发签名公钥与公钥 TOFU、独立回执 RPC `ReportCommandResult`（`server/internal/grpcsvc/command_receipts.go:17`） |
| `server/internal/api/containments.go`、`commands.go`、`command_verification.go`、`assetuninstall.go`、`assetmap.go` | REST 接口：`/api/containments` 列表/状态/配置/解除/批准/拒绝（`server/internal/api/containments.go:26-31`）、`/api/commands`（`server/internal/api/commands.go:102`）、`/api/commands/{id}/verifications`（`server/internal/api/command_verification.go:18`）、`POST /api/assets/{id}/uninstall`（`server/internal/api/assetuninstall.go:20`）、`PUT /api/assets/{id}/response-tier`（`server/internal/api/assetmap.go:39`） |
| `server/ent/schema/command.go`、`containment.go` | `commands`（状态默认 `pending`、`issued_by` 默认 `api` `server/ent/schema/command.go:25`、`server/ent/schema/command.go:31`）与 `containments`（状态枚举 `pending/active/expired/executed/lifted/held/skipped/failed/proposed/declined` `server/ent/schema/containment.go:42`） |
| `proto/agent.proto` | `Command`/`SignedCommand`/`CommandKind`（16 种 `proto/agent.proto:67`，`SCAN_FILE=16` 在 `proto/agent.proto:96`）与 `CommandResult`、`ReportCommandResult` 契约 |
| `agent/src/respond/` | 各动作执行：`mod.rs` 分发（`agent/src/respond/mod.rs:109-139`）、`process.rs`、`isolate_linux.rs`/`isolate_windows.rs`、`container.rs`、`netblock.rs`、`quarantine.rs`、`account.rs`、`exec.rs`（输出上限 64 KiB `agent/src/respond/exec.rs:20`）、`scan.rs`（本机 `scan_file`，`agent/src/respond/scan.rs:81`）、`execblock*.rs`、`uninstall.rs`、`signed.rs`（验签 `agent/src/respond/signed.rs:24`） |
| `agent/src/main.rs`、`receipts.rs` | 指令流与断线 5 秒重连（`agent/src/main.rs:230-233`）、持久回执队列与防重放（`agent/src/receipts.rs:34`） |
| `web/src/pages/ContainmentPage.tsx`、`AssetDetailPage.tsx`、`web/src/components/ResponsePanel.tsx`、`CommandVerificationDrawer.tsx`、`CommandDetailDrawer.tsx` | 自主响应页（路由 `web/src/App.tsx:119`）、事件页处置面板、资产详情指令与效果复核抽屉（`web/src/pages/AssetDetailPage.tsx:407-408`） |
| `server/main.go`、`server/cmd/gencerts/main.go` | `Hub` 与 `startContainment` 装配及默认值（`server/main.go:222`、`server/main.go:1017`、`server/main.go:1035-1055`）、`ISOLATION_ALLOW`（`server/main.go:1683`）、`commandSigner`（`server/main.go:1756`）、`closureReviewer`（`server/main.go:211`）、签名密钥生成（`server/cmd/gencerts/main.go:198`） |
| `deploy/pilot/verify-response.py`、`response-verification.md` | Windows 处置后只读状态复核探针与实测边界说明（见 [deploy/pilot/response-verification.md](../../deploy/pilot/response-verification.md)） |

## 边界与相邻分部

| 主题 | 归属 |
|---|---|
| 事件模型（`Command`/`CommandResult` 字段）、数据表全貌、启动装配与单活任务 | [01-overview](../01-overview/README.md)：[事件模型](../01-overview/events.md)、[数据模型](../01-overview/data-model.md)、[运行时](../01-overview/runtime.md) |
| agent 采集实现、隔离/封锁等动作的 OS 细节与安装卸载脚本、sensor | [02-collection](../02-collection/README.md)：[端点采集 agent](../02-collection/agent.md)、[主机在线接入](../02-collection/enrollment.md) |
| AI 两阶段研判（`response_tier` 来源）、复核统一口径与良性/运维/噪声自动结案、通知 | [03-detection](../03-detection/README.md)：[AI 事件研判](../03-detection/triage.md)、[复核口径与自动结案](../03-detection/closure.md)、[通知与待复核汇总](../03-detection/notify.md) |
| exec 的组权限、命令名单、硬拒绝清单、AI 审计员与人工/飞书审批（闸门） | [04-ai](../04-ai/README.md)：[命令执行闸门与审批](../04-ai/command-gate.md)、[Copilot 与会话](../04-ai/copilot.md) |
| 资产图谱、区域/暴露判定、AI 处置定级来源 | [06-assets](../06-assets/README.md)：[资产图谱与攻击面](../06-assets/asset-map.md) |
| 认证/RBAC/审计/审计链/selfwatch/维护完整实现、REST API 全量、集群与跨节点 | [07-platform](../07-platform/README.md)：[认证、RBAC、审计与平台自保](../07-platform/security.md)、[REST API 参考](../07-platform/api.md)、[队列与集群](../07-platform/cluster.md)、[工具与发版](../07-platform/tooling.md) |
| 诱饵与欺骗防御；历史设计稿与验收记录 | [08-deception](../08-deception/README.md)；[09-history](../09-history/README.md) |

## 阅读顺序建议

1. **第一次理解响应面**：先读 [自主响应与响应处置](autonomous-response.md) 的「指令协议」「containment 自主响应引擎」「闸门总表」，再读 [响应效果复核](verification.md) 的「概念与来源分离」。
2. **改自动响应或处置指令（安全优先）**：[自主响应与响应处置](autonomous-response.md)（§2–§5、§9 限制）→ [命令执行闸门与审批](../04-ai/command-gate.md) → [认证、RBAC、审计与平台自保](../07-platform/security.md) → [部署与使用手册](../deployment.md) 的「响应处置」「配置」。
3. **处置后判断是否生效**：[响应效果复核](verification.md)（§3 关键机制、§6 限制）→ [自主响应与响应处置](autonomous-response.md)（租约到期复核与解除）→ [deploy/pilot/response-verification.md](../../deploy/pilot/response-verification.md)。
4. **改已遏制结案/复核口径**：[已遏制威胁结案](contained-closure.md)（§2 门禁、§4 接管与重开）→ [复核口径与自动结案](../03-detection/closure.md) → [AI 事件研判](../03-detection/triage.md) → [通知与待复核汇总](../03-detection/notify.md)。
5. **部署与运维响应能力**：[安装](../install.md)（签名密钥、`RESPONSE_ENABLED`、卸载 agent）→ [部署与使用手册](../deployment.md)（响应处置与配置、`ISOLATION_ALLOW`）→ [队列、集群与可观测性](../07-platform/cluster.md)（多节点同一把签名私钥与跨节点投递）→ [工具与发版](../07-platform/tooling.md)（CI 安全闸门）。

## 相关链接

- 总索引：[文档总索引](../README.md)
- 安装：[install.md](../install.md)
- 部署与使用：[deployment.md](../deployment.md)
- 结案包内说明：[server/internal/closurereview/README.md](../../server/internal/closurereview/README.md)
- 效果复核实测探针：[deploy/pilot/response-verification.md](../../deploy/pilot/response-verification.md)
