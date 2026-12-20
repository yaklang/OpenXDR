# 诱饵防御

诱饵防御分部覆盖 OpenXDR 的欺骗面：独立 SSH 诱饵靶场、多载体（SSH / HTTP / 文件 / 模拟 Shell）通用诱饵、三层运行策略，以及抽离为独立发布物的欺骗引擎（DYGK）。平台侧默认关闭，开关存 `settings` 表键 `deception` 并由 `DECEPTION_ENABLED` 锁定（`server/internal/decoy/config.go:13`、`server/internal/decoy/config.go:30`、`server/main.go:348`）；核心代码在 `server/internal/decoy/`、`server/deception/`、`server/internal/api/` 与 `integrations/dygk/`。

> 基线：v0.7.0（2026-12-16），以当前代码为准。返回 [文档总索引](../README.md)。相关：[安装](../install.md)、[部署与使用手册](../deployment.md)。

## 本节文档

| 文档 | 讲什么 | 什么时候读 |
|---|---|---|
| [SSH 诱饵](ssh-decoy.md) | 独立靶场服务（`server/deception/sshdecoy/`、`server/cmd/sshdecoy/`）：固定 Banner 与三种运行策略、`verify-<marker>` 标记核实、诊断事件、并发与超时边界；明确不是生产防护、不确认访问者身份 | 做授权诱骗实验；改 `sshdecoy` 或排查其事件 |
| [多载体诱饵](multi-carrier-decoys.md) | 四类载体登记、令牌签发与运行租约、HTTP/HTML 页面、Linux 文件打开监视、模拟 Shell、观察回传与人工复核开单、控制台远程安装（systemd 250+） | 布放或验收通用诱饵；改登记 / 令牌 / 租约 / 远程安装 |
| [三层诱饵防御](decoy-defense.md) | 策略目录与互斥（`decoy` / `pause` / `padding`）、暂停注入与输出填充的实验证据、`sshdecoy.Event` 与 `decoy.Observation` 事件契约、自动开单与接入边界 | 开发或验收三层诱饵防御；核对策略与证据边界 |
| [独立欺骗引擎（DYGK）](engine.md) | 版本化契约（`ProtocolVersion=1`、`LeaseTTL=90s`）、native / dygk 运行端与 SDK、平台控制面与修订/准入、`integrations/dygk` 上游锁文件与镜像、部署升级与回退、验收状态 | 部署或更新 DYGK；改 `server/deception/`、`integrations/dygk/` |

## 本域源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/decoy/` | 平台侧策略与开关：`config.go`（全局开关 `Store`、`Validate`、`Load`、`Enabled`，`server/internal/decoy/config.go:30`、`server/internal/decoy/config.go:36`、`server/internal/decoy/config.go:44`）、`catalog.go`（`AutoReview` / `ReviewSeverity`，`server/internal/decoy/catalog.go:20`、`server/internal/decoy/catalog.go:24`）、`service.go`（systemd unit 与文件父目录校验，`server/internal/decoy/service.go:17`、`server/internal/decoy/service.go:87`）、`install.go`（远程安装脚本，`server/internal/decoy/install.go:16`） |
| `server/deception/contract/` | 契约：`version.go`（`Version` / `ProtocolVersion` / `LeaseTTL`，`server/deception/contract/version.go:5-7`）、`catalog.go`（3 策略 × 4 载体目录、`ValidEvent`、抽样窗口，`server/deception/contract/catalog.go:18`、`server/deception/contract/catalog.go:71`、`server/deception/contract/catalog.go:88`）、`engine.go`（`EngineConfig`、`Release`、`Fact` 白名单，`server/deception/contract/engine.go:21`、`server/deception/contract/engine.go:87`、`server/deception/contract/engine.go:114`） |
| `server/deception/sshdecoy/` | 独立 SSH 诱饵：模板与连接限制（`server/deception/sshdecoy/server.go:18`、`server/deception/sshdecoy/server.go:43`、`server/deception/sshdecoy/server.go:155`）、`MaxProfileBannerBytes=8192` 与 `resolveProfile` 互斥解析（`server/deception/sshdecoy/profiles.go:10`、`server/deception/sshdecoy/profiles.go:17`） |
| `server/deception/native/` | 四载体实现与 Linux inotify 监视：`HTTPHandler`、`InstallFile`、`Shell`、`ServeSSH`、`WatchFile`（`server/deception/native/http.go:14`、`server/deception/native/file.go:23`、`server/deception/native/shell.go:12`、`server/deception/native/ssh.go:13`、`server/deception/native/watch_linux.go:15`） |
| `server/deception/runner/` | 运行入口：`decoyhost` 运行循环（`server/deception/runner/native.go:26`）与 `sshdecoy` CLI（`server/deception/runner/ssh.go:19`） |
| `server/deception/sdk/` | 运行端 SDK：`Client` 与 `Manifest` / `Record`（`server/deception/sdk/client.go:38`、`server/deception/sdk/client.go:99`、`server/deception/sdk/client.go:137`）、租约状态机（`server/deception/sdk/lease.go:14`、`server/deception/sdk/lease.go:41`）、托管握手与产物摘要（`server/deception/sdk/managed.go:12`、`server/deception/sdk/managed.go:26`）、令牌文件读取 |
| `server/cmd/{decoyhost,decoyunit,sshdecoy}/` | 独立二进制入口（`server/cmd/decoyhost/main.go:15`、`server/cmd/decoyunit/main.go:12`、`server/cmd/sshdecoy/main.go:9`）；`server/deception/cmd/` 下有 decoyhost 与 sshdecoy 入口（无 decoyunit） |
| `server/internal/api/` | 管理面与运行面：登记/撤销（`server/internal/api/decoys.go:25`、`server/internal/api/decoys.go:51`）、全局开关与门禁（`server/internal/api/deception_config.go:15`、`server/internal/api/deception_config.go:26`）、版本/修订/停止（`server/internal/api/deception.go:45`、`server/internal/api/deception.go:327`）、控制 socket（`server/internal/api/deception_host.go:29`）、旧运行协议与租约（`server/internal/api/decoyruntime.go:118`、`server/internal/api/decoylease.go:14`）、观察复核开单（`server/internal/api/decoyreview.go:20`、`server/internal/api/decoyreview.go:84`）、远程安装（`server/internal/api/decoyinstall.go:28`） |
| `server/ent/schema/decoydeployment.go` | 四张表：`DecoyDeployment`（`server/ent/schema/decoydeployment.go:14`）、`DecoyObservation`（`server/ent/schema/decoydeployment.go:56`）、`DecoyRevision`（`server/ent/schema/decoydeployment.go:79`）、`DecoyEngineRelease`（`server/ent/schema/decoydeployment.go:97`） |
| `integrations/dygk/` | DYGK 运行包：`upstream.lock.json` 锁定上游提交与文件摘要（`integrations/dygk/upstream.lock.json:2`）、`scripts/` 源码获取与适配、`web/` 运行端/托管管理器/导出、`tests/` 与独立镜像 |
| `deploy/decoy/README.md`、`deploy/ha/dygk.md`、`deploy/ha/docker-compose.dygk.yml` | Linux systemd 手工部署、HA 单节点 DYGK 部署与升级/恢复 |
| `validation/ssh-decoy/` | 靶场实验脚本、证据与十轮评估索引（`validation/ssh-decoy/README.md:3`） |
| `web/src/pages/DecoysPage.tsx`、`web/src/components/DeceptionEngine.tsx`、`web/src/api.ts` | 控制台「资产 → 诱饵管理」与引擎配置/升级界面（`web/src/pages/DecoysPage.tsx:17`、`web/src/components/DeceptionEngine.tsx:39`、`web/src/api.ts:2414`）；路由与导航见 `web/src/App.tsx:102`、`web/src/app/nav.tsx:42` |
| `docker-compose.yml`、`deploy/install/docker-compose.yml`、`.github/workflows/ci.yml` | `dygk` profile（默认关闭）与 `deception-control` / `deception-data` 卷（`./docker-compose.yml:159`、`./docker-compose.yml:181`）、安装编排（`deploy/install/docker-compose.yml:115`）、CI `deception-runtime` 作业（`.github/workflows/ci.yml:200`） |
| `server/main.go`、`server/internal/janitor/janitor.go` | 启动接线：开关存储（`server/main.go:348`）、控制 socket（`server/main.go:429`）、远程安装与运行端路由（`server/main.go:1414`、`server/main.go:1468`）；过期未开单观察清理（`server/internal/janitor/janitor.go:439`） |

## 边界与相邻分部

| 主题 | 归属 |
|---|---|
| 事件字段与 class_uid、四张诱饵表在整体数据模型中的位置、启动装配 | [01-overview](../01-overview/README.md)：[事件模型](../01-overview/events.md)、[数据模型](../01-overview/data-model.md)、[运行时](../01-overview/runtime.md) |
| 端点采集、主机接入与 SSH 凭据（远程安装复用 `hostimport`） | [02-collection](../02-collection/README.md)：[agent](../02-collection/agent.md)、[enrollment](../02-collection/enrollment.md) |
| 诱饵观察开单后的统一复核口径与自动结案 | [03-detection](../03-detection/README.md)：[复核口径与自动结案](../03-detection/closure.md) |
| AI 研判、Copilot 会话与命令闸门（远程安装使用 SSH 执行） | [04-ai](../04-ai/README.md)：[Copilot](../04-ai/copilot.md)、[命令执行闸门](../04-ai/command-gate.md) |
| 响应隔离与结束进程（agent `respond`） | [05-response](../05-response/README.md)：[自主响应](../05-response/autonomous-response.md) |
| 资产与分组（诱饵登记绑定已分组资产） | [06-assets](../06-assets/README.md)：[资产图谱](../06-assets/asset-map.md) |
| 全量 REST 端点与权限、安全审计、控制台导航、发版与工具 | [07-platform](../07-platform/README.md)：[REST API](../07-platform/api.md)、[安全](../07-platform/security.md)、[管理控制台](../07-platform/console.md)、[工具与发版](../07-platform/tooling.md) |
| 十轮 SSH 诱饵评估历史报告 | [09-history](../09-history/README.md)：[首轮评估](../09-history/ssh-decoy/ssh-decoy-evaluation.md)、[第十轮](../09-history/ssh-decoy/ssh-decoy-evaluation-round10.md) |

本分部**不写**：agent/sensor 采集实现、Sigma/关联/AI 研判内部算法、响应指令签名与执行、全量 API 与 RBAC、集群与部署细节；这些按上表跳转。

## 阅读顺序建议

1. **第一次了解诱饵防御**：本页 → [三层诱饵防御](decoy-defense.md)（策略与证据边界）→ [多载体诱饵](multi-carrier-decoys.md)（登记→令牌→租约→观察→复核）→ [SSH 诱饵](ssh-decoy.md)。
2. **布放与验收通用诱饵**：[多载体诱饵](multi-carrier-decoys.md) → 控制台远程安装（[多载体诱饵 §9](multi-carrier-decoys.md#9-控制台远程安装)）→ [Linux 诱饵服务部署](../../deploy/decoy/README.md) → 验证与限制（[多载体诱饵](multi-carrier-decoys.md)）。
3. **做授权诱骗实验或改 `sshdecoy`**：[SSH 诱饵](ssh-decoy.md) → [三层诱饵防御](decoy-defense.md) → [靶场实验说明](../../validation/ssh-decoy/README.md) → [第十轮评估](../09-history/ssh-decoy/ssh-decoy-evaluation-round10.md)。
4. **部署、升级或回退 DYGK**：[独立欺骗引擎](engine.md) → [统一启动的欺骗引擎](../../integrations/dygk/README.md) → [HA 中的 DYGK](../../deploy/ha/dygk.md) → [部署与使用手册](../deployment.md)（配置表与 `dygk` profile）。
5. **改控制面、数据表或接口**：[独立欺骗引擎](engine.md) → [数据模型](../01-overview/data-model.md) → [REST API](../07-platform/api.md)；开关与门禁见 [三层诱饵防御](decoy-defense.md) 与 [多载体诱饵](multi-carrier-decoys.md)。

## 相关链接

- 总索引：[文档总索引](../README.md)
- 安装：[install.md](../install.md)
- 部署与使用：[deployment.md](../deployment.md)
- 运行包与上游：[integrations/dygk/README.md](../../integrations/dygk/README.md)
- Linux 诱饵服务部署：[deploy/decoy/README.md](../../deploy/decoy/README.md)
- HA 环境 DYGK：[deploy/ha/dygk.md](../../deploy/ha/dygk.md)
- 靶场实验：[validation/ssh-decoy/README.md](../../validation/ssh-decoy/README.md)
