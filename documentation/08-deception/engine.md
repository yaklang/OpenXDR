# 独立欺骗引擎（DYGK）

独立欺骗引擎（DYGK）把诱饵运行逻辑从 OpenXDR 平台中抽离成可独立发布、按版本准入的运行产物：原生 Go 引擎（`native`）承载 SSH、HTTP 兼容模板、Linux 文件监视与有限模拟 Shell；Web 引擎（`dygk`）承载 HTML 隐藏入口、有界归档、模拟凭据验证、局部封禁与假后台。平台只保留契约、SDK、组授权、修订、实例分配与观察复核，通过受限 Unix 控制通道或 HTTPS 远程协议调度引擎。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[SSH 诱饵](ssh-decoy.md)、[多载体诱饵](multi-carrier-decoys.md)、[三层诱饵防御](decoy-defense.md)、[事件模型](../01-overview/events.md)、[数据模型](../01-overview/data-model.md)、[REST API](../07-platform/api.md)、[部署](../deployment.md)。

## 1. 总览与组件职责

| 组成 | 职责 | 源码 |
| --- | --- | --- |
| 契约 | 版本、配置校验、发布身份、白名单事实、模板与抽样窗口 | `server/deception/contract/version.go`、`server/deception/contract/engine.go`、`server/deception/contract/catalog.go` |
| 原生运行引擎 | SSH、HTTP、文件监视、模拟 Shell、SSH 诱饵策略 | `server/deception/native/`、`server/deception/sshdecoy/` |
| 运行入口 | `decoyhost` 托管/远程运行，`sshdecoy` 独立靶场 | `server/deception/runner/native.go`、`server/deception/runner/ssh.go`、`server/deception/cmd/` |
| SDK | 平台认证、租约、托管握手、产物摘要、令牌文件读取 | `server/deception/sdk/` |
| 平台控制面 | 全局开关、版本准入、修订、实例分配、观察入库与复核 | `server/internal/decoy/`、`server/internal/api/deception*.go`、`server/internal/api/decoy*.go` |
| DYGK Web 连接器与托管管理器 | 上游源码适配、事件导出、SQLite 积压、平台自动拉起 | `integrations/dygk/` |
| 控制台 | 运行模式、修订、停止、版本准入与运行状态 | `web/src/pages/DecoysPage.tsx`、`web/src/components/DeceptionEngine.tsx` |

**边界**：平台 server 不加载原生诱饵运行包，只引用契约与 SDK；原生代码沿用 `server/go.mod` 独立构建二进制；DYGK Web 在 Node 24 独立镜像中运行，不改变平台运行环境。全局开关默认关闭，`DECEPTION_ENABLED` 非空即锁定且优先于控制台（`server/internal/decoy/config.go:36`、`server/internal/decoy/config.go:44`）。

## 2. 统一启动与调度流程

主编排通过 `COMPOSE_PROFILES=dygk` 启用 `deception` 服务，默认关闭、不影响原有部署（`./docker-compose.yml:162`、`./docker-compose.yml:163`）。server 与引擎共用 `deception-control` 卷，引擎状态独占 `deception-data` 卷（`./docker-compose.yml:181`、`./docker-compose.yml:182`）。

```text
OpenXDR 主 docker compose（同一 .env）
        │
  server ──(Unix socket, 0700 目录 / 0600 socket)── deception 容器
        │                                              │
  /engine/poll ← 管理器每 5s 领取 job                   ├─ 每登记子目录 + connector.sqlite
  /engine/finished ← 退出确认                            ├─ engine.sqlite（DYGK 上游状态）
  /api/deception-runtime/v1/... ← 运行端 config/handshake/lease/observations
        │
  白名单观察入库 → 复核告警/incident → 现有研判与通知
```

### 2.1 控制通道启动

- `DYGK_CONTROL_SOCKET` 为空时不启动控制通道（`server/main.go:469`）。非空时要求 Linux，目录 `0700`、socket `0600`，已存在且非 socket 或正被占用则拒绝启动（`server/internal/api/deception_host.go:29`、`server/internal/api/deception_host.go:37`、`server/internal/api/deception_host.go:62`）。HTTP 超时 3s/10s/10s、头部上限 8 KiB（`server/internal/api/deception_host.go:66`）。
- 控制面挂 `HostedDeception`：`/api/deception-runtime/` 复用运行 handler，另提供 `POST /engine/poll` 与 `POST /engine/finished`（`server/internal/api/deception_host.go:82`、`server/internal/api/deception_host.go:84`、`server/internal/api/deception_host.go:85`、`server/internal/api/deception_host.go:192`）。socket 权限即管理面认证，不开放网络管理端口。
- 管理器 `runManager` 要求同时有 `DYGK_CONTROL_SOCKET` 与 `DYGK_STATE_DIR`，计算本地产物 `releaseInfo` 后每 5s 轮询（`integrations/dygk/web/manager.mjs:8`、`integrations/dygk/web/manager.mjs:9`、`integrations/dygk/web/manager.mjs:10`、`integrations/dygk/web/manager.mjs:56`）。收到 403（版本停用）时停止全部活动实例并确认退出（`integrations/dygk/web/manager.mjs:48`）。

### 2.2 版本识别与实例分配

- `/engine/poll` 校验 `release.Engine == "dygk"`、发布信息与最多 100 个实例（`server/internal/api/deception_host.go:204`）。未登记的 `engine/version/digest` 自动建 `DecoyEngineRelease`（`created_by = system:deception-host`）并审计 `deception_host_release_registered`（`server/internal/api/deception_host.go:218`）；版本已停用返回 403。
- 每轮把管理器心跳写入 `settings` 的 `deception.hosted`；控制台 `GET /api/deception/hosted-status` 在 30 秒内有心跳才显示在线，`GET /api/deception/hosted-release` 同样要求 30 秒内且版本启用（`server/internal/api/deception.go:64`、`server/internal/api/deception_host.go:338`）。
- 只扫描当前发布版本下 `active_revision_id` 指向 `spec.hosted=true` 修订且 `status=registered` 的登记；超过 100 条返回 422，不截断列表，避免管理器误停未返回的实例（`server/internal/api/deception_host.go:253`、`server/internal/api/deception_host.go:259`）。
- 实例分配持资产行锁：已有有效租约跳过；已请求停止或迁组则下发 `stop`；同修订已明确 `stopped`/`failed` 不复活；否则签发新令牌、标记、实例 UUID，写 `token_revision_id`、`runtime_state=starting` 并审计 `deception_host_instance_assigned`（`server/internal/api/deception_host.go:307`、`server/internal/api/deception_host.go:310`、`server/internal/api/deception_host.go:313`）。
- 管理器启动实例时把状态目录设为 `$DYGK_STATE_DIR/<登记ID>`，失败记录 `startup_failed`（`integrations/dygk/web/manager.mjs:45`）。`/engine/finished` 校验登记、实例、修订与发布摘要，允许旧令牌失效后确认退出；错误码限定 `delivery_failed`/`platform_unavailable`/`startup_failed`/`pending_on_stop`，积压 0–10000（`server/internal/api/deception_host.go:85`、`server/internal/api/deception_host.go:177`）。

## 3. 版本化协议与 SDK

### 3.1 契约常量与配置

`contract.Version = "0.1.0"`、`ProtocolVersion = 1`、`LeaseTTL = 90s`（`server/deception/contract/version.go:5`、`server/deception/contract/version.go:6`、`server/deception/contract/version.go:7`）。`EngineConfig` 默认值：`attachment=standalone`、`mode=observe`、`prefix=/_dygk`、`entries=3`、`branches=4`、`depth=4`、`maxNodes=256`、`requestLimit=120`（`server/deception/contract/engine.go:36`）。

- 严格解码：拒绝未知字段和尾随内容；`attachment` 仅 `standalone`/`gateway`，`mode` 仅 `observe`/`block`/`quarantine`；前缀须为 `/[a-zA-Z0-9_-]+(/...)*`；`gateway` 必须有合法业务 `upstream`，`standalone` 不得带 `upstream`；可信代理最多 16 个且须为明确 IP；资源参数边界 `entries 1–8`、`branches 1–64`、`depth 1–8`、`maxNodes 1–4096`、`requestLimit 4–1000`（`server/deception/contract/engine.go:40`、`server/deception/contract/engine.go:50`、`server/deception/contract/engine.go:65`、`server/deception/contract/engine.go:81`）。
- `Release` 含 `engine`（`native`/`dygk`）、`version`、`digest`（`sha256:` + 64 位十六进制）、`protocol`、`stateSchema`；版本与状态格式匹配 `^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,95}$`（`server/deception/contract/engine.go:87`、`server/deception/contract/engine.go:95`）。
- 原生发布身份由可执行文件实际 SHA-256 得出，`stateSchema=native-v1`（`server/deception/sdk/managed.go:26`、`server/deception/sdk/managed.go:40`）；DYGK 发布摘要覆盖上游 `lib/` 与 `web/` 下全部 `.js`/`.mjs`，`stateSchema=dygk-sqlite-v1`（`integrations/dygk/web/main.mjs:9`、`integrations/dygk/web/main.mjs:16`）。

### 3.2 运行端接口

新协议基址 `/api/deception-runtime/v1/deployments/{id}`，旧协议保留 `/api/decoy-runtime/{id}`（`server/deception/sdk/client.go` 与 `server/internal/api/decoyruntime.go:204`）。认证使用单登记 Bearer 令牌（64 位十六进制），并带 `X-Decoy-Instance`、`X-Decoy-Revision` 头（`server/internal/api/decoyruntime.go:213`）。

| 接口 | 作用 | 校验 |
| --- | --- | --- |
| `GET config` | 返回 `RuntimeConfig`：Manifest、修订、发布、配置、`stopRequested` | 令牌、组归属、资产锁、修订绑定 |
| `POST handshake` | 托管运行端领取 `starting` 租约 | 修订、发布、实例完全匹配；已请求停止则 409 |
| `POST lease` | 状态转换与续租（`starting`/`running`/`stopped`/`failed`），可带 `pending`、`errorCode` | 修订头匹配；停止或停用时只收最终状态 |
| `POST observations` | 每批 1–100 条白名单事实，逐条确认 | 必须持有运行租约；事实校验、动作模式、配额 |

实现位置：路由注册 `server/internal/api/deception.go:327`，修订绑定 `server/internal/api/deception.go:340`，停用版本处理 `server/internal/api/deception.go:351`，握手 `server/internal/api/deception.go:365`，修订头 `server/internal/api/deception.go:379`，停止后只收最终状态 `server/internal/api/deception.go:385`，观察租约检查 `server/internal/api/deception.go:409`，批量上限 `server/internal/api/deception.go:419`。

- 租约状态机在 `updateDecoyLease`：活跃租约被其他实例占用返回 409；同实例重复 `stopped`/`failed` 幂等 204；已结束实例不可重启；`starting` 不可回退或复活过期实例；`starting`/`running` 续租顺延令牌 24h（`server/internal/api/decoylease.go:22`、`server/internal/api/decoylease.go:55`、`server/internal/api/decoylease.go:59`、`server/internal/api/decoylease.go:80`、`server/internal/api/decoyruntime.go:105`）。
- 运行状态展示 `unreported`/`starting`/`running`/`stopped`/`failed`/`stale`/`stopping`，仅代表运行端回报，不证明进程存活或外部可达（`server/internal/api/decoylease.go:101`）。
- 平台响应体上限 8 KiB、HTTP 超时 5s、不跟随重定向；4xx 视为明确拒绝，网络错误/5xx/429 视为暂时故障（`server/deception/sdk/client.go:53`、`server/deception/sdk/client.go:94`）。租约提交对同一实例与状态幂等重试 2 次（`server/deception/sdk/lease.go:77`）。
- 托管客户端 `NewManagedClient` 校验发布身份后改走新协议，`starting` 通过 `/handshake` 提交 `Handshake{instance, revision, release}`（`server/deception/sdk/managed.go:12`、`server/deception/sdk/lease.go:65`）。令牌文件读取拒绝符号链接、非普通文件、权限过宽（常规 `0600`；`$CREDENTIALS_DIRECTORY` 内允许 `0440`）和超过 256 字节的内容，Windows 尚未校验 ACL（`server/deception/sdk/tokenfile.go:13`、`server/deception/sdk/tokenfile.go:24`、`server/deception/sdk/tokenfile.go:26`、`server/deception/sdk/tokenfile.go:32`）。

### 3.3 白名单事实

`FactKinds` 定义 DYGK 事实到平台观察类型的映射（`server/deception/contract/engine.go:124`）：

| 引擎事实 | 平台 kind | 说明 |
| --- | --- | --- |
| `entry` / `archive` / `verify_view` | `http_session` / `http_archive` / `http_verify` | 有界访问轨迹，不直接确认攻击 |
| `honeypot_triggered` | `dygk_triggered` | 模拟凭据触发，要求非空会话 |
| `honeypot_completed` | `http_completed` | 验证完成 |
| `ip_banned` / `blocked_request` | `web_source_blocked` / `web_request_blocked` | 局部封禁及后续请求 |
| `quarantine_started` / `quarantine_request` | `web_source_quarantined` / `web_quarantine_request` | 假后台启动及请求 |
| `export_gap` | `engine_export_gap` | 导出缺口，不宣称轨迹完整 |

事实仅含稳定 UUID、流代次 UUID、序号、发生时间、计数（0–1,000,000）、不透明会话（64 位十六进制）与类型；时间不得超前当前 5 分钟；`honeypot_triggered` 必须有会话（`server/deception/contract/engine.go:114`、`server/deception/contract/engine.go:133`、`server/deception/contract/engine.go:142`）。原生事实另受 `ValidEvent` 约束：SSH、HTTP、文件、Shell 各自允许固定事件名（`server/deception/contract/catalog.go:71`）。

## 4. 原生运行端与 SSH runner

`decoyhost` 是统一入口（`server/deception/runner/native.go:26`）：`-managed` 启用新协议，`-print-release` 输出产物身份，`-expected-kind` 校验平台载体与本地配置一致，`-platform`/`-deployment`/`-listen-host`（默认 `127.0.0.1`）/`-file-root`/`-host-key`/`-token-file` 控制运行；`DECOY_RUNTIME_TOKEN` 与 `-token-file` 互斥（`server/deception/runner/native.go:27`、`server/deception/runner/native.go:35`、`server/deception/runner/native.go:47`）。

- 启动顺序：读取令牌 → 构造客户端（托管时读可执行文件摘要）→ 拉 Manifest → 校验 `expected-kind` → `Acquire`（绑定端口或创建文件前取得独占租约）→ 按载体运行（`server/deception/runner/native.go:60`、`server/deception/runner/native.go:75`）。
- 30 秒探测周期：拉 Manifest 并续租；平台明确停止立即退出；暂时故障容忍到 `LeaseTTL-30s`（60 秒）前，单次抖动不让诱饵下线；Manifest 变化则停止旧实例（`server/deception/runner/native.go:123`、`server/deception/runner/native.go:139`）。
- 抽样：`contract.Sampled` 的噪声事件按类型 10 分钟窗口只上报一条，生命周期与标记命中逐条上报（`server/deception/contract/catalog.go:88`、`server/deception/contract/catalog.go:91`）。
- 载体：SSH 复用 `sshdecoy` 拒绝认证监听；HTTP 仅 GET/HEAD，根路径与 `/decoy/<ID>` 为诱饵页，并发槽 16、超限 429，`_dygk` 前缀与 verify 链接由策略控制（`server/deception/runner/native.go:187`、`server/deception/runner/native.go:194`、`server/deception/native/http.go`）；文件载体在选定父目录下创建 `archive-<UUID>/` 固定 `.md`，Linux inotify 监视打开/删除/修改，停止后核验内容再清理并上报 `file_removed`（`server/deception/native/file.go`、`server/deception/native/watch_linux.go`）；模拟 Shell 限 32 条命令、64 KiB 输入、2 分钟超时，无 `os/exec` 能力（`server/deception/native/shell.go`、`server/deception/runner/native.go`）。
- 退出时 5 秒内回写 `stopped`/`failed`；回写失败在运行端报错（`server/deception/runner/native.go` 的 `defer`）。
- `sshdecoy` 独立入口保留为靶场工具：默认仅回环 `127.0.0.1:2222`，必须显式给专用 host-key 与事件文件（已存在拒绝，16 MiB 上限），`-profile decoy|pause|padding` 与 `-template` 互斥，默认 `decoy`（`server/deception/runner/ssh.go`）。策略模板见 `server/deception/contract/catalog.go:44` 与 `server/deception/sshdecoy/profiles.go`。

原生 systemd 手工部署仍由 `decoyunit` 生成可审查 unit：`Restart=no`、平台失联退出码 75 时 60 秒后拉起、`MemoryMax=128M`，令牌经 `LoadCredential` 注入，文件载体用无 capability 的 root 且仅可写选定父目录（`server/internal/decoy/service.go:17`、`server/internal/decoy/service.go:61`、`server/internal/decoy/service.go:63`、`server/internal/decoy/service.go:64`、`server/internal/decoy/service.go:77`）。步骤见 [Linux 诱饵服务部署](../../deploy/decoy/README.md)；远程安装仍走每登记 `/opt/aidr-decoy/<UUID>/decoyhost`，兼容安装入口拒绝带引擎修订的登记（`server/internal/api/decoyinstall.go:93`、`server/internal/api/decoyinstall.go:94`），详见 [控制台远程安装](multi-carrier-decoys.md#9-控制台远程安装)。

## 5. DYGK Web 运行端与托管管理器

### 5.1 启动、泵送与故障降级

`start()` 要求 `DYGK_STATE_DIR`，按 `DYGK_CONTROL_SOCKET`（Unix socket）或 `DECOY_PLATFORM_URL`（HTTPS，仅回环允许 HTTP）连平台；先取 config，拒绝 `stopRequested`；目录 `0700`，创建 `connector.sqlite` 与 `engine.sqlite`（`integrations/dygk/web/main.mjs:27`、`integrations/dygk/web/main.mjs:30`、`integrations/dygk/web/main.mjs:34`、`integrations/dygk/web/main.mjs:36`、`integrations/dygk/web/main.mjs:37`、`integrations/dygk/web/main.mjs:42`）。

- 只支持 `kind=http` 且 `profile=decoy`；`clientChallenge=off`；`standalone` 用内置站点目录，`gateway` 用配置的 `upstream`（`integrations/dygk/web/main.mjs:40`、`integrations/dygk/web/main.mjs:43`）。
- 校验本地产物与平台 `release` 一致后 `handshake`，监听登记端口并进入 `running`；WebSocket 升级返回 501（`integrations/dygk/web/main.mjs:109`、`integrations/dygk/web/main.mjs:110`）。
- 泵送每秒一次、每轮最多 10 批（停止时 1 批），从上游 `readEvents(cursor, 100)` 读事件，经连接器过滤/抽样后发送，收到完整确认集合才删除本地积压（`integrations/dygk/web/main.mjs:49`、`integrations/dygk/web/main.mjs:114`、`integrations/dygk/web/platform.mjs:48`）。
- 心跳每 30 秒拉 config 并续租；`stopRequested` 则优雅停止；修订或产物摘要变化则报错并按故障处理（`integrations/dygk/web/main.mjs:119`、`integrations/dygk/web/main.mjs:120`、`integrations/dygk/web/main.mjs:127`）。
- 平台失联容忍至最后成功核验后 60 秒；`standalone` 直接停止，`gateway` 切到 `mode=off` 透传固定 upstream，已有封禁/隔离在原 TTL 内继续 403，不新增或延长（`integrations/dygk/web/main.mjs:87`、`integrations/dygk/web/main.mjs:89`、`integrations/dygk/web/main.mjs:94`、`integrations/dygk/web/main.mjs:124`）。
- 停止先关入口，再在 20 秒内补传；未清空或发送失败标 `failed` 并置 `pending_on_stop`；平台不可达时保留本地回执，由租约过期体现（`integrations/dygk/web/main.mjs:74`、`integrations/dygk/web/main.mjs:79`）。启动失败标 `startup_failed`（`integrations/dygk/web/main.mjs:129`）。

### 5.2 事件导出与连接器状态

上游原本只有同步 `onEvent` 回调；`prepare-upstream` 显式改写 `lib/server.js` 与 `lib/quarantine.js`，注入受摘要保护的扩展：`ox_export_meta`、`ox_export`、`ox_quarantine` 三表，持久 UUID、流代次与序号，表单状态推进与触发事实同事务提交，封禁/隔离状态与事实同事务提交（`integrations/dygk/web/export-feed.mjs:4`、`integrations/dygk/web/export-feed.mjs:5`、`integrations/dygk/scripts/prepare-upstream.mjs:47`、`integrations/dygk/scripts/prepare-upstream.mjs:70`）。

- 导出日志按 `maxEvents` 与保留期裁剪；游标失效、首个可用事件前已有淘汰或流清空换代时抛 `export_gap`，连接器写入缺口事实（`integrations/dygk/web/export-feed.mjs:11`、`integrations/dygk/web/export-feed.mjs:54`、`integrations/dygk/web/export-feed.mjs:59`）。
- 假后台状态持久保存来源 TTL（默认 30 分钟）、请求计数与已揭示入口，重启恢复；预算与状态不因重启重置（`integrations/dygk/web/export-feed.mjs:28`、`integrations/dygk/web/export-feed.mjs:32`、`integrations/dygk/web/export-feed.mjs:68`）。
- `ConnectorState` 仅接受白名单 9 类事实，忽略 12 类上游辅助事件，遇到未知类型以 `fatal` 停止；会话 ID 用本地随机 salt 做 HMAC-SHA256 匿名化；5 类噪声事实按 kind+会话 10 分钟抽样；积压上限 10000；`pending` 表持久化，确认后才删除（`integrations/dygk/web/state.mjs:4`、`integrations/dygk/web/state.mjs:5`、`integrations/dygk/web/state.mjs:7`、`integrations/dygk/web/state.mjs:33`、`integrations/dygk/web/state.mjs:37`、`integrations/dygk/web/state.mjs:40`、`integrations/dygk/web/state.mjs:58`）。

## 6. 平台控制面、数据模型与复核

### 6.1 表与字段

| 实体 | 关键字段 | 约束与语义 |
| --- | --- | --- |
| `DecoyDeployment` | `asset_id`、`kind`、`profile`、`template`、`port`、`status`、`token_hash`、`token_group_id`、`token_expires_at`、`runtime_instance_id`、`runtime_state`、`runtime_pending`、`runtime_error`、`install_state`、`active_revision_id`、`token_revision_id`、`stop_requested` | 同资产同端口登记唯一；`file`/`shell` 同资产同资源唯一；运行状态 `unknown/starting/running/stopped/failed`；安装状态 `idle/installing/installed/unconfirmed`（`server/ent/schema/decoydeployment.go:16`、`server/ent/schema/decoydeployment.go:47`） |
| `DecoyObservation` | `id`、`deployment_id`、`revision_id`、`kind`、`generation`、`session_id`、`trigger_key`、`payload_hash`、`occurred_at`、`details`、`incident_id` | 标记命中按 `(deployment, generation)` 唯一；触发键非空唯一；按接收时间与登记索引（`server/ent/schema/decoydeployment.go:56`、`server/ent/schema/decoydeployment.go:74`） |
| `DecoyRevision` | `deployment_id`、`number`、`release_id`、`spec`、`created_by` | 不可变；`(deployment, number)` 唯一（`server/ent/schema/decoydeployment.go:79`、`server/ent/schema/decoydeployment.go:92`） |
| `DecoyEngineRelease` | `engine`、`version`、`digest`、`protocol`、`state_schema`、`enabled` | `(engine, version, digest)` 唯一（`server/ent/schema/decoydeployment.go:97`、`server/ent/schema/decoydeployment.go:112`） |

### 6.2 管理 API 与状态机

| 端点 | 行为 |
| --- | --- |
| `GET/PUT /api/deception/config` | 读/改全局开关；环境变量锁定时冲突 409；写入审计 `deception_config_updated`（`server/internal/api/deception_config.go:37`、`server/internal/api/deception_config.go:51`） |
| `GET /api/deception/hosted-status`、`GET /api/deception/hosted-release` | 管理器在线状态与实际托管版本（`server/internal/api/deception.go:46`、`server/internal/api/deception.go:69`） |
| `GET/POST /api/deception/releases`、`POST .../{id}/disable` | 版本列表最多 200 条；准入/停用仅全局 admin；审计 `deception_release_admitted`、`deception_release_disabled`（`server/internal/api/deception.go:84`、`server/internal/api/deception.go:98`、`server/internal/api/deception.go:138`） |
| `GET/POST /api/decoys/{id}/revisions` | 修订历史最多 100 条；切换须 `status=registered` 且旧实例退出、`expectedRevision` 乐观锁匹配；校验版本启用、DYGK 仅 HTTP/decoy、托管仅 DYGK、原生仅 standalone/observe、状态格式一致（否则 422）；创建新修订并清旧令牌（`server/internal/api/deception.go:169`、`server/internal/api/deception.go:188`） |
| `POST /api/decoys/{id}/stop` | 仅对已有修订的登记设置 `stop_requested`，返回 202；仍需等实例确认（`server/internal/api/deception.go:289`） |

观察入库在 `DeceptionRuntime` 内：事实与已授权动作必须匹配（`ip_banned` 需 `block`，隔离事实需 `quarantine`，`server/internal/api/deception.go:434`）；同一 ID 同修订同内容幂等、不同内容 409；原生事实与载体匹配；`marker_used` 同代只记一次；24 小时结构化观察达到 10000 条返回 429（`server/internal/api/deception.go:479`）；`details` 仅存来源类型、流代次、序号与计数（`server/internal/api/deception.go:493`）。

复核触发：`decoy.AutoReview` 只对 `marker_used`、`ssh_marker_followed`、`dygk_triggered` 自动开单，严重度 3；访问类可人工复核，严重度 2（`server/internal/decoy/catalog.go:20`、`server/internal/decoy/catalog.go:24`）。触发键由修订、类型、会话及重开后缀组成；同会话挂到已有复核单，若原单已结则新开（`server/internal/api/deception.go:490`、`server/internal/api/decoyreview.go:114`）。复核事件使用 `source=decoy`、`class_uid=0`、`attribution=unconfirmed`，告警规则为 `decoy.observation.<kind>`（`server/internal/api/decoyreview.go:84`、`server/internal/api/decoyreview.go:97`、`server/internal/decoy/catalog.go:17`）。仅有诱饵观察时只站内复核，不触发自动主机隔离；人工或 AI 复核口径与既有诱饵一致。

控制台在「资产 → 诱饵管理」展示运行状态、待补传数量（未上报显示“未上报”）、错误码与入口“未验证”，并提供引擎配置/修订/停止与版本准入入口（`web/src/pages/DecoysPage.tsx:15`、`web/src/pages/DecoysPage.tsx:100`、`web/src/pages/DecoysPage.tsx:107`、`web/src/components/DeceptionEngine.tsx:9`、`web/src/components/DeceptionEngine.tsx:39`、`web/src/components/DeceptionEngine.tsx:91`）。

## 7. 上游源码集成、构建、升级与回退

### 7.1 锁文件与源码来源

`integrations/dygk/upstream.lock.json` 记录仓库 `https://github.com/ZacharyZcR/DropYourGunKid.git`、commit/revision `bd8515a0b930f530eec0d13955fe502d8c8e9e25`、版本 `0.1.0`、许可 `UNLICENSED`、协议 `1` 与逐文件 SHA-256（`integrations/dygk/upstream.lock.json:2`、`integrations/dygk/upstream.lock.json:3`、`integrations/dygk/upstream.lock.json:6`）。

| 配置 | 默认 | 说明 |
| --- | --- | --- |
| `DYGK_SOURCE` | `local` | `local` 用本地源码，`remote` 按锁文件拉取完整 commit；非法值报错（`integrations/dygk/scripts/source.mjs:17`、`integrations/dygk/scripts/source.mjs:18`） |
| `DYGK_LOCAL_SOURCE` | `local-source` | 相对 `integrations/dygk/` 解析；必须为普通目录，缺失直接报错不回退（`integrations/dygk/scripts/source.mjs:19`、`integrations/dygk/scripts/source.mjs:32`） |
| `DYGK_UPSTREAM_TOKEN` | 空 | 远端私有仓库读取令牌；只允许 GitHub HTTPS，经子进程环境传递并清除 Git trace（`integrations/dygk/scripts/upstream-git.mjs:10`、`integrations/dygk/scripts/upstream-git.mjs:14`） |

- 两种来源都核验文件摘要、拒绝符号链接与越界路径，CRLF 规范化为 LF（`integrations/dygk/scripts/source.mjs:54`、`integrations/dygk/scripts/source.mjs:58`）。
- `prepare-upstream.mjs` 校验缓存 `.prepared.json` 与适配摘要，适配位置不匹配或上游新增未知事件时停止（`integrations/dygk/scripts/prepare-upstream.mjs:20`、`integrations/dygk/scripts/prepare-upstream.mjs:24`）；`--refresh` 强制重建；`--ci` 在未配置来源且默认本地源码缺失时输出 `available=false` 并跳过私有依赖，显式配置错误仍失败（`integrations/dygk/scripts/prepare-upstream.mjs:80`、`integrations/dygk/scripts/prepare-upstream.mjs:86`、`integrations/dygk/scripts/prepare-upstream.mjs:90`）。
- `stage-runtime.mjs` 只打包 `lib/`、`package.json`、`.prepared.json`、`web/`、`scripts/` 与许可文件，写 `engine-manifest.json` 和 `UPSTREAM-NOTICE`（`integrations/dygk/scripts/stage-runtime.mjs:10`、`integrations/dygk/scripts/stage-runtime.mjs:12`、`integrations/dygk/scripts/stage-runtime.mjs:13`）。
- 候选更新 `update-upstream.mjs`：本地内容变化生成 `local-<摘要前16位>` 快照版本，远端要求完整 40 位 commit；失败恢复锁文件；随后跑上游测试与导出测试（`integrations/dygk/scripts/update-upstream.mjs:23`、`integrations/dygk/scripts/update-upstream.mjs:26`、`integrations/dygk/scripts/update-upstream.mjs:37`）。

### 7.2 镜像与部署

- 多阶段镜像：Go 1.26.9 构建静态 `decoyhost`，Node 24.22.1 准备并暂存运行包，最终镜像含 `decoyhost`、运行包，`USER 10001`，默认 `DYGK_STATE_DIR=/data`、`DYGK_LISTEN_HOST=0.0.0.0`，入口 `node web/manager.mjs`（`integrations/dygk/Dockerfile:13`、`integrations/dygk/Dockerfile:19`、`integrations/dygk/Dockerfile:25`、`integrations/dygk/Dockerfile:28`）。
- 主编排：`DYGK_VERSION` 固定镜像标签；`DYGK_BIND_IP` 默认 `127.0.0.1`、`DYGK_PORT_RANGE` 默认 `18080-18179`；容器只读根文件系统、丢全部 capability、`mem_limit 512m`、`pids_limit 64`、停止宽限 30s（`./docker-compose.yml:173`、`./docker-compose.yml:184`、`./docker-compose.yml:185`、`./docker-compose.yml:188`、`./docker-compose.yml:189`、`./docker-compose.yml:190`）。构建凭据经 BuildKit secret 注入，不进入镜像（`./docker-compose.yml:172`、`./docker-compose.yml:214`）。
- HA：只在选定的一个应用节点运行管理器，SQLite 状态留在该节点卷，运行租约不能替代状态复制；`docker-compose.dygk.yml` 仅补充 server 控制 socket、`deception` 服务与 `127.0.0.1:18179:18179`，`DYGK_IMAGE` 必须显式指定已验收镜像（`deploy/ha/docker-compose.dygk.yml:6`、`deploy/ha/docker-compose.dygk.yml:11`、`deploy/ha/docker-compose.dygk.yml:26`、`deploy/ha/dygk.md:3`）。`release.sh` 检测到该文件时自动合并，不分发文件、不改 `.env`（`deploy/ha/release.sh:108`）。
- 完整启动、升级、冷备份、隔离恢复演练步骤见 [HA DYGK 部署说明](../../deploy/ha/dygk.md)；运行包构建与源码来源见 [运行包 README](../../integrations/dygk/README.md)。

### 7.3 升级与回退规则

1. 先在控制台请求停止，等实例回报 `stopped`/`failed`；有未确认积压时先排查补传，不能直接把旧积压转报新修订（`integrations/dygk/web/main.mjs` 的 revision 检查）。
2. 在同一 `.env` 更新 `DYGK_VERSION` 并重启引擎服务；新产物自动回报版本，控制台选匹配修订后启动（`server/internal/api/deception.go:188`）。
3. 切换修订要求旧实例租约失效、状态格式 `stateSchema` 一致；不兼容时返回 422，需新登记与明确迁移（`server/internal/api/deception.go:188`）。
4. 历史配置恢复会创建新修订，不覆盖历史证据；回退镜像不等于回退 SQLite 数据，升级前须对状态卷做冷备份或存储快照（`deploy/ha/dygk.md:49`、`deploy/ha/dygk.md:58`）。

## 8. 失败策略、边界与验收状态

- **失败策略**：契约与配置严格解码、未知字段拒绝；发布摘要必须与实际产物一致；平台明确拒绝立即停止，暂时故障容忍到租约/60 秒窗口；导出缺口显式记录；旧修订有未确认积压禁止换修订；版本停用后只收最终状态、不再续租（`server/deception/contract/engine.go:40`、`server/deception/runner/native.go:139`、`integrations/dygk/web/main.mjs:124`、`server/internal/api/deception.go:385`）。
- **事实边界**：不接收来源 IP、Cookie、真实或模拟凭据、任意请求体、原始会话 ID 或自报模型身份；访问/打开不证明读取正文或攻击意图，归因始终 `unconfirmed`；`running` 不证明 DNS、入口代理、防火墙或外部可达（`server/deception/contract/catalog.go:65`、`server/internal/api/decoyreview.go:86`、`server/internal/api/decoylease.go:100`）。
- **接入边界**：`gateway` 要求业务统一经引擎入口，原业务端口不能继续开放；支持有界 HTML 注入，JSON/SSE/压缩/超大 HTML 透传，WebSocket 返回 501；可信代理只接受明确 IP，共享 NAT 可能导致多人共用出口（`integrations/dygk/web/main.mjs:110`、`integrations/dygk/README.md`）。
- **容量边界**：单发布版本最多 100 个托管登记；每批 1–100 条观察；单登记每日结构化观察 10000 条；连接器本地积压上限 10000；假后台来源表保留最近 1000 条；原生 HTTP 并发 16（`server/internal/api/deception_host.go:259`、`server/internal/api/deception.go:419`、`server/internal/api/deception.go:479`、`integrations/dygk/web/state.mjs:40`、`integrations/dygk/web/export-feed.mjs:30`、`server/deception/runner/native.go:187`）。
- **CI**：`.github/workflows/ci.yml` 在 `integrations/dygk/**` 或 `server/deception/**` 变更时触发 `deception-runtime` 任务（`.github/workflows/ci.yml:57`、`.github/workflows/ci.yml:207`）：`npm test`、准备源码、上游测试、暂存运行包、`go test -race ./deception/... ./internal/decoy`；来源可用时验证 `docker compose --profile dygk config`、构建镜像并核对 `node web/main.mjs --print-release` 与 `decoyhost -print-release`（`.github/workflows/ci.yml:232`、`.github/workflows/ci.yml:248`、`.github/workflows/ci.yml:253`、`.github/workflows/ci.yml:254`）。普通 CI 缺私有源码时会明确跳过依赖检查，跳过不等于完整验收（`integrations/dygk/scripts/prepare-upstream.mjs:88`）。
- **独立发布**：`.github/workflows/deception-engine.yml` 由手动或 `dygk-v*` 标签触发；native 任务测试并交叉构建 linux amd64/arm64 `decoyhost` 与 SHA256SUMS；镜像任务仅在 `vars.DYGK_DISTRIBUTION_AUTHORIZED == 'true'` 时推送 `ghcr.io/<owner>/openxdr-deception`（`.github/workflows/deception-engine.yml:6`、`.github/workflows/deception-engine.yml:23`、`.github/workflows/deception-engine.yml:37`、`.github/workflows/deception-engine.yml:80`）。上游许可为 `UNLICENSED`，公开分发需确认授权。
- **测试**：Go 侧覆盖契约、原生运行、SSH 诱饵、令牌文件与集成闭环；Node 侧 `tests/feed.test.mjs`、`tests/source.test.mjs`、`tests/recovery.test.mjs` 覆盖导出/缺口/抽样、来源选择与摘要、重启积压与断连补传、错误产物拒绝，`tests/runtime-probe.mjs` 供真实运行端探针（`integrations/dygk/package.json`）。
- **验收记录（据文档，未在本次重建复验）**：2026-10-29 在现有 HA 环境完成本地独立镜像构建、真实 Node/PostgreSQL 集成、单管理器生产回环（版本识别 → 修订 → running → entry/archive 入库 → stopped → 监听关闭），测试登记已撤销（`deploy/ha/dygk.md:68`、`integrations/dygk/README.md`）。**未完成**：真实业务代理接入、生产 `block`/`quarantine` 拦截验收、引擎状态恢复与升级回退演练、跨节点故障切换、长时间稳定性；Windows 上游测试受 SQLite 清理权限限制（`deploy/ha/dygk.md:78`、`integrations/dygk/README.md`）。

## 9. 源码地图

| 路径 | 职责 |
| --- | --- |
| `server/deception/contract/version.go` | 契约版本、协议版本、租约 TTL 常量 |
| `server/deception/contract/engine.go` | 引擎配置、发布、握手、事实结构及校验、白名单映射 |
| `server/deception/contract/catalog.go` | 载体策略、Manifest、事件类型、抽样窗口 |
| `server/deception/native/` | HTTP、文件、Shell、SSH 适配、Linux 文件监视 |
| `server/deception/sshdecoy/` | 独立 SSH 诱饵服务与运行策略模板 |
| `server/deception/runner/` | `decoyhost` 托管/远程运行循环与 `sshdecoy` 独立入口 |
| `server/deception/sdk/` | 平台客户端、租约、托管握手、产物摘要、令牌文件 |
| `server/deception/cmd/decoyhost/`、`cmd/sshdecoy/` | 独立二进制入口 |
| `server/internal/decoy/` | 全局开关、systemd unit 生成、观察复核策略 |
| `server/internal/api/deception.go` | 版本/修订/停止管理 API 与新版运行 handler |
| `server/internal/api/deception_host.go` | 受限 Unix socket 控制面、轮询与退出确认 |
| `server/internal/api/deception_config.go` | 全局开关 API 与管理路由闸门 |
| `server/internal/api/decoylease.go` | 租约状态机与运行状态展示 |
| `server/internal/api/decoyruntime.go` | 旧运行接口、令牌签发与认证 |
| `server/internal/api/decoyreview.go` | 观察复核开单、会话归并与复核事件 |
| `server/internal/api/decoys.go`、`decoyinstall.go` | 登记列表、权限/资产锁、兼容远程安装 |
| `server/ent/schema/decoydeployment.go` | 四张诱饵实体的字段与索引 |
| `integrations/dygk/web/main.mjs` | DYGK 运行端启动、泵送、心跳、降级与停止 |
| `integrations/dygk/web/manager.mjs` | 托管管理器轮询与实例生命周期 |
| `integrations/dygk/web/state.mjs` | 连接器 SQLite 状态、白名单、抽样与积压 |
| `integrations/dygk/web/export-feed.mjs` | 上游事件导出、流代次、缺口与假后台持久化 |
| `integrations/dygk/web/platform.mjs` | 平台 HTTP/Unix socket 客户端 |
| `integrations/dygk/scripts/` | 源码获取、摘要校验、适配、缓存、候选更新与打包 |
| `integrations/dygk/tests/` | Node 侧单元与恢复测试 |
| `integrations/dygk/upstream.lock.json`、`Dockerfile` | 上游版本与摘要、独立镜像构建 |
| `deploy/ha/docker-compose.dygk.yml`、`deploy/ha/dygk.md` | HA 单节点部署与升级/恢复说明 |
| `deploy/decoy/README.md` | Linux 手工诱饵服务部署 |
| `.github/workflows/ci.yml`、`deception-engine.yml` | CI 校验与独立引擎发布 |
| `web/src/pages/DecoysPage.tsx`、`web/src/components/DeceptionEngine.tsx` | 控制台诱饵管理与引擎配置界面 |
