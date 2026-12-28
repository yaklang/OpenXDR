# 端点采集 agent

`openxdr-agent`（Rust crate `openxdr-agent`，工作目录 `agent/`）是部署在每台受管 Linux / Windows 主机上的端点采集程序：采集进程、文件、认证、网络、DNS、持久化点、清单等事件，在 agent 侧归一化为 OCSF 风格 JSON 后经 gRPC 上报 server，同时接收并执行响应指令。源码入口为 `agent/src/main.rs:36`，采集层入口为 `agent/src/collector/mod.rs:121`；本页只讲 agent，流量探针见 [流量探针 sensor](sensor.md)，事件字段完整 schema 见 [事件模型参考](../01-overview/events.md)，响应动作细节见 [自主响应与响应处置](../05-response/autonomous-response.md)。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[流量探针 sensor](sensor.md)、[主机在线接入与文档导入](enrollment.md)、[事件模型参考](../01-overview/events.md)、[检测与降噪主链路](../03-detection/pipeline.md)、[自主响应与响应处置](../05-response/autonomous-response.md)。

## 1. 总体结构

### 1.1 crate、特性与模块树

`agent/Cargo.toml` 定义两个二进制：默认 `openxdr-agent`（`agent/src/main.rs`）与托盘 `openxdr-tray`（`agent/src/tray/main.rs`）；可选特性 `ebpf`（eBPF 采集，需 nightly + bpf-linker）与 `execblock`（Linux 按内容执行拦截，需 BPF LSM + clang CO-RE）。默认构建不依赖任何外部二进制（protoc 由 `protoc-bin-vendored` 分发，`agent/Cargo.toml:83`）。

| 模块 | 路径 | 职责 |
|---|---|---|
| 入口/会话循环 | `agent/src/main.rs` | 命令行子命令、注册/重连、采集任务生命周期、升级、指令通道、停止排空 |
| 采集层 | `agent/src/collector/` | 平台差异封死在内部，对外只暴露一个 `mpsc` 事件 channel（`agent/src/collector/mod.rs:121`） |
| 上报队列/缓存 | `agent/src/delivery.rs`、`agent/src/spool.rs` | 内存队列 → 落盘批次 → 分段上报 → 确认后删除；本地压缩与隔离区 |
| 健康快照 | `agent/src/health.rs` | 采集能力、队列、丢弃计数、资源样本、停止告知；ReportHealth 周期上报 |
| 回执 | `agent/src/receipts.rs` | 指令执行前占位、执行后落盘结果、只重传不重执行 |
| 进程身份 | `agent/src/process_identity.rs` | 把采集 GUID 绑定到 OS 进程创建时间，供响应处置校验 |
| 响应 | `agent/src/respond/` | 结束进程、隔离主机/容器、封禁网络、文件隔离、账号锁定、exec、执行拦截、卸载；指令 Ed25519 验签 |
| 本机状态/托盘 | `agent/src/status.rs`、`agent/src/status_proto.rs`、`agent/src/tray/` | 本机只读端点（unix socket / 命名管道）、`status` 命令、登录提示、托盘 |
| 接入/升级/日志/停止 | `agent/src/enroll.rs`、`agent/src/upgrade.rs`、`agent/src/log.rs`、`agent/src/stop.rs`、`agent/src/tls.rs` | CSR 接入、自动升级、日志滚动、停止信号来源、mTLS |

### 1.2 启动流程（`agent/src/main.rs`）

无参数常驻模式（`agent/src/main.rs:36-65`）：

1. Windows 先把日志切到滚动文件（`log::to_file`，`agent/src/main.rs:55`）；Linux 写 stderr 由 systemd 交 journald（`agent/src/log.rs:27`）。
2. 读取配置文件 `agent.env`（Linux `/etc/openxdr/agent.env`，Windows `%ProgramData%\OpenXDR\agent.env`，只认 `OPENXDR_` 前缀键，进程环境变量优先，`agent/src/enroll.rs:112-144`）。
3. `delivery::open` 打开本地缓存（目录按 `sha256(server + hostname)` 分，默认上限 256 MiB，`agent/src/delivery.rs:32-61`）。
4. `status::provision` 布置登录提示与托盘自启；`respond::netblock::restore`、`respond::restore_isolation` 恢复重启前落盘的封锁/隔离；启动本机状态端点（`agent/src/main.rs:80-83`）。
5. 恢复缓存中的注册身份；若已有身份则先起采集任务（断线也能继续采集），再进入主循环（`agent/src/main.rs:84-98`）。
6. 主循环：`register`（连接超时 15s、注册 RPC 超时 30s，`agent/src/main.rs:372-378`）→ 身份变化检查 → 自动升级 → 固定指令签名公钥 → 拉起指令通道、健康上报、SSH keys 上报、事件补传。任何一步失败或连接断开，5 秒后重试（`agent/src/main.rs:230-235`）。
7. 收到停止信号时进入 `finish` 排空流程（见 §2.5）。

命令行子命令（`agent/src/main.rs:37-52`）：`version`、`status [--brief]`、`uninstall-check`、`enroll-request <目录>`、`enroll-apply <目录>`。

注册请求字段：hostname、os（仅 family，如 `linux`/`windows`）、非回环 IP 列表、agent_version、arch、自身二进制 SHA-256（`agent/src/main.rs:381-390`、`proto/agent.proto:124-131`）。server 在 `RegisterResponse` 返回 `agent_id`（UUID）、`config_json`、可选升级三元组（`upgrade_sha256` / `upgrade_platform` / `upgrade_signature`）与 `command_signer` 公钥（`proto/agent.proto:133-148`；server 侧 `server/internal/grpcsvc/agent.go:46-96`）。

### 1.3 gRPC 接口（`proto/agent.proto:9-24`）

| RPC | 方向 | 用途 |
|---|---|---|
| `Register` | 一元 | 注册、取采集配置、升级信息、指令签名公钥 |
| `ReportEvents` | 客户端流 | 事件上报（每批分 64 条一段，服务端回 `received`） |
| `ReportHealth` | 一元 | 健康/采集状态快照，默认每 15 秒一次（`agent/src/health.rs:314-329`） |
| `ReportSSHKeys` | 一元 | Linux SSH 授权钥匙观测快照（`agent/src/collector/sshkeys.rs:185-240`） |
| `Commands` | 双向流 | 首条 `CommandResult` 仅带 `agent_id` 认领连接，之后收签名指令、回流结果 |
| `ReportCommandResult` | 一元 | 独立回执重传（断线不取消执行，结果落盘后重试） |
| `DownloadAgent` | 服务端流 | 自动升级安装包下载（256 KiB 分块，`server/internal/grpcsvc/agent.go:115-116`） |

### 1.4 mTLS 与环境变量（`agent/src/tls.rs:9-35`）

`OPENXDR_CA` / `OPENXDR_CERT` / `OPENXDR_KEY` 三个全配才启用 mTLS，全不配则明文（仅本机调试），配一半直接报错而不是降级明文（`agent/src/tls.rs:20-32`）。

| 变量 | 默认 | 作用 |
|---|---|---|
| `OPENXDR_SERVER` | `http://127.0.0.1:8081` | server gRPC 地址（`agent/src/main.rs:76`） |
| `OPENXDR_CA` / `OPENXDR_CERT` / `OPENXDR_KEY` | 无 | mTLS 三件套，须同时配置（`agent/src/tls.rs:16-32`） |
| `OPENXDR_STATE_DIR` | Linux `/var/lib/openxdr/agent`；Windows `%ProgramData%\OpenXDR\state` | 状态目录：事件缓存、回执、隔离文件、selfcheck（`agent/src/delivery.rs:32-49`） |
| `OPENXDR_SPOOL_MAX_BYTES` | `268435456`（256 MiB） | 本地缓存容量上限，低于单批上限 4 MiB 报错（`agent/src/delivery.rs:55-60`、`agent/src/spool.rs:73`） |
| `OPENXDR_COMMAND_ID` | 无 | agent 拉起平台 exec 子进程时注入的环境变量，进程采集据此打 `platform_command`（`agent/src/collector/mod.rs:115`、`agent/src/collector/mod.rs:565-583`） |
| `OPENXDR_RELEASE_PUBKEY` | 编译期可选 | 构建时嵌入的 Ed25519 发布公钥（十六进制 32 字节）；不嵌则升级只校验哈希（`agent/src/upgrade.rs:22`、`agent/src/upgrade.rs:106-131`） |

## 2. 通用机制

### 2.1 注册与配置下发

- 采集配置由 server 在 `Register` 响应 `config_json` 下发（`agent/src/collector/config.rs:1-29`）；**无热更新通道**，靠断线重连重新注册或指令通道重连后的 `session_changed` 重报注册感知配置/版本变化（`agent/src/main.rs:440-454`）。
- 配置解析永不失败：空串、非法 JSON、缺字段都回退内置默认（`agent/src/collector/config.rs:48-61`）；显式关掉的开关生效，没提到的保持默认开启（单测 `agent/src/collector/config.rs:76-88`）。
- 配置变化时主循环把新 `RegisterResponse` 存到 `Collection.next` 并停止旧采集任务，旧任务落盘后以新配置起新一轮（`agent/src/main.rs:193-198`、`agent/src/main.rs:327-346`）。
- 注册身份变化（server 重装/重建库）时旧身份批次与注册配置移入 `quarantine/`，agent 退出一次由服务管理器以新身份拉起，不陷入重启循环（`agent/src/main.rs:110-118`、`agent/src/spool.rs:177-187`）。
- 已下线（`RetiredAt` 非空）的主机在 server 侧注册被拒（`server/internal/grpcsvc/agent.go:55-58`），需用接入令牌重新接入。

### 2.2 事件出口与上报（delivery / spool）

数据通路：

```
采集线程 → EventSink(try_send, 16K 缓冲) → delivery::collect（攒批落盘）→ spool/*.batch → delivery::send_front（64 条/段）→ ReportEvents → ACK → 删批次
```

- **缓冲与背压**：`EventSink` 用 `try_send` 写容量 16 KiB 的 channel；满时丢弃并累加 `dropped_events`，**绝不反压采集**（`agent/src/collector/mod.rs:119`、`agent/src/collector/mod.rs:340-351`）。每条发出的事件携带当时累计的 `dropped_events`（`agent/src/collector/mod.rs:342`）；netlink 接收缓冲溢出（`ENOBUFS`）也记一次丢失（`agent/src/collector/netlink.rs:117-120`、`agent/src/collector/mod.rs:354-357`）。
- **攒批落盘**（`agent/src/delivery.rs:91-144`）：在线时每秒或满 128 条落一批；缓存积压超过 16 批（`BACKLOG_BATCHES`，`agent/src/delivery.rs:147`）时改为 30 秒或满 500 条。单条超过 3 MiB 丢弃并计数；累计超过 3 MiB 先落当前批。持久批次上限 4 MiB / 500 条（`agent/src/spool.rs:28-29`）。
- **本地缓存格式**（`agent/src/spool.rs:1-41`）：`OXDRSPL1` 魔数(8) + codec(1) + `sha256(plaintext)`(32) + body；codec 0=原文、1=gzip（压不动则存原文）；升级前的旧格式（32 字节摘要 + 原文）仍可读。批次文件名 `{sequence:020}.batch`（`agent/src/spool.rs:310-312`）。
- **容量与文件数**：追加前按未压缩上界预检，超容量或已有 8192 个批次文件返回 `StorageFull`，保留旧证据不淘汰；`delivery::persist` 置 `write_blocked=true` 并每 5 秒重试（`agent/src/spool.rs:238-243`、`agent/src/delivery.rs:164-171`）。缓存目录须为 0700 非符号链接，`lock` 独占锁防双实例（`agent/src/spool.rs:72-95`）。
- **上报与确认**（`agent/src/delivery.rs:199-231`）：取最老批次，逐段 64 条调 `ReportEvents`（请求超时 30s、外层 35s），每段核对 `ack.received == 本段条数`，全部确认后才删除批次；ACK 丢失/数量不符整批保留，重启后原样重放。缓存身份与当前注册不一致时停止补传并保留原证据（`agent/src/delivery.rs:208-212`）。
- **损坏与隔离**：认不出的文件、校验失败的批次移入 `quarantine/`（文件名加毫秒时间戳）后继续运行；运行中损坏的最老批次同样隔离跳过，不卡补传（`agent/src/spool.rs:126-138`、`agent/src/spool.rs:273-287`）。

### 2.3 健康与状态（health / status / status_proto）

**健康快照**（`agent/src/health.rs:99-117`）经 `ReportHealth` 每 15 秒上报；服务端不支持（`Unimplemented`）则停止上报（`agent/src/health.rs:314-329`）。字段：`bootId`（每次启动 UUID）、`sequence`（每次自增）、`reportedUnixMs`、`queueBytes` / `queueBatches` / `queueLimitBytes`、`droppedEvents`、`writeBlocked`、`capabilities`、`receipts`（`pending` / `incomplete`）、可选 `stopping`、可选 `resources`。

`capabilities.netblock` 单独标记网络封锁能否在本机到期。Linux 能访问 nft、系统时钟和持久化目录时上报 `state=active`、`path=nft-lease`，其余情况上报 `unavailable`。它只随快照发送，不计入采集降级、采集异常通知或指标（`agent/src/health.rs:274-284`、`server/internal/liveness/health.go:54`、`server/internal/telemetry/collector_health.go:20`）。先升级 server，再升级 agent，旧 server 会拒收未知的能力名。

- **能力集合**（`agent/src/collector/mod.rs:127-146`、`agent/src/health.rs:169-188`）：`process`、`files`、`network`、`dns`、`auth`、`inventory`、`local-accounts`（Linux）、`software`（Linux）、`ssh-keys`（Linux）；Windows 另报 `powershell`、`persist`（`agent/src/collector/mod.rs:164-184`）、`sysmon`（`agent/src/collector/authwatch_win.rs:685`）；Linux 另报 `kmod`（`agent/src/collector/kmodwatch.rs:46`）。每次新一轮采集 `begin` 推进 `generation`，旧代际的异步回调不覆盖新状态（`agent/src/health.rs:226-238`）。
- **状态值**：`active`（路径启动成功）、`degraded`（已知降级）、`unavailable`（当前不可用）、`disabled`（配置关闭）、`unknown`（尚无反馈）。未反馈路径保持 `unknown`，不能据此宣称整机采集完整（`agent/src/health.rs:179`）。`degraded` 可带 `reason`（控制字符/双向控制符替换为 `?`，按字符边界截到 256 字节，`agent/src/health.rs:200-225`）。
- **活性叠加**（`agent/src/health.rs:255-272`）：活性检测的静默结论叠加在采集路径自报状态上——自报 `active` / `degraded` 时一律报 `degraded` + `reason` + `rebuilds`；恢复后撤掉原因回到自报状态，带 `recoveries`（本轮采集以来自动恢复次数）。
- **server 端校验与保存**（`server/internal/grpcsvc/health.go:114-166`、`server/internal/grpcsvc/health.go:181-230`）：严格解析（不认识的字段拒绝、整份 ≤16 KiB）、`sequence>0`、能力数 ≤16、已知组件名白名单（`process`/`files`/`network`/`dns`/`auth`/`inventory`/`local-accounts`/`persist`/`kmod`/`powershell`/`software`/`ssh-keys`）、状态白名单、`path` ≤64、`reason` ≤256 且只能配 `degraded`、`rebuilds>0` 必须带 `reason`、采样时刻与服务端相差 ≤5 分钟；`queueBatches` ≤8192、回执计数 ≤256。只接受更新的快照（同 `bootId` 比 `sequence`，换 `bootId` 比 `reportedUnixMs`，`server/internal/grpcsvc/health.go:168-179`）。

**采集状态快照**（旧口径与本机可查性）：

- 状态覆盖进程、文件、网络、DNS、登录认证、监听端口清单、Linux 内核模块、软件清单、SSH 钥匙、Windows 持久化点与 PowerShell/Sysmon 订阅；尚未反馈的路径保持 `unknown`。Windows 日志订阅启动成功不代表对应审计或 Script Block Logging 策略已启用。
- 监听端口或内核模块清单读取失败时上报 `unavailable`，保留上次有效基线、跳过本次差异事件；恢复后与有效基线比较（`agent/src/collector/kmodwatch.rs:49-53`、`agent/src/collector/inventory.rs:112-124`）。
- Linux 登录认证按 wtmp/btmp 可读性与 journalctl 存活状态报 `active` / `degraded` / `unavailable`（`agent/src/collector/authwatch.rs:378-384`）。
- `dropped_events` 只覆盖本次进程运行期间的内存出口溢出（及 netlink `ENOBUFS`），跨配置切换累计；不统计内核缓冲丢失与尚未刷盘数据。
- 服务端资产页每 15 秒刷新；超过 90 秒未收到状态显示历史快照（前端口径，未在本次源码核验——见 `documentation/deployment.md`）。旧 agent 没有快照时显示未知。

**本机只读状态端点**（`agent/src/status_proto.rs`、`agent/src/status.rs`）：

- 位置：Linux `/run/openxdr-agent.sock`（权限 0666，任何本机用户可连），Windows 命名管道 `\\.\pipe\openxdr-agent`（`agent/src/status_proto.rs:11-14`、`agent/src/status.rs:171-179`）。
- 协议：连上即写一行 JSON 后关闭，不读输入；字段 `version`、`lastContactUnixMs`、`collection`（`starting` / `ok` / `degraded`）、`isolated`（`agent/src/status_proto.rs:19-37`）。并发上限 16，超限直接关新连接；单次回复总截止 3 秒，隔离状态探针缓存 10 秒且全局单飞（`agent/src/status.rs:8-13`、`agent/src/status.rs:131-158`）。
- 文案优先级（`status_proto::describe`，`agent/src/status_proto.rs:60-105`）：防护未运行（Alert）→ 本机已被隔离（Alert）→ 与管理平台失联（60 秒无成功健康上报，Warn）→ 采集降级（Warn）→ 正常（Ok）。
- `openxdr-agent status [--brief]` 打印状态并按等级返回退出码 0/1/2（`agent/src/status.rs:252-264`）；`status::provision` 写 `/etc/profile.d/openxdr-agent.sh` 在交互登录时打印一行，并布置 `/etc/xdg/autostart/openxdr-tray.desktop`；Windows 在 `HKLM\...\Run` 登记 `%ProgramFiles%\OpenXDR\openxdr-tray.exe`（`agent/src/status.rs:285-359`）。
- **托盘**（`agent/src/tray/main.rs`）：每 15 秒查本机端点；状态变坏或变成另一种要紧状态才弹通知，恢复不弹（`agent/src/tray/main.rs:18-29`）。Linux 用 D-Bus StatusNotifierItem（ksni）+ `org.freedesktop.Notifications`，桌面不支持安静退出；Windows 用 `Shell_NotifyIcon`，监听 `TaskbarCreated` 重建图标（`agent/src/tray/linux.rs:1-2`、`agent/src/tray/windows.rs:1-2`）。

### 2.4 自动升级（`agent/src/upgrade.rs`）

流程（`agent/src/upgrade.rs:1-65`）：

1. 注册响应带 `upgrade_sha256` 时进入升级，整步受 120 秒超时（`agent/src/main.rs:141-147`）。
2. **发布签名**：编译期嵌入 `OPENXDR_RELEASE_PUBKEY` 时，验签对象为 `openxdr-agent-release-v1\0` + platform + `\0` + sha256（`agent/src/upgrade.rs:24-25`、`agent/src/upgrade.rs:105-131`）；没嵌公钥（开源默认构建）只校验哈希；嵌了公钥但签名缺失/无效/公钥损坏均拒绝，**签名不对连下载都不做**（`agent/src/upgrade.rs:60`）。
3. 经已认证 gRPC `DownloadAgent` 下载，安装包上限 256 MiB（`agent/src/upgrade.rs:27-28`、`agent/src/upgrade.rs:67-85`），再核对 SHA-256。
4. 写入 `.new`（0o755、`O_NOFOLLOW`），跑 `<new> version` 自检（10 秒超时，遇 `ETXTBSY` 重试至多 5 次、每次 100ms）；失败清掉 `.new` 保持旧版（`agent/src/upgrade.rs:147-188`）。
5. 替换：Unix 旧版硬链接为 `.prev` 后 rename 原子覆盖，并同步目录；Windows 先改名腾位、失败回滚（`agent/src/upgrade.rs:190-220`）。
6. 成功后先排空事件再以退出码 **75** 退出（`EXIT_UPGRADED`，`agent/src/upgrade.rs:18`），由 systemd / Windows 计划任务拉起新版；任何一步失败都继续跑旧版，下次重连再试（`agent/src/upgrade.rs:4-5`）。升级下载最多 120 秒，新程序自检最多 10 秒。

### 2.5 停止（`agent/src/stop.rs`、`agent/src/main.rs:239-318`）

- 信号：Linux `SIGTERM` / `SIGINT`；Windows `CTRL_C` / `CTRL_BREAK`（`agent/src/stop.rs:19-64`）。Linux 先注册 `signal_hook_registry` 记 `siginfo.si_pid`，再让 tokio 唤醒，因此知道发信号方（systemd 为 pid 1）；`describe` 读 `/proc/<pid>/comm`，发送方是 pid 1 时再问 `systemctl is-system-running` 与 `is-active shutdown.target`（各 ≤500ms）判断是否关机（`agent/src/stop.rs:66-129`）。
- 停止顺序（`finish`，`agent/src/main.rs:239-294`）：① 有连接时先同步上报一次带 `stopping` 的健康快照（≤1.5s）；② 关采集入口、等待事件落盘（≤5s）；③ 有连接时尽力送空缓存（≤3s）；④ 退出。落盘完成退出码 0（升级为 75）；排空失败/超时记录内存事件可能丢失并以非零退出（`agent/src/main.rs:285-293`）。
- server 端失联巡视用 `stopping` 区分「被停止」与「主机关机」：只在判定失联时看，`stopFresh=1min` 内有效（`server/internal/liveness/stopped.go:17-24`、`server/internal/grpcsvc/health.go:66-83`）。服务管理器停止宽限期应大于 30 秒；SIGKILL、强制结束任务和断电不走该流程。

### 2.6 日志（`agent/src/log.rs`）

全 crate 的 `eprintln!` 由 `main.rs` 同名宏接到 `log::line`（`agent/src/main.rs:11-17`）。Linux 写 stderr 交 journald；Windows 常驻模式写 `%ProgramData%\OpenXDR\logs\agent.log`：每行带 UTC 时间与 pid，单文件 10 MB 滚动留 5 份，同步写入，panic 也记入；打不开就留在 stderr，不为日志耽误采集（`agent/src/log.rs:19-60`）。

### 2.7 回执（`agent/src/receipts.rs`）

- 指令执行前在缓存 `receipts/` 落占位（`reserve`），执行后落结果（`finish`）；**只重传回执，绝不恢复执行**（`agent/src/receipts.rs:1-5`）。
- 上限：结果记录 256 条、`seen` 已处理指令 4096 条、单文件 1 MiB，摘要校验，损坏保留隔离（`agent/src/receipts.rs:17-25`、`agent/src/receipts.rs:34-74`）。
- 重启时未完成的占位生成 `INTERRUPTED` 结果「执行被 agent 停止或重启打断，结果未知；未重执行，请核实主机状态」（`agent/src/receipts.rs:25`）。
- 结果同时顺指令流回一份（兼容旧 server），并由 `receipts::upload` 每 5 秒经 `ReportCommandResult` 重传直到确认（`agent/src/main.rs:569-608`、`agent/src/receipts.rs:392-402`）。
- 缓存队列满或不可写时拒绝预留、拒绝执行（`agent/src/main.rs:580-593`）。

### 2.8 指令通道与签名（`agent/src/main.rs:407-608`、`agent/src/respond/signed.rs`）

- 首条消息带 `agent_id` 认领连接；通道断开 5 秒重连，重连前重报注册，分发版本、采集配置或身份变了就结束本次会话由主循环重新注册（`agent/src/main.rs:402-454`）。
- 指令验签（`agent/src/respond/signed.rs:24-62`）：验签对象是 `envelope` 原始字节，外层字段不采信；域前缀 `openxdr-command-v1\0`；须 `envelope.agent_id` 等于本机、`now <= expires_unix`、剩余 TTL ≤24 小时（`MAX_TTL_SECS`，`agent/src/respond/signed.rs:16`）；本机时钟早于 Unix 纪元拒绝验签（`agent/src/main.rs:396-400`）。
- 公钥 TOFU：`command-signer` 首次注册时固定 32 字节，之后只认这把；损坏拒绝一切指令；确认换 server 签名私钥时需删掉它再重启（`agent/src/spool.rs:189-205`、`agent/src/main.rs:456-475`）。公钥不随身份退役清除。
- 未通过验签的指令只记日志**不回执**（外层 id 未经认证，防伪造信封抢先把真指令记成终态，由 server janitor 超时收尾，`agent/src/main.rs:511-518`）。
- Exec 并发上限 8（`MAX_CONCURRENT_EXEC`），超限回 `Failed`；结束进程、隔离等保持顺序执行（`agent/src/main.rs:392-393`、`agent/src/main.rs:524-566`）。

### 2.9 进程身份（`agent/src/process_identity.rs`）

采集时把 `(pid → GUID, 进程创建时间)` 记入全局表（上限 65536，满表分批在锁外做存活探测清理，仍满按写入顺序淘汰 64 条最旧，`agent/src/process_identity.rs:6-10`、`agent/src/process_identity.rs:101-130`）。`current` 供采集期核对，`verified` 供响应处置同时匹配 GUID 与创建时间，PID 本身不是身份（`agent/src/process_identity.rs:157-185`）。

### 2.10 进程血缘注册表（`agent/src/collector/registry.rs`）

- pid → GUID v4，父 GUID 由 ppid 查表；表上限 65536，超限按序号淘汰最旧一半；pid 复用新登记覆盖旧条目（`agent/src/collector/registry.rs:187-229`）。
- 退出事件优先复用启动 GUID（`agent/src/collector/mod.rs:923-941`）；启动时用 `/proc`（Linux，`agent/src/collector/mod.rs:493-516`）或 sysinfo（Windows，`agent/src/collector/windows.rs:212-223`）快照 seed 现有进程。
- 跨 ETW 会话 / eBPF stdio 的短命进程：网络或 DNS 事件先到时 `placeholder` 占位（10 秒有效），随后启动事件沿用该 GUID（`agent/src/collector/registry.rs:69`、`agent/src/collector/registry.rs:231-240`）。
- 登记同时调用 `process_identity::record`（`agent/src/collector/registry.rs:200`）。
- 平台指令拉起的进程：`command_of` 只信 agent 自己的直接子进程读 `OPENXDR_COMMAND_ID`，其余沿父进程继承，必要时沿未登记的父进程向上追 4 层（`agent/src/collector/mod.rs:531-562`）。

### 2.11 exe 与文件活动哈希（`agent/src/collector/hash.rs`）

文件可读且 ≤128 MiB（文件活动事件 ≤32 MiB）才计算；缓存键含路径/设备/inode/mtime/ctime/大小，上限 4096 条（`agent/src/collector/hash.rs:21-28`）。进程事件带 `process.file.sha256`（`exe_sha256`，`agent/src/collector/hash.rs:130`）；文件活动事件（1001）在 Create(1)/Update(3) 时由单独的哈希线程（`send_file_event`，`agent/src/collector/hash.rs:88`）在同一读取中附 `file.sha256` 与 `file.tlsh`（TLSH 对 <50 字节或低熵文件可能缺省），Delete(4) 不带；排队超过 64 条时不带哈希直接上报，不拖慢文件监控（`agent/src/collector/fswatch.rs:759`、`agent/src/collector/fswatch.rs:1416`、`agent/src/collector/fswatch_win.rs:185`）。容器内进程的路径在宿主机上是另一文件，默认不算（`agent/src/collector/mod.rs:967-973`）；Windows 设备路径先经 `QueryDosDeviceW` 映射翻成 Win32 路径（`agent/src/collector/windows.rs:141-176`）。

## 3. Linux 采集路径与降级链

### 3.1 进程采集三级降级

```
--features ebpf 构建：  eBPF tracepoint → netlink proc connector → 轮询
默认构建：              netlink proc connector → 轮询
```

| 路径 | 机制 | 前提 | 证据 |
|---|---|---|---|
| eBPF | tracepoint `sched_process_exec`（启动）+ `sched_process_exit`（退出，`sys_enter_exit_group` 补退出码）；`sys_enter_execve(at)` 抓 argv、`sched_process_fork` 记父子；`sys_exit_dup/dup2/dup3` 报标准输入输出被覆盖 | `--features ebpf` + root/CAP_BPF | `agent/src/collector/linux.rs:268-382`、`agent/ebpf/src/main.rs:94-345` |
| netlink | proc connector 订阅 `PROC_EVENT_FORK` / `EXEC` / `EXIT`；fork 只用于血缘登记 | CAP_NET_ADMIN + 初始 pid 命名空间 | `agent/src/collector/netlink.rs:60-194` |
| 轮询 | 每秒进程表快照 diff，新 pid 报启动、消失报退出；自身能力报 `poll/degraded` | 无 | `agent/src/collector/poll.rs:14-60` |

关键行为：

- **逐级降级不跳档**：eBPF 启动失败先试 netlink，netlink 不可用才退轮询（`agent/src/collector/linux.rs:144-162`），与默认构建同一条链（`agent/src/collector/mod.rs:272-282`）。
- **命名空间检测**：netlink 启动前检查 `/proc/self/ns/pid` inode 是否为初始 pid 命名空间 `4026531836`，容器/WSL2 中直接拒绝启动并回落轮询（`agent/src/collector/netlink.rs:39-58`、`agent/src/collector/netlink.rs:61-65`）；eBPF 路径无此检测（需 agent 跑在初始 pid 命名空间，systemd 服务即是）。
- **短命进程**：eBPF 在 exec 那一刻于内核里抓 argv（每进程最多 32 个参数、1–2 KiB，`ARGV_BUF=2048`，超出末尾标「…」，按线程号暂存 `ARGVS` LRU 8192；`sched_process_exec` 用 old_pid 取走，`agent/ebpf/src/main.rs:24-26`、`agent/ebpf/src/main.rs:62`）；`sched_process_fork` 在父进程上下文记「子→父」（child_pid 偏移由用户态读本机 format 填进 `FORK_LAYOUT`，`agent/src/collector/linux.rs:463-478`），父进程记最近一个 exec 过的祖先。各钩子独立降级，挂不上就回读 `/proc`（`agent/src/collector/linux.rs:455-478`）。exec 事件带命令行有 2 KiB 多，perf 缓冲每 CPU 给 32 页（`agent/src/collector/linux.rs:302-303`、`agent/src/collector/linux.rs:453`）；富化并发上限 64（`MAX_ENRICH`，`agent/src/collector/linux.rs:877`）。exec 与 exit 两组按 CPU 缓冲无先后保证，短命进程退出先到由墓碑 `Graves`（30 秒、上限 65536）兜住（`agent/src/collector/linux.rs:879-889`）。netlink 路径仍在事件路径上读 `/proc`，短命进程可能缺字段（`agent/src/collector/netlink.rs:136-185`）；轮询明确会漏 1 秒内启动又退出的进程（`agent/src/collector/poll.rs:1-2`）。
- **退出事件**（`activity_id=2`）：netlink 解析 `PROC_EVENT_EXIT` 带 exit_code（`agent/src/collector/netlink.rs:261-268`）；eBPF 由 `sys_enter_exit_group` 记退出码（取低 8 位；被信号杀掉不走 exit_group 则为空，内核没开 syscall tracepoint 只降级这一项，`agent/ebpf/src/main.rs:303-312`、`agent/src/collector/linux.rs:294-297`）；轮询 diff 消失 pid，不带退出码。退出事件复用启动 GUID，带 `process.created_time` 与 `duration_ms`（`agent/src/collector/mod.rs:1010-1017`）。
- **平凡退出抑制**（`suppressTrivialExit`，默认开；`agent/src/collector/registry.rs:346-365`）：退出码 `Some(0)`、启动时间已知且存活 <2 秒（`TRIVIAL_EXIT_MAX_AGE`，`agent/src/collector/registry.rs:75`）的退出事件不再单独上报；非零、退出码未知、启动时间未知、存活 ≥2 秒、未登记 pid 照常上报（`agent/src/collector/mod.rs:813-816`）。抑制只少发事件不少登记，pid 登记照删。
- **进程名**：内核 comm 最多 15 字节，截断名是可执行文件名前缀时换回完整文件名（`agent/src/collector/mod.rs:518-529`）。
- **命令行截断**：进程事件命令行在采集侧截到 32 KiB（`EVENT_CMD_LINE_MAX`，`agent/src/collector/mod.rs:780`、`agent/src/collector/mod.rs:798-801`）。
- **exec 时补的事实**（`agent/src/collector/execfacts.rs`）：`process.tty`（`/proc/<pid>/stat` tty_nr）；经 fd 执行（`/dev/fd/N`）换成真实目标（memfd 载荷等）；容器进程 `process.file.upper_layer: true`（程序在根 overlay upperdir）；容器进程按容器自己的 `/proc/<pid>/root/etc/passwd` 解析用户名（`agent/src/collector/execfacts.rs:16-118`、`agent/src/collector/mod.rs:1048-1069`）。都是尽力而为，读不到就缺省。
- **标准输入输出接到网络**（`agent/src/collector/stdiosock.rs`，仅 eBPF 构建）：`dup*` 返回 fd 0~2 时核对是否为已连接 TCP 套接字，报 `activity_id: 99` 的进程事件，带 `stdio_socket: {fd, protocol}`、`src_endpoint`、`dst_endpoint`；监听/回环/unix 套接字不报，继承自 sshd 的排除（`agent/src/collector/linux.rs:384-451`、`agent/src/collector/stdiosock.rs:1-6`）。
- **容器归属**（`agent/src/collector/container.rs`）：按 `/proc/<pid>/cgroup` 认出 docker / podman / containerd / cri-o、Proxmox LXC（`/lxc/<VMID>`、`lxc.payload.<VMID>`）、QEMU（`qemu.slice/<VMID>.scope`）、systemd-nspawn（`agent/src/collector/container.rs:121-163`）；事件写 `container: {runtime, uid, name}`，名字读 docker 容器配置与 `/etc/pve/lxc|qemu-server/<VMID>.conf`，读不到只给 ID。agent 须在宿主机 cgroup 命名空间（容器里跑要 `--cgroupns=host`）。
- **容器健康检查**（`agent/src/collector/mod.rs:661-696`、`agent/src/collector/container.rs:263-330`）：读 `/var/lib/docker/containers/<ID>/config.v2.json` 的 `Config.Healthcheck.Test`（`CMD` 直接执行；`CMD-SHELL` 用 `Config.Shell` 或 `/bin/sh -c`；`NONE` 关闭），缓存 60 秒；命令行逐字相同且父进程来自容器外时标 `container.healthcheck: true`，后代与原地 exec 继承；认不出就不标。
- **进程退出后补哈希**：容器外的可执行文件用启动登记的完整路径算（`agent/src/collector/windows.rs:107-112`、`agent/src/collector/netlink.rs:152-162`）。
- **事件组装**：各路径共用 `emit_process` / `process_event`（`agent/src/collector/mod.rs:791-1030`），产出 OCSF 1007（启动 1 / 退出 2 / 周期汇总 99 / stdio 99）。

### 3.2 周期行为折叠（`agent/src/collector/periodic.rs`）

所有进程采集路径都经 `collector::emit_process` 出口在此折叠（`agent/src/collector/mod.rs:819-844`）：

- **认定**：键为「父进程路径 + 父命令行 + 子进程路径 + 子命令行」；窗口 10 分钟（`WINDOW`）内出现 ≥20 次（`THRESHOLD`）即认定周期行为（`agent/src/collector/periodic.rs:21-25`）；命令行里 16 位以上十六进制串与 5 位以上数字替换为 `#`（`volatile_free`，`agent/src/collector/periodic.rs:77`）；键上限 4096。父进程不在注册表时现场读 `/proc/<ppid>` 仅用于认键（`live_parent`，`agent/src/collector/mod.rs:872-878`）。
- **折叠**：之后该键启动/退出不再逐条上报，每 10 分钟报一条汇总（OCSF 1007，`activity_id: 99`，`periodic.count` 与首末时间，`agent/src/collector/periodic.rs:186-225`）；一小时没再出现（`IDLE`）的键忘掉，再出现重新逐条上报（`agent/src/collector/periodic.rs:25`）。
- **从不折叠**：父进程说不清（注册表与 `/proc` 都查不到）的进程、平台指令拉起的进程树（`registry.command_of(pid).is_some()`，`agent/src/collector/mod.rs:824-830`）。
- **血缘不丢**：被折叠进程的启动事件压在注册表；一旦拉起非周期子进程或发起网络连接/DNS 查询，压着的启动事件（含折叠祖先）先补发（`registry::reveal`，`agent/src/collector/registry.rs:367-380`）。
- 开关 `collapsePeriodic` 关闭即逐条上报（`agent/src/collector/periodic.rs:34-38`）。

### 3.3 敏感文件监控（`agent/src/collector/fswatch.rs`）

- **fanotify 优先**（需 CAP_SYS_ADMIN；`FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK | FAN_REPORT_FID | FAN_REPORT_DIR_FID | FAN_REPORT_NAME`，`agent/src/collector/fswatch.rs:96-102`）：建/删/改/属性/移动（`FA_MARK_MASK`），事件自带肇事 pid——读 `/proc/<pid>/exe`、`/proc/<pid>/comm`、`username_of` 补进程上下文；写入者进程采集成功登记时再补 `process_uid`、命令行、平台指令与父进程（经 `registry::live` 与 `process_identity::current` 核对，`agent/src/collector/fswatch.rs:14-19`、`agent/src/collector/registry.rs:89-137`）。路径经 mountinfo + `open_by_handle_at` 解析。初始化/打标失败干净回落 inotify（`agent/src/collector/fswatch.rs:196-222`）。
- **inotify 兜底**（无进程上下文）：启动时递归 `add_watch`（限深 `MAX_DEPTH=4`，总 watch 预算 4096，`agent/src/collector/fswatch.rs:42-43`、`agent/src/collector/fswatch.rs:326-327`）；运行中 `IN_CREATE|IN_ISDIR` 动态补挂新子目录；家目录轻量 watch 发现新建 `.ssh`（`agent/src/collector/fswatch.rs:91-94`、`agent/src/collector/fswatch.rs:277-299`）。
- 两条路径产出同构：class_uid 1001，activity_id 增 1 / 改 3 / 删 4，`file.path`（`agent/src/collector/fswatch.rs:805-813`）。
- **默认目录**（`WATCH_DIRS`，`agent/src/collector/fswatch.rs:56-68`）：`/etc`、`/etc/cron.d`、`/etc/cron.daily`、`/etc/sudoers.d`、`/etc/ssh`、`/etc/systemd/system`、`/var/spool/cron`、`/var/spool/at`、`/root/.ssh`；另枚举 `/home` 一层补各用户 `.ssh`、SSH 钥匙额外目录（`sshkeys::extra_watch_dirs`）与 shell rc 单文件（`/etc/profile`、`/etc/bash.bashrc`、`/root` 与 `/home/*` 下存在的 `.bashrc`/`.bash_profile`/`.profile`，`agent/src/collector/fswatch.rs:70-75`、`agent/src/collector/fswatch.rs:241-275`）。server 下发 `fileWatchDirs` 非空时**整体覆盖**默认清单（`agent/src/collector/fswatch.rs:127-131`）。启动时尚不存在的目标根每 5 秒补扫（`TARGET_RESCAN_INTERVAL`，`agent/src/collector/fswatch.rs:45-48`）。
- 日志标明实际路径：`fanotify 递归盯 N 个目录（含进程上下文）` 或 `fanotify 不可用（原因），回落 inotify 递归监控`（`agent/src/collector/fswatch.rs:199`、`agent/src/collector/fswatch.rs:215`）。

### 3.4 登录与 SSH 会话（`agent/src/collector/authwatch.rs`、`sshsession.rs`）

- **wtmp/btmp**：每 5 秒轮询 `/var/log/wtmp`（成功）与 `/var/log/btmp`（失败），启动游标对齐到当前末尾（历史不重放）；每次最多读 1024 条 384 字节完整记录，残缺尾部留到下轮；记录文件设备号与 inode，替换或缩短时从头读（`agent/src/collector/authwatch.rs:28-39`、`agent/src/collector/authwatch.rs:73-79`、`agent/src/collector/authwatch.rs:351-376`）。只收 `ut_type==USER_PROCESS(7)` 且用户名非空（`agent/src/collector/authwatch.rs:387-402`）；成功/失败按文件名区分（btmp → `status_id: 2`，`agent/src/collector/authwatch.rs:409-416`）。字段：`user.name`、`src_endpoint.ip`（ut_host）、`service.name`（ut_line）。
- **journald sshd**：`journalctl -f -n 0 -o json -t sshd -t sshd-session`（`agent/src/collector/authwatch.rs:120-136`）；只采信 `_UID == 0`（成功还要求 `_COMM` 为 `sshd` 或 `sshd-session`，`_PID` 取自内核凭据），失败只认 `_UID`（`agent/src/collector/authwatch.rs:228-240`）。解析认证方式与公钥指纹（只认 publickey，`SHA256:<43位无填充base64>`），认证事件带 `login_session` 并把 sshd 监控进程登记给会话归属（`agent/src/collector/sshsession.rs:567-598`、`agent/src/collector/authwatch.rs:171-181`）。journal 报过的 SSH 成功登录记 60 秒/256 条，wtmp 同次登录不重报（`agent/src/collector/authwatch.rs:37-39`、`agent/src/collector/authwatch.rs:328-349`）。每行最多 16 KiB，超长/非 UTF-8 整行拒绝、计数按 2 的幂打日志（`agent/src/collector/authwatch.rs:242-279`、`agent/src/collector/authwatch.rs:154-163`）。journalctl 退出后回退只靠 wtmp/btmp。
- **SSH 会话归属**（`agent/src/collector/sshsession.rs`）：监控进程打开 PAM 会话后 `/proc/<pid>/sessionid` 即整个会话号；进程采集给新进程读 `/proc/<pid>/sessionid`，对上就在事件顶层写 `login_session`（含会话号 `uid`）；监控进程按启动时刻核对防 pid 复用；进程已退场读不到沿父进程继承；sshd 拉起的会话日志未到时要等 journald：截止时刻按会话号算，从首次见到起 1 秒，同会话的进程（含文件事件的写入者）共用，截止后不再等；是不是 sshd 拉起的查到结果后同会话复用，不是的不等。eBPF 在登记进程时就读下会话号，进程随后退场也等得到；异步采集同时等待的进程最多 256 个，开始等之前先归还 eBPF 的富化名额，超出的当场按认不出处理；journalctl 收到新日志约晚 250 毫秒，`ssh 主机 命令` 这样的短会话那时监控进程已经退出，所以首次见到会话时就记下会话号相同、以 root 运行的 sshd 监控进程（保留 5 秒），日志到了按记录对上，且日志须写在它启动之后、会话出现之前，pid 换过主人的不认；等待不影响事件内容：eBPF 启动事件的时间取登记那一刻，不晚于期间先发的退出与子进程事件，文件事件的时间与写入者身份也在等待之前取好（`agent/src/collector/sshsession.rs:25-38`、`agent/src/collector/sshsession.rs:220-406`、`agent/src/collector/sshsession.rs:527-554`）。无 pam_loginuid、日志晚到只是不打标；Windows 不做。

### 3.5 网络采集（`agent/src/collector/netwatch.rs`、`linux.rs`，仅 eBPF 构建）

- **TCP 出站**：`sock:inet_sock_set_state` 在 `SYN_SENT` 记发起进程（`CONNECTING` LRU 16384），到 `ESTABLISHED`/`CLOSE` 拿真实源端口再报（`agent/ebpf/src/main.rs:367-465`）。
- **TCP 入站**：同一 tracepoint 上子套接字 `SYN_RECV → ESTABLISHED` 即建立成功的入站；握手在软中断无进程上下文，目的为本机地址时按本机端口查监听表找服务进程（`Listeners`，`agent/src/collector/linux.rs:816-854`）；目的为 LXC 地址的按 `/etc/pve/lxc/*.conf` 静态地址认容器（`agent/src/collector/container.rs:61-107`）。
- **UDP 出站**：kprobe `udp_sendmsg` / `udpv6_sendmsg`，内核按 (进程, 目标) 60 秒采样（LRU 8192）；目的端口 53 只记「源端口 → 进程」给 DNS 归属，不成网络事件；未连接套接字源地址未指定时用户态对目标做一次 UDP connect 查路由取本端地址（`agent/ebpf/src/main.rs:465-520`、`agent/src/collector/linux.rs:596-603`、`agent/src/collector/linux.rs:732-768`）。
- **用户态**：丢回环；按 (对端IP, 端口) 60 秒采样去重（`SAMPLE_WINDOW`，表上限 4096，`agent/src/collector/netwatch.rs:19-62`）；带 pid → GUID 与容器；`connection_info.direction` 区分 inbound/outbound；`conn_tuple` 与 sensor 同格式（发起方在前，`tcp:` / `udp:` 前缀，`agent/src/collector/netwatch.rs:85-95`）；出站目的地址最近被解析过的带 `dst_endpoint.hostname`（DNS 应答缓存，TTL 1 分钟～1 小时，`agent/src/collector/dnswatch.rs:89-97`）。
- 默认构建（netlink 模式）**无网络连接采集**，能力报 `network/ebpf-not-built/unavailable`（`agent/src/collector/mod.rs:159-162`）；DNS 不依赖 eBPF 照常工作。

### 3.6 DNS 采集（`agent/src/collector/dnswatch.rs`）

- AF_PACKET 抓本机经过的报文，经典 BPF 过滤器只放行 UDP 53（IPv4 不收分片，IPv6 不看扩展头，`agent/src/collector/dnswatch.rs:99-184`）；按 (客户端, 源端口, 事务 ID) 配对查询与应答，同报文在多接口只算一次；应答到了再等 1 秒（`ATTRIBUTION_WAIT`）上报，5 秒没应答（`ANSWER_WAIT`）按无应答上报（`agent/src/collector/dnswatch.rs:27-29`）。
- 只收本机自己（客户端地址是本机地址）与本机容器（veth 接口 `veth<VMID>i<n>` 认出 LXC）当客户端的查询；容器作解析器时，送进容器的查询只记不报，容器 5 秒内转发同名同类型查询时带 `requester.ip`（`agent/src/collector/dnswatch.rs:1-11`、`agent/src/collector/dnswatch.rs:41`、`agent/src/collector/dnswatch.rs:487-497`）。
- 发起进程由 eBPF UDP 事件按源端口归属（10 秒 TTL）；默认构建只有地址没有进程（`agent/src/collector/linux.rs:768-814`、`agent/src/collector/dnswatch.rs:58-75`）。
- 同一 (客户端, 域名, 类型) 60 秒内只报一次（`REPORT_WINDOW`，`agent/src/collector/dnswatch.rs:31`）；应答 A/AAAA 地址进缓存供出站回填；事件字段与 sensor DNS 同一约定（`query.hostname`、`answers[].ip`，`agent/src/collector/dnswatch.rs:656-725`）。能力报 `dns/af_packet`：无 eBPF 时 `degraded`（`agent/src/collector/dnswatch.rs:61-69`）。

### 3.7 内核模块、软件、设备清单与本地账号

| 采集 | 机制 | 周期/默认 | 事件与状态 | 源码 |
|---|---|---|---|---|
| 内核模块 | 读 `/proc/modules` diff；首轮静默；路径按 `/lib/modules/$(uname -r)/` 解析，失败只报名字；加载者留空 | 30s | 1005，加载 1 / 卸载 4；`kmod/proc-modules` active/unavailable | `agent/src/collector/kmodwatch.rs:30-70` |
| 软件清单（Linux） | `dpkg-query` 取 `ii` 包名/版本/源码包（无则 `rpm -qa`）；带 `/etc/os-release` 发行版；清单变才报、最长 24 小时补报；监听服务进程用 `dpkg -S` / `rpm -qf` 查所属包（缓存 8192） | 30 分钟 | 5020；`software` active/degraded（跳坏行带原因）/unavailable；RPM 只清单不匹配漏洞 | `agent/src/collector/software.rs:21-32`、`agent/src/collector/software.rs:43-75` |
| 设备清单 | 读 `/proc/net/{tcp,tcp6,udp,udp6}`：TCP 取 LISTEN（0A），UDP 取未连接（07）且端口低于 `ip_local_port_range` 下界（默认 32768）；属主按 socket inode 扫 `/proc/<pid>/fd`，监听集合变才重扫；云环境启动探一次（300ms 连接 / 1s 读写超时，AWS/GCP/Azure/阿里云/腾讯云）；OS 显示名读 os-release；Linux 另带本机容器地址（最多 256 个，`hosted.rs`）与本地账号清单（passwd 非凭据字段，≤1 MiB、≤512 账号，`local_accounts.rs`），以及网卡、邻居表（`/proc/net/arp`，跳过容器网桥，≤512）与 Proxmox 虚拟机名称和 MAC（`/etc/pve`，≤512）；网卡或虚拟机变了立即报，只多了邻居时至少隔 10 分钟（`neighbors.rs`，不发探测包） | 60s；最长 6 小时补报；监听 ≤512 条 | 5001，`activity_id=2`；`inventory/proc-net`、`local-accounts/etc-passwd` active/unavailable；`device.os`、`device.containers` | `agent/src/collector/inventory.rs:27-39`、`agent/src/collector/inventory.rs:84-180`、`agent/src/collector/inventory_linux.rs:55-98`、`agent/src/collector/cloud.rs:25-61`、`agent/src/collector/hosted.rs:15`、`agent/src/collector/osinfo.rs:1-27`、`agent/src/collector/local_accounts.rs:7-60` |
| SSH 授权钥匙 | 仅 Linux root：`sshd -T` 的 `AuthorizedKeysFile`（展开 `%h/%u/%U/%%`）、`/etc/passwd` 全部家目录 `.ssh/authorized_keys(2)`、`/etc/ssh/authorized_keys.d`；`AuthorizedKeysCommand` 只记文本不执行；`O_RDONLY|O_NONBLOCK|O_NOFOLLOW` 普通文件、单文件 ≤1 MiB、总 ≤4096 把/3 MiB；只报账号/路径/算法/指纹/注释/选项，**不报公钥原文**；启动扫一次，fswatch 命中相关路径防抖 300ms 重扫；失败 15s 起指数退避至 10 分钟 | 事件驱动 | `ReportSSHKeys` 观测快照；`ssh-keys/authorized-keys` active/degraded/unavailable | `agent/src/collector/sshkeys.rs:34-55`、`agent/src/collector/sshkeys.rs:243-295`、`agent/src/collector/sshkeys.rs:332-357` |

### 3.8 采集活性检测与自动重建（`agent/src/collector/liveness.rs`）

给「正常主机上必然持续有事件」的三条通道记最近一次收到**原始事件**的时刻（折叠、采样去重、回环过滤之前就记）；静默久了先自检，自检也看不到就降为 `degraded` 并带 `reason`，事件恢复即撤掉（`agent/src/collector/liveness.rs:1-39`）。

| 通道 | 覆盖路径 | 静默多久自检 | 静默多久降级 | 自检办法 |
|---|---|---|---|---|
| process | ETW、eBPF、netlink（轮询已报 degraded，不盯） | 2 分钟（120s） | 5 分钟（300s） | 拉起立即退出的系统程序（Linux `/bin/true`，Windows `cmd /d /c exit 0` 不建控制台） |
| network | Windows ETW、Linux eBPF | 2 分钟（120s） | 10 分钟（600s） | 本机回环自连一次 TCP |
| files | fanotify、inotify、ReadDirectoryChangesW | 10 分钟（600s） | 30 分钟（1800s） | 改写状态目录下 `selfcheck/probe`（随监控目标挂上） |

（常量见 `agent/src/collector/liveness.rs:55-81`；巡检间隔 30 秒 `TICK`，`agent/src/collector/liveness.rs:84`。）自检只制造 agent 自己认得出的动静并在 agent 内丢弃：自检进程持注册表锁拉起并登记 pid（`agent/src/collector/liveness.rs:290-306`）；回环连接本就不报；自检文件按路径认出（`agent/src/collector/liveness.rs:382-392`）。

**失明后自动重建**：降级只是报出来；`liveness::spawn` 的巡检线程兼做监工，降级后按退避重建——距降级 1 分钟试第一次，再隔 5 分钟、15 分钟各试一次，之后每小时一次（`agent/src/collector/liveness.rs:100-110`）。重建**先停旧的再起新的**（实例 drop 时停干净：线程 join、会话停、程序卸下），跨实例状态（进程注册表、连接采样表、监听表、DNS 源端口归属）在实例之外持有（`agent/src/collector/liveness.rs:206-242`、`agent/src/collector/linux.rs:134-137`）。Linux fanotify 连续第二次静默重建自动回落 inotify（`agent/src/collector/fswatch.rs:136-186`）。重建失败保持降级按退避继续试；DNS 采集（AF_PACKET、ETW DNS-Client）没有活性检测、不重建（`agent/src/collector/dnswatch.rs:58-87`）。降级期间 `capabilities.<name>` 带 `reason` 与 `rebuilds`；恢复后带 `recoveries`（`agent/src/health.rs:24-51`、`agent/src/health.rs:255-272`）。

**server 端主动通知与指标**（`server/internal/liveness/health.go`，与失联巡视同一个单活循环，每分钟一轮）：在线主机快照里有采集器 `degraded` / `unavailable`、`writeBlocked`、或一轮内丢弃事件超过 `COLLECTOR_DROP_ALERT`（默认 1000，0 不看，`server/main.go:1107`）时，按 Webhook 推「N 台主机采集异常」；问题集合（签名）变了才再推，恢复推一次恢复正常；丢事件超过阈值后持续一小时（`dropSticky`）才算恢复；快照超过 5 分钟（`healthStale`）不评估；上报时刻与服务端相差 ≥1 分钟另报时钟偏差（`server/internal/liveness/health.go:16-98`、`server/internal/liveness/health.go:108-165`）。Prometheus 指标 `openxdr_collector_capability_problem_hosts{capability,state,silent}`（`server/internal/telemetry/collector_health.go:30-63`）；`deploy/cluster/openxdr-alerts.yml:34-35` 的 `OpenXDRCollectorSilent` 在静默持续 5 分钟后告警。

## 4. Windows 采集路径

### 4.1 进程采集（ETW，`agent/src/collector/windows.rs`）

- 订阅 `Microsoft-Windows-Kernel-Process`（GUID `22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716`），处理 **event ID 1（启动）与 2（停止）**（`agent/src/collector/windows.rs:18-20`、`agent/src/collector/windows.rs:59-64`）。固定会话名 `OpenXDR-Process`；启动前先停同名旧会话；失败回落轮询（`agent/src/collector/windows.rs:22-24`、`agent/src/collector/windows.rs:40-43`）。
- Start：ETW 只带 pid/ppid/ImageName；cmdline 与 username 现场补（`OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ)` → `LookupAccountSidW` 得 `DOMAIN\user`，`agent/src/collector/windows.rs:262-276`）。命令行先走 `NtQueryInformationProcess(ProcessCommandLineInformation)`（Win 8.1+，信息类 60），失败回落 **PEB 读取**（`ProcessBasicInformation` → PEB → `RTL_USER_PROCESS_PARAMETERS`，Win7/2008R2 由此获得命令行，`agent/src/collector/windows.rs:237-249`、`agent/src/collector/windows.rs:278-331`）。ImageName 经 `QueryDosDeviceW` 设备映射翻成 Win32 路径，映射重建至多每 30 秒一次（`agent/src/collector/windows.rs:141-176`）。
- Stop：退出码取自 ETW 载荷 `ExitCode`（`agent/src/collector/windows.rs:103-106`）；Stop 的 ImageName 只是短名，完整路径与哈希用启动时登记（`agent/src/collector/windows.rs:107-112`）；cmdline/username 留空；GUID 复用启动映射。
- 需要管理员权限；失败回落轮询（`agent/src/collector/windows.rs:26-45`）；轮询路径 username 为 SID 字符串。
- **同名 ETW 会话的停止口径**（`agent/src/collector/etw_session.rs`）：每个会话名记代次，按名停一次加一，句柄只在仍是最新一代时才按句柄停，防止旧句柄停掉同名新会话（`agent/src/collector/etw_session.rs:1-55`）。进程/网络/DNS 三个会话共用。

### 4.2 网络（`agent/src/collector/netwatch_win.rs`）与 DNS（`dnswatch_win.rs`）

- **ETW Kernel-Network**（GUID `7dd42a49-5329-4832-8dfd-43d979153a88`，固定会话 `OpenXDR-Network`）：**12/28** TcpConnect、**15/31** TcpAccept、**42/58** UDP 发送（`agent/src/collector/netwatch_win.rs:4-8`、`agent/src/collector/netwatch_win.rs:37-55`）。字段 PID/saddr/daddr/sport/dport：saddr/sport 恒本机一侧，端口网络字节序已换算；归一化共用 `netwatch::conn_event`（class_uid 4001、conn_tuple 发起方在前、60s 采样去重）；回环、未指定地址、组播与受限广播不报；出站带 DNS 见过的域名；从本机 UDP 服务端口发出的是回包不算出站，**发往 53 的照报且按进程采样**（`agent/src/collector/netwatch_win.rs:59-80`、`agent/src/collector/netwatch_win.rs:184-241`）。与进程采集共享同一张 GUID 注册表，短命进程连接先到用占位（10 秒内启动事件沿用）。能力报 `network/etw` active/unavailable；订阅失败只降级警告不影响进程主路。
- **ETW DNS-Client**（GUID `1c95126e-7eea-49a9-a3fe-a378b03ddb4d`，会话 `OpenXDR-DNS`，只取 **3008** 查询完成，事件头 PID 即发起进程，`agent/src/collector/dnswatch_win.rs:1-18`、`agent/src/collector/dnswatch_win.rs:36-39`）：字段 QueryName / QueryType / QueryOptions / QueryStatus / QueryResults（分号串，CNAME 带 `type:  5` 前缀，IPv6 映射地址还原为 IPv4）；无 TTL、无 DNS 服务器地址与源端口。不报：`DNS_QUERY_NO_WIRE_QUERY`（0x10）、状态 87/1223（getaddrinfo 并行取消）、IP 字面量、`localhost`（`agent/src/collector/dnswatch_win.rs:10-12`、`agent/src/collector/dnswatch_win.rs:52-55`）。状态映射：0/9501/9701 → rcode 0；9001–9005 → rcode 1–5；其余按无应答（`agent/src/collector/dnswatch_win.rs:179-213`）。同进程同 (域名, 类型) 60 秒只报一次；应答缓存 5 分钟（`ANSWER_TTL`）供回填。能力报 `dns/etw-dns-client` active/unavailable。看到的是 API 层解析（含缓存命中），绕过解析器的程序由 UDP 53 出站兜住。

### 4.3 持久化点快照（`agent/src/collector/persistwatch.rs`）

每 30 秒一轮快照 diff（`POLL_INTERVAL`，`agent/src/collector/persistwatch.rs:27`），各自独立基线、首轮静默、单类读取失败只跳过自己这一轮（`agent/src/collector/persistwatch.rs:75-188`）：

| 监控对象 | 事件类别 | 说明 |
|---|---|---|
| 注册表 Run/RunOnce/Winlogon/Windows（HKLM + 每个已加载用户配置单元） | 201002 | 增 1 / 改 3 / 删 4，删除带旧值内容（`agent/src/collector/persistwatch.rs:32-37`） |
| Startup 目录（全局+每用户） | 1001 | 增 1 / 删 4（`startup_snapshot`） |
| Windows 服务（`HKLM\SYSTEM\CurrentControlSet\Services`） | 201002 | 执行目标（ImagePath、ServiceDll、FailureCommand）+ 启动类型 + 运行状态（SCM 枚举）；修改带 `prev_data` 与 `changed`；每用户服务实例不进快照；枚举失败整轮跳过（`agent/src/collector/persistwatch.rs:61-62`、`agent/src/collector/persistwatch.rs:927-946`） |
| 计划任务（`C:\Windows\System32\Tasks` 递归） | 1001 | 路径→(mtime,size,动作)；动作取任务 XML 的 Exec/ComHandler（只读前 1 MiB，`TASK_READ_LIMIT`），修改动作变了带 `task.prev_actions`；深度 8、条目上限 4096，不完整子树保留旧基线免判删除（`agent/src/collector/persistwatch.rs:64-65`、`agent/src/collector/persistwatch.rs:690-692`、`agent/src/collector/persistwatch_tasks.rs:12-60`） |
| Defender Exclusions / IFEO Debugger / 用户 CLSID | 201002 | `MACHINE_TREES` / `USER_TREES` 递归枚举（键不存在静默跳过）：T1562.001、T1546.010/012、T1546.015（`agent/src/collector/persistwatch.rs:39-55`） |
| WMI 永久事件订阅（`root\subscription` 的 `__EventFilter` / `__EventConsumer`） | 1001 | powershell 子进程查询（15 秒超时），`file.path` 用 `wmi:...` 伪路径，属性放 `wmi.data`；T1546.003（`agent/src/collector/persistwatch.rs:67-69`、`agent/src/collector/persistwatch.rs:787-818`、`agent/src/collector/persistwatch.rs:980-989`） |

- 事件无进程上下文；非 REG_SZ/REG_EXPAND_SZ 值记为 `<type N, M bytes>`；用户配置单元（`HKEY_USERS` 已加载的 `S-1-5-21-…` / `S-1-12-1-…` 及 S-1-5-18）按 SID 分组 diff，新加载/卸载不产增删事件，事件路径写 `HKCU\...`、属主记在 `user.uid`（SID）与 `user.name`（`agent/src/collector/persistwatch.rs:57-59`、`agent/src/collector/persistwatch.rs:1008-1015`）。只覆盖已加载配置单元，不调用 `RegLoadKey`。
- 能力 `persist/registry-services-tasks-wmi`：服务/任务/WMI 全部成功为 `active`，否则 `degraded`（`agent/src/collector/persistwatch.rs:190-196`）。

### 4.4 文件监控（`agent/src/collector/fswatch_win.rs`）

每个监控目录一个线程，`CreateFileW(FILE_FLAG_BACKUP_SEMANTICS)` + 循环阻塞 `ReadDirectoryChangesW`，不递归（`agent/src/collector/fswatch_win.rs:1-8`）；事件映射 Added/RenamedNew → 1、Removed/RenamedOld → 4、Modified → 3（`agent/src/collector/fswatch_win.rs:293-302`）。默认目录 `C:\Windows\System32\drivers\etc`、`C:\Windows\System32\config`（`agent/src/collector/fswatch_win.rs:36-41`）；`fileWatchDirs` 非空时覆盖；打不开的目录静默跳过，一个都盯不上才报错；缓冲溢出打日志继续；事件仅路径与动作（1001，无进程上下文）。能力 `files/rdcw` active（n>0）/degraded（n=0）/unavailable（`agent/src/collector/mod.rs:241-252`）。

### 4.5 登录与安全日志（`agent/src/collector/authwatch_win.rs`）

- `EvtSubscribe` 订阅 Security 通道，只订未来事件（`SECURITY_QUERY`，`agent/src/collector/authwatch_win.rs:51-52`）：**4624/4625**（登录成功/失败）、**4720/4726**（创建/删除用户）、**4732**（加入本地组）、**1102**（Security 日志清空）、**4648**（显式凭据）、**4719**（审计策略变更），统一归一化 OCSF 3002（`agent/src/collector/authwatch_win.rs:407-430`）。订阅断开按 5s 起、封顶 60s 退避重订（`agent/src/collector/authwatch_win.rs:118-147`）。
- 4624/4625 过滤：机器账号（`$` 结尾）、SYSTEM、空用户、`-` 丢弃；成功事件额外丢弃 LogonType 0/5（`agent/src/collector/authwatch_win.rs:403-405`、`agent/src/collector/authwatch_win.rs:432-465`）。字段 `TargetUserName`、`LogonType`、`IpAddress`、`Status`、`SubStatus`（有值才写 `status_code`/`status_detail`）；认证上下文补充见 `windows_evidence::authentication_context`（`agent/src/collector/authwatch_win.rs:410-421`）。
- 平台自定义 `activity_id`（OCSF 3002 未定义，从 10 起）：10=创建用户、11=删除用户、12=加入本地组（组名在 `group_name`）、13=日志清空（另带 `log_cleared: true`）、14=显式凭据登录、15=审计策略变更（`agent/src/collector/authwatch_win.rs:33-48`）。
- **PowerShell 4104**：订阅 `Microsoft-Windows-PowerShell/Operational`，归一化 OCSF 1007：`process.name=powershell.exe`、pid 取事件 Execution ProcessID、脚本体放 `process.cmd_line`、可选 `script_path`；分片不拼接，每片一条并带 `message_number`/`message_total`（`agent/src/collector/authwatch_win.rs:620-667`）。订阅失败只打日志，不影响 Security 主路（`agent/src/collector/authwatch_win.rs:82-107`）。
- **Sysmon 可选**（`collectSysmon`，默认关）：订阅 `Microsoft-Windows-Sysmon/Operational` 的 **8/10/25**，归一化 OCSF 1007（`agent/src/collector/authwatch_win.rs:669-692`、`agent/src/collector/windows_evidence.rs:48-99`）。
- 需要管理员或 Event Log Readers 权限；能力 `auth/event-log-security`、`powershell/event-log-4104`、`sysmon/event-log-sysmon-8-10-25`（`agent/src/collector/authwatch_win.rs:73`、`agent/src/collector/authwatch_win.rs:98`、`agent/src/collector/authwatch_win.rs:685`）。

### 4.6 设备清单（`agent/src/collector/inventory_win.rs`）

`GetExtendedTcpTable(TCP_TABLE_OWNER_PID_LISTENER)` 与 `GetExtendedUdpTable(UDP_TABLE_OWNER_PID)` 取 v4/v6 监听表，UDP 端口 ≥49152 视为客户端套接字丢弃；进程名与路径按 pid 用 sysinfo 补齐；云探测与 Linux 共用 `cloud.rs`（`agent/src/collector/inventory_win.rs:1-25`、`agent/src/collector/inventory.rs:84-180`）。能力 `inventory/ip-helper`。

## 5. 采集配置开关全表

配置存于资产上（`PUT /api/assets/{id}/config`，`server/internal/api/agentconfig.go:15-99`），随 `Register` 下发（`agent/src/collector/config.rs:10-46`）。`suppressTrivialExit` 在 agent 侧有字段与默认值（`agent/src/collector/config.rs:25-26`），但 server 的 `agentConfig` 结构未暴露该字段（`server/internal/api/agentconfig.go:15-31`）——当前只能通过 `config_json` 直接下发或保持默认。

| 开关 | 默认 | Linux | Windows |
|---|---|---|---|
| `collectFiles` | true | 控制 fswatch（fanotify/inotify） | 控制 fswatch_win（RDCW） |
| `collectAuth` | true | 控制 authwatch（wtmp/btmp + journald sshd） | 控制 authwatch_win（Security 日志）；同时决定 `powershell` 能力初始为 unknown 还是 disabled（`agent/src/collector/mod.rs:164-174`） |
| `collectSysmon` | false | 无消费者 | 控制 Sysmon 8/10/25 订阅（`agent/src/collector/mod.rs:234-237`） |
| `collectPersist` | true | 无消费者 | 控制 persistwatch |
| `collectNetwork` | true | 控制 DNS 采集；网络连接仅 eBPF 构建有 | 控制 netwatch_win 与 dnswatch_win |
| `collectInventory` | true | 控制 inventory_linux、software、sshkeys 与 `local-accounts` 能力 | 控制 inventory_win |
| `collapsePeriodic` | true | 周期行为折叠 | 同左 |
| `suppressTrivialExit` | true | 平凡退出抑制（exit 0 且 <2s 不单独报退出） | 同左（ETW Stop 的 ExitCode 可解析时同样生效） |
| `collectResources` | **false** | 主机资源指标（见 §6） | 同左 |
| `fileWatchDirs` | `[]`（内置清单） | 覆盖 fswatch 默认目录 | 覆盖 fswatch_win 默认目录 |
| （进程采集） | — | 无开关，按三级降级链选择 | 无开关，无条件启动（ETW 失败退轮询） |

## 6. 主机资源指标（选配）

给运维大屏（如北塔 BTSO）经集成接口拉取主机磁盘/内存/CPU/负载快照。**默认关闭**，在资产采集配置打开 `collectResources: true`，随 agent 下次注册生效（`agent/src/collector/config.rs:27-28`、`server/internal/api/agentconfig.go:29-30`）。不做 SNMP/IPMI、不做阈值告警。

- **采样**（`agent/src/collector/resources.rs:19-97`、`agent/src/collector/resources.rs:210-230`）：开启后启动即采一次，之后每 60 秒（`INTERVAL`）一次；`cpuPercent` 是整机 0–100 的相邻两次差值，所以首个样本没有；可用内存/交换区夹到总量以内；负载只有 Linux 有，Windows 省略而非填 0。
- **上报**：不另开通道、不改 proto——样本放在 `ReportHealth` 的 `health_json` 顶层 `resources` 字段，每次健康上报带最近一份；样本超过 5 分钟（`RESOURCES_MAX_AGE`）没更新就不带；关闭开关或新一轮采集时字段不出现（`agent/src/health.rs:19-20`、`agent/src/health.rs:112-116`、`agent/src/health.rs:250-254`）。
- **字段**（camelCase，整数单位为字节或秒，`agent/src/collector/resources.rs:21-48`）：`sampledUnixMs`、`cpuPercent`、`load1` / `load5` / `load15`、`memTotalBytes` / `memAvailableBytes`、`swapTotalBytes` / `swapUsedBytes`、`uptimeSecs`、`disks[]`（`mount`、`fs`、`totalBytes`、`availableBytes`）。
- **磁盘**：只报本地真实文件系统，排除 tmpfs、devtmpfs、overlay、squashfs、proc、sysfs、cgroup、nsfs、fuse 与 nfs/cifs/smb 等（`EXCLUDED` 与前缀表，`agent/src/collector/resources.rs:136-180`）；同一设备多个挂载点留最短挂载点；最多 64 项；挂载点 ≤512 字节、文件系统名 ≤32 字节、控制字符替换为 `?`（`agent/src/collector/resources.rs:11-13`、`agent/src/collector/resources.rs:182-208`）。Windows 报盘符（如 `C:\`）。
- **server 校验**（`server/internal/hostres/hostres.go:15-101`）：不认识的字段、负数/类型不符、可用大于总量、`cpuPercent` 不在 0–100、负载为负、磁盘超过 64 项、挂载点/文件系统名超长或含控制字符、`sampledUnixMs` 与健康快照 `reportedUnixMs` 相差超过 10 分钟（`maxSkew`）——任一条不过就整份丢弃样本并记 WARN，健康状态照常保存（`server/internal/grpcsvc/health.go:195-200`）。
- **存储与读取**：资产表 `resources` 只存最新一份（不写 events、无历史曲线），只收比库里更新的样本；停机保留/下线/采集配置关闭的不更新，关开关清掉已存样本（`server/internal/grpcsvc/health.go:232-260`、`server/internal/api/agentconfig.go:82-86`）。浏览器 `GET /api/assets`（`server/internal/api/api.go:563`、`server/internal/api/api.go:592`）与集成接口 `/api/integration/v1/assets`、`/assets/{id}`（`server/internal/integration/read.go:122-126`）带 `resources`（没有为 null）与 server 计算的 `stale`（样本超过 5 分钟，`server/internal/hostres/hostres.go:23-24`、`server/internal/hostres/hostres.go:120-133`）。结构见 `documentation/openapi/integration-v1.yaml` 的 `HostResources`。
- **升级顺序**：旧 server 解析健康快照严格拒收未知字段，带 `resources` 的整条健康上报都会被拒，采集状态随之停在旧快照——开启前先把 server（多节点全部）升到支持版本（`server/internal/grpcsvc/health.go:100-111`、`agent/src/collector/config.rs:27-28`）。

## 7. 响应面概览（与采集同进程）

agent 的 `respond/` 模块执行 server 下发的指令：结束进程、主机隔离（Linux nftables 独立表 / Windows WFP 子层）、封锁网络（nftables `openxdr_block` / Windows 防火墙规则组）、隔离与恢复文件、锁定与解锁本机账号、容器隔离、exec、本机文件扫描 `scan_file`、执行拦截（Linux BPF LSM / Windows WDAC）、卸载（`agent/src/respond/mod.rs:107-152`）。指令一律真执行，闸门在平台侧（`RESPONSE_ENABLED`、指令签名、`ISOLATION_ALLOW` 等）；agent 侧强制验签并固定公钥（§2.8）。细节见 [自主响应与响应处置](../05-response/autonomous-response.md) 与 [响应效果复核](../05-response/verification.md)。

- `exec`：Linux `sh -c`、Windows PowerShell，默认超时 60 秒、上限 1 小时（`MAX_TIMEOUT`），输出截断 64 KiB，超时杀进程组（`agent/src/respond/exec.rs:16-20`、`agent/src/respond/exec.rs:71-120`）。
- 隔离/网络封锁自保：封锁不封 server 地址、回环、未指定地址，网段前缀下限 v4 /16、v6 /48（`agent/src/respond/netblock.rs:1-16`、`agent/src/respond/netblock.rs:217-244`）；隔离状态重启后从内核/落盘副本恢复（`agent/src/main.rs:81-82`、`agent/src/respond/mod.rs:95-106`）。
- `scan_file`：`respond::execute` 分派到 `scan::run`（`agent/src/respond/mod.rs:134`、`agent/src/respond/scan.rs:90`）。要求绝对路径、无 `..`、非伪文件系统、存在且是普通文件（`validate_target`，`agent/src/respond/scan.rs:242`）；文件 ≤128 MiB 算 SHA-256 与 TLSH（`hashSkipped` 标记超限），可选调用本机 `clamdscan`（`OPENXDR_CLAMDSCAN`，默认 `clamdscan`）与 `yara`（`OPENXDR_YARA`，默认 `yara`；规则文件或目录 `OPENXDR_YARA_RULES`，默认 `/var/lib/openxdr/yara/rules`，`agent/src/respond/scan.rs:34`、:31），扫描器缺失或出错只记入 `detail`，不使整条指令失败。stdout 为 `ScanReport` JSON（`path`、`size`、`sha256`、`tlsh`、`hashSkipped`、`verdict`、`engines[{engine,verdict,signature}]`、`detail`，`agent/src/respond/scan.rs:65`）；无可用扫描器时 `verdict=unknown`（`aggregate_verdict`，`agent/src/respond/scan.rs:404`）。只读，不改文件、不自动上报 AV 事件。详见 [文件检测与 AV](../03-detection/av.md)。
- 卸载前检查：`uninstall-check` 在本机仍有生效中的隔离/网络封锁/执行拦截/隔离文件时列出并返回非零（`agent/src/respond/uninstall.rs:18-45`）。

## 8. 失败策略、边界与已知限制

| 主题 | 行为 / 边界 |
|---|---|
| 配置 | 坏配置一律回退默认，不让 agent 变瞎（`agent/src/collector/config.rs:4-5`） |
| 缓冲 | 上报侧堵住时丢弃并计数，绝不反压采集（`agent/src/collector/mod.rs:306-351`） |
| 缓存 | 满时保留旧证据、置 `write_blocked`、每 5 秒重试；损坏/身份变化批次移入隔离区不卡补传（`agent/src/spool.rs:238-243`、`agent/src/spool.rs:273-287`） |
| 降级 | 逐级降级不跳档；容器/WSL2 中 netlink 拒绝启动退轮询，轮询会漏 1 秒内短命进程、cmdline 常为空（`agent/src/collector/netlink.rs:61-65`、`agent/src/collector/poll.rs:1-2`） |
| 缺失字段 | execfacts、哈希、cmdline、用户名、DNS 进程归属等都是尽力而为，读不到就缺省，不拿别的进程顶替（`agent/src/collector/execfacts.rs:1-3`、`agent/src/collector/mod.rs:966-972`） |
| 停用/旧 server | `ReportHealth` 返回 `Unimplemented` 停止上报；`ReportSSHKeys` 返回 `Unimplemented` 停止上报（`agent/src/health.rs:321-324`、`agent/src/collector/sshkeys.rs:213-216`）；`resources`/`reason`/`rebuilds`/`recoveries` 字段需新版 server |
| 时钟 | 健康快照采样时刻与服务端相差 >5 分钟被拒；指令验签时本机时钟早于 Unix 纪元拒绝；`status` 以 60 秒无成功健康上报判失联（`server/internal/grpcsvc/health.go:118-121`、`agent/src/main.rs:396-400`、`agent/src/status_proto.rs:16-17`） |
| 停止 | SIGKILL、强制结束计划任务、断电不走排空流程，可能丢未落盘事件；Windows 服务管理器停止事件未接入控制台信号路径；升级后退出码 75 由服务管理器拉起（`agent/src/main.rs:239-243`） |
| 认证追踪 | wtmp/btmp 不保留已轮转旧文件句柄，无持久化游标（重启从末尾开始）；journal 超长/非 UTF-8 行拒绝数仅在本轮 reader 日志；排空无换行流可能阻塞该 reader（`agent/src/collector/authwatch.rs:351-376`、`agent/src/collector/authwatch.rs:242-279`） |
| 容器 | agent 须在宿主机 cgroup 命名空间（`--cgroupns=host`）且初始 pid 命名空间；容器健康检查认不出就不标（`agent/src/collector/mod.rs:661-696`） |
| Windows | Sysmon 需预装并明确开启；4104 依赖组策略开启；Security 日志需管理员或 Event Log Readers；UDP ≥49152 视为客户端；持久化点只覆盖已加载用户配置单元（`agent/src/collector/persistwatch.rs:1-8`） |
| 活性检测 | 只在静默时自检；DNS 无活性检测、不重建；重建失败保持降级继续退避（`agent/src/collector/liveness.rs:13`、`agent/src/collector/dnswatch.rs:58-87`） |
| 回执 | 重启打断的指令结果未知，只报 `INTERRUPTED` 不重执行；结果记录上限 256（`agent/src/receipts.rs:17-25`） |

**验证矩阵**：采集可见性与规则实机命中的系统 × 采集路径验证矩阵见 [`validation/replay/README.md`](../../validation/replay/README.md)（Windows 11、WSL2、Win7/2008R2、真 Linux；eBPF / netlink / 轮询 / ETW / fanotify / inotify / RDCW 各格结论与已知缺口），合成对拍见 `cmd/detectcheck` 与 [规则与验证工具](../07-platform/tooling.md)。

## 9. 源码地图

| 路径 | 职责 |
|---|---|
| `agent/src/main.rs` | 子命令、主循环、注册/升级/指令/回执接线、停止排空 |
| `agent/src/collector/mod.rs` | 采集装配、`EventSink`、`emit_process` / `process_event`、`healthcheck_of`、`login_of`、`command_of` |
| `agent/src/collector/config.rs` | 采集配置结构与默认值 |
| `agent/src/collector/registry.rs` | 进程 GUID 注册表、平凡退出判定、周期折叠持有与补发、文件监控注册表发布 |
| `agent/src/collector/periodic.rs` | 周期行为折叠（键、窗口、汇总事件） |
| `agent/src/collector/liveness.rs` | 活性检测、自检、降级、自动重建退避 |
| `agent/src/collector/linux.rs` | Linux eBPF 采集装配与降级链、TCP/UDP 网络、stdio dup |
| `agent/src/collector/netlink.rs` | proc connector 采集与命名空间检测 |
| `agent/src/collector/poll.rs` | 轮询兜底 |
| `agent/src/collector/fswatch.rs` | Linux 文件监控（fanotify / inotify） |
| `agent/src/collector/authwatch.rs` | Linux wtmp/btmp + journald sshd |
| `agent/src/collector/sshsession.rs` | SSH 会话归属（审计会话号） |
| `agent/src/collector/netwatch.rs` / `netwatch_win.rs` | 网络事件采样与组装（eBPF / ETW） |
| `agent/src/collector/dnswatch.rs` / `dnswatch_win.rs` / `dnsnames.rs` | DNS 采集（AF_PACKET / ETW DNS-Client）、应答缓存 |
| `agent/src/collector/container.rs` / `hosted.rs` | 容器归属、健康检查命令、LXC 地址、本机容器地址 |
| `agent/src/collector/execfacts.rs` / `hash.rs` / `stdiosock.rs` | exec 事实、exe 与文件活动哈希（SHA-256/TLSH）、dup 到网络套接字 |
| `agent/src/collector/kmodwatch.rs` / `software.rs` | 内核模块 diff、dpkg/RPM 软件清单 |
| `agent/src/collector/inventory.rs` / `inventory_linux.rs` / `inventory_win.rs` / `cloud.rs` / `osinfo.rs` / `local_accounts.rs` | 设备清单、监听表、云探测、OS 显示名、本地账号 |
| `agent/src/collector/sshkeys.rs` | SSH 授权钥匙盘点与 `ReportSSHKeys` |
| `agent/src/collector/resources.rs` | 主机资源指标采样 |
| `agent/src/collector/windows.rs` / `windows_evidence.rs` / `etw_session.rs` | Windows ETW 进程采集、事件证据归一化、会话代次 |
| `agent/src/collector/persistwatch.rs` / `persistwatch_tasks.rs` | Windows 持久化点快照与计划任务扫描 |
| `agent/src/collector/fswatch_win.rs` | Windows 文件监控（ReadDirectoryChangesW） |
| `agent/src/collector/authwatch_win.rs` | Windows Security 日志、4104、Sysmon |
| `agent/src/delivery.rs` / `spool.rs` | 攒批落盘、压缩、上报确认、隔离区、注册身份与签名公钥固定 |
| `agent/src/health.rs` / `status.rs` / `status_proto.rs` | 健康快照、本机只读状态端点、`status` 与托盘/登录提示布置 |
| `agent/src/receipts.rs` | 指令回执占位与重传 |
| `agent/src/upgrade.rs` / `enroll.rs` / `tls.rs` / `log.rs` / `stop.rs` | 自动升级、接入、mTLS、日志、停止信号 |
| `agent/src/process_identity.rs` | pid+GUID+创建时间绑定与处置校验 |
| `agent/src/respond/` | 响应动作实现与指令验签（含 `scan.rs` 本机 `scan_file`） |
| `agent/src/tray/` | `openxdr-tray` 托盘（Linux D-Bus / Windows Shell_NotifyIcon） |
| `agent/ebpf/src/main.rs`、`agent/lsm/execblock.bpf.c` | 内核侧 eBPF 程序（采集 / 执行拦截） |
| `server/internal/grpcsvc/health.go`、`server/internal/hostres/hostres.go`、`server/internal/liveness/health.go` | server 端健康快照校验、资源样本校验/过期、采集异常通知 |
