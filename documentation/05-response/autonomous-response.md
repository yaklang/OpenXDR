# 自主响应与响应处置

自主响应与响应处置是 OpenXDR 唯一能改变被监控主机状态的功能：它由确定性信号快路径与 AI 研判慢路径两条触发路径驱动，经 `response.Hub` 把签名指令下发到 agent 执行，并用 `containment` 引擎把每次决定记成可审计、可撤回的租约。源码入口在 `server/internal/response/`、`server/internal/containment/`、`agent/src/respond/`，外围还有夜间维护 `server/internal/maintenance/`、平台自保 `server/internal/selfwatch/` 与审计哈希链 `server/internal/auditchain/`。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[响应效果复核](verification.md)、[已遏制威胁结案](contained-closure.md)、[命令执行闸门与审批](../04-ai/command-gate.md)、[AI 事件研判](../03-detection/triage.md)、[复核口径与自动结案](../03-detection/closure.md)、[端点采集 agent](../02-collection/agent.md)、[部署与使用手册](../deployment.md)。

## 1. 总览与设计原则

| 原则 | 在代码中的落点 |
|---|---|
| 确定性信号秒级遏制，不等模型 | 快路径每 5 秒一轮扫描 `containments` 信号告警（`server/internal/containment/containment.go:144`，`server/main.go:1032`） |
| 研判结论按级别处置 | 慢路径把 `malicious`/`suspicious` 结论变成自动执行或待审批处置（`server/internal/containment/verdict.go:77`） |
| 每个决定写理由 | 所有决定（含跳过、熔断、失败）都落 `containments` 表并带 `reason`，同时写审计（`server/ent/schema/containment.go:42`） |
| 每次处置可撤回 | 封锁、隔离主机、隔离容器走租约到期自动解除；人工解除走 `containment.Lift`（`server/internal/containment/lift.go:31`） |
| 多道闸门 | `RESPONSE_ENABLED`、端到端指令签名、`ISOLATION_ALLOW`、熔断、组隔离上限、`NormalizeTarget`、受保护账号（见 §5、§8） |
| 指令一律真执行 | `Command.dry_run` 已废弃恒为 false（`proto/agent.proto:39`），没有演练模式 |

响应面由三层组成：

```
检测/研判/信号告警
   │
   ├─ 快路径 containment.react()      确定性信号 → planFor() → 角色/等级 → 动作
   ├─ 慢路径 containment.reactVerdicts()  研判结论 → 自动执行 / 待审批
   └─ 人工（/api/commands、事件页 ResponsePanel）、commandgate（AI exec）、maintenance
   │
   ▼
response.Hub.Issue() ── 校验 ── 落 commands 表 ── Ed25519 签名信封 ── 单机通道 / NATSRouter 跨节点
   │
   ▼
agent command_stream() ── 验签（TOFU 公钥） ── 持久预留回执 ── respond::execute()
   │
   ▼
CommandResult ── 指令流或 ReportCommandResult ── Hub.Complete() ── commands 状态 ── Reconcile/对账
```

## 2. 指令协议

### 2.1 CommandKind 全集

`proto/agent.proto:70` 定义 16 种动作，`response.Kinds`（`server/internal/response/hub.go:403`）是字符串到枚举的唯一映射，也用于 API 参数校验。

| Kind（RPC 枚举） | 字符串 / API | target / 参数 | agent 实现与平台差异 | 可逆 |
|---|---|---|---|---|
| KILL_PROCESS | `kill_process` | `pid` + `process_guid` | `agent/src/respond/process.rs:5`：按 GUID + 创建时间校验身份再结束；拒绝 PID 1 与自身；Windows 同样走 `process_identity` | 否 |
| ISOLATE_HOST | `isolate_host` | `allow_endpoints` | Linux：nftables 独立表 `openxdr_isolation`（`agent/src/respond/isolate_linux.rs:18`），只放行回环、已建立连接与放行地址；Windows：WFP 独立子层（`agent/src/respond/isolate_windows.rs:14`） | 是 |
| UNISOLATE_HOST | `unisolate_host` | — | Linux 先删落盘副本再删表（`agent/src/respond/isolate_linux.rs:98`）；Windows 原子替换规则 | — |
| EXEC | `exec` | `cmd`、`timeout_ms` | Linux `sh -c`、Windows PowerShell（`agent/src/respond/exec.rs:94`）；默认超时 60s、上限 1h、stdout/stderr 各 64 KiB 截断（`agent/src/respond/exec.rs:16`） | 否 |
| BLOCK_NETWORK | `block_network` | IP / CIDR / 域名 | Linux nft 表 `openxdr_block`、Windows 防火墙规则组（`agent/src/respond/netblock.rs:1`）；域名执行时解析，上限 32 个地址 | 是 |
| UNBLOCK_NETWORK | `unblock_network` | 同上 | 按原始目标整组删除；重复下发幂等 | — |
| QUARANTINE_FILE | `quarantine_file` | 规范绝对路径 | 移入 agent 状态目录 `isolated-files`，记录原路径/权限/哈希（`agent/src/respond/quarantine.rs:16`）；只处理普通文件 | 是（`restore_file`） |
| RESTORE_FILE | `restore_file` | 同上 | 原路径已有文件则拒绝覆盖（`agent/src/respond/quarantine.rs:44`） | — |
| DISABLE_ACCOUNT | `disable_account` | 本机账号名 | Linux `usermod -L -e 1`（`agent/src/respond/account.rs:99`）；Windows 停用本地账号；拒绝内置管理员、uid 0 与 agent 自身账号（`agent/src/respond/account.rs:19`） | 是（`enable_account`） |
| ENABLE_ACCOUNT | `enable_account` | 同上 | Linux `usermod -U -e ""`（`agent/src/respond/account.rs:104`） | — |
| ISOLATE_CONTAINER | `isolate_container` | 容器 ID（12–64 位 hex 或 1–9 位数字 VMID） | 仅 Linux：进容器网络命名空间建 `openxdr_container_isolation` 表（`agent/src/respond/container.rs:12`）；宿主机网络容器拒绝；非 Linux 返回 UNSUPPORTED（`agent/src/respond/container.rs:24`） | 是 |
| UNISOLATE_CONTAINER | `unisolate_container` | 同上 | 容器已不在运行视为隔离已消失（`agent/src/respond/container.rs:36`） | — |
| BLOCK_EXECUTION | `block_execution` | 与 OS 匹配的绝对路径 | Windows 用 WDAC（`agent/src/respond/execblock.rs:1`）；Linux 需 `execblock` 特性与 BPF LSM/IMA，否则 UNSUPPORTED（`agent/src/respond/execblock.rs:26`） | 是（`unblock_execution`） |
| UNBLOCK_EXECUTION | `unblock_execution` | 同上 | 按原路径删规则 | — |
| UNINSTALL_AGENT | `uninstall_agent` | — | 本机仍有生效处置则拒绝（`agent/src/respond/uninstall.rs:18`）；先回执再由系统卸载脚本停掉自己（`agent/src/respond/uninstall.rs:1`） | 否 |
| SCAN_FILE | `scan_file` | 文件规范绝对路径 | 只读：算 SHA-256 / TLSH，本机配了 `clamdscan` / `yara` 则执行扫描，JSON 报告写 stdout（`agent/src/respond/scan.rs:90`、`agent/src/respond/scan.rs:65`）；不改主机、不自动上报 AV 事件；详见 [文件检测与 AV](../03-detection/av.md) | 否（只读） |

`exec` 特殊：`Hub.Issue` 一律拒绝 `exec`，必须走 `commandgate.Gate.Issue` 或 `Hub.IssueExec`（仅 `maintenance` 使用固定命令，`server/internal/response/hub.go:168`、`server/internal/response/hub.go:177`）。`uninstall_agent` 只经 `POST /api/assets/{id}/uninstall` 下发，通用指令接口拒绝（`server/internal/api/commands.go:112`、`server/internal/api/assetuninstall.go:53`）。`scan_file` 走通用指令接口（`server/internal/api/commands.go:102`），需资产所在组 analyst 权限，不受 exec 的名单/审批闸门约束。

**不发给 agent 的两种动作**：`block_address` / `unblock_address` 在外部执行器（WAF）上封锁、解封单个公网 IP（`server/internal/containment/executor.go:52`）。它们不在 `proto` 与 `response.Kinds` 里，`Hub` 下发时直接拒绝；`commands.executor_id` 非空的指令也不接受 agent 回执。全过程见 [§4.9](#49-外部执行器在-waf-上封锁地址)。

### 2.2 目标校验与平台保护

- `response.TargetKinds`（`server/internal/response/target.go:27`）列出 11 种需要 target 的动作（含 `scan_file`，`server/internal/response/target.go:33`）；`response.NormalizeTarget`（`server/internal/response/target.go:38`）校验并规范化：
  - 网络：IPv4 至少 /16、IPv6 至少 /48（`server/internal/response/target.go:13`）；还原 `::ffff:` 映射地址；拒绝回环、未指定、组播与带 zone 的链路本地；拒绝包含 `protected` 地址的网段，`protected` 来自 `ISOLATION_ALLOW`（`server/internal/response/target.go:143`）。
  - 文件：规范绝对路径，最长 4096，不含 NUL/换行；Windows 盘符路径接受。
  - 账号：`^[A-Za-z0-9._][A-Za-z0-9._-]{0,31}$`；内置账号 `root/administrator/system/localsystem/defaultaccount` 拒绝（`server/internal/response/target.go:23`）。
  - 容器：`^([0-9a-f]{12,64}|[0-9]{1,9})$`。
- `block_execution`/`unblock_execution` 在下发前按资产 OS 再校验路径（`server/internal/response/target.go:156`、`server/internal/response/hub.go:205`）。
- agent 侧二次自保：隔离时 `allow_endpoints` 为空直接拒绝（`agent/src/respond/isolate_linux.rs:70`）；封锁时 `netblock::check` 拒绝过宽网段、回环与包含本机地址或 server 地址（`OPENXDR_SERVER` 解析）的网段（`agent/src/respond/netblock.rs:190`、`agent/src/respond/netblock.rs:218`）。两端任一边放过都不会误伤。

#### 网络封锁的本地到期

内部调用方可为 `block_network` 设置 `response.Request.LeaseUntil`。Hub 按数据库时间校验，期限必须在未来且不超过 7 天，按 Unix 秒写入签名信封内的 `Command.lease_expires_unix`。省略或线上字段为 0 时保持原有行为。签名信封自身的有效期独立计算。同一 `CommandID` 重试只回查原记录，续期需用新 ID（`server/internal/response/hub.go:220-228`、`server/internal/response/hub.go:323-368`）。 解除方向用 `LeasedOnly`：`unblock_network` 的 `lease_expires_unix` 非 0 时，agent 只解带期限的封锁，已转为不到期的保留。

- 下发前须确认最新健康快照中 `capabilities.netblock` 为 `active` 且路径为 `nft-lease`。旧 agent 会忽略新字段，Windows 对带期限的封锁返回 `unsupported`，仍支持永久封锁（`agent/src/respond/netblock.rs:255-260`）。
- Linux 在 `/etc/openxdr/netblock.nft` 首行注释中保存完整目标、已解析的网段、到期时间和单调时钟上限。临时文件权限为 0600，同步后原子改名。带期限的封锁落盘失败即拒绝执行。文件里的 nft 脚本只含永久封锁。启动时先过滤过期目标，再合并剩余归属并更新内核表，兼容旧版副本（`agent/src/respond/netblock/lease.rs:198-230`、`agent/src/respond/netblock/lease.rs:243-265`）。
- agent 每秒检查一次，离线时照常运行。墙钟到期或内核 `CLOCK_BOOTTIME` 达到上限即解除。读不到 `boot_id` 时拒绝新租约，已有租约仍按两个时钟判断。若内核时钟也暂不可读，墙钟到期仍会解除（`agent/src/respond/netblock/lease.rs:26-49`、`agent/src/respond/netblock/lease.rs:61-106`）。
- 同次开机重启 agent 沿用原上限。启动标识变化或开机时长回退时，取墙钟剩余时间和上次记录的剩余预算中的较小值重新计时。agent 停止期间到期的目标在启动时清理。解除失败每秒重试，错误内容变化时立即记录，相同错误每 10 分钟最多记录一次（`agent/src/respond/netblock/lease.rs:169-176`、`agent/src/respond/netblock/lease.rs:280-294`、`agent/src/respond/netblock/lease.rs:402-431`）。
- 同目标取较晚的期限。已有永久封锁时，临时封锁失败且详情以 `already_blocked:` 开头。改为永久或主动解封会清除期限。不同目标共用地址或网段重叠时，只移除到期目标，其他归属继续生效（`agent/src/respond/netblock/lease.rs:118-167`、`agent/src/respond/netblock/lease.rs:309-370`）。

### 2.3 response.Hub 与 NATS 路由

`response.Hub`（`server/internal/response/hub.go:43`）维护每 agent 一条 32 槽指令通道（`pendingPerAgent`，`server/internal/response/hub.go:31`），同一 agent 重连时关闭旧通道、摘除路由并挤掉其他节点的半开旧通道（`server/internal/response/hub.go:87`、`server/internal/response/router.go:48`）。

`Hub.issue`（`server/internal/response/hub.go:186`）流程：

1. 未启用 `RESPONSE_ENABLED` 直接失败；`kill_process` 必须带 PID 与 GUID（`server/internal/response/hub.go:195`）；资产必须有 agent。
2. 用 `clockskew.DBNow` 取库时间建 `commands` 行；若调用方预留给定了 `CommandID` 且主键冲突、动作身份完全一致（`sameCommandIntent`，`server/internal/response/hub.go:368`），返回已有记录而不重复签名或投递——`containment` 与 `Lift` 靠它做到幂等（`server/internal/response/hub.go:247`）。
3. 封进签名信封（§3），先尝试本节点通道 `enqueue`；本节点没有通道且配置了 `Router` 时经 NATS 投递（`server/internal/response/hub.go:270`）。
4. 结果落状态：`sent` / `failed` / `unknown`。**能证明没进任何 agent 通道**的失败（离线、远端明确拒收）记 `failed`；其余可能已下发但响应丢失的记 `unknown`，并返回 `ErrDeliveryUnknown`，禁止自动重试（`server/internal/response/hub.go:273`、`server/internal/response/router.go:145`）。

`NATSRouter`（`server/internal/response/router.go:26`）约定：

| 主题 / 机制 | 说明 |
|---|---|
| `openxdr.commands.<agent_id>` | 队列订阅，同一 agent 只投一个节点；回 `ok`、`errConnGone` 或拒绝原因（`server/internal/response/router.go:51`） |
| `openxdr.presence.<agent_id>` | 在线探测，250ms 超时（`server/internal/response/hub.go:81`、`server/internal/response/router.go:99`） |
| `openxdr.evict.<agent_id>` | 新节点认领时广播挤掉旧节点的队列订阅与半开连接（`server/internal/response/router.go:75`） |
| 超时 | 注册后 flush 5s；单次跨节点请求 10s（`server/internal/response/router.go:42`） |
| 重试 | 只对 `nats.ErrNoResponders` 与 `errConnGone` 这两类能证明未下发的错误做有界重试（`natsretry`，`server/internal/response/router.go:139`）；超时/断连立即返回，由 Hub 记 `unknown` |

单机模式没有 `Router`，agent 不在线直接记 `failed`（"agent 未连接指令通道"）。连接断开时，`Commands` 流退出后 `Detach` + `Abandon`：通道里尚未写进流的指令确定未送达，记 `failed`；`stream.Send` 出错则 `SendFailed` 记 `unknown`（`server/internal/grpcsvc/commands.go:85`、`server/internal/response/hub.go:474`、`server/internal/response/hub.go:491`）。

### 2.4 指令状态与回执

`commands` 表（`server/ent/schema/command.go:24`）状态：`pending` → `sent` → `succeeded` / `failed` / `unsupported`，另有 `unknown`（投递或执行结果未知）。

- 回执入口：`Commands` 双向流内收到的 `CommandResult`（`server/internal/grpcsvc/commands.go:62`）与独立 RPC `ReportCommandResult`（`server/internal/grpcsvc/command_receipts.go:17`，返回 `CommandResultAck`）。首条 `command_id` 为空的消息用于认领连接（`server/internal/response/hub.go:545`）。
- `Hub.Complete`（`server/internal/response/hub.go:540`）校验回执属于该 agent 名下资产；状态只允许从 `pending/sent/unknown` 转终态，**终态保持首次记录**；`exec` 回执附带 exit_code/stdout/stderr/truncated（`server/internal/response/hub.go:570`），`scan_file` 回执的 stdout 为扫描报告 JSON（`server/internal/response/hub.go:570`）；入库前把 NUL 换成可见字符、非法 UTF-8 替换（`server/internal/response/hub.go:601`）。`uninstall_agent` 成功回执触发 `Hub.Uninstalled` 自动下线（`server/internal/response/hub.go:593`、`server/internal/assetretire/uninstall.go:15`）。
- 回执对不上本 agent 名下指令返回 `ErrReceiptRejected`（gRPC NotFound），agent 将本地回执移入隔离区不再重传（`agent/src/receipts.rs:385`）。
- 结果状态映射不把未知枚举解释成已知失败：未识别值记 `unknown`（`server/internal/response/hub.go:433`）；`UNSPECIFIED` 表示执行被停机打断、结果未知（`proto/agent.proto:108`、`server/internal/grpcsvc/command_receipts.go:29`）。
- 重连不重放旧指令：新连接只收新指令，迟到回执仍可入库（`server/internal/grpcsvc/commands.go:51`）。

### 2.5 agent respond 执行与幂等

`respond::execute`（`agent/src/respond/mod.rs:108`）按 Kind 分派；`Unspecified` 返回 FAILED。关键机制：

- **验签后执行**：`command_stream` 只解封验签通过的信封（§3），被拒指令**不回执**，避免伪造信封抢先把真指令记成终态（`agent/src/main.rs:511`）。
- **exec 并发上限**：`MAX_CONCURRENT_EXEC = 8`（`agent/src/main.rs:393`），`exec` 并发执行，其余动作顺序执行以防"先隔离后解除"颠倒（`agent/src/main.rs:525`）；超限直接回 FAILED。
- **持久预留回执，不重复执行**：`run_command`（`agent/src/main.rs:571`）执行前调 `Receipts::reserve`（`agent/src/receipts.rs:219`），同时写占位回执与防重放 `seen` 表（上限 4096 条，`agent/src/receipts.rs:22`）；已有记录或 `seen` 命中则跳过执行。回执目录上限 256 条（`agent/src/receipts.rs:17`），满了拒绝新指令。
- **执行被打断**：启动时未终态的占位回执改报 `INTERRUPTED`（"执行被 agent 停止或重启打断，结果未知；未重执行，请核实主机状态"，`agent/src/receipts.rs:25`、`agent/src/receipts.rs:137`）。
- **回执独立重传**：结果先落盘，再沿指令流回一份，并由 `receipts::upload_once`（`agent/src/receipts.rs:336`）逐条调 `ReportCommandResult`，ACK 后才删除回执文件（`seen` 保留到信封过期）。旧 server 返回 `Unimplemented` 视为已收到（`agent/src/receipts.rs:360`）。
- **主机隔离自保**：agent 启动时 `restore_isolation` 恢复 Linux nft 表（`agent/src/respond/mod.rs:101`、`agent/src/main.rs:82`）；`unisolate` 先删落盘副本 `isolation.nft` 再删表（`agent/src/respond/isolate_linux.rs:235`）。
- **UNSUPPORTED**：非 Linux 容器隔离、未编 `execblock` 特性的执行拦截、macOS 等未实现隔离平台返回 `Unsupported`（`agent/src/respond/mod.rs:67`、`agent/src/respond/isolate_unsupported.rs:8`）。

## 3. 端到端指令签名

| 项 | 实现 |
|---|---|
| 密钥 | `COMMAND_SIGNING_KEY_FILE` 指向 PKCS#8 PEM Ed25519 私钥（`server/internal/response/sign.go:26`、`server/main.go:1770`）。`RESPONSE_ENABLED=true` 时缺失或加载失败直接退出启动；未启用响应时配了也加载并下发公钥，让 agent 提前固定 |
| 信封 | `SignedCommand{Command, agent_id, expires_unix}`（`proto/agent.proto:64`），`seal` 序列化后附在 `Command.envelope`，签名为 `Ed25519(signContext ‖ envelope)`（`server/internal/response/sign.go:55`） |
| 域分隔 | `openxdr-command-v1\0`，与 agent 侧一致，这把私钥签出的东西不能挪作别用（`server/internal/response/sign.go:23`、`agent/src/respond/signed.rs:12`） |
| 有效期 | server 签发 1 小时（`server/internal/response/sign.go:20`）；agent 容忍到 24 小时上限（`MAX_TTL_SECS`，`agent/src/respond/signed.rs:16`），只容忍时钟偏差 |
| 公钥下发 | `RegisterResponse.command_signer` 下发 32 字节公钥（`server/internal/grpcsvc/agent.go:85`、`server/internal/response/sign.go:47`）；agent 首次注册见到就持久固定（TOFU），之后 server 给别的也不换（`agent/src/spool.rs:191`、`agent/src/spool.rs:318`） |
| 验签 | `respond::signed::open`（`agent/src/respond/signed.rs:24`）逐项检查：系统时钟 > 0、已固定公钥、Ed25519 验签、信封可解析、`agent_id` 是本机、未过期、剩余 TTL ≤ 24h、信封里有指令；**只采信信封内指令，外层明文字段不采信**（`proto/agent.proto:54`） |
| 失败策略 | 未固定公钥、验签失败、过期、签给别机、超长 TTL 一律拒绝执行且不回执；server 侧没有回执的指令由对账/超时处理 |
| 测试用临时密钥 | `NewHub(true)` 在 `main` 替换前先放进程内临时密钥，只够单测（`server/internal/response/hub.go:62`、`server/internal/response/sign.go:70`）；多节点必须同一把持久密钥，换钥匙等于全网指令失效（`server/main.go:1769`） |

**与安装包发布签名的区别**：指令签名私钥在 server 节点上，用于给每条响应指令签名；安装包发布签名用离线私钥（`cmd/signrelease` 生成 `<文件名>.sig`，`server/internal/enroll/dist.go:137`），agent 编译时经 `OPENXDR_RELEASE_PUBKEY` 嵌入公钥、升级前验签（`agent/src/upgrade.rs:20`、`agent/src/upgrade.rs:106`），两把钥匙分开。

## 4. containment 自主响应引擎

代码在 `server/internal/containment`，单活 `cluster.RunLeader`（`server/main.go:1061`），每 5 秒一轮（`server/internal/containment/containment.go:127`）。`Tick`（`server/internal/containment/containment.go:144`）顺序：`tickCore` 执行 `reconcile` 对账 → 开关开着时 `react` 快路径与 `reactVerdicts` 慢路径 → `expireProposals` → `liftCleared` → `expire` 到期租约 → `response.AutoVerifyCommands` 自动效果核验；末尾独立执行 `notifyPendingProposals` 扫描推送恶意待审批提议，互不阻塞。

### 4.1 开关、范围与配置

- `containment.Store`（`server/internal/containment/config.go:31`）把 `enabled` / `scope` 存 `settings` 表键 `containment`（`server/internal/containment/config.go:13`），各节点每轮读取；`CONTAINMENT_ENABLED` / `CONTAINMENT_SCOPE` 非空即锁定为环境变量值（`server/internal/containment/config.go:39`、`server/internal/containment/config.go:50`）。默认关闭、范围 `lab`。读配置失败本轮按关闭处理；配置损坏报错（"拿不准就不动手"）。
- `scope=lab` 只处置攻击涉及主机里至少有一台实验等级的（`server/internal/containment/containment.go:666`）；`all` 不限。
- 关闭只停新处置：对账、到期复核/解除、误报解除照常。
- `RESPONSE_ENABLED` 未开时引擎不启动，只跑 `command-verification` 自动核验单活任务（`server/main.go:1015`）；状态接口照样可查（`server/internal/containment/status.go:30`）。

### 4.2 快路径信号与处置

`signalAlerts`（`server/internal/containment/signals.go:56`）只认以下合成检测与 `intel:` 前缀且级别 ≥ 4 的情报命中（`intelMinSeverity`，`server/internal/containment/signals.go:23`）；排除平台指令、容器健康检查引起的告警与一切带 `integration_id` 的告警（连接器与 AV 扫描集成，`server/internal/containment/signals.go:57`）；模糊哈希命中（`intel:fuzzy:`）只告警不进快路径（`server/internal/containment/signals.go:60`）。回看 1 小时（`lookback`，`server/internal/containment/containment.go:107`）；已知自动化对 `noTrustSignals` 不豁免（`server/internal/containment/containment.go:609`、`server/internal/containment/signals.go:46`）。AV 扫描集成的恶意告警另由 `react` 查 `avProposalAlerts`（`integration_id` 非空、`av:` 前缀、级别 ≥ 4，`server/internal/containment/signals.go:65-67`、`server/internal/containment/containment.go:639-661`）只提出隔离等人工批准；`confirmed` 来源的 IOC 命中同样只提出（见下表）。

| 信号 | 规则 ID / 识别 | 处置（`planFor`，`server/internal/containment/signals.go:69`） |
|---|---|---|
| 内网横向喷洒 | `xdr:internal-lateral-spray`（`server/internal/sigma/engine.go:759`） | 来源：核心不动，认出容器只隔离容器，实验等级认不出容器才隔离主机，生产认不出不动（`containSource`，`server/internal/containment/signals.go:451`）；受害方：按 `lateral_evidence.src_ip` 封锁，来源与受害方都是核心时不封（`server/internal/containment/signals.go:90`） |
| 爆破得手 | `xdr:bruteforce-success`（`server/internal/sigma/engine.go:748`） | 来源按同法遏制（往前看 10 分钟容器外连，`server/internal/containment/signals.go:447`）；受害方封锁登录来源、锁定被攻破账号（核心不锁）；`source=authentik` 时改停用 SSO 账号（`server/internal/containment/signals.go:163`） |
| 数据库进程拉起 shell | `rules/lnx_database_spawns_shell.yml`（ID `8b0f2e64-...`，`server/internal/containment/signals.go:27`） | 结束该进程；PostgreSQL 进程标题解析出客户端地址后在数据库主机封锁（核心也封）；客户端是纳管主机按喷洒遏制来源（`server/internal/containment/signals.go:334`） |
| 容器逃逸 | `lnx_container_namespace_escape.yml`、`falco/release_agent_container_escape.yml`（`server/internal/containment/signals.go:31`、`server/internal/containment/signals.go:34`） | 隔离发起逃逸的容器（QEMU 不算）；核心资产记跳过（`server/internal/containment/signals.go:380`） |
| 反弹 shell | `lnx_shell_stdio_to_network.yml`（`server/internal/containment/signals.go:38`） | 结束进程并本机封锁对端；核心只告警（`server/internal/containment/signals.go:413`） |
| 情报命中 IP | `intel:ip:<addr>` | 封锁；本机主动外连时结束发起进程；入站命中只封锁（`server/internal/containment/signals.go:220`） |
| 情报命中域名 | `intel:domain:<name>` | 只封锁 |
| 情报命中哈希 | `intel:hash:<hash>` | 进程文件哈希命中则结束进程；隔离该文件（核心不隔离）；命中别的字段不处置（`server/internal/containment/signals.go:256`）；`source=confirmed` 或条目已不在库里时只提出、等人工批准，查库出错本轮不处置（`server/internal/containment/signals.go:282`、`server/internal/containment/verdict.go:348`） |
| 情报命中模糊哈希 | `intel:fuzzy:<tlsh>` | 只告警，不进快路径、不产生任何自动处置动作：TLSH 距离 ≤ `FUZZY_MATCH_THRESHOLD`（默认 30）只表示相似，不等于同一文件（`server/internal/containment/signals.go:60`、`server/internal/containment/containment.go:75`） |
| AV 引擎判恶意 | `av:<engine>:<signature>`（级别 4） | 告警带 `integration_id`（第三方证据），只提出 `quarantine_file` 等组管理员批准（`propose`，`server/internal/containment/verdict.go:348`；有效期 `RESPONSE_PROPOSAL_TTL_HOURS`，未注入时 4 小时，`server/internal/containment/verdict.go:56`、`:368-371`）；事件原文 `av.verdict=="malicious"` 且 `file.path` 非空才提；核心资产只记跳过、范围外资产跳过；`suspicious`（级别 3）不提出；AV 结论不含进程归属，不结束进程（`planAV`，`server/internal/containment/signals.go:298-330`） |

- 四条 Sigma 信号规则由 `SignalRules`（`server/internal/containment/signals.go:49`）声明，控制台不允许禁用（`server/internal/api/customrules_import.go:393`）。
- 来源容器认定：查来源主机窗口内 `class_uid=4001` 出站事件里 `container.uid`（排除 `qemu`，`server/internal/containment/signals.go:482`）。NAT 下受害方只看得到宿主机地址。
- `execHead`（`server/internal/containment/containment.go:898`）处理原地 exec：按同主机/同 PID/同父进程（同时核对 `parent_process_guid`）顺序追踪启动事件的新 GUID，遇到当前实例的退出事件立即停止，避免按旧 GUID 杀进程被身份校验拒绝，也绝不跨过退出事件追到复用 PID 的新进程。

### 4.3 慢路径：研判结论驱动的分级处置

`verdict.go` 把事件 `ai_verdict` 变成动作（`server/internal/containment/verdict.go:77`），`signal` 记为 `ai:verdict`（`server/internal/containment/verdict.go:38`）：

| 条件 | 行为 |
|---|---|
| `malicious` 且置信度 ≥ `AUTO_RESPONSE_MIN_CONFIDENCE`（默认 90），`AUTO_RESPONSE_ENABLED` 非 false，且没有连接器证据 | 自动执行，受范围、`AUTO_RESPONSE_EXEMPT`、熔断约束（`server/main.go:1038`、`server/internal/containment/verdict.go:115-116`） |
| `suspicious` 或 `malicious` 但不满足上一行，置信度 ≥ `RESPONSE_PROPOSE_MIN_CONFIDENCE`（默认 70） | 提出处置 `proposed`，有效期 `RESPONSE_PROPOSAL_TTL_HOURS`（默认 4h），超时 `declined`（`server/internal/containment/verdict.go:517`）；等待期间若涉事进程收到 agent 退出事件，`expireProposals` 复用 `processExited` 自动收为 `declined` 并写明原因（`server/internal/containment/verdict.go:530-559`）；组管理员批准或驳回，由 `Tick` 末尾 `notifyPendingProposals` 按状态扫描仅推送活跃事件（`open`/`triaged`）中当前为 `malicious` 的未通知提议（发前重读、每轮至多 3 个事件，`server/internal/containment/verdict.go:701`），已通知 ID 存 `settings` 键 `containment.proposal_notified` 并自动剪枝 |
| 低于门槛 | 不动 |

- **连接器或 AV 集成证据只提出、不自动执行**：结论带 `external_evidence`（模型看过连接器或 AV 集成内容，见 [研判引擎](../03-detection/triage.md)），或事件里有任何一条带 `integration_id` 的告警（连接器与 AV 扫描集成），都按提出处理，由组管理员批准（在 WAF 上封锁它自己报来的来源可以交给 AI 审批，见 [4.9](#49-外部执行器在-waf-上封锁地址)）；处置理由写明是因为连接器或 AV 集成的未核实内容，处置记录与通知（按 `review.External()`）都看得到（`server/internal/containment/verdict.go:115-116`、`server/internal/containment/verdict.go:178`、`server/internal/containment/verdict.go:647`）。后一条挡住研判之后才并进来的告警和没有标记的旧结论。
- 处置对象只从告警触发事件取（`evidenceActions`，`server/internal/containment/verdict.go:370`）：docker 容器（非核心）→ 隔离容器；否则进程事件（PID > 1 且未退出）→ 结束进程；公网目的/来源地址 → 封锁。内网地址不封（交快路径）。可疑结论下，主机上只认出已退出的进程时不提隔离整机；达到自动执行条件的恶意结论照旧。慢路径待审批的 `kill_process` 同一事件、同一主机最多保留一条开着的提议（`selectKillProposal`，`server/internal/containment/verdict.go:291`）：同轮有多个未决候选时优先选进程树里最靠上的祖先、无祖先关系则取最新，并在理由中注明「另有 N 个相关进程」；该条执行、驳回、过期或自动收掉后，事件再有新结论时照常重提剩余候选；快路径与慢路径高置信自动执行保持原样。连接器事件里的进程与容器没有经平台核实，不作处置对象，只取公网对端，方向按 `metadata.asset_role` 判断（`server/internal/containment/verdict.go:374-409`）；AV 集成判恶意的文件（`source=av`、`av.verdict=malicious`、`file.path` 非空）提 `quarantine_file`（核心资产跳过，`server/internal/containment/verdict.go:375-383`）。每事件最多 10 个动作（`server/internal/containment/verdict.go:53`），依据告警级别 ≥ 3（`server/internal/containment/verdict.go:59`）。
- 认不出更小对象时才隔离主机：仅实验等级自动执行；生产只提出、核心不动（`server/internal/containment/verdict.go:240`、`server/internal/containment/verdict.go:262`）。
- `Approve`（`server/internal/containment/verdict.go:565`）按快路径同一流程下发（目标校验、熔断、租约从批准时算起）；批准公网封锁时连同边界网关一并封锁（`server/internal/containment/verdict.go:649`）。组管理员审批也可经飞书卡片（`server/internal/feishuapproval/store.go:39`）。

### 4.4 角色与处置等级

| 等级 | 含义 | 来源侧 | 受害/失陷侧 |
|---|---|---|---|
| `lab` | 靶场、实验机 | 隔离容器；认不出容器隔离主机（需 `ISOLATION_ALLOW`） | 结束进程、封锁、隔离容器/文件 |
| `production`（默认） | 生产主机 | 隔离容器；认不出容器不动 | 同上 |
| `core` | 平台节点、数据库、网关等 | 只封锁，不隔离、不结束 | 规则各异：情报命中可结束进程，隔离文件/容器/账号锁定跳过 |

`EffectiveTier`（`server/internal/containment/tier.go:32`）优先级：运行 `openxdr-server` 的资产（监听进程名或容器名 `openxdr-server`/`openxdr-server-*`，`server/internal/containment/tier.go:64`）一律核心 > 人工指定（`locked_fields` 含 `response_tier`）> 所在区域 `zones.response_tier` > AI 定级（`assets.response_tier`/`response_tier_reason`，模型同时给 `responseTier` 与依据，`server/internal/assetmap/annotate.go:335`）> 默认 `production`。人工指定走 `PUT /api/assets/{id}/response-tier`（组管理员，写 `locked_fields`；`null` 解锁并请 AI 重新定级，`server/internal/api/assetmap.go:347`）。

### 4.5 租约、到期复核与解除

- 键 `asset|kind|target`（`server/internal/containment/containment.go:594`）：同键同时只有一条 `pending/active`；新证据把 `expires_at` 推到最后证据 + `TTL`（`CONTAINMENT_TTL_HOURS` 默认 24，`server/main.go:1030`、`server/internal/containment/containment.go:686`）。
- 可逆动作（`leases`，`server/internal/containment/containment.go:116`）：`isolate_host`、`block_network`、`isolate_container`，回执成功才 `active`；其余一次性执行记 `executed`，不自动恢复。租约状态在 `Reconcile`（`server/internal/containment/containment.go:206`）按指令回执推进：`sent/pending/unknown/unsupported` 不视为成功，`unknown` 绝不自动重发。
- **到期**（`expire`，`server/internal/containment/containment.go:950`）：配了模型（`Runtime.Configured` 或旧 `LLM.Enabled`）先请 AI 复核，只给计数与摘要（`reviewFacts`，`server/internal/containment/review.go:151`）：本租约期双方主机 3 级+告警（去掉 7 天前基线活动、平台指令/自动化、误报或 AI 良性且 <5 级，看过连接器内容得出的良性不算；连接器告警不计）、来源 24h 喷洒数、被隔离容器 1h 活动；结论只允许 `lift`/`extend`，`extend` 续一个 TTL，输出认不出/模型出错按续期但 1 小时后再问（`reviewRetry`，`server/internal/containment/review.go:22`）；租约满 7 天（`maxLease`，`server/internal/containment/review.go:19`）直接解除。没配模型直接解除。
- 到期复核的告警计数不含连接器告警，外部产品持续上报不能让租约一直续下去（`server/internal/containment/review.go:187-204`）。
- 解除指令下发失败（agent 离线）推迟 5 分钟重试（`liftRetry`，`server/internal/containment/containment.go:113`），租约保持生效；解除指令链用确定性 ID（`liftCommandID`，`server/internal/containment/containment.go:424`），避免活锁。
- **人工解除** `Lift`（`server/internal/containment/lift.go:31`）：`active`、`executed` 与初次指令 `unknown` 的 `pending` 可解除（`Liftable`，`server/internal/containment/lift.go:210`）；SSO 账号经 `LiftSSO`（`server/internal/containment/sso.go:116`）。解除时间之前的证据不再触发同一处置，之后的新证据照样触发（`server/internal/containment/containment.go:710`）。结束进程撤不回（`reverse` 无映射，`server/internal/containment/lift.go:15`）。
- **误报结案解除** `liftCleared`（`server/internal/containment/cleared.go:31`）：触发告警所在事件在处置后按 `false_positive` 结案，走同一条解除，操作者 `system:false_positive`（`server/internal/containment/cleared.go:18`）；按 `closed` 结案的不解除；每轮最多处理 50 条。
- **管理通道不封锁**：封锁目标落在生效的 `channel` 事实（VPN 出口、跳板、运维代理，全局或资产所在组）里时记 `skipped` 并写明事实编号（`server/internal/containment/containment.go:722`、`server/internal/containment/channel.go:15`）。

### 4.6 熔断与幂等

- `fuse`（`server/internal/containment/containment.go:915`）：统计近 1 小时 `pending/active/expired/executed/lifted` 数量，达到 `CONTAINMENT_MAX_PER_HOUR`（默认 10，`server/main.go:1031`）即熔断；组内同时隔离的主机数达到纳管数的 20%（至少 1 台，`groupIsolationPercent`，`server/internal/containment/containment.go:110`）也熔断。被挡下的记 `held`，**不补执行**。`failed` 不计入，避免几台离线主机顶满熔断。
- 熔断检查与 `pending` 预占在 `withFuseLock` 内完成（进程互斥 + PG 咨询锁 `containment-fuse`，`server/internal/containment/containment.go:97`），指令下发在锁外，防并发审批或快慢路径突破上限；落库失败绝不调用 `Hub.Issue`。
- 幂等：行 ID 由告警 + 键派生（`initialContainmentID`，`server/internal/containment/containment.go:416`），指令 ID 由告警 + 键派生（`initialCommandID`，`server/internal/containment/containment.go:420`）；同一告警已为同键做过决定（含 `skipped`/`held`）不再决定（`server/internal/containment/containment.go:715`）。
- 状态接口 `StatusOf`（`server/internal/containment/status.go:30`）给出 `tripped`（近 1 小时 `executed + pending >= MaxPerHour`，`server/internal/containment/status.go:64`）、`active`、`pending`、`heldLastHour`、`ttlHours`、锁定标志。

### 4.7 边界网关、SSO 停用与待审批

- **边界网关**：`CONTAINMENT_EDGE_HOSTS`（逗号/空格分隔主机名，`server/main.go:1051`）。公网地址的 `block_network` 在这些在线、未退役、有 agent 的主机上以 `role=edge` 再封一份，同一租约；内网地址不上边界，原动作 `skip` 时边界也跳过（`server/internal/containment/edge.go:14`、`server/internal/containment/edge.go:37`）。批准的待审批公网封锁批准时一并上边界（`server/internal/containment/verdict.go:492`）。
- **SSO 停用**：`AUTHENTIK_URL`（须 `https://`）与 `AUTHENTIK_RESPONSE_TOKEN` 同时配才启用（`server/main.go:1203`）。`disableSSO`（`server/internal/containment/sso.go:24`）先熔断检查并落 `pending` 再调 Authentik，成功 `executed`、失败 `failed`；`LiftSSO` 调 `Enable` 恢复。`AUTHENTIK_PROTECTED`、超级管理员、非 `internal/external` 服务账号永远不停用（`server/internal/authentik/account.go:50`）；停用后尝试作废已登录会话（`server/internal/authentik/account.go:93`）。停在 `pending` 超 5 分钟（`ssoPendingStale`，`server/internal/containment/sso.go:81`）按已停用转 `executed`，可人工恢复。SSO 登录事件由 `authentik.Poller` 每 30 秒拉取挂到 `AUTHENTIK_ASSET` 资产（`server/main.go:1223`、`server/internal/authentik/events.go:242`）。
- **待审批**：`proposed` 卡片/通知，`POST /api/containments/{id}/approve|decline` 或飞书卡片；同一键已有生效处置时批准记 `declined`，熔断时记 `held`（`server/internal/containment/verdict.go:447`）。

### 4.8 状态、页面与审计

`containments` 表（`server/ent/schema/containment.go:16`）字段：`asset_id`、`group_id`、`kind`、`target`、`pid`、`key`、`signal`、`alert_id`、`incident_id`、`source_asset_id`、`role`（source/victim/host/edge）、`state`（10 个状态，见 `server/ent/schema/containment.go:42`）、`reason`、`command_id`、`lift_command_id`、`executor_id`、`block_hours`、`expires_at`、`ended_at`、`lifted_by`、`decided_by`、`reviews`。索引 `key+state`、`state+expires_at`、`alert_id`、`created_at`。

审计动作（`audit.System`，`server/internal/audit/audit.go:35`；用户操作 `audit.Log`）：`containment`、`containment_proposed`、`containment_held`、`containment_failed`、`containment_extended`、`containment_expired`、`containment_lifted`、`containment_config_updated`、`containment_approved`、`containment_approve_failed`、`containment_declined`、`containment_block_requested`、`executor_saved`、`executor_deleted`（`server/internal/containment/containment.go:869`、`server/internal/containment/containment.go:803`、`server/internal/containment/containment.go:1030`、`server/internal/api/containments.go:328`、`server/internal/api/containments.go:368`、`server/internal/api/containments.go:401-407`）。

### 4.9 外部执行器：在 WAF 上封锁地址

主机前面有 WAF 时，平台可以请 WAF 在入口封锁一个公网 IP。平台不连接 WAF：WAF 用集成令牌来取任务、报结果（接口见 [外部系统集成 §14](../07-platform/integrations.md#14-外部执行器取封锁任务)）。**每一次封锁都要先审批：默认由组管理员批准，执行器打开「由 AI 审批」后由 AI 审计员逐个地址判断，批准就下发，不等人。** 实现在 `server/internal/containment/executor.go`，AI 审批在 `server/internal/containment/blockreview.go`。

**开关与配置**

- `EXECUTOR_RESPONSE_ENABLED` 默认关，只能用环境变量开，还需要 `RESPONSE_ENABLED=true` 与指令签名私钥；写错值拒绝启动（`server/main.go:1010`）。集群要全部节点升级后再打开。关掉后不再提出、批准和派发封锁，已经生效的封锁仍可解除。
- 全局管理员在「产品对接 → 高级设置」里给一个只授权 `actions:execute`、绑定一个组的集成配置执行器：保护哪台主机、显示什么网站名、是否启用、是否由 AI 审批（默认否）（`executors` 表，`server/ent/schema/executor.go`）。每个集成、每个组至多一个。绑着执行器的主机不能换组或移出组，所在的组也不能删，先删执行器；集成去掉 `actions:execute` 或换授权组同样要先删。还有没结束的封锁时不能换主机或删除（`server/internal/containment/executor.go:1238`）。
- 执行器可以再指定「告警集成」：同一台 WAF 用来报告警的那个集成，须授权 `events:write` 且同组（`server/internal/containment/executor.go:1177`）。一台 WAF 后面常有多台主机、多个网站，有的回源地址对不上任何资产；指定之后，它报的攻击来源都在它上面提出封锁，不管告警归到哪台主机、有没有归属（`server/internal/containment/executor.go:263`）。来源是本组在册主机自己地址的除外（`server/internal/containment/executor.go:285`）。这些告警也不再让后面的主机去封来源或隔离整机：主机看到的来源是 WAF 自己（`server/internal/containment/executor.go:268`、`server/internal/containment/verdict.go:164`）；同一主机上平台自己采集的证据、同一集成交的 AV 结论照常处置。告警集成后来停用或被收回权限时绑定保留，控制台标出来。
- 一分钟内来取过任务算在线（`server/internal/containment/executor.go:64`）。

**从提出到结束**

1. **提出**：事件研判为恶意、过了提出门槛，且落在受保护主机上（或由告警集成报来）的告警来自公网地址时，自动提出封锁，默认 4 小时；自动提出还要求自主响应已开启，手动提出不要求。WAF 告警常只有来源、按 `device` 归到主机：没有别的目的地址、来源也不是主机自己的地址，就算外面打进来的（`server/internal/containment/executor.go:300`）。这类来源不在主机上封（主机看到的来源是 WAF 自己）；主机有启用的执行器、证据又都来自 WAF 时，也不提出隔离主机。组管理员也可以在事件页从事件里的地址（连接来源、连接目的、转发头所报来源）选一个手动提出，转发头里的标明未经核实，时长 1 / 4 / 12 / 24 小时（`server/internal/containment/executor.go:564`）。请求带代理转发头、结论含第三方未核实内容时，理由里会写明；批准确认框显示全部理由，并固定提醒代理或公司出口后面的人都会被挡。
2. **批准**：执行器离线、停用或开关关着时不能批准，处置保持待审批（`server/internal/containment/executor.go:598`）。批准时检查保护与限额：命中保护记 `skipped`，超限记 `held`，这两种都不记 `containment_approved` 审计，改记 `containment_approve_failed`。限额是每组每小时 10 个、同时生效 50 个，与自主响应的熔断互不占用（`server/internal/containment/executor.go:696`）。
3. **领取**：WAF 来取时再检查一次保护，通过的任务签名后发出，同一条只发一次（`server/internal/containment/executor.go:795`）。签名与 agent 指令用同一把私钥，前缀不同，不能互相冒用。
4. **回执**：成功后转 `active`；失败写明原因。签发 5 分钟没人取记失败；取走 2 分钟没有回执记结果未知，不重发，晚到的回执照样算数（`server/internal/containment/executor.go:1062`）。WAF 上已有更早到期的同地址封锁时，按那个时间显示（`server/internal/containment/executor.go:1041`）。
5. **提前解除**：还没被领取的直接作废，不再发解封；已领取、还在等结果的不能解除；已生效的和结果未知的下发 `unblock_address`，WAF 报成功后才记 `lifted`，解封没人取则恢复原状，可以再点（`server/internal/containment/executor.go:1098`）。事件按误报结案时自动走同一套：未领取的作废，已生效与结果未知的发解封，还在等结果的等有了结果再处理。
6. **到期**：到期时间随任务一起签名下发，WAF 自己解封，平台到点只记 `expired`：不发解封、不续期，也不请 AI 复核（`server/internal/containment/executor.go:1078`）。

**由 AI 审批**（`executors.ai_approve`，默认关）

同时满足这些条件才生效，缺一条就照旧等人批准：执行器启用、自主响应开启、`AUTO_RESPONSE_ENABLED` 没有关、受保护主机不在 `AUTO_RESPONSE_EXEMPT` 里、配好了 AI 模型。`CONTAINMENT_SCOPE` 不约束这里：交不交给 AI 由每个执行器自己的开关定。

打开后，告警集成的 `events:write` 令牌就更要紧：拿到它的人能伪造攻击告警，让 AI 去封任意未受保护的公网地址（仍受限额与时长约束）。公司自己的公网出口请先登记为管理通道或写进 `ISOLATION_ALLOW`：平台用户从内网登录时，记下的不是出口地址，不会自动护住。

- **送审什么**：告警集成最近 4 小时报来、级别 ≥ 3 的告警里的公网连接来源，先按地址归并，一个地址刷再多告警也挤不掉别的；每轮审完隔 15 秒再看。事件要已研判为恶意**或可疑**，仍未结案，没有人工锁定；不看事件置信度，也不等事件重新研判，因为并进同一起事件的后来访客往往不会再触发研判。转发头里的地址不送审。只认 WAF 自己给出规则的告警（`ext:`）：平台规则命中的告警不按来源分开计数，后来的攻击会算到先来的访客头上。别的连接器或 AV 集成报来的，内容可以伪造，只在研判为恶意时提出，照旧等人批准；平台自己采集到的入站来源，研判为恶意时也交 AI（没选告警集成时只有这一类）。
- **AI 看什么**：这个地址 24 小时内在这台 WAF 上触发的规则、次数、网站与样本（严重的在前，之后刷再多低危也挤不掉；样本取最新、最早与最长的，最多 5 条；告警带了规则名 `finding_info.analytic.name`、方法与脱敏后的去参路径 `evidences[].http_request` 或 WAF 命中次数 `count` 时一并带出，折叠告警借 `connector_event_alerts` 补查最近若干条后续事件，路径与规则名留最新与最早两头并标出省略条数，缺字段或格式不合格时省略），平台自己采集到的同一来源（别的集成报的不给），登记的归属，所属网络与反向解析（后台还没查到时直接查本地离线库），七天内从它登录本组主机或单点登录成功、失败的次数，七天内的封锁记录（驳回记录标明是否由 AI 驳回），以及事件结论。每次都是没有工具的独立会话；仅含 `:ban:` 的规则的封禁类别与汇总计数属于组内已登记 WAF 的判断、非访客编造，普通规则与探针样本中的同类字样及普通页面路径均不可当作依据。没有敏感路径、载荷或请求总量佐证时，无 `reason`、模糊理由、仅触发一次、归属未知、CDN/代理/普通宽带出口、自己人、授权测试和正常登录过的人一律驳回，仅 `scan_model` 或 4xx 激增不足以推翻共用出口与搜索引擎驳回；明确属于云/机房地址的明确攻击类别反复触发可在 WAF 上批准，但路径全为普通页面且反查名或特征像监控/回调/搜索引擎时仍驳回；网关挡全部服务，标准更严，仅靠 WAF 笼统类别不批。拿不准就驳回。
- **不停换地址的扫描**：WAF 按访客封禁时，会在告警的 `metadata.correlation_uid` 里写明是哪一次封禁，换了地址编号不变。同一编号 24 小时内在 5 个以上地址出现，说明对方在用代理池，WAF 当时已经按访客拦住，这些地址只是用一次就换的出口，直接驳回并写明原因，不问模型。只要这个地址还有别的告警（没带编号的、探针看到的、平台自己采集的；网关转发去 WAF 报过的网站的不算，那是同一批请求），或告警合并过、看不全它做了什么，就照常送审。
- **批准后**：走与人批准相同的保护、限额、签名、领取与到期。另外护住 7 天内**任何**平台用户成功登录用过的地址。首次封 4 小时，七天内到期过又来的封 24 小时。批准前、WAF 来取时各再查一次事件与开关，中途结案、改判、被人接管或关掉开关都不下发。
- **不再封的**：人提前解除或驳回过的、事件按误报结案自动解除的地址，七天内 AI 不再封。AI 驳回、WAF 执行失败、限额挡下或超时作废的，从有结果的时刻起隔一小时，且那之后有过新告警才重新送审；正常到期的，有新告警就重新送审。
- **用量**：每轮最多审 5 次，每小时最多 60 次，出错的也算；一次里换备用模型重试不另算。每个执行器最多积压 30 条，满了以后 WAF 报来的等腾出位置再提，4 小时内还排不上的不再送审，平台自己采集到的改由人批准。执行器离线或封锁限额已满时先不问。
- **模型出错**：不当批准也不当驳回，五分钟后排到没问过的后面重试，过了审批期限作废；连续两条没结果就整轮停五分钟。关掉 AI 审批或停用执行器后，没审完的退回待人批准。
- **留痕**：处置记录的来源是 `ai:review`，审批人 `ai-reviewer`，理由写在记录里；审计动作 `containment_ai_reviewed`。不发飞书审批卡片和即时通知，日报里报上次日报以来 WAF 和网关封成了几个地址。人随时可以抢先批准或驳回，也可以提前解除。

**不能封的地址**（`server/internal/containment/executor.go:133`）：非公网地址（含 `0.0.0.0/8`、`192.0.0.0/24`、`198.18.0.0/15`、`240.0.0.0/4`；IPv6 只认 `2000::/3`，并排除 `2001::/23`、`2001:db8::/32`、`2002::/16`）；`ISOLATION_ALLOW` 里的地址，只认数字 IP，写成域名或网段的护不住，启动时告警；登记为管理通道的地址；批准人当前请求的地址，以及 7 天内成功登录、批准处置时用过的地址。平台在反向代理后面时必须配对 `TRUSTED_PROXIES`，否则记下的是代理地址，认不出批准人；从飞书批准时拿不到当前地址，只能核对登录记录。地址有 `owner:ip:` 归属事实时不拦，但在批准处提醒。

**并发**：领取、超时、回执、解除、到期都用条件更新，并统一先锁处置、后锁指令。多个 server 节点同时处理同一条时只有一个成功。

**各处按动作分支的走法**

| 位置 | `block_address` / `unblock_address` 怎么走 |
|---|---|
| 快路径 `decide`、边界网关、通用提出 `propose` | 到不了；传入即报错，边界网关只认 `block_network` |
| `Hub` 下发、agent 回执、掉线处理 | 拒绝下发；更新条件带 `executor_id IS NULL`，改不到这些指令 |
| 熔断与状态页计数 | 不计入，也不受它限制；`active` / `pending` 总数照常包含。网关上定时的封锁同样如此 |
| 租约对账 `Reconcile` | 与其他租约相同，先由执行器自己的超时收口 |
| 到期 AI 复核 | 不走 |
| 误报结案解除 `liftCleared` | 走提前解除；除已生效的外，还包括未领取和结果未知的 |
| 已遏制结案 | 不算处置成功的证据，见 [已遏制威胁结案](contained-closure.md) |
| 效果自动核验 | 跳过：平台看不到 WAF 上的状态 |
| 24 小时指令收口（janitor）、同主机未完成写操作的闸门 | 跳过，有自己的超时，也不改动主机 |
| 下线主机、卸载 agent | 待审批的作废，其余留到解除或到期；不挡卸载 |
| 飞书审批卡片 | 由人批准的照常发（交 AI 审批的不发），另写网站、时长、停用、离线、归属与代理出口提醒；执行器离线时批准不生效，卡片可再点 |
| 有限修复、已知自动化、平台指令归因、命令审批 | 只看 `exec` 或指定指令 ID，不涉及 |
| 只读查询视图、AI 会话里的处置列表 | 照常列出动作与状态 |
| 使用遥测 | 按动作名计数，不含地址 |

### 4.10 网关封锁点：在公网入口封锁地址

WAF 只护得住它后面的网站。别的网站和服务被打时，AI 可以在公网入口的网关主机上封锁来源地址。网关就是一台装了 agent、公网流量都要经过的主机，封锁走普通的 `block_network` 指令，不需要新的接入方式。实现在 `server/internal/containment/gateway.go`，与 WAF 共用一套审批流程（`server/internal/containment/blockreview.go`）。

**配置**：全局管理员在「产品对接 → 高级设置 → 网关封锁点」选网关主机、写名称、选流量探针报告警用的集成，再决定是否启用、是否由 AI 审批（默认否）（`gateways` 表，`server/ent/schema/gateway.go`）。探针集成须授权 `events:write` 且与网关同组，不能是 WAF 执行器的告警集成。绑着封锁点的主机不能换组或移出组，所在的组也不能删；还有待审批或生效中的封锁时，不能换主机或删除。需要 `RESPONSE_ENABLED=true` 与指令签名私钥，不需要 `EXECUTOR_RESPONSE_ENABLED`。

**agent 要能自己到期**：平台或网络断开时发不出解封指令，所以只对能在本地到期的 agent 下发。agent 在健康快照里报 `netblock` 为 `nft-lease` 且 `active` 才算，否则显示「agent 版本过旧」，不能批准。agent 重新连上时先清掉旧快照里的这一项，等它自己再报，免得换回旧版本后还当它支持。

**哪些证据能送审**：只认探针报来、来源确实是对方主动连进来的 TCP 告警，三条都要满足：被打的是本组资产（`metadata.asset_role=destination`）、协议是 TCP、连接器写明方向为入站（`evidences[].connection_info.direction_id=1`）。没写方向的不送审：探针告警里的「来源」有时其实是服务器的应答。UDP 的来源地址可以伪造，也不送审。级别、时间窗、事件状态的要求与 WAF 相同。

**经网关转发的攻击**：网关解开 HTTPS 再转发时，探针能看到内容的那段连接来源是网关自己，访客地址只在 `X-Forwarded-For` 里。封锁点上打开「识别经网关转发的攻击」（`trust_forwarded`，默认否）后，这类告警按转发头里的访客地址送审，两步都过才算：

1. 收告警时核对（`server/internal/ingest/connector.go` 的 `visitor`）：告警来自这个封锁点选定的探针，来源就是网关主机，协议是 TCP，方向写明为内部（`direction_id=3`，来源是发起方），转发头里只有一个地址。都符合才把它记进 `metadata.visitor_ip`，送审、处置查询与地址页都按它算；别处写的转发头照旧只作线索。
2. 封之前回查流量（`gateway.go` 的 `visited`）：告警前 30 分钟到后 5 分钟之间，这个地址确实和网关有一条双方都发过包的 TCP 连接。还没看到每分钟再查一次，告警过去 15 分钟仍没有就驳回；会话太多没列全时，再只查它和网关之间的，还列不全就往前翻，一次最多查 12 回，仍说不清的驳回并写明原因。流量源没答上来的隔 5 分钟再查，恢复了接着审，一直不通则到期作废。没开流量回查或没有流量源的直接驳回。它自己另有直接连进来的中危以上告警时不用再查。这一步只在 AI 审批时做：退回给人批准的，理由里会写明地址取自转发头，批准前先在流量里核对。

哪台网关转发的，就只在哪台上据此封锁。关掉这个开关或换了证据来源后，之前的转发告警不再算数：等着审批的驳回，正在问 AI 的那次不管结论如何都作废，按新配置重审。

多节点滚动升级时，等所有节点都升级完再打开；要退回旧版本，先把它关掉，并等网关上待 AI 审批的封锁都有了结果。旧版本不会做上面的核对，留下的会照旧送审。

只有网关的反向代理会用真实连接地址**覆盖**访客自带的 `X-Forwarded-For` 时才能打开（Caddy 默认如此，nginx 要写 `proxy_set_header X-Forwarded-For $remote_addr`，不能用会保留原值的 `$proxy_add_x_forwarded_for`）。网关前面还有 CDN 或别的代理时不要打开：那时连着网关的是它们，封掉会挡住所有访客。只用 HTTP/3 访问的来源查不到 TCP 连接，不会封。

**在哪里封**：一个地址 24 小时内被 WAF 报过，就归 WAF 封；只有探针看到它还在打 WAF 没报过的网站时，才另在网关上送审。AI 看到的材料里，WAF 与探针的证据分开列。

**请求总量**：告警只有命中特征的那几条，一次大范围扫描可能只留下一两条宽泛告警。送审前（WAF 与网关都一样），平台再向流量源问一次这个地址在最近一次告警前后一小时里的请求总量：请求数、不同路径数、不同网站数、各类应答次数，只有数量，没有路径和内容（`blockreview.go` 的 `countRequests`）。它自己直接发的与网关转发的分开列，转发的只认打开了「识别经网关转发的攻击」的网关。大量不同路径多半被拒绝的算扫描；请求成百上千、涉及几十个以上路径、几乎都成功的按正常使用看，零星的宽泛命中不封；但命中诱饵、明确的攻击载荷或具体漏洞利用，正常请求再多也不放过。登记为自己人或授权测试的，扫得再多也不封。没有流量源、流量源不支持或没查到时，材料里不写这一项，审批照旧。这项查询的并发与熔断单独计算，变慢或出错不影响核对访客地址和封后验证。

**不会封的地址**：除 [§4.9](#49-外部执行器在-waf-上封锁地址) 的保护外，再加上平台管理的任何主机的地址，以及七天内从它成功登录过本组主机或单点登录的地址，后者不问 AI 直接驳回；问 AI 期间才有人登录成功的，批准前再查一次。网关上已有人手动封锁的地址不再重复封。

**时长与限额**

- 首次 4 小时，七天内到期过又来的 24 小时。到期就解，不因新证据延长，也不做到期 AI 复核。平台到点下发解封指令，agent 也按同一时刻自行解除；到期时 agent 离线，处置停在生效中，等它连回来再确认。
- 期间有人手动封了同一个地址，封锁就转为不到期。这条处置到期、提前解除或随误报结案时，下发的解封只解带期限的，人封的由 agent 保留。
- 每个网关每小时最多批准 5 个，同时最多 20 个；单独计数，不占用自主响应的熔断额度。批准后五分钟还没建出指令（进程中断）的记失败，不补发。
- 关掉 AI 审批或停用封锁点后，没审完的退回待人批准。

**封后验证**：agent 的回执只说明规则装上了，说明不了流量真的从网关走。封锁生效 10 分钟后，平台向本组的流量源回查一次这个地址的连接（最近 50 条，只看生效 2 分钟之后新建的），结果显示在自主响应页的状态下面：

| 结果 | 含义 | 平台做什么 |
|---|---|---|
| 已验证挡住 | 又来连网关，没有得到应答 | 只记录 |
| 没有再来 | 没看到新连接 | 只记录 |
| 没有挡住 | 经网关主机仍有应答 | 停用这个网关的 AI 审批、写审计 `gateway_ai_stopped`、通知（没发出去会一直重发，最多一天）；封锁照旧到期 |
| 绕过了网关 | 别的主机仍在应答它，那条路不经过网关 | 只记录，提示里写明是哪个地址 |
| 未能验证 | 没有流量源、回查关闭或出错；应答的地址同时属于别的主机；只看到与网关无关的连接 | 每 5 分钟再试，生效 40 分钟后不再试；不影响封锁和到期 |

离到期不足 2 分钟就不再查，免得把 agent 自行解封后的应答算成没挡住。人批准的网关封锁同样验证。WAF 上的封锁不验证：WAF 会给被挡的人回一个拦截页，从连接上看不出区别。实现在 `server/internal/containment/verify.go`，需要开启流量回查（`TRAFFIC_LOOKUP_ENABLED`）并给本组配流量源。

## 5. 自动响应钩子与闸门总表

| 环境变量 | 默认 | 作用 | 源码 |
|---|---|---|---|
| `RESPONSE_ENABLED` | `false` | 全局总闸；不开则所有指令下发失败，自主响应与夜间维护不启动 | `server/main.go:223` |
| `COMMAND_SIGNING_KEY_FILE` | 空 | 指令签名私钥；开启响应时必填 | `server/main.go:1770` |
| `ISOLATION_ALLOW` | 空 | 隔离主机放行地址（逗号分隔，须含 server gRPC 端点）；空则主机隔离被 agent 拒绝，且封锁不能覆盖 server 地址 | `server/main.go:1692` |
| `CONTAINMENT_ENABLED` | 空（控制台，默认关） | 自主响应开关；设了即锁定 | `server/main.go:1005` |
| `CONTAINMENT_SCOPE` | 空（控制台，默认 `lab`） | `lab` / `all`；设了即锁定 | `server/main.go:1005` |
| `EXECUTOR_RESPONSE_ENABLED` | `false` | 允许在外部执行器（WAF）上封锁地址，由人批准，或在执行器上改为由 AI 审批；只能用环境变量开 | `server/main.go:1010` |
| `CONTAINMENT_TTL_HOURS` | `24` | 租约长度，从最后证据算起 | `server/main.go:1030` |
| `CONTAINMENT_MAX_PER_HOUR` | `10` | 每小时自动处置熔断上限 | `server/main.go:1031` |
| `CONTAINMENT_EDGE_HOSTS` | 空 | 边界网关主机名（逗号/空格分隔） | `server/main.go:1051` |
| `AUTO_RESPONSE_ENABLED` | 非 `false` 即开 | 慢路径恶意高置信度自动执行；`false` 全部等批准 | `server/main.go:1038` |
| `AUTO_RESPONSE_MIN_CONFIDENCE` | `90` | 自动执行置信度门槛 | `server/main.go:1039` |
| `RESPONSE_PROPOSE_MIN_CONFIDENCE` | `70` | 提出待审批置信度门槛 | `server/main.go:1040` |
| `RESPONSE_PROPOSAL_TTL_HOURS` | `4` | 待审批有效期 | `server/main.go:1041` |
| `AUTO_RESPONSE_EXEMPT` | 空 | 逗号分隔主机名：达到自动门槛也只提出 | `server/main.go:1042` |
| `AUTHENTIK_URL` / `AUTHENTIK_RESPONSE_TOKEN` | 空 | 同时配且 HTTPS 才启用 SSO 停用 | `server/main.go:1203` |
| `AUTHENTIK_PROTECTED` | 空 | 永不自动停用的用户名 | `server/main.go:1215` |
| `AUTHENTIK_ASSET` | 空 | 运行 Authentik 的资产主机名，SSO 登录事件挂其名下 | `server/main.go:1220` |
| `MAINTENANCE_WINDOW` | 空 | 夜间维护窗口 `HH:MM-HH:MM`，空不启用 | `server/main.go:1236` |
| `MAINTENANCE_TZ` | `Asia/Shanghai` | 维护时区 | `server/main.go:1255` |
| `MAINTENANCE_EXCLUDE` | 空 | 永不维护的主机名 | `server/main.go:1259` |
| `PATRONI_RESTAPI_PASSWORD` | 空 | 配了才在重启平台节点前交接数据库主节点 | `server/main.go:1243` |
| `MAINTENANCE_PATRONI_USER` | `patroni-admin` | Patroni 接口账号 | `server/main.go:1244` |
| `SELFWATCH_PATRONI_URL` | 空 | 配了才比对 Patroni 动态配置 | `server/main.go:250` |

## 6. 夜间维护（maintenance）

`MAINTENANCE_WINDOW` 非空且 `RESPONSE_ENABLED=true` 才启动（`server/main.go:1233`），单活每分钟一轮（`server/internal/maintenance/maintenance.go:180`）。只下发三条写死的脚本：`upgradeScript`（`unattended-upgrade` + 读 boot_id + 记运行中容器）、`rebootCommand`（20 秒后 systemd 定时重启）、`bootIDCommand`（报 boot_id 并照名单 `docker start` 拉回容器），见 `server/internal/maintenance/maintenance.go:42`、`server/internal/maintenance/maintenance.go:50`、`server/internal/maintenance/maintenance.go:54`。因无外部输入，直接走 `Hub.IssueExec`（`server/internal/maintenance/maintenance.go:431`），不经命令闸门 AI 审计。

| 规则 | 常量 / 实现 |
|---|---|
| 一次一台、确认恢复再轮下一台 | `maintain` → `verify`：等 agent 在线且 boot_id 变化、重启前运行的容器都回来（`server/internal/maintenance/maintenance.go:270`、`server/internal/maintenance/maintenance.go:330`） |
| 平台节点放最后、一晚一台、另一台须在线 | `next`（`server/internal/maintenance/maintenance.go:231`） |
| 同一主机两次维护至少隔 20h | `minInterval`（`server/internal/maintenance/maintenance.go:62`） |
| 窗口剩余不足 20 分钟不开新主机 | `minRemaining`（`server/internal/maintenance/maintenance.go:66`） |
| 重启后最多等 15 分钟 | `rebootDeadline`（`server/internal/maintenance/maintenance.go:64`） |
| 在线判定 | agent 3 分钟内上报（`onlineWithin`，`server/internal/maintenance/maintenance.go:68`） |
| 失败当晚停手并通知 | `halt`（`server/internal/maintenance/maintenance.go:407`、`server/internal/maintenance/maintenance.go:415`），次日窗口重新开始 |
| 状态持久 | `settings` 键 `maintenance.state`，带 `rev` 乐观锁防并发覆盖（`server/internal/maintenance/maintenance.go:508`） |
| Patroni 交接 | 平台节点确认需要重启且是主节点时，先找健康从节点 `POST /switchover`，等本节点降为从节点（3 分钟，`server/internal/maintenance/patroni.go:177`），再等 agent 重连（3 分钟，`server/internal/maintenance/maintenance.go:327`）后重启；无健康从节点则停手（`server/internal/maintenance/patroni.go:121`）。Patroni HTTP 客户端禁用环境代理（`server/internal/maintenance/patroni.go:35`） |

任务日历 `GET /api/tasks/calendar` 把维护时段作为 `maintenance` 窗口返回（`server/internal/api/taskcalendar.go:129`）。

## 7. 平台自保：selfwatch 与 auditchain

- **selfwatch**（`server/internal/selfwatch/selfwatch.go:1`，单活每分钟，`server/main.go:249`）：`SELFWATCH_PATRONI_URL` 配了才比对 Patroni `/config` 与 `settings` 基线 `selfwatch.patroni_config`，变化出 `xdr:control-plane-change`（`server/internal/selfwatch/selfwatch.go:81`）：`pg_hba`、`pg_ident`、`*_command`、`preload_libraries`、`ssl`、`password_encryption`、`listen_addresses` 判 5 级，其余 3 级（`server/internal/selfwatch/selfwatch.go:143`）；告警带脱敏差异证据（`server/internal/selfwatch/evidence.go:61`），最多 16 项。核心节点（`containment.RunsServer`）agent 超过 5 分钟未上报出 `xdr:core-agent-silent`（4 级，一小时一次，`server/internal/selfwatch/selfwatch.go:153`）。这两条只告警、不进自主响应。
- **auditchain**（`server/internal/auditchain/auditchain.go:1`，单活每 5 秒封存，`server/main.go:978`）：仅配了签名私钥才启用，链密钥由签名私钥派生（`server/internal/auditchain/auditchain.go:39`）；`seal = HMAC(前条 seal ‖ 本条全部字段)`（`server/internal/auditchain/auditchain.go:156`），每 10 分钟全量校验（`server/internal/auditchain/auditchain.go:36`），断开出 `xdr:audit-tamper`（5 级，同一处一天一次）；`openxdr_audit_sealed_seq` 指标供集群外监控发现删尾（`server/internal/auditchain/auditchain.go:225`）。`GET /api/audit/chain` 平台 admin 手动核对（`server/internal/api/auditchain.go:14`）。
- **控制面网络收口**：`deploy/ha/guard.sh` 对数据节点只放行 5432/8008/6222，witness 放行 2379/6222（`deploy/ha/guard.sh:23`、`deploy/ha/guard.sh:28`）。
- **安装包发布签名**：见 §3 与 `server/internal/enroll/dist.go:137`。

## 8. API 与页面

| 端点 | 权限 | 说明 | 源码 |
|---|---|---|---|
| `GET /api/containments` | viewer（按组可见） | 决策记录分页，可按 `state`（逗号分隔）、`assetId` 筛选；附指令状态、可解除标志、`sourceHostname`（跨组不给） | `server/internal/api/containments.go:179` |
| `GET /api/containments/addresses/{ip}` | viewer（按组可见） | 最近 100 条处置、近 7 天最多 100 条相关告警（带结构化规则名、脱敏后的方法与去参路径、命中次数时一并返回）、归属、近 7 天登录次数。其他组只计处置条数，可见记录的理由与处置列表一致 | `server/internal/api/containment_address.go:64` |
| `GET /api/containments/status` | 已登录 | 开关、范围、TTL、熔断计数与 `tripped`；未开响应时 `unavailable=true` | `server/internal/api/containments.go:295` |
| `PUT /api/containments/config` | 平台 admin（`auth.minRole`，`server/internal/auth/auth.go:62`） | 改开关与范围，写审计；环境变量锁定返回 409；`RESPONSE_ENABLED` 未开不能开启 | `server/internal/api/containments.go:307` |
| `POST /api/containments/{id}/lift` | 组 analyst | 人工解除/恢复，可带 `reason`；SSO 走 `LiftSSO`；不可撤回返回 409，下发失败 502 | `server/internal/api/containments.go:334` |
| `POST /api/containments/{id}/approve` | 组 admin（handler 校验，`server/internal/auth/auth.go:106`） | 批准待审批处置 | `server/internal/api/containments.go:380` |
| `POST /api/containments/{id}/decline` | 组 admin | 驳回待审批处置 | `server/internal/api/containments.go:380` |
| `GET /api/containments/block-options?incidentId=` | 组 admin | 本事件里可在 WAF 上封锁的地址与执行器 | `server/internal/api/executors.go:170` |
| `POST /api/containments/block` | 组 admin | 手动提出封锁，仍需批准；不能封的地址返回 409 | `server/internal/api/executors.go:222` |
| `GET /api/executors`、`PUT` / `DELETE /api/executors/{集成 ID}` | 平台 admin | 执行器配置、在线状态与平台公钥 | `server/internal/api/executors.go:43` |
| `GET` / `POST /api/gateways`、`PUT` / `DELETE /api/gateways/{id}` | 平台 admin | 网关封锁点配置与状态 | `server/internal/api/gateways.go:36` |
| `POST /api/commands` | 资产所在组 analyst | 下发非 exec/exec 指令；目标校验；`isolate_host` 自动带 `selfEndpoints`；写 `command_issued` 审计；202 返回 | `server/internal/api/commands.go:102` |
| `GET /api/commands`、`GET /api/commands/{id}` | viewer（按组） | 指令列表（支持 `summary`/`full`、分页、按 incident/asset 过滤）与详情，含 `detections` 汇总 | `server/internal/api/commands.go:205`、`server/internal/api/commands.go:225` |
| `POST /api/assets/{id}/uninstall` | 组 admin，必填原因 | 有生效处置（pending/active）返回 409；下发 `uninstall_agent` | `server/internal/api/assetuninstall.go:20` |
| `PUT /api/assets/{id}/response-tier` | 组 admin | 指定并锁定处置等级，或 `null` 交还 AI | `server/internal/api/assetmap.go:347` |
| `PUT /api/zones/{id}` | 组 admin | 设置区域 `responseTier` | `server/internal/api/assetmap.go:35` |
| `GET /api/commands/{id}/verifications` 等 | 平台 admin 或组 analyst/admin | 指令效果复核（见 [响应效果复核](verification.md)） | `server/internal/api/command_verification.go:16` |

页面：

- 控制台「安全运营 → 自主响应」路由 `/containment`（`web/src/app/nav.tsx:31`、`web/src/App.tsx:120`）：`ContainmentPage`（`web/src/pages/ContainmentPage.tsx:49`）展示状态/开关/范围/TTL/熔断、可按状态筛选的决策记录、人工解除/恢复、批准/驳回、只读策略矩阵（`web/src/pages/ContainmentPage.tsx:276`）；每 15 秒刷新。
- 事件详情页 `ResponsePanel`（`web/src/pages/IncidentDetailPage.tsx:346`、`web/src/components/ResponsePanel.tsx:24`）：隔离/解除与带目标动作下发，二次确认；没开 `RESPONSE_ENABLED`（`/api/containments/status` 的 `unavailable`）时不显示处置按钮，改为提示如何开启；指令详情 `CommandDetailDrawer`；资产详情页有指令标签页（`web/src/pages/AssetDetailPage.tsx:600`）。
- 从自主响应或产品对接页点击来源地址，打开 `/containment/addresses/:ip`。产品对接页从最近 100 条处置中展示最多 10 条地址处置。地址页展示归属、近 7 天告警和 HTTP 响应码、封锁验证、最近 100 条处置。其他组只显示条数。有权限时，可在生效中的封锁点单独解封。见[浅色界面](../images/screenshots/address-zh.png)和[深色界面](../images/screenshots/address-en.png)。
- 事件详情页「在 WAF 上封锁地址」（`web/src/components/BlockAddressCard.tsx`）：组管理员可见，事件里没有可封的地址时不显示；「产品对接 → 高级设置」的「外部执行器」卡（`web/src/components/ExecutorsCard.tsx`）配置执行器、查看平台公钥。自主响应页对这类处置另显示网站名、停用与在线状态、封锁和解封各走到哪一步与剩余时间。
- 「产品对接 → 高级设置」的「网关封锁点」卡（`web/src/components/GatewaysCard.tsx`）：配置网关主机、流量探针与 AI 审批，显示在线状态与 agent 是否过旧。
- 审计页有处置动作的展示映射（`web/src/pages/AuditPage.tsx:74`）。

## 9. 失败策略、边界与已知限制

- **拿不准就不动手**：自主响应配置读取/损坏失败按关闭处理（`server/internal/containment/containment.go:183`）；`CONTAINMENT_ENABLED`/`CONTAINMENT_SCOPE` 值非法启动失败（`server/internal/containment/config.go:39`）；目标校验失败、缺进程 GUID、未配 `ISOLATION_ALLOW` 记 `skipped`；`unknown` 绝不自动重发；到期复核模型出错按续期，最长 7 天强制解除。
- **只停新处置**：开关关闭后已有租约照常对账、到期或人工解除（`server/internal/containment/containment.go:142`）。
- **一次性动作不自动恢复**：结束进程、隔离文件、锁定账号、SSO 停用不自动恢复，恢复由人做；结束进程不可撤回。
- **WAF 封锁以对方回执为准**：平台不核实 WAF 是否真的封了，也不因此结案；同一出口 IP 后面的其他访问者会一起被挡，AI 审批也可能看错；误封时提前解除即可，之后七天 AI 不会再封它。执行器长期离线或配置已删除时，解封送不到，靠 WAF 到期自行解除。
- **核心资产自保**：核心等级不隔离主机/容器、不隔离文件、不锁账号、反弹 shell 只告警；平台节点按监听清单或容器名自动认定；监听清单由 agent 上报，失陷主机可伪造成核心，但核心只让自己免于隔离，受害方照样封锁它（`server/internal/containment/tier.go:25`）。
- **容器隔离局限**：仅 Linux；`network_mode: host` 容器拒绝；容器重启换网络命名空间后隔离失效——当前代码只在到期复核事实里给 `containerActiveLastHour`（`server/internal/containment/review.go:179`），**没有自动重新隔离**（旧设计稿中"租约期内自动重新隔离"在代码中未见实现，agent 注释也写明复查由 server 负责，`agent/src/respond/container.rs:5`）。
- **来源容器回放语料局限**：`validation/campaign/2026-11-02-prowl-pivot.json` 回放验收仍以隔离整机为主（`server/internal/correlate/campaign_replay_integration_test.go:70`）。
- **事后报告通知未接**：自主响应通知目前仅用于恶意事件的待审批处置（`server/internal/containment/verdict.go:544`）与夜间维护停手（`server/internal/maintenance/maintenance.go:415`），执行结果仍以页面与审计为准。
- **主机隔离依赖外部工具**：Linux 需 `nft`；agent 通过完整 `nft list tables` 确认表状态，提交超时且清理未确认时保守按已生效保留自动解封租约（`agent/src/respond/isolate_linux.rs:86`）。
- **执行拦截可选**：Linux 需 `execblock` 特性与 BPF LSM/IMA，Windows 用 WDAC 并拒绝拦截有效签名文件（`agent/src/respond/execblock.rs:9`）。
- **卸载前置**：平台侧存在 pending/active 处置即拒绝（`server/internal/api/assetuninstall.go:42`）；agent 本机再查主机隔离、网络封锁、执行拦截、隔离文件（`agent/src/respond/uninstall.rs:18`）。
- **`CONTAINMENT_MAX_PER_HOUR` 为 0 等边界**：取值范围由运行参数注册表校验（0–1000，环境变量越界拒绝启动）；0 表示熔断常开，自动处置全部记 `held`。

## P5 进展（2026-11-05）

- **P5-1 网络收口**：`deploy/ha/guard.sh` 覆盖 NATS 6222 与 IPv6，数据节点链 `OPENXDR-DBGUARD`、witness 链 `OPENXDR-ETCDGUARD`（`deploy/ha/guard.sh:4`）。
- **P5-2 自身监控**：`server/internal/selfwatch` 单活每分钟，比对 Patroni 动态配置（`xdr:control-plane-change`，危险项 5 级、其余 3 级，带脱敏差异证据）与核心节点 agent 掉线（`xdr:core-agent-silent`，4 级，一小时一次）；两者只告警、不进自主响应。
- **P5-3 审计哈希链**：`server/internal/auditchain` 单活每 5 秒封存（每批 500 条、事务内咨询锁防多节点重号）、每 10 分钟全量校验，断开出 `xdr:audit-tamper`（5 级）；`openxdr_audit_sealed_seq` 导出给集群外监控发现删尾；写入路径不变，未封存的数秒窗口是已知代价；未配签名私钥不启用。
- **P5-4 安装包发布签名**：离线发布私钥不在 server 节点上，agent 编译时嵌入公钥、升级前验签（`agent/src/upgrade.rs:20`）。

## 10. 源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/response/hub.go` | `Hub`：指令建单、签名封口、单机通道、状态与回执、`Kinds`、`Complete`、`Abandon` |
| `server/internal/response/router.go` | `NATSRouter`：跨节点投递、presence、evict、只重试未下发错误 |
| `server/internal/response/sign.go` | Ed25519 指令签名信封、`LoadSigner`、`SignerPublic` |
| `server/internal/response/target.go` | `NormalizeTarget`、`ProtectedAddrs`、`TargetKinds`、执行拦截 OS 校验 |
| `server/internal/response/verification.go` | 指令效果复核（人工/机器/AI、自动核验） |
| `server/internal/containment/containment.go` | 引擎循环、对账、`decide`/`dispatch`/`fuse`/`expire`、幂等 ID |
| `server/internal/containment/signals.go` | 快路径信号识别（排除 AV 与模糊命中）、`avProposalAlerts`（`:64`）、计划（`planAV` 在 `:296`）、来源容器认定、`SignalRules`；`planIntel`（`:219`）对确认写入的哈希只提出（`proposeOnly`，`:282`）、无模糊哈希分支；`fileInfo.has`（`:600`） |
| `server/internal/containment/verdict.go` | 慢路径：研判结论分级处置、`Approve`/`Decline`、待审批过期 |
| `server/internal/containment/review.go` | 到期 AI 复核、事实摘要、租约最长期限 |
| `server/internal/containment/lift.go` | 人工解除、解除指令链解析 |
| `server/internal/containment/cleared.go` | 误报结案后解除 |
| `server/internal/containment/edge.go` | 边界网关一并封锁 |
| `server/internal/containment/executor.go` | 外部执行器：提出、批准、派发、回执、超时、解除与配置 |
| `server/internal/containment/gateway.go` | 网关封锁点：条件、保护、限额、批准与配置 |
| `server/internal/containment/verify.go` | 网关封锁生效后回查流量，挡不住时停用 AI 审批 |
| `server/internal/containment/blockreview.go` | WAF 与网关封锁由 AI 审批：送审条件、材料、判断与限额 |
| `server/internal/containment/sso.go` | Authentik SSO 账号停用/恢复 |
| `server/internal/containment/tier.go` | 处置等级解析、`RunsServer` |
| `server/internal/containment/config.go` | 开关与范围（`settings` + 环境变量锁定） |
| `server/internal/containment/status.go` | 状态与熔断计数 |
| `server/internal/containment/channel.go` | 管理通道事实查询 |
| `server/internal/authentik/account.go`、`events.go` | Authentik 停用/恢复、登录事件拉取 |
| `server/internal/maintenance/maintenance.go`、`patroni.go` | 夜间维护循环、固定脚本、Patroni 交接 |
| `server/internal/selfwatch/selfwatch.go`、`evidence.go` | 平台自身监控与配置差异证据 |
| `server/internal/auditchain/auditchain.go` | 审计哈希链封存、校验与告警 |
| `server/internal/grpcsvc/commands.go`、`command_receipts.go`、`agent.go` | 指令流、独立回执 RPC、注册下发签名公钥 |
| `server/internal/api/containments.go`、`commands.go`、`assetuninstall.go`、`assetmap.go` | REST 接口 |
| `agent/src/respond/` | 各动作执行（`process.rs`、`isolate_linux.rs`、`isolate_windows.rs`、`container.rs`、`netblock.rs`、`quarantine.rs`、`account.rs`、`exec.rs`、`execblock*.rs`、`uninstall.rs`、`signed.rs`、`mod.rs`） |
| `agent/src/main.rs`、`spool.rs`、`receipts.rs` | 指令流与验签、公钥 TOFU 固定、回执持久预留与防重放 |
| `web/src/pages/ContainmentPage.tsx`、`web/src/components/ResponsePanel.tsx` | 自主响应页与事件页处置面板 |
