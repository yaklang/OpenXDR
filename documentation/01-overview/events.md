# 事件模型参考

OpenXDR 采用 OCSF 风格的事件模型：采集端把系统活动组装成 JSON 事件体，server 在统一信封中归一化、归属资产并落入 `events` 表，规则引擎、情报、关联与研判都在这份 JSON 上求值。本文是写规则、改采集、查事件的基准参考，所有字段、默认值与行号均以当前代码为准。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[系统架构总览](architecture.md)、[数据模型与存储](data-model.md)、[服务端运行时](runtime.md)、[agent 采集](../02-collection/agent.md)、[流量探针 sensor](../02-collection/sensor.md)、[Sigma 规则引擎](../03-detection/sigma.md)、[检测与降噪主链路](../03-detection/pipeline.md)、[事件按天分区](../07-platform/partitioning.md)。

## 1. 总览：events 表公共列

`events` 是归一化事件的唯一落库表（按 `ts` 日分区，见 [事件按天分区](../07-platform/partitioning.md)）。列定义来自 `server/ent/schema/event.go:21-30`，分区维护侧列清单见 `server/internal/eventpart/schema.go:22`：

| 列 | 类型 | 含义 / 写入规则 |
|---|---|---|
| `id` | UUID（v7 默认，分区表主键 `(id, ts)`） | 事件唯一 ID；多数接入路径用 `StableID` 由来源稳定字段算确定性 UUID（`server/internal/ingest/envelope.go:83-96`） |
| `ts` | timestamptz | 事件时间，agent/sensor 来自上报纳秒时间，syslog 来自报文时间（缺省用接收时刻） |
| `class_uid` | int | OCSF 风格类别编号，见第 2 节 |
| `source` | text | 接入来源：`agent` / `sensor` / `syslog` / `suricata` / `ntopng` / `nprobe` / `authentik` / `connector`（通用连接器，具体是哪个集成写在 `metadata.observer`，`server/internal/connector/event.go:14`） |
| `asset_id` | UUID 可空 | 归属资产；agent 按 `agent_id` 查，sensor 按源/目的 IP，syslog 按源 IP/主机名，suricata、flowinput 与 connector 在消费事务内按组与地址复核 |
| `process_guid` | UUID 可空 | agent 生成的进程全局标识；server 仅在可解析为合法 UUID 时写入（`server/internal/grpcsvc/agent.go:329-334`） |
| `parent_process_guid` | UUID 可空 | 父进程 GUID，进程血缘唯一来源；空表示父进程未被观察到 |
| `username` | text 可空 | 事件主体用户名（进程、认证等）；空串在落库时转为 NULL（`server/internal/ingest/processor.go:534-539`） |
| `conn_tuple` | text 可空 | 统一五元组 `proto:src:sport>dst:dport`，网络类关联与规则的统一键 |
| `raw` | jsonb | 完整事件体（OCSF 风格 JSON），检测、情报、关联、研判共用 |

索引（`server/ent/schema/event.go:41-49`、`server/internal/eventpart/schema.go:29-34`）：`ts`、`(asset_id, ts)`、部分索引 `process_guid WHERE class_uid = 1007 AND process_guid IS NOT NULL`、`(process_guid, ts) WHERE process_guid IS NOT NULL`、`parent_process_guid`、`(conn_tuple, ts) WHERE conn_tuple IS NOT NULL`。

落库与生命周期：`server/internal/ingest/processor.go:258-264` 以 `INSERT ... ON CONFLICT DO NOTHING` 写入，主键即幂等；事件只增不改，告警去重状态与 incident 图随检测演进；保留期退役与冷归档由 `janitor`、`eventpart`、`eventarchive` 处理（见 [冷归档](../07-platform/archive.md)）。

## 2. class_uid 总表

| class_uid | 类别 | source | 产生位置 | 备注 |
|---|---|---|---|---|
| 1001 | 文件活动 | agent | Linux `fswatch.rs`（fanotify/inotify）、Windows `fswatch_win.rs`（RDCW）、`persistwatch.rs` 的计划任务与 WMI 事件 | 仅 agent 产出 |
| 1005 | 模块活动 | agent | Linux `kmodwatch.rs`（`/proc/modules` diff） | 仅 Linux |
| 1007 | 进程活动 | agent | Linux eBPF/netlink/轮询、Windows ETW/轮询、`periodic.rs` 周期汇总、`authwatch_win.rs` 4104 脚本块 | 启动/退出/周期汇总 |
| 2004 | 检测告警（Detection Finding） | suricata | `server/internal/ingest/suricata.go` | EVE alert 专用接入，见 [Suricata 接入](../02-collection/suricata.md) |
| 2004 | 检测告警（Detection Finding） | av | `server/internal/ingest/av.go` | AV 扫描结论（ClamAV/YARA）专用接入，见 [文件检测与 AV](../03-detection/av.md) |
| 2004 | 检测告警（Detection Finding） | connector | `server/internal/ingest/connector.go` | 第三方产品的检测结论，见 [通用连接器事件](#通用连接器事件200440014003) |
| 3002 | 认证 | agent | Linux `authwatch.rs`、Windows `authwatch_win.rs` | 登录与安全日志扩展事件 |
| 4001 | 网络活动 | agent / sensor / ntopng / nprobe / connector | `netwatch.rs`、`netwatch_win.rs`、`grpcsvc/sensor.go`、`ingest/flow.go`、`ingest/connector.go` | 会话元数据，不存 PCAP |
| 4003 | DNS 活动 | agent / sensor / connector | `dnswatch.rs`、`dnswatch_win.rs`、sensor 带 `dns_query` 的会话、`ingest/connector.go` | — |
| 5001 | 设备清单 | agent | `inventory.rs` | 监听端口、云元数据、本机账号、容器，见 [5001 设备清单](#5001-设备清单) |
| 5020 | 软件清单 | agent | `software.rs` | 发行版与 dpkg/RPM 包清单，见 [软件漏洞](../06-assets/vulns.md) |
| 201002 | 注册表值活动 | agent | Windows `persistwatch.rs` | 自启动键、服务、Defender、IFEO、CLSID 等 |
| 100001 | 应用日志（OCSF 私有段） | syslog | `server/internal/syslog/server.go` | 通用 syslog 接入 |

## 3. 各类事件 raw JSON schema

### 1007 进程活动

agent 侧统一在 `process_event` 组装（`agent/src/collector/mod.rs:889`），`activity_id` 1=Launch、2=Terminate（常量 `agent/src/collector/mod.rs:366-368`）。顶层 protobuf 另带 `process_guid`、`parent_process_guid`、`username`。

```json
{
  "activity_id": 1,
  "process": {
    "pid": 1234,
    "uid": "<进程 GUID>",
    "name": "bash",
    "file": { "path": "/bin/bash", "sha256": "<exe SHA-256 或 null>" },
    "cmd_line": "-c whoami",
    "exit_code": null,
    "parent_process": {
      "pid": 1000,
      "uid": "<父进程 GUID 或 null>",
      "name": "sshd",
      "file": { "path": "/usr/sbin/sshd" },
      "cmd_line": "sshd: alice@pts/0"
    }
  }
}
```

- 父进程详情（`name` / `file.path` / `cmd_line`）在启动事件里随事件补齐（`agent/src/collector/mod.rs:1030` 附近 `set_parent`），规则可直接写 `ParentImage` / `ParentCommandLine`；退出事件只带启动时登记的信息。
- **退出事件复用启动 GUID**（`agent/src/collector/mod.rs:915-936` 从注册表取回），血缘不断；退出事件还带 `process.created_time`（毫秒）与顶层 `duration_ms`（`agent/src/collector/mod.rs:1010-1017`），但仅在启动时间已知时写入。
- **容器归属**：进程在容器或 Proxmox VM 中时，顶层加 `container`（`agent/src/collector/mod.rs:997`，序列化见 `agent/src/collector/registry.rs:28-40`）：`{ "runtime": "docker|podman|containerd|cri-o|lxc|qemu|nspawn", "uid": "<容器 ID 前 12 位或 VMID>", "name": "<名字，读不到省略>", "healthcheck": true }`。健康检查进程及其后代带 `"healthcheck": true`（识别逻辑 `agent/src/collector/mod.rs:662-690`，容器配置读取 `agent/src/collector/container.rs:267-310`）。
- **平台指令**：由平台指令拉起的进程（及后代）顶层带 `"platform_command": { "uid": "<指令 ID>" }`（`agent/src/collector/mod.rs:1004-1006`），网络、DNS 事件同样携带；识别见 [检测主链路](../03-detection/pipeline.md)。
- **SSH 登录会话**：属于某次 SSH 登录的进程带 `"login_session": { "uid": "<审计会话号>", "user", "src_ip", "src_port"?, "auth_method", "key_type"?, "key_fp"? }`（`agent/src/collector/mod.rs:1007-1009`，对象构造 `agent/src/collector/sshsession.rs:56-75`）；认证成功事件（3002）也带同一对象但不含 `uid`。只在 sshd 认证日志核对通过（root 身份的 sshd）时标出。
- **短命成功退出抑制**：`suppressTrivialExit` 默认开（`agent/src/collector/config.rs:25-26,42`）。退出码为 0、存活不到 2 秒（`agent/src/collector/registry.rs:74`）的进程不再产生 Terminate 事件，只留启动事件；开关实现 `agent/src/collector/registry.rs:352-368`，调用处 `agent/src/collector/mod.rs:813`。退出码非零/未知、启动时间读不到、存活 ≥ 2 秒均照常上报（判不准就不抑制）。
- **字段质量随采集路径变化**：Linux eBPF/netlink 的 exe、cmdline、ppid、username 从内核与 `/proc` 现场补齐，短命进程可能留空；Linux/Windows 轮询漏 1 秒内短命进程，`username` 可能是 uid/SID 数字串；Windows ETW 现场补 cmdline 与 `DOMAIN\user`，Win7/2008R2 走 PEB 兜底。容器内可执行文件路径在宿主机上是另一文件，此时 `sha256` 可能为空。

**周期行为折叠（activity_id=99）**：`agent/src/collector/periodic.rs` 对「父进程路径 + 父命令行 + 子进程路径 + 子命令行」相同、窗口内出现 ≥ 20 次的进程折叠为一条汇总。常量：窗口 `WINDOW` 600s、阈值 `THRESHOLD` 20、遗忘 `IDLE` 3600s、键上限 `MAX_KEYS` 4096（`agent/src/collector/periodic.rs:21-29`）；汇总事件 `activity_id` 为 99（`agent/src/collector/periodic.rs:29,197`），`class_uid` 仍为 1007，`process_guid`/`parent_process_guid` 为空（`agent/src/collector/periodic.rs:186-224`）：

```json
{
  "activity_id": 99,
  "process": { "name": "ebtables-save", "file": { "path": "/usr/sbin/ebtables-save" }, "cmd_line": "...", "parent_process": { "name": "pve-firewall", "file": { "path": "/usr/bin/perl" }, "cmd_line": "..." } },
  "periodic": { "count": 23, "first_time": 1754000000000, "last_time": 1754006000000, "window_ms": 600000 },
  "container": { "runtime": "docker", "uid": "4f1c2a3b5d6e", "name": "termix" }
}
```

折叠不是丢弃：被折叠进程一旦拉起非周期子进程、发起网络连接或 DNS 查询，压着的启动事件（连同被折叠祖先）先补发（`agent/src/collector/registry.rs:370-390` 附近 `reveal`）。

**PowerShell 4104 脚本块（1007）**：`authwatch_win.rs` 订阅 `Microsoft-Windows-PowerShell/Operational` 4104，以 `activity_id=1` 进程事件发出（`agent/src/collector/authwatch_win.rs:624-660`）：`process.name="powershell.exe"`、`process.pid` 取 Execution ProcessID、`process.cmd_line` 为 `ScriptBlockText`；分片各发一条并带 `message_number` / `message_total`（不做跨片重组），有脚本路径时带 `script_path`。依赖组策略开启 Script Block Logging，订阅失败只记日志，不影响 4624/4625 主路。

### 1001 文件活动

`activity_id`：1=Create、3=Update、4=Delete。Linux inotify/fanotify 映射 `agent/src/collector/fswatch.rs:802-807,1134-1142`，Windows RDCW 映射 `agent/src/collector/fswatch_win.rs:295-304`（改名拆成旧名 Delete + 新名 Create）。

```json
{ "activity_id": 1, "file": { "path": "/etc/cron.d/evil", "sha256": "<64 位小写十六进制>", "tlsh": "<70 位大写/小写十六进制，可带 T1>" } }
```

- **文件哈希**：Create(1) / Update(3) 时 agent 给 `file` 附 `sha256` 与 `tlsh`（同一次读取，≤32 MiB；TLSH 对 <50 字节或低熵文件可能缺省）；Delete(4) 时文件可能已不在，不带哈希。Linux inotify / fanotify 与 Windows RDCW 都经 `send_file_event`（`agent/src/collector/hash.rs:88`）在单独线程里补哈希，排队过多时事件照发、不带哈希。服务端情报收集器按字段名 `file.tlsh` 参与 TLSH 模糊碰撞（`server/internal/intel/store.go:428`）。

- **进程上下文取决于采集路径**：Linux fanotify 路径带 `process.pid/name/file.path`、`username`、`process_guid`、`parent_process_guid`，并在可用时带 `login_session`（`agent/src/collector/fswatch.rs:1486-1536`）；inotify 路径（`agent/src/collector/fswatch.rs:1475-1483`）、Windows RDCW（`agent/src/collector/fswatch_win.rs:305-322`）、persistwatch 文件事件（`agent/src/collector/persistwatch.rs:972-980`）只有路径与动作，无进程上下文。
- **计划任务文件事件**另带 `task.actions`（任务 XML 动作，一行一个，Exec 为「命令 参数」、ComHandler 为 `com:{CLSID}`；删除事件为旧动作，任务文件读不到时省略），修改且动作变化时带 `task.prev_actions`（`agent/src/collector/persistwatch.rs:950-970,725`）。
- **WMI 永久事件订阅**用 1001：伪路径落在 `file.path`，实例属性在 `wmi.data`（删除事件为被删实例旧属性）（`agent/src/collector/persistwatch.rs:982-990`）。
- 文件事件告警指纹追加 `|file.path`（`server/internal/grpcsvc/agent.go:305-317`），同一规则命中不同文件不会合并。

### 3002 认证

Linux `authwatch.rs` 与 Windows `authwatch_win.rs` 同构。Linux 侧（`agent/src/collector/authwatch.rs:411-417`）读 wtmp/btmp 与 journald sshd 日志；Windows 侧（`agent/src/collector/authwatch_win.rs:490-524`）：

```json
{
  "activity_id": 1,
  "event_id": 4625,
  "log_name": "Security",
  "status_id": 2,
  "status_code": "0xC000006A",
  "status_detail": "0x0",
  "user": { "name": "root", "uid": "S-1-5-21-…-1001", "domain": "CORP" },
  "src_endpoint": { "ip": "10.0.0.5" },
  "service": { "name": "logon-type-3" }
}
```

- `status_id`：1=成功、2=失败（Linux 按 wtmp/btmp 区分，Windows 按 4624/4625 区分）。
- `status_code` / `status_detail` 仅 Windows、有值才写（4625 的 Status/SubStatus，如密码错 `0xC000006A`、账号锁定 `0xC0000234`，`agent/src/collector/authwatch_win.rs:514-520`）。
- `user.uid` 为 SID（过滤空、`-`、`S-1-0-0`），`user.domain` 非空才写；成功登录才写 `session.uid`（`0x...`）（`agent/src/collector/authwatch_win.rs:500-513`）。
- Linux `service.name` 是 ut_line（如 `sshd`、`pts/0`）；Windows 为 `logon-type-N`（如 `logon-type-3` 网络登录、`logon-type-10` 远程交互）。
- Linux SSH 成功/失败以 sshd journal 为主（覆盖无 tty 的远程执行），wtmp/btmp 接回 xrdp、telnet、mosh、图形登录等记录（`agent/src/collector/authwatch.rs:1-12,185-226`）。
- 认证成功会触发 server 侧合成检测「爆破得手」（见第 7 节）。

**Windows 安全日志扩展事件（activity_id 10–15，平台自定义段，`status_id` 恒为 1）**（常量 `agent/src/collector/authwatch_win.rs:33-48`，字段构造 `agent/src/collector/authwatch_win.rs:524-620`）：

| activity_id | 事件 ID | 含义 | 关键字段 |
|---|---|---|---|
| 10 | 4720 | 创建用户 | `user.name`=新账号、`actor_user`=操作者、`target_domain` |
| 11 | 4726 | 删除用户 | 同上 |
| 12 | 4732 | 成员加入本地组 | `user.name`=成员、`group_name`=组名、`actor_user` |
| 13 | 1102 | Security 日志被清空 | `user.name`=操作者、`log_cleared=true` |
| 14 | 4648 | 显式凭据登录 | `user.name`、`actor_user`、`src_endpoint.ip`、`target_server`、`process_name` |
| 15 | 4719 | 审计策略变更 | `user.name`、`policy_category`、`policy_subcategory`、`policy_changes`（`%%` 消息 ID 原样，如 8448/8449/8450/8451） |

### 4001 网络活动

**agent netwatch**（Linux eBPF `agent/src/collector/netwatch.rs:90-145`；Windows ETW Kernel-Network `agent/src/collector/netwatch_win.rs:52-54`，TcpConnect 12/28、TcpAccept 15/31、UDP 发送 42/58，端口已换算）两路归一化同构，共用 `netwatch::conn_event` 与 60s 同目标采样去重：

```json
{
  "activity_id": 1,
  "connection_info": { "direction": "outbound", "protocol_name": "tcp" },
  "src_endpoint": { "ip": "10.0.0.10", "port": 51234 },
  "dst_endpoint": { "ip": "20.205.243.166", "port": 443, "hostname": "github.com" },
  "process": { "pid": 1234, "uid": "<进程 GUID>", "name": "curl", "file": { "path": "/usr/bin/curl" } },
  "container": { "runtime": "docker", "uid": "4f1c2a3b5d6e", "name": "termix" },
  "platform_command": { "uid": "<指令 ID>" }
}
```

- `direction`：`outbound` 时 src 为本机、进程为发起方；`inbound` 时 src 为对端、dst 为本机服务，进程为监听该端口的服务进程（Linux 按监听表查，查不到省略；Windows 取 TcpAccept 的 PID 字段）。
- `protocol_name`：`tcp` / `udp`；UDP 源端口可能为 0（首个数据报才绑定）。UDP 出站源地址未指定且查不到路由出口时省略 `src_endpoint.ip`，`conn_tuple` 源地址留空（`udp::41641>203.0.113.10:41641`），不报 `0.0.0.0`/`::`（`agent/src/collector/netwatch.rs:95-108`）。
- `dst_endpoint.hostname` 是目的地址最近被本机解析过的域名，没见过就省略；参与域名情报碰撞。
- `process.name` / `process.file.path` 取自进程注册表，拿不到就省略（`agent/src/collector/netwatch.rs:120-128`）。入站找不到服务进程时 `pid=0`，不写 `process`（`agent/src/collector/netwatch.rs:106-110`）。
- Windows UDP 53 按进程采样：绕过系统解析器自发的 DNS 报文出现在这里，系统解析器（Dnscache）的查询见 4003；从本机 UDP 服务端口发出的包视为回包（`agent/src/collector/netwatch_win.rs:13-15`）。
- `conn_tuple` 格式统一为 `tcp:src:sport>dst:dport`（`agent/src/collector/netwatch.rs:138-145`），agent 与 sensor 同格式，横向关联复用。

**sensor 会话**（server 侧归一化，`server/internal/grpcsvc/sensor.go:221-298`）带流量统计：

```json
{
  "activity_id": 6,
  "duration_ms": 1230,
  "connection_info": { "protocol_num": 6, "tcp_flags": 19 },
  "src_endpoint": { "ip": "10.0.0.10", "port": 51234 },
  "dst_endpoint": { "ip": "203.0.113.10", "port": 443 },
  "traffic": { "packets": 10, "bytes": 2048, "packets_in": 6, "bytes_in": 1200, "packets_out": 4, "bytes_out": 848 },
  "tls": { "sni": "example.com", "version": "TLS 1.3", "alpn": "h2", "ja3_hash": "...", "ja3s_hash": "...", "handshake_only": true,
           "cert": { "subject": "example.com", "issuer": "DigiCert CA", "self_signed": false, "not_before": 1754000000, "not_after": 1786000000 } },
  "http_request": { "hostname": "example.com", "url": { "path": "/x" }, "user_agent": "..." }
}
```

- `activity_id` 为 6（OCSF Traffic）；`traffic` 中 `packets_out/bytes_out` 取自 `src_*`、`packets_in/bytes_in` 取自 `dst_*`（`server/internal/grpcsvc/sensor.go:237-244`）。
- `tls` 对象在 `sni`/`ja3`/`ja3s`/`version`/`alpn`/`cert_subject`/`handshake_only` 任一非空时出现（`server/internal/grpcsvc/sensor.go:258-290`）；`ja3_hash`/`ja3s_hash` 参与哈希情报碰撞；`tls.cert` 仅 TLS ≤1.2 可见（`self_signed` 是 subject/issuer 原始 DER 相等的启发式，非签名验证）。
- `tls.handshake_only` 只在为真时出现：客户端发完 ClientHello 后未发应用数据即结束会话；跟丢 record 时不标。
- `http_request` 在 host 或 uri 非空时出现（`server/internal/grpcsvc/sensor.go:291-297`）。
- sensor 无进程信息；上报前把 src 摆正为客户端方向（`sensor/src/report.rs:41-62`）。
- 资产归属 `flowAsset`：先按源 IP 查纳管资产，源地址非纳管时按目的 IP（公网打进反代网关的会话归网关），见 `server/internal/grpcsvc/sensor.go:204-209`；资产索引缓存默认 30s（`server/internal/grpcsvc/sensor.go:34-35,154-165`）。
- 上报压缩仅当 `SENSOR_GRPC_COMPRESSION=gzip`（`sensor/src/report.rs:20-24`）。

**ntopng / nProbe 流量**（`server/internal/ingest/flow.go:12-23`，解析 `server/internal/flowinput/flow.go:35-115`）同样为 4001，`source` 为 `ntopng` 或 `nprobe`：

```json
{
  "metadata": { "product": { "name": "ntopng" }, "observer": "<集成 ID>", "group_id": "<UUID>" },
  "src_endpoint": { "ip": "192.0.2.1", "port": 51234 },
  "dst_endpoint": { "ip": "198.51.100.2", "port": 443 },
  "connection_info": { "protocol_name": "tcp", "protocol_num": 6 },
  "flow": { "IPV4_SRC_ADDR": "192.0.2.1", "...": "原始标签 JSON（键排序）" },
  "traffic": { "bytes_out": 848, "packets_out": 4 }
}
```

注意 `raw` 顶层没有 `activity_id`（与 sensor 不同）。`traffic` 键由 `IN_BYTES/OUT_BYTES/IN_PKTS/OUT_PKTS` 映射为 `bytes_out/bytes_in/packets_out/packets_in`（`server/internal/flowinput/flow.go:102-112`）；时间取 `FLOW_START_MILLISECONDS` 优先，其次 `FLOW_START_SEC`，ntopng 可退回 `FIRST_SWITCHED`（`server/internal/flowinput/flow.go:87-100`）；协议号 6/17/1/58 映射为 tcp/udp/icmp/icmpv6，未知协议保留数字串（`server/internal/flowinput/flow.go:68-72`）。资产在消费事务内按 ±5 分钟窗口重新核对，先源端后目的端（`server/internal/ingest/flow.go:33-52`）。

### 4003 DNS 活动

**agent dnswatch（Linux，`agent/src/collector/dnswatch.rs`）**——一问一答一条事件，带发起进程与容器（`agent/src/collector/dnswatch.rs:656-724`）：

```json
{
  "activity_id": 6,
  "query": { "hostname": "github.com", "type": "A", "rcode_id": 0 },
  "answers": [ { "type": "CNAME", "rdata": "x.github.com", "ttl": 60 }, { "type": "A", "ip": "20.205.243.166", "ttl": 30 } ],
  "src_endpoint": { "ip": "10.0.0.10", "port": 40445 },
  "dst_endpoint": { "ip": "10.0.0.1", "port": 53 },
  "process": { "pid": 1234, "uid": "<进程 GUID>", "name": "curl" },
  "container": { "runtime": "lxc", "uid": "203", "name": "dns" },
  "platform_command": { "uid": "<指令 ID>" },
  "requester": { "ip": "192.168.1.20" }
}
```

- `activity_id`：6 一问一答；1 只有查询（5 秒未等到应答），此时无 `rcode_id` 与 `answers`（`agent/src/collector/dnswatch.rs:671-682`）。
- 同一 (客户端, 域名, 类型) 60 秒内只报一次（`REPORT_WINDOW`，`agent/src/collector/dnswatch.rs:31`）；`conn_tuple` 为 `udp:客户端:端口>服务器:53`（`agent/src/collector/dnswatch.rs:723`）。
- `requester.ip`：容器内解析器转发上游时，5 秒内送进同一容器的同名同类型查询的客户端地址；没有就省略（`agent/src/collector/dnswatch.rs:399-410,707-709`）。
- `process` 只在 eBPF 构建里有（按源端口取 UDP 发送事件进程）。

**agent dnswatch_win（Windows，ETW DNS-Client 3008，`agent/src/collector/dnswatch_win.rs:244-289`）**字段同构，差别：

```json
{
  "activity_id": 6,
  "query": { "hostname": "www.example.com", "type": "A", "rcode_id": 0 },
  "answers": [ { "type": "A", "ip": "203.0.113.10" }, { "type": "CNAME", "rdata": "..." } ],
  "process": { "pid": 3868, "uid": "<进程 GUID>", "name": "powershell.exe", "file": { "path": "C:\\...\\powershell.exe" } }
}
```

- 看的是系统解析器 API 层（含缓存命中），必有 `process`；拿不到 DNS 服务器、源端口与 TTL：不写 `src_endpoint` / `dst_endpoint` / `answers[].ttl`，`conn_tuple` 为空（`agent/src/collector/dnswatch_win.rs:1-16,287`）。
- `answers[].type` 按地址族给（A/AAAA），`query.type` 保留原查询类型；同一进程对同一 (域名, 类型) 60 秒只报一次（`agent/src/collector/dnswatch_win.rs:44-45,145-156`）。

**sensor 会话**中 `dns_query` 非空时判定为 4003（`server/internal/grpcsvc/sensor.go:119-122`），在 4001 字段基础上加 `query.hostname`、`query.rcode_id` 与 `answers[].ip`（至多 4 个，`proto/sensor.proto:80`；`server/internal/grpcsvc/sensor.go:246-256`）。`rcode_id=0` 有歧义：可能是 NOERROR，也可能是没抓到应答（proto3 uint32 无零值区分）。

### 1005 模块活动

Linux kmodwatch（`agent/src/collector/kmodwatch.rs`）每 30 秒读 `/proc/modules` 做 diff（`POLL_INTERVAL`，`agent/src/collector/kmodwatch.rs:30`），新出现报加载 `activity_id=1`、消失报卸载 4（`agent/src/collector/kmodwatch.rs:26-27`），首次快照为基线不报存量。`/proc/modules` 拿不到加载者，`process_guid` 与 `username` 留空（`agent/src/collector/kmodwatch.rs:174-178`）：

```json
{ "activity_id": 1, "module": { "file": { "path": "/lib/modules/<uname -r>/kernel/drivers/net/ethernet/intel/e1000e/e1000e.ko.xz", "name": "e1000e.ko.xz" } } }
```

路径按 `/lib/modules/$(uname -r)/` 递归解析，解析失败只带 `name` 不编造 path（`agent/src/collector/kmodwatch.rs:114-160,151-173`）；`module.file.path` 与 Sigma `ImageLoaded` 映射对齐（`server/internal/sigma/engine.go:58`）。

### 5001 设备清单

agent inventory（`agent/src/collector/inventory.rs`）产出 OCSF Device Inventory Info（`class_uid=5001`、`activity_id=2`，`agent/src/collector/inventory.rs:27-30`）：启动时报一次全量，之后每 60 秒比对监听表（`POLL_INTERVAL`，`agent/src/collector/inventory.rs:33`），（协议、地址、端口、进程名）有变化或满 6 小时才再报（`HEARTBEAT`，`agent/src/collector/inventory.rs:36`）。不产告警，由 server `assetmap` 物化到资产上（`server/internal/assetmap/inventory.go:97-160`、`server/internal/assetmap/engine.go:228-323`），见 [资产图谱与攻击面](../06-assets/asset-map.md)：

```json
{
  "activity_id": 2,
  "device": {
    "os": "Ubuntu 24.04.1 LTS",
    "listening": [
      { "proto": "tcp", "addr": "0.0.0.0", "port": 22, "process": { "pid": 812, "name": "sshd", "file": { "path": "/usr/sbin/sshd", "package": "openssh-server" } } },
      { "proto": "udp", "addr": "::", "port": 53 }
    ],
    "cloud": { "provider": "aliyun", "instance_id": "i-bp1...", "region": "cn-hangzhou", "public_ip": "203.0.113.10" },
    "local_accounts": { "version": 1, "source": "etc-passwd", "state": "observed", "items": [ { "name": "root", "uid": 0, "gid": 0, "shell": "/bin/sh" } ] },
    "containers": [ { "runtime": "docker", "uid": "4f1c2a3b5d6e", "name": "termix" } ],
    "network": {
      "interfaces": [ { "name": "eth0", "mac": "bc:24:11:00:00:10", "addrs": ["10.0.0.10/24"] }, { "name": "docker0", "addrs": ["172.17.0.1/16"], "container": true } ],
      "neighbors": [ { "ip": "10.0.0.1", "mac": "00:d0:b4:00:00:01" } ],
      "guests": [ { "runtime": "qemu", "uid": "177", "name": "build", "macs": ["bc:24:11:00:00:77"] } ]
    }
  }
}
```

- `listening` 按 (proto, addr, port) 去重排序，最多 512 条（`MAX_LISTENERS`，`agent/src/collector/inventory.rs:39,200`）；属主进程拿不到时省略整个 `process`；`file.package` 在能归属到已装包时出现（`agent/src/collector/inventory.rs:254-272`）。
- `cloud` 不在云上时省略；server 只认 `aws/azure/gcp/aliyun/tencent` 且 `instance_id` 非空（`server/internal/assetmap/inventory.go:95,152-160`）。
- `os` 为系统显示名：Linux 读 os-release 的 `PRETTY_NAME`，Windows 读注册表 ProductName/DisplayVersion/build；识别不到时省略，server 侧 `os_display` 仅在带值时覆盖（`server/internal/assetmap/engine.go:321-323`）。注册请求仍只报 linux/windows family。
- Linux 另带 `device.local_accounts`（`agent/src/collector/inventory.rs:183-199`，`source=etc-passwd`，`state=observed|unavailable`）与 `device.containers`（本机容器与地址，`agent/src/collector/inventory.rs:201-216`、`agent/src/collector/hosted.rs:105`）；旧 agent 无这两个键时 server 保留原值（`server/internal/assetmap/engine.go:321-323`）。
- Linux 另带 `device.network`：本机网卡、邻居表与 Proxmox 虚拟机清单（`agent/src/collector/neighbors.rs`），逐个校验后用来认出未纳管地址（`server/internal/devices/devices.go:73`）。这些是主机知道的别人，不是它的行为，规则与情报匹配前会拿掉（`server/internal/ingest/processor.go:306`）。
- server 侧对 agent 数据逐字段清洗（去不可打印字符并截断，`server/internal/assetmap/inventory.go:164-177`）。

### 5020 软件清单

Linux software（`agent/src/collector/software.rs`）产出 `class_uid=5020`、`activity_id=2`（`agent/src/collector/software.rs:21,464`）。每 30 分钟查一次，清单变了才报，最长 24 小时补报（`agent/src/collector/software.rs:22-23`），最多 20000 包（`agent/src/collector/software.rs:24`）：

```json
{ "activity_id": 2, "os": { "id": "ubuntu", "version_id": "24.04" }, "manager": "dpkg", "packages": [["acl", "2.3.2-2+b1", "acl", "2.3.2-2"]] }
```

`packages` 为 `[包名, 版本, 源码包, 源码版本]` 数组（`agent/src/collector/software.rs:446-462`）。RPM 当前只记录清单，漏洞匹配仅支持受支持的 dpkg 发行版；无 dpkg/RPM 的主机（如 Alpine）不采集，健康快照标不可用（`agent/src/collector/software.rs:1-6`）。

### 201002 注册表值活动

Windows persistwatch（`agent/src/collector/persistwatch.rs:24-27,929-947`）产出 `class_uid=201002`（`activity_id` 1=Create、3=Modify、4=Delete）：

```json
{
  "activity_id": 1,
  "reg_key": { "path": "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater" },
  "reg_value": { "data": "C:\\evil.exe" },
  "user": { "uid": "S-1-5-21-…-1001", "name": "HOST\\alice" }
}
```

- 覆盖：Run/RunOnce/Winlogon 自启动键（HKLM + 每个已加载用户配置单元）、Windows 服务快照（`HKLM\SYSTEM\CurrentControlSet\Services`，值形如 `ImagePath=…; ServiceDll=…; FailureCommand=…; Start=2; State=Running`，空字段省略）、`CurrentVersion\Windows`（AppInit_DLLs）、Defender Exclusions、IFEO 子键 Debugger 值、用户 `HKCU\Software\Classes\CLSID`（InprocServer32/LocalServer32）。
- 服务修改事件带 `reg_value.prev_data`（旧值）与 `reg_value.changed`（变了的字段名，逗号分隔，如 `Start,State`）（`agent/src/collector/persistwatch.rs:426-440,927-946`），规则据此区分系统翻启动类型/运行状态与换执行目标。
- 用户配置单元路径统一写 `HKCU\...`，`user` 记配置单元属主（`uid` 为 SID，`name` 为 `DOMAIN\user`，解析不到省略）；HKLM 事件无 `user`；不放 `actor.user`（属主不等于写入者）。无进程上下文。

### 100001 应用日志（syslog）

server 侧归一化（`server/internal/syslog/server.go:232-260`），`activity_id=1`：

```json
{
  "activity_id": 1,
  "severity_id": 3,
  "message": "<正文原文>",
  "metadata": { "product": { "name": "<AppName>" }, "log_name": "<MsgID>" },
  "actor": { "process": { "pid": 123 } },
  "device": { "hostname": "web01" },
  "facility": 4
}
```

- RFC3164 / RFC5424 双支持（PRI 后首字符区分，`server/internal/syslog/parse.go:3-4,37`）；RFC5424 的 STRUCTURED-DATA 只剥离不解析（`server/internal/syslog/parse.go:74-82`）；正文不做进一步结构化提取；单条报文上限 64 KiB（`server/internal/syslog/server.go:29`）。
- `message` 先经 `redact.String` 抹掉凭据（`server/internal/syslog/server.go:234`）。
- 可选扩展字段：`sshd` 报文解析出 SSH 来源 IP 写 `src_endpoint.ip`（`server/internal/syslog/auth_source.go:9-27`）；`auditd`/`audit`/`audispd`/`audisp-syslog` 的独立 `SYSCALL`/`CONFIG_CHANGE` 记录解析到 `audit` 对象（`type`、`timestamp`、`serial`、`record_scope=single_record` 及白名单键 `arch/syscall/success/pid/.../exe/comm/key/res` 等），仅认单记录、不伪造多记录归因（`server/internal/syslog/audit_fields.go:14-70`）。
- 资产归属（`server/internal/syslog/server.go:310-335`）：非受信转发器时优先按源 IP 归属（防伪造 hostname 嫁祸）；源 IP 为受信转发器（`SYSLOG_TRUSTED_RELAYS`）或未命中资产 IP 时按报文 hostname 匹配；都对不上留空。归属索引缓存默认 30s。

### 2004 Suricata 检测告警

`SuricataEnvelope`（`server/internal/ingest/suricata.go:19-33`）不提升 EVE 任意字段为平台身份：

```json
{
  "metadata": { "product": { "name": "Suricata" }, "observer": "edge", "group_id": "<UUID>", "suricata_scope": "<group>|edge|203.0.113.5" },
  "src_endpoint": { "ip": "203.0.113.5", "port": 51234 },
  "dst_endpoint": { "ip": "198.51.100.2", "port": 443 },
  "suricata": { "event_type": "alert", "timestamp": "2026-12-16T00:00:00Z", "alert": { "gid": 1, "signature_id": 2000001, "rev": 1, "signature": "...", "severity": 2 }, "...": "规范化后的 EVE 原文" }
}
```

- 只接受 `event_type=alert` 且时间戳带时区、IP 规范化、`gid/sid/signature` 有效、severity 1..255（`server/internal/suricata/eve.go:55-112`）；EVE 原文以 `UseNumber` 重编码保留 64 位 flow_id（`server/internal/suricata/eve.go:108`）。
- 规则 ID `suricata:<gid>:<sid>`（`server/internal/suricata/eve.go:120`），严重度 `5 - min(severity,4)` 映射到平台 1..4 级（`server/internal/suricata/eve.go:122-124`）。
- 去重指纹后缀 `|<group>|<observer>|<src>>|<dst>`，端口不参与（`server/internal/ingest/suricata.go:32`）。
- 消费事务内重新核对当前组与资产：仅当接收时刻距事件不超过 ±5 分钟才按当前资产归属；规则标了 `target` 只归属该端，否则两端各自唯一匹配一台资产即归属，两端都是资产时拆成两份证据（`server/internal/ingest/suricata.go:35-85`）。

### 2004 AV 扫描结论（`source=av`）

集中扫描节点（`server/cmd/avscanner`）经 `POST /api/integration/v1/av/events` 上报，单条 JSON ≤256 KiB；`AVEnvelope`（`server/internal/ingest/av.go:18`）把规范化原文放 `av_event`，来源组、集成与观察者由集成授权决定（`av.Origin`，`server/internal/av/eve.go:19`；`IntegrationID` 必须非空，`Valid`，`:27`）。

```json
{
  "eventId": "av-host-1:9f2c...:C:\\Users\\a\\x.exe",
  "timestamp": "2026-12-16T00:00:00Z",
  "engine": "clamav",
  "verdict": "malicious",
  "signature": "Win.Test.EICAR_HDB-1",
  "file": { "path": "/tmp/eicar.com", "sha256": "<64hex>", "tlsh": "<70hex>", "size": 68 },
  "asset": { "hostname": "host-1", "ip": "192.0.2.10" },
  "scanner": "avscanner/1.0",
  "detail": "ClamAV 命中 Win.Test.EICAR_HDB-1"
}
```

- `verdict` 只能 `malicious` / `suspicious` / `clean`；`engine` 小写字母数字 `_ -`；`file.sha256/sha1/md5` 与 `file.tlsh`（70 位小写十六进制，接受 `T1` 前缀）均归一化（`server/internal/av/eve.go:76`、:157）。
- 信封 `source=av`、`class_uid=2004`、`ID=StableID("av", group, observer, CanonicalID)`、`partition_key=av|<group>|<observer>|<AssetKey>`、`fingerprint_suffix=|av|<observer>|<engine>|<signature>|<sha256 或 path>`（`server/internal/av/eve.go:225`、:232）。
- 消费事务内按组匹配未退役资产（主机名优先、IP 其次，恰好一台才归属，`server/internal/ingest/av.go:122`、:146）；`clean` 只落事件，`malicious` / `suspicious` 产出 `av:<engine>:<signature>` 命中（级别 4 / 3，`server/internal/av/eve.go:199`、:211）。AV 告警写 `integration_id` 与 `group_id`（`server/internal/ingest/processor.go:502-505`），按第三方证据只提出处置、不自动执行。
- 与 Suricata 的 2004 同 class_uid 但互不混用：`suricata` 来源与 `av` 来源各自校验信封（`server/internal/ingest/envelope.go:63-65`）。


### 通用连接器事件（2004、4001、4003）

第三方产品经 `POST /api/integration/v1/events` 提交的 OCSF `1.10.0` 子集，`source=connector`。字段与发送方式见 [编写连接器](../07-platform/connector-guide.md)，这里只写平台怎么存：

- **校验**：单批最多 500 条 / 1 MiB，单条 64 KiB，投影后 JSON 最多 256 KiB（`server/internal/connector/parse.go:87-89`）。事件时间须在接收时刻前 7 天到后 5 分钟之间（`server/internal/connector/event.go:24-29`）。任一行不合格整批不收（`server/internal/connector/parse.go:18-52`）。重复键、NUL、超出 int64 的整数、嵌套超过 32 层都拒绝（`server/internal/connector/parse.go:134-207`）；字符串入库前抹掉凭据（`server/internal/connector/parse.go:79`）。
- **投影**：每类只保留白名单字段（`server/internal/connector/fields.go:14-50`），其余按原路径收进 `unmapped` 并在响应里列出（`server/internal/connector/project.go:196-204`）。`unmapped` 照常落库，但 Sigma、情报与时序求值前从事件体里删掉，不参与检测（`server/internal/ingest/processor.go:302`）。
- **来源身份**：集成、组与接收时刻由接入凭据决定，不从报文取值（`server/internal/connector/event.go:32-37`）。消费端写入 `metadata.observer`（集成 ID）、`metadata.group_id`、`metadata.correlation_scope`（组、集成与发起方）、`metadata.site_scope`（组、集成与请求访问的网站，没有网站名时不写）和 `metadata.asset_role`（按哪一端认出资产：`device` / `source` / `destination`）（`server/internal/ingest/connector.go:68-94`）。报文里的同名字段不在白名单内，只会落进 `unmapped`。
- **按类分发**：
  - 2004 只有 `activity_id=1` 且 `is_alert=true` 才成告警，规则 ID `ext:<集成 ID>:<analytic uid>`，`evidences` 最多 32 组，`finding_info.analytic.uid` 含控制字符时按行拒绝（`server/internal/connector/parse.go:69-78`）。标题去除首尾空白，连续空白与控制字符压成一个空格后写进 `alerts.detail`，`severity_id` 6 按 5 记（`server/internal/connector/project.go:114-134`、`server/internal/ingest/connector.go:99-116`）；其余只作为证据留存。端点取 `evidences[]` 里第一组有端点的，提到顶层 `src_endpoint` / `dst_endpoint`。`evidences[].http_request.url.hostname` 是请求访问的网站（`server/internal/connector/forwarded.go:63`）：不同网站的告警不合并（`server/internal/ingest/connector.go:107-110`），研判上下文与控制台单独写出，不用于归属、处置，也不参与情报匹配（`server/internal/intel/store.go:432-435`），因为它多半取自访客写的 Host 头。`evidences[].http_request.x_forwarded_for` 是反向代理所报的请求方，只作线索（`server/internal/connector/forwarded.go:35`）：不同请求方的告警不合并（`server/internal/ingest/connector.go:103-115`），研判上下文与控制台单独写出，不用于归属、关联、检测或自动处置（`server/internal/connector/project.go:135-159`）。2004 还接受 `finding_info.analytic.name`（规则名）、`count`（正整数命中次数）、`evidences[].http_request.http_method`（规范化为大写的 HTTP 方法）与 `evidences[].http_request.url.path`（以 `/` 开头、不含 `?`/`#`/空白/控制字符的去参路径，最长 512 字节）（`server/internal/connector/evidence.go:29-270`），供研判、AI 封锁审批与控制台展示，入库前剥离矩阵参数，并把 JWT、长随机串和 reset、token 等词后面的令牌段换成 `***`，不参与归属、去重、情报匹配或自动处置；`count`、`http_method` 与 `url.path` 格式不合格时忽略并按未知字段收进 `unmapped`（路径同样先裁掉参数并遮掉令牌），不拒收整条事件。
  - 4001 / 4003 至少要有一端 IP（`server/internal/connector/project.go:102-104`），五元组与 sensor 同构，端口或协议不全时留空（`server/internal/connector/project.go:165-192`）。
  - 三类都过 Sigma 与情报匹配。每条取级别最高的 8 条情报命中，同级按规则 ID 升序。直接告警与 Sigma 告警另计（`server/internal/ingest/processor.go:337-345`、`server/internal/ingest/connector.go:21-29`）。不参与时序检测、爆破得手和横向喷洒（`server/internal/ingest/processor.go:322-332`、`server/internal/ingest/processor.go:380-382`）。
- **资产归属**：只在集成的授权组内找，2004 先 `device`（IP，再主机名），再发起端、目的端；某一候选恰好匹配一台未退役资产才归属，匹配到多台就看下一候选。接收时刻距 `end_time`（没有则 `time`）超过 10 分钟不归属（`server/internal/ingest/connector.go:77-94`、`server/internal/ingest/connector.go:137-167`）。没认出资产的事件与告警仍属于该组。


## 4. 实体标识约定

| 标识 | 规则 | 来源 |
|---|---|---|
| 进程 GUID | agent 侧 UUID v4（`agent/src/collector/registry.rs:190-200`），pid 复用即覆盖；父 GUID 查不到为空；退出事件复用启动 GUID；server 只接受合法 UUID | `agent/src/collector/mod.rs:889-1026`、`server/internal/grpcsvc/agent.go:329-334` |
| `conn_tuple` | `proto:src:sport>dst:dport`；源地址未知时留空（仅 agent UDP 出站）；IPv6 用 `net.JoinHostPort` 带方括号 | `agent/src/collector/netwatch.rs:138-145`、`server/internal/grpcsvc/sensor.go:211-217`、`server/internal/flowinput/flow.go:25-27` |
| `asset_id` | agent 按 `agent_id` 查在线资产；sensor 源 IP 优先、未纳管时目的 IP；syslog 源 IP/受信转发器/hostname；suricata 与 flowinput 消费时按组与 IP 租约复核；connector 消费时按组与设备、源、目的依次匹配 | `server/internal/grpcsvc/agent.go:290-303`、`server/internal/grpcsvc/sensor.go:204-209`、`server/internal/syslog/server.go:310-335` |
| `container.uid` | docker 系前 12 位容器 ID、LXC/QEMU 为 VMID；`runtime` 为 docker/podman/containerd/cri-o/lxc/qemu/nspawn | `agent/src/collector/registry.rs:28-40`、`agent/src/collector/container.rs:130-182` |
| `username` | agent 进程/认证事件带；Linux 由 uid 查 passwd（查不到退化为数字串），Windows 为 `DOMAIN\user`；留空表示未解析 | `agent/src/collector/mod.rs:996` 附近、`agent/src/collector/authwatch_win.rs:490-524` |
| 事件 ID | `StableID`：各来源稳定字段以 NUL 分隔做 SHA-256，取前 16 字节并置 UUID version 8 位型；重传/重放得到同一 ID | `server/internal/ingest/envelope.go:79-96` |
| 告警指纹 | `RuleID + "|" + PartitionKey + FingerprintSuffix`，再追加爆破用户名、`|cmd:`、`|auto:`、`|healthcheck`；文件事件后缀 `|file.path`，Suricata `|group|observer|src>dst`，flowinput `|group|observer`，时序 `|temporal:<rev>|group:<group>`；连接器事件一律加 `|connector:<集成 ID>`，自报检测再加 `|src>dst`，不与第一方告警互相去重 | `server/internal/ingest/processor.go:545-579`、`server/internal/grpcsvc/agent.go:305-317`、`server/internal/ingest/suricata.go:32`、`server/internal/ingest/flow.go:23`、`server/internal/ingest/temporal_alert.go:37` |

## 5. 事件入库路径与归一化差异

统一契约是 `ingest.Envelope`（`server/internal/ingest/envelope.go:17-77`，`EnvelopeVersion=1`），接入节点只做归一化与资产归属，检测、抑制、去重、落库由队列消费端完成。`Envelope.Validate` 校验来源专属标记（`Flow`/`Suricata`/`Connector` 必须与 `source` 匹配）、版本、必填字段与 `raw` 合法 JSON。

| 接入路径 | 归一化位置 | 资产归属 | raw 处理 | 批处理 / 幂等 |
|---|---|---|---|---|
| agent（gRPC `ReportEvents`） | agent 侧组装，server **不做字段级归一化**（`server/internal/grpcsvc/agent.go:246-269,320-351`） | 按 `agent_id` 查在线资产，缓存到流结束（`server/internal/grpcsvc/agent.go:290-303`） | `raw_json` 解析失败替换 `{}`；`sanitizeRawJSON` 递归剥 NUL 并 `redact`；稳定 ID 含清洗后的 raw（`server/internal/grpcsvc/agent.go:336-344`、`server/internal/grpcsvc/sanitize.go:13-24`、`server/internal/redact/json.go:6-23`） | 2 秒定时 flush（`agent.go:147,153-162`）；攒够 `eventbus.BatchSize` 或 256 KiB 立即 flush（`server/internal/grpcsvc/agent.go:348-350`）；agent 落盘批次 1–500 条 / 4 MiB（`agent/src/spool.rs:28-29`），在线 1s/128 条、积压 30s/500 条（`agent/src/delivery.rs:104-108`），发送按 64 条分段（`agent/src/delivery.rs:214-221`） |
| sensor（gRPC `ReportFlows`） | server `flowRaw` 组装 4001/4003（`server/internal/grpcsvc/sensor.go:108-146,221-298`） | 源 IP 优先、未纳管按目的 IP（`server/internal/grpcsvc/sensor.go:204-209`） | 走 `sanitizeRawJSON`（NUL + 凭据），StableID 用清洗后的 raw（`server/internal/grpcsvc/sensor.go:124-132`） | 达到 `BatchSize` 或 256 KiB 发布（`server/internal/grpcsvc/sensor.go:138-145`）；sensor 侧 256 条/2 秒攒批（`sensor/src/report.rs:14-15`），可选 gzip |
| syslog（UDP/TCP） | `server/internal/syslog/server.go:232-260` | 源 IP/受信转发器/hostname 三级（`server/internal/syslog/server.go:310-335`） | `message` 过 `redact.String`；附加 `audit`、`src_endpoint.ip`（`server.go:234,245`） | 单事件发布，StableID 含来源/时间/App/ProcID/正文（`server/internal/syslog/server.go:254`） |
| suricata（HTTP） | `ingest.SuricataEnvelope`（`server/internal/ingest/suricata.go:19-33`） | 消费事务内按组与 IP 租约（±5 分钟）复核（`server/internal/ingest/suricata.go:35-85`） | 外层 raw 由 server 组装，EVE 原文放 `suricata` 键 | StableID 含 group/observer/EVE 原文 |
| ntopng / nprobe（HTTP） | `flowinput.Parse` + `ingest.FlowEnvelope`（`server/internal/flowinput/flow.go:35`、`server/internal/ingest/flow.go:12`） | 消费时按组与 IP 租约（±5 分钟）复核（`server/internal/ingest/flow.go:33-52`） | 外层 raw 含原始 `flow` 与归一化字段；原文字段按键排序便于重传幂等（`server/internal/flowinput/flow.go:114-115`） | HTTP 请求体上限 256 KiB（`server/internal/integration/flows.go:20-24`）；StableID 含 source/group/observer/原文 |
| 通用连接器（HTTP） | `connector.ParseBatch` + `ingest.ConnectorEnvelope`（`server/internal/connector/parse.go:19`、`server/internal/ingest/connector.go:37`） | 消费事务内按组与设备、源、目的依次匹配（`server/internal/ingest/connector.go:137-167`） | 白名单投影，其余进 `unmapped`；消费端由投影重新推导端点与告警，不沿用队列里的资产信息（`server/internal/ingest/connector.go:56-134`） | NDJSON 批次，整批发到连接器独立通道，每条消息最多 64 个事件（`server/internal/integration/events.go:68-90`）；StableID 含集成、`metadata.uid`、时间与原始行摘要（`server/internal/ingest/connector.go:31-34`） |

`sanitizeRawJSON` 的作用（`server/internal/grpcsvc/sanitize.go:9-24`、`server/internal/redact/json.go:6-23`）：① 剥掉字符串中的 NUL，避免 jsonb `22P05` 导致整批插入失败并反复重投卡死分片；② 经 `redact.String` 抹掉格式明确的凭据（URL userinfo、`gh*_`/`github_pat_`/`glpat-`/`xox*-`、`AKIA*`、`sk-*`、`oxe_*`、`--password=...` 等长选项），替换为 `***`（`server/internal/redact/redact.go:11-36`）。入库、检测与送模型共用这一份。

消费端额外钩子（`server/internal/ingest/processor.go:258-405`）：写入 events 后 `graphqueue.Capture` 记图队列（`server/internal/graphqueue/queue.go:48`）；3002/100001 且归属资产时写 `authevents`（`server/internal/ingest/processor.go:277-281`）；agent 3002 写 `sshkeys.RecordLogin`（`server/internal/ingest/processor.go:282-291`、`server/internal/sshkeys/sshkeys.go:103`）；5001 触发资产清单处理（`server/internal/ingest/processor.go:293-297`）；随后 Sigma/Overlay、情报、`cmdorigin`、`automation`、健康检查识别、抑制、去重、关联与研判。

## 6. gRPC 契约

契约在 `proto/agent.proto` 与 `proto/sensor.proto`；Go 生成代码提交在 `server/pb/`，Rust 侧由 build.rs 用 `protoc-bin-vendored` 构建时生成。

**AgentService**（`proto/agent.proto:9-24`）：

| RPC | 消息 | 关键行为 |
|---|---|---|
| `Register` | `RegisterRequest` → `RegisterResponse` | 按主机名取/建资产，下发 `agent_id`（UUID v7，重注册复用）、采集配置 `config_json`、升级哈希/平台/发布签名、指令验签公钥 `command_signer`（`server/internal/grpcsvc/agent.go:46-96`） |
| `ReportHealth` | `HealthRequest` → `HealthAck` | 独立状态通道，不进入事件积压队列；核对证书身份后解析健康快照（`server/internal/grpcsvc/health.go:182-205`） |
| `ReportSSHKeys` | `ReportSSHKeysRequest` → 空 | SSH 授权钥匙盘点快照（仅指纹、账号、选项、注释，不含公钥原文），写入 sshkeys（`server/internal/grpcsvc/sshkeys.go:20-62`、`server/internal/sshkeys/sshkeys.go:176`） |
| `ReportEvents` | 客户端流 `AgentEvent` → `ReportAck{received}` | 一条长连接批量推，见第 5 节 |
| `Commands` | 双向流 `CommandResult` ↔ `Command` | agent 主动连出等指令并回传结果；首条空 `command_id` 认领连接（`proto/agent.proto:19-21,97-114`） |
| `ReportCommandResult` | `CommandResult` → `CommandResultAck` | 独立回执确认，只代表结果已持久化，不授权重新执行 |
| `DownloadAgent` | `DownloadRequest` → 流 `AgentChunk` | 按 `platform` + `sha256` 分块下载，每块 256 KiB（`server/internal/grpcsvc/agent.go:115-145`），哈希已变化则拒绝 |

`AgentEvent` 字段（`proto/agent.proto:150-162`）：`agent_id`、`ts_unix_ns`、`class_uid`、`process_guid`、`username`、`conn_tuple`、`raw_json`、`parent_process_guid`、`dropped_events`（采集队列溢出累计数，只在增长时告警）。

`Command` 字段（`proto/agent.proto:36-67`）：`id`、`kind`（16 种 `CommandKind`，含 `KILL_PROCESS`、`ISOLATE_HOST`、`EXEC`、`BLOCK_NETWORK`、`QUARANTINE_FILE`、`DISABLE_ACCOUNT`、`ISOLATE_CONTAINER`、`BLOCK_EXECUTION`、`UNINSTALL_AGENT`、`SCAN_FILE` 等；`SCAN_FILE=16` 见 `proto/agent.proto:98`）、`process_guid`/`pid`、`allow_endpoints`、`cmd`/`timeout_ms`、`target`、`lease_expires_unix`（字段 12，仅 `BLOCK_NETWORK` 使用，Unix 秒，0 表示不在本地自动解除）、`envelope` + `signature`（序列化 `SignedCommand` 及 Ed25519 签名，绑定 `agent_id` 与 `expires_unix`；`dry_run` 已废弃恒 false）。EXEC 输出上限 64 KiB（`agent/src/respond/exec.rs:20`），并发执行上限 8（`agent/src/main.rs:393`），`CommandResult` 带 `exit_code/stdout/stderr/truncated`；`SCAN_FILE` 的 stdout 为扫描报告 JSON（`agent/src/respond/scan.rs:65`），`target` 是文件绝对路径（`proto/agent.proto:52-53`）。详见 [自主响应与响应处置](../05-response/autonomous-response.md)、[文件检测与 AV](../03-detection/av.md)。

**SensorService**（`proto/sensor.proto:10-18`）：`Register`（登记探针主机、回升级信息；`SensorRegisterRequest.os` 缺省按 linux，`server/internal/grpcsvc/sensor_control.go:32-70`）、`ReportHealth`（抓包状态快照）、`ReportFlows`（客户端流 `FlowBatch` → `FlowAck`；核对证书绑定主机、拒绝退役主机、累计 `dropped_packets` 告警，`server/internal/grpcsvc/sensor.go:67-106`）、`DownloadSensor`（与 agent 共用 `sendDist`，`server/internal/grpcsvc/sensor_control.go:73-78`）。

`FlowRecord` 字段（`proto/sensor.proto:60-92`）：`start_unix_ns/end_unix_ns`、`src_ip/dst_ip/src_port/dst_port`、`protocol`（IANA 6/17）、双向 `src_packets/src_bytes/dst_packets/dst_bytes`、`tcp_flags`、`dns_query/dns_rcode/dns_answers`、`tls_sni/ja3/ja3s/tls_cert_subject/tls_cert_issuer/tls_cert_self_signed/tls_cert_not_before/tls_cert_not_after/tls_handshake_only/tls_version/tls_alpn`、`http_host/http_uri/http_user_agent`；`FlowBatch` 带 `sensor_id` 与 `dropped_packets`（`proto/sensor.proto:53-58`）。`FlowRecord` 的 `tls_handshake_only` 仅在客户端方向 record 跟得上时置 true（`sensor/src/report.rs:100`）。

## 7. 时序与合成告警的事件依据

- **进程退出事件不参与规则匹配**：`class_uid=1007` 且 `activity_id=2` 只用于血缘与耗时留痕，Sigma 求值直接跳过（`server/internal/sigma/engine.go:653-665,682-685`）。
- **爆破得手（`xdr:bruteforce-success`）**：认证失败（3002，`status_id=2`）后同资产同用户 10 分钟内登录成功（`status_id=1`），由消费端 `authSequence` 写 `temporal_matches` 并生成合成告警（`server/internal/ingest/auth_sequence.go:22-78`、`server/internal/sigma/engine.go:746-748`）；告警指纹追加 `|username`（`server/internal/ingest/processor.go:564-566`）。
- **内部横向喷洒（`xdr:internal-lateral-spray`）**：同一台纳管主机地址 60 分钟内在 ≥ 3 台其他纳管主机上出现登录失败，生成合成告警（syslog 来源不计，`server/internal/ingest/lateral_spray.go:20`、`server/internal/sigma/engine.go:756-759`）；无事件锚点，指纹按地址对累计。
- **时序检测**：由 `temporal` 引擎按资产/账号/资产+来源 IP 分组（`GroupByAsset`/`GroupByAccount`/`GroupByAssetSourceIP`，`server/internal/temporal/rule.go:33`），命中后 `temporalAlert` 绑定锚点事件并生成告警，指纹后缀 `|temporal:<revision>|group:<group>`（`server/internal/ingest/temporal_alert.go:22-72`）；详见 [时序检测](../03-detection/temporal.md)。
- **告警合成与抑制依据**：消费端还读取 raw 中的 `platform_command`、`login_session`、`container` 与进程血缘（`parent_process_guid`）判定平台指令、已知自动化、容器健康检查与抑制血缘（`server/internal/ingest/processor.go:348-366`）。相关规则见 [检测与降噪主链路](../03-detection/pipeline.md)、[关联引擎](../03-detection/correlation.md)。

## 8. 与 Sigma 规则字段路径的对应

Sigma 标准字段名经 `fieldMap` 映射到 `raw` 内 dot path，未映射字段名按 dot path 直接使用（`server/internal/sigma/engine.go:40-79`）；`logsource.category` 经 `categoryMap` 映射到 `class_uid`（`server/internal/sigma/engine.go:85-119`）；当前采集端真实产出的 8 类见 `ingestedClasses`（`server/internal/sigma/engine.go:123-131`，含 1001/1005/1007/3002/201002/4001/4003/100001；2004/5001/5020 不在其列）。常用映射：

| Sigma 字段 | raw dot path |
|---|---|
| `Image` / `OriginalFileName` / `CommandLine` / `ProcessId` | `process.file.path` / `process.file.name` / `process.cmd_line` / `process.pid` |
| `ParentImage` / `ParentCommandLine` / `ParentProcessId` | `process.parent_process.file.path` / `process.parent_process.cmd_line` / `process.parent_process.pid` |
| `User` / `TargetUserName` | `actor.user.name` / `user.name` |
| `TargetFilename` / `ImageLoaded` / `Hashes` | `file.path` / `module.file.path` / `file.hashes` |
| `TargetObject` / `Details` | `reg_key.path` / `reg_value.data` |
| `DestinationIp` / `DestinationPort` / `DestinationHostname` / `SourceIp` / `SourcePort` / `Initiated` / `Protocol` | `dst_endpoint.ip` / `dst_endpoint.port` / `dst_endpoint.hostname` / `src_endpoint.ip` / `src_endpoint.port` / `connection_info.direction` / `connection_info.protocol_name` |
| `Query` / `QueryName` / `c-uri` / `c-useragent` / `c-host` / `ja3` | `query.hostname` / `query.hostname` / `http_request.url.path` / `http_request.user_agent` / `http_request.hostname` / `tls.ja3_hash` |

`categoryMap` 关键映射：`process_creation`→1007、`file_event`→1001、`image_load`/`driver_load`→1005、`registry_*`→201002、`network_connection`→4001、`dns_query`→4003、`authentication`→3002、`application`/`antivirus`→100001（`proxy`/`webserver`→4002 但当前无采集源）。完整修饰符、条件与字段语义见 [Sigma 规则引擎](../03-detection/sigma.md)。

## 9. 失败策略、边界与已知限制

- **拿不准不编造**：agent 在进程退出、容器、进程名、模块路径、UDP 源地址、DNS 服务器等缺失时省略字段或留空，不填默认假值（`agent/src/collector/netwatch.rs:95-128`、`agent/src/collector/kmodwatch.rs:151-173`）。
- **raw 解析失败替换 `{}`**：agent 上报的 `raw_json` 非法 JSON 时 server 替换为 `{}` 并继续入库（`server/internal/grpcsvc/agent.go:262-266`）；消费端 unmarshal 失败同样按空 map 求值（`server/internal/ingest/processor.go:298-301`）。
- **NUL 与凭据**：入库前统一清洗，NUL 剥除、已知格式凭据替换 `***`；只认格式明确的几类，宁可漏抹不改坏文本（`server/internal/redact/redact.go:1-8`）。
- **不可变与幂等**：原始事件只增不改，重复投递由 `StableID` + 主键 `ON CONFLICT DO NOTHING` 吸收；告警去重状态单独累计。分区、归档与 `EVENT_ARCHIVE_DEDUP` 的交互见 [事件按天分区](../07-platform/partitioning.md) 与 [冷归档](../07-platform/archive.md)。
- **采集路径可见性差异**：inotify/RDCW/persistwatch 无进程上下文；Windows ETW Stop 与轮询消失的退出事件字段很少；sensor 无进程与用户；TLS 证书仅 ≤1.2 可见；DNS `rcode_id=0` 有「NOERROR vs 未抓到应答」歧义；4104 分片不跨片重组。
- **时间语义**：RFC3164 时间戳不带时区按本地时间解析、不带年份按当前年补齐并处理跨年（`server/internal/syslog/parse.go:86-108`）；flowinput 拒绝非 epoch 时间；suricata 要求带时区 RFC3339。
- **容量边界**：syslog 单条 64 KiB、TCP 连接 256、空闲 2 分钟；flowinput HTTP 256 KiB；inventory 监听 512 条；software 20000 包；agent 单事件 3 MiB 上限、落盘批次 500 条/4 MiB；sensor 压缩默认关闭。

## 10. 源码地图

| 路径 | 职责 |
|---|---|
| `server/ent/schema/event.go` | events 表 ent 定义、字段与索引 |
| `server/internal/eventpart/schema.go` | 分区表列清单、索引、`SchemaOption`（ent 迁移共存） |
| `server/internal/ingest/envelope.go` | 事件信封契约、校验、`StableID` |
| `server/internal/ingest/processor.go` | 落库、钩子、Sigma/情报/抑制/去重、告警指纹、合成告警入口 |
| `server/internal/ingest/suricata.go` | Suricata 2004 信封、消费时资产复核 |
| `server/internal/av/eve.go`、`http.go`、`server/internal/ingest/av.go` | AV 2004 结论解析、规范化与单条接入；`AVEnvelope` 与消费时资产归属、AV 命中 |
| `server/internal/ingest/flow.go` | ntopng/nprobe 4001 信封、消费时资产复核 |
| `server/internal/connector/` | 通用连接器事件的契约、批次解析与白名单投影 |
| `server/internal/ingest/connector.go` | 连接器信封、消费时归属与平台字段写入 |
| `server/internal/ingest/auth_sequence.go`、`lateral_spray.go`、`temporal_alert.go` | 认证时序/横向喷洒/时序检测合成告警 |
| `server/internal/grpcsvc/agent.go` | agent 注册、事件流接收、批处理、raw 兜底与资产归属 |
| `server/internal/grpcsvc/sensor.go` | sensor 流接收、4001/4003 归一化、资产归属 |
| `server/internal/grpcsvc/sanitize.go` | raw JSON 递归清洗（NUL + 凭据） |
| `server/internal/redact/redact.go` | 凭据脱敏规则与 `***` 掩码 |
| `server/internal/syslog/server.go`、`parse.go`、`audit_fields.go`、`auth_source.go` | syslog 接入、100001 归一化、RFC3164/5424 解析、auditd/sshd 扩展 |
| `server/internal/suricata/eve.go` | EVE alert 校验与规范化 |
| `server/internal/flowinput/flow.go` | ntopng/nProbe 标签式 JSON 解析与 `conn_tuple` |
| `server/internal/integration/flows.go` | 流量写入 HTTP 端点与来源绑定 |
| `server/internal/sigma/engine.go` | 字段映射、category 映射、类别求值、合成规则常量 |
| `server/internal/sshkeys/sshkeys.go` | 登录会话与 SSH 钥匙快照处理 |
| `server/internal/assetmap/inventory.go`、`engine.go` | 5001/5020 物化与字段清洗 |
| `server/internal/graphqueue/queue.go` | 事件图队列捕获 |
| `proto/agent.proto`、`proto/sensor.proto` | agent/sensor gRPC 契约 |
| `agent/src/collector/mod.rs` | 进程事件组装、启动/退出、容器/指令/登录会话 |
| `agent/src/collector/registry.rs` | 进程注册表、GUID、平凡退出抑制、容器 JSON |
| `agent/src/collector/periodic.rs` | 周期行为折叠与 activity_id 99 汇总 |
| `agent/src/collector/fswatch.rs`、`fswatch_win.rs` | Linux fanotify/inotify、Windows RDCW 文件事件 |
| `agent/src/collector/authwatch.rs`、`authwatch_win.rs` | Linux wtmp/btmp/journald 与 Windows Security/PowerShell 事件 |
| `agent/src/collector/netwatch.rs`、`netwatch_win.rs` | Linux eBPF/Windows ETW 网络连接 4001 |
| `agent/src/collector/dnswatch.rs`、`dnswatch_win.rs` | Linux AF_PACKET/Windows DNS-Client 4003 |
| `agent/src/collector/kmodwatch.rs` | 内核模块加载/卸载 1005 |
| `agent/src/collector/inventory.rs`、`inventory_linux.rs`、`inventory_win.rs`、`hosted.rs`、`local_accounts.rs`、`cloud.rs` | 5001 设备清单、本机账号、容器与云元数据 |
| `agent/src/collector/software.rs` | 5020 软件清单 |
| `agent/src/collector/persistwatch.rs`、`persistwatch_tasks.rs` | Windows 自启动/服务/计划任务/WMI 持久化监控 |
| `agent/src/collector/container.rs`、`sshsession.rs` | 容器识别与健康检查命令、SSH 登录会话对象 |
| `agent/src/spool.rs`、`delivery.rs`、`respond/exec.rs` | 批次落盘/补传、分段上报、EXEC 输出上限 |
| `sensor/src/report.rs` | sensor 攒批上报、方向摆正、压缩开关、`FlowRecord` 组装 |
