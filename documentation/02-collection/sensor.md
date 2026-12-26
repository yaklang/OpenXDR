# 流量探针 sensor

`sensor`（Rust，crate 名 `openxdr-sensor`）是全流量元数据探针，部署在反代网关或交换机镜像口旁，把镜像口或网卡上的流量聚合成会话（五元组流）并提取 DNS/TLS/HTTP 元数据，经 gRPC 批量上报给 server。它**只出会话元数据，不存 PCAP**，抓包、解码、流表、协议识别与上报都在同一进程内完成，入口是 `sensor/src/main.rs`。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：端点采集 agent（`documentation/02-collection/agent.md`）、[事件模型](../01-overview/events.md)、[检测与降噪主链路](../03-detection/pipeline.md)、[安装](../install.md)、[部署与使用手册](../deployment.md)。

## 1. 定位与架构

```
网卡 / 镜像口
   │  每 worker 一个抓包句柄（AF_PACKET 环 / AF_XDP socket / Packet Monitor 会话）
   ▼
worker 线程（N 个，各自持有无锁 FlowTable）
   ├─ decode::decode       以太网/VLAN/IPv4/IPv6/TCP/UDP → Packet
   ├─ FlowTable::update    归一化五元组、方向判定、计数、标志位并集
   ├─ proto_id::probe      客户端/服务端各探一次 DNS/TLS/HTTP
   └─ FlowTable::expire    到期/结束的流 → to_record → try_send（队列满丢弃计数）
   ▼
async_channel 有界队列 REPORT_QUEUE = 65536
   ▼
report::run（tokio 任务）：Register → ReportHealth 定时 + ReportFlows 客户端流
   ▼
server gRPC :8081（SensorService：Register / ReportHealth / ReportFlows / DownloadSensor）
```

- **并行模型**：Linux 下默认 `afpacket`，每个 worker 一个抓包 socket，全部加入同一 FANOUT 组（组 ID 为 `pid | 1`，`sensor/src/main.rs:120`），`PACKET_FANOUT_HASH` 保证同一五元组恒定落到同一 worker，因此每 worker 一张**无锁** `HashMap` 流表（`sensor/src/flow.rs:238`）。worker 数量默认 `min(CPU 数, 8)`（`DEFAULT_MAX_WORKERS = 8`，`sensor/src/main.rs:61-65`），可用 `SENSOR_WORKERS` 调大；每个 worker 的 AF_PACKET 环默认 128 MiB `MAP_LOCKED`，高核宿主机默认不放大以免锁页内存 ENOMEM（`sensor/src/main.rs:59-61`）。
- **解耦上报**：worker 只做 `tx.try_send`（`sensor/src/main.rs:331`），队列满时丢弃会话并计入 `queue_drops`，**绝不阻塞抓包线程**（`sensor/src/main.rs:39-40`、`sensor/src/main.rs:330-334`）。上报任务断线重连期间，队列充当缓冲。
- **Windows**：只有一个后端 `pktmon`，固定 1 个 worker（`sensor/src/main.rs:109-111`），看的是本机自身流量（主机级探针），镜像口全网流量仍需 Linux。
- **AF_XDP**：可选特性 `xdp`（`sensor/Cargo.toml:14`），需 nightly + bpf-linker 编译 XDP 程序；未开该特性时 `SENSOR_BACKEND=afxdp` 会直接报错退出（`sensor/src/main.rs:138-143`）。
- **进程退出**：SIGTERM/SIGINT 或抓包线程全部退出时，停抓包、worker 把在途流 `drain_all` 进队列，最多等 `DRAIN_TIMEOUT = 10s` 推完（`sensor/src/main.rs:57`、`sensor/src/main.rs:186-204`）；抓包线程异常全退以非零码退出，交给 systemd 重启（`sensor/src/main.rs:177-179`）。

## 2. 抓包后端

`capture::Capture` trait 只有两个方法：`poll_batch`（阻塞取一批帧，对每帧回调 `&[u8], ts_ns`，帧切片借用零拷贝）与 `dropped`（累计内核丢包）（`sensor/src/capture/mod.rs:20-26`）。

| 后端 | 机制与常量 | 前提 | 丢包来源 |
|---|---|---|---|
| `afpacket`（Linux 默认） | AF_PACKET v3（TPACKET_V3）mmap 块环，默认 `block_size = 2 MiB × 64 块 = 128 MiB`、`tp_retire_blk_tov = 100 ms`（`sensor/src/capture/afpacket.rs:75-89`）；`MAP_LOCKED` 映射（`sensor/src/capture/afpacket.rs:143-149`）；`PACKET_FANOUT_HASH \| PACKET_FANOUT_FLAG_DEFRAG`（`sensor/src/capture/afpacket.rs:13-20`、`sensor/src/capture/afpacket.rs:169-178`），老内核不支持 DEFRAG 时退回普通哈希并告警 | 任意 Linux；绑定网卡用 `if_nametoindex` + `sockaddr_ll`（`sensor/src/capture/afpacket.rs:362-390`） | `PACKET_STATISTICS` 每次读后清零，探针本地累加成累计 `tp_drops`（`sensor/src/capture/afpacket.rs:253-275`） |
| `afxdp`（`--features xdp`） | 一块 UMEM（默认 `frame_count = 4096`、`frame_size = 2048`，须 2 的幂，`sensor/src/capture/afxdp.rs:81-95`）+ RX/FILL 环；`XDP_USE_NEED_WAKEUP`；只收不发（TX/COMPLETION 建了不用，`sensor/src/capture/afxdp.rs:1-12`）。`poll_batch` 无包时 `poll` 超时 1000 ms（NEED_WAKEUP）或 20 ms（空闲），无硬件时间戳用接收时刻（`sensor/src/capture/afxdp.rs:386-417`） | 需 `--features xdp` + 驱动支持 XDP redirect；worker 号即 `rx_queue_index`，每个 socket 登记进 XSKMAP（`sensor/src/capture/xdp_loader.rs:18-44`、`sensor/ebpf/src/main.rs:16-26`）；XDP 优先 `XdpMode::Driver`，失败退 `Skb`（`sensor/src/capture/xdp_loader.rs:28-34`） | 内核不通过 socket 选项暴露 XDP 丢包，`dropped()` 只返回进程内可见计数（当前恒 0，`sensor/src/capture/afxdp.rs:420-423`） |
| `pktmon`（Windows 唯一） | 系统 Packet Monitor 实时包流 API（`Pktmonapi.dll`，`LoadLibraryExW` 限定 System32，`sensor/src/capture/pktmon.rs:25-39`）；只加网卡类数据源，`truncation_size = 9000`、`buffer_size_multiplier = 10`（`sensor/src/capture/pktmon.rs:52-54`）；回调线程把帧复制进深度 65536 的有界队列，队列满丢弃计数（`sensor/src/capture/pktmon.rs:56`、`sensor/src/capture/pktmon.rs:262-295`）；按 `PktGroupId` 去重（记住最近 4096 个，`sensor/src/capture/pktmon.rs:58`、`sensor/src/capture/pktmon.rs:213-236`）；裸 IP 帧补 14 字节以太网头复用解码器（`sensor/src/capture/pktmon.rs:243-259`） | Windows 11 / Server 2022（2022-06 更新）以上 + 管理员；更老系统 `openxdr-sensor interfaces` 明确报不支持（`sensor/src/capture/pktmon.rs:179-184`）；`SENSOR_IFACE` 空或 `all` 抓所有网卡，否则匹配网卡名或描述（不分大小写） | 队列满丢弃 + PktMon 自报 `missed_write/missed_read`（`sensor/src/capture/pktmon.rs:494-497`） |

- **AF_PACKET 环消费**：`poll_batch` 只在当前块 `block_status & TP_STATUS_USER` 时遍历（`walk_block`，`sensor/src/capture/afpacket.rs:226-251`、`sensor/src/capture/afpacket.rs:284-315`），用后 Release 清零归还并推进 `next_block`；`poll` 报可读但块未 retire 时最多 8 次后返回 0，避免空转饿死老化与统计（`sensor/src/capture/afpacket.rs:198-224`、`sensor/src/capture/afpacket.rs:232-240`）。
- **PktMon 回调**：`on_data` 核对元数据与包偏移落在缓冲内、按不对齐读 `Metadata`、去重、统一以太网帧，然后 `try_send` 进队列，绝不阻塞回调线程（`sensor/src/capture/pktmon.rs:262-295`）；`poll_batch` 最多等 100 ms 并一次最多取 1024 帧（`sensor/src/capture/pktmon.rs:472-492`）。
- **网卡参数**：`SENSOR_IFACE` 默认 Linux `eth0`、Windows `all`（`sensor/src/main.rs:47-51`）；`SENSOR_BACKEND` 只认本平台 `BACKENDS` 列表（Linux `afpacket`/`afxdp`，Windows `pktmon`），否则启动失败（`sensor/src/main.rs:42-46`、`sensor/src/main.rs:124-127`）。

## 3. 解码与协议识别

### 3.1 链路层到传输层（decode.rs）

- 只解 Ethernet →（最多两层 VLAN 0x8100 / QinQ 0x88a8）→ IPv4 / IPv6 → TCP / UDP；ARP 等非 IP 帧、扩展头（IPv6 非 TCP/UDP next header）返回 `None`（`sensor/src/decode.rs:31-49`、`sensor/src/decode.rs:80-105`）。
- IPv4 分片只收首片（`frag_off != 0` 丢弃，`sensor/src/decode.rs:62-66`）；启用 `PACKET_FANOUT_FLAG_DEFRAG` 时由内核重组后再分发。
- LSO/GSO 大包（IPv4 `total_len == 0` 或 IPv6 `payload_len == 0`）按实际抓到长度计算（`sensor/src/decode.rs:68-70`、`sensor/src/decode.rs:91-97`）。
- TCP 取 `data_offset` 后的 payload 与 8 位 flags；UDP 取 8 字节头后的 payload；`frame_len` 为整帧长度（`sensor/src/decode.rs:107-139`）。协议常量 `TCP_FIN/SYN/RST/ACK` 定义在 `sensor/src/decode.rs:14-17`。

### 3.2 协议探测调度（proto_id.rs）

每条流两个方向各探一次：`probed`（客户端方向）与 `probed_server`（服务端方向）分开（`sensor/src/flow.rs:108-112`）。`probe` 先看 53 端口（UDP 直接解析；TCP 53 跳过 2 字节大端长度前缀，非 DNS 载荷继续回落探测，`sensor/src/proto_id.rs:36-53`、`sensor/src/proto_id.rs:90-97`），客户端方向依次试 TLS ClientHello、HTTP 请求头，连续 `MAX_PROBE_PACKETS = 24` 个包都不命中就置 `probed` 不再扫描（`sensor/src/proto_id.rs:54-73`）；服务端方向只进入 TLS 握手重组（`sensor/src/proto_id.rs:75-78`）。`MAX_PROBE_PACKETS = 24` 是为了覆盖 STARTTLS/RDP/CONNECT 代理等先明文后 TLS 的流量（`sensor/src/proto_id.rs:25-27`）。

| 协议 | 触发与解析 | 提取字段 | 边界/不解析 |
|---|---|---|---|
| DNS | 端口 53；按报文 QR 位区分查询/应答（`sensor/src/proto_id.rs:101-126`）；域名支持 RFC 1035 压缩指针，跳转上限 16、名字上限 253（`sensor/src/proto_id.rs:12-15`、`sensor/src/proto_id.rs:346-384`） | 查询名、`rcode`（4 位）、应答段 A/AAAA 地址**至多 4 个**（`MAX_DNS_ANSWERS = 4`，`sensor/src/proto_id.rs:17`、`sensor/src/proto_id.rs:404-452`）；应答中的 question 也用于回填查询名 | 只收 A(1)/AAAA(28)，CNAME/TXT 等跳过（`sensor/src/proto_id.rs:431-443`）；畸形/截断返回 `None` 不置 probed，保证 TCP 53 上的隧道可回落探测（`sensor/src/proto_id.rs:99-126`） |
| TLS ClientHello | record 0x16 且 handshake 0x01（`sensor/src/proto_id.rs:462-532`） | SNI、ALPN 首选协议（`parse_alpn` 取首个可见 ASCII 名，`sensor/src/proto_id.rs:621-633`）、JA3 = md5(版本,密码套件,扩展,椭圆曲线,点格式)（`sensor/src/proto_id.rs:515-531`、`sensor/src/proto_id.rs:636-643`） | GREASE 值按 RFC 8701 剔除（`sensor/src/proto_id.rs:729-745`）；只看单个载荷包，跨段 ClientHello 不重组 |
| TLS ServerHello | 服务端方向重组缓冲中扫描 handshake 0x02（`sensor/src/proto_id.rs:228-253`、`sensor/src/proto_id.rs:556-607`） | JA3S = md5(版本,密码套件,扩展)、选定版本（`tls_version_name` 认 1.0–1.3，`sensor/src/proto_id.rs:609-617`）、ALPN（服务端选定值优先，回填 `tls_alpn`，`sensor/src/proto_id.rs:246-248`）、`supported_versions = 0x0304` 判定 TLS 1.3（`sensor/src/proto_id.rs:589-599`） | 老服务端无扩展块时仍可算 JA3S；TLS 1.3 见 ServerHello 即完成，不等加密证书（`sensor/src/proto_id.rs:249-251`） |
| TLS Certificate | handshake 0x0b，取 `certificate_list` 第一张叶证书（`sensor/src/proto_id.rs:255-268`、`sensor/src/proto_id.rs:328-332`） | 叶证书 subject CN、issuer CN、`self_signed`（subject 与 issuer 原始 DER 相等，启发式非签名验证）、`not_before`/`not_after`（unix 秒） | 仅 TLS ≤1.2 可见（1.3 证书加密传输）；不解析证书链、不验签 |
| HTTP | HTTP/1.x 明文请求首行（9 种方法白名单 `GET/POST/PUT/DELETE/HEAD/OPTIONS/PATCH/TRACE/CONNECT`，`sensor/src/proto_id.rs:722-727`） | URI（截断 512 字符）、`Host`、`User-Agent`（头名大小写不敏感，值上限 512，`sensor/src/proto_id.rs:664-720`） | 只看首包前 4096 字节，无跨包重组；先按 `\r\n\r\n` 切头部，二进制 POST body 不破坏解析；尾部截断头容错忽略；方法/状态码不进上报结构 |
| 其他 | — | — | SSH/SMTP/ICMP 等无实现 |

### 3.3 TLS 服务端握手重组与 x509

- **有界重组**：每条流一个 `tls_hs_buf`，单流上限 `MAX_TLS_HS_BUF = 16 KiB`（`sensor/src/proto_id.rs:22`）；worker 级总预算 `DEFAULT_MAX_TLS_HS_BYTES = 32 MiB`（`sensor/src/flow.rs:135`、`sensor/src/flow.rs:146-201`），因预算打满放弃证书解析的流数计入 `tls_budget_exhausted` 并在状态中上报。只在缓冲为空且载荷以 0x16 开头、首个 handshake 为 ServerHello(2) 或 Certificate(11) 时启动重组（`sensor/src/proto_id.rs:139-150`）；单包完整 TLS 1.3 或 ServerHello+Certificate 先就地扫描，不占预算（`sensor/src/proto_id.rs:152-169`）；看到应用数据 record 0x17、前 24 个服务端包都不像握手或缓冲超限时置 `probed_server`（`sensor/src/proto_id.rs:132-196`、`sensor/src/proto_id.rs:200-224`）。
- **x509 迷你 DER 解析**（`sensor/src/x509.rs`）：手写 DER TLV walker，不引外部 crate；长度只接受定长形式（short form 与 ≤4 字节 long form），不定长判畸形（`sensor/src/x509.rs:28-51`）；要求恰好一个顶层 SEQUENCE（`sensor/src/x509.rs:54-61`）；按 TBSCertificate 顺序跳过 version/serial/signature，取 issuer、validity、subject（`sensor/src/x509.rs:65-107`）；CN 取 OID 2.5.4.3 第一个值（UTF8String/PrintableString/TeletexString，`sensor/src/x509.rs:113-140`）；时间只收带 `Z` 的 UTCTime（YY<50→20YY）与 GeneralizedTime，用 days-from-civil 换算（`sensor/src/x509.rs:144-203`）；任何畸形返回 `None` 不 panic。

### 3.4 只握手标注（`tls_handshake_only`）

`track_tls_client` 只跟客户端方向的 TLS record 头（不重组、不解密）：第一段客户端载荷必须是 ClientHello(0x16 + handshake 1) 才开始跟；逐 record 前进，数类型 23 且长度 ≥ `MIN_DATA_RECORD = 20` 的应用数据 record（`sensor/src/proto_id.rs:28-30`、`sensor/src/proto_id.rs:278-324`）。第一段不是 ClientHello、record 头对不上、跨段或长度超 `MAX_TLS_RECORD = 16 KiB + 2048` 一律置 `lost`，不再下结论（跟丢宁可不报，`sensor/src/flow.rs:76-96`、`sensor/src/proto_id.rs:299-324`）。会话结束时 `data_records <= 1`（TLS 1.3 的加密 Finished 算 1 条）且未 `lost` 记 `handshake_only`（`sensor/src/flow.rs:90-96`）；没见过 ServerHello 时按 TLS 1.2 算，TLS 1.3 的 Finished 会被当成请求，宁可漏标不误标。

## 4. 流表与老化（flow.rs）

- **五元组归一化**：`FlowKey` 按 `(ip, port)` 排序，「小端在前」，双向流量并入同一条流；`forward` 表示本包是 a→b（`sensor/src/flow.rs:12-44`）。
- **方向判定**（`client_is_a`）：纯 SYN 的发送方是客户端，SYN+ACK 的发送方是服务端；否则按端口猜（一端 <1024 或 ≥32768 而另一端不在同一区间，端口小的一侧为服务端，`sensor/src/flow.rs:230-236`），猜不出以首包发送方为客户端（`sensor/src/flow.rs:358-365`）。上报时 `to_record` 按 `client_is_a` 把 src 恒摆成客户端、dst 恒为服务端，使规则写 `dst_endpoint.port` 有意义（`sensor/src/report.rs:39-104`）。
- **计数**：分方向累计包数与字节数（按整帧 `frame_len`），TCP 标志位取并集，分方向记 FIN（`fin_dirs`）以支持半关闭（`sensor/src/flow.rs:385-396`、`sensor/src/flow.rs:125-128`）。
- **导出条件**：TCP 见 RST 或双向 FIN 即 `finished`；否则空闲 `idle_timeout_secs = 30s`、最长生存 `max_lifetime_secs = 300s`；只见单向 FIN 的半关闭流空闲超时缩短为 `HALF_CLOSED_IDLE_NS = 10s`（`sensor/src/flow.rs:130-132`、`sensor/src/flow.rs:204-219`、`sensor/src/flow.rs:257-266`）。每 `sweep_interval_secs = 5s` 全表扫描一次（`sensor/src/flow.rs:402-425`）；无包时 worker 用系统墙钟推进老化时钟，保证静默期 FIN/空闲流按时导出（`sensor/src/main.rs:259-267`、`sensor/src/main.rs:323-325`）。
- **容量与满表回收**：每 worker `max_flows = 1<<20`（100 万条，`sensor/src/flow.rs:262`）。满表时先做一次到期清理（待导出暂存上限 `MAX_PENDING_EXPIRED = 65536`），仍满则驱逐最新的一批空/短连接流（纯 SYN 半开或双向 ≤1 包，一次腾出表的 1/16，`sensor/src/flow.rs:137-142`、`sensor/src/flow.rs:221-227`、`sensor/src/flow.rs:295-331`）；驱逐最新的而非最老的，以保留较早的单包 UDP 证据流。满表回收冷却 `FULL_RECLAIM_COOLDOWN_NS = 1s`（`sensor/src/flow.rs:140-142`、`sensor/src/flow.rs:341-356`）；仍放不下则新包丢弃（返回 `None`，调用方仅跳过协议识别）。`Config` 默认值见 `sensor/src/flow.rs:250-266`。

## 流聚合与上报

- **攒批**：`batches` 从队列取流，满 `BATCH_SIZE = 256` 条或超过 `BATCH_INTERVAL = 2s` 发一批 `FlowBatch { sensor_id, flows, dropped_packets }`；队列关闭时把剩余发完（`sensor/src/report.rs:14-15`、`sensor/src/report.rs:218-252`）。`dropped_packets = kernel_drops + queue_drops`（`sensor/src/health.rs:32-36`）。
- **重连循环**：`report::run` 连接 → `Register` → 若服务端给出升级且队列未关，`upgrade::apply`（120s 超时）成功后返回 `true`；起 `health::report` 任务与 `report_flows` 客户端流；断线 5s 重连（`sensor/src/report.rs:112-170`）。旧 server 不认 `Register`（`Unimplemented`）时照推会话、不报状态（`sensor/src/report.rs:141-144`）。
- **压缩**：`SENSOR_GRPC_COMPRESSION=gzip` 时客户端 `send_compressed` 并 `accept_compressed` gzip，其它值或未设不压；请求与响应共用同一设置（`sensor/src/report.rs:17-37`）。server 侧空导入 `google.golang.org/grpc/encoding/gzip` 以解压（`server/internal/grpcsvc/sensor.go:17-19`）。
- **gRPC 契约**：`proto/sensor.proto:10-18` 定义 `SensorService` 四个 RPC（Register、ReportHealth、ReportFlows 客户端流、DownloadSensor 服务端流）；`FlowRecord` 字段见 `proto/sensor.proto:60-92`，含 `dns_rcode=19`、`dns_answers=20`、`ja3s=21`、`tls_cert_*=22-26`、`tls_handshake_only=27`、`tls_version=28`、`tls_alpn=29`。
- **mTLS**：`tls::connect` 连接超时 15s、HTTP/2 保活 60s/20s、TCP keepalive 60s；`OPENXDR_CA/CERT/KEY` 三个都配才启用 TLS，都没配明文，只配一部分报错（`sensor/src/tls.rs:9-35`）。

## 6. 接入、升级与抓包状态

与 agent 同一套机制（`sensor/src/enroll.rs`、`sensor/src/upgrade.rs`、`sensor/src/health.rs`，server 侧 `server/internal/grpcsvc/sensor_control.go`）。

### 6.1 接入与身份

- **在线接入**：`openxdr-sensor enroll-request <目录>` 本机生成私钥（0600）与 CSR（CN 写 `sensor:<主机名>`），输出含 `kind: "sensor"` 的请求 JSON（`sensor/src/enroll.rs:20-40`）；`enroll-apply` 从 stdin 读 server 应答，校验证书与私钥配对、CA 非空，写入独立 `sensor-identity-<uuid>/`，最后原子 rename 写 `sensor.env`（`sensor/src/enroll.rs:52-97`）。server 侧 `POST /api/enroll/register` 校验令牌用途，探针令牌只能接入探针，证书 CN 前缀 `sensor:`（`server/internal/enroll/enroll.go:63-67`、`server/internal/enroll/enroll.go:156-196`、`server/internal/enroll/http.go:66-96`）。
- **安装**：Linux 脚本 `server/internal/enroll/sensor-install.sh` 要求 HTTPS 控制台地址、root、systemd；不带网卡参数只列网卡退出（`server/internal/enroll/sensor-install.sh:3-39`）；下载 `/api/enroll/sensor/linux-<arch>`、`version` 自检、走 enroll、写 systemd unit（`EnvironmentFile=/etc/openxdr/sensor.env`、`Environment=SENSOR_IFACE=$IFACE`，`server/internal/enroll/sensor-install.sh:59-104`）。Windows 脚本 `server/internal/enroll/sensor-install.ps1` 先跑 `interfaces` 确认实时 API，写 `%ProgramData%\OpenXDR\sensor.env`，以 SYSTEM 计划任务常驻（`server/internal/enroll/sensor-install.ps1:1-21`、`server/internal/enroll/sensor-install.ps1:68-80`）。Windows 启动时自行读取 `sensor.env`，只认 `OPENXDR_`/`SENSOR_` 键，进程环境变量优先（`sensor/src/enroll.rs:99-123`）。
- **证书用途隔离**：gRPC 拦截器在所有 RPC 前核对 `sensor:` 证书不能访问 `AgentService`，`host:` 证书不能访问 `SensorService`（`server/internal/grpcsvc/identity.go:66-77`、`server/internal/grpcsvc/identity.go:79-102`）；探针只能以自己的主机名注册/上报（`sensorHost` 与 `ReportFlows` 的 `sensor_id` 核对，`server/internal/grpcsvc/sensor_control.go:22-30`、`server/internal/grpcsvc/sensor.go:79-81`）。
- **资产归属**：探针挂到同名资产（`assetByHostname`），与 agent 共用一条记录，但版本 `sensor_version`、心跳 `sensor_seen`、抓包状态 `sensor_health`、问题签名 `sensor_problem` 各记各的（`server/ent/schema/asset.go:35-42`、`server/internal/grpcsvc/sensor_control.go:49-57`）。只有探针的主机由探针登记 IP；同机有 agent 时地址以 agent 为准（`server/internal/grpcsvc/sensor_control.go:50-54`）。

### 6.2 自动升级

- 注册时带上二进制 SHA-256、版本、OS/ARCH（`sensor/src/report.rs:195-215`）；server 从 `AGENT_DIST_DIR` 的 `SensorDist` 比对当前哈希，不同则下发 `upgrade_sha256/platform/signature`（`server/internal/grpcsvc/sensor_control.go:61-69`、`server/internal/enroll/dist.go:41-49`）。`AGENT_AUTO_UPGRADE=false` 同时关掉 agent 与 sensor 升级（`server/main.go:1293`）。
- 探针流程（`sensor/src/upgrade.rs:55-77`）：若编译时嵌入发布公钥（`OPENXDR_RELEASE_PUBKEY`），先验 Ed25519 签名（域前缀 `openxdr-sensor-release-v1\0` + 平台 + `\0` + 哈希，`sensor/src/upgrade.rs:23-26`、`sensor/src/upgrade.rs:100-125`；未嵌公钥只校验哈希）→ `DownloadSensor` 分块下载（上限 `MAX_DOWNLOAD_BYTES = 256 MiB`，`sensor/src/upgrade.rs:29`、`sensor/src/upgrade.rs:80-97`）→ 校验 SHA-256 → 新版跑 `version` 自检（10s 超时，遇 ETXTBSY 重试 5 次）→ 旧版留 `.prev`、新版原子覆盖（`sensor/src/upgrade.rs:141-206`）→ 收尾推送在途会话（最多 30s，`sensor/src/report.rs:173-193`）→ 以 `EXIT_UPGRADED = 75` 退出，systemd 拉起新版（`sensor/src/main.rs:174-179`、`sensor/src/upgrade.rs:18`）。任何一步失败继续跑旧版。

### 6.3 抓包状态

- 连接期间每 `INTERVAL = 15s` 上报一次 `ReportHealth`（`sensor/src/health.rs:14`、`sensor/src/health.rs:175-195`）。快照与 agent `collector_health` 同口径：`bootId`、`sequence`、`reportedUnixMs`、`capabilities`（组件只有 `capture`，`path` 为 `后端:网卡`），另带 `iface/backend/workers/workersAlive/packets/flows/kernelDrops/queueDrops/packetRate/flowRate`；`tlsBudgetExhausted` 为 0 时不序列化以兼容旧 server（`sensor/src/health.rs:57-85`、`sensor/src/health.rs:110-171`）。
- **状态判定**：抓包线程全退 `unavailable`；部分线程退出，或某上报间隔内 `dropped * 1000 > (packets + dropped)`（即丢包超过千分之一，`LOSS_PER_MILLE = 1`）为 `degraded`，且丢包后 `LOSS_STICKY = 3600s` 内保持降级（`sensor/src/health.rs:15-18`、`sensor/src/health.rs:126-145`）。
- **server 侧**：`parseSensorHealth` 严格解析（大小 ≤16 KiB、不认识的字段拒绝、字段范围校验，`server/internal/grpcsvc/sensor_control.go:101-115`、`server/internal/grpcsvc/health.go:101-112`）；`ReportHealth` 只写比库里更新的快照（`newerSnapshot`，同启动比序号，`server/internal/grpcsvc/health.go:170-180`），同时刷新 `sensor_seen`，不碰 agent 的 `last_seen`（`server/internal/grpcsvc/sensor_control.go:117-147`）。
- **通知**：`sensorProblems` 判定 `sensor:silent`（快照停更超过 `healthStale = 5 min`）、`sensor:capture:unavailable`、`sensor:capture:degraded`（线程不足或近一小时丢包超过 0.1%），与 agent 采集异常走同一条「主机采集异常」通知、签名分开记（`server/internal/liveness/health.go:21`、`server/internal/liveness/health.go:209-243`、`server/internal/liveness/health.go:246-270`）。

## 7. 与 server 的关系

- **事件生成**：`ReportFlows` 对每批逐条转为 `ingest.Envelope` 发布到事件总线（`server/internal/grpcsvc/sensor.go:108-147`）；`DnsQuery != ""` 时 `class_uid = 4003`（DNS 活动），否则 `4001`（网络活动），`Source = "sensor"`（`server/internal/grpcsvc/sensor.go:30-35`、`server/internal/grpcsvc/sensor.go:119-122`、`server/internal/grpcsvc/sensor.go:134`）。幂等 ID 由 `ingest.StableID(sensor_id, start_ns, end_ns, conn_tuple, raw)` 生成（`server/internal/grpcsvc/sensor.go:130-131`）。
- **资产归属**：按 IP 查非退役资产（30s 缓存，`defaultSensorAssetCacheTTL = 30s`，`server/internal/grpcsvc/sensor.go:34`、`server/internal/grpcsvc/sensor.go:150-199`）：源地址是纳管资产就归源，否则归目的地址（公网打进网关的会话归到网关，`server/internal/grpcsvc/sensor.go:201-209`）；`PartitionKey` 优先用 `asset_id`，否则用源 IP（`server/internal/grpcsvc/sensor.go:126-129`）。资产图谱把「源地址不是本机地址的 sensor 会话」按入站处理（`server/internal/assetmap/links.go:180-182`）。
- **事件体**：`flowRaw` 输出 `activity_id = 6`、`duration_ms`、`connection_info`、`src_endpoint`/`dst_endpoint`、`traffic`、`query`（含 `hostname`/`rcode_id`/`answers[].ip`）、`tls`（`sni/version/alpn/ja3_hash/ja3s_hash/handshake_only/cert{subject,issuer,self_signed,not_before,not_after}`）、`http_request`（`hostname/url.path/user_agent`）（`server/internal/grpcsvc/sensor.go:219-300`）；入库前清洗 NUL 与凭据（`server/internal/grpcsvc/sanitize.go:13-24`）。字段完整定义见[事件模型](../01-overview/events.md)。
- **规则匹配与情报**：Sigma 映射 `network_connection` → 4001、`dns_query`/`dns` → 4003，并支持 `query.hostname`、`http_request.*`、`tls.ja3_hash` 等字段（`server/internal/sigma/engine.go:71-78`、`server/internal/sigma/engine.go:108-130`）；威胁情报按键名递归收集 `ip`/`hostname`/`sni`/`ja3_hash`/`ja3s_hash` 等（`server/internal/intel/store.go:438-442`），因此 DNS 应答 IP、SNI 与 JA3 可直接参与碰撞。检测链路的后续阶段（抑制、去重、告警）见[检测与降噪主链路](../03-detection/pipeline.md)。

## 8. 失败策略、边界与已知限制

| 场景 | 行为 | 依据 |
|---|---|---|
| 上报队列满 | 丢弃会话并计入 `queue_drops`，抓包线程不阻塞；随 `FlowBatch.dropped_packets` 上报，server 记 warn 日志 | `sensor/src/main.rs:330-334`、`server/internal/grpcsvc/sensor.go:98-100` |
| 流表满 | 先到期清理，再驱逐最新空/短连接流（每次 1/16），1s 冷却；仍放不下丢弃新包 | `sensor/src/flow.rs:295-356` |
| TLS 重组超限 | 单流 16 KiB 或 worker 总预算 32 MiB 打满即放弃证书解析并计 `tls_budget_exhausted` | `sensor/src/proto_id.rs:22`、`sensor/src/proto_id.rs:162-176`、`sensor/src/flow.rs:135` |
| 探针失联 | 状态快照停更 >5 分钟报 `sensor:silent`；没有指令通道心跳 | `server/internal/liveness/health.go:21`、`server/internal/liveness/health.go:222-243` |
| 退役主机 | `Register` 拒绝并要求用令牌重新接入；`ReportFlows` 拒绝（没登记过的老探针不拦） | `server/internal/grpcsvc/sensor_control.go:46-48`、`server/internal/grpcsvc/sensor.go:82-97` |
| 抓包后端不匹配 | `SENSOR_BACKEND` 不在本平台列表、或未启用 `xdp` 却选 `afxdp` 直接启动失败 | `sensor/src/main.rs:124-143` |
| 客户端载荷跟丢 | `tls_handshake_only` 保持 false（不知道，不猜） | `sensor/src/flow.rs:76-96` |

**已知限制**：

- 只出会话元数据，无 PCAP、无载荷留存；协议解析只覆盖 DNS / TLS / HTTP/1.x 明文，SSH/SMTP/ICMP 等无实现。
- HTTP 只看首包前 4096 字节，跨包请求头不重组；TLS ClientHello 不跨段重组；DNS 只收 A/AAAA 且至多 4 个，CNAME 不单独输出。
- TLS 1.3 证书加密不可见，只到 SNI/JA3/JA3S/ALPN/版本；x509 自签是 subject/issuer 原始 DER 相等的启发式，不是签名验证；证书链不解析。
- IPv4 非首片在未启用 DEFRAG 的内核上丢弃；IPv6 扩展头不解析；PktMon 截断 9000 字节（大包字节数只计前 9000），裸 IP 帧补的以太网头地址全 0；Windows 上 Packet Monitor 仅 Windows 11 / Server 2022（2022-06 更新）以上可用，更老系统连接与 DNS 可见性靠 agent 的 ETW 采集。
- AF_XDP 仅入向（RX），不暴露内核丢包；AF_PACKET 丢包依赖 `PACKET_STATISTICS`（读取清零后本地累加）。
- 每 worker 一个抓包环（默认 128 MiB `MAP_LOCKED`），worker 上限默认 8；高核宿主机需显式 `SENSOR_WORKERS` 才放大。
- 实机验证覆盖见 [validation/replay 验证矩阵](../../validation/replay/README.md)：sensor TLS 证书元数据跨段重组、`tls.handshake_only` 标注已有实测记录，Windows PktMon 实机测试标 `#[ignore]` 需管理员与支持的 Windows 版本（`sensor/src/capture/pktmon.rs:559-560`）。

## 9. 配置（环境变量）

探针只读环境变量，无配置文件（Windows 启动时另读 `%ProgramData%\OpenXDR\sensor.env`，见 6.1）。

| 变量 | 默认值 | 说明 | 依据 |
|---|---|---|---|
| `OPENXDR_SERVER` | `http://127.0.0.1:8081` | server gRPC 地址（启用 mTLS 时用 `https://`） | `sensor/src/main.rs:107` |
| `SENSOR_IFACE` | Linux `eth0`、Windows `all` | 抓包网卡；Windows 填网卡名或描述里的一段（不分大小写） | `sensor/src/main.rs:47-51,106`、`sensor/src/capture/pktmon.rs:324-376` |
| `SENSOR_BACKEND` | `afpacket`（Linux）/ `pktmon`（Windows） | 抓包后端，只认本平台列表 | `sensor/src/main.rs:42-46,124-127` |
| `SENSOR_WORKERS` | `min(CPU 数, 8)`（Windows 固定 1） | worker 数；afxdp 下即网卡队列数 | `sensor/src/main.rs:59-65,108-116` |
| `SENSOR_GRPC_COMPRESSION` | 空（关闭） | 设为 `gzip` 时上行消息压缩；需先升级 server | `sensor/src/report.rs:17-37`、`documentation/deployment.md:361` |
| `OPENXDR_CA` / `OPENXDR_CERT` / `OPENXDR_KEY` | 空 | mTLS 三件套，必须同时配置，否则启动报错 | `sensor/src/tls.rs:16-32` |
| `OPENXDR_RELEASE_PUBKEY` | 未嵌入 | **编译期** `option_env!` 嵌入的 Ed25519 发布公钥（十六进制），嵌入后只装签过名的安装包 | `sensor/src/upgrade.rs:20-23` |
| `AGENT_DIST_DIR` / `AGENT_AUTO_UPGRADE`（server 侧） | 空 / `true` | 探针安装包分发目录（`openxdr-sensor-<os>-<arch>`）与自动升级开关，与 agent 共用 | `server/main.go:1291-1293`、`server/internal/enroll/dist.go:41-49` |

## 10. 源码地图

| 路径 | 职责 |
|---|---|
| `sensor/src/main.rs` | CLI（`version`/`interfaces`/`enroll-request`/`enroll-apply`）、环境变量、worker 线程、老化时钟、退出与 drain |
| `sensor/src/capture/mod.rs` | `Capture` trait 与后端模块选择 |
| `sensor/src/capture/afpacket.rs` | AF_PACKET v3 抓包环、FANOUT 组、块遍历、`PACKET_STATISTICS` |
| `sensor/src/capture/afxdp.rs` | AF_XDP UMEM + RX/FILL 环、`poll` 与 NEED_WAKEUP |
| `sensor/src/capture/xdp_loader.rs` | 加载 XDP 程序、注册 socket 到 XSKMAP |
| `sensor/src/capture/pktmon.rs` | Windows Packet Monitor 实时流、去重、裸 IP 补以太网头、有界队列 |
| `sensor/ebpf/src/main.rs` | XDP 重定向程序 `openxdr_redirect`（按 `rx_queue_index` redirect，否则 `XDP_PASS`） |
| `sensor/src/decode.rs` | Ethernet/VLAN/QinQ/IPv4/IPv6/TCP/UDP 零拷贝解码 |
| `sensor/src/flow.rs` | `FlowKey`/`Flow`/`FlowTable`、方向判定、老化、满表回收、`TlsBufBudget`、`TlsClient` |
| `sensor/src/proto_id.rs` | DNS/TLS/HTTP 探测、JA3/JA3S/ALPN、服务端握手重组、`tls_handshake_only` 跟踪 |
| `sensor/src/x509.rs` | 迷你 DER 解析：CN、自签启发式、有效期 |
| `sensor/src/report.rs` | `FlowRecord` 构造（方向摆正）、攒批、重连、gzip、Register、升级触发 |
| `sensor/src/health.rs` | 抓包状态快照、丢包降级判定、`ReportHealth` 循环 |
| `sensor/src/enroll.rs` | `enroll-request`/`enroll-apply`、`sensor.env`、Windows env 文件加载 |
| `sensor/src/upgrade.rs` | 发布签名验签、下载、哈希校验、自检、原子替换与回滚 |
| `sensor/src/tls.rs` | mTLS 通道（三个变量必须同时配置） |
| `proto/sensor.proto` | `SensorService` 契约与 `FlowBatch`/`FlowRecord` |
| `server/internal/grpcsvc/sensor.go` | `ReportFlows`、资产归属、`flowRaw` 事件体、4001/4003 判定 |
| `server/internal/grpcsvc/sensor_control.go` | `Register`、`DownloadSensor`、`ReportHealth`、快照校验与 `sensorHost` |
| `server/internal/grpcsvc/identity.go` | `sensor:<主机名>` 证书身份与用途隔离拦截器 |
| `server/internal/grpcsvc/health.go` | 快照头校验、`newerSnapshot` |
| `server/internal/liveness/health.go` | `sensorProblems` 与 `sweepSensorHealth` 通知 |
| `server/internal/enroll/dist.go` | `SensorDist`（linux-amd64 / linux-arm64 / windows-amd64）与签名 |
| `server/internal/enroll/sensor-install.sh` / `sensor-install.ps1` | Linux / Windows 一键安装脚本 |
