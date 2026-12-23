# 采集与接入

`02-collection` 讲“数据怎么进入 OpenXDR”：受管主机上的端点采集 agent、旁路流量探针 sensor、主机在线接入与 SSH 纳管、外部 Suricata 告警的接入，以及它们与 server gRPC / HTTP 入口之间的契约。采集端在本地归一化为 OCSF 风格 JSON 后经 gRPC（默认 `:8081`，`server/main.go:1245`）上报，server 侧入口从 `server/internal/grpcsvc/` 进入检测主链路（`server/internal/ingest/processor.go:100`）；事件字段与 class_uid 见 [事件模型参考](../01-overview/events.md)，接入后的处理见 [检测与降噪主链路](../03-detection/pipeline.md)。

> 基线：v0.7.0（2026-12-16），以当前代码为准。返回 [文档总索引](../README.md)。

## 本节文档

| 文档 | 讲什么 | 什么时候读 |
|---|---|---|
| [agent.md](agent.md) | 端点采集 agent（`openxdr-agent`）：模块树、注册与上报（delivery/spool）、健康/状态/升级、指令通道与 Ed25519 验签、Linux 三级降级链（eBPF → netlink → 轮询）与文件/登录/网络/DNS/内核模块/清单采集、Windows ETW/安全日志/持久化点、配置开关全表、主机资源指标、响应面概览 | 改 `agent/`；评估采集覆盖面；排查 agent 上报或指令执行 |
| [sensor.md](sensor.md) | 流量探针 sensor（`openxdr-sensor`）：AF_PACKET / AF_XDP / Packet Monitor 抓包后端、无锁流表与老化、DNS/TLS/JA3/JA3S/HTTP/证书（x509）解析、上报压缩与队列丢弃、抓包状态 | 改 `sensor/`；评估全流量元数据覆盖面；排查探针丢包或协议识别 |
| [enrollment.md](enrollment.md) | 主机在线接入、文档导入与 SSH 纳管：enroll 令牌与一行安装、mTLS 证书签发与 CN `host:`/`sensor:` 主机绑定、安装包分发与发布签名；hostimport 文档解析与凭据 Vault 加密；sshkeys 授权钥匙盘点、认领与移除审批 | 纳管主机或探针；导入含密码/私钥的运维文档；处理 SSH 授权钥匙变更 |
| [suricata.md](suricata.md) | Suricata EVE `alert` 接入：到 OCSF 事件的映射（`suricata:<gid>:<sid>`、severity、conn_tuple）、来源密钥与组/资产归属、幂等与重传、`/api/integration/v1/suricata/events`、`cmd/suricata-import` 批量导入 | 接入外部网络检测告警；排查 EVE 事件未入库或归属错误 |

## 阅读顺序建议

- **部署/纳管一批主机**：[安装](../install.md) → [enrollment.md](enrollment.md)（令牌、安装脚本、证书）→ [agent.md](agent.md)（采集开关与降级链）→ [部署与使用手册：日志接入](../deployment.md#日志接入)（syslog 接入）。
- **评估或修改端点采集**：[agent.md](agent.md) 的 Linux/Windows 采集路径与配置开关全表 → [事件模型参考](../01-overview/events.md) 核对字段 → [检测与降噪主链路](../03-detection/pipeline.md) 看事件如何被规则与情报消费。
- **改流量探针或查流量元数据**：[sensor.md](sensor.md)（抓包后端、流表、协议解析）→ [事件模型参考](../01-overview/events.md) 的 flow 记录 → [检测与降噪主链路](../03-detection/pipeline.md)。
- **接入外部告警**：[suricata.md](suricata.md) → [外部系统集成](../07-platform/integrations.md)（集成 Token、`suricata:write` scope 与 flow 输入）。
- **写规则或查事件**：本分部只需确认输入字段；规则见 [Sigma 规则引擎与规则体系](../03-detection/sigma.md)，查询见 [REST API 参考](../07-platform/api.md)。

## 边界与相邻分部

- 本分部只写“采集端与接入入口”：采集机制、接入协议、注册/证书、事件生成与上报、外部告警与文档导入；**不写**检测规则、去重/抑制、关联、研判与结案。
- 事件进入 server 后的处理见 [03-detection — 检测、降噪与研判](../03-detection/README.md)；事件 schema、class_uid 与 gRPC 契约见 [01-overview — 总览](../01-overview/README.md)。
- agent 响应指令（隔离、结束进程、封禁、文件隔离、exec 等）的完整机制见 [05-response — 响应与处置](../05-response/README.md)；本分部只写指令通道与签名。
- SSH 授权钥匙、登录归一化与全局身份图见 [06-assets — 资产、身份、漏洞与变更](../06-assets/README.md)；hostimport 的凭据加密与 SSH 纳管入口仍在本分部。
- 集成 Token、`/api/integration/v1/` 全端点与 flowinput 见 [07-platform — 平台、接口与运维](../07-platform/README.md)；syslog 部署与端口见 [部署与使用手册](../deployment.md)；agent exec 的审批闸门见 [04-ai — AI 运行时与自治](../04-ai/README.md)。

## 相关链接

- [文档总索引](../README.md)
- [安装](../install.md) · [部署与使用手册](../deployment.md)
- [系统架构总览](../01-overview/architecture.md) · [事件模型参考](../01-overview/events.md) · [术语与速查](../01-overview/glossary.md)

## 源码地图

本域源码地图（路径 → 职责）：

| 路径 | 职责 |
|---|---|
| `agent/src/main.rs` | agent 入口：子命令、注册/重连主循环、采集任务生命周期、指令通道（`agent/src/main.rs:36`） |
| `agent/src/collector/` | Linux/Windows 采集器与降级链（进程、文件、认证、网络、DNS、持久化点、清单、容器、活性）；对外单一事件 channel（`agent/src/collector/mod.rs:119`） |
| `agent/src/delivery.rs`、`agent/src/spool.rs` | 内存队列、本地落盘批次、分段上报与确认删除 |
| `agent/src/respond/` | 响应指令执行（结束进程/隔离/封禁/文件隔离/账号/exec/执行拦截/卸载）与 Ed25519 验签 |
| `agent/src/enroll.rs`、`tls.rs`、`upgrade.rs`、`health.rs`、`status.rs` | CSR 接入与 `agent.env`、mTLS、自动升级、健康快照、本机只读状态端点 |
| `agent/src/process_identity.rs`、`receipts.rs`、`stop.rs`、`tray/` | 进程身份绑定、指令回执、停止排空、托盘 `openxdr-tray` |
| `sensor/src/capture/` | 抓包后端：`afpacket.rs`、`afxdp.rs`、`pktmon.rs`、`mod.rs`、`xdp_loader.rs` |
| `sensor/src/decode.rs`、`proto_id.rs`、`x509.rs` | 链路/传输层解码、DNS/TLS/HTTP 协议探测、迷你 DER 证书解析 |
| `sensor/src/flow.rs`、`report.rs`、`main.rs` | 无锁流表与老化（`sensor/src/flow.rs:238`）、上报队列与 gRPC 流、worker/后端选择（`sensor/src/main.rs:109`、`sensor/src/main.rs:124`） |
| `proto/agent.proto`、`proto/sensor.proto` | gRPC 契约：`AgentService`（`proto/agent.proto:9-24`）、`SensorService`（`proto/sensor.proto:10-18`）；Go 生成物在 `server/pb/` |
| `server/internal/grpcsvc/` | gRPC 接入：注册、事件/流上报、健康、SSH keys、升级下载、指令通道、TLS 与身份绑定（`server/internal/grpcsvc/tls.go:16`） |
| `server/internal/enroll/` | 接入令牌、CSR 签发 mTLS 证书（`server/internal/enroll/enroll.go:177`）、免登录 `/api/enroll/`（`server/internal/enroll/http.go:36`）、内嵌安装/卸载脚本与安装包分发（`server/internal/enroll/dist.go:63`） |
| `server/internal/hostimport/` | 运维文档解析与预览/提交、凭据加密 Vault（HKDF-SHA256 派生与封装，`server/internal/hostimport/vault.go:41`）、SSH 纳管 |
| `server/internal/sshkeys/` | SSH 授权钥匙快照物化、认领、移除提议与审批、登录记录交叉比对（`server/internal/sshkeys/sshkeys.go:176`） |
| `server/internal/suricata/`、`server/internal/integration/` | EVE alert 解析与映射（`server/internal/suricata/eve.go:120`）、256 KiB 限流与 202 语义（`server/internal/suricata/http.go:11`）；集成 Token 鉴权与 `POST /api/integration/v1/suricata/events`（`server/internal/integration/service.go:280`） |
| `server/internal/ingest/` | 事件信封、流/Suricata 归一化与检测主链路入口（`server/internal/ingest/processor.go:100`） |
| `server/internal/syslog/`、`server/internal/flowinput/` | syslog（UDP+TCP）接入与受信转发器解析（`server/internal/syslog/server.go:58`）；ntopng/nProbe flow 输入归一化 |
| `server/cmd/suricata-import/`、`server/cmd/gencerts/`、`server/cmd/signrelease/` | Suricata 批量导入、mTLS/指令签名密钥签发、发布包签名 |
| `deploy/install/` | 一键安装脚本 `install.sh`、编排文件与 `docker-compose.syslog.yml`、`RELEASE_NOTES.md` |
