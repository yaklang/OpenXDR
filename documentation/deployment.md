# 部署与使用手册

从单机试用到接入主机、开启检测与处置的完整操作手册：部署形态、首次配置、主机与日志接入、情报与抑制、响应处置、mTLS、全部配置变量、外部集成 API 与独立服务启动。设计原理见 [系统架构总览](01-overview/architecture.md) 与 [服务端运行时](01-overview/runtime.md)，一行安装的逐步核对见 [安装](install.md)，跨宿主机高可用见 [高可用部署](../deploy/ha/README.md)。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[安装](install.md)、[主机在线接入](02-collection/enrollment.md)、[检测与降噪主链路](03-detection/pipeline.md)、[AI 运行时](04-ai/runtime.md)、[自主响应与响应处置](05-response/autonomous-response.md)、[队列、集群与可观测性](07-platform/cluster.md)、[外部系统集成](07-platform/integrations.md)、[REST API 参考](07-platform/api.md)、[文档索引](README.md)。

## 1. 部署形态与初始配置

### 1.1 三种部署形态

| 形态 | 入口 | 对外端口 | 适用场景 |
|---|---|---|---|
| 源码/开发编排 | [docker-compose.yml](../docker-compose.yml) | 5173（web）、8080（REST）、8081（gRPC） | 本地试用、改代码 |
| 一行安装（生产单机） | `deploy/install/install.sh` 生成 `.env` 与 Caddyfile | 80 / 443（Caddy 控制台 HTTPS）、8081（mTLS gRPC） | 生产单机，见 [安装](install.md) |
| 跨宿主机 HA | [docker-compose.ha-node.yml](../docker-compose.ha-node.yml) + [deploy/ha](../deploy/ha/README.md) | VIP 443 / 8081（Keepalived 漂移） | 双节点 + witness，见 [高可用部署](../deploy/ha/README.md) |

根编排 `docker-compose.yml` 的服务与端口（`./docker-compose.yml:7-204`）：

| 服务 | 镜像 / 构建 | 端口与网络 | 关键卷 | 依据 |
|---|---|---|---|---|
| `nats` | `nats:2.11-alpine`，配置 `deploy/nats.conf` | 仅 `127.0.0.1:8222` 监控端口对外 | `natsdata`、只读 `deploy/nats.conf` | `./docker-compose.yml:8-17` |
| `postgres` | `postgres:16-alpine` | 容器网络内 5432，不映射宿主 | `pgdata` | `./docker-compose.yml:19-31` |
| `server` | `server/Dockerfile`（仓库根为构建上下文） | 映射 8080、8081；`stop_grace_period: 30s` | `rules`、`tasks`、`certs`、`dist` 只读；`deception-control`；`solarisdata` | `./docker-compose.yml:33-160` |
| `deception` | `integrations/dygk/Dockerfile`，`profiles: [dygk]` | `${DYGK_BIND_IP:-127.0.0.1}:${DYGK_PORT_RANGE:-18080-18179}` | `deception-control`、`deception-data` | `./docker-compose.yml:162-190` |
| `web` | `./web` | 5173→80；`depends_on` server `restart: true` | — | `./docker-compose.yml:192-204` |

`deploy/nats.conf` 设置 `max_payload: 4MB`、JetStream `max_file_store: 20GB`（与默认 `QUEUE_MAX_BYTES_GB=20` 对齐，避免重启时按空闲空间重算上限而拒绝恢复事件流）与 `sync_interval: 1s`（每秒落盘，断电最多丢 1 秒已确认事件，`deploy/nats.conf:1-12`）；HA 与生产队列细节见 [队列、集群与可观测性](07-platform/cluster.md)。

### 1.2 首次启动与 `.env`

```bash
# 启动 JetStream + Postgres + server + web
docker compose up -d
# 界面: http://localhost:5173   API: http://localhost:8080   gRPC 接入: 8081
```

数据库表由 server 启动时自动创建（`client.Schema.Create` + 各模块 `EnsureSchema`），无需手动迁移；`events` 按天分区由 `eventpart` 维护，见 [events 按天分区](07-platform/partitioning.md)。

- **`HOST_CREDENTIAL_KEY`**：AES-256-GCM 主密钥（base64 32 字节），用于加密控制台保存的模型/情报密钥、主机导入凭据，并派生集成 API 游标密钥（`server/main.go:841`、`server/main.go:1588`）。根编排默认空（`./docker-compose.yml:143`），为空时控制台存不了密钥、集成 API 返回 503；HA 各节点必须一致。生成：`echo "HOST_CREDENTIAL_KEY=$(openssl rand -base64 32)" >> .env`，丢失后已加密数据无法解密。改完执行**不带服务名**的 `docker compose up -d`（web 的 nginx 只在启动时解析一次 server，`./docker-compose.yml:198`）。一行安装脚本自动生成（`deploy/install/install.sh:133`）。
- **`ADMIN_PASSWORD`**：首次启动 `auth.Bootstrap` 创建 `admin`；未配置则随机生成并打印在日志（`server/internal/auth/auth.go:160-189`），`docker compose logs server | grep admin` 查看。角色三档：admin / analyst / viewer（`server/internal/auth/auth.go:197-205`）。
- **告警通知**：admin 在控制台「系统设置 → 通知」配置，或首次部署用 `WEBHOOK_URL` / `WEBHOOK_FORMAT` / `WEBHOOK_LINK_BASE` / `WEBHOOK_MIN_SEVERITY`（`server/main.go:1070-1073`）。支持 generic / dingtalk / feishu / wecom（`server/internal/notify/notify.go:528-540`）。即时事件逐条推送，同一规则命中的不同事件也分别发送。平台模型断服期间不等研判，无结论的事件仅高危及以上即时推送。其余需要人工查看的事件合入每日 09:00（`DISPLAY_TZ`）的日报。详见[通知判定与每日汇总](03-detection/notify.md)。
- **通知看门狗**：`GET /api/notify/health`（viewer 可读，积压按用户可见范围计，`server/internal/api/notifyhealth.go:11-25`）返回 `status`（ok / unconfigured / failing）、`pendingIncidents`、`consecutiveFailures`、`lastSuccessAt`、`lastFailureAt`、`lastError`；创建超过 15 分钟仍未推送的需人工处理事件计入积压（`server/internal/notify/health.go:30`）。发送结果分档存入 `notify.health` 与 `notify.daily`，连续失败数取较大值；发送测试不计；换地址或格式清零连续失败。指标 `openxdr_notify_configured`、`openxdr_notify_pending_incidents`、`openxdr_notify_consecutive_failures`、`openxdr_notify_last_success_timestamp_seconds`（`server/internal/notify/health.go:197-216`）。格式与阈值见 [通知与待复核汇总](03-detection/notify.md)。
- **AI 研判**：不配 `AI_MODEL` 只做规则告警与关联；`AI_MODEL=qwen3` 接本机 Ollama（默认 `http://localhost:11434/v1`，`server/main.go:900`；根编排默认 `http://host.docker.internal:11434/v1`，`./docker-compose.yml:60`）。任意 OpenAI 兼容端点用 `AI_BASE_URL` / `AI_API_KEY` / `AI_PROTOCOL` / `AI_TIMEOUT_SECONDS`。`AI_*`、`PI_MODEL`、`VT_API_KEY`、`THREATBOOK_API_KEY` 等控制台保存后以控制台为准（`server/main.go:879-905`）。内网推理服务注意 `NO_PROXY`：`AI_USE_ENV_PROXY` 默认 `false`，默认不走 `HTTP_PROXY`（`server/main.go:796`）。

### 1.3 一行安装与 HA 简述

一行安装（`deploy/install/install.sh`）完成：检查 Docker/端口（80、443、8081）→ 下载该版本编排与 `nats.conf` → 生成 `POSTGRES_PASSWORD`、`ADMIN_PASSWORD`、`HOST_CREDENTIAL_KEY` 写入 `.env`（权限 600，已有值保留，`deploy/install/install.sh:125-136`）→ 拉镜像 → `openxdr-gencerts` 签发 CA、server 证书与 `command-signing.key` → 生成 Caddyfile → 启动并等 `/readyz`。变量 `OPENXDR_DIR`（默认 `/opt/openxdr`）、`OPENXDR_VERSION`、`OPENXDR_TLS`（`acme` / `internal`）、`OPENXDR_EMAIL`、`OPENXDR_BASE_URL`（`deploy/install/install.sh:11-22`、`deploy/install/install.sh:65-80`）。安装编排只对外开 80/443/8081（`deploy/install/docker-compose.yml:2`），`TRUSTED_PROXIES` 固定为 `172.31.250.0/24`（`deploy/install/docker-compose.yml:73`）。

HA 拓扑（双 PVE + witness）见 [高可用部署](../deploy/ha/README.md)、[备份与恢复](../deploy/ha/backup-recovery.md) 与 [队列、集群与可观测性](07-platform/cluster.md)：Patroni 管两节点 PostgreSQL 16、HAProxy 只转发 primary、三节点 NATS JetStream（`QUEUE_REPLICAS=3`）、Keepalived 以 `/readyz` 持有 VIP。`docker-compose.cluster.yml` 为单机多进程集群编排（`QUEUE_REPLICAS: 3`，`./docker-compose.cluster.yml:20-22`）。

## 2. 接入主机

### 2.1 在线接入与令牌

控制台「资产 → 添加主机」选组生成令牌与安装命令（`POST /api/enroll-tokens`，`server/internal/api/enrolltokens.go:74`）：

```bash
# Linux（root）
curl -fsSL https://<控制台>/api/enroll/install.sh | sudo sh -s -- https://<控制台> <接入令牌>
# Windows（管理员 PowerShell）
& ([scriptblock]::Create((irm https://<控制台>/api/enroll/install.ps1))) https://<控制台> <接入令牌>
```

- **HTTPS 强制**：脚本拒绝非 HTTPS 地址（`server/internal/enroll/install.sh:9-12`），脚本、二进制与令牌都经该地址传输。
- **令牌**：只存哈希，按组签发，默认 7 天、最长 30 天（`MaxTTL = 30 * 24h`，`server/internal/enroll/enroll.go:45`），可撤销；分 agent / sensor 两种用途（`server/internal/enroll/enroll.go:58-67`），用途不符报 `ErrKind`。已有在线 agent 或探针的同名主机不能重复接入，令牌不能改组（`server/internal/enroll/enroll.go:53-56`）。
- **证书**：私钥本机生成，server 只签 CSR；agent 证书 CN `host:<主机名>`、sensor 为 `sensor:<主机名>`，两种证书互不通用（`server/internal/enroll/enroll.go:5-7`、`server/internal/enroll/enroll.go:66-67`）。证书有效期 10 年（`server/internal/enroll/enroll.go:48`）。
- **server 启用条件**：`ENROLL_GRPC_URL`（写进 agent 配置的 gRPC 地址）；开 mTLS 时还要 `TLS_CA_KEY_FILE` 签发；`TLS_CA_FILE` 可为多 CA 信任包，签发用与私钥配对的那张（`server/internal/enroll/enroll.go:87-102`、`server/internal/enroll/enroll.go:104-112`）。
- **安装包**：`AGENT_DIST_DIR` 放 `openxdr-agent-linux-{amd64,arm64}`、`openxdr-agent-windows-amd64.exe`、`openxdr-sensor-linux-{amd64,arm64}`（官方镜像内置，`server/Dockerfile:53-55`）；`GET /api/enroll/agent/{platform}`、`/sensor/{platform}`、`/tray/{platform}`（`server/internal/enroll/http.go:63-65`）。安装包旁的 `<文件名>.sig` 为发布签名，见 [主机在线接入](02-collection/enrollment.md#安装包发布签名)。
- **自动升级**：在线 agent/sensor 与分发目录哈希不同即经已认证 gRPC 下载、校验、自检后替换并重启，旧版保留 `openxdr-agent.prev` / `openxdr-sensor.prev`；`AGENT_AUTO_UPGRADE=false` 同时关闭两者（`server/main.go:1319-1320`）。
- **探针**：平台管理员签发 sensor 令牌（组 admin 不可签），`curl -fsSL <控制台>/api/enroll/sensor-install.sh | sudo sh -s -- <控制台> <令牌> <抓包网卡>`；不带网卡只列网卡。细节见 [安装 · 放一台流量探针（可选）](install.md#放一台流量探针可选) 与 [流量探针](02-collection/sensor.md)。

### 2.2 手工构建与采集方式

```bash
# 端点 agent（Linux 需 root 才能用 eBPF，否则自动回落轮询采集）
cd agent && cargo build --release
sudo OPENXDR_SERVER=http://<server>:8081 ./target/release/openxdr-agent

# 流量探针（需 root；生产用在线接入）
cd sensor && cargo build --release
sudo env SENSOR_IFACE=eth0 OPENXDR_SERVER=http://<server>:8081 ./target/release/openxdr-sensor
```

- agent 默认服务器 `http://127.0.0.1:8081`（`agent/src/main.rs:76`），sensor 同（`sensor/src/main.rs:107`）；`/etc/openxdr/agent.env` 由 agent 自行读取，进程环境变量优先（`agent/src/enroll.rs:112-135`）。
- 采集层次：eBPF tracepoint（`--features ebpf`）→ netlink proc connector → Windows ETW → 进程表轮询；文件 fanotify/inotify、Windows ReadDirectoryChangesW、注册表/服务/计划任务快照 diff、wtmp/btmp、Windows Security 日志并行。容器或 WSL2 中 netlink 不可用，agent 主动退回轮询（`agent/src/collector`，详见 [端点采集 agent](02-collection/agent.md)）。
- sensor 后端 `SENSOR_BACKEND`：`afpacket`（默认，AF_PACKET v3 + FANOUT）或 `afxdp`（需 `--features xdp`、驱动支持，仅入向）；Windows 仅 `pktmon`（`sensor/src/main.rs:44-48`、`sensor/src/main.rs:124-126`）。`SENSOR_WORKERS` 默认取 CPU 数并夹在 1–8（`sensor/src/main.rs:61-65`、`sensor/src/main.rs:112-115`）；`SENSOR_GRPC_COMPRESSION=gzip` 开启上行压缩（`sensor/src/report.rs:17-22`）。
- 可选特性需 nightly：`rustup toolchain install nightly --component rust-src && cargo +nightly install bpf-linker`，然后 `--features ebpf`（agent）/ `--features xdp`（sensor）；Linux 执行拦截另需 `--features execblock`。

### 2.3 受管主机状态与按主机配置

- 本机只读状态端点：Linux `/run/openxdr-agent.sock`、Windows `\\.\pipe\openxdr-agent`（`agent/src/status_proto.rs:12-14`），只写一行 JSON 后关闭，只含版本、最近联系时间、采集状态、隔离状态（`agent/src/status_proto.rs:24-33`）；`openxdr-agent status` 退出码 0 正常 / 1 需留意 / 2 要紧（`agent/src/status.rs:252-260`）。
- agent 启动时写 `/etc/profile.d/openxdr-agent.sh` 并布置托盘自启（`agent/src/status.rs:292-336`）；`openxdr-tray` 不随 agent 自动升级。
- 按主机采集配置：`PUT /api/assets/{id}/config`（body 如 `{"fileWatchDirs": ["/srv/app"], "collectAuth": false}`），随 agent 下次注册生效；坏配置退回内置默认（见 [端点采集 agent](02-collection/agent.md)）。
- 卸载 agent：平台连得上时用 `POST /api/assets/{id}/uninstall`（需 `RESPONSE_ENABLED=true`）；平台连不上用本机 `/usr/local/bin/openxdr-agent-uninstall` 或 `GET /api/enroll/uninstall.sh`（`server/internal/enroll/http.go:55-61`），步骤见 [安装](install.md)。

## 日志接入

server 内置 syslog 接收（同端口 UDP + TCP，RFC3164 与 RFC5424 均支持），配置 `SYSLOG_ADDR` 启用（`server/main.go:1285-1292`、`server/internal/syslog/server.go:72-81`）。根编排叠加 `docker-compose.syslog.yml`：

```bash
# 仓库部署：容器内监听 5514，宿主机默认映射 514（TCP + UDP）；冲突时在 .env 设 SYSLOG_PORT
docker compose -f docker-compose.yml -f docker-compose.syslog.yml up -d
# 一行安装：安装目录下载同版本 docker-compose.syslog.yml 后同样用两个 -f
# 被监控主机转发
echo '*.* @<server>:514' >> /etc/rsyslog.conf && systemctl restart rsyslog
```

- **端口与容器**：容器以非 root uid 10001 运行，监听 `:5514`（`./docker-compose.syslog.yml:5-9`、`server/Dockerfile:40`）；旧版默认映射宿主机 1514，升级后改指 514 或设 `SYSLOG_PORT=1514`。`@@` 为 TCP，`@` 为 UDP。安装编排的 `docker-compose.syslog.yml` 同时透传 `SYSLOG_TRUSTED_RELAYS`（`deploy/install/docker-compose.syslog.yml:6-11`）。
- **归属规则**（`resolveAsset`，`server/internal/syslog/server.go:313-336`）：源 IP 是已登记资产且非受信转发器 → 归它，报文 hostname 不作数；源 IP 是受信转发器或未命中资产 → 按 hostname 匹配；都对不上归入未归属 incident（`server/internal/syslog/server.go:254-260`）。转发器本身也是资产（装了 agent）时必须写进 `SYSLOG_TRUSTED_RELAYS`（逗号分隔 IP/CIDR，`server/internal/syslog/server.go:339-360`）；格式错误 server 拒绝启动（`server/main.go:1285-1287`）。受信转发器发来的报文可自称任何 hostname。
- **事件与规则**：事件 `class_uid=100001`（私有段，`ClassApplicationActivity`，`server/internal/syslog/server.go:25-27`），`source="syslog"`；规则用 `logsource.category: application`，示例见 `rules/lnx_ssh_auth_failure.yml`。syslog 不认证发送方，事件照常检测与关联，但不作内部横向喷洒的证据。同主机重复日志只留一行告警并计数（见 [事件模型参考](01-overview/events.md)）。
- **状态接口**：`GET /api/ingestion/syslog` 仅 admin 可读（`server/internal/api/ingestion.go:9-19`），返回 `address`、`udpListening`、`tcpListening`、`udpError`、`tcpError`、`received`、`dropped`、`published`、`failed`、`unassigned`、`lastReceived`（`server/internal/syslog/status.go:9-21`）。计数自节点启动累计、集群不合并；`published` 仅表示成功入队。
- **边界与限制**：单条报文上限 64 KiB，超出截断（`server/internal/syslog/server.go:30`）；接收队列 4096，满时丢弃不阻塞收包（`server/internal/syslog/server.go:77`、`server/internal/syslog/status.go:50-61`）；TCP 最多 256 连接、空闲 2 分钟断开（`server/internal/syslog/server.go:34-37`）；TCP 使用换行分帧，**不支持 TLS Syslog 与 RFC6587 octet-counting**；资产索引缓存 30 秒，查库失败保留旧缓存（`server/internal/syslog/server.go:38`、`server/internal/syslog/server.go:263-310`）。

### ntopng / nProbe 流量

控制台「产品对接」启用 `flows:write` 并唯一绑定组，签发 Token 后通过 HTTPS 导入标签式 JSON，无需新增监听端口（`POST /api/integration/v1/...`，见 [外部系统集成](07-platform/integrations.md) 与 [流量接入说明](../integrations/flows/README.md)）。支持 IPv4/IPv6、协议、端口、首包时间与双向计数；归属与检索边界见 `integrations/flows/README.md`。Suricata EVE 接入见 [Suricata EVE 告警接入](02-collection/suricata.md)。

## 3. 威胁情报

### 3.1 微步在线按需 IP 分析

「系统设置 → 外部情报查询」填写 Key（或 `THREATBOOK_API_KEY`，`server/main.go:904`），「威胁情报」输入公网 IPv4/IPv6；接口 `POST /api/intel/threatbook/lookup` 需 analyst 或 admin（`server/internal/api/threatbook.go:15-53`）。调用 `https://api.threatbook.cn/v3/ip/query`（POST 表单、禁止重定向，`server/internal/threatbook/client.go:59`）；内网、回环、链路本地与保留地址不发送（`server/internal/threatbook/client.go:21-33`）。成功结果缓存 24 小时（`server/internal/threatbook/client.go:106`）；额度跨节点共享，UTC 分钟/日重置，先预留、失败也计费（`server/internal/threatbook/service.go:28-41`）；429/业务错误不缓存、不记安全；缓存保留 2 天（`server/internal/threatbook/service.go:107`）。额度 `THREATBOOK_PER_MINUTE=5`、`THREATBOOK_PER_DAY=100`（`server/main.go:367`；控制台「运行参数」可改），0 或负拒绝查询。查询与失败落审计；不因供应商标签直接新增检测或触发处置。

### 3.2 VirusTotal 文件报告查询与集中 AV 扫描

- **VirusTotal 文件查询**：「系统设置 → 外部情报查询」填 `VT_API_KEY`（或 `vtKey`），「威胁情报」页输入 32/40/64 位十六进制哈希调 `POST /api/intel/vt/lookup`（analyst，`server/internal/api/vtlookup.go:17`）。查询发给 `www.virustotal.com/api/v3/files/{hash}`，只列 malicious/suspicious 前 10 引擎（`verdict` / `result`）；同一哈希跨节点串行；结果缓存 48 小时、跨节点额度共用 `VT_PER_MINUTE=4` / `VT_PER_DAY=500`；404 视为未收录；**不自动写 IOC**（控制台按钮人工加入 `source=virustotal`，仅 admin 可点）。详见 [文件检测与 AV](03-detection/av.md#9-virustotal-文件报告查询)。
- **集中 AV 扫描节点**：仓库 `deploy/av/` 提供独立 Docker 编排（ClamAV + YARA + `server/cmd/avscanner`，默认 `127.0.0.1:8095`），不默认并入安装编排。前置：全部 server 节点都已升级到带 AV 接入的版本（旧节点会把扫描结论当普通事件落库、不出告警），控制台「产品对接」新建 `av:write` 集成并**恰好授权一个组**，签发 Token 写入 `.env` 的 `OPENXDR_TOKEN`；`AV_KEY` 为 `POST /scan` 的 Bearer 密钥。一键启动：

```bash
cp deploy/av/.env.example deploy/av/.env
# 填 OPENXDR_URL、OPENXDR_TOKEN、AV_KEY
docker compose -f deploy/av/docker-compose.yml --env-file deploy/av/.env up -d --build
```

  平台规则在控制台「检测配置 → AV 规则」（`/av-rules`，admin）维护，节点按 `RULES_POLL_SECONDS` 轮询 `GET /api/integration/v1/av/rules`；扫描结论经 `POST /api/integration/v1/av/events` 入平台。详见 [deploy/av/README.md](../deploy/av/README.md) 与 [文件检测与 AV](03-detection/av.md)。

### 3.3 内置 IOC 与订阅源

- **IOC 库**：恶意 IP / 域名 / 文件哈希 / TLSH 模糊哈希（`kind=fuzzy`，70 位十六进制）；事件入库时自动碰撞，命中即告警并走去重、抑制、关联。域名按后缀匹配；精确哈希匹配 agent 上报的 exe / 文件 SHA-256 等；TLSH 模糊哈希按距离 ≤ `FUZZY_MATCH_THRESHOLD`（默认 30）匹配，命中规则 `intel:fuzzy:<tlsh>`（只告警，不触发自动处置）。手工 `POST /api/intel` 可显式 `kind:"fuzzy"`；结案 `closed` 或 AI 研判恶意（`INTEL_CONFIRM_AI_ENABLED` 默认关）时把事件顶层 `file` 的 SHA-256 与 TLSH（1001 Create/Update 或 AV 判恶意，排除系统路径）写入 `source=confirmed` IOC（默认 90 天），改判 `false_positive` 撤销；`confirmed` IOC 命中只提出处置。详见 [检测与降噪主链路](03-detection/pipeline.md) 与 [文件检测与 AV](03-detection/av.md)。
- **订阅源**（`server/internal/intel/feeds.go:75-83`）：默认开启 Feodo Tracker、Emerging Threats 两个免密钥公开源；可选 NetAPI（默认关闭，近 48 小时蜜罐攻击 IP，CC BY 4.0，需注明来源）。单活每 `INTEL_FEED_INTERVAL_HOURS`（默认 6）小时拉取（`server/main.go:587`），条目有效期为其 8 倍；内网与保留地址不入库；手工同值优先；关掉的源立即清空（`server/internal/intel/feeds.go:222-262`）。控制台「威胁情报」可开关、立即同步、查看命中。
- **自定义订阅**（`server/internal/intel/feeds_custom.go:80-186`）：需要账号或密钥的源不内置，管理员在「威胁情报 → 添加订阅」填名称、HTTPS 地址、格式、等级，可选一个认证头。格式 `list`（一行一条，IP / 域名 / 哈希按形态识别，IP 可带端口）、`hosts`（hosts 文件取域名）、`threatfox`（ThreatFox CSV 压缩包，只取最近 14 天首次出现的条目，URL 只收主机是 IP 的，`server/internal/intel/feeds.go:521`）。地址与认证头以 `HOST_CREDENTIAL_KEY` 加密（未配置时不能添加），接口与审计只出现主机名；下载不跟随重定向，出站与 Webhook 推送共用「产品对接」放行清单；最多 20 个，新建即开启并同步，删除后条目立即清掉；更换 `HOST_CREDENTIAL_KEY` 后旧自定义源无法解密，需删除重建。接 abuse.ch（需申请 Auth-Key）：ThreatFox 填 `https://threatfox-api.abuse.ch/v2/files/exports/<Auth-Key>/full.csv.zip`、格式 `threatfox`；URLhaus 填 `https://urlhaus-api.abuse.ch/v2/files/exports/<Auth-Key>/hostfile.txt`、格式 `hosts`。旧版内置的 ThreatFox、URLhaus 与 `ABUSE_CH_AUTH_KEY` 已移除：升级后视为关闭、残留条目清掉。
- **手工批量导入**：`POST /api/intel/import`（`server/internal/api/intel.go:162-238`），body `text`（一行一条，类型自动识别：IP / 32/40/64 位精确哈希 / 70 位 TLSH（可带 `T1` 前缀，归一） / 域名）、`source`（默认 `import`，不得以 `feed:` 开头）、`severity`（默认 4，1–5）、`expiresInDays`（0 长期）、`replace`（替换该来源）。单次上限 10 MiB。
- **情报白名单**（`server/internal/api/intelallow.go:37`）：情报源把自家在用的共用基础设施（CDN、VPN 出口、合作方）列进去时，管理员在「威胁情报 → 情报白名单」加 IP、网段、域名（含子域）、精确文件哈希（32/40/64 位十六进制）或 TLSH 模糊哈希（70 位，距离阈值内放行），必须写原因，可设有效期。命中白名单的值不论来自哪个订阅、导入或手工条目都不出情报告警，被挡掉的次数计在白名单条目的「命中」上；增删记审计 `intel_allow_created` / `intel_allow_deleted`。网段 IPv4 至少 /8、IPv6 至少 /16，域名至少两级（`server/internal/intel/store.go:389`）。只管情报命中，Sigma 规则的告警仍按 [误报抑制](#4-误报抑制) 处理。

```bash
curl -X POST http://localhost:8080/api/intel/import \
  -H 'Content-Type: application/json' -b cookie.txt \
  -d '{"text": "6.6.6.6\nevil.example.com", "source": "feed-x", "expiresInDays": 30}'
```

## 4. 误报抑制

分析师把事件标记为误报后可抑制指定规则在指定主机（或全部主机）的告警；事件照常入库、证据不丢，只是不再告警。每条抑制规则持续累计压掉次数，可随时撤销；默认带有效期（`ExpiresAt`）。内置良性链随发版同步（`suppress.SyncBuiltins`，`server/main.go:190-199`），来源标记 `builtin`，仅允许放行 severity ≤ 3 的规则（`MaxBuiltinSeverity = 3`，`server/internal/suppress/builtin.go:21-28`）。误报统计 `fpstats` 生成草案交 AI 审计员 `suppressreview` 评审（默认门槛 `FP_SUPPRESS_MIN_COUNT=5`、`FP_SUPPRESS_MIN_RATIO=90`、`FP_SUPPRESS_WINDOW_DAYS=30`、`FP_SUPPRESS_DAYS=30`、`FP_SUPPRESS_COOLDOWN_DAYS=30`、`FP_SUPPRESS_INTERVAL_HOURS=6`，`server/main.go:657-666`）；抑制生效后 `SUPPRESSION_RETRO_CLOSE_MINUTES=10` 回头结案（`server/main.go:672`）。机制与条件语法见 [误报抑制与良性链](03-detection/suppress.md)。

## 5. 响应处置

检测到攻击后可下发处置指令：**结束进程**、**隔离/解除隔离主机**、**封禁/解封 IP**、**隔离/恢复文件**、**禁止/解除禁止执行**、**隔离/解除隔离容器**、**停用/启用账号**、**exec**、**卸载 agent**（`server/internal/response/hub_test.go:73`、`server/internal/response/target.go:24-31`）。指令走 agent 主动连出的双向 gRPC 通道，被监控主机不需开监听端口。

### 5.1 闸门

| 闸门 | 行为 | 依据 |
|---|---|---|
| 全局开关 | `RESPONSE_ENABLED` 默认 false，不开一律拒绝下发 | `server/main.go:223`、`server/internal/response/hub.go:62-71` |
| 指令签名 | `COMMAND_SIGNING_KEY_FILE` 的 Ed25519 私钥把指令绑定目标 agent、动作参数与一小时有效期（`signedValidity = time.Hour`）签进信封；agent 只执行验签通过的指令；`RESPONSE_ENABLED=true` 未配私钥启动失败 | `server/internal/response/sign.go:20-66`、`server/main.go:1770-1785` |
| 公钥 TOFU | agent 首次注册固定 server 公钥，之后换公钥被拒；未固定公钥的 agent 拒绝一切指令；换私钥需逐台删本地固定后重启，须与 CA 一起备份 | 见 [自主响应与响应处置](05-response/autonomous-response.md) |
| 隔离自保 | 未配置 `ISOLATION_ALLOW` 时 server 告警且 agent 拒绝隔离；隔离放行必须含 server 的 gRPC 端点；`NormalizeTarget` 同时拒绝封锁 server 地址 | `server/main.go:1692-1707`、`server/internal/response/target.go:36` |
| 目标校验 | 网段下限 IPv4 /16、IPv6 /48；容器 ID 为 12–64 位 hex 或 VMID；账号名受限；系统内置账号 `root/administrator/system/...` 受保护 | `server/internal/response/target.go:13-32` |
| 执行拦截（Windows） | WDAC 按 Authenticode 与页哈希拒绝执行，拒绝拦截有有效数字签名的文件；Linux 需 `--features execblock` + BPF LSM/BTF/IMA | 见 [自主响应与响应处置](05-response/autonomous-response.md) |
| 人工/AI 审批 | AI 发起且命中名单的命令由 AI 审计员当场评审，其余人工审批；硬拒绝清单不执行 | 见 [命令执行闸门与审批](04-ai/command-gate.md) |

```bash
RESPONSE_ENABLED=true COMMAND_SIGNING_KEY_FILE=/certs/command-signing.key \
  ISOLATION_ALLOW=<server>:8081 docker compose up -d
```

`ISOLATION_ALLOW` 为逗号分隔地址；不配则不做主机隔离，其余处置照常（`deploy/install/docker-compose.yml:95`）。多节点必须用同一把 `command-signing.key`；私钥由 `gencerts` 生成，已有则沿用（`server/cmd/gencerts/main.go:195-213`）。每条指令连同下发者、执行结果落库，事件详情可查；指令通道断开每 5 秒重连（`agent/src/main.rs:425-426`），动作不自动重放；跨节点确认丢失记 `unknown`；可证明未下发的瞬断由 `natsretry` 有界重试约 5 秒，见 [队列、集群与可观测性](07-platform/cluster.md#选主瞬断)。结束进程须带 `processGuid` 与 `pid`，agent 校验 GUID 与创建时间（Linux pidfd / Windows 句柄），身份不明拒绝。隔离在 Linux 用独立 nftables 表、Windows 用独立 WFP 子层；Windows 放行地址须为数字 IP 或 IP:端口，最多 128 项。效果复核见 [响应效果复核](05-response/verification.md)。

### 5.2 自主响应（containment）

`CONTAINMENT_ENABLED`（控制台或环境变量锁定，默认关）开启自主响应；依赖 `RESPONSE_ENABLED=true`，否则只运行指令核验不启动引擎（`server/main.go:1005-1006`、`server/main.go:1015-1027`）。`CONTAINMENT_SCOPE` 默认 `lab`（只处置涉及实验等级主机的攻击）或 `all`；环境变量非空即锁定控制台（`server/internal/containment/config.go:39-69`）。

- **快路径信号**（`server/internal/containment/signals.go:27-49`）：横向喷洒、爆破得手、高级别精确情报命中（`intel:fuzzy:` 模糊命中只告警；`source=confirmed` IOC 命中只提出）等确定性告警；另有数据库进程拉起 shell（`RuleDatabaseShell`）、容器逃逸（`RuleContainerEscape`）、释放 agent（`RuleReleaseAgent`）、shell stdio（`RuleShellStdio`）。AV 扫描集成的 `av:` 级别 4 告警带 `integration_id`，只提出隔离恶意文件等人工批准（`server/internal/containment/signals.go:65-67`）。
- **慢路径（研判结论）**（`server/internal/containment/verdict.go:42-66`）：只从证据取目标；恶意且置信度 ≥ `AUTO_RESPONSE_MIN_CONFIDENCE`（默认 90）自动执行（`AUTO_RESPONSE_ENABLED=false` 改为等批准）；可疑或恶意 ≥ `RESPONSE_PROPOSE_MIN_CONFIDENCE`（默认 70）提出处置等组管理员批准，`RESPONSE_PROPOSAL_TTL_HOURS`（默认 4）过期作废；`AUTO_RESPONSE_EXEMPT` 主机只提议不自动；`verdictMinSeverity=3`，单结论最多 10 个动作；自动执行只在实验等级，生产要批准，核心永不隔离。注意根编排把 `AUTO_RESPONSE_ENABLED` 默认设为 `false`（`./docker-compose.yml:121`），而代码默认 `!= "false"` 即 true（`server/main.go:1038`）；一行安装编排未透传该变量，开启 `RESPONSE_ENABLED` 后按代码默认自动执行。
- **租约与熔断**：`CONTAINMENT_TTL_HOURS=24` 从最后一条证据起算，最长 7 天（`server/internal/containment/review.go:19`）；可逆动作 `isolate_host`/`block_network`/`isolate_container` 到期自动解除（`server/internal/containment/containment.go:114`）；配模型先 AI 复核（解除或续期，出错按续期），未配直接解除；`CONTAINMENT_MAX_PER_HOUR=10` 熔断，另有组内同时隔离 ≤ 纳管主机 20% 的上限（`server/internal/containment/containment.go:108`、`server/internal/containment/containment.go:921-940`）；解除失败 5 分钟后重试（`server/internal/containment/containment.go:110`）。
- **边界网关**：`CONTAINMENT_EDGE_HOSTS`（逗号分隔主机名）在封公网地址时一并封锁网关（`server/main.go:1051`）。
- **SSO 停用**：配 `AUTHENTIK_URL` + `AUTHENTIK_RESPONSE_TOKEN` 才启用；`AUTHENTIK_ASSET` 指定承载 Authentik 的资产以接入登录事件（需 NATS 事件总线，`server/main.go:1219-1229`）；`AUTHENTIK_PROTECTED` 名单及超管、服务账号永不自动停用（`server/main.go:1210-1221`）。
- **处置等级**：`core > 人工指定（锁定）> 区域指定 > AI 定级 > 默认 production`，跑着 OpenXDR server 的资产一律 core（`server/internal/containment/tier.go:13-61`）。设计、API 与边界见 [自主响应与响应处置](05-response/autonomous-response.md)。

### 5.3 夜间维护（MAINTENANCE）

`MAINTENANCE_WINDOW`（如 `02:00-05:00`）启用，需 `RESPONSE_ENABLED=true`（`server/main.go:1236-1241`）。窗口内逐台装安全更新（`unattended-upgrade`），需重启则重启，等 agent 回来、启动 ID 变化、重启前在跑的容器都回来才轮下一台；`MAINTENANCE_TZ` 默认 `Asia/Shanghai`（`server/main.go:1255`）；`MAINTENANCE_EXCLUDE` 排除主机（`server/main.go:1259`）；同一主机最短间隔 20 小时、单台等待 15 分钟超时停手并通知（`server/internal/maintenance/maintenance.go:59-64`）；只下发固定命令（`server/internal/maintenance/maintenance.go:35-56`）。平台节点放最后、一晚一台；配 `PATRONI_RESTAPI_PASSWORD` 时重启前经 Patroni 计划内切换主库，账号 `MAINTENANCE_PATRONI_USER` 默认 `patroni-admin`（`server/main.go:1243-1244`）。

## 6. ATT&CK 覆盖

规则 Sigma `tags` 解析为 ATT&CK 战术/技术，控制台「检测规则 → ATT&CK 覆盖」按杀伤链顺序出矩阵；空列即检测缺口，并标出「有规则但无数据源」的格子。覆盖率靠 `validation/` 语料与 `cmd/detectcheck` 对拍：`cd server && go run ./cmd/detectcheck --strict`，CI 每次必跑。规则体系见 [Sigma 规则引擎与规则体系](03-detection/sigma.md)，验证语料与边界见 [检测证据与验证边界](03-detection/evidence.md)。

## 7. 导入社区规则

```bash
git clone --depth 1 https://github.com/SigmaHQ/sigma.git
RULES_PATH=sigma/rules docker compose up -d
cd server && go run ./cmd/sigmacheck --strict ../sigma/rules
```

引擎兼容 Sigma，`rules/sigmahq/` 是随仓库引入的 SigmaHQ 规则（DRL 1.1）。未实现的修饰符直接拒绝加载而不是降级匹配；Windows 规则不在 Linux 资产上求值；规则目录每 `RULES_RELOAD_SECONDS`（默认 30 秒）检查热重载（`server/main.go:185-186`）。控制台自定义规则叠加在目录之上（`server/internal/sigma/Overlay`）。详见 [Sigma 规则引擎与规则体系](03-detection/sigma.md) 与 [规则、验证、工具与发版](07-platform/tooling.md)。

## 8. 启用 mTLS

```bash
cd server && go run ./cmd/gencerts ../certs <server 的域名或 IP>
# 绑定证书：再追加主机名
go run ./cmd/gencerts ../certs <server 地址> web01 db01

# server
TLS_CA_FILE=certs/ca.crt TLS_CERT_FILE=certs/server.crt TLS_KEY_FILE=certs/server.key ...
# agent / sensor（地址用 https）
OPENXDR_SERVER=https://<server>:8081 OPENXDR_CA=certs/ca.crt OPENXDR_CERT=certs/client.crt OPENXDR_KEY=certs/client.key ...
```

- 三个变量必须同时配置，只配一部分启动报错，不降级明文（`server/internal/grpcsvc/tls.go:16-26`；agent 侧 `agent/src/tls.rs:16-32`）。服务端要求客户端证书且最低 TLS 1.3（`server/internal/grpcsvc/tls.go:41-47`）。
- `gencerts` 输出 `ca.crt/key`、`server.crt/key`、通用 `client.crt/key`、`agent-<主机名>.crt/key` 与 `command-signing.key`；已有 `ca.crt`/`ca.key` 沿用旧 CA（`server/cmd/gencerts/main.go:53-62`），证书有效期 10 年（`server/cmd/gencerts/main.go:28`）。server 证书 SAN 含 `localhost`、`127.0.0.1`、`::1` 与指定地址（`server/cmd/gencerts/main.go:64-79`）。
- 通用 client 证书可冒充任意主机；主机绑定证书 CN 前缀 `host:`（`server/cmd/gencerts/main.go:97-110`），server 强制只能以该主机身份注册、上报与接收指令；sensor 用 `sensor:` 证书，互不进对方通道。在线接入签发的证书与这套身份校验同一套规则（`server/internal/enroll/enroll.go:5-7`）。`TLS_CA_FILE` 可以是多 CA 信任包，下发给 agent 的是整个信任包（`server/internal/enroll/enroll.go:15-16`）。

## 配置

server 全部通过环境变量配置，均有默认值；通知、AI 模型、外部情报等控制台可改项保存后覆盖环境变量。按组列出（由源码 `server/main.go` 与各包 `os.Getenv` 核对），标 ★ 的行含下面的运行参数（同一行里的 `*_INTERVAL_*` 周期、`RETENTION_INTERVAL_MINUTES`、`BEACON_LEARNING_DAYS` / `BEACON_WINDOW_HOURS`、`AGENT_DIST_DIR`、`PI_HISTORY_FOLD_KB`、`ATTEMPT_CHECK_SECONDS` 仍只走环境变量）。

### 运行参数（控制台可改）

运营中常调的阈值与开关登记在参数注册表（`server/internal/runparam/registry.go:52`），管理员在「系统设置 → 运行参数」按组修改，不用改 `.env` 重建 server：

- **取值优先级**：环境变量 > 控制台 > 默认值（`server/internal/runparam/store.go:129`）。环境变量设了非空值即**锁定**该项，控制台只读显示「环境变量锁定」；想在控制台改，先从 `.env` 删掉该项再重建 server。已有部署升级后行为不变。
- **生效**：保存的节点立即生效，其余节点 10 秒内轮询到（`server/internal/runparam/store.go:108`）；受影响的后台任务按新值重建（`server/internal/runparam/store.go:228`）。标「需重启」的项（告警去重窗口）重启 server 后生效。
- **校验**：控制台整批校验、越界或格式不对整批拒绝；环境变量写错（不是整数、越界、时区不存在、维护窗口格式不对）server **拒绝启动**，不悄悄退回默认（`server/internal/runparam/store.go:55`）；库里存的值不合法时按默认值并记警告。
- **审计**：每项改动记 `runparam_updated`，带「旧值 → 新值」（`server/internal/api/runparams.go:56`）。
- **范围**：检测与降噪（去重、关联、UEBA、beacon 开关、误报抑制、良性自动结案、已知自动化识别）、运维（失联判定、采集端丢事件告警、夜间维护、自动升级、数据保留、通用连接器接入开关与速率）、AI 研判（证据门禁、异步增强、对抗复核、重研判冷却、通知等研判上限、AI 用量突增提醒、资产标注刷新、研判会话保留与存储上限）、AI 会话与定时任务（单轮模型调用上限、超时、审批等待、组每日 token、子巡检员门槛、错峰窗口）、响应处置（高置信自动处置开关与门槛、提议门槛与有效期、豁免主机、租约时长、小时熔断、边界网关）、情报与外部查询（微步与 VirusTotal 限额、地址信息缓存期、确认写入 IOC 的 TTL 与 AI 开关、TLSH 模糊哈希阈值 `FUZZY_MATCH_THRESHOLD` 默认 30）六组；检测组另含未得手核验静默时长。自主响应自身的开关与范围（`CONTAINMENT_ENABLED` / `CONTAINMENT_SCOPE`）在「自主响应」页面，同样是环境变量锁定模式。模型端点、密钥与用量类设置在「系统设置 → AI 模型」。`RESPONSE_ENABLED`、`ISOLATION_ALLOW` 等闸门与启动、密钥、拓扑类配置仍只走环境变量。

### server 基础、存储与日志

| 变量 | 默认值 | 说明 | 依据 |
|---|---|---|---|
| `DATABASE_URL` | `postgres://openxdr:openxdr@localhost:5432/openxdr?sslmode=disable` | 数据库连接串 | `server/main.go:149` |
| `DB_MAX_OPEN_CONNS` | `37 + QUEUE_SHARDS + 32`（默认 101） | 单节点连接上限；37 为单活租约数 | `server/main.go:478`、`server/main.go:490` |
| `DB_MAX_IDLE_CONNS` | `40`（不超过 open） | 空闲连接数 | `server/main.go:491-494` |
| `DB_CONN_MAX_LIFETIME` | `30m` | 连接最长存活（Go duration，无效回默认） | `server/main.go:497` |
| `HTTP_ADDR` / `GRPC_ADDR` | `:8080` / `:8081` | REST / gRPC 监听地址 | `server/main.go:274`、`server/main.go:1302` |
| `LOG_LEVEL` / `LOG_FORMAT` | `info` / text（`json` 结构化） | 日志级别与格式 | `server/main.go:1672-1689` |
| `DISPLAY_TZ` | `Asia/Shanghai` | AI 写给人看的时间时区（证据一律 UTC） | `server/main.go:140-145` |
| `NATS_URL` | 空（单机直连） | 配置后启用 JetStream，多地址逗号分隔 | `server/main.go:1178-1198` |
| `QUEUE_SHARDS` / `QUEUE_BATCH_SIZE` | `32` / `1`（1–64） | 分片数与同资产批消息上限；通用连接器另走一条独立通道，固定最多 64 条一批，不受这两项影响 | `server/main.go:1184-1186` |
| `QUEUE_REPLICAS` / `QUEUE_MAX_BYTES_GB` / `QUEUE_MAX_AGE_HOURS` | `1` / `20` / `0`（必须 0） | stream 副本、容量、消息过期 | `server/main.go:1184-1186` |
| ★ `RETENTION_DAYS` / `RETENTION_INTERVAL_MINUTES` | `30`（0 清理关闭）/ `60` | 原始事件保留与清理周期 | `server/main.go:637-642` |
| ★ `TEMPORAL_GAP_RETENTION_DAYS` | `30`（0 关闭） | 时序缺口诊断记录保留 | `server/main.go:642` |
| `EVENT_ARCHIVE_READ` / `EVENT_ARCHIVE_DEDUP` | 空（关闭），设 `1` 开启 | 冷归档读取 / 接入重传判重；swap 后必须为 `1` | `server/main.go:1478`、`server/main.go:1158` |
| `EVENT_ARCHIVE_MIN_AGE_DAYS` | `14` | `eventarchive swap` 运营下限（`cmd/eventarchive` 读取） | 见 [冷归档](07-platform/archive.md) |
| `NODE_ID` | 空（首次取主机名存 `SOLARIS_DATA_DIR/node-id`） | 节点标识，会话归属与跨节点路由 | `server/main.go:793` |
| `SOLARIS_DATA_DIR` | `./data/solaris`（镜像 `/var/lib/openxdr/solaris`） | Solaris 持久卷（会话、TaskBoard、产物） | `server/main.go:783`、`server/Dockerfile:55` |
| ★ `SOLARIS_SESSION_TTL_DAYS` / `SOLARIS_SESSION_MAX_MB` | `14`（最少 1）/ `2048` | 已结束会话保留天数与节点存储软上限 | `server/main.go:960`、`server/main.go:648` |

### 规则、检测、抑制、自动化与结案

| 变量 | 默认值 | 说明 | 依据 |
|---|---|---|---|
| `RULES_PATH` / `RULES_RELOAD_SECONDS` | `../rules` / `30`（0 关闭） | 规则目录与热重载周期 | `server/main.go:185-186` |
| `TEMPORAL_RULES_PATH` | 空（关闭） | 时序规则目录，可与基础规则整批加载 | `server/main.go:187` |
| `TASKS_PATH` / `SCHEDULE_INTERVAL_SECONDS` | `../tasks` / `30` | 预设任务目录与到期检查周期 | `server/main.go:1429-1430` |
| ★ `ALERT_DEDUP_WINDOW_MINUTES` | `5` | 告警去重窗口 | `server/main.go:255` |
| ★ `CORRELATE_WINDOW_MINUTES` / `CORRELATE_INTERVAL_SECONDS` | `30` / `10` | 关联时间窗与扫描周期 | `server/main.go:600-601` |
| ★ `CORRELATE_MAX_GRAPH_NODES` | `500` | 单事件图节点上限 | `server/main.go:602` |
| ★ `CORRELATE_RECUR_HOURS` / `CORRELATE_RECUR_COARSE` | `24`（0 关闭）/ `1` | 复发并回跨度与粗键归并 | `server/main.go:603-604` |
| `SUPPRESSION_RELOAD_SECONDS` / `INTEL_RELOAD_SECONDS` | `30` / `30` | 抑制/情报重载与计数回写周期 | `server/main.go:155`、`server/main.go:578` |
| ★ `UEBA_LEARNING_DAYS` / `UEBA_INTERVAL_SECONDS` | `7` / `30` | 首次出现学习期与扫描周期 | `server/main.go:615-616` |
| ★ `BEACON_ENABLED` / `BEACON_LEARNING_DAYS` / `BEACON_WINDOW_HOURS` / `BEACON_INTERVAL_SECONDS` | `1` / `7` / `12` / `300` | 外联心跳开关、学习期、回看窗、周期 | `server/main.go:623-630` |
| ★ `FP_SUPPRESS_MIN_COUNT` | `5`（0 关闭两路） | 同规则同主机人工误报最少次数 | `server/main.go:657` |
| ★ `FP_SUPPRESS_MIN_RATIO` / `FP_SUPPRESS_WINDOW_DAYS` | `90` / `30` | 误报率下限（%）与统计窗口 | `server/main.go:662-663` |
| ★ `FP_SUPPRESS_DAYS` / `FP_SUPPRESS_COOLDOWN_DAYS` / `FP_SUPPRESS_INTERVAL_HOURS` | `30`（1–90）/ `30` / `6` | 草案有效期、拒绝冷却、统计周期 | `server/main.go:664-666` |
| ★ `SUPPRESSION_RETRO_CLOSE_MINUTES` | `10`（0 关闭） | 抑制生效后回头结案周期 | `server/main.go:672` |
| ★ `AUTOMATION_AUTO_ENABLED` / `AUTOMATION_AUTO_WINDOW_DAYS` | `true` / `7` | 已知自动化自动识别开关与窗口 | `server/main.go:1121-1122` |
| ★ `AUTOMATION_AUTO_MIN_DAYS` / `AUTOMATION_AUTO_MIN_LOGINS` / `AUTOMATION_AUTO_AI_BENIGN` | `3` / `20` / `3` | 登录天数、次数与 AI 良性次数门槛 | `server/main.go:1123-1125` |
| ★ `AUTOMATION_AUTO_TTL_DAYS` / `AUTOMATION_AUTO_INTERVAL_SECONDS` | `30`（1–365）/ `300` | 自动识别有效期与周期；有效期越界拒绝启动，周期非正数回默认 | `server/main.go:1126-1132` |
| ★ `AUTO_CLOSE_BENIGN_DAYS` | `7`（0 关闭扫描） | 良性事件到期复核 | `server/main.go:327` |
| ★ `ATTEMPT_QUIET_HOURS` / `ATTEMPT_CHECK_SECONDS` | `6`（0 关闭）/ `120`（最少 10） | 认证失败未得手静默期与核验周期 | `server/main.go:681-683` |
| `CHANGE_SYNC_INTERVAL_SECONDS` | `300`（最少 30） | 外部变更源同步周期 | `server/main.go:441` |
| ★ `COLLECTOR_DROP_ALERT` | `1000`（0 不看丢事件） | 一分钟丢弃事件告警阈值 | `server/main.go:1109` |
| ★ `AGENT_SILENT_MINUTES` | `10` | 心跳超时判失联并通知 | `server/main.go:1107` |
| `SELFWATCH_PATRONI_URL` | 空（HA 默认 `http://127.0.0.1:8008/config`） | 每分钟比对 Patroni 动态配置 | `server/main.go:248-251` |

### AI、Solaris 与 Copilot

| 变量 | 默认值 | 说明 | 依据 |
|---|---|---|---|
| `AI_BASE_URL` / `AI_MODEL` / `AI_API_KEY` | `http://localhost:11434/v1` / 空（不启用）/ 空 | 主端点、研判模型、密钥；控制台可覆盖 | `server/main.go:900-901` |
| `AI_PROTOCOL` / `AI_REASONING_EFFORT` | 空（`chat-completions`）/ 空 | 线协议（`chat-completions` / `openai-responses` / `anthropic-messages`）与推理力度 | `server/main.go:900-901` |
| `PI_MODEL` | 空（不启用助手与任务） | Copilot 与定时任务模型 | `server/main.go:901` |
| `AI_CONTEXT_WINDOW`（兼容 `PI_CONTEXT_WINDOW`） | `128000`（16384–4194304；0 取默认） | 上下文窗口；越界启动退出 | `server/main.go:879-880`、`server/internal/aiconf/aiconf.go:27-29` |
| `AI_MAX_OUTPUT_TOKENS`（兼容 `PI_MAX_OUTPUT_TOKENS`） | `32768`（8192–262144，超上下文一半按一半） | 单次最大输出；过低夹紧 | `server/main.go:881-889`、`server/internal/aiconf/aiconf.go:30-32` |
| `AI_TIMEOUT_SECONDS` / `AI_MAX_RETRIES` | `300`（10–3600）/ `2`（0–9） | 单次请求超时与步内重试 | `server/main.go:892-895`、`server/internal/aiconf/aiconf.go:33-38` |
| `AI_OUTPUT_LIMIT_FIELD` / `AI_USE_ENV_PROXY` | `max_tokens` / `false` | 输出上限字段名；是否走 `HTTP_PROXY` | `server/main.go:795-796` |
| `AI_VISION_MODEL` | 空（回退 `AI_MODEL`） | 文档导入截图/扫描件视觉模型 | `server/main.go:784` |
| `AI_TEMPLATE_NO_THINKING` | 空（false） | 仅旧 LLM 路径（Solaris 运行时未配置时的回退、测试连接、资产标注回退、无运行时的审计员等）：设为 `true` 时对认不出的模型同时发 DeepSeek 与 GLM/Qwen 关思考模板参数；v0.7.0 起编排与一行安装不再透传，Solaris 路径关思考改用 `AI_REASONING_EFFORT=none`（控制台「默认推理强度」） | `server/internal/triage/llm.go:27-29`、`server/internal/triage/llm.go:243-245` |
| ★ `AI_USAGE_SPIKE_MULTIPLE` / `AI_USAGE_SPIKE_MIN_TOKENS` | `3` / `50000000` | [AI 用量突增提醒](03-detection/notify.md#44-ai-断服恢复与用量突增)的倍数与绝对下限，倍数为 0 时关闭，只提醒，不影响调用 | `server/internal/runparam/registry.go:99-100` |
| ★ `AI_INTERVAL_SECONDS` / `AI_RETRIAGE_COOLDOWN_MINUTES` | `30` / `30`（0 不等） | 研判轮询周期与重研判冷却 | `server/main.go:965-966` |
| ★ `CONNECTOR_TRIAGE_PER_HOUR` | `30`（0–10000，0 不自动研判） | 只含第三方连接器告警的事件每小时最多自动研判次数，含失败的尝试；每轮至多一个，不占第一方名额，超出的留到下一小时 | `server/internal/runparam/registry.go:95`、`server/main.go:967` |
| ★ `TRIAGE_COMPLETION_GATE` / `TRIAGE_ASYNC_ENRICHMENT` / `TRIAGE_ADVERSARIAL_CHECK` | `true` / `true` / `true` | 证据门禁、异步增强、高影响结论对抗复核 | `server/main.go:961-963` |
| ★ `SCHEDULE_SPREAD_MINUTES` / `SCHEDULE_MAX_RUNNING` | `15`（0 关闭）/ `0`（0–64 不限） | 错峰窗口与全集群定时任务并发上限 | `server/main.go:1426`、`server/main.go:896` |
| ★ `TASK_DELEGATION_MIN_ASSETS` | `10`（`0` 关闭） | 大组并行只读子巡检员门槛 | `server/main.go:1394` |
| ★ `PI_TIMEOUT_SECONDS` / `PI_APPROVAL_TIMEOUT_SECONDS` | `14400` / `600` | 会话超时与审批等待超时 | `server/main.go:1399` |
| ★ `PI_MAX_TURNS` / `PI_GROUP_DAILY_TOKENS` / `PI_HISTORY_FOLD_KB` | `500` / `0`（不限）/ `64` | 最大轮次、组日 token 上限、旧历史折叠阈值 | `server/main.go:1404-1407` |
| `PI_QUERY_DATABASE_URLS` | 空 | 组 UUID → 只读 DSN 的 JSON 对象；否则自动开通组视图 | `server/main.go:1350-1356` |
| `SANDBOX_URL` / `SANDBOX_KEY` / `SANDBOX_CA_FILE` | 空（不启用） | 按需连接离线沙箱暴露 `sandbox_exec`；HTTP 明文告警 | `server/main.go:1369-1382` |
| `CHROMIUM_PATH` | `chromium` | 报告 PDF 渲染浏览器 | `server/main.go:1424` |

### 情报、资产、身份与漏洞

| 变量 | 默认值 | 说明 | 依据 |
|---|---|---|---|
| `INTEL_FEED_INTERVAL_HOURS` | `6` | 订阅同步周期（条目有效期为其 8 倍） | `server/main.go:587` |
| `THREATBOOK_API_KEY` | 空 | 微步 Key；控制台加密覆盖 | `server/main.go:904` |
| ★ `THREATBOOK_PER_MINUTE` / `THREATBOOK_PER_DAY` | `5` / `100` | 微步本地额度（UTC 重置，0 或负拒绝） | `server/main.go:367` |
| `VT_API_KEY` / `VT_ALERT_MIN_ENGINES` | 空 / `3`（0 关闭） | VirusTotal 查询与判恶意入库门槛 | `server/main.go:905` |
| ★ `VT_PER_MINUTE` / `VT_PER_DAY` / `IPINFO_TTL_DAYS` | `4` / `500` / `7` | VT 限额（`ipinfo` 与 `POST /api/intel/vt/lookup` 文件查询共用）与公网地址信息缓存期 | `server/main.go:942` |
| ★ `INTEL_CONFIRM_TTL_DAYS` / `INTEL_CONFIRM_AI_ENABLED` / `FUZZY_MATCH_THRESHOLD` | `90`（1–3650）/ `false` / `30`（0–200） | 结案 / AI 研判确认写入 IOC 的有效期与 AI 开关（默认关）；TLSH 模糊哈希匹配与模糊白名单距离阈值 | `server/internal/runparam/registry.go:129-131`、`server/main.go:181-183` |
| `IPINFO_PTR` / `IPDB_DIR` | `true` / 空（镜像 `/opt/openxdr/ipdb`） | 反向解析开关；离线归属库目录 | `server/main.go:905`、`server/main.go:937`、`server/Dockerfile:48` 与 `server/Dockerfile:55` |
| ★ `ASSET_ANNOTATE_REFRESH_HOURS` | `24`（0 仅按需） | 资产 AI 标注刷新周期 | `server/main.go:930` |
| `IDENTITY_SOURCES_JSON` | 空（关闭） | 多目录只读账号同步，严格 JSON，凭据用环境变量名引用 | `server/main.go:554-558` |
| ★ `IDENTITY_RUN_RETENTION_DAYS` | `30`（0–3650） | 目录终态运行记录保留；环境变量越界拒绝启动 | `server/main.go:569-571` |
| `VULN_SYNC_HOURS` / `VULN_OSV_URL` / `VULN_DIR` | `24`（0 关闭）/ `https://osv-vulnerabilities.storage.googleapis.com` / 空 | 漏洞库同步、镜像地址、离线目录 | `server/main.go:1543-1545`、`server/internal/vuln/sync.go:26` |

### 响应、自主响应、维护与 SSO

| 变量 | 默认值 | 说明 | 依据 |
|---|---|---|---|
| `RESPONSE_ENABLED` | `false` | 响应总开关 | `server/main.go:223` |
| `COMMAND_SIGNING_KEY_FILE` | 空 | Ed25519 指令签名私钥；开启响应必填 | `server/main.go:1770-1785` |
| `ISOLATION_ALLOW` | 空 | 隔离放行地址；空则不做主机隔离 | `server/main.go:1692-1707` |
| ★ `AUTO_RESPONSE_ENABLED` | 代码 true；根编排 false（有意锁定） | 研判结论自动处置开关；根编排写死 false，控制台显示锁定 | `server/main.go:1038`、`./docker-compose.yml:121` |
| ★ `AUTO_RESPONSE_MIN_CONFIDENCE` / `RESPONSE_PROPOSE_MIN_CONFIDENCE` | `90` / `70` | 自动执行与提议门槛 | `server/main.go:1039-1040` |
| ★ `RESPONSE_PROPOSAL_TTL_HOURS` / `AUTO_RESPONSE_EXEMPT` | `4` / 空 | 待批准有效期；豁免自动的主机 | `server/main.go:1041-1042` |
| `CONTAINMENT_ENABLED` / `CONTAINMENT_SCOPE` | 空（控制台默认关 / `lab`） | 自主响应开关与范围；非空锁定控制台 | `server/main.go:1005`、`server/internal/containment/config.go:39-69` |
| `EXECUTOR_RESPONSE_ENABLED` | `false` | 允许在外部执行器（WAF）上封锁地址，默认由组管理员批准，可在执行器上改为由 AI 审批；还需 `RESPONSE_ENABLED=true` 与签名私钥。集群必须等全部 server 节点都升级到支持它的版本后再打开，所有节点取值一致：旧版本节点不认识这类封锁，混跑时可能误改它们的状态。平台在反向代理后面时必须配对 `TRUSTED_PROXIES`，否则认不出批准人自己的地址，可能把自己封在外面；`ISOLATION_ALLOW` 里的平台地址要写数字 IP，域名和网段不受保护，启动时会告警。见 [外部执行器](07-platform/integrations.md#14-外部执行器取封锁任务) | `server/main.go:1010` |
| ★ `CONTAINMENT_TTL_HOURS` / `CONTAINMENT_MAX_PER_HOUR` | `24` / `10` | 租约长度与小时熔断 | `server/main.go:1030-1031` |
| ★ `CONTAINMENT_EDGE_HOSTS` | 空 | 边界网关主机名，逗号或空格分隔 | `server/main.go:1051` |
| `AUTHENTIK_URL` / `AUTHENTIK_RESPONSE_TOKEN` / `AUTHENTIK_ASSET` / `AUTHENTIK_PROTECTED` | 空 | Authentik 处置与登录事件接入 | `server/main.go:1203-1221` |
| ★ `MAINTENANCE_WINDOW` / `MAINTENANCE_TZ` / `MAINTENANCE_EXCLUDE` | 空 / `Asia/Shanghai` / 空 | 夜间维护窗口、时区、排除主机 | `server/main.go:1236-1259` |
| `MAINTENANCE_PATRONI_USER` / `PATRONI_RESTAPI_PASSWORD` | `patroni-admin` / 空 | Patroni 切换账号与密码 | `server/main.go:1243-1244` |

### 接入、控制台安全、通知与集成

| 变量 | 默认值 | 说明 | 依据 |
|---|---|---|---|
| `ADMIN_PASSWORD` | 空（随机并打日志） | 首次启动 admin 密码 | `server/internal/auth/auth.go:160-187` |
| `HOST_CREDENTIAL_KEY` | 空 | AES-256-GCM 主密钥；集成与凭据前提 | `server/main.go:841`、`server/main.go:1588` |
| `ENROLL_GRPC_URL` / `TLS_CA_KEY_FILE` | 空 | 在线接入的 gRPC 地址与签发 CA 私钥 | `server/internal/enroll/enroll.go:87-102` |
| `ENROLL_PUBLIC_URL` | 空 | 主机可访问的 HTTPS 控制台地址 | `server/main.go:1533` |
| `ENROLL_SSH_ENABLED` | `false` | 允许组管理员 SSH 纳管 | `server/main.go:1533` |
| ★ `AGENT_DIST_DIR` / `AGENT_AUTO_UPGRADE` | 空 / `true` | 安装包目录与在线自动升级 | `server/main.go:1319-1320` |
| `TRUSTED_PROXIES` | 空 | 可信反代地址/网段；格式错启动退出。在反代后面又开了 `EXECUTOR_RESPONSE_ENABLED` 时必须配对 | `server/main.go:463-466` |
| `TRUSTED_ORIGINS` | 空 | 额外可信浏览器来源（`ENROLL_PUBLIC_URL` 自动可信） | `server/internal/auth/csrf.go:16` |
| `DECEPTION_ENABLED` / `DECOY_DIST_DIR` | 空（控制台默认关）/ 镜像 `/opt/openxdr/decoy-dist` | 诱饵全局开关（非空锁定）与安装包目录 | `server/main.go:388`、`server/main.go:1552` |
| `WEBHOOK_URL` / `WEBHOOK_FORMAT` / `WEBHOOK_LINK_BASE` / `WEBHOOK_MIN_SEVERITY` | 空 / `generic` / 空 / `0` | 通知默认值；控制台保存后覆盖 | `server/main.go:1070-1073` |
| ★ `WEBHOOK_INTERVAL_SECONDS` / `NOTIFY_TRIAGE_WAIT_MINUTES` | `30` / `0`（跟随模型超时：两倍，至少 30 分钟） | 通知投递周期与等研判上限 | `server/main.go:892-1079` |
| `TELEMETRY_ENDPOINT` / `TELEMETRY_INTERVAL_SECONDS` / `TELEMETRY_DISABLED` | 空 / `600` / `false` | 匿名遥测接收地址（控制台可覆盖；不内置，都为空时不能开启）、leader 上传循环间隔、`true` 时硬关闭；开启需 `HOST_CREDENTIAL_KEY` 加密假名盐（默认关，见 [匿名使用遥测](07-platform/telemetry.md)） | 见 [匿名使用遥测](07-platform/telemetry.md) |
| `OPENXDR_VERSION` | 空 | 版本兜底（镜像构建用 `-ldflags -X main.version` 注入，遥测 `server.version` 来源） | 见 [匿名使用遥测](07-platform/telemetry.md) |
| `SYSLOG_ADDR` / `SYSLOG_TRUSTED_RELAYS` | 空 | syslog 监听地址与受信转发器 | `server/main.go:1285-1292` |
| `INTEGRATION_WEBHOOK_ALLOW` | 空（用控制台） | 内网推送放行清单锁定值 | `server/main.go:433` |
| ★ `CONNECTOR_INGEST_ENABLED` | `false` | 通用连接器事件接入 `POST /api/integration/v1/events` 的总开关。集群须**全部节点升级后**再开；还需 `HOST_CREDENTIAL_KEY`，见 [编写连接器](07-platform/connector-guide.md) | `server/internal/runparam/registry.go:85`、`server/main.go:1605-1607` |
| ★ `DEVICE_NAMES_ACROSS_GROUPS` | `false` | 组成员与研判 AI 也能看到未纳管地址对应的其他组主机名、虚拟机名；全局管理员始终可见，见 [未纳管地址是哪台设备](06-assets/asset-map.md#34-未纳管地址是哪台设备) | `server/internal/runparam/registry.go:89` |
| ★ `TRAFFIC_LOOKUP_ENABLED` | `false` | 允许组内分析师从事件回查流量，研判 AI 也会在含可回查告警的事件里[按需回查](03-detection/triage.md#52-流量回查query_traffic)。需先配置 `HOST_CREDENTIAL_KEY` 和[组内流量源](07-platform/integrations.md#12-从事件回查流量)，关闭时仍允许管理员测试连接 | `server/internal/runparam/registry.go:87` |
| ★ `CONNECTOR_EVENTS_PER_MINUTE` | `30000`（512–10000000） | 每节点每集成每分钟的额度。解析前按行数与向上取整的每 2048 字节份数中的较大值扣除，单批最多 512，无效批次也扣。超额、队列积压超过 1000 条消息或 60 秒内无成功采样时回 429。升级前请把旧值 500–511 调到至少 512，越界环境变量会阻止启动，越界控制台值会回退到默认值 | `server/internal/runparam/registry.go:86`、`server/main.go:1608-1613` |
| `DYGK_CONTROL_SOCKET` | 编排注入 `/run/openxdr/deception/control.sock` | 独立欺骗引擎控制通道 socket | `server/main.go:469` |

### agent / sensor 与独立服务

| 变量 | 默认值 | 说明 | 依据 |
|---|---|---|---|
| `OPENXDR_SERVER` | `http://127.0.0.1:8081` | agent/sensor 连接 server | `agent/src/main.rs:76`、`sensor/src/main.rs:107` |
| `OPENXDR_CA` / `OPENXDR_CERT` / `OPENXDR_KEY` | 空 | mTLS 三件套，须同时配置 | `agent/src/tls.rs:16-32`、`sensor/src/tls.rs:16-18` |
| `OPENXDR_STATE_DIR` / `OPENXDR_SPOOL_MAX_BYTES` | `/var/lib/openxdr/agent`（Windows `%ProgramData%\OpenXDR\state`）/ 256 MiB | agent 状态目录与 spool 上限 | `agent/src/delivery.rs:32-62` |
| `OPENXDR_COMMAND_ID` | 由平台指令注入 | agent 给指令拉起的进程树打标 | `agent/src/collector/mod.rs:115` |
| `SENSOR_IFACE` / `SENSOR_WORKERS` / `SENSOR_BACKEND` | `eth0`（Windows `all`）/ CPU 数夹 1–8 / `afpacket`（Windows `pktmon`） | 探针网卡、并行度、后端 | `sensor/src/main.rs:40-65`、`sensor/src/main.rs:106-126` |
| `SENSOR_GRPC_COMPRESSION` | 空（关闭），仅认 `gzip` | 探针上行压缩 | `sensor/src/report.rs:17-22` |
| `SANDBOXD_ADDR` / `SANDBOXD_KEY` / `SANDBOXD_TLS_CERT` / `SANDBOXD_TLS_KEY` | `:8090` / 必填 ≥32 字符 / 空 / 空 | 沙箱守护进程监听、共享密钥、TLS（证书与私钥同配） | `server/cmd/sandboxd/main.go:41-59` |
| `SANDBOX_IMAGE` / `SANDBOX_MEMORY` / `SANDBOX_CPUS` / `SANDBOX_PIDS` / `SANDBOX_WORK_SIZE` | `openxdr-sandbox:latest` / `1g` / `1.5` / `256` / `512m` | 沙箱容器资源限制 | `server/cmd/sandboxd/main.go:48-54` |
| `SANDBOX_MAX_RUNS` / `SANDBOX_MAX_MINUTES` | `4`（≥1）/ `60`（≥1） | 并发执行上限与单次时长 | `server/cmd/sandboxd/main.go:62-70` |
| `COMPOSE_PROFILES` / `DYGK_VERSION` / `DYGK_BIND_IP` / `DYGK_PORT_RANGE` | 未启用 / 安装 `latest`、源码 `local` / `127.0.0.1` / `18080-18179` | 独立引擎启用、镜像、宿主绑定与端口 | `./docker-compose.yml:163-184`、`deploy/install/docker-compose.yml:119-133` |
| `DYGK_SOURCE` / `DYGK_LOCAL_SOURCE` / `DYGK_UPSTREAM_TOKEN` | `local` / `local-source` / 空 | 源码构建来源、目录与远端读取令牌（BuildKit secret） | `./docker-compose.yml:169-170`、`./docker-compose.yml:213-215` |
| `POSTGRES_PASSWORD` / `OPENXDR_VERSION` | 根编排 `openxdr`；安装编排必填 | 数据库口令；安装编排镜像标签 | `./docker-compose.yml:24`、`deploy/install/docker-compose.yml:28` 与 `deploy/install/docker-compose.yml:40` |
| `SYSLOG_PORT` | `514` | 仅 compose 宿主机映射端口 | `./docker-compose.syslog.yml:8-9` |

> 完整变量约 183 个（`server/main.go` 与各包 `os.Getenv`）；`server/main.go` 读取项另见 [检测与降噪主链路](03-detection/pipeline.md#server-环境变量全清单servermaingo)，AI 助手变量见 [AI 运行时](04-ai/runtime.md)，沙箱变量与部署见 [Orchestrator Copilot、会话与工具](04-ai/copilot.md#沙箱模式) 与 [离线沙箱说明](../deploy/sandbox/README.md)。

**校验与失败策略**：`parseAIEnvInt` 对 AI 整数项做范围校验，格式错或越界直接退出（`server/main.go:853-872`）；`AI_MAX_OUTPUT_TOKENS` 低于下限向上夹紧、超上下文一半按一半（`server/main.go:881-889`）；`DISPLAY_TZ` / `MAINTENANCE_TZ` 无效退出（`server/main.go:141-144`、`server/main.go:1255-1258`）；`CONTAINMENT_ENABLED/SCOPE`、`DECEPTION_ENABLED`、`TRUSTED_PROXIES`、`SYSLOG_TRUSTED_RELAYS`、`IDENTITY_SOURCES_JSON`、`PI_QUERY_DATABASE_URLS`、`INTEGRATION_WEBHOOK_ALLOW` 非法均拒绝启动；`getenvInt` 非整数静默回默认，`envDuration` 非正数告警回默认（`server/main.go:1723-1757`）。`DB_MAX_IDLE_CONNS` 不超过 `DB_MAX_OPEN_CONNS`（`server/main.go:492-494`）。

## 外部系统集成 API

无需额外环境变量，只要求已配置 `HOST_CREDENTIAL_KEY`（安装脚本默认生成）。游标签名密钥由它按用途派生（`server/main.go:1588-1599`），集群各节点一致；更换主密钥只让 1 小时内旧游标失效，Token 仍按库中摘要与到期/吊销验证。没有主密钥时集成 API 返回 503，控制台不签发 Token、不建订阅（`server/main.go:1586-1619`）。

- **闸门在控制台**：只有全局管理员能在「产品对接」创建并启用集成、配置负责人/授权组/scopes、签发 Token；没有启用的集成与有效 Token 即无外部访问。Token 不得放进 URL。
- **出站推送**：默认只允许公网 HTTPS；内网工单在「产品对接 → 内网推送放行」填精确域名或 CIDR，或由 `INTEGRATION_WEBHOOK_ALLOW` 锁定（`server/main.go:433`）。环回、链路本地、元数据地址始终拒绝；目标 URL 不得带 userinfo、查询参数或片段；不跟随重定向、不继承 HTTP 代理；DNS 校验与实际拨号同址；TLS 证书必须有效。投递 worker 多节点由数据库租约协调（`server/main.go:1751-1762`、`server/internal/integration/worker.go:171-179`）。
- **队列语义**：暂停订阅消息原地保留，停用集成取消未发消息；暂停积压超 24 小时转 dead，可清理前重放；终态记录保留 30 天；幂等结果保留 7 天。指标 `openxdr_integration_deliveries`、`openxdr_integration_oldest_pending_seconds`、`openxdr_integration_attempts_retained` 与 429 计数；队列指标为数据库全局快照，跨节点取 max（`server/internal/telemetry`，见 [队列、集群与可观测性](07-platform/cluster.md#健康与指标)）。
- **AV 写入**：`av:write` 集成恰好授权一个组，`POST /api/integration/v1/av/events` 单条 ≤256 KiB、202 表示队列已接收；`GET /api/integration/v1/av/rules` 下发全部启用规则。见 [文件检测与 AV](03-detection/av.md)。
- **接口与契约**：完整端点、权限、资产导出、事件订阅、工单回写、flowinput 与限制见 [外部系统集成](07-platform/integrations.md)；只读 API 见 [REST API 参考](07-platform/api.md#外部系统只读-api)；机器契约 [OpenAPI](openapi/integration-v1.yaml)。

## 独立欺骗引擎统一启动

在安装目录 `.env` 追加 `COMPOSE_PROFILES=dygk`（已有 profile 逗号保留），继续 `docker compose up -d`。平台自动识别版本、下发配置并签发运行身份；控制台选择平台托管后无需独立启动参数（`deploy/install/docker-compose.yml:119-133`）。`DYGK_VERSION` 锁定镜像标签（生产宜锁定）；`DYGK_BIND_IP` / `DYGK_PORT_RANGE` 控制宿主绑定与站点端口，默认只绑回环；控制与状态卷由主编排注入，不要挂给其他服务（`./docker-compose.yml:180-182`）。源码构建用 `DYGK_SOURCE=local`（默认，`local-source/` 被 Git 忽略）或 `remote`（按锁文件拉取，私有源需 `DYGK_UPSTREAM_TOKEN` 经 BuildKit secret，`integrations/dygk/README.md:51-105`）。HA 环境见 [HA 环境中的独立 DYGK 引擎](../deploy/ha/dygk.md)；运行包、发布授权与回退见 [统一启动的欺骗引擎](../integrations/dygk/README.md)，设计见 [独立欺骗引擎](08-deception/engine.md)。

## 9. 失败策略、边界与已知限制

- **启动即校验**：规则快照加载失败、TLS 半配置、凭据加密密钥格式错、目录同步配置错、集成/诱饵/自主响应配置错均直接退出，不猜测降级（`server/main.go:185-190`、`server/main.go:554-561`、`server/main.go:840-849`）。
- **明文默认仅限调试**：根编排未配 TLS 时 gRPC 明文并打 WARN（`server/main.go:1309-1311`）；生产必须 mTLS。Web 控制台依赖 HTTPS（在线接入脚本强制）。
- **Syslog 边界**：无 TLS、无 octet-counting；计数按节点、不合并；`published` 非落库；转发器若是资产必须列入 `SYSLOG_TRUSTED_RELAYS`，列入后可自称任意 hostname。
- **响应边界**：未配 `ISOLATION_ALLOW` 不隔离主机；未配签名私钥不能开响应；换签名私钥需逐台清固定公钥；跨节点确认丢失为 `unknown`；`exec`/隔离等不自动重放。`execblock` Linux 依赖 BPF LSM/BTF/IMA，agent 不自动改内核启动参数，停机至恢复期间无保护；Windows 无代码签名，Win11 智能应用控制可能拦截（见 [端点采集 agent](02-collection/agent.md)）。
- **AI 与运行时**：`AI_BASE_URL` 内网端点默认不走 `HTTP_PROXY`（`AI_USE_ENV_PROXY=false`）；`AI_MODEL` 空则只做规则与关联；`AI_TIMEOUT_SECONDS` 同时作用于 Solaris 流式空闲看门狗；控制台密钥依赖 `HOST_CREDENTIAL_KEY`。
- **多节点**：`HOST_CREDENTIAL_KEY`、`COMMAND_SIGNING_KEY_FILE`、`TLS_*` 各节点须一致；`DB_MAX_OPEN_CONNS` 之和不超过 PostgreSQL `max_connections`（`server/main.go:486-489`）；每节点 `SOLARIS_DATA_DIR` 独立，会话由 `SessionNodeRouter` 路由，不可达时 fail-closed 返回 409/502（见 [AI 运行时](04-ai/runtime.md)）。
- **归档不变式**：一旦 `eventarchive swap` 切走分区，`EVENT_ARCHIVE_READ=1` 与 `EVENT_ARCHIVE_DEDUP=1` 必须同时开启，否则查询不完整或迟到事件重复告警（`server/main.go:1478-1492`、`server/main.go:1158-1175`，详见 [冷归档](07-platform/archive.md)）。
- **未验证/外部依赖**：微步与 VirusTotal 需供应商授权及出口 IP 绑定；自定义订阅（如 abuse.ch ThreatFox / URLhaus）需自备密钥，添加后以最近成功时间与条目数验收；DYGK 公开镜像发布受上游分发授权约束（`integrations/dygk/README.md:164`）。

## 源码地图

| 路径 | 职责 |
|---|---|
| `server/main.go` | 启动装配、全部 `start*`、环境变量读取、HTTP/gRPC/syslog 监听、`publicMux`、优雅退出 |
| `server/internal/grpcsvc/tls.go` | gRPC mTLS 选项与半配置校验 |
| `server/cmd/gencerts/main.go` | CA、server/client/主机绑定证书与 `command-signing.key` 生成 |
| `server/internal/enroll/` | 在线接入服务、令牌、CSR 签发、安装脚本与分发（`http.go`、`dist.go`、`install*.sh`、`sensor-install.*`） |
| `server/internal/syslog/` | syslog UDP/TCP 接收、解析、资产归属、受信转发器、状态计数 |
| `server/internal/notify/` | Webhook 目标、格式、突发合并、通知健康与指标 |
| `server/internal/threatbook/` | 微步 IP 分析客户端、缓存与额度 |
| `server/internal/intel/feeds.go`、`server/internal/intel/feeds_custom.go` | 订阅源定义、自定义订阅、有效期与清理 |
| `server/internal/suppress/` | 抑制规则存储、匹配、内置良性链同步 |
| `server/internal/response/` | 响应 Hub、指令签名、目标校验、指令下发与核验 |
| `server/internal/containment/` | 自主响应快慢路径、处置等级、租约、熔断、SSO 停用、边界网关（AV 与 `confirmed` IOC 只提出；模糊命中只告警） |
| `server/internal/av/`、`server/internal/vtlookup/`、`server/cmd/avscanner/` | AV 结论解析与接入、VirusTotal 文件查询缓存与额度、集中扫描节点 |
| `deploy/av/` | 集中扫描节点镜像、入口脚本、clamd/freshclam 配置与独立编排 |
| `server/internal/maintenance/` | 夜间维护窗口、重启后收敛、Patroni 计划切换 |
| `server/internal/aiconf/aiconf.go` | AI 配置默认值与范围常量、控制台覆盖 |
| `server/internal/auth/auth.go` | admin 初始化、登录、角色与权限 |
| `server/cmd/sandboxd/main.go` | 离线沙箱守护进程配置与 `POST /exec` |
| `agent/src/main.rs`、`agent/src/tls.rs`、`agent/src/delivery.rs`、`agent/src/status_proto.rs` | agent 入口、mTLS、状态目录/spool、本机只读状态 |
| `sensor/src/main.rs`、`sensor/src/report.rs` | 探针入口、后端/worker 配置、上行压缩与批量上报 |
| `docker-compose.yml`、`deploy/install/docker-compose.yml`、`docker-compose.syslog.yml`、`deploy/install/docker-compose.syslog.yml` | 单机、安装与 syslog 编排 |
| `deploy/install/install.sh`、`deploy/install/RELEASE_NOTES.md` | 一行安装脚本与版本说明 |
| `deploy/nats.conf` | NATS 消息上限与 JetStream 落盘间隔 |
| `deploy/ha/` | HA 编排、证书、Patroni/NATS/Keepalived、备份与验收 |
| `deploy/sandbox/`、`deploy/av/`、`integrations/flows/`、`integrations/dygk/` | 离线沙箱、集中 AV 扫描节点、流量导入、独立欺骗引擎运行包 |

### ????? IP ????

?????????????? `CONTAINMENT_AUTO_BLOCK_INTEL_IP=true` ?????? IP ???????????????????????????? `CONTAINMENT_INTEL_IP_MAX_PER_HOUR`??? 10??`CONTAINMENT_INTEL_IP_INCLUDE_PRODUCTION=true` ??????????????????????? IP ?????????????????????????????
