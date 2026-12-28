# 资产图谱与攻击面

资产图谱回答运维问题：这台机器是干什么的、有多重要、依赖谁、被谁依赖；攻击面回答安全问题：哪些服务暴露在哪一层、谁在访问、哪些内网地址还没纳管。事实全部来自确定性采集（agent 设备清单、网络事件、软件清单、区域定义），AI 只负责解读角色与重要程度，暴露面、盲区和风险分按规则计算。服务端实现在 `server/internal/assetmap`、`server/internal/graphqueue`、`server/internal/ipdb` 与 `server/internal/api/assetmap.go`；采集端在 `agent/src/collector/inventory*.rs` 与 `agent/src/collector/cloud.rs`；前端页面为「资产 → 资产图谱 / 攻击面」以及资产详情页的「资产画像」。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[事件模型](../01-overview/events.md)、[软件漏洞](vulns.md)、[外部变更记录与资产生命周期](changes.md)、[身份来源与关联](identity.md)、[数据模型与存储](../01-overview/data-model.md)、[AI 事件研判](../03-detection/triage.md)、[自主响应与响应处置](../05-response/autonomous-response.md)、[REST API 参考](../07-platform/api.md)、[服务端运行时与启动装配](../01-overview/runtime.md)、[管理控制台](../07-platform/console.md)、[端点采集 agent](../02-collection/agent.md)。

## 1. 总览与数据来源

`server/main.go:921` 的 `startAssetMap` 装配两个集群单活任务：`assetmap.Engine`（`server/main.go:932`，单活名 `assetmap`）物化资产画像与依赖边并按需触发 AI 标注；`assetmap.Enricher`（`server/main.go:945`，单活名 `ipinfo`）为公网目的地址补背景信息。两者默认每分钟一轮（`Interval: time.Minute`，`server/main.go:927`、`server/main.go:940`）。

| 事实 | 来源 | 说明 |
|---|---|---|
| 监听端口与属主进程 | agent 设备清单，`class_uid=5001` | Linux 读 `/proc/net/{tcp,tcp6,udp,udp6}`，Windows 读 IP Helper；每 60 秒比对，变化或满 6 小时才上报（`agent/src/collector/inventory.rs:33`、`agent/src/collector/inventory.rs:36`）；单条最多 512 个监听（`agent/src/collector/inventory.rs:39`） |
| 云环境 | agent 设备清单，5001 的 `device.cloud` | 启动时探测 AWS / Azure / GCP / 阿里云 / 腾讯云元数据服务（`agent/src/collector/cloud.rs:40`）；拿不准就不报 |
| 系统显示名 | 5001 的 `device.os` | 发行版+版本，物化到 `assets.os_display`，覆盖文档导入时声明的值；`assets.os` 仍只存 `linux` / `windows` |
| 本机容器与地址 | 5001 的 `device.containers` | 每台上限 256 个（`server/internal/assetmap/inventory.go:190`、`server/internal/assetmap/inventory.go:193`）；旧 agent 不带该键时保留库里原值 |
| 网卡、邻居表与 Proxmox 虚拟机 | 5001 的 `device.network`（仅 Linux） | 只读本机已有的数据，不发探测包（`agent/src/collector/neighbors.rs`）；网卡与虚拟机物化到 `assets.network`，邻居写 `neighbors` 表，用来认出未纳管地址，见 [未纳管地址是哪台设备](#34-未纳管地址是哪台设备) |
| 软件清单 | agent 5020 | 物化到 `assets.software` / `software_at`，供漏洞匹配；解析见 `server/internal/assetmap/inventory.go:33` |
| 依赖边 | 网络事件 4001 | agent 出站连接与 sensor 会话，归一化成 `asset_links` 行 |
| 见过的程序 | UEBA 基线 `process_baselines` | 只作为 AI 标注的参考事实（`server/internal/assetmap/annotate.go:203`） |
| 区域定义 | `zones` 表（按组） | 组管理员在「攻击面 → 网段与区域」维护 |
| AI 标注 | 标注模型 | 角色、功能说明、重要程度 1-5、处置等级与依据、关系/服务/外联说明 |
| 公网地址背景 | `ip_infos` 表 | 离线 IP 归属库、PTR、VirusTotal，由 `ipinfo` 单活补全 |

事件接入事务中，落库成功后立即调用 `graphqueue.Capture` 登记图谱待办（`server/internal/ingest/processor.go:272`）；待办表由 `graphqueue.EnsureSchema` 建立（`server/internal/ingest/processor.go:99`）。

## 2. 处理流程

```
events(4001/5001/5020) ──落库同事务──▶ graphqueue.Capture ─▶ assetmap_queue
                                                              │
assetmap.Engine(leader, 1m) ◀────────────────────────────────┘
  ├─ lockGraphBatch：advisory xact 锁（暂停维护/重建）
  ├─ queue 模式：queuedEvents（FOR UPDATE SKIP LOCKED）
  │  legacy 模式：(ts,id) 游标查询 events
  ├─ 物化：asset_links / neighbors upsert、assets.inventory/network/software 更新
  ├─ 游标 (ts,id) 水位推进（仅严格前进）+ graphqueue.Ack
  ├─ 每小时：清理 last_seen 早于 30 天的边与邻居
  └─ AI 已配置：annotateDue → FactsOf → 模型 → 写 assets（行锁 + 锁定字段）
ipinfo.Enricher(leader, 1m)
  ├─ candidates：最近一周告警对端 → 最近一周外联按连接量
  ├─ ipdb.Lookup（本地 mmdb） / PTR / VirusTotal（限额）
  └─ 写 ip_infos；VT 达阈值时同步 intel（source=virustotal）
读侧：LoadGroup/LoadAll → Group.Graph() / Group.Surface() / FactsOf()
      → GET /api/asset-map、/api/attack-surface、/api/assets/{id}/profile
```

## 3. 物化与依赖边

### 3.1 设备清单物化

`inventory`（`server/internal/assetmap/inventory.go:99`）从 5001 事件体解析监听、云环境与系统显示名，把 agent 数据当不可信输入：

- 监听只收 `proto` 为 `tcp` / `udp`、地址可解析、端口 1–65535 的条目；按（协议、地址、端口）去重，最多 512 条，按协议/端口/地址排序；进程名清洗截断 64 字符，路径 256、包名 128（`server/internal/assetmap/inventory.go:70`、`server/internal/assetmap/inventory.go:168`）。
- 云信息要求 `provider` 在白名单 `aws / azure / gcp / aliyun / tencent` 且 `instance_id` 非空（`server/internal/assetmap/inventory.go:95`）；缺关键字段就当不在云上，`public_ip` 不合法则留空。
- 系统显示名清洗截断 128 字符；旧 agent 不带该键返回空串。
- 本机容器 `hostedContainers`（`server/internal/assetmap/inventory.go:193`）要求 `uid` 非空且不超过 64，每个容器最多 16 个非回环地址，总上限 256。

物化写入在 `Engine.batch`（`server/internal/assetmap/engine.go:147`）内完成，同一批取每台资产最新的 5001/5020 快照，并且只接受比已物化更新的快照（`inventory_at IS NULL OR inventory_at < $4`、`software_at` 同理），乱序到达的旧快照不回滚状态。`os_display` 用 `COALESCE(NULLIF($5,''), os_display)` 只在新事件带值时覆盖；`containers` 用 `COALESCE($6::jsonb, containers)`，旧 agent 不带该键时保留原值。软件清单 `software`（`server/internal/assetmap/inventory.go:33`）只接受 `dpkg` / `rpm`，包数 1–20000，每项必须 4 列；RPM 允许源码包两列为空，但不允许只缺一列。

### 3.2 依赖边归一化

连接身份由 `eventLink`（`server/internal/assetmap/links.go:158`）统一给出，日常消费与 `graphaudit` / `graphrebuild` 共用：

1. `connOf`（`server/internal/assetmap/links.go:29`）从事件体 `src_endpoint` / `dst_endpoint` / `process` / `container` / `connection_info.direction` 取两端；协议取 `conn_tuple` 前缀，缺省 `tcp`；进程在容器里记成「容器/进程」，区分哪个容器发起。
2. sensor 会话的源地址不在本资产登记地址里时，按入站处理；入站只记发起方未纳管、目的为本机登记地址、且通过 `dependency` 的连接，此时 `src_asset_id` 为空、不记本机服务端进程。发起方已纳管时由它自己的出站边覆盖。
3. 出站源地址缺省或为未指定地址时，由 `sourceOf`（`server/internal/assetmap/links.go:80`）取资产登记的与目的同族地址，私网优先；没有可用地址就不记。
4. `dependency`（`server/internal/assetmap/links.go:110`）剔除回环、组播、链路本地、未指定、自连、云厂商实例元数据服务（`100.100.100.200`、`fd00:ec2::254`，见 `server/internal/assetmap/links.go:102`；`169.254.169.254`、`169.254.0.23` 已按链路本地剔除），以及源地址不是本机登记地址且与目的同处私网段的连接（宿主机内 docker 网桥等容器间通信）。私网同网段按 IPv4 /16、IPv6 /64 判断。
5. 连接器事件的任一端是别的组的资产地址时不建边：连接器只对自己的授权组负责（`foreign`，`server/internal/assetmap/links.go:152-155`、`server/internal/assetmap/links.go:172-178`）。
6. 旧版 agent 出站事件只有 `process_guid` 没有进程名时，`processNamesFrom`（`server/internal/assetmap/engine.go:402`）回查同一进程的 1007 启动事件补名字。

`asset_links` 以（`src_ip`, `dst_ip`, `dst_port`, `proto`, `process`）为唯一键（`server/internal/assetmap/engine.go:123` 的 `upsertLink`）：计数相加，`first_seen` 取最小、`last_seen` 取最大，`src_asset_id` 用 `COALESCE` 保留已有归属；`external` 标明这条边只由第三方连接器的流量得出，第一方也看到同一条连接后变为 `false`。对端是哪台资产在**读取时**按 IP 解析，发现的机器后来纳管后图谱自动连上。引擎启动时 `dropNonDependencies`（`server/internal/assetmap/engine.go:443`）删掉源地址为 `0.0.0.0` / `::` 或目的为实例元数据地址的旧边；每满一小时清理 `last_seen` 早于 30 天的边（`linkTTL`，`server/internal/assetmap/engine.go:29`）。

游标是 `(ts,id)` 元组：`batchWatermark`（`server/internal/assetmap/engine.go:368`）只在本批最大 `(ts,id)` 严格大于当前游标时推进，空批次不推进；旧格式裸时间游标按 `(ts, uuid.Max)` 读入（`server/internal/assetmap/engine.go:102`）。依赖边/清单更新、游标 upsert 与待办删除在同一事务提交，整批失败全部回滚。冷归档切换闸门把 `settings[assetmap.cursor]` 当作物化进度证明，空区间不推进会按「未追平」保守拒绝（`server/internal/eventarchive/guard.go:267`、`server/internal/eventarchive/guard.go:329`）。

### 3.3 容器地址归属

`hostedAddrs`（`server/internal/assetmap/view.go:119`）把纳管主机上容器（或别的网络命名空间）的地址归到那台主机，避免图谱上多出「未纳管主机」：

- 优先采用 agent 清单 `device.containers` 上报的地址（只被动接收连接的容器也认得出）；
- 其次从 `asset_links` 推断：`src_asset_id` 对应主机、源地址是私网、又不是任何资产登记地址的，归到该主机；
- 同一地址出现在多台主机上（各自的 `docker0` 都是 `172.17.0.0/16`）无法判断归属时，两边都删除并记为歧义。

### 3.4 未纳管地址是哪台设备

`server/internal/devices` 用 MAC 把未纳管的内网地址对到一台设备，图谱、攻击面与研判上下文共用。数据全部来自 agent 已有的清单，不扫描。**结果只供展示与研判参考**：不建资产，不参与归属、关联与处置；清单里的 `device.network` 在规则与情报匹配前就拿掉（`server/internal/ingest/processor.go:306`），邻居表里有个恶意地址不等于主机连过它。

写入时每份清单的邻居都算，按（资产, 地址, MAC）合并首次与最近时间（`server/internal/assetmap/engine.go:328`），主机时钟超前的按平台当前时间记；30 天没再看到的每小时清理。读取时按组判断（`At`，`server/internal/devices/devices.go:275`），依次为：

| 情况 | 结论 |
|---|---|
| 同一地址在 7 小时内有几个 MAC 应答 | 地址冲突、代答或欺骗，标「无法确定」，不给名称 |
| `00:00:5e:00:01:*` | VRRP 虚拟地址 |
| MAC 是某台纳管主机的网卡 | 那台纳管主机 |
| MAC 是某台 Proxmox 虚拟机或 LXC 容器的网卡 | 虚拟机名称、编号与宿主机 |
| MAC 出现在几台机器上（克隆），或应答了 8 个以上的地址 | 不给名称，只给网卡厂商 |
| 没有邻居记录，但在本组主机的容器网段里、又不在局域网段里 | 容器网段地址 |

厂商取自随程序内置的 IEEE 前缀表（`server/internal/devices/oui.go`），随机 MAC 查不到。不同组的内网常是两个地方的同一段地址，所以邻居不跨组合并；「全部组」视图只问和这个地址有往来的组，几个组各有说法时不给设备（`server/internal/assetmap/view.go:192`）。

主机或虚拟机属于别的组时，名称默认只有全局管理员能看到，组成员与研判只得到网卡厂商。虚拟化宿主机单独分在一组时，可打开运行参数 `DEVICE_NAMES_ACROSS_GROUPS`（默认关，`server/internal/runparam/registry.go:89`），让组成员与研判也看到（`server/internal/devices/devices.go:174`）。

## 4. 区域、暴露级别与攻击面

### 4.1 区域判定

`Classify`（`server/internal/assetmap/zone.go:36`）的优先级：**组管理员手工指派 > 组内网段（最长前缀）> 云元数据 > 按 IP 公私**。`zones` 表的 `kind` 取 `internal / dmz / external / cloud`；`response_tier` 可选 `lab / production / core`，供自主响应定级使用。

| 区域类型 | 判定要点 |
|---|---|
| `internal` 内网 | 无公网地址；CGNAT `100.64.0.0/10`（Tailscale 等覆盖网）与 IPv6 ULA 也算内网（`server/internal/assetmap/zone.go:27`、`server/internal/assetmap/zone.go:30`） |
| `dmz` 隔离区 | 组管理员定义的网段 |
| `external` 公网区 | 带公网地址，或组管理员定义的公网网段 |
| `cloud` 云上 | agent 读到云元数据，`Name` 为云厂商标识 |

`Exposure`（`server/internal/assetmap/zone.go:75`）给出暴露级别：公网区或云上有公网 IP 算 `internet`；资产任一登记地址是公网地址也算 `internet`；`dmz` 区域算 `dmz`；其余 `internal`。网段在 API 层校验并规范成网络地址写法（`server/internal/api/assetmap.go:453`），每组最多 64 个；删除区域时把指派到它的资产 `zone_id` 清空，回到自动划分（`server/internal/api/assetmap.go:157`）。

### 4.2 攻击面与风险分

`Group.Surface`（`server/internal/assetmap/surface.go:103`）把每台资产的每个（协议, 端口）算作一条暴露面：回环监听跳过，绑在 `0.0.0.0` 与 `::` 的双栈监听合成一条，`addrs` 并列；绑在具体公网地址上的服务直接升为 `internet`。`ExposedService`（`server/internal/assetmap/surface.go:17`）带进程、所属包、重要程度、观测访问来源与 `fromPublic` 标记。

风险分 `Score`（`server/internal/assetmap/surface.go:94`）= 暴露级别权重 × 端口风险权重 × 重要程度（未标注按 3）：

| 因子 | 取值 |
|---|---|
| 暴露级别 | `internet` 20 / `dmz` 6 / `internal` 2（`server/internal/assetmap/surface.go:90`） |
| 端口风险 | `high` 3 / `medium` 2 / `low` 1（`server/internal/assetmap/surface.go:91`） |
| 重要程度 | AI 标注或人工指定的 1–5，未标注按 3 |

端口表 `services`（`server/internal/assetmap/ports.go:13`）把常见端口映射为名称、类别与风险档：`high` 覆盖 FTP、Telnet、MS-RPC、NetBIOS、SNMP、SMB、rsync、NFS、Docker API、etcd、SQL Server、Oracle、MySQL、RDP、PostgreSQL、VNC、WinRM、Redis、Kubernetes API、Proxmox VE、Elasticsearch、kubelet、Memcached、MongoDB 等；`medium` 覆盖 SSH、DNS、LDAP/LDAPS、Grafana、Kibana、NATS、HTTP-alt、HTTPS-alt、Prometheus、Docker API (TLS) 等；其余 `low`。未登记端口返回空名、`other`、`low`（`server/internal/assetmap/ports.go:60`），不夸大。

攻击面输出的其他约定：

- **访问来源**：按地址列出并排序，最多 10 个（`Peers`）；`PeerCount` 为去重后的来源数；来源里出现 `internet` 节点时 `FromPublic=true`，这是实际被外部访问的证据而非推测。通配地址上的服务，资产任一登记地址收到的连接都算它的来源。
- **汇总**：`Summary.Internet / DMZ / Internal` 按暴露级别计数；`High` 统计风险 `high` 且非 `internal` 的暴露面；`Blind` 为盲区数量；`NoInventory` 列出 `inventory_at` 为空（旧版 agent 或刚接入）的资产主机名。
- **盲区 `Blind`**（`server/internal/assetmap/surface.go:59`）：与本组资产有往来、未纳管的内网地址，分 `Ports`（本组连过它的端口）与 `Accessed`（它访问过的本组服务）两个方向；公网、别组已纳管资产不算盲区；别组资产只露 IP、不露主机名。带上认出来的设备。`Confirmed` 表示那里确实有一台设备（`server/internal/assetmap/view.go:209`）：在有往来的组的邻居表里、主动连过主机，或同一个服务被连过至少 4 次（`minContacts`，`server/internal/assetmap/view.go:36`，次数只是推断，反复连一台已下线的机器也会算进来）。其余多半是扫描扫过的空地址，与容器网段地址一样计入 `Summary.Unconfirmed`、不计入 `Blind`，页面默认收起，可用开关显示。
- **图上的访问方**（`server/internal/assetmap/surface.go:40`）：`asset` 本组资产、`discovered` 未纳管地址、`managed` 别组资产、`internet` 公网；`SurfacePath` 按（来源、资产、服务）聚合连接数。

### 4.3 资产图谱视图

`Group.Graph`（`server/internal/assetmap/view.go:316`）生成前端图：节点类型为 `asset` / `discovered` / `managed` / `internet`；同一对节点的连接合并为一条边，端口与进程去重，计数相加、`last_seen` 取最大。未确认有设备的未纳管地址不画；其余未纳管与别组节点按连接量保留前 300 个（`maxDiscovered`，`server/internal/assetmap/view.go:313`）。连公网的边附带 `Targets`：按地址列出连接量最多的 20 个公网目的（`maxTargets`，`server/internal/assetmap/view.go:423`），带背景信息与 AI 推断的用途/调查结论（`WithNotes`，`server/internal/assetmap/ipinfo.go:528`）。边上的 `Note` 先取发起方 `relation_notes`，再取反方向（`server/internal/assetmap/view.go:440`）。`LoadGroup`（`server/internal/assetmap/view.go:46`）只取最近 30 天内出现、且源资产/源 IP/目的 IP 触及本组资产的边；`LoadAll`（`server/internal/assetmap/view.go:52`）只给全局管理员，把全平台当一个组，跨组连接连成主机到主机。

## 5. AI 标注

### 5.1 事实与触发

`FactsOf`（`server/internal/assetmap/annotate.go:203`）汇总一台资产的事实：主机名、系统、地址、区域与暴露级别、云环境、监听（含回环标注）、端口表认不出且尚无更高结论的 `unknownServices`、内网出/入向依赖（对端按同组主机名显示）、公网目的地址个数与最多 30 个明细、见过的最多 80 个程序路径。`OutboundDetails` / `InboundDetails` 与 `PeerStat` 只给详情页，不进模型事实；对端列表经 `capSorted` 截断到 40（`server/internal/assetmap/annotate.go:318`）。发给模型前再经 `forModel`（`server/internal/assetmap/annotate.go:100`）把每个公网地址的端口截到 20 个、末尾注明总数——被全端口扫描过的地址能有上万个端口，整份事实会超过 Solaris 单条记录 1 MiB 的上限；详情页仍拿完整列表。

事实指纹 `fingerprint`（`server/internal/assetmap/annotate.go:92`，带 `v2:` 前缀）只哈希主机名、系统、区域、暴露级别、云、监听与未知服务；程序清单、公网目的地址、高频变化的内网出/入向对端及连接次数/时间不进指纹（连接关系仍照常喂给模型，并随 24 小时定时刷新更新），避免依赖边抖动导致反复调模型。存量资产的旧裸十六进制指纹在下次检查时静默就地升级为 `v2:` 指纹（不改 `annotated_at`、不触发上线全网重标）。

`annotateDue`（`server/internal/assetmap/annotate.go:112`）每轮最多标 3 台（`annotatePerRound`，`server/internal/assetmap/annotate.go:31`），已退役（`retired_at` 非空）的资产不再标注：

- 人工点了「重新标注」的（`annotate_requested_at` 非空）优先；
- 从未标过的新资产，等 `inventory_at` 到了或接入超过 10 分钟（`checkEvery`，`server/internal/assetmap/engine.go:31`）才开始，避免只凭主机名猜；
- 每 10 分钟做一次全量指纹核对（`checkEvery`）；指纹变化且距上次标注超过 1 小时（`annotateDebounce`，`server/internal/assetmap/annotate.go:33`）才重标；
- 达到 `Refresh` 周期强制重标，`ASSET_ANNOTATE_REFRESH_HOURS` 默认 24 小时（`server/main.go:928`），为 0 表示只在事实变化或人工要求时标注；
- 标注失败的资产隔一个 10 分钟周期再试，失败时刻只记在单活进程内存里；人工请求失败后清掉 `annotate_requested_at`。

### 5.2 模型调用与输出约束

`AIEnabled`（`server/internal/assetmap/annotate.go:408`）在 Solaris 运行时已配置或 `LLM.Enabled()` 时返回 true；未配置模型时不做标注，图谱与攻击面照常可用。模型来自 `llmFor("annotate")`，`startAssetMap` 关闭隐式思考并把输出限到 `ShortReplyTokens`（8000，`server/internal/triage/llm.go:25`），见 `server/main.go:931`。`annotate`（`server/internal/assetmap/annotate.go:415`）优先走 `airuntime.RunStructured`（画像 `xdr-worker-annotate`，schema `annotateSchema`，`server/internal/assetmap/annotate.go:360`），否则 `LLM.Chat`；提示词见 `server/internal/assetmap/annotate.go:327`。

模型输出按不可信处理（`parseAnnotation`，`server/internal/assetmap/annotate.go:502`）：只取第一个 JSON 对象，`role` 截 32、`summary` 截 300、`reason` 截 400；角色非空、`criticality` 必须在 1–5；`relations` 只保留事实里出现过的对端（最多 40），`egress` 用途只保留给过的公网地址；`services` 只接受 `unknownServices` 里的端口。`tierOf`（`server/internal/assetmap/annotate.go:624`）校正处置等级：认不出的按 `production`；模型给 `lab` 但重要程度大于 2 的自相矛盾，也按 `production`。

写入时重新用 `FOR UPDATE` 读资产行，只覆盖未被锁定的字段：`Lockable` 为 `role / summary / criticality / response_tier`（`server/internal/assetmap/annotate.go:45`）；`relations`、`annotated_at`、`annotated_facts` 总是更新并清掉 `annotate_requested_at`。服务说明按来源优先级写回（见「服务说明与调查」）。`criticality` 与 `response_tier` 会进入研判队列优先级和自主响应定级，详见 [AI 事件研判](../03-detection/triage.md) 与 [自主响应与响应处置](../05-response/autonomous-response.md)。

## 6. graphqueue 持久待办与维护

### 6.1 模式与切换

`server/internal/graphqueue/queue.go` 用 `settings[assetmap.delivery]` 控制投递模式（`server/internal/graphqueue/queue.go:15`）：

| 模式 | 含义 | 何时出现 |
|---|---|---|
| `legacy` | 按 `assetmap.cursor` 查询 `events` | 库中已有 `assetmap.cursor` 的旧库升级后默认保持 |
| `requested` | 新入库事件开始登记待办，工作者下一轮执行切换 | 新库（无游标）默认；或管理员手工把 `legacy` 改 `requested` |
| `queue` | 只消费 `assetmap_queue` 待办 | `Activate` 成功切换后 |

`EnsureSchema`（`server/internal/graphqueue/queue.go:20`）建 `assetmap_queue(event_id PRIMARY KEY, event_ts, enqueued_at)`、索引 `(enqueued_at, event_id)`、设置初始模式，并在 `events` 为普通表时挂 `AFTER DELETE` 触发器 `openxdr_assetmap_release` 清理待办（`class_uid IN (4001,5001,5020)`；`openxdr.moving_rows='on'` 时跳过，供分区迁移使用；分区表侧另有退役清理逻辑，见 `server/internal/eventpart/schema.go:165`）。`Capture`（`server/internal/graphqueue/queue.go:48`）在事件入库同事务执行，只对 4001/5001/5020 生效，`legacy` 模式不登记，`ON CONFLICT DO NOTHING` 保证重复投递不重复计数。

`Activate`（`server/internal/graphqueue/queue.go:98`）由图谱工作者触发，整体上限 30 秒、锁等待 5 秒：锁住 `settings` 模式行，`LOCK TABLE events IN SHARE ROW EXCLUSIVE MODE` 排空现有写事务，补登记 `ts > 旧游标` 的三类事件，再补齐最近 24 小时内每台资产尚未物化的最新一条 5001/5020 清单（防止慢时钟主机的清单因事件时间早于旧游标被跳过），最后把模式原子改成 `queue`；失败保留 `requested`，下一轮重试。

已有 `assetmap.cursor` 的库升级后先保持 `legacy`，确认**所有写入节点与图谱工作者都运行支持持久待办的版本**后执行：

```sql
UPDATE settings SET value='"requested"'::jsonb, updated_at=now()
WHERE id='assetmap.delivery' AND value='"legacy"'::jsonb;
```

不要手工跳过 `requested` 直接写 `queue`。`Engine.Run` 在 `legacy` 模式打印告警（`server/internal/assetmap/engine.go:58`）。切换前已被旧游标漏掉的历史事件不会自动修复；切换后不要直接回滚到不支持待办的旧版本，也不要手工改回 `legacy`。

`Engine.batch`（`server/internal/assetmap/engine.go:147`）在 `queue` 模式下用 `queuedEvents`（`server/internal/assetmap/queue.go:12`）领取待办：`ORDER BY enqueued_at, event_id LIMIT 1000 FOR UPDATE SKIP LOCKED`，再按 `event_id + event_ts` 回查事件；消费按入库待办顺序推进，不以事件时间过滤，补传的旧事件也能进入图谱。提交事务时 `graphqueue.Ack`（`server/internal/graphqueue/queue.go:151`）删除已领取待办；回滚则待办保留可重试。`settings.assetmap.cursor` 仍随批推进以记录进度，但 `queue` 模式下不再决定消费范围。

### 6.2 维护锁、只读核对与重建

图谱消费与清理都取事务级咨询锁 `openxdr:assetmap-materialization`（`server/internal/assetmap/maintenance.go:9`、`server/internal/assetmap/maintenance.go:11`），只协调派生数据，不阻塞原始事件入库与待办登记。

**只读核对 `server/cmd/graphaudit`**（`server/cmd/graphaudit/main.go:23`，核心 `AuditGraph`，`server/internal/assetmap/audit.go:45`）：使用与日常消费相同的 `eventLink`、过滤与进程名回查逻辑，在一个 `REPEATABLE READ` 只读事务、同一 MVCC 快照中对比事件、待办与图谱。参数：`-since`、`-until`（左闭右开，必填 RFC3339）、`-max-events`（默认 100000，超限失败）、`-timeout`（默认 2 分钟）、`-replica-only`（要求备库，校验 `pg_is_in_recovery()`，连到主库直接失败）；`DATABASE_URL` 必填。每段查询 `statement_timeout=30s`，按小时分段扫描 4001 事件，每批 `FETCH FORWARD 1000`。输出 `GraphAudit`（`server/internal/assetmap/audit.go:29`）：`pending` 是快照中仍在待办里的记录，不参与差异；`missingLinks` 是窗口内观测到、图谱没有的边；`belowObservedCount` 是已有累计计数小于窗口内观测数的边；`examples` 最多 50 个差异样本。窗口内计数只是累计计数的下界，零差异不证明窗口外完整；核对使用资产当前登记地址与现存进程记录，历史 IP 变更或过期进程事件需另行核实；工具不重放、不修改计数。

**重建 `server/cmd/graphrebuild`**（`server/cmd/graphrebuild/main.go:23`，核心 `RebuildGraph`，`server/internal/assetmap/rebuild.go:27`）：必须显式 `-apply`；`-since` 必填、`-max-events` 默认 100000、`-timeout` 默认 10 分钟；`DATABASE_URL` 必填。要求全部工作者已升级到支持维护锁的版本，且主库、`assetmap.delivery=queue`、`since` 早于快照时间（`server/internal/assetmap/rebuild.go:53` 附近校验）。先取得会话级咨询锁（`pg_try_advisory_lock`），再在 `REPEATABLE READ` 事务里按保留的 4001 事件重建边与计数；事务内建 `assetmap_rebuilds` 记录并把原 `asset_links` 全量存进 `previous_links`，用临时表 `graph_rebuilt` 替换现存边（同键保留 ID，计数与时间按证据重设，窗口外旧边删除），同时确认快照内网络待办（`assetmap_queue` 中 4001 且 `ts` 在窗口内），库存/软件待办不受影响；快照之后入库的事件（即使事件时间早于快照）仍留在队列。失败或超限全部回滚；释放锁失败时把连接标记为坏连接，不归还连接池（`server/internal/assetmap/rebuild.go:133`）。重复执行会重新计算，不累加；原图 JSON 只是证据，不是自动回滚脚本。

## 7. 公网地址背景信息

`Enricher`（`server/internal/assetmap/ipinfo.go:56`）为公网目的地址补背景，缓存表 `ip_infos`（字段见 `server/internal/assetmap/ipinfo.go:504` 的 `PublicDest` 与 schema）。每轮（1 分钟）先取配置、刷新离线库，若 PTR 关、VT 无 key 且离线库未就绪则直接返回（`server/internal/assetmap/ipinfo.go:99`）。

- **候选地址**（`candidates`，`server/internal/assetmap/ipinfo.go:194`）：只补最近 7 天（`enrichWindow`）内还在连的公网地址，排除已纳管资产地址。顺序是先最近一周告警里出现的对端（`alertPeers`，`server/internal/assetmap/ipinfo.go:262`：最近 2000 条非指令触发、非连接器的告警，情报命中取 `intel:ip:` 规则 ID 中的地址，其余取告警事件的源/目的地址，最近的在前），再按 `asset_links` 最近一周连接量从多到少。最后是只有第三方连接器报过的地址（`externalPeers`，`server/internal/assetmap/ipinfo.go:233`：最近 500 条连接器告警的两端与代理转发前的来源），它们只查本地离线库，不做反向解析、不发给 VirusTotal。
- **PTR**：默认开启（`IPINFO_PTR=true`，`server/main.go:903`），每轮最多 20 个（`ptrPerRound`），单个超时 3 秒（`ptrTimeout`）；查无记录记为空，超时/DNS 出错等临时失败不落库，30 分钟后重试（退避只在内存，换节点或重启从头来）。实现见 `server/internal/assetmap/ipinfo.go:336`。
- **VirusTotal**：配置 `VT_API_KEY` 才查（每轮取控制台/环境配置）；请求 `GET /api/v3/ip_addresses/{ip}?relationships=resolutions`（`server/internal/assetmap/ipinfo.go:363`），取 AS 归属、ASN、国家、判恶意/可疑引擎数、历史解析域名（最多 5 个）。按 `VT_PER_MINUTE`（默认 4）与 `VT_PER_DAY`（默认 500）限额，`vtBudget`（`server/internal/assetmap/ipinfo.go:325`）按 UTC 日重置；429 停到下一轮，401/403 停一小时；404 视为查过但没有信息。**配置后资产连过的、告警里出现的公网 IP 会发给 VirusTotal**。
- **同步情报**：`syncIntel`（`server/internal/assetmap/ipinfo.go:427`）在 `VT_ALERT_MIN_ENGINES`（默认 3，`server/main.go:903`）大于 0 且 `malicious` 达到阈值时，写入 `intel`（`kind=ip`、`source=virustotal`、`severity=4`，到期 `TTL+24h`）；重查后不再达阈值则立即失效；人工或其他来源已有的同一地址不动。来源常量为 `virustotal`（`server/internal/assetmap/ipinfo.go:454`）。
- **离线归属库**：见下一节，与 VT 同类字段分开存、各自按到期重查（`server/internal/assetmap/ipinfo.go:472`）。
- **归属合并**：`publicDests`（`server/internal/assetmap/ipinfo.go:554`）里组织名、ASN、国家优先用 VirusTotal，缺的用离线库补；任一字段来自离线库就置 `IPDB=true`，控制台据此显示 DB-IP 署名链接。私网、保留与 CGNAT 地址不查离线库（`geoOf`，`server/internal/assetmap/ipinfo.go:457`）。
- **用途与调查结论**：`WithNotes`（`server/internal/assetmap/ipinfo.go:528`）给明细填 `Purpose`（资产标注写在 `relation_notes` 的公网用途）与 `Note`（`egress_notes` 里的调查结论）；只在接口层填，不回灌给模型。
- **缓存 TTL**：`IPINFO_TTL_DAYS` 默认 7 天（`server/main.go:940`）；每个来源各用各的 `ptr_at` / `vt_at` / `ipdb_at` 判断过期。

只读查询视图 `ip_infos` 对组开放：本组主机连过的公网地址、本组告警里 `intel:ip:` 命中的地址、本组告警对应事件的两端地址与代理转发前的来源（`deploy/pi-query/group-views.sql:56`；自动开通的 DDL 见 `server/internal/queryrole/queryrole.go:210`）。字段与说明见 `deploy/pi-query/group-views.sql:157`，Copilot 的 `xdr sql` 视图说明在 `server/internal/agentchat/service.go:1042`。

## 离线归属库

离线 IP 归属库在本地 mmdb 文件中查 AS 号、AS 组织名与国家，**不向任何外部服务发送地址**。实现 `server/internal/ipdb/ipdb.go`，更新工具 `server/cmd/ipdb`。

| 项 | 说明 |
|---|---|
| 数据源 | DB-IP Lite（CC BY 4.0），每月更新；同结构的 GeoLite2-ASN / GeoLite2-Country 改成相同文件名也能用，许可由使用者遵守（`server/internal/ipdb/ipdb.go:1`） |
| 文件名 | `dbip-asn-lite.mmdb` 与 `dbip-country-lite.mmdb`（`server/internal/ipdb/ipdb.go:19`），各自可缺 |
| 目录 | `IPDB_DIR`；server 镜像默认 `/opt/openxdr/ipdb`（`server/Dockerfile:55`）；未配置时启动日志说明一次，不填离线字段（`server/internal/ipdb/ipdb.go:46`） |
| 加载 | `Refresh` 比较修改时间与大小，文件被替换后下一次刷新重新打开，不用重启；打不开时保留原库继续查；库缺失日志只说明一次；类型不符（metadata `database_type` 不含 `ASN`/`Country`）拒绝打开（`server/internal/ipdb/ipdb.go:109`、`server/internal/ipdb/ipdb.go:140`） |
| 查询 | `Lookup` 取 `autonomous_system_number`、`autonomous_system_organization`、`country.iso_code`；解码失败按没有；只对公网地址查（`server/internal/ipdb/ipdb.go:74`） |
| 物化字段 | `ip_infos.ipdb_asn / ipdb_org / ipdb_country / ipdb_at`，与 VirusTotal 的 `asn / as_owner / country / vt_at` 分开存、各自到期重查 |
| 额度与缺失 | 每轮最多 1000 个地址（`ipdbPerRound`，`server/internal/assetmap/ipinfo.go:36`）；库缺失时字段留空；已加载的库文件被删除仍可用旧映射 |
| 更新命令 | `openxdr-ipdb [-dir <目录>] [-month YYYY-MM]`（`server/cmd/ipdb/main.go:38`）；`-dir` 默认 `IPDB_DIR`；默认取当月，未发布退回上月（DB-IP 只保留最近两个月） |
| 下载与校验 | 从 `https://download.db-ip.com/free` 下载 `dbip-{asn,country}-lite-YYYY-MM.mmdb.gz`（`server/cmd/ipdb/main.go:52`）；gzip 解压上限 512 MiB，`ipdb.Validate` 做结构校验、库类型校验并用 `8.8.8.8` 探测有记录（`server/internal/ipdb/ipdb.go:156`）；打印 sha256；两份都通过后原子改名替换，并写 `NOTICE` |
| 离线环境 | 在能联网的机器上跑完，把两个 `.mmdb` 拷入目标目录（先拷临时名再改名） |
| 署名 | 控制台用到离线库数据时明细带 DB-IP 署名链接；`README.md` 与 `README.en.md` 也指向本节。再分发库文件须附许可与署名（`server/cmd/ipdb/main.go:86`） |

发版镜像通过 `--build-context ipdb=...` 注入当月库：`deploy/ha/release.sh:66` 调用 `go run ./cmd/ipdb -dir "$ipdb/ipdb"`，`SKIP_IPDB=1` 可跳过（库为空、字段留空）；`server/Dockerfile:54` 把库目录拷入 `/opt/openxdr/ipdb/`。

## 服务说明与调查

端口表认不出的服务通过**服务说明**命名，存在 `assets.service_notes`，键为 `协议/端口`（如 `udp/5405`），值为 `ServiceNote`（名称、说明、风险档、来源、写入者、时间；`server/internal/assetmap/services.go:20`）。

| 来源 | 怎么来的 | 覆盖规则 |
|---|---|---|
| `ai` AI 识别 | 资产标注时，把端口表认不出、且没有更高结论的对外监听列为 `unknownServices`，模型凭进程名与路径命名；写入 `ServiceNote{Source:"ai"}`（`server/internal/assetmap/annotate.go:462` 的写回循环） | 只覆盖自己写过的，不覆盖调查与人工 |
| `investigation` 已调查 | 在服务详情点「调查」唤起 Copilot，AI 上机只读查证后用 `identify` 工具写回（`server/internal/agentchat/identify.go:29`） | 覆盖 AI 识别，不覆盖人工；遇到人工结论返回 `locked` |
| `human` 人工 | 服务详情里「标注服务」，`PUT /api/assets/{id}/services`（`server/internal/api/assetmap.go:389`） | 最高；清除后回到 AI 识别或端口推测 |

优先级由 `sourceRank` 定义：`ai=1`、`investigation=2`、`human=3`（`server/internal/assetmap/services.go:31`）。`SetServiceNote`（`server/internal/assetmap/services.go:53`）在事务里 `FOR UPDATE` 锁资产行：资产上必须存在该监听，旧来源优先级更高时返回 `errLowerSource`；`Name` 为空表示清除，同样遵守优先级。`CleanNote`（`server/internal/assetmap/services.go:87`）截断名称 32 字、说明 300 字，风险只接受 `high / medium / low` 或空；`Risk` 覆盖按端口推测的风险档，进而影响风险分。

调查入口在 `web/src/pages/AttackSurfacePage.tsx:272`：点「调查」关闭抽屉，用 `useHandoff`（`web/src/components/Handoff.tsx:26`）打开 Orchestrator Copilot 并填入可编辑草稿，提示词要求只读核查软件、服务单元与访问必要性、给出风险评估与建议，不修改配置或重启服务（`web/src/i18n.tsx:2391`）。调查会话里的命令照常受命令名单与审批约束，详见 [Orchestrator Copilot、会话与工具](../04-ai/copilot.md) 与 [命令执行闸门与审批](../04-ai/command-gate.md)。

**公网外联调查结论**同构地存在 `assets.egress_notes`，键为公网地址（`server/internal/assetmap/egress.go:21`）：`egress` 工具（`server/internal/agentchat/egress.go:29`）以 `investigation` 来源写入；`SetEgressNote`（`server/internal/assetmap/egress.go:31`）只收这台主机最近 30 天确实连过的公网地址，对不上时返回最近连过的最多 10 个公网地址（`server/internal/assetmap/egress.go:71`）；优先级与服务说明相同。当前 HTTP API 未见写入 `egress_notes` 的人工端点，人工可通过资产标注的 `relation_notes` 给用途（未发现独立人工 API，按当前代码记录）。

## 接口

`api.AssetMap`（`server/internal/api/assetmap.go:29`）在 `registerAIRoutes` 中挂到总路由（`server/main.go:1563`、`server/main.go:1564`；路径清单 `server/internal/api/assetmap.go:22`）。读接口按组 viewer，写操作按组角色；`aiEnabled` 返回 false 时拒绝标注请求，图谱与攻击面照常可用。

| 方法与路径 | 权限 | 说明 | 源码 |
|---|---|---|---|
| `GET /api/asset-map` | 组 viewer；`groupId=all` 仅全局 admin | `groupId` 必填；返回 `Graph`（节点/边） | `server/internal/api/assetmap.go:52` |
| `GET /api/attack-surface` | 组 viewer | 返回 `Surface`（暴露面、盲区、访问方、路径） | `server/internal/api/assetmap.go:78` |
| `GET /api/zones` | 组 viewer | 列出组内区域定义 | `server/internal/api/assetmap.go:94` |
| `POST /api/zones` | 组 admin | 新建区域，审计 `zone_created` | `server/internal/api/assetmap.go:110` |
| `PUT /api/zones/{id}` | 组 admin | 修改区域（组不能换），审计 `zone_updated` | `server/internal/api/assetmap.go:131` |
| `DELETE /api/zones/{id}` | 组 admin | 删除区域并清空资产指派，审计 `zone_deleted` | `server/internal/api/assetmap.go:157` |
| `GET /api/assets/{id}/profile` | 组 viewer（资产在范围内） | 资产画像：区域、暴露、云、监听、服务说明、出入向与统计、公网明细、标注与锁定字段、`aiEnabled` | `server/internal/api/assetmap.go:180` |
| `PUT /api/assets/{id}/profile` | 组 analyst（范围内） | 改角色/说明/重要程度并锁定，或 `unlock` 交还 AI 并请求重标；审计 `asset_profile_updated` | `server/internal/api/assetmap.go:230` |
| `PUT /api/assets/{id}/zone` | 组 admin | 手工指派区域，`zoneId=null` 回到自动划分；审计 `asset_zone_assigned` | `server/internal/api/assetmap.go:307` |
| `PUT /api/assets/{id}/response-tier` | 组 admin | 指定 `lab / production / core` 并锁定，`null` 解锁并请 AI 重定级；审计 `asset_response_tier` | `server/internal/api/assetmap.go:347` |
| `PUT /api/assets/{id}/services` | 组 analyst（范围内） | 人工标注服务说明，`name` 空表示清除；审计 `asset_service_noted` | `server/internal/api/assetmap.go:389` |
| `POST /api/assets/{id}/annotate` | 组 analyst（范围内） | 请求重新 AI 标注；未配置模型返回 503 | `server/internal/api/assetmap.go:425` |

区域请求校验（`server/internal/api/assetmap.go:453`）：名称 1–64 字、`kind` 为 `internal / dmz / external / cloud`、`cidrs` 最多 64 个且规范成网络地址写法、`responseTier` 为 `lab / production / core` 或 null；同名区域返回 409。`profile` 更新中角色 1–32 字、说明不超过 300 字、重要程度 1–5；`unlock` 校验 `assetmap.Lockable`，但错误文案写的是 `role / summary / criticality`（`server/internal/api/assetmap.go:294`）。

前端页面：`/asset-map` → `AssetMapPage`（`web/src/App.tsx:107`、`web/src/pages/AssetMapPage.tsx:133`），支持搜索、隐藏/显示未纳管与互联网节点、全局 admin 的「全部组」开关；点击节点显示资产画像或未纳管/别组/互联网说明，点击边显示关系说明、端口、进程、计数、最近活动与公网目的明细。`/attack-surface` → `AttackSurfacePage`（`web/src/App.tsx:108`、`web/src/pages/AttackSurfacePage.tsx:49`），默认图视图（互联网与各区域 → 资产卡片与对外服务行 → 观测访问路径），可切列表按风险分排序；「隐藏低危」默认开启，但有公网访问的低危服务仍显示；顶部汇总卡、无清单资产提示、盲区、网段与区域抽屉（`web/src/pages/AttackSurfacePage.tsx:346`）、服务详情抽屉（`web/src/pages/AttackSurfacePage.tsx:256`）。资产画像组件 `AssetProfileView`（`web/src/components/AssetProfile.tsx:138`）同时用于资产图谱节点、资产详情页与资产详情侧栏。

## 配置与环境变量

| 变量 | 默认值 | 读取位置 | 说明 |
|---|---|---|---|
| `ASSET_ANNOTATE_REFRESH_HOURS` | 24 | `server/main.go:928` | 定时重标周期（小时），0 表示只在事实变化或人工要求时标 |
| `IPDB_DIR` | 空（镜像内 `/opt/openxdr/ipdb`） | `server/main.go:935`、`server/Dockerfile:55` | 离线归属库目录 |
| `IPINFO_PTR` | `true` | `server/main.go:903` | 反向解析开关，控制台可覆盖 |
| `IPINFO_TTL_DAYS` | 7 | `server/main.go:940` | 公网地址背景缓存 TTL（天） |
| `VT_API_KEY` | 空 | `server/main.go:903` | VirusTotal key，控制台可覆盖；配置后公网地址会发给 VT |
| `VT_ALERT_MIN_ENGINES` | 3 | `server/main.go:903` | VT 判恶意引擎数阈值，0 表示不加入威胁情报；控制台可覆盖 |
| `VT_PER_MINUTE` | 4 | `server/main.go:940` | VT 每分钟查询上限 |
| `VT_PER_DAY` | 500 | `server/main.go:940` | VT 每日查询上限 |

`VT_PER_MINUTE`、`VT_PER_DAY`、`IPINFO_TTL_DAYS` 每轮经 `Limits` 从运行参数读取（控制台「运行参数」可改），`PTR`、`VTKey`、`VTAlertMin` 每轮由 `conf()` 读取（`server/main.go:938`），控制台修改后下一轮生效；密钥走 `aiconf` 存储并由 `HOST_CREDENTIAL_KEY` 加密，优先级见 [AI 运行时](../04-ai/runtime.md)。`ASSET_ANNOTATE_REFRESH_HOURS` 同样每轮经 `params.Hours` 读取（`server/main.go:928`）；仅 `IPDB_DIR` 在启动时由 `os.Getenv` 读取并打开离线库（`server/main.go:935`）。

## 失败策略、边界与验收

- **确定性事实与 AI 解读分离**：暴露面、盲区、风险分不经过模型；AI 只写角色、说明、重要程度、处置等级与关系/服务/外联推断，可人工修改并锁定；模型输出逐字段校验与截断，校验失败整次标注失败，10 分钟后重试。
- **拿不准不报/不编**：云环境缺关键字段当不在云上；坏监听条目丢弃；源地址无法归属资产的出站连接不进图谱；未指定源地址旧边直接删除，不硬改记到某台资产；对端在读取时按 IP 解析。
- **待办与游标**：批内任一步失败整体回滚、待办可重试；`queue` 模式按入库顺序消费，迟到/乱序历史事件不会把游标往回拉；空区间不推进游标。验收持久待办应确认 `assetmap.delivery` 为 `queue`、待办持续被消化，并补传一条早于旧游标的测试事件验证图谱更新与重投不重复计数；仅看健康或事件入库不能证明图谱消费成功。
- **历史修复的边界**：`graphaudit` 只读、不改计数，窗口内观测数只是累计下界；`graphrebuild` 把计数重置为所选保留窗口的可核实观测数，窗口外旧边移除，已过期删除的原始事件无法恢复；快照内待办原子确认，快照后待办留给正常消费；重复执行重算不累加。原图备份 `assetmap_rebuilds.previous_links` 不参与消费、不受事件保留期清理，备份包含原业务地址，需按数据库管理员权限保护。
- **图谱粒度**：依赖边唯一键不含资产，靠 `src_asset_id` 与读取时 IP 解析；`/proc/net/*` 只反映 agent 所在网络命名空间（agent 跑在容器里看到的是容器自己的监听）；UDP 只收端口低于系统临时端口范围的未连接套接字（Linux 读 `ip_local_port_range`，Windows 按 49152，agent 侧规则，见 [端点采集 agent](../02-collection/agent.md)）。
- **范围隔离**：按组加载时别组资产与未纳管地址只露 IP、不露主机名；`LoadAll` 与 `groupId=all` 仅全局 admin；`ip_infos` 视图只给本组外联与告警里出现的地址。
- **外部依赖降级**：离线库缺失时 AS/国家留空且只记一次日志；PTR 临时失败不落库、30 分钟后重试；VT 429 停到下一轮、401/403 停一小时；VT 故障不影响图谱与标注。`VT_API_KEY` 一旦配置，公网地址（资产连过的、告警里出现的）会发给 VirusTotal；离线库不外发地址。
- **已知缺口**：邻居表只有 IPv4、只有 Linux agent 上报，也只看得到同一网段里打过交道的设备，跨路由的地址认不出来；两次上报之间出现又消失的邻居可能看不到；未上报 5001 清单的资产在攻击面上暴露面为空，顶部点名提示；`egress_notes` 暂无人工 HTTP 写入端点；端口风险仅按端口号推测，不看协议内容，页面如实标注；资产标注每轮最多 3 台，大批新资产需多轮完成。

## 源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/assetmap/engine.go` | 图谱单活引擎、批次物化、游标水位、依赖边清理、进程名回查 |
| `server/internal/assetmap/inventory.go` | 5001 监听/云/系统名/容器与 5020 软件清单解析清洗 |
| `server/internal/assetmap/links.go` | 连接归一化、源地址补全、依赖判定、事件→边身份 |
| `server/internal/assetmap/ports.go` | 端口→服务名/类别/风险档表 |
| `server/internal/assetmap/zone.go` | 区域判定、公私地址、暴露级别 |
| `server/internal/assetmap/surface.go` | 暴露面、风险分、访问来源、盲区与汇总 |
| `server/internal/assetmap/view.go` | 按组加载图谱原料、容器地址归属、图谱节点/边、公网目的明细 |
| `server/internal/assetmap/annotate.go` | 事实汇总、指纹、标注调度、模型调用、输出校验、锁定写入 |
| `server/internal/devices/devices.go` | 清单里网卡、邻居、虚拟机的校验，按 MAC 认设备 |
| `server/internal/devices/oui.go` | IEEE 厂商前缀表 |
| `server/internal/assetmap/services.go` | 服务说明结构、来源优先级、写入/清除、字段校验 |
| `server/internal/assetmap/egress.go` | 外联调查结论读取/写入与最近外联回查 |
| `server/internal/assetmap/ipinfo.go` | 公网地址候选、PTR/VT/离线库补全、情报同步、缓存与明细合并 |
| `server/internal/assetmap/queue.go` | 持久待办领取（`FOR UPDATE SKIP LOCKED`） |
| `server/internal/assetmap/maintenance.go` | 维护锁与带锁删除 |
| `server/internal/assetmap/audit.go` | 只读一致性快照核对 |
| `server/internal/assetmap/rebuild.go` | 维护锁下按保留窗口重建图谱 |
| `server/internal/graphqueue/queue.go` | 待办表/触发器、模式、登记、切换、确认 |
| `server/internal/ipdb/ipdb.go` | 离线 mmdb 加载、热替换、查询与校验 |
| `server/cmd/ipdb/main.go` | DB-IP Lite 下载、校验、原子替换与 NOTICE |
| `server/cmd/graphaudit/main.go` | 图谱只读核对 CLI |
| `server/cmd/graphrebuild/main.go` | 图谱重建 CLI |
| `server/internal/api/assetmap.go` | 图谱/攻击面/区域/画像/服务说明/标注 REST 处理器 |
| `server/internal/agentchat/identify.go` | `identify` 工具：写服务调查结论 |
| `server/internal/agentchat/egress.go` | `egress` 工具：写外联调查结论 |
| `server/internal/ingest/processor.go` | 事件落库同事务登记图谱待办、建表 |
| `server/internal/eventarchive/guard.go` | 把 `assetmap.cursor` 作为归档切换的物化进度证明 |
| `server/internal/eventpart/schema.go` | 分区表退役时清理 `assetmap_queue` |
| `server/internal/queryrole/queryrole.go` | 组查询视图 `ip_infos` 等 DDL |
| `deploy/pi-query/group-views.sql` | 手工开通组只读视图（含 `ip_infos`） |
| `agent/src/collector/inventory.rs` | 5001 设备清单事件产出 |
| `agent/src/collector/neighbors.rs` | 网卡、邻居表与 Proxmox 虚拟机清单，重报节流 |
| `agent/src/collector/cloud.rs` | 云厂商元数据探测 |
| `web/src/pages/AssetMapPage.tsx` | 资产图谱页面 |
| `web/src/pages/AttackSurfacePage.tsx` | 攻击面页面、服务详情与区域抽屉、调查入口 |
| `web/src/components/DeviceInfo.tsx` | 未纳管地址的设备说明 |
| `web/src/components/AssetProfile.tsx` | 资产画像组件（图谱/详情页共用） |
| `web/src/components/Handoff.tsx` | 唤起 Copilot 并填调查草稿 |
