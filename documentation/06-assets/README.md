# 资产、身份、漏洞与变更

本分部回答四个问题：**这台资产是什么、有多重要、暴露在哪**（资产图谱与攻击面），**谁在用它、账号怎么对应到人**（身份来源与关联），**有哪些已知软件漏洞、升级能修什么**（软件漏洞），**资产随时间怎么变化、如何下线**（外部变更记录与资产生命周期）。事实来自确定性采集（agent 设备清单/软件清单/登录遥测、目录同步、GitHub 提交、OSV 公告），AI 只负责解读角色与重要程度；所有数据围绕 `assets` 表展开，由 `server/internal/{assetmap,identity,vuln,changerecords,assetretire,hostres}` 实现，经 `server/main.go` 的单活任务物化，由 `server/internal/api` 暴露接口，控制台页面位于 `web/src/pages/`。

> 基线：v0.7.0（2026-12-16），以当前代码为准。返回 [文档总索引](../README.md)。相关：[安装](../install.md)、[部署与使用手册](../deployment.md)。

## 本节文档

| 文档 | 讲什么 | 什么时候读 |
|---|---|---|
| [资产图谱与攻击面](asset-map.md) | 5001/5020 清单物化、依赖边 `asset_links`、区域与暴露级别、风险分、AI 标注与字段锁定、`graphqueue` 持久待办、公网地址背景（离线 IP 归属库 / PTR / VT）、图谱与攻击面接口 | 看资产关系与暴露面；改 `assetmap` / `graphqueue` / agent 设备清单；排查图谱漏数或重建 |
| [身份来源与关联](identity.md) | Windows 4624/4625 与 Linux 登录归一化、Linux 本地账号快照、目录同步（Keycloak / Entra ID / Authentik / AD-LDAP）、全局身份图强证据合并、Authentik SSO 登录事件与账号停用、`sshkeys` 授权钥匙交叉比对 | 接入目录或 SSO 来源；查账号归属与候选合并；改 `identity` / `sshkeys` |
| [软件漏洞](vulns.md) | agent 5020 软件清单采集、`assets.software` 物化、OSV 按生态同步 `vuln_records`、dpkg 版本比较、CVSS 3.x、查询时匹配与暴露服务标注 | 查主机漏洞与攻击面漏洞列；改 `vuln` 或 agent 软件清单；配置 `VULN_DIR` / `VULN_SYNC_HOURS` |
| [外部变更记录与资产生命周期](changes.md) | `changerecords` GitHub 变更源同步/匹配/渲染；`assetretire` 退役、恢复、停机保留、卸载自动退役与未结项兜底；`hostres` 主机资源样本与过期视图；资产元数据、联系人、区域与分组概览 | 接外部变更源；下线/恢复/卸载主机；改 `assetretire` / `hostres` / `changerecords` |

## 本域源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/assetmap/` | 图谱单活引擎、5001/5020 清单解析、依赖边、区域/暴露/风险分、AI 标注、`graphqueue` 消费、`ipinfo` 补全、重建与核对 |
| `server/internal/graphqueue/` | 持久待办表 `assetmap_queue` 与模式切换（设置键 `assetmap.delivery`：`legacy` / `requested` / `queue`） |
| `server/internal/ipdb/`、`server/cmd/ipdb/` | 离线 mmdb 加载、热替换、查询校验；DB-IP Lite 下载与原子替换 |
| `server/internal/identity/` | 登录观察（Windows / Linux）、本地账号快照、全局身份图建表与增量重算（`identity_accounts`、`identities`、`identity_links` 等） |
| `server/internal/identity/directory/` | `IDENTITY_SOURCES_JSON` 解析、Keycloak / Entra / Authentik / LDAP 适配器、定时调度与过期运行清理 |
| `server/internal/authentik/` | Authentik 登录事件轮询（3002 信封）与账号停用/恢复 |
| `server/internal/sshkeys/` | SSH 授权钥匙盘点、与登录记录交叉比对、移除建议 |
| `server/internal/vuln/` | OSV 同步、dpkg 版本比较、CVSS 计算、查询时匹配 |
| `server/internal/changerecords/` | GitHub 提交同步、确定性资产匹配、研判/审计上下文渲染 |
| `server/internal/assetretire/` | 退役/恢复、停机保留、卸载回执自动退役、未结项兜底 `Closer` |
| `server/internal/hostres/` | 主机资源样本严格解析与过期视图（`StaleAfter = 5m`） |
| `server/internal/api/` | 资产、图谱/攻击面/区域、身份、目录、漏洞、变更源、SSH 钥匙、联系人、分组接口 |
| `server/ent/schema/` | `asset.go`、`assetlink.go`、`zone.go`、`changerecord.go`、`vulnrecord.go`、`sshkey.go`、`sshlogin.go`、`contact.go`、`group.go` 等表定义 |
| `agent/src/collector/` | `inventory.rs`（5001）、`software.rs`（5020）、`local_accounts.rs`、`sshkeys.rs`、`resources.rs`、`cloud.rs` |
| `server/cmd/graphaudit/`、`server/cmd/graphrebuild/` | 指定时间窗只读核对图谱 / 按保留窗口从原始事件重建图谱 |
| `web/src/pages/` | `AssetsPage`、`AssetDetailPage`、`IdentitiesPage`、`IdentityDetailPage`、`AssetMapPage`、`AttackSurfacePage` |

## 资产域单活任务与默认值

| 单活名 | 入口 | 周期与默认值 | 源码 |
|---|---|---|---|
| `assetmap` | `assetmap.Engine.Run` | 每 1 分钟；AI 标注刷新 `ASSET_ANNOTATE_REFRESH_HOURS` 默认 24 小时 | `server/main.go:930`、`server/main.go:934`、`server/internal/assetmap/engine.go:58` |
| `ipinfo` | `assetmap.Enricher.Run` | 每 1 分钟；缓存 `IPINFO_TTL_DAYS` 默认 7 天；VT 限速 `VT_PER_MINUTE` 默认 4、`VT_PER_DAY` 默认 500 | `server/main.go:942`、`server/main.go:947` |
| `change-records` | `changerecords.Syncer.Run` | `CHANGE_SYNC_INTERVAL_SECONDS` 默认 300，下限 30 秒 | `server/main.go:441`、`server/main.go:443` |
| `identity-directories` | `directory.RunWorker` | 按来源配置调度；`IDENTITY_SOURCES_JSON` 为空则不启动 | `server/main.go:554`、`server/main.go:564` |
| `identity-maintenance` | `directory.RunMaintenance` | 保留 `IDENTITY_RUN_RETENTION_DAYS` 默认 30 天 | `server/main.go:569`、`server/main.go:573` |
| `identity-graph` | `identity.RunGraph` | 每 1 分钟一轮，单轮超时 5 分钟，失败下轮重试 | `server/main.go:573`、`server/internal/identity/graph.go:21` |
| `asset-retire-close` | `assetretire.Closer.Run` | 每 1 分钟兜底结案纯退役资产遗留事件 | `server/main.go:679`、`server/internal/assetretire/retire.go:128` |
| `vuln-sync` | `vuln.Syncer.Run` | `VULN_SYNC_HOURS` 默认 24（0 关闭）；OSV 基址 `VULN_OSV_URL`，默认 `https://osv-vulnerabilities.storage.googleapis.com`；`VULN_DIR` 指向离线目录时不联网 | `server/main.go:1543-1546`、`server/internal/vuln/sync.go:26` |
| `authentik-events` | `authentik.Poller.Run` | 每 30 秒；需 `AUTHENTIK_URL`、`AUTHENTIK_RESPONSE_TOKEN`、`AUTHENTIK_ASSET` 与事件总线 | `server/main.go:1228-1229` |

## 边界与相邻分部

- **事件模型与 class_uid**：5001 设备清单、5020 软件清单、3002 登录事件等字段契约见 [事件模型](../01-overview/events.md)；本分部只讲如何消费与物化。
- **采集端**：agent 采集路径、降级链、安装与 SSH 纳管见 [02-collection 分部](../02-collection/README.md)（[端点采集 agent](../02-collection/agent.md)、[主机在线接入与 SSH 纳管](../02-collection/enrollment.md)）；本分部只列采集入口与上报节奏。
- **检测与研判**：变更记录如何作为 AI 研判/结案佐证、资产重要性如何影响分级处置见 [03-detection 分部](../03-detection/README.md)（[AI 事件研判](../03-detection/triage.md)、[复核口径与自动结案](../03-detection/closure.md)）。
- **响应处置**：隔离、结束进程、Authentik 账号停用等动作执行与租约见 [05-response 分部](../05-response/README.md)；本分部只讲身份/资产事实。
- **平台能力**：全量 REST 端点、数据表逐个字段、单活租约机制、控制台与部署见 [07-platform 分部](../07-platform/README.md)；本分部不重复 API 全表。
- **诱饵**：诱饵资产登记与事件见 [08-deception 分部](../08-deception/README.md)。

## 阅读顺序建议

1. **查一台主机与暴露面**：[资产图谱与攻击面](asset-map.md) → [软件漏洞](vulns.md) → [外部变更记录与资产生命周期](changes.md)；离线归属库见 [离线归属库](asset-map.md#离线归属库)。
2. **接入身份来源、排查账号归属**：[身份来源与关联](identity.md) → [主机在线接入与 SSH 纳管](../02-collection/enrollment.md) → [资产图谱与攻击面](asset-map.md)。
3. **接外部变更源、管理资产下线**：[外部变更记录与资产生命周期](changes.md) → [外部系统集成](../07-platform/integrations.md) → [REST API 参考](../07-platform/api.md)。
4. **修改资产域代码**：本页「本域源码地图」与文末「源码地图」 → 对应专题的「源码地图」 → [服务端运行时与启动装配](../01-overview/runtime.md) → [规则、验证、工具与发版](../07-platform/tooling.md)。
5. **部署与排障**：[安装](../install.md) → [部署与使用手册](../deployment.md) → 本页「资产域单活任务与默认值」 → [队列、集群与可观测性](../07-platform/cluster.md)。

## 源码地图

| 入口 | 职责与行号 |
|---|---|
| `server/main.go:923` | `startAssetMap` 装配 `assetmap.Engine`（`server/main.go:934`）与 `assetmap.Enricher`（`server/main.go:947`） |
| `server/internal/assetmap/engine.go:58` | 图谱主循环 `Engine.Run`；重建 `server/internal/assetmap/rebuild.go:27` |
| `server/internal/assetmap/surface.go:94`、`server/internal/assetmap/surface.go:103` | 风险分 `Score` 与暴露面 `Group.Surface` |
| `server/internal/assetmap/ipinfo.go:56`、`server/internal/assetmap/ipinfo.go:83` | 公网地址背景 `Enricher` 与 `Run` |
| `server/internal/graphqueue/queue.go:15`、`server/internal/graphqueue/queue.go:22` | 模式键 `assetmap.delivery` 与待办表 `assetmap_queue` |
| `server/internal/identity/graph.go:21`、`server/internal/identity/graph.go:43` | 身份图循环 `RunGraph` 与单轮 `SyncGraph` |
| `server/internal/identity/directory/config.go:46`、`server/internal/identity/directory/sync.go:28`、`server/internal/identity/directory/worker.go:23`、`server/internal/identity/directory/maintenance.go:39` | 目录配置 `LoadConfig`、单来源同步 `SyncOnce`、调度 `RunWorker` 与清理 `RunMaintenance` |
| `server/internal/vuln/sync.go:26`、`server/internal/vuln/match.go:46` | OSV 默认基址与查询时匹配 `Match` |
| `server/internal/vuln/version.go:10`、`server/internal/vuln/cvss.go:10` | dpkg 版本比较 `CompareDeb` 与 `CVSSv3` |
| `server/internal/changerecords/sync.go:66`、`server/internal/changerecords/match.go:238` | 同步循环 `Syncer.Run` 与匹配 `Snapshot.Match` |
| `server/internal/assetretire/retire.go:56`、`server/internal/assetretire/park.go:37`、`server/internal/assetretire/uninstall.go:15` | 退役 `Retire`、停机保留 `Park`、卸载回执 `Uninstalled` |
| `server/internal/hostres/hostres.go:24`、`server/internal/hostres/hostres.go:52` | 过期阈值 `StaleAfter = 5 * time.Minute` 与样本解析 `Parse` |
| `server/internal/sshkeys/sshkeys.go:103`、`server/internal/sshkeys/sshkeys.go:176`、`server/internal/sshkeys/sshkeys.go:823` | 登录刷新 `RecordLogin`、快照入库 `IngestSnapshot`、列表 `List` |
| `server/internal/ipdb/ipdb.go:173`、`server/cmd/ipdb/main.go:1` | 离线库校验 `Validate` 与 DB-IP Lite 下载工具 |
| `server/cmd/graphaudit/main.go:1`、`server/cmd/graphrebuild/main.go:1` | 只读核对工具与图谱重建工具 |
| `server/internal/api/assetmap.go:22`、`server/internal/api/api.go:184-190` | `AssetMapPaths` 与图谱/攻击面/区域/画像路由；资产列表、retire/restore/uninstall/park/unpark、导出路由 |
| `server/internal/api/vulns.go:57`、`server/internal/api/vulns.go:78` | `GET /api/assets/{id}/vulns` 与 `GET /api/vulns/summary` |
| `server/internal/api/identities.go:117`、`server/internal/api/changerecords.go:374-376` | 身份合并/撤销接口与变更源、资产变更记录路由 |
| `agent/src/collector/inventory.rs:27`、`agent/src/collector/software.rs:21` | agent 5001 设备清单与 5020 软件清单常量 |
| `web/src/App.tsx:103-108` | 控制台 `/assets`、`/assets/:id`、`/identities`、`/identities/:id`、`/asset-map`、`/attack-surface` 路由 |
