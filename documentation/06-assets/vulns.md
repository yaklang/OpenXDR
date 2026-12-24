# 软件漏洞

回答「这台主机有哪些已知漏洞、升级能修掉哪些、暴露在外的服务有没有」。子系统由 agent 端软件清单采集（OCSF `class_uid=5020`，`agent/src/collector/software.rs`）、server 端 `server/internal/vuln`（OSV 同步、dpkg 版本比较、CVSS 3.x 计算、源码包匹配）与 `server/internal/api/vulns.go`（资产详情与攻击面汇总接口）组成；资产图谱把清单物化到 `assets.software`，查询时实时匹配、结果不落表。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[资产图谱与攻击面](asset-map.md)、[事件模型](../01-overview/events.md)、[REST API](../07-platform/api.md)、[部署手册](../deployment.md)。

## 1. 总览与数据流

```
agent 采集线程（Linux，collect_inventory 开启，默认开）
  /etc/os-release → os.id / os.version_id
  dpkg-query -W（或回退 rpm -qa）→ [name, version, source, source_version]
  指纹变化或满 24h → gRPC 上报 OCSF 5020（activity_id=2）
        │
        ▼
assetmap 物化（engine.go 游标消费 5020 事件，software() 清洗校验）
  → assets.software (jsonb)、assets.software_at（只接受更新的 ts）
        │
        ▼
vuln.Syncer（cluster.RunLeader "vuln-sync" 单活；每小时检查到期生态）
  needed(): SELECT DISTINCT software->>'os', software->>'version' FROM assets
  下载/读取 <Debian|Ubuntu>/all.zip → 按（生态, 源码包）拆行 → 单事务整批替换 vuln_records
  → settings 表 vuln_sync 记各生态 Status{at, records, error}
        │
        ▼
查询时匹配（Match）：资产 software + listening → 按源码包查 vuln_records → CompareDeb
  → Report{ecosystem, packages, fixable[], unfixed[]}（含 exposed、maxScore、fixedIn）
        │
        ▼
API：GET /api/assets/{id}/vulns（单机详情）、GET /api/vulns/summary（攻击面汇总）
  Web：AssetDetailPage「软件与漏洞」标签、AttackSurfacePage 列表「漏洞」列
```

## 2. 软件清单采集（agent 5020）

源码：`agent/src/collector/software.rs`（`spawn` 见 `agent/src/collector/software.rs:43`，由 `agent/src/collector/mod.rs:203` 在 `collect_inventory` 为真且 Linux 时启动；`collect_inventory` 默认 `true`，见 `agent/src/collector/config.rs:40`，Windows 下不采集）。

### 2.1 周期与上报策略

| 项 | 值 | 位置 |
|---|---|---|
| 轮询间隔 `POLL` | 30 分钟（分段睡 30 秒以便断线重连后旧线程及时退出） | `agent/src/collector/software.rs:22` |
| 无变化补报 `HEARTBEAT` | 24 小时 | `agent/src/collector/software.rs:23` |
| 包数上限 `MAX_PACKAGES` | 20,000（超过或为 0 判异常，整份拒绝） | `agent/src/collector/software.rs:24`、`agent/src/collector/software.rs:275` |
| 外部命令超时 `CMD_TIMEOUT` | 30 秒（超时杀整个进程组，回收僵尸上限 500ms） | `agent/src/collector/software.rs:28`、`agent/src/collector/software.rs:92` |
| 输出上限 `MAX_CMD_OUTPUT_BYTES` | 32 MiB stdout；截断即拒绝使用残缺清单 | `agent/src/collector/software.rs:30`、`agent/src/collector/software.rs:256` |
| 变化判定 | `fingerprint(os, manager, packages)` 的哈希；变化或距上次发送满 24h 才发 | `agent/src/collector/software.rs:56`、`agent/src/collector/software.rs:438` |
| 路径→包缓存 `MAX_PACKAGE_CACHE` | 8,192 项，满时清空 | `agent/src/collector/software.rs:26`、`agent/src/collector/software.rs:424` |

### 2.2 采集来源与降级

`snapshot()`（`agent/src/collector/software.rs:224`）先读 `/etc/os-release` 的 `ID` 与 `VERSION_ID`（`os_release`，`agent/src/collector/software.rs:285`），再依次尝试：

- **dpkg 主机**：`dpkg-query -W -f='${Package}\t${Version}\t${source:Package}\t${source:Version}\t${db:Status-Abbrev}\n'`（`agent/src/collector/software.rs:228`）。`parse`（`agent/src/collector/software.rs:296`）只保留状态以 `ii` 开头的已装包，字段数必须为 5 且名称/版本非空；`source`/`source_version` 为空时回退为包名/包版本，最后排序去重。
- **RPM 主机**（`dpkg-query` 返回 NotFound）：`rpm -qa --qf='%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{SOURCERPM}\t%{ARCH}\n'`（`agent/src/collector/software.rs:239`）。`parse_rpm`（`agent/src/collector/software.rs:329`）跳过 `gpg-pubkey` 密钥条目；名称/epoch/版本坏掉的行跳过并计数，其余包照常保留；二进制包版本保留完整 `epoch:version-release`；源码名与版本从 `SOURCERPM` 去掉 `.src.rpm`/`.nosrc.rpm` 后缀解析（`source_of`，`agent/src/collector/software.rs:374`），不推测源码 epoch；`(none)` 或非标准后缀则源码两项留空。
- **坏行降级**：RPM 有跳过行时通过 `skipped_reason`（`agent/src/collector/software.rs:388`）上报健康状态 `degraded`（名称按字符边界截到 64 字节、控制字符换成 `?`），`spawn` 调用 `sink.degraded("software", manager, reason)`（`agent/src/collector/software.rs:51`）；正常时 `sink.capability("software", manager, "active")`（`agent/src/collector/software.rs:54`）；读不到包库时 `capability("software", "package-db", "unavailable")`（`agent/src/collector/software.rs:65`）。没有 dpkg/RPM 的主机（如 Alpine）即标不可用，不编数据。
- **事件体**（`event`，`agent/src/collector/software.rs:446`）：`{"activity_id":2,"os":{"id":...,"version_id":...},"manager":"dpkg|rpm","packages":[[name,version,source,source_version],...]}`，`class_uid=5020`（`agent/src/collector/software.rs:21`）。

### 2.3 监听服务的包归属

`package_of(path)`（`agent/src/collector/software.rs:397`）在 Linux 上查可执行文件属于哪个包：`dpkg-query -S -- <path>`（`owner_package` 取首行、取第一个包并去架构后缀，`agent/src/collector/software.rs:432`），找不到 dpkg 时回退 `rpm -qf --qf '%{NAME}\n' -- <path>`；每个路径只查一次（`MAX_PACKAGE_CACHE` 缓存，查不到也缓存空值）。`agent/src/collector/inventory.rs:245` 在监听条目 `process.file.package` 写入包名（`listener_json`，`agent/src/collector/inventory.rs:234`），供漏洞匹配标注暴露面与攻击面页面对接。

## 3. 资产物化与数据模型

- **物化**：`assetmap.Engine` 消费 4001/5001/5020 事件（`server/internal/assetmap/engine.go:175`）。对 5020，`software()`（`server/internal/assetmap/inventory.go:33`）校验 `manager` 为 `dpkg`/`rpm`、`packages` 1–20000 条、每行 4 个字段（`clean` 去不可打印字符并截断 128 字符）；dpkg 行前两项必填，rpm 行后两项可同时为空，且后两项必须同空或同非空（`server/internal/assetmap/inventory.go:42-58`）。同一批取每资产最新 ts 的快照，`UPDATE assets SET software, software_at` 只在 `software_at` 更旧时覆盖（`server/internal/assetmap/engine.go:260`）。
- **资产字段**（`server/ent/schema/asset.go:77`）：`software`（jsonb，原样存 `Software{os, version, manager, packages}`）、`software_at`（时间）；`listening`（jsonb）里 `Listener.Package` 对应监听服务进程所属包（`server/internal/assetmap/inventory.go:78`）。
- **漏洞库表 `vuln_records`**（ent `VulnRecord`，`server/ent/schema/vulnrecord.go:13`）：

| 字段 | 类型 | 说明 |
|---|---|---|
| `id` | int | 主键 |
| `osv_id` | string | OSV 公告 ID（如 `DEBIAN-CVE-…`） |
| `ecosystem` | string | 生态键，如 `Debian:13`、`Ubuntu:22.04` |
| `package` | string | 源码包名（Debian 公告按源码包发布） |
| `ranges` | JSON `[]VulnRange` | `{introduced, fixed}` 列表；`introduced="0"` 表示一直受影响，`fixed` 空表示尚未修复 |
| `aliases` | string[] | 公告别名（如 CVE 编号） |
| `summary` | text | 摘要，空则取 `details`，截断到 500 rune |
| `score` | float | CVSS 3.x 基础分，无 v3 向量为 0 |
| `vector` | string | CVSS 向量原文 |
| `published` | time（可空） | OSV 发布时间 |
| `synced_at` | time | 同步写入时刻 |

索引为 `(ecosystem, package)`（`server/ent/schema/vulnrecord.go:40`）。匹配查询按 `WHERE ecosystem=$1 AND package = ANY($2)`（`server/internal/vuln/match.go:80`）。

## 4. OSV 同步

### 4.1 接线与调度

- `server/main.go:1483-1491`：注册 `/api/assets/{id}/vulns` 与 `/api/vulns/summary`；当 `VULN_SYNC_HOURS`（默认 24，`getenvInt`）> 0 时构造 `vuln.Syncer{DB, SQL, BaseURL: getenv("VULN_OSV_URL", vuln.DefaultBaseURL), Dir: os.Getenv("VULN_DIR"), Interval: VULN_SYNC_HOURS*time.Hour}`，并以 `cluster.RunLeader(ctx, db, "vuln-sync", syncer.Run)` 单活运行（`server/internal/cluster/leader.go:38`）。
- 环境变量（与 `documentation/deployment.md` 一致）：`VULN_SYNC_HOURS`（默认 `24`，0 关闭）、`VULN_OSV_URL`（默认 `https://osv-vulnerabilities.storage.googleapis.com`，`server/internal/vuln/sync.go:26`）、`VULN_DIR`（空；非空时只读离线目录 `<Debian|Ubuntu>.zip`，不联网）。
- `Syncer.Run`（`server/internal/vuln/sync.go:69`）启动即同步一次，之后每小时 ticker 检查；`Sync`（`server/internal/vuln/sync.go:106`）用 `needed()`（`server/internal/vuln/sync.go:142`）从 `assets.software` 取 DISTINCT os/version，只同步资产实际用到的生态。`Ecosystem`（`server/internal/vuln/sync.go:29`）只认 `debian→Debian:<version>`、`ubuntu→Ubuntu:<version>`，其余返回空。到期判定 `due`（`server/internal/vuln/sync.go:94`）：从未同步过→是；上次失败→距失败 ≥ 1 小时重试；成功→距上次 ≥ `Interval`。状态存 settings 表键 `vuln_sync`（`server/internal/vuln/sync.go:91`，`LoadStatus`/`saveStatus`，`server/internal/vuln/sync.go:544`），按生态存 `Status{at, records, error}`（`server/internal/vuln/sync.go:85`）。
- 下载地址 `<BaseURL 去尾斜杠>/<Debian|Ubuntu>/all.zip`（`open`，`server/internal/vuln/sync.go:160`），离线模式读 `<Dir>/<name>.zip`。

### 4.2 分段下载与完整性

`download`（`server/internal/vuln/sync.go:200`）与 `chunk`（`server/internal/vuln/sync.go:240`）：

| 机制 | 值/行为 | 位置 |
|---|---|---|
| 分段大小 `chunkSize` | 8 MiB（`Range: bytes=off-off+8MiB-1`） | `server/internal/vuln/sync.go:180` |
| 每段超时 `chunkTimeout` | 90 秒；首段 10 分钟（源不支持 Range 时可能拿到整包） | `server/internal/vuln/sync.go:181`、`server/internal/vuln/sync.go:243` |
| 每段重试 `chunkAttempts` | 4 次（超时换新连接重下该段） | `server/internal/vuln/sync.go:185`、`server/internal/vuln/sync.go:221` |
| 压缩包上限 `maxArchive` | 1 GiB（Debian 全量约 80 MB，超出判源不对） | `server/internal/vuln/sync.go:186`、`server/internal/vuln/sync.go:236` |
| 源变更检测 | 首段记 ETag/Last-Modified/总长，后续段带 `If-Range` 并核对 `Content-Range`、总长、ETag、Last-Modified；不一致返回 `errSourceChanged`，清空重下一次，再变则失败留到下一轮 | `server/internal/vuln/sync.go:189`、`server/internal/vuln/sync.go:305`、`server/internal/vuln/sync.go:206` |
| 源不支持 Range | 返回 200 时清空已写残片并整包下载（`resetWriter`） | `server/internal/vuln/sync.go:268-280` |
| 结尾判定 | 416 且 `off==total` 视为下完 | `server/internal/vuln/sync.go:263-267` |

### 4.3 解析、拆行与整批替换

- `syncArchive`（`server/internal/vuln/sync.go:457`）：zip 中只读 `.json` 条目；声明体积超过 8 MiB 的条目直接跳过（`maxOSVEntryBytes`，`server/internal/vuln/sync.go:472`、`:475-477`），解压后超过 8 MiB 或内容不是合法 JSON 视为压缩包损坏并失败；字段格式与预期不符（`json.Unmarshal` 失败）的单条公告跳过，不影响整批（`server/internal/vuln/sync.go:495`）。
- `rows`（`server/internal/vuln/sync.go:398`）：跳过 `withdrawn` 非空的撤回公告；从 `severity` 中取合法 CVSS v3 向量中最高分（`CVSSv3`）；摘要取 `summary` 否则 `details`，截 500 rune；遍历 `affected`，经 `osvEcosystem`（`server/internal/vuln/sync.go:47`）归类：`Debian:<ver>` 原样，`Ubuntu:<ver>[:LTS…]` 归为 `Ubuntu:<ver>` 且 `parts[1] != "Pro"`（Pro/FIPS 是另一套包）；只取 `ranges[].type == "ECOSYSTEM"`，按 `introduced`/`fixed` 事件成对切成 `VulnRange`；每行只引用独立复制的 `published`，避免整条公告常驻内存（`server/internal/vuln/sync.go:416`）。
- `replace`（`server/internal/vuln/sync.go:508`）：单事务内 `DELETE FROM vuln_records WHERE ecosystem=$1` 后按每批 500 条多值 INSERT 写入（`server/internal/vuln/sync.go:519`）；失败回滚、保留旧数据，`Status` 记 `Error` 与旧 `Records`（`server/internal/vuln/sync.go:128`），界面据此提示，一小时后重试。

## 5. 版本比较、CVSS 与匹配

### 5.1 版本比较（dpkg 规则）

`CompareDeb`（`server/internal/vuln/version.go:10`）按 `[epoch:]upstream[-revision]` 拆分（`splitDeb`，`server/internal/vuln/version.go:22`，缺省 epoch `0`，revision 取最后一个 `-` 之后），依次比较 epoch（数字段数值）、upstream、revision。`compareFragment`（`server/internal/vuln/version.go:50`）实现 dpkg `verrevcmp`：非数字段逐字符按 `order`（`~` 最小，连空串都小；字母按 ASCII；其他符号 `+256`，`server/internal/vuln/version.go:34`），数字段按数值比较（`compareNum`，`server/internal/vuln/version.go:82`，去前导零后比长度再字典序，不转整数防日期戳溢出）。单测见 `server/internal/vuln/vuln_test.go:11`。

### 5.2 CVSS 3.x

`CVSSv3`（`server/internal/vuln/cvss.go:10`）解析 `CVSS:3.x/...` 向量，要求至少 9 段、前缀 `CVSS:3.`，按 AV/AC/PR/UI/S/C/I/A 权重计算基础分（S 变化时 PR 权重不同，impact 用 7.52 公式，Scope Changed 乘 1.08），`roundUp`（`server/internal/vuln/cvss.go:57`）按 3.1 规定向上取一位小数；向量不完整、非 v3 或未知取值返回 `(0, false)`；impact ≤ 0 返回 `(0, true)`。OSV 的 Debian 条目只给向量不给分，故由向量算分；无 v3 向量记 0（`server/ent/schema/vulnrecord.go:32`）。

### 5.3 匹配算法

`Match`（`server/internal/vuln/match.go:46`）：

1. 若 `sw.Manager != "dpkg"` 清空 `Ecosystem`（`server/internal/vuln/match.go:48`），仅返回 `Packages` 包数，不查库（RPM 不参与 dpkg 比较，单测 `server/internal/vuln/manager_test.go:9`）。`Ecosystem` 为空（未知发行版或空版本）同样直接返回（`server/internal/vuln/match.go:51`）。
2. 按**源码包**归组：每个二进制包取 `p[0]=name, p[2]=source, p[3]=source_version`，同一源码包的所有二进制包归到 `installed{version: srcVer, binaries}`（`server/internal/vuln/match.go:60`），并记 `sourceOf[name]=src`。
3. 暴露标注：遍历 `listening`，`l.Package != "" && !l.Loopback()` 时把 `sourceOf[l.Package]` 标为 exposed（`server/internal/vuln/match.go:71`；`Loopback` 见 `server/internal/assetmap/inventory.go:82`，只绑回环地址不算）。
4. 一次 SQL 查询该生态所有涉及的源码包公告（`server/internal/vuln/match.go:80`）。
5. `affected`（`server/internal/vuln/match.go:130`）：对每条 range，若 `introduced` 非 `"0"`/空且已装版本 `< introduced` 则跳过；`fixed` 为空则命中且无修复；否则 `CompareDeb(version, fixed) < 0` 时命中并返回 `fixed`。即已装版本落在 `[introduced, fixed)` 命中。
6. 命中归入 `fixable`（`fixed != ""`）或 `unfixed`（无修复）；同一源码包的 `MaxScore` 取最高分，`FixedIn` 取所有可修复版本里按 `CompareDeb` 最大的（`server/internal/vuln/match.go:118`）。
7. `sorted`（`server/internal/vuln/match.go:146`）：漏洞按 score 降序、ID 升序；包列表按 exposed 优先、`MaxScore` 降序、漏洞数降序、源码包名升序。

匹配在查询时实时计算（不落表），漏洞库更新后结果立即变化。`Report` 结构见 `server/internal/vuln/match.go:38`（`ecosystem, packages, fixable, unfixed`）。

## 6. API 与页面

| 接口 | 处理 | 鉴权 | 响应 |
|---|---|---|---|
| `GET /api/assets/{id}/vulns` | `Vulns`（`server/internal/api/vulns.go:57`） | `assetInScope(..., "viewer")`（`server/internal/api/vulns.go:63`） | 无软件清单返回 `null`；否则 `vulnReport`：`Report` 字段 + `softwareAt` + `sync`（该生态 `Status`，`server/internal/api/vulns.go:26`、`server/internal/api/vulns.go:48`） |
| `GET /api/vulns/summary` | `server/internal/api/vulns.go:78` | `requireScope(..., "viewer")`（`server/internal/api/vulns.go:79`） | 资产数组（最多 500 台有软件清单的资产，`server/internal/api/vulns.go:83`）：`assetId, fixable, high, exposed, unfixed, maxScore, exposedPackages[]` |

- `vulnReportOf`（`server/internal/api/vulns.go:33`）读 `assets.software` 与 `assets.listening`，调 `vuln.Match`，并附上 `vuln.LoadStatus(...)[ecosystem]`。
- summary 的 `high` 统计 `fixable` 中 `MaxScore >= 7` 的包数（`server/internal/api/vulns.go:127`）；`exposedPackages` 把同一源码包在 fixable/unfixed 两边的暴露命中合并成一条（`server/internal/api/vulns.go:110-124`），`FixedIn` 取非空优先；`exposed` 为合并后条数。前端 `AttackSurfacePage` 用 `exposedPackages[].binaries.includes(e.package)` 把暴露服务行对上漏洞数与最高分（`web/src/pages/AttackSurfacePage.tsx:63`、`web/src/pages/AttackSurfacePage.tsx:160`）。
- Web：`AssetDetailPage` 的 `vulns` 标签渲染 `AssetVulns`（`web/src/pages/AssetDetailPage.tsx:617`、`web/src/components/AssetVulns.tsx:16`）：`ScoreTag` 9/7/4 分档着色（`web/src/components/AssetVulns.tsx:9`），分「可升级修复」与折叠的「官方待发布补丁」两表，源码包行可展开看每条公告（ID 链 `https://osv.dev/vulnerability/<id>`、别名、分数、修复版本、摘要）；顶部显示生态/包数/清单时间/同步时间，未同步或同步异常给出提示（`web/src/components/AssetVulns.tsx:58-61`）。API 类型见 `web/src/api.ts:2341`。

## 7. 已知限制与边界

- **只支持 dpkg 系（Debian、Ubuntu）漏洞匹配**：RPM 支持软件清单采集与监听服务包归属，但 `Manager != "dpkg"` 时 `Ecosystem` 置空，不参与比较；Alpine 等无 dpkg/RPM 的主机标软件采集不可用（`agent/src/collector/software.rs:4`、`server/internal/vuln/version.go:4`）。
- **看宿主机自己的包**：容器、LXC 内软件不在清单中（`agent/src/collector/software.rs:1` 注明采集本机已装包；容器归属另见 5001 清单）；Windows 不采集软件清单（`agent/src/collector/mod.rs:203` 仅 Linux）。
- **Proxmox 等衍生发行版**：同名自带包版本带 `-pve` 后缀，与 Debian 公告版本比较只作参考（旧文档说明，未在代码中特殊处理）。
- **源码版本缺失时**：dpkg 行 source 空回退包名/版本；RPM 无 SOURCERPM 时源码两项空，不参与匹配；RPM 版本比较无对应公告支持。
- **版本比较边界**：`CompareDeb` 只实现上述规则（`~` 最小、字母按 ASCII、其他符号 `+256`）；与 `dpkg --compare-versions` 的一致性由单测样例覆盖（`server/internal/vuln/vuln_test.go:11`），未内置全量对拍。
- **无 v3 向量的公告记 0 分**（`server/ent/schema/vulnrecord.go:32`）；仅 `ECOSYSTEM` 类型 ranges 被采用（`server/internal/vuln/sync.go:431`），其他类型（如 GIT）忽略。
- **同步只覆盖资产实际出现的生态**（`server/internal/vuln/sync.go:142`）；离线 `VULN_DIR` 缺少对应 zip 会记错误并保留旧数据，一小时后重试；新发行版出现后需等下一轮 `Sync`（每小时检查）。
- **summary 接口上限 500 台资产**（`server/internal/api/vulns.go:83`），超过部分不返回；`exposed` 只统计非回环监听且 `Listener.Package` 非空的服务（`server/internal/vuln/match.go:72`）。
- **`published` 解析依赖 OSV JSON 的 RFC3339 时间**；字段格式不符（如 `published` 为数字）的公告整条跳过（集成测试 `server/internal/vuln/vuln_integration_test.go:76`）。

## 8. 源码地图

| 路径 | 职责 |
|---|---|
| `agent/src/collector/software.rs` | Linux 软件清单采集（dpkg/rpm 降级、os-release、指纹、包归属缓存、5020 事件、健康降级） |
| `agent/src/collector/inventory.rs` | 5001 设备清单；监听进程 `process.file.package` 写入（`package_of`） |
| `agent/src/collector/config.rs` | `collect_inventory` 开关（默认 true） |
| `server/internal/vuln/sync.go` | OSV 同步（Run/Sync、needed、due、分段下载、zip 解析、整批替换、Status 读写） |
| `server/internal/vuln/match.go` | 查询时匹配（源码包归组、暴露标注、affected、排序、Report/Package/Vuln） |
| `server/internal/vuln/version.go` | dpkg 版本比较 `CompareDeb`/`splitDeb`/`compareFragment`/`compareNum` |
| `server/internal/vuln/cvss.go` | CVSS 3.0/3.1 向量基础分计算 `CVSSv3`/`roundUp` |
| `server/internal/vuln/manager_test.go`、`vuln_test.go`、`download_test.go`、`vuln_integration_test.go` | 版本/CVSS/due/内存/下载/同步集成测试 |
| `server/ent/schema/vulnrecord.go` | `vuln_records` 表结构与 `VulnRange` |
| `server/internal/assetmap/inventory.go` | 5020 清单清洗校验 `software()`、`Software`/`Listener` 结构、`Loopback` |
| `server/internal/assetmap/engine.go` | 事件游标消费与 `assets.software`/`software_at` 物化（`server/internal/assetmap/engine.go:260`） |
| `server/internal/assetmap/surface.go` | 攻击面 `ExposedService.Package` 与暴露服务装配（`server/internal/assetmap/surface.go:199`） |
| `server/internal/api/vulns.go` | REST 接口 `Vulns`、`vulnReportOf`、summary 合并逻辑 |
| `server/main.go` | 路由注册与 `vuln.Syncer` + `RunLeader("vuln-sync")` 接线（`server/main.go:1483-1491`） |
| `server/ent/schema/asset.go` | `software`、`software_at`、`listening` 字段 |
| `web/src/components/AssetVulns.tsx`、`web/src/pages/AssetDetailPage.tsx`、`web/src/pages/AttackSurfacePage.tsx`、`web/src/api.ts` | 资产漏洞标签、攻击面漏洞列与 API 类型 |
