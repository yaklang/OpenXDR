# 外部变更记录与资产生命周期

本文覆盖资产域中三块与"资产随时间变化"相关的能力：**外部变更记录**（`server/internal/changerecords`，把 GitHub 仓库提交确定性关联到纳管资产，作为 AI 研判与结案审计的非权威时间线佐证）、**资产生命周期**（`server/internal/assetretire`，退役、恢复、停机保留与卸载 agent 后的自动退役及未结项兜底收敛）、**主机资源指标**（`server/internal/hostres`，选配的 agent 资源样本校验与对外视图），以及资产元数据、分类与分组的概览。三者都围绕 `assets` 表展开，不新增事件类型，也不直接产生告警。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[资产图谱与攻击面](asset-map.md)、[身份来源与关联](identity.md)、软件漏洞（`documentation/06-assets/vulns.md`）、[端点采集 agent](../02-collection/agent.md)、[AI 事件研判](../03-detection/triage.md)、[复核口径与自动结案](../03-detection/closure.md)、[数据模型与存储](../01-overview/data-model.md)、[REST API 参考](../07-platform/api.md)、[外部系统集成](../07-platform/integrations.md)、[自主响应与响应处置](../05-response/autonomous-response.md)。

## 1. 总览

| 模块 | 包/入口 | 核心职责 | 落库 |
|---|---|---|---|
| 外部变更记录 | `server/internal/changerecords`（`github.go` / `sync.go` / `match.go` / `render.go`） | 增量拉取 GitHub 提交、确定性匹配资产、渲染为研判/审计上下文 | `change_sources`、`change_records`、`change_record_assets` |
| 资产生命周期 | `server/internal/assetretire`（`retire.go` / `park.go` / `uninstall.go`） | 退役/恢复、停机保留/取消、卸载回执后自动退役、未结项兜底结案 | 更新 `assets` 生命周期字段，联动 `incidents`、`findings`、`questions`、`containments`、`audit_logs` |
| 主机资源指标 | `server/internal/hostres` + `server/internal/grpcsvc/health.go` | 校验 agent 随健康上报带来的资源样本，计算过期标记 | `assets.resources`（仅最新一份） |
| 资产元数据/分组 | `server/internal/api`（`contacts.go` / `assetmap.go` / `groups.go` / `agentconfig.go`） | 负责人、位置、备注、标注、区域、分组与采集配置 | `assets`、`contacts`、`zones`、`groups`、`group_members` |

启动装配：`change-records` 与 `asset-retire-close` 都是经 `cluster.RunLeader` 的单活任务（`server/main.go:443`、`server/main.go:679`）；卸载回执回调接在 `hub.Uninstalled`（`server/main.go:225`）。运行形态与单活机制见 [服务端运行时与启动装配](../01-overview/runtime.md)。

## 2. 外部变更记录（changerecords）

### 2.1 数据模型与变更源

| 表（ent 实体） | 关键字段 | 索引 | 说明 |
|---|---|---|---|
| `change_sources`（`ChangeSource`，`server/ent/schema/changerecord.go:14`） | `provider`（默认 `github`）、`name`、`repo`（`owner/repo`）、`branch`（空为默认分支）、`secret`（密文，Sensitive）、`token_hint`、`enabled`（默认 true）、`since_cursor`、`last_synced_at`、`last_attempted_at`、`last_error`、`created_by` | `(provider, repo)` 唯一、`enabled`（`server/ent/schema/changerecord.go:43`） | 只读令牌用 `HOST_CREDENTIAL_KEY` 绑定记录 ID 加密；接口永不返回密文或明文 |
| `change_records`（`ChangeRecord`，`server/ent/schema/changerecord.go:51`） | `source_id`、`repo`、`sha`、`committed_at`、`author`、`title`、`body`、`files`（路径 JSON）、`file_count` | `(source_id, sha)` 唯一、`committed_at`（`server/ent/schema/changerecord.go:73`） | 只存提交元数据、说明与改动文件路径，不存文件内容与 diff |
| `change_record_assets`（`ChangeRecordAsset`，`server/ent/schema/changerecord.go:80`） | `change_record_id`、`asset_id`、`committed_at`、`clues`（命中线索 JSON） | `(change_record_id, asset_id)` 唯一、`(asset_id, committed_at)`（`server/ent/schema/changerecord.go:97`） | 关联索引表，供研判、结案审计与资产详情按时间窗直查索引 |

来源配置的令牌处理：`SealToken`（`server/internal/changerecords/github.go:97`）用绑定串 `change-source:<uuid>` 加密（`server/internal/changerecords/github.go:92`），长度上限 1024 且不允许换行，提示只保留末 4 位（`••••xxxx`，不足 8 位为 `••••`）；`OpenToken`（`server/internal/changerecords/github.go:120`）解密，未配置 `HOST_CREDENTIAL_KEY` 返回 `ErrVaultUnavailable`（`server/internal/changerecords/github.go:40`）。适配器 `ChangeTokenCipher` 把 `hostimport.Vault` 接到 `TokenCipher`（`server/internal/api/changerecords.go:92`）。仓库归一化 `CleanRepo` 接受粘贴的 `https://github.com/owner/repo` 并统一存为 `owner/repo`（`server/internal/changerecords/github.go:64`），分支 `CleanBranch` 上限 128 字符并拒绝 `..`、空白与特殊字符（`server/internal/changerecords/github.go:81`）。

### 2.2 增量同步（`Syncer`）

常量（`server/internal/changerecords/sync.go:23`）：默认周期 5 分钟（`CHANGE_SYNC_INTERVAL_SECONDS` 可覆盖，下限 30 秒、默认 300 秒，`server/main.go:441`）、首次回溯 14 天、重关联窗口 30 天、游标重叠 1 分钟、每页 100 条、单轮最多 10 页（`server/internal/changerecords/sync.go:25-30`）。

流程（`syncSourceLocked`，`server/internal/changerecords/sync.go:122`）：

1. 打开来源、解密令牌（失败记 `last_attempted_at` 与 `last_error`，`last_error` 单行净化截 240 字符）、加载资产匹配快照。
2. 计算 `since`：首次为 `now - 14 天`；已有游标则取 `since_cursor - 1 分钟`（重叠窗口）。
3. 拉取 `[since, until]` 提交列表（`listGitHubCommits`，`server/internal/changerecords/github.go:171`；接口 `GET /repos/{owner}/{repo}/commits`，`per_page=100`，带 `sha` 指定分支）。GitHub 按时间倒序返回；若窗口超过 10 页（`complete=false`），把窗口上沿 `until` 从 `since` 起折半重试，直到一轮读得完（`server/internal/changerecords/sync.go:157`）。
4. 批量查出已入库 SHA 跳过详情拉取（`server/internal/changerecords/sync.go:167`），按从旧到新顺序拉单条提交详情（`getGitHubCommit`，`server/internal/changerecords/github.go:208`），保存并匹配关联（`saveCommit`，`server/internal/changerecords/sync.go:253`）。详情接口显式忽略 `files[].patch` 等代码内容字段；`files` 同时收 `filename` 与 `previous_filename` 供匹配，入库路径最多 300 条、每条截 512 字符（`server/internal/changerecords/github.go:228`）；标题截 500 字符、正文截 8000 字符（`server/internal/changerecords/github.go:326`）。
5. 写回状态：`last_attempted_at`、`last_synced_at`、清空 `last_error`。仅当本窗口全部分页读完才推进 `since_cursor`（`server/internal/changerecords/sync.go:220`）：窗口被折半过则推进到 `until`；否则推进到窗口内最大提交时间（无提交时推进到 `now - 1 分钟`）。
6. `SyncAll`（`server/internal/changerecords/sync.go:82`）遍历所有 `enabled` 来源（按创建时间升序），单个失败只记日志并保留首个错误；只要有来源就调用 `RelinkRecent(now - 30 天)`（`server/internal/changerecords/sync.go:292`），用当前资产快照重算近 30 天最多 1000 条记录的关联，让新纳管资产或更新的 VMID/IP 补上近期提交。
7. 并发控制：`SyncSource`（`server/internal/changerecords/sync.go:105`）以 PostgreSQL 咨询锁 `change-source:<id>` 与周期循环互斥（`cluster.WithLock`）；`Run`（`server/internal/changerecords/sync.go:66`）启动即跑一轮，之后按周期执行，错误只记 WARN 不退出。

HTTP 细节（`doGitHubJSON`，`server/internal/changerecords/github.go:263`）：默认 `https://api.github.com`，超时 30 秒，响应上限 16 MiB，请求头 `Accept: application/vnd.github+json`、`X-GitHub-Api-Version: 2022-11-28`、`User-Agent: OpenXDR-ChangeSync/1.0`，有令牌时加 `Authorization: Bearer`；非 200 时把 GitHub 返回的 `message` 单行净化截 120 字符后报错。

### 2.3 确定性资产匹配（`match.go`）

`LoadSnapshot`（`server/internal/changerecords/match.go:88`）读全部 `assets` 与有效 `asset_role` 事实（`asset_id` 非空、`retired_at` 为空、未过期）构建内存快照；`BuildSnapshot`（`server/internal/changerecords/match.go:106`）三遍登记：

| 线索类型 | 来源 | 规则与歧义处理 |
|---|---|---|
| 主机名 / FQDN | `assets.hostname` | 小写去尾点；FQDN 登记全名与 ≥3 字符短名；裸主机名 ≥3 字符；忽略 `localhost`、`localhost.localdomain`、`broadcasthost`（`server/internal/changerecords/match.go:65`） |
| IP | `assets.ip_addrs`、容器清单地址 | 解析为 `netip.Addr` 并去 IPv6 映射；跳过未指定、回环、组播、链路本地、`255.255.255.255`（`server/internal/changerecords/match.go:565`）；同一地址归属多台主机时视为歧义不关联 |
| 容器名 / 地址 | `assets.containers`（`runtime` 为 `lxc` / `qemu`） | LXC 名称 ≥3 字符登记为容器线索；容器地址登记为 `guestIPs`（多归属不关联） |
| PVE VMID | 主机名形如 `vm-145` / `lxc-100`；容器 `uid`（2–9 位数字）；`asset_role` 事实中的显式 VMID 引用 | 未带宿主机限定的 VMID 若分布在多台不同 PVE 宿主机上则跳过；带限定（如 `pve1 VM 116`）时仅命中该宿主机，并同时记录宿主机线索 |
| `rs-<host>` SSH 别名 | 提交标题/正文/文件路径 token | 命中唯一主机或 LXC 时记 `alias:rs-<host>` / `lxc:<host>` |

文本抽取（`Match`，`server/internal/changerecords/match.go:238`）：对标题、正文和文件路径抽取 IP、VMID（`VM 145`、`CT 100`、`vmid:103`、`nodes/pve1/lxc/100.conf`、`/etc/pve/qemu-server/145.conf` 等，`server/internal/changerecords/match.go:482`）、点分链（FQDN 或配置文件名，配置后缀见 `server/internal/changerecords/match.go:72`）与独立 token。内网域后缀（`internal` / `node` / `local` / `lan` / `corp` / `intra`，`server/internal/changerecords/match.go:85`）下按首段匹配主机名或 LXC 名；源码文件（后缀见 `server/internal/changerecords/match.go:79`）不把纯字母单词当裸主机名，避免目录撞名。命中的线索以 `ip:`、`vmid:`、`host:`、`fqdn:`、`lxc:`、`alias:` 前缀写入 `clues`。

关联写入 `upsertLinks`（`server/internal/changerecords/sync.go:316`）：有 `*sql.DB` 时用 `INSERT ... ON CONFLICT (change_record_id, asset_id) DO UPDATE`，仅当 `clues` 变化才更新；否则走 ent 逐条比对。**只增改不删除**：重关联不会移除旧关联，资产改名后旧线索对应的边仍保留。

### 2.4 查询、渲染与注入

- 时间窗 `AlertWindow`（`server/internal/changerecords/render.go:58`）：取告警涉及的资产集合，窗口为 `[最早告警 ts - 6 小时, 最晚告警 ts 或 last_ts + 2 小时]`（`WindowBefore`/`WindowAfter`，`server/internal/changerecords/render.go:21`）；无资产或无时间时返回 `false`。
- `LookupWindow`（`server/internal/changerecords/render.go:85`）走 `(asset_id, committed_at)` 联合索引，扫描上限 `max(limit*max(len(assetIDs),2), limit*4)`，按记录去重聚合资产与线索，按 `committed_at` 倒序、SHA 升序返回；默认上限 `MaxPromptRecords = 12`（`server/internal/changerecords/render.go:23`）。
- `LookupAssetRecent`（`server/internal/changerecords/render.go:106`）供控制台资产详情，默认 20 条。
- 渲染 `RenderMarkdown`（`server/internal/changerecords/render.go:188`）：固定章节头 `## 外部变更记录（外部变更记录：仅作佐证，不是权威事实；…）`，每行 `- [repo@8位sha] RFC3339 改动文件数=N 资产=… 线索=… 标题="…"`；`ToPromptItems`（`server/internal/changerecords/render.go:219`）输出结构化字段 `source/repo/short_sha/committed_at/title/file_count/assets/clues`。所有不可信文本经 `sanitizeSingleLine`（`server/internal/changerecords/render.go:263`）去换行、控制字符与行首 `#>`，防止提交标题伪造 Markdown 章节；`SourceDisclaimer` 常量见 `server/internal/changerecords/render.go:26`。
- 注入点（均为只读上下文，不产生告警或事件）：
  - 事件研判：`appendChangeRecords`（`server/internal/triage/engine.go:1460`）把窗口内记录渲染进研判提示；
  - Copilot 事件调查：`server/internal/agentchat/subjects.go:174` 以 `corroborating_changes` 与 `corroborating_changes_note` 挂载（`server/internal/agentchat/subjects.go:176`）；
  - 独立结案审计：`corroboratingChanges`（`server/internal/closurereview/benign.go:245`）作为独立于权威事实的佐证节。

### 2.5 API 与限制

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/api/system-integrations/change-sources` | 全局 admin | 返回 `{vaultConfigured, items}`，每项含 `hasToken`、`tokenHint`、`recordCount` 等，不含密文（`server/internal/api/changerecords.go:115`） |
| POST | `/api/system-integrations/change-sources` | 全局 admin | 创建 `{provider?, name?, repo, branch?, token?, enabled}`；仅支持 `github`；带 token 未配密钥 503 `vault_unavailable`；同仓库 409；成功 201（`server/internal/api/changerecords.go:180`） |
| PUT | `/api/system-integrations/change-sources/{id}` | 全局 admin | 更新；`token` 留空保留，`clearToken:true` 清除；改 `repo`/`branch` 重置游标并清 `last_error`（`server/internal/api/changerecords.go:237`） |
| DELETE | `/api/system-integrations/change-sources/{id}` | 全局 admin | 事务内先删关联与记录再删来源，审计 `change_source_deleted`，204（`server/internal/api/changerecords.go:285`） |
| POST | `/api/system-integrations/change-sources/{id}/sync` | 全局 admin | 立即单源同步并重关联近 30 天；同步器未就绪 503，缺密钥 503，其他失败 502 `sync_failed`；成功 `{added, source}`（`server/internal/api/changerecords.go:324`） |
| GET | `/api/assets/{id}/change-records?limit=` | viewer（组作用域） | 单台资产最近关联记录，默认 20、上限 100，越界值回退默认（`server/internal/api/changerecords.go:394`） |

管理路由由 `adminGuard` 限定全局 admin（非 admin 403，`server/internal/api/changerecords.go:362`）；保存、删除、手动同步分别审计 `change_source_saved`、`change_source_deleted`、`change_source_synced`（`server/internal/api/changerecords.go:273`、`server/internal/api/changerecords.go:315`、`server/internal/api/changerecords.go:342`）。控制台入口：「产品对接 → 高级设置」中的 `ChangeSourcesCard`（`web/src/pages/IntegrationsPage.tsx:61`），资产详情「关联变更记录」标签页（`web/src/pages/AssetDetailPage.tsx:619`，组件 `web/src/components/AssetChangeRecords.tsx:8`，拉 30 条）。限制：仅 GitHub；不存 diff/文件内容；不校验提交签名（任何有仓库写权限者可伪造提交说明）；匹配宁漏勿串；删除来源会连同已入库记录与关联一起删除。

## 3. 资产生命周期（assetretire）

资产被事件、告警、指令、处置引用，删除会断历史证据，因此生命周期只打标记（包注释 `server/internal/assetretire/retire.go:1`）。`assets` 相关字段：`retired_at/by/reason`、`parked_at/by/reason`（`server/ent/schema/asset.go:53-60`）。

### 3.1 退役（retire）与恢复（restore）

`Retire`（`server/internal/assetretire/retire.go:56`）：`reason` 必填（空返回 `ErrNoReason`）→ 事务内条件更新 `retired_at IS NULL` 的行：写 `retired_at/by/reason`，清 `agent_id`、`silent_since`、`health_problem`、`sensor_problem`、`parked_*`；影响 0 行返回 `ErrRetired`。同时把该资产上 `proposed/pending/active` 的处置统一结束（`ended_at=now`，清 `expires_at`，`reason` 追加说明）：`proposed` 置 `declined` 并记 `decided_by=actor`，`pending/active` 置 `lifted` 并记 `lifted_by=actor`（主机已不在，解除指令送不到，不再重试，`server/internal/assetretire/retire.go:78`）。提交后调用 `sweepAsset` 收敛未结项；收敛失败只记日志，仍返回成功。`Restore`（`server/internal/assetretire/retire.go:109`）仅清 `retired_at/by/reason`，影响 0 行返回 `ErrNotRetired`；不恢复 `agent_id`，agent 重新注册会拿新 `agent_id`，已结事件不重开。

退役后的接入与监控效果：
- agent `Register` 拒绝已退役主机（`PermissionDenied`，需接入令牌重新接入，`server/internal/grpcsvc/agent.go:56`）；探针上报同样拒绝（`server/internal/grpcsvc/sensor.go:84`）；健康上报不再更新（`server/internal/grpcsvc/health.go:209`），失联检查只认 `retired_at IS NULL`（`server/internal/liveness/liveness.go:63`、`server/internal/selfwatch/selfwatch.go:156`）。
- 用接入令牌重新接入会清掉 `retired_at/by/reason`（`server/internal/enroll/enroll.go:199`），效果等同恢复。
- 资产列表默认隐藏已退役主机，`?retired=1` 一起列出（`server/internal/api/api.go:515`）；历史事件、告警照常可查。

### 3.2 停机保留（park / unpark）

`Park`（`server/internal/assetretire/park.go:37`）：`reason` 必填且 ≤500 字符（`maxParkReason`，`server/internal/assetretire/park.go:33`）；事务内 `FOR UPDATE` 锁资产，已退役返回 `ErrRetired`、已保留返回 `ErrParked`；写 `parked_at/by/reason` 并清 `silent_since`、`health_problem`、`sensor_problem`。提交后 `sweepParkedAsset`（`server/internal/assetretire/park.go:135`）：
- 静默/失联类未结待办（`IsSilenceFinding`：key 以 `collect:` 开头或含 `silent/offline/unreachable/telemetry-lost/telemetry-outage/agent-down/agent_down`，或标题含「静默/失联/离线/遥测中断/遥测归零/采集中断」，`server/internal/assetretire/park.go:117`）自动 `resolved`，记 `resolved_by=system`、`wake_on=human_reopen` 并落 `finding_status` 审计；非静默未结待办保持 open 但清工作会话/租约/下次检查时间，停机期间不再轮询。
- 主题为该资产、`kind` 为 `owner`/`policy` 的未答总控问题以 `choice=parked` 自动应答（`answered_by=actor`，`server/internal/assetretire/park.go:193`），落 `question_answered` 审计；问题关联的其他未退役、未保留主机上的待办解除阻塞并重新排队（`stage=waiting`、`wake_on=next_check`、`work_owner=ai`）。
- 收敛失败只记日志，不影响保留本身。

`Unpark`（`server/internal/assetretire/park.go:82`）条件清空 `parked_*`，影响 0 行返回 `ErrNotParked`；把该主机上 `open` 且 `work_owner=ai` 的待办 `work_next_check_at` 设为当前时刻，恢复跟进。

停机保留期间：失联与采集健康检查跳过该主机（`server/internal/liveness/liveness.go:63`、`server/internal/liveness/health.go:110`、`server/internal/liveness/health.go:248`、`server/internal/selfwatch/selfwatch.go:156`）；待办领取/唤醒排除（`server/internal/findings/work.go:153`、`server/internal/findings/wake.go:222`）；定时巡检跳过（`server/internal/standingrules/runner.go:148`）；Copilot 资产清单标 `parked=true` 并要求跳过（`server/internal/agentchat/service.go:668`、`server/internal/agentchat/service.go:916`）；资源样本不再更新（`server/internal/grpcsvc/health.go:238`）；总控查找直接给出 `asset_parked` 背景记录（`server/internal/questions/questions.go:382`）。与退役不同，停机保留不摘 `agent_id`、不拒接入、列表照常可见。

### 3.3 卸载 agent 与自动退役

- `POST /api/assets/{id}/uninstall`（`server/internal/api/assetuninstall.go:20`）：组 admin；`reason` 必填 ≤500 字符；已退役或无 agent 返回 409，存在 `pending/active` 处置也返回 409；经 `hub.Issue` 下发 `uninstall_agent`（下发人记为登录用户名），立即返回 202 `{commandId, status}`，审计 `agent_uninstall_requested`（`server/internal/api/assetuninstall.go:58`）。`hub.Issue` 要求 `RESPONSE_ENABLED=true`，否则失败（`server/internal/response/hub.go:186`）。
- agent 侧 `uninstall`（`agent/src/respond/uninstall.rs:49`）先查本机残留处置（主机隔离/隔离表副本、网络封锁、执行拦截、隔离文件，`agent/src/respond/uninstall.rs:18`），有残留回执失败；否则安排卸载脚本几秒后停止并删除自身，先回执成功。
- 回执成功时 `hub` 调用 `Uninstalled`（`server/internal/response/hub.go:593`，回调接在 `server/main.go:225`）→ `assetretire.Uninstalled`（`server/internal/assetretire/uninstall.go:15`）以 `cmd.IssuedBy` 为操作人、原因「已卸载 agent（指令 …）」调用 `Retire`，再记系统审计 `asset_retired`（`server/internal/assetretire/uninstall.go:28`）。先下线再停自身，最后上报的停止动作不会变成篡改告警；失败只记日志，管理员仍可手动下线。旧版 agent 收到该指令回执失败，需先升级（`CHANGELOG.md:164`）。

### 3.4 退役资产未结项兜底（`assetretire.Closer`）

`Closer`（`server/internal/assetretire/retire.go:122`）经 `cluster.RunLeader` 单活运行，间隔默认 1 分钟（`server/main.go:679`），批大小 200（`server/internal/assetretire/retire.go:49`）；`Sweep` 供测试或按需触发（`server/internal/assetretire/retire.go:150`）。每轮三件事（`sweepAll`，`server/internal/assetretire/retire.go:155`）：

| 对象 | 条件 | 动作 | 审计/记录 |
|---|---|---|---|
| 未结事件（`open`/`triaged`） | 全部告警都挂在已退役资产上（无空资产告警、无非退役资产告警），且 `Work` 无 `ManualLock`、`ManualOwner` 为空（`server/internal/assetretire/retire.go:240`） | 置 `closed`、`resolved_by=system`（`review.ClosedBy`）、`resolution_source=asset_retired`（`server/internal/assetretire/retire.go:47`）、`resolved_at=now`、`resolution` 说明、清 `closure_proposal`；刷新 `incidentwork` 并记状态流转（origin `asset_retired`） | `incident_status` 审计，actor `system`（`server/internal/assetretire/retire.go:278`） |
| 未结运维待办（`open`） | 所属资产已退役（单资产立即扫，或全局子查询） | 置 `resolved`、`resolved_by=system`、`wake_on=human_reopen`、备注「资产已退役：…」，清租约 | `finding_status` 审计（`server/internal/assetretire/retire.go:422`） |
| 未答总控问题（`open`，`subject_kind` 非 `rule`/`fact`/`renewal`） | 主题为 `asset`/`change` 时资产已退役，或至少关联一条待办/事件，且关联待办与事件的告警全部落在已退役资产上（`retiredAssetsForQuestion`，`server/internal/assetretire/retire.go:494`） | 置 `voided`、`answered_by=system`、`answer.choice=voided_retired`，**不写事实** | `question_voided` 审计（`server/internal/assetretire/retire.go:485`） |

事件与问题按 UUID 游标分页扫完；待办每轮只取 200 条，靠周期循环补齐。`Retire` 当次用 `sweepAsset` 只扫该资产告警；兜底循环用 `sweepAll` 扫全部退役资产。总控问题日汇总遇到只靠退役资产命中的问题会跳过自动作答，统一交给 `assetretire` 标 `voided_retired`，保持口径一致（`server/internal/questions/digest.go:247`）。

### 3.5 API 与审计

| 方法 | 路径 | 权限 | 请求/响应 | 审计 |
|---|---|---|---|---|
| POST | `/api/assets/{id}/retire` | 资产所在组 admin | body `{reason}` 必填（≤4096 字节请求体）；重复退役 409，缺原因 400 | `asset_retired`（`server/internal/api/assetretire.go:32`、`server/internal/api/assetretire.go:50`） |
| POST | `/api/assets/{id}/restore` | 资产所在组 admin | 未退役 409 | `asset_restored`（`server/internal/api/assetretire.go:36`） |
| POST | `/api/assets/{id}/park` | 资产所在组 admin | body `{reason}` 必填；已退役/已保留 409，缺原因 400 | `asset_parked`（`server/internal/api/assetretire.go:72`、`server/internal/api/assetretire.go:95`） |
| POST | `/api/assets/{id}/unpark` | 资产所在组 admin | 未保留 409 | `asset_unparked`（`server/internal/api/assetretire.go:77`） |
| POST | `/api/assets/{id}/uninstall` | 资产所在组 admin | 见 3.3 | `agent_uninstall_requested`；回执后 `asset_retired` |

路由注册在 `server/internal/api/api.go:185`；权限走 `assetInScope(..., "admin")`（`server/internal/api/scope.go:116`）。控制台：资产列表状态筛选含 `parked`/`retired`（`web/src/pages/AssetsPage.tsx:244`），`hostState` 判定顺序 `retired` 优先于 `parked`（`web/src/components/format.tsx:141`）；资产详情顶部有退役/保留横幅与对应按钮（`web/src/pages/AssetDetailPage.tsx:397`）。

## 4. 主机资源指标（hostres）

选配能力，默认关闭，不写 `events`，只存每台主机最新一份样本，不提供历史曲线；阈值告警由接入方自行判断（`server/internal/hostres/hostres.go:1`）。

### 4.1 采集配置与上报

- 开关：采集配置 `collectResources`（`server/internal/api/agentconfig.go:30`），缺省 `false`（`agent/src/collector/config.rs:43`）；控制台资产详情「采集配置」中默认关闭（`web/src/pages/AssetDetailPage.tsx:71`）。`GET/PUT /api/assets/{id}/config`（analyst 可写，`server/internal/api/agentconfig.go:33`、`server/internal/api/agentconfig.go:60`），配置随 agent 下次注册（重连或重启）生效；关闭开关时 server 立即清空已存样本（`server/internal/api/agentconfig.go:84`），并拒绝 agent 重连前按旧配置上报的样本（见 4.2）。PUT 记 `agent_config_set` 审计（`server/internal/api/agentconfig.go:96`）。
- 采样（`agent/src/collector/resources.rs:1`）：Linux/Windows 下开启后启动即采一次，之后每 60 秒一次（`INTERVAL`，`agent/src/collector/resources.rs:17`；启动点 `agent/src/collector/mod.rs:189`）。`cpuPercent` 取相邻两次采样差值（0–100），首个样本省略；负载 `load1/load5/load15` 仅 Linux 有；内存/交换区可用量夹到总量以内；磁盘只留本地真实文件系统（排除 tmpfs、overlay、proc/sysfs、fuse、nfs/cifs/smb 等，`agent/src/collector/resources.rs:136`），同一设备只留最短挂载点，最多 64 项，挂载点/文件系统名清控制字符并截 512/32 字节（`agent/src/collector/resources.rs:183`）。
- 上报：样本放在 `ReportHealth` 的 `health_json` 顶层 `resources` 字段（`server/internal/grpcsvc/health.go:51`），不改 proto。agent 仅在当前一轮采集有样本且未超过 5 分钟时附带（`RESOURCES_MAX_AGE`，`agent/src/health.rs:20`、`agent/src/health.rs:308`）；关闭开关时字段不出现。

### 4.2 服务端校验、存储与过期

- `hostres.Parse`（`server/internal/hostres/hostres.go:52`）严格解码：未知字段、类型不符（含负数）、尾随数据一律报错；空值或 `null` 返回无样本。校验（`check`，`server/internal/hostres/hostres.go:74`）：`sampledUnixMs` 与健康快照 `reportedUnixMs` 相差不超过 ±10 分钟（`maxSkew`，`server/internal/hostres/hostres.go:22`）；`cpuPercent` 在 0–100；负载非负；内存/交换区总量 ≤ 2^53−1 且部分 ≤ 总量（`safeInteger`，`server/internal/hostres/hostres.go:20`）；`uptimeSecs` 不越界；磁盘 ≤64 项，`mount` 非空 ≤512 字节、`fs` ≤32 字节、字符串合法 UTF-8 且无控制字符、容量有界（`server/internal/hostres/hostres.go:16-18`）。
- 上报流程（`ReportHealth`，`server/internal/grpcsvc/health.go:182`）：先 `parseHealth` 解析健康快照，再 `hostres.Parse` 校验样本（`server/internal/grpcsvc/health.go:196`）；样本坏了只记 WARN 并丢弃，健康状态照常保存；`h.Resources` 置空后再写入 `collector_health`（`server/internal/grpcsvc/health.go:200`）。仅当健康快照确实更新（`n > 0`）且样本有效时调用 `saveResources`（`server/internal/grpcsvc/health.go:235`）。
- 写入条件（`server/internal/grpcsvc/health.go:238`）：`agent_id` 匹配、`retired_at IS NULL`、`parked_at IS NULL`、`config->>'collectResources'::boolean IS TRUE`、且 `newerResources`（`server/internal/grpcsvc/health.go:256`）成立——库里为空或 `sampledUnixMs` 更小，或库里采样时刻晚于 server 当前时间（agent 时钟曾偏快后校正）时也允许覆盖。保存失败只记 WARN，不影响已落库健康状态。旧样本不会被更旧样本覆盖；agent 暂时不带样本时旧样本保留并自然变 `stale`。
- 对外视图 `ViewOf`（`server/internal/hostres/hostres.go:127`）：解出样本并计算 `stale`——`now - sampledUnixMs > 5 分钟`（`StaleAfter`，`server/internal/hostres/hostres.go:24`）；无样本或解析失败返回 `nil`。字段结构见 `documentation/openapi/integration-v1.yaml:506`（`HostResources`，`stale` 见 `documentation/openapi/integration-v1.yaml:565`）。

### 4.3 读取与展示

| 入口 | 位置 | 内容 |
|---|---|---|
| `GET /api/assets` | `server/internal/api/api.go:563`、`server/internal/api/api.go:592` | 每行带 `resources`（`hostres.View`，含 `stale`），没开或没上报过为 `null` |
| `GET /api/integration/v1/assets`、`/assets/{id}` | `server/internal/integration/read.go:122`、`server/internal/integration/service.go:172` | 资产 DTO 带 `resources`，供北塔等运维大屏按 JSON 拉取；见 [外部系统集成](../07-platform/integrations.md) |
| 资产详情资源卡片 | `web/src/pages/AssetDetailPage.tsx:478`、`web/src/components/HostResources.tsx:27` | CPU/负载/内存/交换区/开机时长/磁盘用量；过期整体标灰并显示 `stale` 标签，用量 ≥90% 标红 |

### 4.4 版本顺序与边界

- **先升 server 再开开关**：旧 server 的 `decodeHealth` 用 `DisallowUnknownFields`（`server/internal/grpcsvc/health.go:106`），带 `resources` 的整条健康上报都会被拒，采集状态停在旧快照；多节点部署须全部节点升级后再开启 `collectResources`。agent 侧需使用支持该采集的版本（v0.7.0 新增，`CHANGELOG.md:100`）。
- 边界：只存最新样本、无历史与趋势；不做 SNMP/IPMI；容器内 agent 如实报容器视角；阈值告警与告警联动由接入方负责；停机保留与已退役主机不再更新；关闭开关会清空旧样本。

## 5. 资产元数据、分类与分组（概览）

当前 `assets` 表**没有通用 `tags` 列**；资产分类与画像由下列字段表达（`server/ent/schema/asset.go:88` 起）：

| 类别 | 字段 | 写入接口与权限 | 说明 |
|---|---|---|---|
| 归属与分组 | `group_id` | `PUT /api/groups/{id}/assets/{assetId}`、`DELETE /api/groups/{id}/assets/{assetId}`（`server/internal/api/groups.go:89`） | 一台主机至多属一个组；未分组资产仅全局 admin 可见可管（`server/internal/api/scope.go:21`）；迁组/退组/删组自动清负责人（`server/internal/api/groups.go:202`、`server/internal/api/groups.go:377`） |
| 元数据 | `owner_contact_id`、`location`、`notes` | `PUT /api/assets/{id}/metadata`（组 analyst，`server/internal/api/contacts.go:278`） | 负责人须同组联系人，未分组资产不能指定；位置 ≤128 字、备注 ≤2000 字；空串清空；审计 `asset_metadata_updated`（`server/internal/api/contacts.go:358`）；资产列表不返回联系人邮箱与手机 |
| 画像标注 | `role`、`summary`、`criticality`（1–5）、`annotation_reason`、`relation_notes`、`locked_fields`、`annotated_at`、`annotated_facts`、`annotate_requested_at` | `PUT /api/assets/{id}/profile`（组 analyst，`server/internal/api/assetmap.go:230`）、`POST /api/assets/{id}/annotate` | 人工改 `role`/`summary`/`criticality`/`response_tier` 即写入 `locked_fields`，AI 不再覆盖；`unlock` 可解锁并触发重新标注（`server/internal/assetmap/annotate.go:45`、`server/internal/api/assetmap.go:265`）；审计 `asset_profile_updated`（`server/internal/api/assetmap.go:252`） |
| 区域与响应等级 | `zone_id`、`response_tier`、`response_tier_reason` | `PUT /api/assets/{id}/zone`、`PUT /api/assets/{id}/response-tier`（组 admin，`server/internal/api/assetmap.go:307`、`server/internal/api/assetmap.go:347`） | 区域定义按组（`zones` 表，`server/ent/schema/zone.go:14`）；区域指派审计 `asset_zone_assigned`（`server/internal/api/assetmap.go:340`）；详细判定见 [资产图谱与攻击面](asset-map.md) |
| 生命周期 | `retired_*`、`parked_*` | 见第 3 节 | 列表默认隐藏退役；`?retired=1` 一并列出（`server/internal/api/api.go:515`） |
| 只读查询视图 | `queryrole` 组视图暴露 `retired_at/reason`、`parked_at/reason` 等 | 组只读数据库身份 | `server/internal/queryrole/queryrole.go:189` |
| 资产导出 | `POST /api/assets/export` | 组作用域（`server/internal/api/assetexport.go:100`） | 上限 10000 条 / 32 MiB；`hostState` 只区分 `imported/silent/online/stale`，未单列 `parked/retired`（`server/internal/api/assetexport.go:57`） |

联系人由 `GET/POST /api/contacts`、`PUT/DELETE /api/contacts/{id}` 按组维护（`server/internal/api/contacts.go:26`）；删除联系人时资产 `owner_contact_id` 置空（ON DELETE SET NULL，`server/ent/schema/contact.go:34`）。接口全表见 [REST API 参考](../07-platform/api.md)，数据模型见 [数据模型与存储](../01-overview/data-model.md)。

## 6. 失败策略、边界与已知限制

- 变更记录：外部文本视为不可信输入，标题/仓库/线索渲染前单行净化；匹配宁漏勿串（多归属 IP、跨 PVE 的裸 VMID 跳过）；重关联只增改不删旧关联；单源失败不影响其他来源；仅支持 GitHub；不存 diff；删除来源即删记录与关联；令牌未配置主密钥时不可保存/解密。
- 资产生命周期：退役必须填原因；退役与保留都只打标记、不删历史；人工接管或锁定（`ManualLock` / `ManualOwner`）的事件不会被兜底循环关回；待办每轮最多收敛 200 条，靠 1 分钟周期补齐；恢复不恢复 `agent_id`、不重开已结事件；卸载回执后自动退役失败只记日志需人工下线；卸载要求 `RESPONSE_ENABLED=true` 且主机无生效处置。
- 资源指标：严格校验，任一项不过整份丢弃（不影响健康）；只存最新一份、不写 events；需先升级 server 再开启；关闭开关清空样本；已退役/停机保留主机不再更新。
- 资产元数据：无通用标签列；未分组资产不能指定负责人与区域；`metadata` 写负责人有并发迁组保护（写入时再限定仍在原组，冲突返回 409，`server/internal/api/contacts.go:317`）。

## 7. 源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/changerecords/github.go` | GitHub REST 客户端、令牌加解密、仓库/分支/提交清洗与截断 |
| `server/internal/changerecords/sync.go` | 单活周期同步、窗口折半、游标推进、重关联、关联 upsert |
| `server/internal/changerecords/match.go` | 资产快照构建、确定性线索抽取与匹配 |
| `server/internal/changerecords/render.go` | 时间窗查询、Markdown/结构化渲染、单行净化 |
| `server/internal/api/changerecords.go` | 变更源 CRUD/手动同步与资产变更记录 API |
| `server/internal/assetretire/retire.go` | 退役/恢复、处置收敛、未结事件/待办/问题兜底 `Closer` |
| `server/internal/assetretire/park.go` | 停机保留/取消、静默待办与待答问题收敛 |
| `server/internal/assetretire/uninstall.go` | 卸载回执成功后自动退役 |
| `server/internal/api/assetretire.go` | retire/restore/park/unpark 处理器 |
| `server/internal/api/assetuninstall.go` | 卸载 agent 指令下发 |
| `server/internal/hostres/hostres.go` | 资源样本严格解析、校验、过期视图 |
| `server/internal/grpcsvc/health.go` | 健康上报接入、资源样本解析与最新一份落库 |
| `server/internal/api/agentconfig.go` | 采集配置读写与关闭资源开关时清样本 |
| `server/internal/api/contacts.go`、`server/internal/api/assetmap.go`、`server/internal/api/groups.go` | 元数据、画像标注、区域、分组与联系人接口 |
| `server/ent/schema/changerecord.go`、`server/ent/schema/asset.go`、`server/ent/schema/zone.go` | 相关表结构、索引与生命周期字段 |
| `agent/src/collector/resources.rs`、`agent/src/health.rs`、`agent/src/respond/uninstall.rs` | agent 资源采样、健康快照附带、卸载执行 |
| `web/src/components/HostResources.tsx`、`web/src/components/AssetChangeRecords.tsx`、`web/src/components/ChangeSourcesCard.tsx` | 资源卡片、资产变更记录页签、变更源管理卡片 |
