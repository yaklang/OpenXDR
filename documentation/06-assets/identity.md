# 身份来源与关联

从端点登录遥测（Windows Security 4624/4625、Linux wtmp/btmp/sshd）、Linux 本地账号快照与目录同步（Keycloak / Entra ID / Authentik / AD-LDAP）出发，先落成可追溯的「观察记录」，再由后台增量过程建成按组隔离的全局身份图。合并只认强证据：目录账号是身份锚点，Windows 账号 SID 与同组唯一 AD 账号 objectSid 精确相等才自动链接；同名、相似名、跨主机同用户名一律只作候选，由人确认。Authentik 另提供 SSO 登录事件接入与爆破得手后的账号停用；SSH 授权钥匙盘点与登录记录交叉比对见 sshkeys。源码入口 `server/internal/identity`、`server/internal/identity/directory`、`server/internal/authentik`、`server/internal/sshkeys` 与 `server/internal/api` 的 `identity*.go`。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[资产图谱与攻击面](asset-map.md)、[事件模型](../01-overview/events.md)、[主机在线接入与 SSH 纳管](../02-collection/enrollment.md)、[自主响应与响应处置](../05-response/autonomous-response.md)、[REST API](../07-platform/api.md)、[数据模型与存储](../01-overview/data-model.md)。

## 1. 总览与数据流

```
Windows agent（4624/4625）──┐
Linux agent（wtmp/btmp/sshd）┼─→ ingest 事务（processor.go:228-243）
Linux agent（5001 local_accounts）┘       │ 原始事件首次插入同一事务
                                           ├─→ identity_observations（Windows/Linux 登录观察）
                                           ├─→ identity_local_snapshots + identity_local_accounts
                                           └─→ sshkeys.RecordLogin（刷新钥匙 last_login_at）
目录来源（IDENTITY_SOURCES_JSON）─→ directory.RunWorker（identity-directories 单活）
   Keycloak / Entra / Authentik / AD-LDAP  ─→ identity_directory_sources / _accounts / _runs
                                                    │
                    identity-graph（cluster.RunLeader，每分钟一轮）──┤
                      1) 增量登记 identity_accounts（directory/windows/linux）
                      2) 关联 Linux 登录与登录时有效清单 → identity_login_matches
                      3) 按强证据重算 identity_links / identities（组锁、幂等）
                                                    │
Authentik 登录事件 ─→ authentik-events 单活（30s）─→ 3002 认证事件进事件总线 ─→ 检测/爆破/处置
API/页面：身份列表与详情、候选确认/拒绝/撤销、资产身份观察、本地账号快照、目录状态
```

| 组件 | 职责 | 入口 |
|---|---|---|
| 登录归一化 | 从可信信封 + 原始事件提取 SID/域/LogonID 或用户名；坏字段记 `invalid` | `server/internal/identity/windows.go:24`、`server/internal/identity/linux_login.go:19` |
| 本地账号快照 | 解析 `etc-passwd` 清单事件（`class_uid=5001`）并逐事件保存 | `server/internal/identity/linux_accounts.go:26`、`server/internal/identity/linux_accounts_postgres.go:29` |
| 目录同步 | 启动配置解析、来源登记、四类适配器读取、运行记录与维护 | `server/internal/identity/directory`（`server/internal/identity/directory/config.go:46`、`server/internal/identity/directory/sync.go:28`、`server/internal/identity/directory/worker.go:23`、`server/internal/identity/directory/maintenance.go:12`） |
| 全局身份图 | 账号登记、强证据链接、候选、人工合并、Linux 登录匹配 | `server/internal/identity/graph.go:43`、`server/internal/api/identities.go:117`、`server/internal/api/identity_merge.go:72` |
| Authentik SSO | 拉取 login/login_failed 为 3002 事件；停用/恢复账号 | `server/internal/authentik/events.go:145`、`server/internal/authentik/account.go:67` |
| SSH 钥匙比对 | 物化授权钥匙快照、与 ssh_logins 交叉、认领与移除提议 | `server/internal/sshkeys/sshkeys.go:191`、`server/internal/api/sshkeys.go:23` |

## 2. 登录遥测归一化

### 2.1 Windows Security 登录（4624/4625）

采集端 `agent/src/collector/authwatch_win.rs` 读 Security 通道 4624/4625，滤掉机器账号与服务会话（`agent/src/collector/authwatch_win.rs:432`、`agent/src/collector/authwatch_win.rs:440`、`agent/src/collector/authwatch_win.rs:445`），只保留人的登录。原始字段到归一化字段：

| 原始字段 | 归一化字段 | 语义与边界 |
|---|---|---|
| EventID | `event_id` | 4624 成功或 4625 失败（`agent/src/collector/authwatch_win.rs:493`） |
| Security 通道 | `log_name` | 固定 `Security`（`agent/src/collector/authwatch_win.rs:494`） |
| TargetUserName | `user.name` | 被登录账号显示名（`agent/src/collector/authwatch_win.rs:439`） |
| TargetUserSid | `user.uid` | 原始 SID；`""`、`"-"`、`S-1-0-0` 不写入（`agent/src/collector/authwatch_win.rs:500-502`） |
| TargetDomainName | `user.domain` | 日志自报域或本机名；`""`、`"-"` 不写入（`agent/src/collector/authwatch_win.rs:503-505`） |
| TargetLogonId | `session.uid` | 仅成功且非零，规范成小写 `0x` 十六进制（`agent/src/collector/authwatch_win.rs:506-513`） |
| Status / SubStatus | `status_code` / `status_detail` | 有值才写（`agent/src/collector/authwatch_win.rs:514-520`） |

服务端 `WindowsLoginFromRaw`（`server/internal/identity/windows.go:24`）只接受 `source=agent`、`os=windows`、`class=3002`（`server/internal/identity/windows.go:25`），要求 `log_name=Security` 且 `event_id` 为 4624/4625（`server/internal/identity/windows.go:45`），`activity_id=1`，`status_id` 与成功/失败一致（4625 期望 2，`server/internal/identity/windows.go:48-54`），冲突即报错记 `invalid`。SID 经 `sid.Canonical` 校验（`server/internal/identity/sid/sid.go:11`）：`S-1-<authority>-<sub…>`，子段 4–18 段，authority 48 位、其余 32 位，`S-1-0-0` 归一成空串；不降级为用户名身份。账号键 `windows-sid:<组>:<资产>:<SID>`（`server/internal/identity/windows.go:81`），组或资产为空、缺 SID 返回 false。Logon ID 仅作观察值，不构造跨重启会话（`server/internal/identity/windows.go:79-80`）。

### 2.2 Linux 登录观察

Agent 侧（`agent/src/collector/authwatch.rs`）：增量读 `/var/log/wtmp`（成功）与 `/var/log/btmp`（失败），每 5 秒轮询（`agent/src/collector/authwatch.rs:28`），从当前末尾起读、不重放历史（`agent/src/collector/authwatch.rs:73-79`）；同时跟 journald 的 sshd 日志（`agent/src/collector/authwatch.rs:58`、`agent/src/collector/authwatch.rs:112`），journal 可读时 wtmp/btmp 中 sshd 的记录交给 journal，避免重复（`agent/src/collector/authwatch.rs:95`），xrdp/telnet/mosh/图形登录仍走 wtmp/btmp。sshd 认证成功日志解析出 `login_session`（`user`、`src_ip`、`auth_method`、可选 `src_port`、`key_type`、`key_fp`），指纹只认 publickey 认证（`agent/src/collector/sshsession.rs:567`、`agent/src/collector/sshsession.rs:575-581`）。事件体为 3002：`activity_id=1`、`status_id` 1/2、`user.name`、`src_endpoint.ip`（utmp host 字段，可能是主机名或空）、`service.name`（ut_line 或 `sshd`），有 `login_session` 时一并写入（`agent/src/collector/authwatch.rs:409-419`）。

服务端 `LinuxLoginFromRaw`（`server/internal/identity/linux_login.go:19`）只接受 `agent/linux/3002`，要求 `activity_id=1` 且不含 `event_id`/`log_name`（`server/internal/identity/linux_login.go:42`），`status_id` 为 1/2、用户名 1–256 字符、服务名 ≤512、无控制字符（`server/internal/identity/linux_login.go:45`）。`ObserveLinuxLogin`（`server/internal/identity/linux_login.go:52`）只记用户名观察，state=`missing_uid`（`server/internal/identity/linux_login.go:78`），不生成账号键、SID 或会话 ID；坏字段记 `invalid`（`server/internal/identity/linux_login.go:75`）。

### 2.3 身份观察表与状态

`EnsureSchema` 建 `identity_observations`（`server/internal/identity/postgres.go:13-20`）：`event_id` 主键（不建外键，分区表不可单列引用；删除级联由 `server/internal/eventpart/schema.go:164` 的触发器完成）、`asset_id`（级联）、`group_id`、`account_key`、`account_sid`、`account_name`、`account_domain`、`logon_id`、`success`、`state`、`detail`。索引 `(group_id, account_key)`、`asset_id`，后续 `recorded_at` 与 `recorded_at` 索引由 `ensureGraphSchema` 补建（`server/internal/identity/graph_schema.go:13`、`server/internal/identity/graph_schema.go:29`）。

生产 `Processor` 在事件首次插入后、同一事务内按来源与类型调用观察（`server/internal/ingest/processor.go:282-297`）：`agent+3002` 调 `ObserveWindows` 与 `ObserveLinuxLogin`、`sshkeys.RecordLogin`；`agent+5001` 调 `ObserveLinuxAccounts`。OS 与组从数据库资产行 `FOR SHARE` 读取（`server/internal/identity/postgres.go:48`），不采纳 raw 自报；重复事件 `ON CONFLICT(event_id) DO NOTHING`，不改写归组（`server/internal/identity/postgres.go:78-80`）。身份解析错误记 `invalid` 并保留原文，数据库写入失败使整笔事件事务回滚。

| state | 含义 |
|---|---|
| `observed` | Windows 登录字段可归一化且有账号键；仅表示可归一化，认证结果另看 `success` |
| `missing_sid` | Windows 登录缺 SID，不按名称构造账号键 |
| `unscoped` | 资产尚未归组 |
| `missing_uid` | Linux 登录只记用户名（`server/internal/identity/linux_login.go:78`） |
| `invalid` | 字段冲突或格式无效，`detail` 保留错误 |

## 3. 本地账号快照（Linux）

### 3.1 采集与入库

Agent `local_accounts.rs` 只读 `/etc/passwd` 的 name、UID、GID、shell，不读 password/GECOS/home、不读 shadow、不查 NSS（`agent/src/collector/local_accounts.rs:58`）。限制：文件 ≤1 MiB（`agent/src/collector/local_accounts.rs:7`、`agent/src/collector/local_accounts.rs:27`）、账号 ≤512（`agent/src/collector/local_accounts.rs:8`、`agent/src/collector/local_accounts.rs:67`）、7 字段、用户名 ≤256、shell ≤512、无控制字符、用户名不重复；任一违反整份清单失败（`agent/src/collector/local_accounts.rs:45-57`），不截断成完整清单；UID 可共享，不按 UID 去重（`agent/src/collector/local_accounts.rs:58`）。复用 `collect_inventory` 循环（`agent/src/collector/inventory.rs:132-144`），内容或可用状态变化触发上报，无变化沿用清单心跳；事件 `class_uid=5001`、`activity_id=2`，`device.local_accounts` 为 `{version:1, source:"etc-passwd", state, items?}`（`agent/src/collector/inventory.rs:183-197`），失败只写 `state:"unavailable"`。健康状态 `local-accounts` 上报 active/unavailable（`agent/src/collector/inventory.rs:134-142`；服务端名单见 `server/internal/grpcsvc/health.go:160`、展示名 `server/internal/liveness/health.go:31`）。升级需先 server 后 agent。

服务端 `LinuxAccountsFromRaw`（`server/internal/identity/linux_accounts.go:26`）要求 `agent/linux/5001`、`activity_id=2`、`version=1`、`source=etc-passwd`；`unavailable` 不得带 items（`server/internal/identity/linux_accounts.go:56-60`）；`observed` 必须带非 null items、≤512、字段齐全、名称不重复（`server/internal/identity/linux_accounts.go:62-85`）。`ObserveLinuxAccounts`（`server/internal/identity/linux_accounts_postgres.go:29`）把快照与账号同事务写入：`identity_local_snapshots(event_id, asset_id, group_id, state, source, ts)`（`state` 仅 `observed/unavailable/invalid`，`source` 仅 `etc-passwd`，`server/internal/identity/linux_accounts_postgres.go:13-17`）与 `identity_local_accounts(event_id, name, uid, gid, shell)`，主键 `(event_id, name)`（`server/internal/identity/linux_accounts_postgres.go:19-23`）。空 `observed` 无账号行；坏清单标 `invalid`；重复事件不覆盖；账号、快照、事件同事务回滚（`server/internal/identity/linux_accounts_postgres.go:61-74`）。组为首次接收时归属，不代表离线采集时组；`ts` 取原事件时间，供登录关联按时间查找（`server/internal/identity/linux_accounts_postgres.go:61-62`；滚动升级缺 `ts` 由 `server/internal/identity/graph.go:74` 补齐）。

### 本地账号快照查询

`GET /api/local-account-snapshots?assetId=<uuid>`（`server/internal/api/local_accounts.go:28`）返回 `{items, truncated}`：`assetId` 必填；`from`/`to` 为 RFC3339Nano，默认最近 24 小时（`server/internal/api/local_accounts.go:48-49`）；`limit` 默认 100，范围 1–200（`server/internal/api/local_accounts.go:40-46`）；按事件时间与 ID 倒序（`server/internal/api/local_accounts.go:64-70`）。每条含 `eventId`、`assetId`、`groupId`、`ts`、`state`、`source`、`accountCount`；仅 `observed` 返回账号数，其余为 null（`server/internal/api/local_accounts.go:65`）。权限在同一条 SQL 中检查数据库当前角色（admin 或历史组与资产当前组双重成员资格，`server/internal/api/local_accounts.go:67-69`）；未登录 401；参数无效 400。

`GET /api/local-account-snapshots/{eventId}`（`server/internal/api/local_accounts.go:98`）返回快照元数据与 `items`（`name`、`uid`、`gid`、`shell`，按名称排序，`server/internal/api/local_accounts.go:113-122`）；`observed` 空清单返回 `[]`，`unavailable/invalid` 的 `items` 与 `accountCount` 为 null；不可见或不存在统一 404（`server/internal/api/local_accounts.go:124-127`）。列表接口是有界历史列表，无历史游标；不返回原始事件或凭据，不推断账号启用状态。

Web：资产详情「本地账号清单」标签（`web/src/pages/AssetDetailPage.tsx:620`、`web/src/components/LocalAccounts.tsx:26`），顶部嵌入 `AssetIdentityAccounts`，快照列表默认 24 小时、可选 1/6/24/72/168 小时、每 15 秒刷新，展开才请求账号详情（`web/src/components/LocalAccounts.tsx:13`、`web/src/components/LocalAccounts.tsx:31`、`web/src/components/LocalAccounts.tsx:58`）。

### 3.3 Linux 同名历史清单候选

`GET /api/identity-observations/{eventId}/local-accounts`（`server/internal/api/identity_local_candidates.go:22`）只对 `missing_uid` 观察返回同资产、同历史组、账号名精确匹配、登录时刻及之前 24 小时（含端点）的 `observed` 快照账号（`server/internal/api/identity_local_candidates.go:34-47`），按时间与事件 ID 倒序最多 20 条，带 `truncated`（`server/internal/api/identity_local_candidates.go:77-84`）。返回 `eventId`、`observedAt`、`name`、`uid`、`gid`、`shell`；可见但无匹配返回空数组，不可见或不存在 404（`server/internal/api/identity_local_candidates.go:73-76`）；数据库当前角色与历史/当前双组权限同 SQL 校验（`server/internal/api/identity_local_candidates.go:44-46`）。不建立等价边、不改 `missing_uid`；后续失败/空清单不抹掉历史候选。

## 4. 目录同步

### 4.1 来源模型与账号 ID

目录来源 `Source{ID, GroupID, Kind, Authority}`（`server/internal/identity/directory/model.go:14`），`Kind` 为 `keycloak`/`entra`/`authentik`/`ad`/`ldap`。账号 ID 由来源命名空间与来源内稳定 ID 用 SHA-1 UUID 构造：`namespace = SHA1(groupID, sourceID\0kind\0authority)`，账号 ID = `SHA1(namespace, externalID)`（`server/internal/identity/directory/model.go:49-58`）；用户名/邮箱不参与，不同 realm/目录/组不自动合并。来源登记后不能换组、类型或权威地址（`server/internal/identity/directory/postgres.go:40-54`，冲突返回 `ErrSourceConflict`）。来源表无凭据。

`SaveScan`（`server/internal/identity/directory/postgres.go:59`）在事务中锁来源行（`FOR UPDATE`，`server/internal/identity/directory/postgres.go:79`），核对来源一致（`server/internal/identity/directory/postgres.go:84`）、扫描开始时间必须晚于已保存版本（否则 `ErrStaleScan`，`server/internal/identity/directory/postgres.go:87`）；时间统一截断到微秒（`server/internal/identity/directory/postgres.go:75-76`）；逐账号 upsert 名称、enabled、`observed_at=FinishedAt`、`windows_sid`（空串存 NULL，`server/internal/identity/directory/postgres.go:92-94`）；本轮缺席账号保留旧 `observed_at`，不推断删除；成功时更新来源 `last_started_at/last_finished_at`（`server/internal/identity/directory/postgres.go:99`）。校验（`server/internal/identity/directory/postgres.go:103-125`）：开始/结束时间有效、≤10000 账号、外部 ID/名称有效且不重复；`windows_sid` 只允许 `kind=ad` 来源、必须已是规范文本、同轮不重复（`server/internal/identity/directory/postgres.go:117-123`）。

### 4.2 适配器

| 来源 | 读取契约 | 身份锚点与状态 | 限制 |
|---|---|---|---|
| Keycloak（`server/internal/identity/directory/keycloak.go:32`） | `GET /admin/realms/{realm}/users?first=&max=100&briefRepresentation=true` + `/users/count`（`server/internal/identity/directory/keycloak.go:121`、`server/internal/identity/directory/keycloak.go:163`）；HTTPS、可含 `/auth` 前缀、拒绝跳转（`server/internal/identity/directory/keycloak.go:34`、`server/internal/identity/directory/keycloak.go:52`） | `id` 为外部 ID、`username` 为名称、`enabled` 可空 | 偏移分页；前后 count 与去重账号数一致才算快照，否则整轮重扫，最多 3 轮（`server/internal/identity/directory/keycloak.go:60`、`server/internal/identity/directory/keycloak.go:64-88`）；≤10000 账号、≤1000 页、2 分钟（`server/internal/identity/directory/keycloak.go:93`、`server/internal/identity/directory/keycloak.go:102`、`server/internal/identity/directory/keycloak.go:65`）；单页 2 MiB（`server/internal/identity/directory/keycloak.go:18`、`server/internal/identity/directory/keycloak.go:155`） |
| Entra ID（`server/internal/identity/directory/entra.go:26`） | 先 `GET /v1.0/organization?$select=id` 校验唯一组织 ID（`server/internal/identity/directory/entra.go:112-131`），再 `GET /v1.0/users?$select=id,userPrincipalName,accountEnabled&$top=100`（`server/internal/identity/directory/entra.go:61`），按 `@odata.nextLink` 前进 | object ID 为外部 ID、UPN 为名称、`accountEnabled` 可空 | nextLink 必须同 HTTPS authority 与 `/v1.0/users` 路径、无凭据/fragment/重复（`server/internal/identity/directory/entra.go:101-110`）；整次枚举复用同一令牌（`server/internal/identity/directory/entra.go:54`）；≤10000/1000 页/2 分钟；无自动重试或 delta |
| Authentik（`server/internal/identity/directory/authentik.go:36`） | `GET <root>/api/v3/core/users/?page=N&page_size=100`（`server/internal/identity/directory/authentik.go:57`、`server/internal/identity/directory/authentik.go:181`），Bearer | `uuid`（小写）为外部 ID、`username` 为名称、`is_active` 映射 enabled；`type`：`internal`/`external` 人类，`service_account`/`internal_service_account` 服务账号，未知类型整轮失败（`server/internal/identity/directory/authentik.go:19-24`、`server/internal/identity/directory/authentik.go:168-177`） | 默认只同步人类用户，`includeServiceAccounts: true` 一并同步（`server/internal/identity/directory/authentik.go:95`）；前后 count 与页内 count 一致才算快照（`server/internal/identity/directory/authentik.go:73-101`、`server/internal/identity/directory/authentik.go:112`）；`pagination.next` 必须为 0 或 page+1（`server/internal/identity/directory/authentik.go:129-134`）；≤10000/1000 页/2 分钟；无 SID |
| AD / LDAP（`server/internal/identity/directory/ldap.go:38`） | `ldaps://`（默认 636）或 `ldap://` 强制 StartTLS（默认 389，`server/internal/identity/directory/ldap.go:78-84`、`server/internal/identity/directory/ldap.go:140-148`）；TLS ≥1.2、验证主机名、拒绝 `InsecureSkipVerify`（`server/internal/identity/directory/ldap.go:67-77`）；simple bind（`server/internal/identity/directory/ldap.go:111`） | `ad`：`objectGUID`（小端 GUID，`server/internal/identity/directory/ldap.go:261-272`）、`objectSid`（`sid.FromBinary`，`server/internal/identity/directory/ldap.go:239-244`）、`sAMAccountName`、`userAccountControl`（`ACCOUNTDISABLE` 位 = bit 1，`server/internal/identity/directory/ldap.go:245-258`）；`ldap`：`entryUUID`、`uid` | 默认过滤：ad `(&(objectCategory=person)(objectClass=user))`（`server/internal/identity/directory/ldap.go:52`），ldap `(objectClass=inetOrgPerson)`（`server/internal/identity/directory/ldap.go:56`）；分页 100、要求 paging control（`server/internal/identity/directory/ldap.go:169-183`）；空 cookie 前继续、重复 cookie/稳定 ID/转介/超限失败（`server/internal/identity/directory/ldap.go:180-202`）；≤10000/1000 页/2 分钟；无 Kerberos/SASL、不解引用 alias/不跟随 referral |

各 HTTP 适配器（Keycloak/Entra/Authentik）共同约束：单请求 30 秒超时（`server/internal/identity/directory/config.go:103`、`server/internal/identity/directory/keycloak.go:49`）、单页 2 MiB、HTTP 非 200 或坏字段整次失败、不返回部分结果，错误不回显响应体或令牌。`ad` 来源的 `objectSid` 是唯一能自动链接 Windows 账号的目录证据（见第 5 节）。

### 4.3 OAuth 客户端凭据模式

Keycloak/Entra 可用 `oauth` 替代 `tokenEnv`，两者互斥（`server/internal/identity/directory/config.go:170-187`）；Authentik 不接受 `oauth`（`server/internal/identity/directory/config.go:137`）。`OAuthConfig{tokenURL, clientId, clientSecretEnv, scope}`（`server/internal/identity/directory/oauth.go:15-20`），`tokenURL` 必须无凭据 HTTPS、无 query/fragment、≤2048（`server/internal/identity/directory/oauth.go:25-28`）；Entra 必须配置非空 `scope`（`server/internal/identity/directory/config.go:178`）。`NewClientCredentials`（`server/internal/identity/directory/oauth.go:24`）以 `client_credentials` 表单 POST（`server/internal/identity/directory/oauth.go:84-89`），响应 ≤128 KiB（`server/internal/identity/directory/oauth.go:103`），校验 `token_type=Bearer`、非空令牌、正整数 `expires_in`（`server/internal/identity/directory/oauth.go:113`）；有效令牌按来源实例缓存在内存，最多 1 小时、提前 30 秒停止复用（`server/internal/identity/directory/oauth.go:74-79`），短于 30 秒仅用当次；并发取令牌用单槽 gate 串行（`server/internal/identity/directory/oauth.go:40-50`）；密钥值变化（SHA-256）立即失效旧缓存（`server/internal/identity/directory/oauth.go:58-64`）；失败不回退旧令牌、不跟随跳转（`server/internal/identity/directory/oauth.go:39`）；不持久化令牌、不用 refresh_token。Entra 每次扫描固定同一令牌，扫描中到期即失败。

### 4.4 单次同步与运行记录

`SyncOnce`（`server/internal/identity/directory/sync.go:28`）：总上下文 3 分钟（`server/internal/identity/directory/sync.go:29`）；先在库中验证来源存在且 `group/kind/authority` 一致后插入 `running` 记录（`server/internal/identity/directory/sync.go:38-40`），不一致返回 `ErrSourceConflict`，插入失败 `ErrSyncState`；读取上下文 2 分钟（`server/internal/identity/directory/sync.go:47`）。错误分类（`server/internal/identity/directory/sync.go:52-61`）：`canceled`、`read_failed`、`source_mismatch`、`invalid_result`；入库失败为 `persist_failed`，迟到扫描为 `stale_scan`（`server/internal/identity/directory/sync.go:65-69`）。`finishRun` 在事务中 `saveScanTx` 并更新运行记录为 `succeeded`、`account_count`，条件 `status='running' AND started_at > clock_timestamp()-interval '5 minutes'`（`server/internal/identity/directory/sync.go:89-90`）；提交后重读已提交状态（`server/internal/identity/directory/sync.go:72-76`），不确定时返回 `ErrSyncState`。`failRun` 用独立 5 秒上下文写 `failed` + `error_code` + `finished_at`（`server/internal/identity/directory/sync.go:100-104`），若已 `succeeded` 不被覆盖（`server/internal/identity/directory/sync.go:112-114`）。运行记录只存分类码，不存适配器原始错误、凭据或目录响应体。

### 启动配置与定时同步

`IDENTITY_SOURCES_JSON` 为严格 JSON 数组（`DisallowUnknownFields`、无尾随内容、最多 32 项/64 KiB，`server/internal/identity/directory/config.go:46-61`）；空串或 `[]` 关闭同步。`intervalSeconds` 默认 900，范围 300–86400（`server/internal/identity/directory/config.go:79-85`）。字段（`server/internal/identity/directory/config.go:24-41`）：`id`、`groupId`、`kind`、`url`、`realm`、`tenantId`、`baseDN`、`filter`、`tokenEnv`、`oauth`、`bindUserEnv`、`bindPasswordEnv`、`caEnv`、`intervalSeconds`、`includeServiceAccounts`。规则：HTTP 目录（keycloak/entra）不得带 LDAP 字段（`server/internal/identity/directory/config.go:110`）；Keycloak 拒绝 `tenantId`、Entra 拒绝 `realm`（`server/internal/identity/directory/config.go:118`、`server/internal/identity/directory/config.go:127`）；Authentik 只接受 `url`、`tokenEnv`、`includeServiceAccounts`（`server/internal/identity/directory/config.go:137`）；LDAP 不得带 HTTP 字段，`bindUserEnv/bindPasswordEnv` 必须为合法环境变量名且值非空（`server/internal/identity/directory/config.go:150-155`）；环境变量名匹配 `^[A-Z][A-Z0-9_]{0,127}$`（`server/internal/identity/directory/config.go:43`）；`caEnv` 在启动时加载追加根 CA，≤1 MiB（`server/internal/identity/directory/config.go:87-99`）。`includeServiceAccounts` 仅 Authentik 可用（`server/internal/identity/directory/config.go:105`）。

示例（UUID 为占位，凭据仅引用环境变量名）：

```json
[{
  "id": "11111111-1111-4111-8111-111111111111",
  "groupId": "22222222-2222-4222-8222-222222222222",
  "kind": "keycloak",
  "url": "https://sso.example.invalid",
  "realm": "company",
  "tokenEnv": "DIRECTORY_TOKEN",
  "intervalSeconds": 900
}]
```

AD/LDAP 使用 `kind:"ad"` 或 `"ldap"`、`url`、`baseDN`、`bindUserEnv`、`bindPasswordEnv`（可选 `filter`、`caEnv`）；Entra 使用 `kind:"entra"`、Graph 根 `url`、`tenantId`、`tokenEnv` 或 `oauth`；Authentik 使用 `kind:"authentik"`、实例根 `url`、`tokenEnv`。凭据只从进程环境读取，容器内必须显式注入（Compose 仅透传来源定义，凭据用本地 override 注入）。

`startDirectorySync`（`server/main.go:553`，调用点 `server/main.go:152`）：`LoadConfig` 失败直接 `os.Exit(1)`（`server/main.go:555-559`）；`RegisterJobs` 登记全部来源（`server/main.go:561-565`）；有来源时启动 `cluster.RunLeader` 任务 `identity-directories` 跑 `RunWorker`（`server/main.go:564-569`）；`IDENTITY_RUN_RETENTION_DAYS` 默认 30、范围 0–3650，越界退出（`server/main.go:569-571`）；`identity-maintenance` 每分钟跑 `RunMaintenance`（`server/main.go:568-571`）；`identity-graph` 跑 `identity.RunGraph`（`server/main.go:573`），不依赖目录配置。`RunWorker`（`server/internal/identity/directory/worker.go:23`）中每来源独立计时、共享 4 个并发槽（`server/internal/identity/directory/worker.go:36`），启动/取得租约后立即跑一次，本轮完成后等待完整周期，不立即重试、不追补错过周期（`server/internal/identity/directory/worker.go:51-57`）；租约失效取消工作者。日志只输出来源 ID、运行 ID、状态、错误分类与账号数（`server/internal/identity/directory/worker.go:27`、`server/internal/identity/directory/worker.go:30`）。非 fencing 恰好一次：租约交接可能重复只读枚举，入库由来源锁与开始时间保护。

### 4.6 运行期限与历史清理

`identity-maintenance`（`server/internal/identity/directory/maintenance.go:39`）每分钟一轮、单轮 20 秒：`MaintainRuns`（`server/internal/identity/directory/maintenance.go:12`）先把 `status='running'` 且 `started_at <= now-5min` 的至多 1000 条改为 `failed/error_code='deadline_exceeded'`（`server/internal/identity/directory/maintenance.go:13-17`，`FOR UPDATE SKIP LOCKED`）；`retention>0` 时再删终态记录中 `finished_at` 早于保留期、且同来源存在更新的（`started_at,id`）记录，每轮至多 1000 条（`server/internal/identity/directory/maintenance.go:25-31`）；保留每个来源最新一条。`retention<=0` 只关闭历史删除，不关闭过期回收（`server/internal/identity/directory/maintenance.go:22`）。提交期限在 `finishRun` 用数据库时钟独立生效（`server/internal/identity/directory/sync.go:90`）；超过期限的 running 只表示超提交期限，不推断目录断线。

### 目录与同步状态查询

接口均需登录、只读，权限按数据库当前角色与组成员资格在同一条 SQL 检查（`server/internal/api/identity_directories.go:15-16`），不信任会话缓存角色；组外或来源不存在返回空 `items`。`limit` 默认 100、范围 1–200（`server/internal/api/identity_directories.go:165-172`）。不返回环境变量名、密钥、令牌或原始目录响应。

| 端点 | 行为 |
|---|---|
| `GET /api/identity-directories?groupId=`（`server/internal/api/identity_directories.go:44`） | 组必填；返回 `id`、`groupId`、`kind`、`authority`、`lastStartedAt`、`lastFinishedAt`、`latestRunId`、`latestStatus`、`latestErrorCode`、`latestStartedAt`、`latestFinishedAt`；最新运行按 `started_at DESC, id DESC` 取一条（`server/internal/api/identity_directories.go:49-52`）；从未同步字段为 null；最新失败不覆盖 `lastFinishedAt`；返回 `{items, truncated}` |
| `GET /api/identity-directories/{sourceId}/accounts`（`server/internal/api/identity_directories.go:73`） | 账号 `id`、`sourceId`、`externalId`、`username`、`enabled`、`observedAt`、`windowsSid`；按 `id` 排序、游标 `after`（UUID）与 `next`，返回 `{items, truncated, next}`（`server/internal/api/identity_directories.go:87-121`）；`enabled=null` 为未知；`observedAt` 为最后观察时间 |
| `GET /api/identity-directories/{sourceId}/runs`（`server/internal/api/identity_directories.go:123`） | 最近运行记录 `id`、`sourceId`、`startedAt`、`finishedAt`、`status`、`errorCode`、`accountCount`；按 `started_at DESC, id DESC`（`server/internal/api/identity_directories.go:128-130`）；返回 `{items, truncated}` |

只读，无写入、触发同步、改凭据或自动重试。`running` 只是保存状态，不证明进程存活；历史来源留在库中不代表当前仍配置同步。

组管理页「身份目录」标签（`web/src/pages/GroupsPage.tsx:74`、`web/src/components/DirectoryStatus.tsx:16`）：来源表与运行记录每 15 秒刷新（`web/src/components/DirectoryStatus.tsx:25`、`web/src/components/DirectoryStatus.tsx:89`），账号每页 25 条、服务器游标、支持上/下一页/回首页/刷新（`web/src/components/DirectoryStatus.tsx:60-72`）；失败与 running 各有提示，运行记录只在成功时显示账号数（`web/src/components/DirectoryStatus.tsx:101`）；中英文错误分类文案见 `web/src/components/DirectoryStatus.tsx:10-14`。

### 登录记录的目录账号候选

`GET /api/identity-observations/{eventId}/directory-accounts`（`server/internal/api/identity_candidates.go:27`）将 `state='observed'` 且带 SID 的观察与同历史组、`kind='ad'` 来源的账号按 `windows_sid = account_sid` 精确匹配（`server/internal/api/identity_candidates.go:38-46`）；不用名称、域名或 SIDHistory 猜测。单条 SQL 核对当前角色、观察历史组与资产当前组（`server/internal/api/identity_candidates.go:47-49`）；不可见或不存在 404（`server/internal/api/identity_candidates.go:85-88`），无匹配返回空数组。最多 20 条，额外读 1 条判 `truncated`，多于 1 条标 `ambiguous`（`server/internal/api/identity_candidates.go:46`、`server/internal/api/identity_candidates.go:89-97`）。候选字段：`accountId`、`sourceId`、`authority`、`username`、`sid`、`enabled`、`observedAt`、`lastSuccessfulSync`、`seenInLatestSync`（`observed_at = last_finished_at`，`server/internal/api/identity_candidates.go:40`）。这是历史候选，不是事件当时归属证明，也不写身份边。

资产详情「身份观察」展开记录后按需查询（`web/src/components/IdentityObservations.tsx:62`、`web/src/components/IdentityCandidates.tsx`）。

## 全局身份图

### 5.1 数据模型

表由 `ensureGraphSchema` 随服务端启动建立（`server/internal/identity/graph_schema.go:10`），全部按组隔离，链接以 `(group_id, id)` 复合外键同时指向身份与账号，数据库层面不能跨组链接（`server/internal/identity/graph_schema.go:71-72`）。

| 表 | 关键字段与约束 | 说明 |
|---|---|---|
| `identity_accounts`（`server/internal/identity/graph_schema.go:33`） | `kind` ∈ `directory/windows/linux`；`UNIQUE(group_id, account_key)`、`UNIQUE(group_id, id)`；`asset_id` 级联、`directory_account_id` 级联；检查约束：directory 有目录账号且无资产、windows 必有 SID、linux 必有 UID 与名称（`server/internal/identity/graph_schema.go:43-46`） | 账号登记；索引：asset、directory、`(group_id, sid)`、名称表达式索引 `(group_id, lower(regexp_replace(name,'^.*\\|@.*$','','g')))`（`server/internal/identity/graph_schema.go:47-50`） |
| `identities`（`server/internal/identity/graph_schema.go:51`） | `kind` ∈ `directory/host`；`anchor_account_id UNIQUE`；复合外键指向 `(group_id, anchor_account_id)` | 身份；每个目录账号一个，其余账号各自主机内身份 |
| `identity_links`（`server/internal/identity/graph_schema.go:59`） | `basis` ∈ `directory_anchor/ad_sid/host_local/manual`；`confidence` ∈ `authoritative/strong/local/manual`；`evidence` jsonb；`source`；`revoked_at/revoked_by/revoke_reason` 同空同非空（`server/internal/identity/graph_schema.go:70`） | 账号到身份链接；部分唯一索引 `(account_id) WHERE revoked_at IS NULL`（`server/internal/identity/graph_schema.go:73`），每账号同一时刻至多一条有效链接；撤销不删行 |
| `identity_candidate_rejections`（`server/internal/identity/graph_schema.go:76`） | `created_by`、`created_at`、`revoked_at/by`；部分唯一 `(identity_id, account_id) WHERE revoked_at IS NULL`（`server/internal/identity/graph_schema.go:87`） | 人工拒绝的候选，可撤销 |
| `identity_login_matches`（`server/internal/identity/graph_schema.go:89`） | `event_id` 主键（级联观察）；`state` ∈ `matched/no_account/no_snapshot/snapshot_unavailable`；`(state='matched') = (uid IS NOT NULL)`（`server/internal/identity/graph_schema.go:98`）；`snapshot_event_id` 级联置空 | Linux 登录与当时清单的关联结果 |
| `identity_graph_cursors`（`server/internal/identity/graph_schema.go:102`） | `name` 主键、`at` | 增量游标：`directory`、`observations`、`snapshots` |

账号键（`server/internal/identity/graph.go`）：目录 `directory:<目录账号 ID>`（`server/internal/identity/graph.go:160`）；Windows 沿用观察的 `windows-sid:<组>:<资产>:<SID>`（`server/internal/identity/windows.go:89`）；Linux `linux-local:<组>:<资产>:<UID>:<用户名>`（`server/internal/identity/graph.go:188`），同名不同 UID 是不同账号（删后重建不合并）。

### 5.2 合并规则

| basis | confidence | 条件 | evidence 要点 |
|---|---|---|---|
| `directory_anchor` | `authoritative` | 每个目录账号自己是锚点，建 `directory` 身份 | `rule: directory_account`、目录账号 ID、来源 ID、外部 ID（`server/internal/identity/graph.go:256-257`） |
| `ad_sid` | `strong` | Windows 账号 SID 恰好等于同组**一个** `kind=ad` 来源的目录账号 `windows_sid`（`server/internal/identity/graph.go:242-249`、`server/internal/identity/graph.go:252-255`） | `rule: windows_sid_equals_ad_object_sid`、资产、SID、命中的目录账号与来源（`server/internal/identity/graph.go:258`） |
| `host_local` | `local` | 其余 Windows/Linux 账号，各自一个 `host` 身份；Windows 记 `ambiguousDirectoryMatches` 命中数（`server/internal/identity/graph.go:259`） | `rule: host_scoped`、资产、SID 或 UID/名称（`server/internal/identity/graph.go:259-260`） |
| `manual` | `manual` | 人工确认候选（`server/internal/api/identity_merge.go:138-141`） | `rule: human_confirmed`、候选依据、匹配账号、原身份与原链接 |

同 SID 命中多个 AD 目录账号视为歧义，不自动链接；HTTP/普通 LDAP 来源不能带 SID（`server/internal/identity/directory/postgres.go:119`）。同名、去掉 `DOMAIN\` 前缀与 `@` 后缀后同名、跨主机同用户名都不自动合并；候选匹配的名字归一化 `NormName = lower(regexp_replace(%s,'^.*\\|@.*$','','g'))`（`server/internal/identity/graph.go:18`，与索引表达式逐字一致）。

### 5.3 后台更新

`identity-graph` 单活任务（`server/main.go:573`）由 `RunGraph` 每分钟一轮（`server/internal/identity/graph.go:21`），单轮 5 分钟超时；即使未配置目录也运行。`SyncGraph`（`server/internal/identity/graph.go:43`）：

1. 取数据库 `now()` 为轮次上界（`server/internal/identity/graph.go:45`）；读游标，回看 `graphOverlap=10min`（`server/internal/identity/graph.go:14`、`server/internal/identity/graph.go:66-72`）；
2. 补齐旧快照缺的 `ts`（`server/internal/identity/graph.go:74`）；
3. 按游标增量登记：`discoverDirectory`（`server/internal/identity/graph.go:158`，目录账号 `observed_at`）、`discoverWindows`（`server/internal/identity/graph.go:168`，`state='observed'` 且有账号键/SID 的观察，`recorded_at`）、`discoverLinux`（`server/internal/identity/graph.go:186`，`state='observed'` 且有 `ts` 的清单）、`dirtyGroups`（`server/internal/identity/graph.go:197`，有账号未归属，或有链接的账号/锚点资产已离组）；返回触及的组（`server/internal/identity/graph.go:78-90`）；
4. 关联 Linux 登录（`server/internal/identity/graph.go:91-94`）；
5. 对每个脏组在事务内 `ReconcileGroup`（`server/internal/identity/graph.go:95-99`、`server/internal/identity/graph.go:121-131`）；
6. 全部成功后推进三个游标（`server/internal/identity/graph.go:100-101`）；任一步失败不前移，下轮整轮重做。

`ReconcileGroup`（`server/internal/identity/graph.go:145`）先取组级事务咨询锁 `pg_advisory_xact_lock(hashtextextended('openxdr:identity-graph:'||group,0))`（`server/internal/identity/graph.go:134-137`，与人工操作串行），依次执行：

- `reconcileRevokeOutOfGroup`（`server/internal/identity/graph.go:264`）：账号或身份锚点资产已离组时，有效链接（含 manual）以 `account_out_of_group` 或 `anchor_out_of_group` 撤销；
- `reconcileIdentities`（`server/internal/identity/graph.go:275`）：按 `desiredLinks`（`server/internal/identity/graph.go:241`）补建身份；已有人工链接的账号不建默认身份（`server/internal/identity/graph.go:278`）；
- `reconcileRevokeChanged`（`server/internal/identity/graph.go:281`）：系统链接（非 manual）目标身份或依据变化时以 `evidence_changed` 撤销；
- `reconcileInsertLinks`（`server/internal/identity/graph.go:286`）：为无有效链接的账号插入系统链接。

仅写差异、幂等；人工链接不被后台改写，需人工撤销后由后台重算。`visibleAccounts` 只含目录账号或资产仍在组内的主机账号（`server/internal/identity/graph.go:238-239`）。租约交接可能重复执行，由幂等与组锁兜底。

### 5.4 Linux 登录关联本地账号

`matchLinuxLogins`（`server/internal/identity/graph.go:210-235`）：目标为新增的 `missing_uid` 观察（`server/internal/identity/graph.go:211`），以及 `snapshots` 游标有进展时窗口内受影响的已关联登录（`server/internal/identity/graph.go:213-215`，`$3` 为重匹配开关）。对每条登录，在同资产、同历史组、`ts <= 事件 ts` 且 `>= 事件 ts - 24h` 内取最新一份快照（按 `ts DESC, event_id DESC`，`server/internal/identity/graph.go:222-224`），再按账号名匹配（`server/internal/identity/graph.go:225`）。`source_address` 取原事件 `src_endpoint.ip` 前 256 字符（`server/internal/identity/graph.go:218`）。

| state | 含义 |
|---|---|
| `matched` | 快照成功且含同名账号，记录当时 UID |
| `no_account` | 快照成功但无该用户名 |
| `snapshot_unavailable` | 快照 `state<>observed`；不往前找更旧快照 |
| `no_snapshot` | 24 小时窗口内无快照 |

结果 upsert 到 `identity_login_matches`（`server/internal/identity/graph.go:228-235`），仅当 `(state, snapshot_event_id, uid)` 有变化时更新 `matched_at`。未匹配明确标出，不按当前清单或日志自报 UID 补猜；迟到快照会触发其后的登录重算一次。观察删除时关联结果级联删除；快照先删时 `snapshot_event_id` 置空（`server/internal/identity/graph_schema.go:95`）。

### 5.5 人工确认、拒绝与撤销

写操作要求组内 analyst/admin 且全局角色不低于 analyst（`canWriteGroup`，`server/internal/api/identities.go:25-26`）；组 viewer 只读。确认/拒绝/撤销在事务内先 `LockGroup` 再复核权限（`server/internal/api/identity_merge.go:37-58`），写入与审计同事务（`server/internal/api/identity_merge.go:60-68`）。

| 操作 | 端点 | 行为与审计动作 |
|---|---|---|
| 确认合并 | `POST /api/identities/{id}/links` `{accountId}`（`server/internal/api/identity_merge.go:72`、`server/internal/api/identity_merge.go:129-146`） | 事务内重算候选，不成立或已拒绝返回 409（`server/internal/api/identity_merge.go:108-111`、`server/internal/api/identity_merge.go:130-132`）；撤销账号当前 `host_local` 链接（reason `manual_merge`，`server/internal/api/identity_merge.go:135-136`），插入 `manual` 链接，`source="user:<用户名>"`；审计 `identity_link_confirmed`；201 `{id}` |
| 拒绝候选 | `POST /api/identities/{id}/rejections` `{accountId}`（`server/internal/api/identity_merge.go:118-128`） | 已拒绝返回 409（`server/internal/api/identity_merge.go:119-122`）；插入 `identity_candidate_rejections`；审计 `identity_candidate_rejected`；201 `{id}` |
| 撤销人工链接 | `DELETE /api/identity-links/{id}`（`server/internal/api/identity_merge.go:167-184`） | 仅 `basis='manual'` 有效链接可撤（`server/internal/api/identity_merge.go:174-175`，系统链接返回 409）；reason `manual_revoked`；同事务 `identity.ReconcileGroup` 回到默认归属；审计 `identity_link_revoked`；204 |
| 撤销拒绝 | `DELETE /api/identity-rejections/{id}`（`server/internal/api/identity_merge.go:187-201`） | 置 `revoked_at/by`；审计 `identity_candidate_rejection_revoked`；204 |

请求体最多 4096 字节且 `DisallowUnknownFields`（`server/internal/api/identity_merge.go:80-81`）；`accountId` 无效 400；不可见 404；撤销已撤销/不可撤销 409（`server/internal/api/identity_merge.go:225-228`）。撤销历史保留，旧链接不删。

### 5.6 候选与查询接口

候选 `candidateQuery`（`server/internal/api/identities.go:400-426`）：只针对当前有效链接为 `host_local` 的 Windows/Linux 账号；`incoming`（别的身份里可移动账号可能属于本身份）与 `outgoing`（本身份里可移动账号可能属于别的身份）两个方向；依据 `sid_ambiguous`（Windows SID 与目录账号相等，多个匹配）、`same_name`（大小写不敏感同名）、`similar_name`（归一化后同名），同一 `(account, toIdentity)` 取优先级最高一条（`server/internal/api/identities.go:417-418`）；被拒绝候选仍保留在列表中并附带 `rejectionId`（页面据此显示已拒绝、可撤销拒绝）（`server/internal/api/identities.go:423`）；最多 50 条（`server/internal/api/identities.go:471-474`）。`candidateQuery` 中 `NormName` 用于走 `identity_accounts_name` 表达式索引（`server/internal/api/identities.go:401-404`）。

| 端点 | 参数与返回 |
|---|---|
| `GET /api/identities?groupId=&q=&kind=&limit=&offset=&includeSystem=`（`server/internal/api/identities.go:153`） | `groupId` 必填；`kind` 为 `directory` 或 `host`；`q` ≤256，匹配账号名、SID、主机名（`server/internal/api/identities.go:195-196`）；`limit` 默认 100/1–200，`offset` 0–100000（`server/internal/api/identities.go:172-184`）；只列至少有一条有效链接且锚点可见的身份（`server/internal/api/identities.go:190-192`）；返回 `identitySummary`（含 `anchorKind`、`name`、`sid`、`uid`、`assetId`、`hostname`、`authority`、`accounts`、`hosts`、`lastSeen`、`manual`、`system`）与 `truncated`；默认过滤 Linux 系统账号（`systemAccount`，`server/internal/api/identities.go:33-34`：UID≠0 且 <1000 或 ≥65534 且从未 `matched` 登录），`includeSystem=true` 显示，root 始终显示 |
| `GET /api/identities/{id}?hours=`（`server/internal/api/identities.go:248`） | `hours` 默认 168、1–720（`server/internal/api/identities.go:140-150`）；返回 `identity`、`accounts`（最多 500，带当前链接与 `logins` 统计，`server/internal/api/identities.go:267-275`）、`truncated`、`history`（最近 50 条已撤销链接，`server/internal/api/identities.go:375-379`）；不可见/不存在 404 |
| `GET /api/identities/{id}/candidates`（`server/internal/api/identities.go:451`） | 两个方向候选，最多 50，返回 `{items, truncated}` |
| `GET /api/assets/{id}/identity-accounts?hours=`（`server/internal/api/identities.go:491`） | `hours` 默认 24；返回 `accounts`（最多 1000，`server/internal/api/identities.go:512`，按最近登录降序，`server/internal/api/identities.go:528`）、`unmatched`（未关联的 `missing_uid` 登录按 `(account_name, state)` 汇总，最多 100 组，`server/internal/api/identities.go:529-534`）、`pending`（尚未被后台关联的登录数，`server/internal/api/identities.go:556-558`）、`truncated`；未归组或无权限返回空结构（`server/internal/api/identities.go:503-506`） |

登录统计 `attachLoginStats`（`server/internal/api/identities.go:322-373`）：Windows 按账号键汇总 `identity_observations`（`success` 非空），Linux 只计 `matched` 且 UID、用户名、资产、组都一致的 `identity_login_matches`；来源地址取前 5 个最近；目录账号无登录遥测，`logins` 为 null；无记录的非目录账号返回零值统计。

### 5.7 界面与 AI 只读视图

- 身份列表 `web/src/pages/IdentitiesPage.tsx`（路由 `/identities`，`web/src/App.tsx:105`）：按当前组、可搜索、按类型过滤、翻页、系统账号开关（`web/src/pages/IdentitiesPage.tsx:41-46`）。
- 身份详情 `web/src/pages/IdentityDetailPage.tsx`（`/identities/:id`，`web/src/App.tsx:106`）：链接账号与依据、证据、登录统计、人工链接撤销；合并候选确认/拒绝/撤销拒绝；撤销历史（`web/src/pages/IdentityDetailPage.tsx:31-152`）。
- 资产详情：`IdentityObservations` 标签（`web/src/pages/AssetDetailPage.tsx:621`）与 `LocalAccounts` 标签（`web/src/pages/AssetDetailPage.tsx:620`）；后者顶部 `AssetIdentityAccounts`（`web/src/components/LocalAccounts.tsx:33`、`web/src/components/AssetIdentityAccounts.tsx:17`）列出账号与近期登录、跳转身份、未关联登录与待处理数。
- AI 只读视图：`queryrole` 在组 schema 建 `identity_accounts`、`identities`、`identity_links`、`identity_linux_logins` 四个 `security_barrier` 视图（`server/internal/queryrole/queryrole.go:261-280`；手工版 `deploy/pi-query/group-views.sql:116-139`），账号与资产须仍在组内；`identity_linux_logins` 按账号键左连 `identity_accounts`（`server/internal/queryrole/queryrole.go:278-279`）。

## 6. Authentik SSO 登录事件与账号停用

### 6.1 登录事件接入

`startAuthentik`（`server/main.go:1219`，调用点 `server/main.go:267`）：需 `AUTHENTIK_URL`（HTTPS）、`AUTHENTIK_RESPONSE_TOKEN` 与 `AUTHENTIK_ASSET`（运行 Authentik 的资产主机名），且事件总线非空；否则不启动或告警跳过（`server/main.go:1220-1227`）。`authentikAPI` 要求 URL 以 `https://` 开头且令牌非空（`server/main.go:1202-1207`）。`Poller` 每 30 秒一轮（`server/main.go:1228`），单活任务 `authentik-events`（`server/main.go:1229`）。`Client.do` 固定前缀 `/api/v3/`、Bearer、30 秒超时、不跟随跳转、响应 ≤4 MiB（`server/internal/authentik/events.go:31-77`）。

`Poll`（`server/internal/authentik/events.go:145`）：按 `AUTHENTIK_ASSET` 查未退役资产（`server/internal/authentik/events.go:146`）；分别拉 `login`（status 1）与 `login_failed`（status 2）（`server/internal/authentik/events.go:98`、`server/internal/authentik/events.go:154`）；游标存 `settings` 表键 `authentik.events.cursor.<action>`（`server/internal/authentik/events.go:104`、`server/internal/authentik/events.go:303-308`），首次启动回看 1 小时（`firstLookback`，`server/internal/authentik/events.go:109`、`server/internal/authentik/events.go:284`）；查询同时带 `action`（Authentik 按包含匹配，查 `login` 会带回 `login_failed`）与 `actions`（精确匹配，旧版本忽略），再按动作名筛一遍，混进来的不发也不算积压（`server/internal/authentik/events.go:219`、`server/internal/authentik/events.go:227`）；某种事件一直没有时，游标推进到 1 小时前，不再每轮从很久以前翻起（`server/internal/authentik/events.go:166`）；正好在游标上的事件只在 1 小时内重取，更老的不再重发，避免过了保留期被当成新事件告警（`boundaryReplay`，`server/internal/authentik/events.go:113`）；每动作倒序翻页、每页 100、最多 20 页（`maxPages`，`server/internal/authentik/events.go:101`、`server/internal/authentik/events.go:219-232`），超限截断到连续位置并停在该时刻（`server/internal/authentik/events.go:153-175`）；按时间正序发布（`server/internal/authentik/events.go:172`），拿不到用户名的不发但推进游标（`server/internal/authentik/events.go:187-190`）；两动作独立推进游标（`server/internal/authentik/events.go:192-197`）；积压追平且距上次保存 ≥2 分钟时更新 `authentik.events.polled_at`（`server/internal/authentik/events.go:199-203`，`PolledAtKey` 定义 `server/internal/authentik/events.go:105`）。尝试结束/自动结案核验用该心跳判采集完整，超 15 分钟视为过期（`server/internal/attemptoutcome/verify.go:59`、`server/internal/attemptoutcome/verify.go:613`、`server/internal/attemptoutcome/verify.go:1463-1475`）。

`envelope`（`server/internal/authentik/events.go:242-275`）：`action` 未知或缺 `pk` 丢弃；失败事件优先取 `context.username`（失败时 `user` 是 `AnonymousUser`，`server/internal/authentik/events.go:248-250`）；空、`AnonymousUser` 或 >150 字符丢弃（`server/internal/authentik/events.go:251`）；`src_endpoint.ip` 仅接受可解析 IP（`server/internal/authentik/events.go:255-257`），`context.geo` 映射 `src_endpoint.location.country/city`（`server/internal/authentik/events.go:258-260`）；raw 为 `activity_id=1`、`status_id`、`status`、`user.name`、`src_endpoint`、`service.name="authentik"`、`auth_protocol="SSO"`、`metadata.product.name="Authentik"`、`metadata.uid=pk`（`server/internal/authentik/events.go:262-269`）；信封 `ClassUID=3002`、`Source="authentik"`、稳定 ID `StableID("authentik", pk)`、分片键为资产 ID（`server/internal/authentik/events.go:270-274`）。`authevents` 识别 `authentik` 来源与 product（`server/internal/authevents/authevents.go:242-243`、`server/internal/authevents/authevents.go:261-262`）。

### 6.2 爆破得手后停用账号（CONTAINMENT_SSO）

`KindSSO = "disable_sso_account"`（`server/internal/containment/sso.go:14`），由 server 直接调 Authentik，不经 agent。`planBruteforce` 对来源为 `authentik` 且带用户名的爆破得手告警追加 `KindSSO` 动作（`server/internal/containment/signals.go:201-204`），不走主机 `disable_account`（后者核心资产跳过，`server/internal/containment/signals.go:205-211`）。`disableSSO`（`server/internal/containment/sso.go:24-78`）：未配置 `SSO`（即缺 `AUTHENTIK_URL`/`AUTHENTIK_RESPONSE_TOKEN`/非 HTTPS）记 `skipped` 及原因（`server/internal/containment/sso.go:25-27`）；熔断检查后先落库 `pending`（`server/internal/containment/sso.go:30-54`），落库失败或主键冲突绝不调外部（`server/internal/containment/sso.go:46-50`）；调 `SSO.Disable`（`server/internal/containment/sso.go:64`），按结果写 `executed` 或 `failed` 并审计（`server/internal/containment/sso.go:65-71`）；回写用脱离取消的 10 秒上下文（`server/internal/containment/sso.go:73-77`）。`settleStaleSSO`（`server/internal/containment/sso.go:85-106`）：`pending` 超过 5 分钟（`ssoPendingStale`，`server/internal/containment/sso.go:81`）按已停用转 `executed` 并审计，便于恢复。

`Accounts.Disable`（`server/internal/authentik/account.go:67-90`）：用户名需匹配 `^[A-Za-z0-9@._+-]{1,150}$`（`server/internal/authentik/account.go:21`）；按 `core/users/?username=` 精确查找（`server/internal/authentik/account.go:31-47`）；拒绝超级管理员、非 `internal/external` 服务账号、`AUTHENTIK_PROTECTED` 名单（`server/internal/authentik/account.go:50-60`；名单解析 `server/main.go:1215`）；已停用算达成（`server/internal/authentik/account.go:75-77`）；PATCH `core/users/{pk}/` `is_active=false`（`server/internal/authentik/account.go:62-64`、`server/internal/authentik/account.go:78`），再作废该用户已登录会话 `core/authenticated_sessions/`（`server/internal/authentik/account.go:93-114`），会话作废失败只提示人工清理（`server/internal/authentik/account.go:83-86`）。`Enable`（`server/internal/authentik/account.go:117-129`）恢复 `is_active=true`，幂等。

恢复：`LiftSSO`（`server/internal/containment/sso.go:116-140`）要求 `KindSSO` 且 `state=executed`（`server/internal/containment/sso.go:121`）；`Lift` 对 `KindSSO` 返回错误、不经 agent（`server/internal/containment/lift.go:43-51`）；API 解除分支（`server/internal/api/containments.go:351-358`）；误报结案后 `liftCleared` 走 `LiftSSO`（`server/internal/containment/cleared.go:54-63`）；`reverse` 映射 `disable_sso_account → enable_sso_account`（`server/internal/containment/lift.go:23`）。`AUTHENTIK_URL`、`AUTHENTIK_RESPONSE_TOKEN`、`AUTHENTIK_PROTECTED`、`AUTHENTIK_ASSET` 均来自 `server/main.go`。

## 7. SSH 钥匙交叉比对（sshkeys）

Agent（Linux，需 root，`agent/src/collector/sshkeys.rs:1-14`）按 `sshd -T` 的 `AuthorizedKeysFile`（支持 `%h/%u/%U/%%`）、`/etc/passwd` 用户家目录 `.ssh/authorized_keys(2)` 与 `/etc/ssh/authorized_keys.d` 盘点；`AuthorizedKeysCommand` 只记文本不执行；只上报 SHA256 指纹（`SHA256:<43 位 base64>`）、类型、账号、路径、选项与注释，不上报公钥原文；启动盘点一次，之后由 `fswatch` 变更防抖重扫。

服务端 `IngestAssetSnapshot`（`server/internal/sshkeys/sshkeys.go:191`）：观测时间接受 24 小时内到未来 5 分钟（`server/internal/sshkeys/sshkeys.go:201-206`）；已有基线且内容未变时只刷新 `last_seen`（`server/internal/sshkeys/sshkeys.go:218-237`）；首次建基线从 `ssh_logins` 回填最近 90 天（`IdleWindow`，`server/internal/sshkeys/sshkeys.go:44`、`server/internal/sshkeys/sshkeys.go:483-512`）；新出现的钥匙记录写入会话（`findWriterSession`，`server/internal/sshkeys/sshkeys.go:685`，查同资产 1001/1007 事件），发高危告警（规则 `sigma.RuleNewSSHKey`，severity 4，`server/internal/sshkeys/sshkeys.go:609-639`），若未被有效非共享 `key` 事实认领则生成待审批移除提议（`server/internal/sshkeys/sshkeys.go:641-662`、`server/internal/sshkeys/sshkeys.go:668-682`；`ProposalTTL=72h`，`server/internal/sshkeys/sshkeys.go:46`）。`RecordLogin`（`server/internal/sshkeys/sshkeys.go:103-127`）在接入 `agent 3002` 时按 `login_session.user/key_fp` 刷新 `last_login_at/ip`；指纹格式 `ValidFingerprint`（`server/internal/sshkeys/sshkeys.go:56`）与 `login_session.key_fp` 一致。列表 `List`（`server/internal/sshkeys/sshkeys.go:823`）按组可见资产汇总在用（90 天内有登录）/闲置、已认领/未认领、共享与移除状态（`KeyRow`，`server/internal/sshkeys/sshkeys.go:778-805`）。API：`GET /api/ssh-keys`、`POST /api/ssh-keys/claim`（仅 admin，写 `key` 事实与审计）、`POST /api/ssh-keys/{id}/propose-removal`（`server/internal/api/sshkeys.go:26`、`server/internal/api/sshkeys.go:59`、`server/internal/api/sshkeys.go:178`）；gRPC 入口 `ReportSSHKeys`（`server/internal/grpcsvc/sshkeys.go:20`）。详述见 [主机在线接入、文档导入与 SSH 纳管](../02-collection/enrollment.md)。

## 8. 数据表与索引汇总

| 表 | 建立位置 | 关键索引/约束 | 清理 |
|---|---|---|---|
| `identity_observations` | `server/internal/identity/postgres.go:14` | PK `event_id`；`(group_id, account_key)`、`asset_id`、`recorded_at`（`server/internal/identity/graph_schema.go:29`） | 事件删除触发器（`server/internal/eventpart/schema.go:164`）；资产删除级联 |
| `identity_local_snapshots` / `identity_local_accounts` | `server/internal/identity/linux_accounts_postgres.go:13-23` | 快照 `(asset_id, group_id)`、`recorded_at`、`(asset_id, group_id, ts)`、缺 `ts` 部分索引；账号 PK `(event_id, name)` | 事件删除触发器（`server/internal/eventpart/schema.go:166`）；快照删级联账号 |
| `identity_directory_sources` / `_accounts` / `_runs` | `server/internal/identity/directory/postgres.go:15-34` | 来源 `group_id`；账号 `UNIQUE(source_id, external_id)`、`(windows_sid, source_id)` 部分索引；运行 `(source_id, started_at DESC)`、pending/finished 部分索引 | 来源删级联账号与运行；运行历史按 `IDENTITY_RUN_RETENTION_DAYS` 清理 |
| `identity_accounts` / `identities` / `identity_links` / `identity_candidate_rejections` / `identity_login_matches` / `identity_graph_cursors` | `server/internal/identity/graph_schema.go:33-102` | 见 5.1 表 | 组删级联；资产/目录账号删级联；观察删级联登录匹配；`snapshot_event_id` 删置空 |
| `ssh_key_baselines` / `ssh_key_observations` / `ssh_logins`（ent） | `server/ent/schema/sshkey.go`、`server/ent/schema/sshlogin.go` | 观测 `asset_id`、账号、指纹等字段；`ssh_logins` 记录 `key_fp`/`key_type` | 由 ent 实体管理 |

注：`identity_accounts` 等表由 `EnsureSchema`（`server/internal/identity/postgres.go:13`）在服务端启动/ingest 初始化时建立；`server/internal/identity/graph_integration_test.go` 等集成测试使用真实 PostgreSQL 覆盖。

## 9. 失败策略、边界与已知限制

- **失败不造数据**：坏登录字段记 `invalid` 保留原文、不阻断事件落库；目录读取失败/坏字段/超限/取消整次失败、不返回部分结果；`SaveScan` 迟到扫描被拒；失败运行保留分类码而不覆盖最后成功时间。
- **缺失不等于删除**：目录本轮缺席账号保留旧 `observed_at`；本地账号快照缺账号不推断删除；`enabled=null` 是未知；空 `observed` 快照无账号行。
- **强证据边界**：只有 `kind=ad` 来源提供 SID；Entra/Keycloak/Authentik 无 SID，只能作为目录锚点，端点账号只能人工确认；同 SID 多命中按歧义处理；不跨组链接。
- **时间与归属**：登录观察归组取首次接收时资产组；换组后旧组失去可见性、新组不继承旧观察；`identity_login_matches` 依赖登录前 24 小时内最新一份快照，未匹配明确标出状态。
- **未实现项**：目录组/成员关系、设备与会话关系；跨重启会话身份；Keycloak/Entra/Authentik 的 OAuth 之外的证书断言/工作负载联合身份/托管身份；LDAP Kerberos/SASL、alias 解引用、referral 跟随、不同域控别名自动合并；Keycloak/Entra 增量 delta；目录配置写入 API、手动触发同步或凭据修改接口；Windows 登录的 AI 专用视图（AI 经 `events` 查 4624/4625）；Linux 本地账号独立采集线程（复用 `collect_inventory` 循环）。
- **运维边界**：目录调度为集群单活 + 来源行锁，不是带 fencing token 的恰好一次；`running` 记录不证明进程存活，超 5 分钟由维护任务回收；租约交接可能重复只读枚举。`identity_observations`/`identity_local_snapshots` 与事件通过触发器级联，事件归档移出热表后联查会消失（`server/internal/eventarchive/guard.go:447-448`）。`identity-maintenance` 独立于目录配置始终运行；组必须预先存在，首次部署需先建组再填 UUID 并重启。
- **验证范围**：单元/集成测试覆盖归一化、SID、目录适配器契约（本地 HTTPS/LDAP 模拟）、同步与运行状态、身份图链接/候选/审计、API 权限与换组隔离；尚未完成真实 Keycloak/Entra/Authentik/AD 实例与 Windows 实机的端到端验收，以及浏览器交互验收。

## 10. 源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/identity/postgres.go` | 身份观察表建表与 Windows 观察入库（`EnsureSchema`、`ObserveWindows`） |
| `server/internal/identity/windows.go` | Windows 4624/4625 归一化、账号键 |
| `server/internal/identity/linux_login.go` | Linux 登录观察归一化与入库 |
| `server/internal/identity/linux_accounts.go` | `etc-passwd` 清单解析与校验 |
| `server/internal/identity/linux_accounts_postgres.go` | 本地账号快照/账号表与入库 |
| `server/internal/identity/sid/sid.go` | SID 文本校验与二进制 objectSid 解码 |
| `server/internal/identity/graph_schema.go` | 全局身份图全部表、索引与补列 |
| `server/internal/identity/graph.go` | 增量登记、Linux 登录匹配、组锁与强证据重算 |
| `server/internal/identity/directory/config.go` | `IDENTITY_SOURCES_JSON` 解析、来源与凭据校验 |
| `server/internal/identity/directory/model.go` | 来源/账号/扫描模型与账号 ID 构造 |
| `server/internal/identity/directory/postgres.go` | 目录来源、账号、运行表与 `RegisterSource`/`SaveScan` |
| `server/internal/identity/directory/sync.go` | `SyncOnce`、运行记录状态与错误分类 |
| `server/internal/identity/directory/worker.go` | 定时调度（每来源计时、4 并发槽） |
| `server/internal/identity/directory/maintenance.go` | 过期运行回收与历史清理 |
| `server/internal/identity/directory/oauth.go` | OAuth client_credentials 令牌获取与内存缓存 |
| `server/internal/identity/directory/keycloak.go` / `server/internal/identity/directory/entra.go` / `server/internal/identity/directory/authentik.go` / `server/internal/identity/directory/ldap.go` | 四类目录适配器 |
| `server/internal/authentik/events.go` | Authentik 登录事件轮询、游标、3002 信封 |
| `server/internal/authentik/account.go` | Authentik 账号停用/恢复与会话作废 |
| `server/internal/containment/sso.go` | `KindSSO` 处置、`settleStaleSSO`、`LiftSSO` |
| `server/internal/sshkeys/sshkeys.go` | SSH 钥匙物化、登录回填、交叉比对、认领与移除提议 |
| `server/internal/authfields/source_ip.go` | 认证来源 IP 提取与规范化（`SourceIP`、`PeerIP`） |
| `server/internal/api/identity.go` | 身份观察列表接口 |
| `server/internal/api/local_accounts.go` | 本地账号快照列表与详情接口 |
| `server/internal/api/identity_candidates.go` | 登录记录目录账号候选接口 |
| `server/internal/api/identity_local_candidates.go` | 登录记录本地账号历史候选接口 |
| `server/internal/api/identity_directories.go` | 目录来源、账号、运行记录接口 |
| `server/internal/api/identities.go` | 身份列表/详情、候选、资产账号接口 |
| `server/internal/api/identity_merge.go` | 确认/拒绝/撤销链接与拒绝及审计 |
| `server/internal/api/sshkeys.go` | SSH 钥匙列表、认领、移除提议接口 |
| `server/internal/queryrole/queryrole.go` | 身份图 AI 只读组视图 |
| `server/internal/ingest/processor.go` | 事件事务内身份观察、本地账号、SSH 登录刷新接线 |
| `server/main.go` | `startDirectorySync`、`startAuthentik`、单活任务与路由注册 |
| `agent/src/collector/authwatch.rs` | Linux 登录事件采集（wtmp/btmp/journald sshd） |
| `agent/src/collector/authwatch_win.rs` | Windows Security 4624/4625 解析 |
| `agent/src/collector/sshsession.rs` | SSH 认证成功解析与 `login_session` |
| `agent/src/collector/local_accounts.rs` | `/etc/passwd` 本地账号清单 |
| `agent/src/collector/inventory.rs` | 设备清单循环与 `device.local_accounts` 挂载 |
| `agent/src/collector/sshkeys.rs` | Linux SSH 授权钥匙盘点与上报 |
| `web/src/pages/IdentitiesPage.tsx` / `web/src/pages/IdentityDetailPage.tsx` | 身份列表与详情页 |
| `web/src/components/IdentityObservations.tsx` / `web/src/components/LocalAccounts.tsx` / `web/src/components/AssetIdentityAccounts.tsx` | 资产详情身份观察、本地账号清单、账号与登录 |
| `web/src/components/DirectoryStatus.tsx` | 组管理页身份目录状态 |
| `web/src/components/IdentityCandidates.tsx` / `LocalIdentityCandidates.tsx` / `IdentityParts.tsx` / `identityText.ts` | 候选展示与身份文案组件 |
| `deploy/pi-query/group-views.sql` | 身份图只读组视图手工版 |
