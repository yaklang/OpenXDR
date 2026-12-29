# 认证、RBAC、审计与平台自保

OpenXDR 服务端的平台安全层：浏览器会话认证与 CSRF 防护、路径级 RBAC 与组角色、操作审计与防篡改哈希链、平台自身监控（selfwatch）、夜间维护（maintenance）、客户端地址还原（realip）、时钟偏斜容差（clockskew）、凭据脱敏（redact）、主密钥与加密落库，以及对外部情报/漏洞服务的查询边界。入口集中在 `server/internal/auth`、`server/internal/audit`、`server/internal/auditchain`、`server/internal/selfwatch`、`server/internal/maintenance`、`server/internal/realip`、`server/internal/clockskew`、`server/internal/redact`、`server/internal/hostimport`，并在 `server/main.go` 装配。响应处置的闸门（`RESPONSE_ENABLED`、指令签名、隔离放行清单、熔断）详见 [自主响应与响应处置](../05-response/autonomous-response.md)。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[REST API 参考](api.md)、[外部系统集成](integrations.md)、[队列、集群与可观测性](cluster.md)、[命令执行闸门与审批](../04-ai/command-gate.md)、[主机在线接入与 SSH 纳管](../02-collection/enrollment.md)、[资产图谱与攻击面](../06-assets/asset-map.md)、[软件漏洞](../06-assets/vulns.md)、[检测与降噪主链路](../03-detection/pipeline.md)、[部署与使用手册](../deployment.md)。

## 1. 总览与分层

请求从外到内的安全栈（`server/main.go:461-468`）：

```
TCP :8080 (HTTP_ADDR)
  └─ realip.Middleware(TRUSTED_PROXIES)      # 还原真实客户端地址（server/internal/realip）
      └─ publicMux                            # 免登录端点：/api/integration/v1/、/metrics、/api/enroll/、/healthz、/readyz 等（server/main.go:1594-1650）
          └─ auth.Middleware                   # 登录/登出/me、会话校验、minRole、审计 actor（server/internal/auth/auth.go:181-205）
              └─ protectOrigin                 # 跨源写请求拦截（server/internal/auth/csrf.go:14-29）
                  └─ 业务路由（server/internal/api/*）
```

- **认证**：cookie 会话（不透明 token，库中存 SHA-256），登录限速，CSRF 由标准库 `http.CrossOriginProtection` 把关。
- **授权**：三档全局角色 `viewer` < `analyst` < `admin`，`minRole(method, path)` 路径表决定最低门槛；组级权限由 `auth.GroupRole` 与各 handler 按组校验，API 作用域由 `api/scope.go` 收窄。
- **审计**：所有关键人手与系统动作写 `audit_logs`；普通写入失败不阻断业务（`audit.Log`），事务内写入失败回滚（`audit.Checked`）。
- **防篡改**：`auditchain` 单活任务按 `(ts, id)` 顺序编号并写 HMAC 链；断链出合成告警 `xdr:audit-tamper`（severity 5）。
- **平台自保**：`selfwatch` 盯 Patroni 动态配置与平台节点 agent 掉线；`maintenance` 按窗口逐台装安全更新与重启；`containment` 把平台节点视为核心资产，限制隔离与封锁。
- **密钥与边界**：`HOST_CREDENTIAL_KEY` 主密钥（AES-256-GCM + HKDF 派生子密钥）加密控制台密钥、自定义请求头值与主机凭据；外部查询（微步、VirusTotal、情报订阅、OSV）有白名单/限流/开关，离线 IP 库不外发地址。

## 2. 认证（server/internal/auth）

### 2.1 会话与登录

| 项目 | 实现 | 源码 |
|---|---|---|
| Cookie 名 | `openxdr_session` | `server/internal/auth/auth.go:32` |
| 会话 TTL | 7 天（`sessionTTL = 7 * 24h`），Cookie `MaxAge` 同步 | `server/internal/auth/auth.go:33`、:300 |
| Cookie 属性 | `Path=/`、`HttpOnly`、`SameSite=Lax`；直连 TLS 或 `X-Forwarded-Proto: https` 时加 `Secure` | `server/internal/auth/auth.go:296-301`、:323-329 |
| token | `rand.Text()` 随机不透明串；库中只存 SHA-256（`token_hash` 唯一） | `server/internal/auth/auth.go:281-283`；`server/ent/schema/session.go:22` |
| 校验 | 读 cookie → SHA-256 → 查 `sessions.token_hash` → 检查 `expires_at` → 取用户 | `server/internal/auth/auth.go:213-230` |
| 吊销 | 登出删 `sessions` 行；改密事务内删该用户全部会话；删用户连带删会话与组成员 | `server/internal/auth/auth.go:306-325`、`server/internal/api/users.go:118`、:176 |
| 登录体限制 | 整个请求体 ≤ 4 KiB（`maxLoginBody`），超限 413 | `server/internal/auth/auth.go:35`、:233-243 |
| 登录 | `POST /api/login`，JSON `{username, password}`，成功返回 `{username, role}` | `server/internal/auth/auth.go:232-304` |
| 登出 | `POST /api/logout`，删行并清 cookie，返回 204 | `server/internal/auth/auth.go:306-325` |
| 当前用户 | `GET /api/me` → `{username, role}` | `server/internal/auth/auth.go:198-200` |
| 密码哈希 | bcrypt（`bcrypt.DefaultCost`）；用户不存在时用固定 `dummyHash` 陪跑，避免时序泄露 | `server/internal/auth/auth.go:37`、:268-274 |

**签发与会话竞态**：`issueSession` 在事务内对用户行 `FOR UPDATE`（`server/internal/auth/session.go:18-43`），复核密码哈希未变（改密即视为凭证变化、按登录失败处理，`errCredentialsChanged`），清理该用户已过期会话后再插入新会话。bcrypt 在事务外执行，避免慢哈希长时间持锁；改密事务在更新用户行后删会话，与登录签发互斥（`server/internal/api/users.go:165-180`）。

**初始 admin**：`auth.Bootstrap` 在 `cluster.WithLock("bootstrap")` 下单活执行（`server/main.go:269`）：用户表为空时创建 `admin`，密码取 `ADMIN_PASSWORD`；未配置则 `rand.Text()` 生成并在日志打印一次（`server/internal/auth/auth.go:159-184`）。不设默认口令。

### 2.2 登录限速（server/internal/auth/throttle.go）

按来源 IP 的内存指数退避（重启清零；状态在单节点内存，不跨节点共享）：

| 常量 | 值 | 含义 |
|---|---|---|
| `throttleAfter` | 5 | 前 5 次失败免费，之后退避 |
| `throttleBase` | 30s | 退避基数 |
| `throttleMaxShift` | 7 | 退避封顶 `30s << 7` ≈ 64 分钟 |
| `throttleMaxKeys` | 10000 | map 兜底上限，超限先清理已过期且无进行中尝试的条目 |

- `Begin` 在锁内原子检查并占位（`inflight`），退避期内或「已失败 + 进行中 ≥ 5」时拒绝，返回 429 并记 `login_throttled`（`server/internal/auth/throttle.go:46-55`、`server/internal/auth/auth.go:256-260`）。退避期过后同时只放一个尝试。
- `Fail` 记失败并释放占位；`count ≥ 5` 时 `shift = min(count-5, 7)`，`until = now + 30s << shift`（`server/internal/auth/throttle.go:74-86`）。
- `Clear` 登录成功即清零；`Release` 用于密码已校验但服务端出错提前返回的路径，避免 `inflight` 泄漏（`server/internal/auth/throttle.go:58-71`、:89-93、`server/internal/auth/auth.go:261-266`、:288-289）。
- 限速键是 `clientIP(r)`，即 `r.RemoteAddr` 的主机部分；经反代时由 `realip` 中间件先还原为真实客户端地址（`server/internal/auth/throttle.go:117-122`）。

### 2.3 CSRF / 跨源防护（server/internal/auth/csrf.go）

`protectOrigin` 包住整个 `auth.Middleware` mux（含登录/登出，`server/internal/auth/auth.go:210`），用标准库 `http.NewCrossOriginProtection`（`server/internal/auth/csrf.go:14-29`）：

- 有 `Sec-Fetch-Site` 按它判定；没有则比较 `Origin` 与 `Host` 的主机部分；两个头都没有的非浏览器客户端照常走认证。
- 可信来源来自 `TRUSTED_ORIGINS`（逗号分隔）与 `ENROLL_PUBLIC_URL`，逐个 `AddTrustedOrigin`，非法值仅告警忽略（`server/internal/auth/csrf.go:16-24`）。
- 被拒返回 `403 请求来源不受信任`（`server/internal/auth/csrf.go:25-27`）。

## 3. RBAC 与用户/组管理

### 3.1 全局角色与 minRole

`roleRank` 为 `viewer:1`、`analyst:2`、`admin:3`（数值只用于比较，`server/internal/auth/auth.go:41`）；`Allowed(role, min)` 要求 `role` 非空且等级达标，空角色（非成员）什么都过不了（`server/internal/auth/auth.go:128`）。`minRole(method, path)` 按代码顺序先命中先返回（`server/internal/auth/auth.go:47-125`）：

| 条件 | 最低角色 | 说明 |
|---|---|---|
| `POST /api/assets/export` | viewer | 导出只读 |
| 前缀 `/api/system-integrations`、`/api/users`、`/api/audit`、`/api/settings` | admin | 含审计链、集成、用户与设置 |
| 前缀 `/api/setup` 且非 GET | admin | 同意协议/结束引导；GET 对登录用户开放 |
| 前缀 `/api/custom-rules` 且非 GET；`PUT /api/rules/{id}/enabled` | admin | 影响全局检测 |
| `PUT /api/containments/config`；非 GET `/api/deception/config` | admin | 全局自主响应 / 诱饵开关 |
| `POST /api/intel/threatbook/lookup` | analyst | 微步查询允许分析员发起 |
| `POST /api/intel/vt/lookup` | analyst | VirusTotal 文件报告查询允许分析员发起（`server/internal/auth/auth.go:74`） |
| 前缀 `/api/av/rules` 且非 GET | admin | AV 规则写删只有 admin（`server/internal/auth/auth.go:77`） |
| `/api/intel` 及 `/api/intel/` 前缀非 GET | admin | 全局情报与订阅写删 |
| `/api/tasks/` 含 `/groups/` 且 PUT | viewer | 组开关由 handler 按组校验 |
| 前缀 `/api/tasks` 非 GET；前缀 `/api/groups` 非 GET | admin | 预设任务与组管理 |
| `/api/agent-sessions`、`/api/command-policies`、`/api/approvals`、`/api/enroll-tokens`、`/api/host-import/` | viewer | 组级写权限由 handler 检查，避免被全局角色提前截断 |
| `POST /api/copilot/reset`、`POST /api/incidents/*/fork-copilot`、`PUT /api/ai/policies/group:*` | viewer | handler 按目标组校验 analyst / admin |
| `/api/ai/policies`、`/api/ai/skills` 非 GET | admin | 全局 L1' 策略与 L2/L3 Skill |
| `/api/findings/*/decision`、`POST /api/agent-reports/read` 或 `*/read` | viewer | handler 按组校验 |
| `POST /api/containments/*/approve` 或 `/decline`、`POST /api/ssh-keys/*/propose-removal`、`/api/contacts` 非 GET | viewer | handler 按资产/目标组校验 |
| `PUT /api/assets/*/metadata`；`POST /api/assets/*/{uninstall,retire,restore,park,unpark}` | viewer | handler 按资产归组校验 |
| 其他 GET | viewer | |
| 其他（默认） | analyst | 例如抑制写、指令下发 |

中间件比较 `roleRank[u.Role] < roleRank[minRole(...)]`，不足返回 `403 当前角色无此权限`；通过后把用户放进上下文（`auth.WithUser`）并把用户名放进审计 actor（`audit.WithActor`）（`server/internal/auth/auth.go:202-208`）。

### 3.2 组角色与作用域

- `auth.GroupRole(ctx, db, u, groupID)`：全局 `admin` 天然是任意组的 `admin`；其他用户查 `group_members`（`group_id, user_id` 唯一索引）返回组内角色，非成员返回空（`server/internal/auth/auth.go:131-142`；`server/ent/schema/group.go:27-46`）。
- 组内角色与全局角色同一套取值 `admin / analyst / viewer`（`server/ent/schema/group.go:37-38`）；组成员增改由 `PUT /api/groups/{id}/members/{userId}` 写入，删成员走 `DELETE`（`server/internal/api/groups.go:262-315`）。成员名单仅组 admin 可读（`server/internal/api/groups.go:233-259`）。
- handler 层以 `auth.Allowed(GroupRole(...), "admin")` 或 `requireGroup` 做组级门槛，再用 `scopeOf` 把列表/详情收窄到用户在组内达到 `min` 角色的那些组；越界读按 404 隐藏存在性、写按 403 拒绝（详见 [REST API 参考](api.md) 与 `server/internal/api/scope.go`）。
- 组还保存 `query_password`（组查询身份密码，`internal/queryrole` 自动开通，服务端使用，不经接口返回，`server/ent/schema/group.go:22-23`）。

### 3.3 用户管理 API（server/internal/api/users.go）

`/api/users` 与 `/api/audit` 已被 `minRole` 拦成 admin 专属（`server/internal/api/users.go:30`）。

| 端点 | 行为 | 源码 |
|---|---|---|
| `GET /api/users` | 按用户名排序列出 `{id, createdAt, username, role}` | `server/internal/api/users.go:33-44` |
| `POST /api/users` | 校验用户名必填、密码 ≥ 8 位、角色合法；`system`/`reviewer` 保留给平台身份（`commandgate.SystemActor` / `ReviewerActor`）；bcrypt 哈希；重名 409；审计 `user_created` | `server/internal/api/users.go:46-80` |
| `DELETE /api/users/{id}` | 禁止删自己；行锁查用户；仍负责启用中的系统集成时 409；同事务删会话、组成员、用户并 `audit.Checked("user_deleted")`，审计失败整体回滚 | `server/internal/api/users.go:82-139` |
| `POST /api/users/{id}/password` | 新密码 ≥ 8 位；事务内更新哈希、删该用户全部会话、`audit.Checked("user_password_reset")` 一并提交 | `server/internal/api/users.go:141-189` |

注意：没有「自助改密」端点（用户改密由 admin 重置）；登录页上的改密若存在需以 API 为准。

## 4. 操作审计（server/internal/audit）

### 4.1 表与写入语义

`audit_logs` 只增不改（封存时补 `seq` / `seal` 两列除外），不设自动清理（`server/ent/schema/auditlog.go:12-13`）：

| 字段 | 类型 | 说明 |
|---|---|---|
| `id` | UUID v7 | 主键（`server/ent/schema/auditlog.go:20`） |
| `ts` | time | 写入时间，默认 `time.Now`（`:21`） |
| `username` | string | 操作者；未认证内部调用记 `api`，系统任务记 `system`（`server/internal/audit/audit.go:22-27`、:35-37） |
| `action` | string | 动作标识（见 4.2） |
| `target` | string 可空 | 对象 id/名字，空串不落列（`:25`、`:48-54`） |
| `detail` | string 可空 | 细节，空串不落列 |
| `remote_addr` | string | 来源地址（经 realip 还原） |
| `seq` | int64 可空唯一 | 审计链编号，封存时写入（`server/ent/schema/auditlog.go:30`、:38） |
| `seal` | string 可空 | 链式 HMAC，封存时写入（`:31`） |

索引：`ts`、`seq`（唯一）（`server/ent/schema/auditlog.go:35-39`）。

三种写入函数（`server/internal/audit/audit.go`）：

- `audit.Log(ctx, db, r, action, target, detail)`：普通请求审计；写失败只 `slog.Error("审计写入失败")`，不阻断业务（`:30-43`）。审计是留痕，不是闸门。
- `audit.System(ctx, db, action, target, detail)`：系统自动动作，`username=system`、`remote_addr=server`（`:35-37`）。
- `audit.Checked(ctx, tx.AuditLog.Create(), username, remote, action, target, detail)`：事务内或需感知失败的写入，返回错误让调用方回滚，避免「操作落库而审计丢失」（`:47-56`）。用户删除/改密、资产导出、集成保存、组/规则/总控变更等多处采用。

`audit.RemoteAddr(r)` 取 `r.RemoteAddr` 主机部分（realip 已还原），与事务内自写审计共用（`:59-64`）。少量路径直接写 SQL `INSERT INTO audit_logs`（飞书审批、身份合并、响应核验、`identity_merge` 等，如 `server/internal/api/identity_merge.go:65`、`server/internal/response/verification.go:251`），字段语义相同，`seq/seal` 留空由封存任务补。

### 4.2 动作清单（按域）

从代码 `audit.Log/Checked/System` 与直接 SQL 汇总（`server/internal` 非测试代码），共约 150 个 action：

- **认证**：`login`、`login_failed`、`login_throttled`、`logout`（`server/internal/auth/auth.go:257`、:271、:281、:296、:306）。
- **用户/组/初始化**：`user_created`、`user_deleted`、`user_password_reset`、`group_created`、`group_deleted`、`group_member_set`、`group_member_removed`、`agreement_accepted`、`onboarding_finished`。
- **响应/处置**：`containment`、`containment_proposed`、`containment_held`、`containment_lifted`、`containment_expired`、`containment_extended`、`containment_failed`、`containment_block_requested`、`containment_config_updated`、`command_issued`、`command_verification_recorded`、`approval_proposed`、`approval_decided`、`approval_ai_reviewed`、`approval_auto`、`command_policy_created`、`command_policy_deleted`。
- **检测/情报**：`suppression_created`、`suppression_deleted`、`suppression_proposed`、`suppression_ai_reviewed`、`rule_toggled`、`custom_rule_created/updated/deleted/imported/batch`、`av_rule_created/updated/deleted`（`server/internal/api/avrules.go:114`、:178、:207）、`intel_created/deleted/imported`、`intel_allow_created/deleted`、`intel_feed_custom_created/deleted`、`intel_feeds`、`intel_feeds_synced`、`intel_feeds_updated`、`intel_source_deleted`、`intel.threatbook.lookup`、`intel.threatbook.lookup_failed`、`intel.vt_file.lookup`、`intel.vt_file.lookup_failed`（`server/internal/api/vtlookup.go:59`、:53）、`intel_confirmed`、`intel_confirmation_revoked`（系统动作，`server/internal/intel/confirm.go:148`、:217；幂等重跑不重复记 `intel_confirmed`）、`trusted_source_created/revoked/enabled/deleted/auto_created/auto_revoked`。
- **事件/结案/复核**：`incident_status`、`incident_proposal_dismissed`、`incident.verdict_followup`、`incident_closure_ai_reviewed`、`incident_closure_handoff`、`incident_contained_reopened`、`finding_status`、`finding_ai_review`、`finding_execution_decided`、`finding_execution_revoked`、`finding_risk_escalated/recovered`、`finding_dependency_removed`、`finding_work_woken/orphan_recovered`、`decoy_*`、`deception_*`。
- **资产/身份/漏洞/变更**：`asset_grouped/ungrouped`、`asset_metadata_updated`、`asset_profile_updated`、`asset_response_tier`、`asset_retired`、`asset_service_noted`、`asset_zone_assigned`、`assets_exported`、`zone_created/updated/deleted`、`host_enrollment_started/installed/unconfirmed`、`host_credential_deleted`、`hosts_imported`、`fact_created/updated/retired/renewed`、`intent_registered/ended`、`standing_rule_*`、`question_*`、`memory_create/update/delete`、`change_source_saved/deleted/synced`、`ssh_keys` 相关（`fact_created`、`asset_service_noted`）、`enroll_token_created/revoked`、`task_updated`、`task_group_updated`、`task_run_requested`。
- **系统/集成**：`notify_settings_updated`、`runparam_updated`（运行参数，记「旧值 → 新值」）、`ai_settings_updated`、`ai.policy.update`、`ai.skill.create/update/delete/reset`、`integration_saved`、`executor_saved`、`executor_deleted`、`integration_token_created/revoked`、`integration_outbound_allow`、`integration_delivery_retired`、`integration_incident_resolved`、`external_ticket_saved`、`maintenance_done`、`maintenance_halted`、`maintenance_switchover`、`repair_action_*`、`repair_policy_update`、`controller_answered`、`decoy_install_started`、`decoy_observation_review_requested`。

（清单由 `rg` 汇总，逐项以源码为准；新增动作须同步本节。）

### 4.3 审计查询 API

| 端点 | 角色 | 行为 | 源码 |
|---|---|---|---|
| `GET /api/audit` | admin（`/api/audit` 前缀） | 按 `ts` 倒序最多 500 条（`maxAuditRows`）；`q` 关键词在库里对 `username/action/target/detail` 不区分大小写子串匹配；恰好 500 条时响应头 `X-Truncated: 1`；返回 `{id, ts, username, action, target, detail, remoteAddr}` | `server/internal/api/users.go:191-228` |
| `GET /api/audit/chain` | admin（handler 再次校验 `u.Role == "admin"`） | 手动完整校验审计链：`enabled=false`（未配签名私钥）或 `{enabled:true, sealedSeq, unsealed, ok, brokenAt, reason}` | `server/internal/api/auditchain.go:12-37` |

## 5. 审计链防篡改（server/internal/auditchain）

### 5.1 设计

只拿到数据库的人不该能悄悄抹掉审计（`server/internal/auditchain/auditchain.go:1-11`）：

- **封存**：单活任务把 `seq IS NULL` 的审计按 `(ts, id)` 顺序取最多 500 条（`batch`），逐个编号 `seq` 并计算 `seal = HMAC-SHA256(链密钥, 前一条 seal ‖ 本条 seq ‖ id ‖ ts ‖ username ‖ action ‖ target ‖ detail ‖ remote_addr)`，字段以 `\0` 分隔（`server/internal/auditchain/auditchain.go:33`、:103-128、:156-164）。第 1 条的 `prev` 为空串。
- **链密钥**：由指令签名私钥派生：`sha256("openxdr-audit-chain-v1\x00" ‖ signer.Seed())`（`server/internal/auditchain/auditchain.go:39-42`）。密钥不在库里；各 HA 节点同一把签名私钥派生同一把链密钥。未配置 `COMMAND_SIGNING_KEY_FILE` 时审计链不启用（`server/main.go:973-977`）。
- **校验**：`Verify` 按 `seq` 升序走一遍已封存记录：编号必须从 1 起连续（缺失报「编号 X 到 Y 之间的记录不见了」），每条 seal 重新计算比对；返回第一处断开编号与原因，完好返回 0（`server/internal/auditchain/auditchain.go:168-203`）。第 1 条就不匹配时再看第 2 条是否沿用库里第 1 条 seal 仍不匹配，用于识别「换了签名私钥而非单条篡改」，提示恢复原私钥或重置封存列（:187-196）。
- **删除尾部**：最新编号经 Prometheus 指标 `openxdr_audit_sealed_seq`（`auditchain.SealedSeq`，查询失败返回 -1）暴露，可存到集群外监控，编号倒退即知尾部被删（`server/main.go:980-987`、`server/internal/auditchain/auditchain.go:225-231`）。
- **异步代价**：写入路径不改，刚写入未封存的几秒内被改动不会被发现（`server/internal/auditchain/auditchain.go:9-10`）。

### 5.2 调度、单活与告警

- `Sealer.Run` 启动即跑一轮，此后按 `Interval`（`main.go` 设 5s）循环（`server/main.go:979`、`server/internal/auditchain/auditchain.go:53-66`）。
- `Tick` 每轮先 `Seal`；距上次校验 ≥ `verifyEvery`（10 分钟）则全量 `Verify`，断链时调用 `alarm`（`server/internal/auditchain/auditchain.go:36`、:69-82）。
- `Seal` 在事务里取 `pg_advisory_xact_lock(hashtextextended('openxdr-audit-chain',0))`，单活切换空档两个节点也不会编出两条同号链（`:85-93`）；取 `ORDER BY seq DESC LIMIT 1` 的 `seq, seal` 作为链尾（`:99`）。
- **告警**：合成告警 `rule_id = xdr:audit-tamper`、`severity = 5`，同一处断链（同 detail）24 小时内只报一次；能按主机名匹配到资产则挂资产，否则不挂（`server/internal/auditchain/auditchain.go:206-222`；规则常量 `server/internal/sigma/engine.go:773`，标题「审计记录被改或被删」`:779`）。告警进入现有去重、关联、研判与通知通路。
- **绕过封存的修复**：若存在 `seq` 非空但 `seal` 为空（绕过封存直接写库或手工修列），下一条接不上会让封存永远卡住。`requeueUnsealed` 在每轮开头先告警（含条数、最小编号、首条 id），再清掉这些行的 `seq` 按未封存重新排队，内容不动；告警在提交前发出，告警失败整轮回滚、下一轮重来（`server/internal/auditchain/auditchain.go:132-146`）。

## 6. 平台自保

### 6.1 selfwatch：平台节点与 Patroni 动态配置（server/internal/selfwatch）

平台节点被拿下等于整张地图失守，按最高等级资产对待（`server/internal/selfwatch/selfwatch.go:1-8`）。单活任务 `selfwatch`，`Interval` 1 分钟（`server/main.go:249-251`）。

| 检查 | 判定 | 告警 | 源码 |
|---|---|---|---|
| Patroni 动态配置（DCS）变化 | 配置 `SELFWATCH_PATRONI_URL`（HA 编排默认 `http://127.0.0.1:8008/config`，只读免口令）时每轮 GET 并与 `settings` 表 `selfwatch.patroni_config` 基线比对；首次只记基线；JSON 规范化（键排序）后按点分路径 diff | 变化项含危险项 → severity 5，否则 3；`rule_id = xdr:control-plane-change`；更新基线 | `server/internal/selfwatch/selfwatch.go:35`、:71-140；`server/main.go:250` |
| 核心节点 agent 停止上报 | `assets.last_seen < now - silentAfter`（5 分钟）、有 `agent_id`、未退役/未停机保留，且 `containment.RunsServer(a)` 为真；同一资产 1 小时内只报一次 | `rule_id = xdr:core-agent-silent`，severity 4，挂资产 | `server/internal/selfwatch/selfwatch.go:38`、:153-181；规则常量 `server/internal/sigma/engine.go:766` |

- 危险配置项判定：路径含 `postgresql.pg_hba`、`postgresql.pg_ident`、`_command`、`preload_libraries`、`postgresql.parameters.ssl`、`password_encryption`、`listen_addresses`（`server/internal/selfwatch/selfwatch.go:143-150`）。这些项能开门、在服务端执行命令、加载库或关加密。
- 基线读写持 `settings` 行锁（`FOR UPDATE`）后再读 Patroni，避免较早响应覆盖新基线；基线不存在时写入，并发插入约束冲突且已存在则视为完成（`server/internal/selfwatch/selfwatch.go:81-108`）。
- Patroni 拉取超时 5s、响应 ≤ 1 MiB、非 JSON 报错（`:199-223`）；拉取失败只告警日志，不影响 `silentCores`（`:71-78`）。
- 平台节点识别 `containment.RunsServer`：监听进程为 `openxdr-server`，或容器名 `openxdr-server` / `openxdr-server-*`（桥接网络 compose 宿主机只见 docker-proxy）（`server/internal/containment/tier.go:62-94`）。与自主响应核心等级同一口径。
- **脱敏证据**：告警 detail 附 `configEvidence` JSON（`version:1`、`source: platform_selfwatch`、`observed_at`、`actor: unknown`、前后整体 SHA-256、最多 16 条变化 `maxEvidenceChanges`，超出计 `dropped_changes` 且优先保留危险项）；`safePath` 只保留白名单键名，未知键记 `redacted-path:<sha256>`；值只给类型/长度/SHA-256，仅 `ttl/loop_wait/retry_timeout`（0–86400）与 `ssl`（bool 或 on/off）保留原值；`pg_hba` 行解析为 `{type,address,method}` 摘要（最多 8 条，其余 `omitted_hba`，统计 trust/world/unparsed 规则数）；未知字段即使数字也可能是指凭据，一律脱敏（`server/internal/selfwatch/evidence.go:14-252`）。原文不进入告警。

### 6.2 maintenance：夜间维护（server/internal/maintenance）

配置 `MAINTENANCE_WINDOW`（如 `02:00-05:00`）且 `RESPONSE_ENABLED=true` 才启用（否则告警不启动）；`MAINTENANCE_TZ` 默认 `Asia/Shanghai`，`MAINTENANCE_EXCLUDE` 逗号分隔排除主机（如 PVE 宿主机）；窗口格式或时区无效直接退出启动（`server/main.go:1233-1270`）。单活任务 `maintenance`，每分钟 `Tick`（`server/internal/maintenance/maintenance.go:180-203`）。

- **流程**：一次只动一台；普通 Linux 资产按主机名依次，全部完成后再轮平台节点（一晚最多一台，且另一台平台节点必须在线，否则今晚不动平台节点）；每台两次维护至少间隔 `minInterval = 20h`；窗口剩余 < `minRemaining = 20min` 不开新主机（`server/internal/maintenance/maintenance.go:59-69`、:231-266）。
- **封闭命令**：只下发本文件写死的三条脚本——`upgradeScript`（unattended-upgrade、报 `BOOT_ID`/`REBOOT_REQUIRED`/`CONTAINERS`、记录 `/var/lib/openxdr/maintenance-running`）、`rebootCommand`（`systemd-run --on-active=20 ... systemctl reboot`）、`bootIDCommand`（报启动 ID，按重启前名单拉起未运行的容器，报 `STARTED`/`CONTAINERS`）（`server/internal/maintenance/maintenance.go:32-57`）。没有外部输入，等同封闭模板，故直接走 `Hub.IssueExec` 签名下发，不经命令闸门 AI 审计（:9-10、:427-434）。
- **重启确认**：重启后最长等 `rebootDeadline = 15min`；agent 在线（`last_seen > at+20s`）、`BOOT_ID` 变化、且重启前运行的容器都回来才算完成；超时或容器缺失当晚 `halt` 并通知（`server/internal/maintenance/maintenance.go:64`、:330-366、:407-420）。在线判定为 `last_seen` 3 分钟内且无 `silent_since`（:68、:239）。
- **平台节点交接主库**：配置 `PATRONI_RESTAPI_PASSWORD` 才启用（`MAINTENANCE_PATRONI_USER` 默认 `patroni-admin`，端口 8008）；否则告警「重启平台节点前不会交出数据库主节点」（`server/main.go:1242-1246`）。需重启时先 `handoff`：查本机 Patroni `/patroni` 角色，主节点则找另一台 `RunsServer` 且非主、`/replica` 返回 200 的节点，POST `/switchover`（BasicAuth，显式禁用环境代理防止内网凭据经 `HTTP_PROXY` 外泄，禁止重定向），只有明确拒绝才算失败，超时按成员角色复查，最多等 `switchoverWait = 3min`；切换成功后写审计 `maintenance_switchover`，再等 agent 重连（`reconnectWait = 3min`）才落状态并下发重启（`server/internal/maintenance/patroni.go:18-177`、`server/internal/maintenance/maintenance.go:285-305`、:311-327）。
- **状态与防覆盖**：`settings` 表 `maintenance.state` 保存 `{night, halted, core_done, current, done, rev}`；每次写 `rev+1` 且 SQL `WHERE rev = 旧值`，拿着过时状态的执行者写不进去（`errStale`），单活切换或主库切换期间不会互相覆盖（`server/internal/maintenance/maintenance.go:134-158`、:508-530）。
- **审计与通知**：`maintenance_done`、`maintenance_halted`、`maintenance_switchover` 用 `audit.System` 落库；停手时发通知（`server/internal/maintenance/maintenance.go:394-424`）。任务日历通过 `api.Maintenance` 把维护窗口画成底色（`server/internal/api/taskcalendar.go:21-22`、:120-123）。

### 6.3 自主响应的保护目标（摘要）

详见 [自主响应与响应处置](../05-response/autonomous-response.md)。平台自保相关要点：

- **核心资产**：`RunsServer(a)` 一律核心，优先级最高，压过人工指定、区域与 AI 定级（`server/internal/containment/tier.go:25-35`）；监听清单来自 agent，失陷主机可自报核心，但核心只让自己免于隔离，受害方照样封锁它（:26）。
- **核心限制**：核心资产不自动隔离主机/容器/文件、不自动锁定账号、不自动结束进程（只告警或只封锁来源），平台节点互封会切断控制面故跳过（`server/internal/containment/signals.go:153`、:203、:264、:405、:433；`server/internal/containment/verdict.go:233-247`）。SSO 账号停用在 Authentik 上，与能否登主机无关，核心资产照样处置（`server/internal/containment/signals.go:202`）。
- **隔离自保**：`ISOLATION_ALLOW`（隔离时放行地址）未配置时不做主机隔离并告警；同时用于挡住封锁 server 自己（`server/main.go:1692-1708`、`server/internal/containment/containment.go:53`、`server/internal/response/target.go:142-153`）。
- **熔断**：`CONTAINMENT_MAX_PER_HOUR`（默认 10）一小时内自动处置上限；一个组同时隔离主机数上限为纳管数的 20%（至少 1 台，`groupIsolationPercent = 20`）；计数在进程锁 + 数据库咨询锁内完成（`server/main.go:1032`、`server/internal/containment/containment.go:93-102`、:101-102、:869-897）。全局默认：`CONTAINMENT_TTL_HOURS=24`、`CONTAINMENT_ENABLED`/`CONTAINMENT_SCOPE` 环境变量锁定值、`AUTO_RESPONSE_ENABLED` 非 `false` 才自动（`server/main.go:1003-1054`）。

## 7. 地址还原、时钟偏斜与凭据脱敏

### 7.1 realip（server/internal/realip）

登录退避与审计都按 `RemoteAddr` 记来源；经反代不还原的话所有人都是代理地址（`server/internal/realip/realip.go:1-6`）。

- `TRUSTED_PROXIES` 逗号分隔 CIDR 或单个 IP；`realip.Parse` 对无 `/` 的地址按单主机前缀处理，非法项报错，`main.go` 记录错误并退出启动（`server/internal/realip/realip.go:18-39`、`server/main.go:463-467`）。
- `Middleware` 仅当直连方（`RemoteAddr`）属于可信代理时才采信 `X-Forwarded-For`，并从右往左取第一个不可信地址；任一跳不是合法地址则放弃还原（宁可不还原）；还原后 `RemoteAddr = ip:0`（`server/internal/realip/realip.go:42-74`）。客户端自己塞的值只会出现在左边，伪造不了。
- 未配置可信代理时原样放行，不读该头（`:43-45`）。单机安装编排固定 `TRUSTED_PROXIES=172.31.250.0/24`（`../../deploy/install/docker-compose.yml:73`）；HA 编排示例 `10.0.0.197,10.0.0.198,10.0.0.100`（`../../docker-compose.ha-node.yml:158`）。

### 7.2 clockskew（server/internal/clockskew）

- `clockskew.Max = 5s`：跨节点、端点时钟偏差、PostgreSQL `timestamptz` 微秒取整与 NTP 校时的有界容差（`server/internal/clockskew/clockskew.go:13-24`）。
- 只用于两类比较：「属于本轮/本会话」的下界（如 `command.created_at >= session.created_at - Max`）和「不晚于现在」的上界（如 `completed_at <= now + Max`、检索热表 `until = now + Max`）（`:18-21`）。
- 安全因果门禁（复查后不能再有写操作、批准与执行先后、一次性预留与绑定、同一指令创建与完成先后）不放宽，尽量用同一来源时间严格比较（`:22-23`）。
- `DBNow(ctx, db)` 读 PostgreSQL `clock_timestamp()`（微秒精度、随真实时间推进，不像 `now()` 冻结在事务起点）；`db == nil` 退回 `time.Now().UTC().Truncate(time.Microsecond)`（`:26-48`）。使用方包括 `repairpolicy`、`agentchat/finding_work`、`findingreview`、`closurereview`（如 `server/internal/repairpolicy/policy.go:453`、`server/internal/agentchat/finding_work.go:182`、`server/internal/findingreview/review.go:177`、`server/internal/closurereview/ops.go:407`）。

### 7.3 redact（server/internal/redact）

入库前抹掉事件文本里的凭据，`Mask = "***"`；宁可漏抹也不改坏正常文本，因为检测规则还要在这份文本上求值（`server/internal/redact/redact.go:1-11`）。规则：

| 模式 | 替换 | 源码 |
|---|---|---|
| URL userinfo `scheme://user:password@` | `scheme://user:***@` | `server/internal/redact/redact.go:18` |
| URL userinfo `scheme://token@` | `scheme://***@` | `:19` |
| 平台 token 前缀 `gh[pousr]_`、`github_pat_`、`glpat-`、`xox[abprs]-`（后接 ≥16 字符） | 前缀 + `***` | `:21` |
| AWS Access Key `AKIA` + 16 位 | `AKIA***` | `:22` |
| `sk-` / `sk-ant-`（后接 ≥20 字符） | `sk-` / `sk-ant-` + `***` | `:23` |
| 本平台接入令牌 `oxe_`（后接 ≥24 字符） | `oxe_***` | `:25` |
| 长选项 `--password/--passwd/--token/--secret/--api-key/--access-key` 后值（`=` 或空格，带引号整体） | 选项名 + `***` | `:27` |

`redact.String` 按顺序逐条正则替换（`:31-36`）。接线：gRPC 事件文本清洗 `server/internal/grpcsvc/sanitize.go:18`、syslog 消息内容 `server/internal/syslog/server.go:234`、命令评审证据 `server/internal/commandreview/evidence.go:24`。注意只覆盖格式明确的几类（平台 token、URL userinfo、常见前缀、长选项），散落的口令可能漏抹。

## 8. 凭据与密钥

### 8.1 HOST_CREDENTIAL_KEY 与加密落库（server/internal/hostimport/vault.go）

- `HOST_CREDENTIAL_KEY` 必须是 base64 编码的 32 字节密钥（`decodeKey`），否则 `NewVault` 报错；`main.go` 加载失败记录「凭据加密配置无效」并退出启动（`server/internal/hostimport/vault.go:23-39`、:51-57、`server/main.go:839-851`）。
- 加密为 AES-256-GCM：随机 nonce 前置、`binding` 作为 AAD（把密文绑定到记录 ID/字段名，防止密文搬家），明文用完 `clear` 清零（`server/internal/hostimport/vault.go:59-102`）。`Seal`/`Open` 封装 `hostimport.Secret{password, privateKey, passphrase}` JSON；未配置密钥时 `Seal` 报「未配置 HOST_CREDENTIAL_KEY，不能保存凭据」，`Open` 报「凭据不可解密」（:15-19、:60-61、:92-100）。
- `DeriveKey(key, purpose)` 用 HKDF-SHA256 从同一把主密钥派生 32 字节子密钥，各 HA 节点自然一致，不必另配环境变量（`:41-49`）。当前用途：集成 API 游标签名密钥 `openxdr/integration-cursor/v1`（`server/main.go:1588-1596`）。未配置主密钥时集成 API 返回 503（`server/internal/integration/service.go:192-194`）。
- 落库加密的调用点：控制台 AI/情报密钥与自定义请求头值（`setting:ai:<field>`、`setting:ai:provider:<id>`、`setting:ai:header:<lower-name>`、`setting:ai:provider:<id>:header:<lower-name>`，`server/internal/aiconf/aiconf.go:648-663`、`server/internal/aiconf/providers.go:147`、`server/internal/aiconf/headers.go:137-144`）、主机导入凭据（`server/internal/hostimport/service.go:91`）、集成订阅出站密钥（`integration-subscription:<id>`，`server/internal/api/integrationsubscriptions.go:61`）、变更源只读令牌（`server/internal/changerecords/github.go:96-127`）。未配主密钥时控制台保存密钥或请求头值被拒（`aiconf.ErrNoVault`，`server/internal/aiconf/aiconf.go:490`），出站投递只维护队列与保留期（`server/main.go:1753-1768`）。
- 部署注意：HA 各节点 `HOST_CREDENTIAL_KEY` 必须一致；丢失后已加密数据无法解密；一行安装脚本自动生成（`deploy/install/install.sh:106`）。
- **匿名遥测的同意与脱敏边界**：默认关闭，仅 admin 可改（`/api/settings/telemetry`），可随时「撤销并忘记」；开启后 `installSalt` 由 `HOST_CREDENTIAL_KEY`（AES-256-GCM，AAD 绑定 `setting:telemetry:salt`）加密存 `settings` 表（未配置时 `vaultAvailable=false`，不降级明文）；模型名原样上传；结构化字段 HMAC 假名化、文本经 22 条清洗规则 + 发送前自检（不过检整条丢弃），Webhook/密钥/主机名/IP/路径等明文不传；完整边界与载荷见 [匿名使用遥测](telemetry.md)。

### 8.2 TLS / mTLS（server/internal/grpcsvc/tls.go）

- 三个变量 `TLS_CA_FILE`、`TLS_CERT_FILE`、`TLS_KEY_FILE` 全部为空 → gRPC 明文（仅限本机调试）；部分配置 → 报错 `TLS_CA_FILE / TLS_CERT_FILE / TLS_KEY_FILE 必须同时配置`，不降级；全部配置 → mTLS，`ClientAuth: RequireAndVerifyClientCert`、`MinVersion: TLS 1.3`（`server/internal/grpcsvc/tls.go:13-48`）。
- 证书签发（`cmd/gencerts`、`/api/enroll/`、主机绑定 CN 前缀 `host:`）与安装包发布签名见 [主机在线接入与 SSH 纳管](../02-collection/enrollment.md)。

### 8.3 COMMAND_SIGNING_KEY_FILE 与发布签名

- `commandSigner(enabled)`：`RESPONSE_ENABLED=true` 时必须配置 `COMMAND_SIGNING_KEY_FILE`（`gencerts` 生成的 `command-signing.key`），否则记录错误并退出；未启用响应时配了也加载，让 agent 提前固定公钥；不退回临时密钥（换钥匙等于全网指令失效）（`server/main.go:1770-1787`）。
- 指令签名采用 Ed25519，绑定指令 ID、目标 agent、签发时间与动作参数；审计链密钥也由此私钥派生（`server/internal/response/sign.go:47-66`、`server/internal/auditchain/auditchain.go:39-42`）。详见 [自主响应与响应处置](../05-response/autonomous-response.md)。
- 安装包发布签名：安装包旁的 `<文件名>.sig` 为十六进制 64 字节 Ed25519 签名（`cmd/signrelease` 生成），server 只透传不校验，校验在 agent 侧（`server/internal/enroll/dist.go:137-153`）。详见 [主机在线接入与 SSH 纳管](../02-collection/enrollment.md)。

## 9. 外部查询边界

原则：外部查询默认关闭或按需启用，只发必要数据；结果缓存/限流；供应商标签不直接触发自动处置（`server/internal/threatbook/client.go:1`）。本地情报同样可撤销、有有效期、可加白名单：精确哈希（32/40/64 位十六进制）与 TLSH 模糊哈希（70 位，距离阈值 `FUZZY_MATCH_THRESHOLD` 默认 30）均可写入白名单（`server/internal/intel/store.go:389`）；人工或外部工单按 `closed` 结案与 AI 研判恶意（`INTEL_CONFIRM_AI_ENABLED` 默认关）可把告警事件的顶层 `file` SHA-256 与 TLSH（仅 1001 Create/Update 或 AV 判恶意，排除系统/包管理器路径与共用用户配置）写入 `source=confirmed` IOC（默认 TTL 90 天，`INTEL_CONFIRM_TTL_DAYS`），`false_positive` / `open` / `authorized` 与 AI 判良性撤销，均落审计（`server/internal/intel/confirm.go:230`）；`confirmed` IOC 命中只提出处置，不自动执行（`server/internal/containment/signals.go:246-248`）。

| 外部服务 | 开关 / 密钥 | 发送内容与限制 | 缓存与额度 | 源码 |
|---|---|---|---|---|
| 微步在线 ThreatBook | 控制台「系统设置 → 外部情报查询」保存密钥或 `THREATBOOK_API_KEY`；`POST /api/intel/threatbook/lookup` 需 analyst；未配置返回 503 | 只接受公网 IP（排除私网、回环、链路本地、文档/保留网段）；POST `https://api.threatbook.cn/v3/ip/query`，禁止重定向携带密钥，响应 ≤ 256 KiB | 缓存 24h（`settings` 表 `threatbook:cache:<ip>`，只保留 2 天）；额度跨节点共享（`pg_advisory_lock`），UTC 分钟/日重置，先预留、失败也计费；`THREATBOOK_PER_MINUTE=5`、`THREATBOOK_PER_DAY=100`；额度耗尽 429 + `Retry-After: 60`；缓存/额度记录损坏拒绝查询；查询与失败落审计；不因供应商标签直接新增检测或触发处置 | `server/main.go:365-368`、`server/internal/api/threatbook.go:15-53`、`server/internal/threatbook/client.go:21-107`、`server/internal/threatbook/service.go:28-120` |
| VirusTotal | 控制台保存 `vtKey` 或 `VT_API_KEY`；`VT_ALERT_MIN_ENGINES=3`（0 不转情报） | 后台 `ipinfo` 单活任务把最近一周告警/外联的公网地址发给 `www.virustotal.com/api/v3/ip_addresses/{ip}`（`x-apikey` 头）；只取 as_owner/asn/country/统计/解析域名（≤5 个）；免费额度紧。另 `POST /api/intel/vt/lookup` 由 analyst 按需查文件报告（32/40/64 位哈希，发给 `www.virustotal.com/api/v3/files/{hash}`，禁止重定向、响应 ≤256 KiB、只列 malicious/suspicious 前 10 引擎）；404 视为未收录；结果只作参考，**不自动写 IOC**（控制台「加入 IOC 库」按钮才写，`source=virustotal`，30 天） | 每轮按分钟与天两道限额：`VT_PER_MINUTE=4`、`VT_PER_DAY=500`（文件查询共用同一组参数）；429 本轮停手，key 被拒停 1 小时；IP 结果缓存 `IPINFO_TTL_DAYS=7`；文件查询缓存 48 小时（`settings` 表 `vtfile:cache:<hash>`，保留 2 天）、额度跨节点共享（`vtfile:quota`、advisory lock 只在读/预留/保存时短暂持有），同一哈希按 `openxdr:vtfile-query:<hash>` advisory lock 跨节点串行（覆盖 HTTP 调用），先预留后查询；额度耗尽 429 + `Retry-After: 60`；malicious ≥ 阈值写入 `intels`（source=`virustotal`，severity 4），重查不达标立即失效 | `server/main.go:369-372`、`server/main.go:940-947`、`server/internal/assetmap/ipinfo.go:32-45`、:95-179、:282-345、:383-412、`server/internal/vtlookup/service.go:46`、`server/internal/vtlookup/client.go:73` |
| 反向解析 PTR | `IPINFO_PTR=true`（默认开，控制台可改） | 对公网地址做 DNS PTR，每轮最多 20 个、单个超时 3s；临时失败 30 分钟后重试 | 缓存同 `IPINFO_TTL_DAYS` | `server/main.go:905`、`server/internal/assetmap/ipinfo.go:38-41`、:293-309 |
| 离线 IP 归属库 IPDB | `IPDB_DIR` 目录放 `dbip-asn-lite.mmdb` / `dbip-country-lite.mmdb`（DB-IP Lite，CC BY 4.0）；`cmd/ipdb` 更新校验 | 本地查 ASN/AS 组织/国家，**不向任何外部服务发送地址**；库缺失则不填字段，放入后自动加载；数据当不可信输入，解码失败当没有 | 每轮最多 1000 条写库；库文件替换后下次 `Refresh` 重开，打不开保留旧库 | `server/internal/ipdb/ipdb.go:1-185`、`server/internal/assetmap/ipinfo.go:34-36`、:414-422；`server/main.go:938` |
| 情报订阅 | 内置 Feodo / ET compromised 免密钥默认开启，NetAPI 可选默认关闭；需要密钥的源（如 abuse.ch ThreatFox、URLhaus）由管理员添加自定义订阅，最多 20 个 | 单活任务按周期同步 IOC（IP/域名/哈希/TLSH）；自定义源地址与认证头以 `HOST_CREDENTIAL_KEY` 加密，接口与审计只出现主机名，出站走系统集成放行清单，禁止重定向，错误信息不带地址；单源下载 ≤ 50 MiB、≤ 10 万条；条目有效期取同步周期 8 倍 | 内置源清单与 severity 见源码；`intel_feeds`/`intel_feed_status`/`intel_custom_feeds` 存设置、状态与自定义源 | `server/internal/intel/feeds.go:74-93`、:215-260；`server/internal/intel/feeds_custom.go:80-186`；`server/main.go:577-588` |
| OSV 漏洞库 | `VULN_OSV_URL` 默认 `https://osv-vulnerabilities.storage.googleapis.com`；`VULN_DIR` 非空时只读离线 zip 不联网 | 按资产实际用到的 Debian/Ubuntu 生态下载 `all.zip`，每天同步一次（每小时检查到期；失败 1 小时后重试）；同一生态整批替换，失败保留旧数据；单个条目 ≤ 8 MiB | 状态存 `settings` 表 `vuln_sync` | `server/internal/vuln/sync.go:25-130`、:472-485；`server/main.go:1541-1546` |

## 10. 安全边界清单

- **默认关闭**：通用连接器事件接入（`CONNECTOR_INGEST_ENABLED`，`server/internal/runparam/registry.go:85`）、自主响应（`RESPONSE_ENABLED=true` 才启用，`server/main.go:223`）、自主响应自动执行（`AUTO_RESPONSE_ENABLED=false` 改全部等批准，`server/main.go:1039`）、夜间维护（`MAINTENANCE_WINDOW`）、诱饵（`DECEPTION_ENABLED`，`server/main.go:388`）、NetAPI 情报源（可选源默认关，`server/internal/intel/feeds.go:79-82`）、外部情报查询（密钥未配即禁用）。
- **闸门**：`RESPONSE_ENABLED` + 指令签名 `COMMAND_SIGNING_KEY_FILE` + 隔离放行 `ISOLATION_ALLOW` + 自主响应熔断/组隔离上限 + exec 的组权限/命令名单/审批（AI 审计员或人工）/硬拒绝清单 + 审计落库；详见 [命令执行闸门与审批](../04-ai/command-gate.md) 与 [自主响应与响应处置](../05-response/autonomous-response.md)。
- **外部执行器**：在 WAF 上封锁地址另由 `EXECUTOR_RESPONSE_ENABLED` 控制，默认关；默认由组管理员批准，可按执行器改为由 AI 审计员审批，批准与领取各查一次保护地址，任务签名后由执行器来取，平台不连执行器；`actions:execute` 不能与任何写入 scope 或 `incidents:resolve` 放在同一个集成里。
- **网关封锁点**：AI 可在公网入口主机上封锁来源地址，AI 审批默认关；只认探针确认为入站 TCP 的证据，只对能在本地到期的 agent 下发，保护地址与单独限额见 [自主响应 §4.10](../05-response/autonomous-response.md#410-网关封锁点在公网入口封锁地址)。
- **最小权限**：`/api/users`、`/api/audit`、`/api/settings`、`/api/system-integrations` 仅 admin；全局情报、规则启停、自定义规则、自主响应/诱饵全局开关仅 admin；组级写由 handler 按 `GroupRole` 校验；`scopeOf` 隐藏组外数据。
- **审计落库**：登录/登出/限速、用户与组变更、设置与集成、规则/情报/抑制、总控事实/规矩/提问、响应指令与核验、处置租约、维护、诱饵、维修委托等均写 `audit_logs`；事务内关键操作使用 `audit.Checked` 失败回滚；系统动作 `audit.System`；审计链断链/绕过封存出 `xdr:audit-tamper` 告警。
- **密钥不落明文**：`HOST_CREDENTIAL_KEY` 加密控制台密钥、自定义请求头值、主机凭据、订阅密钥与令牌；bcrypt 密码；会话仅存 SHA-256；审计链密钥由签名私钥派生、不在库里；指令私钥文件不入库；`TRUSTED_PROXIES` 决定是否信任 `X-Forwarded-For`；`TRUSTED_ORIGINS`/`ENROLL_PUBLIC_URL` 决定跨源写放行。
- **失败策略**：TLS 三变量部分配置报错；`TRUSTED_PROXIES` 非法退出启动；`CONTAINMENT_ENABLED/SCOPE`、`DECEPTION_ENABLED`、`MAINTENANCE_WINDOW/TZ` 非法退出启动；`HOST_CREDENTIAL_KEY` 非法退出启动；`RESPONSE_ENABLED=true` 缺签名私钥退出启动；签名私钥加载失败退出启动；审计普通写入失败只记日志，事务内失败回滚；登录限速 map 满时清理过期项。
- **第三方连接器与 AV 扫描集成**：来源、组与信任由 Token 决定，报文改写不了（`server/internal/connector/event.go:32-37`）；Token 只能写自己那一个授权组。AV 结论（`source=av`）的告警同样带 `integration_id` 与 `group_id`（取自集成凭据，`server/internal/ingest/processor.go:502-505`），按第三方证据处理。连接器与 AV 证据可以出告警、进研判，但不触发快路径处置，研判结论只提出、由人批准，也不据此自动结案、重开、推导抑制或扩大取证范围；AV 判恶意的告警只提出 `quarantine_file`（`server/internal/containment/signals.go:65-67`）；关联与研判的名额和第一方分开，见 [自主响应](../05-response/autonomous-response.md) 与 [结案](../03-detection/closure.md)。
- **集群开启连接器接入的顺序**：先把**全部** server 节点升级到支持它的版本，再开 `CONNECTOR_INGEST_ENABLED`，最后启动连接器。旧版本节点不消费连接器的队列通道，消息会留着等新节点处理。回退反过来：停连接器、关开关、等 `openxdr_queue_pending_messages{shard="connector"}` 归零，再装旧版本。

## 11. 已知限制与边界

- 登录限速状态在单节点内存：重启清零、多节点不共享，经反代必须正确配置 `TRUSTED_PROXIES` 否则按代理 IP 限速。
- 审计链异步封存：未封存窗口（约 5 秒级）内的改动无法发现；`xdr:audit-tamper` 与 `xdr:control-plane-change` 是合成告警，无端点原始事件，不能据此认定维护授权；`selfwatch` 的 Patroni 差异是两次轮询之间的快照，不代表精确修改时间与发起人（`server/internal/selfwatch/evidence.go:67`）。
- 审计链依赖 `COMMAND_SIGNING_KEY_FILE` 不变：更换签名私钥会使旧链全量不匹配，需恢复原私钥或重置封存列（`server/internal/auditchain/auditchain.go:195`）。
- `selfwatch` 的 Patroni 接口只读免口令，仅本机可访问；HA 部署需配置 `SELFWATCH_PATRONI_URL`（`../../docker-compose.ha-node.yml:88`）。
- `maintenance` 只处理 Linux 资产（`os = linux`），平台节点每晚最多一台；未配 `PATRONI_RESTAPI_PASSWORD` 时不交主库、直接重启会中断数分钟（`server/main.go:1266`）。
- `redact` 只认格式明确的几类凭据，可能漏抹自定义格式口令；`selfwatch` 告警对未知配置键只保留哈希路径。
- 外部查询：微步只支持公网 IP；VirusTotal 与 OSV 会把公网地址/资产软件生态发到外部，内网部署需确认出口与代理（`NO_PROXY`）；IPDB 为离线库需自行更新。
- `POST /api/users/{id}/password` 为 admin 重置，无自助改密端点；改密后该用户所有会话立即失效。

## 12. 源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/auth/auth.go` | 会话中间件、登录/登出/me、`minRole`、`GroupRole`、`Bootstrap`、限速接线、审计 actor |
| `server/internal/auth/session.go` | 行锁复核密码并签发会话、清理过期会话、改密竞态 |
| `server/internal/auth/throttle.go` | 登录失败指数退避、占位/释放、map 上限与清理 |
| `server/internal/auth/csrf.go` | `protectOrigin` 跨源写请求防护与可信来源 |
| `server/internal/audit/audit.go` | `Log` / `System` / `Checked` 审计写入与 actor/remote 提取 |
| `server/ent/schema/auditlog.go` | `audit_logs` 字段与索引（`seq`/`seal`） |
| `server/ent/schema/user.go`、`session.go`、`group.go` | 用户（bcrypt）、会话（token_hash）、组与组成员（含查询角色密码） |
| `server/internal/api/users.go` | 用户管理、改密/删号吊销会话、`GET /api/audit` 查询 |
| `server/internal/api/setup.go` | 首次安装协议与引导状态（审计 `agreement_accepted`/`onboarding_finished`） |
| `server/internal/api/groups.go` | 组增删、成员角色与资产归组、组 admin 校验 |
| `server/internal/auditchain/auditchain.go` | 审计封存、链密钥派生、全量校验、断链告警、绕过封存修复、`SealedSeq` |
| `server/internal/api/auditchain.go` | `GET /api/audit/chain` 手动核对 |
| `server/internal/selfwatch/selfwatch.go` | Patroni 动态配置比对、平台节点 agent 掉线检测 |
| `server/internal/selfwatch/evidence.go` | 配置差异脱敏证据（白名单路径、HBA 摘要、SHA-256） |
| `server/internal/maintenance/maintenance.go` | 夜间维护窗口、逐台更新/重启、状态机与审计/通知 |
| `server/internal/maintenance/patroni.go` | Patroni 成员发现、健康从库判定、计划内 switchover |
| `server/internal/containment/tier.go` | 处置等级与 `RunsServer` 核心判定 |
| `server/internal/containment/containment.go` | 熔断、组隔离上限、`ISOLATION_ALLOW` 放行与保护地址 |
| `server/internal/realip/realip.go` | `TRUSTED_PROXIES` 解析与 `X-Forwarded-For` 还原 |
| `server/internal/clockskew/clockskew.go` | `Max=5s` 容差与 `DBNow`（`clock_timestamp()`） |
| `server/internal/redact/redact.go` | 入库前凭据脱敏正则集 |
| `server/internal/hostimport/vault.go` | `HOST_CREDENTIAL_KEY` 校验、AES-256-GCM Seal/Open、HKDF `DeriveKey` |
| `server/internal/grpcsvc/tls.go` | gRPC mTLS 三变量校验与 TLS 1.3 配置 |
| `server/internal/response/sign.go` | Ed25519 指令签名加载、公钥、签名信封 |
| `server/internal/enroll/dist.go` | 安装包发布签名读取与 SHA-256 摘要 |
| `server/internal/threatbook/client.go`、`service.go` | 微步公网 IP 校验、查询、缓存、跨节点额度、审计接口 |
| `server/internal/api/threatbook.go` | `POST /api/intel/threatbook/lookup`（analyst、状态码、审计） |
| `server/internal/assetmap/ipinfo.go` | 公网地址补全：离线 IPDB、PTR、VirusTotal 限额与转情报 |
| `server/internal/ipdb/ipdb.go` | 离线 mmdb 归属库加载、刷新、校验（不外发） |
| `server/internal/intel/feeds.go`、`server/internal/intel/feeds_custom.go` | 内置情报源目录、自定义订阅（加密地址与认证头）、限额与同步 |
| `server/internal/vuln/sync.go` | OSV 漏洞库按生态同步（离线目录可选） |
| `server/main.go` | realip/auth/publicMux 装配、auditchain/selfwatch/maintenance 单活、密钥与签名加载、配置校验 |
