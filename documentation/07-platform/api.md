# REST API 参考

OpenXDR 服务端的控制台 REST API 挂在 `:8080`（`HTTP_ADDR`），由 `server/internal/api` 的 81 个非测试源文件、`server/internal/auth`、`server/main.go` 以及少量独立包（`integration`、`feishuapproval`、`repairpolicy`）共同注册。控制台（`web/src/api.ts`）使用 cookie 会话调用 `/api/*`；外部系统使用独立 Bearer 身份的 `/api/integration/v1/*`。本文按功能域列出全部端点、最低角色与关键参数，并给出对接示例；实现细节与设计取舍以源码为准。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[外部系统集成](integrations.md)、[认证、RBAC 与审计](security.md)、[管理控制台](console.md)、[事件模型](../01-overview/events.md)、[检测与降噪主链路](../03-detection/pipeline.md)、[自主响应](../05-response/autonomous-response.md)、[OpenAPI 契约](../openapi/integration-v1.yaml)。

## 1. 总体约定

### 1.1 路由装配与监听

- `server/main.go` 构造 `routes := http.NewServeMux()`（`server/main.go:343`），依次挂载独立包路由、SQL 直查路由、AI 路由、集成管理、总控、欺骗、SSH 密钥等，最后挂 `api.Handler(...)` 兜底（`server/main.go:455`）。
- 外层 `publicMux`（`server/main.go:1582`）先拦截免登录/独立认证端点：`/api/integration/v1/`（`server/main.go:1623`）、`/metrics`、`/api/enroll/`、`/api/decoy-runtime/`、`/api/deception-runtime/`、`/healthz`、`/readyz`，其余交给 `auth.Middleware(client, routes)`（`server/main.go:461`）。
- 外层还有 `realip.Middleware(trustedProxies, mux)` 还原客户端地址（`server/main.go:468`），用于登录限速与审计。
- 方法与路径使用 Go 1.22+ `http.ServeMux` 的 `"METHOD /path/{param}"` 语法；同一路径不同方法可分别注册。未注册的方法在多数前缀 handler 内返回 `405`（如 `server/internal/api/command_verification.go:21`），`ServeMux` 也会对方法不匹配返回 405 并带 `Allow`。
- 控制台路径前缀有两类：`api.Handler` 内部注册的精确路由，以及 `main.go` 以 `/api/xxx` 与 `/api/xxx/` 前缀挂载的独立 handler（custom-rules、containments、system-integrations、ssh-keys、settings/telemetry、facts/intents/standing-rules/questions 等）。

### 1.2 认证：cookie 会话与 CSRF

会话是不透明随机 token，库中只存 SHA-256，删行即吊销（`server/internal/auth/auth.go:2-4`）。

| 项目 | 行为 | 源码 |
|---|---|---|
| Cookie 名 | `openxdr_session` | `server/internal/auth/auth.go` 常量区（`CookieName`） |
| 有效期 | 7 天（`sessionTTL`），`MaxAge` 同步 | `server/internal/auth/auth.go` 常量区 |
| Cookie 属性 | `HttpOnly`、`SameSite=Lax`、`Path=/`；直连 TLS 或 `X-Forwarded-Proto: https` 时加 `Secure` | `server/internal/auth/auth.go:298`、:321 |
| 登录 | `POST /api/login`，JSON `{username, password}`；请求体上限 4 KiB（`maxLoginBody`） | `server/internal/auth/auth.go:232-233`、:35 |
| 登录响应 | `{username, role}`，同时 `Set-Cookie` | `server/internal/auth/auth.go:303` |
| 登出 | `POST /api/logout` 删会话行并清 cookie，返回 204；属性与登录一致 | `server/internal/auth/auth.go:306-325` |
| 当前用户 | `GET /api/me` 返回 `{username, role}` | `server/internal/auth/auth.go:198` |
| 会话校验 | 读 cookie → SHA-256 → 查 `sessions.token_hash` → 检查 `expires_at` → 取用户 | `server/internal/auth/auth.go:213` |
| 未登录 | `401`，纯文本 `未登录` | `server/internal/auth/auth.go:195` |
| 密码校验 | bcrypt；用户不存在也用固定 `dummyHash` 陪跑，避免时序泄露 | `server/internal/auth/auth.go:37`、:268-274 |
| 登录限速 | 同源 IP 内存退避：前 5 次免费，之后每次失败 `30s << min(count-5, 7)`（约 64 分钟封顶），成功清零；map 上限 10000 键 | `server/internal/auth/throttle.go:13-18`、`server/internal/auth/auth.go:256` |
| 审计 | `login`、`login_failed`、`login_throttled`、`logout` 落 `audit_logs` | `server/internal/auth/auth.go:257`、:271、:296、:306 |
| CSRF / 跨源 | `protectOrigin` 包住登录/登出在内的整个 mux：标准库 `http.NewCrossOriginProtection`，有 `Sec-Fetch-Site` 按它判定，否则比较 `Origin` 与 `Host` 主机部分；无这两个头的非浏览器客户端照常认证 | `server/internal/auth/csrf.go:10-28` |
| 可信来源 | 环境变量 `TRUSTED_ORIGINS`（逗号分隔）与 `ENROLL_PUBLIC_URL` 加入可信 origin；跨源写请求被拒返回 `403 请求来源不受信任` | `server/internal/auth/csrf.go:17-27` |

首次启动由 `auth.Bootstrap` 创建 `admin`：密码取 `ADMIN_PASSWORD`，未配置则生成随机密码并在日志打印一次（`server/internal/auth/auth.go:159-184`）。

### 1.3 授权：全局 RBAC 与组角色

全局角色只有三档：`viewer`(1) < `analyst`(2) < `admin`(3)（`server/internal/auth/auth.go:41`）。`minRole(method, path)`（`server/internal/auth/auth.go:47-125`）是一张按路径前缀/方法给出最低角色的表，命中后中间件比较 `roleRank`（`server/internal/auth/auth.go:202`），不足返回 `403 当前角色无此权限`。未命中时：GET → `viewer`，其余 → `analyst`。

**minRole 全表**（按代码顺序，先命中先返回）：

| 条件 | 最低角色 | 说明 |
|---|---|---|
| `POST /api/assets/export` | viewer | 导出只读，作用域在 handler 内 |
| 前缀 `/api/system-integrations`、`/api/users`、`/api/audit`、`/api/settings` | admin | 含设置、集成、用户、审计、审计链、飞书审批设置 |
| 前缀 `/api/setup` 且非 GET | admin | GET 对登录用户开放 |
| 前缀 `/api/custom-rules` 且非 GET | admin | 影响全局检测 |
| 前缀 `/api/rules/` 且 PUT | admin | 规则启停（`PUT /api/rules/{id}/enabled`） |
| `PUT /api/containments/config` | admin | 全局自主响应开关 |
| `PUT /api/deception/config`（非 GET） | admin | 全局诱饵开关 |
| `POST /api/intel/threatbook/lookup` | analyst | 微步查询允许分析师发起 |
| `POST /api/intel/vt/lookup` | analyst | VirusTotal 文件报告查询允许分析师发起（`server/internal/auth/auth.go:74`） |
| 前缀 `/api/av/rules` 且非 GET | admin | AV 规则写删只有 admin（`server/internal/auth/auth.go:77`） |
| 前缀 `/api/intel`（含 `/api/intel/`）且非 GET | admin | 全局情报与订阅写删 |
| `/api/tasks/` 含 `/groups/` 且 PUT | viewer | 组开关由 handler 按组 admin 校验 |
| 前缀 `/api/tasks` 且非 GET | admin | 任务全局启停/周期/立即运行 |
| 前缀 `/api/groups` 且非 GET | admin | 组增删、成员与资产归属 |
| 前缀 `/api/agent-sessions`、`/api/command-policies`、`/api/approvals`、`/api/enroll-tokens`、`/api/host-import/` | viewer | 组级写权限由 handler 检查，避免被全局角色提前截断 |
| `POST /api/copilot/reset` | viewer | handler 按目标组校验 analyst |
| 前缀 `/api/incidents/` 且后缀 `/fork-copilot` 且 POST | viewer | handler 按目标组校验 analyst |
| `PUT /api/ai/policies/group:*` | viewer | handler 按组校验 admin |
| 前缀 `/api/ai/policies` 或 `/api/ai/skills` 且非 GET | admin | 全局 L1' 策略与 L2/L3 Skill |
| 前缀 `/api/findings/` 且后缀 `/decision` | viewer | handler 校验组 admin |
| `POST /api/agent-reports/read` 或 `/api/agent-reports/*/read` | viewer | handler 按报告组校验 viewer |
| `POST /api/containments/*/approve` 或 `/decline` | viewer | handler 按资产组校验 admin |
| `POST /api/ssh-keys/*/propose-removal` | viewer | handler 按资产组校验 admin |
| 前缀 `/api/contacts` 且非 GET | viewer | handler 按组校验 admin |
| `PUT /api/assets/*/metadata` | viewer | handler 按资产组校验 analyst |
| `POST /api/assets/*/{uninstall,retire,restore,park,unpark}` | viewer | handler 按资产组校验 admin |
| 其他 GET | viewer | |
| 其他方法（默认） | analyst | 例如 suppression 写、commands 下发、backtest |

**组角色与作用域**：

- `auth.GroupRole`：全局 `admin` 即所有组的 `admin`；其他用户查 `group_members` 表的组内角色，非成员返回空（`server/internal/auth/auth.go:130-142`）。
- `requireGroup(w, r, db, groupID, role)`：先判 `Allowed(GroupRole, role)`（不足 403），再查组存在（不存在 404）（`server/internal/api/commandpolicy.go:16-27`）。
- `scopeOf(ctx, db, min)`：全局 admin 不受限；其他用户只覆盖「自己在组内角色达到 `min`」的那些组的资产，以及没有资产但 `group_id` 在这些组里的告警（连接器告警，口径见 `server/internal/alertscope/scope.go:16-38`）；未分组资产与未归属数据（syslog 等）仅 admin 可见（`server/internal/api/scope.go:17-48`）。事件检索仍只按资产过滤（`server/internal/api/scope.go:68-73`）。`requireScope`、`assetInScope`、`incidentVisible` 在作用域外读请求按 `404` 隐藏存在性，写请求按 `403` 明说（`deny`，`server/internal/api/scope.go:126`）。
- incident 跨组可见条件是**全部告警都落在作用域内**，否则不泄露别组主机与进程（`server/internal/api/scope.go` 的 `scope.incident()`）。
- 少数 handler 用 `requireAdmin` 检查平台 admin（facts 写、SSH 钥匙认领、questions 作答等，`server/internal/api/control.go:473`）。

### 1.4 响应格式、错误与状态码

- 控制台 API 成功响应为 JSON（`Content-Type: application/json`，`camelCase` 字段）；时间字段为 Go `time.Time` 的 RFC 3339（含纳秒）序列化；ID 为 UUID 字符串；空集合多数返回 `[]`，部分聚合端点返回 `{items, ...}`。
- 失败响应统一用 `http.Error`：**纯文本**错误信息 + 状态码（不是 JSON）。常见状态码：`400` 参数/请求体无效、`401 未登录`、`403 当前角色无此权限` / `无组内权限` / `请求来源不受信任`、`404` 不存在或作用域外、`409` 状态冲突（已撤销、重复、审批过期等）、`422` 导出超限、`429` 文档解析繁忙或登录限速、`500` 服务端错误、`502` 下游失败、`503` AI/SSH 纳管未启用。
- 例外：集成管理端点（`/api/system-integrations*`）复用 `integration.Error`，返回 JSON `{"error":{"code","message","requestId"}}`（`server/internal/integration/service.go:167`）；`/api/integration/v1/*` 同样使用该 JSON 错误体。
- 报告与导出：`GET /api/incidents/{id}/report` 返回 `text/markdown` 附件；`GET /api/agent-reports/{id}/html` 返回 `text/html` 并带 CSP；`/pdf` 返回 `application/pdf`；`POST /api/assets/export` 返回 CSV 或 JSON 文件流并带 `X-Request-ID`；SSE 端点返回 `text/event-stream`。
- 401 在前端会触发 `SESSION_EXPIRED` 事件（`web/src/api.ts:172-177`）。

### 1.5 分页、批量、请求体与字段约定

| 约定 | 行为 | 源码 |
|---|---|---|
| incident 列表分页 | `limit` 默认 50、夹在 1–500；`offset` ≥0；响应头 `X-Total-Count` | `server/internal/api/api.go:240-294` |
| 待办列表分页 | `limit` 默认 500、夹在 1–500；`offset`；`X-Total-Count`，不足时 `X-Truncated: 1` | `server/internal/api/findings.go:92-128` |
| 事件检索 | `limit` 默认 100，有效范围 1–200（`maxEventRows`）；游标 `cursor`（base64url `ts|id`）；`truncated`、`nextCursor` 在响应体；`X-Truncated` 与 `X-Archive-Coverage` 为调试头 | `server/internal/api/events.go:27`、:176-224 |
| 指令列表 | 不传 `page` 返回数组（默认 limit 100）；传 `page` 需 `pageSize` 默认 20、1–100，返回 `{items,total}`；`view=summary` 省略大字段 | `server/internal/api/commands.go:256-284` |
| 自主响应列表 | `page` 默认 1、`pageSize` 默认 20、1–100，返回 `{items,total}` | `server/internal/api/containments.go:208-217` |
| 事件归并视图 | 最多扫最近 `groupScanMax` 条，超出标 `X-Truncated: 1`；`X-Total-Count` | `server/internal/api/incidentbatch.go:206-208` |
| 审计列表 | 最近 500 条，`q` 关键词匹配用户/动作/目标/详情，满 500 条标 `X-Truncated: 1` | `server/internal/api/users.go:191-212` |
| 批量上限 | 待办批量状态 1–200 条；incident 批量结案 1–`batchResolveMax`；批量待办查询 `ids` 最多 10 个；host-import 文档、资产导出勾选 1–10000 个 | `server/internal/api/findings.go:74-78`、:180；`server/internal/api/incidentbatch.go:231`；`server/internal/api/assetexport.go:28`、:88 |
| 请求体上限 | 逐 handler 设 `http.MaxBytesReader`：登录 4 KiB、通知设置/命令审批等小体 1–8 KiB、AI 策略 128 KiB、Skill 256 KiB、集成管理 64 KiB、资产导出 1 MiB、自定义规则上传 32 MiB、host-import 文档 2×`MaxDocument`（上传为 `MaxUpload+1MiB`，≤20 MiB）、导出 1 MiB | `server/internal/auth/auth.go`；`server/internal/api/settings.go:107`；`server/internal/api/ai_knowledge.go:89`、:182；`server/internal/api/integrations.go:66`；`server/internal/api/assetexport.go:108`；`server/internal/api/customrules_import.go:69`；`server/internal/api/hostimport.go:51`；`server/internal/api/hostimport_ai.go:39` |
| 未知字段 | 部分接口 `DisallowUnknownFields` 且拒绝尾随数据（集成管理、导出、复核、决策、诱饵安装/租约、deception 等）；其余 `json.Decode` 宽松 | `server/internal/api/integrations.go:66-67`、`server/internal/api/assetexport.go:111-116`、`server/internal/api/command_verification.go:51-58` |
| 方法不支持 | 405 + `Allow`（显式见命令复核；其余由 `ServeMux` 返回） | `server/internal/api/command_verification.go:20-24` |
| 缓存 | 多处敏感/实时接口设置 `Cache-Control: no-store`（报告渲染、AI trace、host-import、诱饵运行时等） | `server/internal/api/reportrender.go:39`、`server/internal/api/ai_observability.go:28` |
| 前端客户端 | `web/src/api.ts` 封装 `get/list/post/send`；`list` 读取 `X-Total-Count`/`X-Truncated` 返回 `{items,total,truncated}`；`fetch` 默认同源 cookie | `web/src/api.ts:169-219` |
| 对齐说明 | 本表覆盖源码中抽取的约 424 条注册语句（含前缀/重复注册；`api` 包 311、`main.go` 67，其余在 auth/feishuapproval/integration/enroll 等包）并与 `web/src/api.ts` 引用路径对照；前端还引用飞书审批与集成订阅等由独立包注册的路由，一并列出 | `web/src/api.ts`、`server/main.go:363-461` |

## 概览与统计

| 方法 路径 | 最低角色 | 说明 |
|---|---|---|
| `GET /api/stats` | viewer | 降噪漏斗与态势：`events24h`、`alerts24h`、`openIncidents`（open+triaged）、`reviewIncidents`（与通知同口径 `review.Needed`）、`incidentsByStatus`、24 小时 `alertTrend`、`topRules`（前 5）、`alertsBySeverity`（1–5）、`assetsTotal`、`assetsOnline`（5 分钟内心跳）；排除平台指令与已知自动化告警（`server/internal/api/stats.go:49-160`） |
| `GET /api/me` | 已登录 | 当前用户 `{username, role}`（`server/internal/auth/auth.go:198`） |
| `POST /api/login` | 免登录 | `{username,password}` → `{username,role}` + cookie；4 KiB 上限、按 IP 退避（`server/internal/auth/auth.go:232`） |
| `POST /api/logout` | 免登录 | 删会话并清 cookie，204（`server/internal/auth/auth.go:306`） |
| `GET /api/notify/health` | viewer | 通知渠道健康与可见范围内积压（`server/internal/api/notifyhealth.go:13`） |
| `GET /api/ingestion/syslog` | viewer（handler 要求 admin） | syslog 监听地址与收包计数，不含日志内容（`server/main.go:376`、`server/internal/api/ingestion.go`） |
| `GET /api/audit/chain` | admin | 审计链核对：`enabled`，启用时返回 `sealedSeq`、`unsealed`、`ok`、`brokenAt`、`reason`（`server/main.go:378`、`server/internal/api/auditchain.go:14`） |
| `GET /api/setup` | viewer | 协议与引导状态：`agreementVersion`（`2026-10-19`）、`accepted`、`acceptedBy/At`、`onboarded`（`server/internal/api/setup.go:54`） |
| `POST /api/setup/agreement` | admin | `{version}` 必须等于当前协议版本，否则 409；写 `settings` 表 `setup` 键并审计（`server/internal/api/setup.go:78`） |
| `POST /api/setup/onboarded` | admin | `{skipped[]}`；须已同意协议，否则 409；204（`server/internal/api/setup.go:101`） |
| `GET/PUT /api/settings/repair-policy` | admin | 修复委托策略，由 `server/internal/repairpolicy` 的 `Store.Handler` 提供（`server/main.go:344`、`server/internal/repairpolicy/policy.go:214`） |

## 事件与告警

原始事件检索面向取证：热表 `events` 与冷归档块（`event_archive_chunks`）合流，结果按 `(ts,id)` 去重倒序（`server/internal/api/events.go:84-224`）。

| 方法 路径 | 最低角色 | 参数与响应 |
|---|---|---|
| `GET /api/events` | viewer（作用域过滤） | 查询参数：`from`/`to`（RFC3339Nano，默认近 24 小时，`from≤to`）；`limit`（默认 100，1–200）；`cursor`（上一页 `nextCursor`）；`username`、`assetId`、`classUid`、`source`；字段过滤 `srcIp`、`dstIp`、`srcPort`、`dstPort`、`processName`、`commandLine`、`filePath`；全文关键词 `q`（热表子串搜索，冷块无关键词索引）。响应 `{from,to,items[{id,ts,classUid,source,assetId,username,connTuple,raw,automation}],truncated,coverage{hot_searched,cold_searched,scan_complete,reason},nextCursor}`。`coverage.reason` 取值：`hot_keyword_degraded`、`keyword_not_searched`、`no_archive_schema`、`scan_incomplete`、`before_archive`。冷块损坏直接 500，不降级为部分结果（`server/internal/api/events.go:99-224`、:30-50） |
| `GET /api/events/{id}/related` | viewer | 同资产/同实体关联事件分组 `{groups[{relation,events[]}],archive{...}}`；支持热表与归档目标（`server/internal/api/eventai.go:95`） |
| `GET /api/events/{id}/explain` | viewer | 读取当前用户最近一次 AI 解读任务 `aijob` 视图；`lang` 进入缓存 variant（`server/internal/api/eventai.go:123`） |
| `POST /api/events/{id}/explain` | viewer（默认 analyst 门槛未覆盖，见 minRole 默认；GET/POST 均 viewer 作用域） | 发起后台解读；已有运行中或已完成结果直接返回，`refresh=1` 才重算；每节点并发槽 4；未配置模型返回 503（`server/internal/api/eventai.go:134-180`） |

## incident（安全事件）

| 方法 路径 | 最低角色 | 关键参数与响应 |
|---|---|---|
| `GET /api/incidents` | viewer | `status`：空、`unresolved`（open+triaged）、`review`（`review.Needed`）或具体状态；`assetId`；`limit` 默认 50（1–500）、`offset`；响应 `incidentSummary[]`（含 `aiVerdict`、`alertCount`、`severity`、`groupId`、`resolution/resolvedBy/resolvedAt/resolutionSource`、`closureProposal`、`work`、`triagedAt`、`triageCount`、`triageStartedAt`、`retriage`、`triageFailures/triageRetryAt`）+ `X-Total-Count`（`server/internal/api/api.go:196`、:224-296） |
| `GET /api/incidents/groups` | viewer | 按规则+主机归并待复核/未结案事件；`status` 只能 `review`（默认）或 `unresolved`；响应 `X-Total-Count`，超过 `groupScanMax` 标 `X-Truncated`（`server/internal/api/api.go:197`、`server/internal/api/incidentbatch.go:69-208`） |
| `GET /api/incidents/{id}` | viewer | 详情：`graph`、`assetId`（第一条有归属告警的资产）、`alerts[]`（最多 500 条，含 `event` 原文、`ruleTitle`、`ruleAuthor`、`automation`、`healthcheck`、`hostname`、`traffic` 流量可查标记；第三方连接器或 AV 扫描集成提交的告警带 `integration: {id,name}`，集成已不在时 `name` 为空）（`server/internal/api/api.go:199`、:300-396） |
| `GET /api/incidents/{id}/alerts/{alertId}/traffic` | 组内 analyst | `view=sessions` 或 `view=records`，可选 `peer`、`protocol`、`communityId`。参数错 400，告警不属于事件或无权 404。见[流量回查](integrations.md#12-从事件回查流量)（`server/internal/api/traffic.go:43`） |
| `GET /api/incidents/{id}/process-tree` | viewer | 事件进程谱系 `{nodes[{id,parentId,assetId,hostname,name,executable,cmdLine,args,pid,ppid,username,container,startedAt,endedAt,terminated,synthetic,alerted,maxSeverity,alerts[],eventCount,fileCount,networkCount,dnsCount,raw}],edges[{from,to,deltaMs}],truncated}`；种子≤500 告警、祖先≤10 层、后代≤4 层、节点≤80、兄弟≤40、每查询子进程≤120，超限置 `truncated`（`server/internal/api/api.go:200`、`server/internal/api/processtree.go:21-32`、`server/internal/api/processtree.go:116-422`；机制见 [管理控制台](console.md#81-事件详情进程谱系进程链)） |
| `GET /api/incidents/{id}/triage-runs` | viewer | `page`（默认 1，每页 20）→ `{items[{...TriageRun,heartbeat_valid}],more}`；`Cache-Control: no-store`（`server/internal/api/api.go:201`、`server/internal/api/triageruns.go:28-63`） |
| `POST /api/incidents/{id}/status` | analyst（作用域） | `{status,note}`；`status` ∈ `open/closed/authorized/false_positive`；备注 ≤2000 字；`open` 清结案与人工接管并标 `work.owner=human`；结案时按 `resolutionOf` 校验（与 AI 研判不一致且未写理由 → 400）；事务内 `FOR UPDATE` + 审计 + `incidentstate` 消息（`server/internal/api/api.go:202`、:399-483） |
| `POST /api/incidents/batch-status` | analyst | `{ids[],status,note,confirmMalicious}`；`status` ∈ `closed/authorized/false_positive`；`ids` 去重后 1–`batchResolveMax`；整批同事务全成或全不动；AI 判恶意按误报关需 `confirmMalicious:true`（`server/internal/api/api.go:198`、`server/internal/api/incidentbatch.go:219-301`） |
| `GET /api/incidents/{id}/tickets` | viewer | 关联外部工单 `TicketDTO[]`（`server/internal/api/api.go:203`、`server/internal/api/externaltickets.go`） |
| `DELETE /api/incidents/{id}/closure-proposal` | analyst | 忽略 AI 结案建议，204 + 审计 `incident_proposal_dismissed`（`server/internal/api/api.go:204`、:486-504） |
| `GET /api/incidents/{id}/report` | viewer | 事件 Markdown 报告，附件 `incident-<id>.md`（`server/internal/api/report.go:208`） |
| `GET /api/incidents/{id}/revisions` | viewer | `VerdictRevision` 最近 50 条，按 `revisionNo` 倒序（`server/internal/api/ai_revisions.go:23`） |
| `GET /api/incidents/{id}/trace` | viewer | 无锁 AI Trace 投影（会话、阶段、任务板、工具调用、时间线）；未启用运行时返回空骨架（`server/internal/api/ai_observability.go:115`） |
| `POST /api/incidents/{id}/fork-copilot` | viewer（handler 组 analyst） | `{groupId,title,task}`；零拷贝分叉原研判会话到 Copilot；AI 未启用 503；响应含 `forked`、`seedContext`（`server/internal/api/ai_revisions.go:49`） |

## 待办（findings）

运维待办：巡检 AI 登记、人工处理或忽略；已处理/忽略必须写原因（`findings.Clean`）。

| 方法 路径 | 最低角色 | 说明 |
|---|---|---|
| `GET /api/findings` | viewer | 查询 `assetId`、`status`、`workOwner`（`ai`/`human`）、`ids`（最多 10 个，逗号或重复参数）、`limit`（默认 500，1–500）、`offset`；`X-Total-Count`、`X-Truncated`（`server/internal/api/findings.go:47-128`） |
| `POST /api/findings/{id}/status` | analyst（组） | `{status,note}`，经 `findings.Set` 统一口径与审计；204（`server/internal/api/findings.go:134`） |
| `POST /api/findings/batch-status` | analyst（逐组） | `{ids[],status,note}`；1–200 条，全部存在且组权限通过才写；整批一个事务、按 ID 升序 `FOR UPDATE` 加锁，已在目标状态的跳过，返回 `{"affected": n}`（`server/internal/api/findings.go:173-263`） |
| `GET /api/findings/{id}/decision` | viewer（组） | 读取执行委托决定，无则 `null`（`server/internal/api/finding_decisions.go:18`） |
| `POST /api/findings/{id}/decision` | viewer（handler 组 admin） | `{requestId,instruction,expiresAt}`（严格字段、32 KiB）；启动/复用 Pi 会话执行委托，202 返回 `{decision,created,runError?}`（`server/internal/api/finding_decisions.go:33-66`） |
| `DELETE /api/findings/{id}/decision` | viewer（handler 组 admin） | 撤销决定，204（`server/internal/api/finding_decisions.go:70`） |

## 资产与组

| 方法 路径 | 最低角色 | 关键参数与响应 |
|---|---|---|
| `GET /api/assets` | viewer | 默认不列已下线资产，`retired=1` 一并列出；返回主机名、OS、IP、agent/sensor 版本与健康、`groupId`、`silentSince`、下线/停机保留字段、负责人（仅姓名/组织，不返邮箱手机）、`resources`（`server/internal/api/api.go:184`、:506-597） |
| `POST /api/assets/export` | viewer（作用域） | 严格 JSON `{format:"csv"|"json",selection:{mode:"filter",q?,groupId?}|{mode:"ids",ids[]}}`；1 MiB 上限；`ids` 1–10000 且不能混用筛选条件；超 10000 返回 422；`X-Request-ID`（`server/internal/api/api.go:190`、`server/internal/api/assetexport.go:100-200`） |
| `POST /api/assets/{id}/retire` | viewer（handler 组 admin） | `{reason}` 必填；已下线 409（`server/internal/api/api.go:185`、`server/internal/api/assetretire.go`） |
| `POST /api/assets/{id}/restore` | viewer（handler 组 admin） | 恢复已下线资产；未下线 409（`server/internal/api/api.go:186`、`server/internal/api/assetretire.go`） |
| `POST /api/assets/{id}/uninstall` | viewer（handler 组 admin） | `{reason}` 必填 ≤500 字；有生效中处置 409；下发 `uninstall_agent`，202 `{commandId,status}`（`server/internal/api/api.go:187`、`server/internal/api/assetuninstall.go:26`） |
| `POST /api/assets/{id}/park` | viewer（handler 组 admin） | `{reason}` 必填；停机保留（`server/internal/api/api.go:188`、`server/internal/api/assetretire.go`） |
| `POST /api/assets/{id}/unpark` | viewer（handler 组 admin） | 取消停机保留（`server/internal/api/api.go:189`、`server/internal/api/assetretire.go`） |
| `GET /api/assets/{id}/config` | viewer（资产作用域） | 采集配置；无配置返回 `{}`（`server/internal/api/agentconfig.go:34`） |
| `PUT /api/assets/{id}/config` | analyst（资产作用域） | 严格结构 `agentConfig`：`fileWatchDirs`、`collectFiles/auth/sysmon/persist/network/inventory/resources`、`collapsePeriodic`；关闭 `collectResources` 时清旧样本；审计 `agent_config_set`（`server/internal/api/agentconfig.go:12-92`） |
| `GET /api/assets/{id}/change-records` | viewer（资产作用域） | `limit` 默认 20，1–100；最近关联变更（`server/internal/api/changerecords.go:376`） |
| `PUT /api/assets/{id}/metadata` | viewer（handler 组 analyst） | 更新资产负责人/位置/备注等元数据（`server/internal/api/contacts.go:30`） |
| `GET /api/groups` | viewer | 非 admin 只看自己所在组；每行带当前用户有效角色 `role` 与 `assetCount`（`server/internal/api/groups.go:83-117`） |
| `POST /api/groups` | admin | `{name}`；同事务种子化默认高风险命令名单并开通组查询身份；重名 409（`server/internal/api/groups.go:84`、:115-153） |
| `DELETE /api/groups/{id}` | admin | 删组并删除该组流量源、回收组查询身份；组里配了外部执行器或网关封锁点时 409（`server/internal/api/groups.go:85`） |
| `GET /api/groups/{id}/members` | viewer（组） | 成员列表（`server/internal/api/groups.go:86`） |
| `PUT /api/groups/{id}/members/{userId}` | admin | 设置成员组内角色（`server/internal/api/groups.go:87`） |
| `DELETE /api/groups/{id}/members/{userId}` | admin | 移除成员（`server/internal/api/groups.go:88`） |
| `PUT /api/groups/{id}/assets/{assetId}` | admin | 资产归入组；绑着外部执行器或网关封锁点的主机换组 409（`server/internal/api/groups.go:89`） |
| `DELETE /api/groups/{id}/assets/{assetId}` | admin | 资产移出组；绑着外部执行器或网关封锁点时 409（`server/internal/api/groups.go:90`） |
| `GET /api/contacts` | viewer（组） | 联系人列表；viewer 视图不含邮箱/手机号（`server/internal/api/contacts.go:26`） |
| `POST /api/contacts` | viewer（handler 组 admin） | 新建联系人（`server/internal/api/contacts.go:27`） |
| `PUT /api/contacts/{id}` | viewer（handler 组 admin） | 更新联系人（`server/internal/api/contacts.go:28`） |
| `DELETE /api/contacts/{id}` | viewer（handler 组 admin） | 删除联系人（`server/internal/api/contacts.go:29`） |
| `GET /api/enroll-tokens/status` | viewer | 在线接入能力：`enabled/reason/platforms`、`sensorEnabled/sensorReason/sensorPlatforms`（`server/internal/api/enrolltokens.go:41`） |
| `GET /api/enroll-tokens` | viewer（handler 组 admin） | `groupId` 必填；最近 100 条，不返明文（`server/internal/api/enrolltokens.go:53`） |
| `POST /api/enroll-tokens` | viewer（handler 组 admin） | `{groupId,days(默认 7),kind(默认 agent)}`；探针令牌仅平台 admin 可签；201 仅此次返回明文 `token`（`server/internal/api/enrolltokens.go:74`） |
| `DELETE /api/enroll-tokens/{id}` | viewer（handler 组 admin） | 吊销（置 `revoked`），204（`server/internal/api/enrolltokens.go:108`） |
| `GET /api/host-import/status` | viewer | 能力位：`credentialStorage`、`sshEnrollment`、`aiParsing`（`server/internal/api/hostimport.go:39`） |
| `POST /api/host-import/preview` | viewer（handler 组 admin） | `{groupId,document,digest}`；`Cache-Control: no-store`；返回 `{digest,hosts}`（`server/internal/api/hostimport.go:44-70`） |
| `POST /api/host-import/commit` | viewer（handler 组 admin） | 同体；`digest` 不符 409；含凭据且未配 `HOST_CREDENTIAL_KEY` 503；201 `{assetIds}`（`server/internal/api/hostimport.go:44-80`） |
| `GET /api/host-import/credentials` | viewer（handler 组 admin） | `groupId` 必填；返回凭据元数据（不含密码），最多 1000（`server/internal/api/hostimport.go:88`） |
| `DELETE /api/host-import/credentials/{id}` | viewer（handler 组 admin） | 纳管中/已删 409；204（`server/internal/api/hostimport.go:121`） |
| `POST /api/host-import/credentials/{id}/enroll` | viewer（handler 组 admin） | `{fingerprint}`（SHA256 主机指纹）；3 分钟租约，进行中 409；SSH 纳管未就绪 503（`server/internal/api/hostimport.go:138`） |
| `POST /api/host-import/extract` | viewer（handler 组 admin） | multipart `groupId` + `file`，≤20 MiB；4 并发槽，繁忙 429；180 秒超时（`server/internal/api/hostimport_ai.go:35`） |
| `GET /api/host-import/analyze` | viewer（handler 组 admin） | `groupId` 必填；读当前用户最近一次 AI 解析任务（`server/internal/api/hostimport_ai.go:78`） |
| `POST /api/host-import/analyze` | viewer（handler 组 admin） | `{groupId,document,images[]}`；模型未配置 503；同组已有运行中 409；繁忙 429（`server/internal/api/hostimport_ai.go:110`） |
| `DELETE /api/host-import/analyze` | viewer（handler 组 admin） | 丢弃提取结果，204（`server/internal/api/hostimport_ai.go:95`） |
| `POST /api/host-import/confirm` | viewer（handler 组 admin） | `{groupId,hosts[],confirmed:true}`；201 `{assetIds}`（`server/internal/api/hostimport_ai.go:158`） |

## 资产图谱与攻击面

| 方法 路径 | 最低角色 | 说明 |
|---|---|---|
| `GET /api/asset-map` | viewer（组） | `groupId` 必填；`groupId=all` 仅平台 admin；返回组图谱（`server/internal/api/assetmap.go:31`、:47-66） |
| `GET /api/attack-surface` | viewer（组） | `groupId` 必填；组攻击面（`server/internal/api/assetmap.go:32`） |
| `GET /api/zones` | viewer（组） | 区域列表（`server/internal/api/assetmap.go:33`） |
| `POST /api/zones` | viewer（handler 组 admin） | 新建区域；重名 409（`server/internal/api/assetmap.go:34`） |
| `PUT /api/zones/{id}` | viewer（handler 组 admin） | 更新区域（`server/internal/api/assetmap.go:35`） |
| `DELETE /api/zones/{id}` | viewer（handler 组 admin） | 删除区域（`server/internal/api/assetmap.go:36`） |
| `GET /api/assets/{id}/profile` | viewer（资产作用域） | 资产画像与锁定字段（`server/internal/api/assetmap.go:37`） |
| `PUT /api/assets/{id}/profile` | analyst（组） | `{role?,summary?,criticality?,unlock[]}`；人工字段加锁，`unlock` 允许 `role/summary/criticality`（`server/internal/api/assetmap.go:38`、:255-300） |
| `PUT /api/assets/{id}/zone` | viewer（handler 组 admin） | `{zoneId?}`；为空回到自动划分；未分组资产 400（`server/internal/api/assetmap.go:39`、:320-360） |
| `PUT /api/assets/{id}/response-tier` | viewer（handler 组 admin） | 指定并锁定自主响应处置等级；`null` 解锁；未分组 400（`server/internal/api/assetmap.go:40`、:341-380） |
| `PUT /api/assets/{id}/services` | analyst（组） | 标注服务说明（`server/internal/api/assetmap.go:41`） |
| `POST /api/assets/{id}/annotate` | analyst（组） | 请求 AI 标注；模型未配置时不接受（`server/internal/api/assetmap.go:42`） |

## 漏洞

| 方法 路径 | 最低角色 | 说明 |
|---|---|---|
| `GET /api/assets/{id}/vulns` | viewer（资产作用域） | 单资产漏洞报告（`server/internal/api/vulns.go:57`） |
| `GET /api/vulns/summary` | viewer（作用域） | 按资产汇总 `fixable/high/exposed/unfixed/maxScore/exposedPackages`；最多 500 台有软件清单的资产（`server/internal/api/vulns.go:78`） |

## 变更记录

| 方法 路径 | 最低角色 | 说明 |
|---|---|---|
| `GET /api/system-integrations/change-sources` | admin | 变更记录源列表与记录数（`server/internal/api/changerecords.go:115`） |
| `POST /api/system-integrations/change-sources` | admin | 新建变更源，201（`server/internal/api/changerecords.go:282`） |
| `PUT /api/system-integrations/change-sources/{id}` | admin | 更新变更源（`server/internal/api/changerecords.go:283`） |
| `DELETE /api/system-integrations/change-sources/{id}` | admin | 删源及记录/关联，204 + 审计（`server/internal/api/changerecords.go:285-320`） |
| `POST /api/system-integrations/change-sources/{id}/sync` | admin | 手动同步并重链近期记录；同步器未就绪 503（`server/internal/api/changerecords.go:324`） |
| `GET /api/assets/{id}/change-records` | viewer（资产作用域） | `limit` 默认 20（1–100）；返回该资产近期关联变更（`server/internal/api/changerecords.go:376`、:394） |

## 身份与目录

| 方法 路径 | 最低角色 | 说明 |
|---|---|---|
| `GET /api/identities` | viewer（组） | `groupId` 必填；`hours`（默认值见 handler，1–720）筛选观察窗口；身份列表（`server/internal/api/identities.go:119`、:142） |
| `GET /api/identities/{id}` | viewer（组） | 身份详情（`server/internal/api/identities.go:120`） |
| `GET /api/identities/{id}/candidates` | viewer（组） | 候选关联（`server/internal/api/identities.go:121`） |
| `POST /api/identities/{id}/links` | analyst（组） | 确认候选关联（`server/internal/api/identities.go:122`） |
| `POST /api/identities/{id}/rejections` | analyst（组） | 拒绝候选关联（`server/internal/api/identities.go:123`） |
| `DELETE /api/identity-links/{id}` | analyst（组） | 撤销人工关联（`server/internal/api/identities.go:124`） |
| `DELETE /api/identity-rejections/{id}` | analyst（组） | 撤销拒绝记录（`server/internal/api/identities.go:125`） |
| `GET /api/assets/{id}/identity-accounts` | viewer（组） | 资产上的身份账号（`server/internal/api/identities.go:126`） |
| `GET /api/identity-observations` | viewer（组） | `assetId` 必填；`limit` 默认 100（1–200）；`from/to` 默认近 24h；返回 `{items,truncated}`（`server/internal/api/identity.go:30-100`） |
| `GET /api/identity-observations/{eventId}/directory-accounts` | viewer（组） | 同历史组内 SID 精确相等的目录账号候选（`server/internal/api/identity_candidates.go:27`） |
| `GET /api/identity-observations/{eventId}/local-accounts` | viewer（组） | 同历史组内本地账号候选（`server/internal/api/identity_candidates.go:99`） |
| `GET /api/local-account-snapshots` | viewer（组） | `assetId` 必填；`limit` 默认 100（1–200）；`from/to` 默认 24h；`{items,truncated}`（`server/internal/api/local_accounts.go:28-95`） |
| `GET /api/local-account-snapshots/{eventId}` | viewer（组） | 单快照账号明细（`server/internal/api/local_accounts.go:98`） |
| `GET /api/identity-directories` | viewer（组） | `groupId`；目录来源与最近一次运行状态（`server/internal/api/identity_directories.go:44`） |
| `GET /api/identity-directories/{sourceId}/accounts` | viewer（组） | 分页 `after`（UUID 游标）、`limit`；返回 `{items,truncated,next}`（`server/internal/api/identity_directories.go:73-120`） |
| `GET /api/identity-directories/{sourceId}/runs` | viewer（组） | 目录同步运行记录（`server/internal/api/identity_directories.go:123`） |

## SSH 密钥

| 方法 路径 | 最低角色 | 说明 |
|---|---|---|
| `GET /api/ssh-keys` | viewer（作用域） | `assetId` 可选；返回 `{keys[],hostConfigs[]}`；`Cache-Control: no-store`（`server/internal/api/sshkeys.go:26-57`） |
| `POST /api/ssh-keys/claim` | analyst（handler 平台 admin） | `{fingerprint,holder,machine,purpose,shared,groupId?,assetId?,expiresInDays}`；指纹 `SHA256:<43 位 base64>`；写入权威 key 事实与审计（`server/internal/api/sshkeys.go:59-110`） |
| `POST /api/ssh-keys/{id}/propose-removal` | viewer（handler 组 admin） | 生成移除提议并走现有审批（`server/internal/api/sshkeys.go:178`） |

## 规则与自定义规则

| 方法 路径 | 最低角色 | 说明 |
|---|---|---|
| `GET /api/rules` | viewer | 规则列表（含已禁用自定义规则）：`kind/windowSeconds/threshold/references`、`id/title/titleEn/author/severity/classUid/product/signal/custom/enabled/locked/ingested/source/tactics/techniques`；按严重度、标题排序（`server/internal/api/rules.go:76-137`） |
| `PUT /api/rules/{id}/enabled` | admin | `{enabled}` 统一开关：自定义规则改 `custom_rules.enabled`；内置规则写禁用表（`customrule.SetDisabled`）；`ruleLocked`（信号/跨事件时序、自主响应快路径依赖、agent 防篡改）不可单独开关；审计 `rule_toggled` 并重载（`server/main.go:381`、`server/internal/api/customrules_import.go:389-460`） |
| `POST /api/rules/{id}/backtest` | analyst（作用域） | `hours` 默认 24（1–168）；跨事件规则 400；最多扫 5000 条；返回 `scannedEvents/truncated/matchedCount/hosts/samples`（`server/internal/api/rules.go:138-250`） |
| `GET /api/custom-rules` | viewer | 自定义规则列表，附解析标题、严重度与加载错误（`server/internal/api/customrules.go:42`） |
| `POST /api/custom-rules/check` | admin | `{content,...}` 校验 Sigma 草稿并在本组可见事件上回测（`server/internal/api/customrules.go:43`、:86-120） |
| `POST /api/custom-rules/import` | admin | multipart `file`/`files`（`.zip` 或 `.yml/.yaml`，多选），`enabled` 表单值；总上限 32 MiB；返回 `imported/skipped/unsupported/failed/unsupportedReasons/errors`；整批一个事务、一次重载；审计 `custom_rule_imported`（`server/internal/api/customrules.go:44`、`server/internal/api/customrules_import.go:67-255`） |
| `POST /api/custom-rules/batch` | admin | `{action:"enable"\|"disable"\|"delete", ids[]}`；`ids` 1–2000；一次写库一次重载；返回 `{"affected": n}`；审计 `custom_rule_batch`（`server/internal/api/customrules.go:45`、`server/internal/api/customrules_import.go:334-377`） |
| `POST /api/custom-rules` | admin | 新建自定义规则；无效规则 400（`server/internal/api/customrules.go:46`、:84-96） |
| `PUT /api/custom-rules/{id}` | admin | 更新自定义规则（`server/internal/api/customrules.go:47`） |
| `DELETE /api/custom-rules/{id}` | admin | 删除，204（`server/internal/api/customrules.go:50`） |
| `GET /api/temporal-gaps` | viewer | `assetId` 必填；`limit` 默认 100（1–200）；`from/to` 默认近 24h（`server/internal/api/temporal_gaps.go:28-60`） |
| `GET /api/temporal-rule-snapshots` | admin/analyst（handler 每次查库校验） | `limit` 默认 20（1–100）；`alertId` 仅返回可见告警绑定版本；返回 `{items,truncated}`（`server/internal/api/temporal_rules.go:29-87`） |
| `GET /api/temporal-rule-snapshots/{revision}` | admin/analyst | 取归档原文与元数据；`rule` 过滤单条；归档校验失败 500（`server/internal/api/temporal_rules.go:88-125`） |

## ATT&CK 覆盖

| 方法 路径 | 最低角色 | 说明 |
|---|---|---|
| `GET /api/attack` | viewer | 覆盖矩阵：按 `sigma.Tactics()` 全列（含零覆盖），每条规则挂到声明的每个战术下；跳过信号规则与禁用内置规则；统计 `untagged` 与 `noDataSource`（`server/internal/api/attack.go:34-96`） |

## 威胁情报

| 方法 路径 | 最低角色 | 说明 |
|---|---|---|
| `GET /api/intel` | viewer | 手工与导入情报，排除 `feed:` 订阅条目，最近 500 条（`server/internal/api/intel.go:143`） |
| `POST /api/intel` | admin | `{kind?,value,source?,severity?,note?,expiresInDays}`；kind 自动识别 `ip/domain/hash`，可显式 `kind:"fuzzy"` + 70 位 TLSH（可带 `T1` 前缀，`server/internal/api/intel.go:376-399`）；IP 须公网；`feed:` 前缀保留；重复 409；201（`server/internal/api/intel.go:349-430`） |
| `POST /api/intel/import` | admin | `{text,source(默认 import),severity(默认 4),expiresInDays,replace}`；逐行 IOC，注释 `#` 跳过，批内去重；按 `detectKind` 识别 IP / 32/40/64 位精确哈希 / 70 位 TLSH（可带 `T1` 前缀，归一）与域名，无效 `fuzzy` 跳过；返回 `{imported,updated,skipped,revoked}`（`server/internal/api/intel.go:162-313`） |
| `DELETE /api/intel` | admin | `?source=` 必填且非订阅源；硬删并重载，返回 `{revoked}`（`server/internal/api/intel.go:333-348`） |
| `DELETE /api/intel/{id}` | admin | 单条硬删并重载（`server/internal/api/intel.go:431`） |
| `GET /api/intel/allowlist` | viewer | 情报白名单，含挡掉的命中数（`server/internal/api/intelallow.go:38`） |
| `POST /api/intel/allowlist` | admin | `{value,reason,expiresInDays}`；value 为 IP、CIDR、域名、32/40/64 位十六进制精确哈希或 70 位 TLSH 模糊哈希（`intel.ParseAllow`，`server/internal/intel/store.go:389`），IP 存成网段；reason 必填；重复 409；201，审计 `intel_allow_created`（`server/internal/api/intelallow.go:51`） |
| `DELETE /api/intel/allowlist/{id}` | admin | 删除并重载，审计 `intel_allow_deleted`（`server/internal/api/intelallow.go:96`） |
| `GET /api/intel/sources` | viewer | 按来源计数（`server/internal/api/intel.go:315`） |
| `GET /api/intel/feeds` | viewer | 订阅列表、命中与 `intervalHours`（`server/internal/api/intelfeeds.go:90`） |
| `PUT /api/intel/feeds` | admin | `{enabled[]}` 必须提供；保存后立即 `Sync`（`server/internal/api/intelfeeds.go:91-113`） |
| `POST /api/intel/feeds/custom` | admin | 新建自定义订阅 `{name,url,format(list\|hosts\|threatfox),severity(1–5),headerName?,headerValue?}`；地址须 HTTPS，地址与认证头加密保存，未配置 `HOST_CREDENTIAL_KEY` 返回 400；新建即开启并同步，返回同 GET，审计 `intel_feed_custom_created` 只记主机名（`server/internal/api/intelfeeds.go:122-139`） |
| `DELETE /api/intel/feeds/custom/{id}` | admin | 删除自定义订阅并同步清掉其条目，返回同 GET；不存在 404，审计 `intel_feed_custom_deleted`（`server/internal/api/intelfeeds.go:140-151`） |
| `POST /api/intel/feeds/sync` | admin | 立即同步并审计（`server/internal/api/intelfeeds.go:152`） |
| `POST /api/intel/threatbook/lookup` | analyst | `{ip}`；限速 `THREATBOOK_PER_MINUTE` 默认 5、`THREATBOOK_PER_DAY` 默认 100（`server/main.go:365-368`、`server/internal/api/threatbook.go:22`） |
| `POST /api/intel/vt/lookup` | analyst | `{hash}`（32/40/64 位十六进制）；body ≤4 KiB、处理超时 30 秒；同一哈希跨节点串行、额度锁只在预留时短暂持有；返回 `{provider:"virustotal",hash,found,queriedAt,expiresAt,cached,stats{malicious,suspicious,undetected,harmless},name?,type?,size?,tlsh?,engines[{engine,verdict,result}]}`（`verdict` 为 malicious / suspicious，`engines` 只列这两类前 10）；缓存 48 小时、跨节点额度 `VT_PER_MINUTE` / `VT_PER_DAY`；未配 Key 503、额度耗尽 429（`Retry-After: 60`）、上游失败 502；不自动写 IOC；审计 `intel.vt_file.lookup` / `_failed`（`server/internal/api/vtlookup.go:17`、`server/internal/vtlookup/service.go:46`） |

## 抑制

| 方法 路径 | 最低角色 | 说明 |
|---|---|---|
| `GET /api/suppressions` | viewer（作用域） | 最近 300 条；非 admin 见本组资产抑制与内置良性链；带规则标题、`conditions`、`evidence`（`server/internal/api/suppressions.go:45-83`） |
| `POST /api/suppressions` | analyst（handler 校验作用域） | `{ruleId,assetId?,reason?,expiresInDays,conditions[]}`；仅内置良性链支持通配/多规则 ID；立即重载；201（`server/internal/api/suppressions.go:85-140`） |
| `PATCH /api/suppressions/{id}` | analyst | `{enabled}`（`server/internal/api/suppressions.go:142`） |
| `DELETE /api/suppressions/{id}` | analyst | 删除（`server/internal/api/suppressions.go:243`） |
| `POST /api/suppressions/{id}/review` | analyst | `{decision,note}`；评审抑制草案（`server/internal/api/suppressions.go:200`） |

## 自动化与可信来源

| 方法 路径 | 最低角色 | 说明 |
|---|---|---|
| `GET /api/trusted-sources` | viewer（作用域） | 未删除条目，最近 500；`groupId` 可选过滤（`server/internal/api/trustedsources.go:136-159`） |
| `POST /api/trusted-sources` | analyst（handler 组 admin） | `{groupId,name,reason,keyFingerprint,sourceCidr,loginUser,expiresInDays}`；8 KiB 上限；201（`server/internal/api/trustedsources.go:160-228`） |
| `PATCH /api/trusted-sources/{id}` | analyst（handler 组 admin） | `{name?,reason?,expiresInDays?,pinned?,enabled?}`；8 KiB（`server/internal/api/trustedsources.go:288-334`） |
| `POST /api/trusted-sources/{id}/revoke` | analyst（handler 组 admin） | 停用即时生效、记录保留；重复 409；204（`server/internal/api/trustedsources.go:229-267`） |
| `DELETE /api/trusted-sources/{id}` | analyst（handler 组 admin） | 逻辑删除（`server/internal/api/trustedsources.go:335`） |
| `GET /api/trusted-sources/candidates` | viewer（handler 组 admin） | `groupId` 必填；近期 SSH 登录为何（未）被识别为已知自动化（`server/internal/api/trustedsources.go:268`、`server/main.go:364`） |

## AV 规则

平台 AV 规则（`av_rules` 表），由 `GET /api/integration/v1/av/rules` 下发给集中扫描节点。详见 [文件检测与 AV](../03-detection/av.md)。

| 方法 路径 | 最低角色 | 说明 |
|---|---|---|
| `GET /api/av/rules` | viewer | 全量规则（含停用），按 `engine,name` 排序；行 `{id,engine,name,version,sha256,content,enabled,updatedBy,createdAt,updatedAt}`（`server/internal/api/avrules.go:59`） |
| `POST /api/av/rules` | admin | `{engine:"clamav"|"yara",name,content}`；`name` `^[A-Za-z0-9._-]{1,64}$`；`content` 非空、≤256 KiB；同引擎同名 409；初始 `version=1`、`enabled=true`；审计 `av_rule_created`（`server/internal/api/avrules.go:71`） |
| `PUT /api/av/rules/{id}` | admin | `{content?,enabled?}` 至少一项；内容变化时 `version+1` 并重算 `sha256`；审计 `av_rule_updated`（`server/internal/api/avrules.go:118`） |
| `DELETE /api/av/rules/{id}` | admin | 删除，204；审计 `av_rule_deleted`（`server/internal/api/avrules.go:189`） |

启用规则总内容超过 4 MiB 时 `GET /api/integration/v1/av/rules` 返回 503（`server/internal/integration/avrules.go:12`、:36-37），需精简规则。

请求体上限 512 KiB（`server/internal/api/avrules.go:219`）；路由挂在 `server/main.go:373-375`。

## 响应与命令

| 方法 路径 | 最低角色 | 说明 |
|---|---|---|
| `POST /api/commands` | analyst（资产作用域） | `{kind,assetId,incidentId?,processGuid?,pid?,cmd?,timeoutMs?,target?}`；`kind` ∈ `kill_process/isolate_host/unisolate_host/exec/block_network/unblock_network/quarantine_file/restore_file/scan_file/disable_account/enable_account/isolate_container/unisolate_container/block_execution/unblock_execution`（`uninstall_agent` 走资产接口）；`scan_file` 需文件规范绝对路径 `target`，只读、结果在 `GET /api/commands/{id}` 的 stdout JSON；`exec` 需 `cmd` 且资产必须归组；`isolate_host` 自动放行 server 自身端点；挂 incident 时须有告警落在该资产；`exec` 经 commandgate 名单/审批闸门（`server/internal/api/commands.go:102-200`） |
| `GET /api/commands` | viewer（作用域） | `view=summary|full`；`incidentId`、`assetId`；`page` 分页返回 `{items,total}`，否则数组；`summary` 不读大字段（`server/internal/api/commands.go:225-284`） |
| `GET /api/commands/{id}` | viewer（组） | 指令详情（`server/internal/api/commands.go:205`） |
| `GET /api/commands/{id}/verifications` | viewer（复核权限由 `response.ListVerifications` 校验） | 返回 `{items,truncated}`，最多 100（`server/internal/api/command_verification.go:18-40`） |
| `POST /api/commands/{id}/verifications` | viewer（复核权限） | 严格 JSON `response.VerificationInput`，16 KiB；无权限 403（`server/internal/api/command_verification.go:41-70`） |
| `GET /api/commands/{id}/verifications/{verificationId}` | viewer（复核权限） | 单条复核证据（`server/internal/api/command_verification.go:73`） |

## 处置复核（containments）

| 方法 路径 | 最低角色 | 说明 |
|---|---|---|
| `GET /api/containments` | viewer（作用域） | `state`（逗号分隔多值）、`assetId`、`page`（默认 1）、`pageSize`（默认 20，1–100）；`{items,total}`；网关封锁验证过的带 `verify`（`result` 为 `blocked` / `quiet` / `answered` / `elsewhere` / `unknown`，另有 `note`、`at`）；跨组来源主机名隐藏（`server/internal/api/containments.go:28`、:131-159） |
| `GET /api/containments/status` | viewer | 熔断与引擎状态（`server/internal/api/containments.go:30`） |
| `PUT /api/containments/config` | admin | `containment.Config`；`RESPONSE_ENABLED` 未开时启用 409；锁定时 409（`server/internal/api/containments.go:33`、:251-273） |
| `POST /api/containments/{id}/lift` | analyst（资产作用域） | `{reason?}`；SSO 账号走 Authentik 恢复；不可解除 409；返回行（`server/internal/api/containments.go:34`、:275-319） |
| `POST /api/containments/{id}/approve` | viewer（handler 组 admin） | `{reason?}`；仅待批准处置；引擎未开 409（`server/internal/api/containments.go:35`、:321-361） |
| `POST /api/containments/{id}/decline` | viewer（handler 组 admin） | 同上，驳回（`server/internal/api/containments.go:36`） |
| `GET /api/containments/block-options` | viewer（handler 组 admin） | `incidentId` 必填；本事件里可在 WAF 上封锁的地址（`from` 为 `source` / `destination` / `forwarded`）、执行器与可选时长（`server/internal/api/executors.go:170`） |
| `POST /api/containments/block` | viewer（handler 组 admin） | `{incidentId,executorId,address,hours}`；只提出，仍需批准；不能封的地址或未启用 409（`server/internal/api/executors.go:222`） |

## 命令审批与策略

| 方法 路径 | 最低角色 | 说明 |
|---|---|---|
| `GET /api/command-policies` | analyst（handler 组 admin） | `groupId` 必填；组命令名单（`server/internal/api/commandpolicy.go:30`） |
| `POST /api/command-policies` | analyst（handler 组 admin） | `{groupId,origin:"ai"|"human",pattern}`；`commandgate.Search` 校验；默认 `mode=deny`；201（`server/internal/api/commandpolicy.go:46-86`） |
| `DELETE /api/command-policies/{id}` | analyst（handler 组 admin） | 204 + 审计（`server/internal/api/commandpolicy.go:87-106`） |
| `GET /api/approvals` | analyst（handler 组 admin） | `groupId` 必填；先把过期 pending/approved 置 expired，返回最近 100 条（`server/internal/api/commandpolicy.go:107-128`） |
| `POST /api/approvals/{id}/decision` | analyst（handler 组 admin） | `{approve:bool}` 必填；经 `gate.Decide`；冲突 409；204（`server/internal/api/commandpolicy.go:129-156`） |
| `GET /api/approvals/feishu` | viewer | 飞书审批状态与绑定情况；admin 额外得诊断（`server/internal/feishuapproval/api.go:22`、:55-78） |
| `PUT /api/settings/feishu-approval` | admin | 保存飞书审批配置（`server/internal/feishuapproval/api.go:23`） |
| `POST /api/approvals/feishu/bind` | viewer | 生成 10 分钟绑定码 `{code,expires_in:600}`（`server/internal/feishuapproval/api.go:24-35`） |
| `DELETE /api/approvals/feishu/bind` | viewer | 解绑，204（`server/internal/feishuapproval/api.go:37-47`） |
| `POST /api/approvals/feishu/test` | viewer | 发送测试消息（`server/internal/feishuapproval/api.go:49`） |

## AI 设置、用量与知识面

| 方法 路径 | 最低角色 | 说明 |
|---|---|---|
| `GET /api/settings/notify` | admin | 通知目标配置（`server/internal/api/settings.go:30`） |
| `PUT /api/settings/notify` | admin | `notify.Target`；`format` 默认 `generic`，仅 `generic/dingtalk/feishu/wecom`；URL 限 http(s) 且禁云元数据地址；`minSeverity` 0–5；审计只记格式与开关（`server/internal/api/settings.go:33-80`） |
| `POST /api/settings/notify/test` | admin | 用表单值发测试消息；未填地址 400；推送失败 502；204（`server/internal/api/settings.go:48`） |
| `GET /api/settings/runparams` | admin | 运行参数列表：每项登记信息（键、分组、类型、默认值、上下限、单位、是否需重启）与生效值、来源 `env`（环境变量锁定）/ `console` / `default`（`server/internal/api/runparams.go:15`、`server/internal/runparam/store.go:161`） |
| `PUT /api/settings/runparams` | admin | `{changes:[{key,value,reset}]}`，体上限 64 KiB、拒绝未知字段；整批校验后一个事务写入，未登记的键或取值不合法 400、环境变量锁定 409，任一项不过整批不保存；`reset:true` 删除控制台值回到默认；每项记审计 `runparam_updated`（`server/internal/api/runparams.go:15`、`server/internal/runparam/store.go:179`） |
| `GET /api/settings/ai` | admin | AI 配置视图（密钥脱敏） |
| `PUT /api/settings/ai` | admin | `aiconf.Patch`；32 KiB；`ErrNoVault/ErrKeyReuse/ErrInvalidConfig` 或校验失败 400；审计 `ai_settings_updated` 只记字段名与密钥设置/清空（`server/internal/api/settings.go:145-168`） |
| `POST /api/settings/ai/models` | admin | `{...Patch,providerId}` 预览可用模型列表；备用服务不存在 400；上游失败 502（`server/internal/api/settings.go:102-136`） |
| `POST /api/settings/ai/test` | admin | `{...Patch,target:"model"|"piModel"|"vt"}`；测试超时 `min(请求超时, 2 分钟)`；返回 `{ms,reply}`（截断 80 字）（`server/internal/api/settings.go:169-237`） |
| `GET /api/settings/ai/usage` | admin | `days` 默认 30（1–365）、`tz`（IANA，默认 UTC）（`server/internal/api/settings.go:239-258`） |
| `GET /api/settings/ai/accuracy` | admin | `days` 默认 90（1–365）；AI 研判准确度、按模型/规则分组与漏判/误判案例（`server/internal/api/accuracy.go:68`） |
| `GET /api/settings/telemetry` | admin | 匿名遥测设置视图 `View`：开关、已选层、接收地址与生效地址、`installId`、盐/同意文案版本、同意时间与操作者、`vaultAvailable`、`lockedByEnv`、七层定义 `tierDefs`、`defaultEndpoint`、`lastUpload` 与最近上传 `uploads`；不含盐（`server/internal/api/telemetry.go`） |
| `PUT /api/settings/telemetry` | admin | `{enabled,tiers,endpoint}`；层须为七层子集且 `enabled=true` 时至少一层；`endpoint` 限 http/https 并禁云元数据地址（同 `decodeTarget` 口径）；未配置 `HOST_CREDENTIAL_KEY` 时 400；审计 `telemetry_consent_granted`/`telemetry_consent_updated`/`telemetry_consent_revoked`（target `telemetry`，detail 只记层名与开关）；返回新 `View`（`server/internal/api/telemetry.go`） |
| `POST /api/settings/telemetry/preview` | admin | `{tiers}`（层为空用已保存层）；构建不落库、不上传的载荷，返回 `{payload,bytes,stats}`；用于保存前核对确切内容（`server/internal/api/telemetry.go`） |
| `POST /api/settings/telemetry/upload-now` | admin | 立即上传最近一个完整 UTC 日（昨日）；未开启 400；返回 `{batchId,status,httpStatus,bytes,error}` 上传记录（`server/internal/api/telemetry.go`） |
| `POST /api/settings/telemetry/forget` | admin | 撤销同意并忘记：清空层、轮换假名盐（`saltVersion+1`）、重新生成 `installId`、清 `telemetry_uploads`，并尽力 `DELETE <endpoint 去掉 /v1/batches>/install/<旧installId>`；审计 `telemetry_consent_revoked`（detail 标 `forget=true`）；返回新 `View`（`server/internal/api/telemetry.go`） |
| `GET /api/ai/policies` | viewer（作用域） | L1' 策略：全局 + 可见组覆写（`server/internal/api/ai_knowledge.go:35`） |
| `PUT /api/ai/policies/{scopeKey}` | `global`→admin；`group:<uuid>`→组 admin（minRole viewer） | `{title,content}`；128 KiB；`scopeKey` 仅 `global` 或 `group:<uuid>`；版本递增并热重载广播（`server/internal/api/ai_knowledge.go:56-137`） |
| `GET /api/ai/skills` | viewer | `{items,loadedCount,diagnostics}`（`server/internal/api/ai_knowledge.go:139`） |
| `POST /api/ai/skills` | admin | `{skillId,name,description,whenToUse,markdown,enabled}`；256 KiB（`server/internal/api/ai_knowledge.go:168-229`） |
| `PUT /api/ai/skills/{id}` | admin | 更新 Skill；256 KiB（`server/internal/api/ai_knowledge.go:230`） |
| `DELETE /api/ai/skills/{id}` | admin | 删除 Skill（`server/internal/api/ai_knowledge.go:307`） |
| `POST /api/ai/skills/{id}/reset` | admin | 重置内置 Skill（`server/internal/api/ai_knowledge.go:345`） |
| `GET /api/ai/live-agents` | viewer | 实时 agent 快照（作用域过滤）；运行时未启用返回 idle 骨架（`server/internal/api/ai_observability.go:28`） |
| `GET /api/ai/events` | viewer | 全局 AI SSE 事件流；运行时未启用 503（`server/internal/api/ai_observability.go:47`） |

## AI 助手会话、消息与报告

| 方法 路径 | 最低角色 | 说明 |
|---|---|---|
| `POST /api/agent-sessions` | viewer（handler 组 analyst） | `{groupId,title(≤200),subjects[]}`；`subjects` 为 `incident:<id>`/`finding:<id>`，最多 10 个且属同组；Pi 未启用 503；201（`server/internal/api/agentsessions.go:35-63`） |
| `GET /api/agent-sessions` | viewer（组） | `groupId` 必填；最近 100 条（`server/internal/api/agentsessions.go:68`） |
| `GET /api/agent-sessions/{id}` | viewer（组） | 会话详情（`server/internal/api/agentsessions.go:84`） |
| `GET /api/agent-sessions/{id}/messages` | viewer（组） | `afterSeq`（非负整数）；按 seq 升序最多 1000 条（`server/internal/api/agentsessions.go:94-117`） |
| `POST /api/agent-sessions/{id}/messages` | analyst（组） | 发消息并返回 SSE 流（增量 delta、工具态、TaskBoard、ask_user、压缩通知）；body ≤64 KiB；Pi 未启用 503（`server/internal/api/agentsessions.go:118-199`） |
| `GET /api/agent-sessions/{id}/events` | viewer（组） | 会话实时 SSE；25 秒 keepalive（`server/internal/api/agentsessions.go:156-214`） |
| `POST /api/agent-sessions/{id}/steer` | analyst（组，且为发起人） | `{prompt}` ≤16 KiB；运行中注入指导；202 `{id,steered:true}`；冲突 409（`server/internal/api/agentsessions.go:219-249`） |
| `POST /api/agent-sessions/{id}/interactions/{interactionId}` | analyst（组；发起人或组 admin） | 回复 `ask_user` 澄清；JSON 对象 ≤32 KiB；冲突 409（`server/internal/api/agentsessions.go:251-285`） |
| `GET /api/agent-sessions/{id}/tasks` | viewer（组） | Solaris TaskBoard；未启用返回 `{items:[]}`（`server/internal/api/agentsessions.go:286-305`） |
| `GET /api/agent-sessions/{id}/artifacts/{ref}` | viewer（组） | 分片读取工具大输出产物（`server/internal/api/agentsessions.go:306-358`） |
| `POST /api/agent-sessions/{id}/cancel` | analyst（组；发起人或组 admin） | 请求停止，204；冲突 409（`server/internal/api/agentsessions.go:359-381`） |
| `GET /api/copilot/active` | viewer（组） | `groupId` 必填；当前用户在该组最近 chat 会话或 `null`（`server/internal/api/ai_revisions.go:146-175`） |
| `POST /api/copilot/reset` | viewer（handler 组 analyst） | `{groupId,title,subjects[]}`；新建干净线程（`server/internal/api/ai_revisions.go:176`） |
| `GET /api/agent-reports` | viewer（组） | `groupId` 必填；最近 100 份并附 `read` 标记（`server/internal/api/agentsessions.go:382`） |
| `GET /api/agent-reports/{id}` | viewer（组） | 报告详情（`server/internal/api/agentsessions.go:407`） |
| `GET /api/agent-reports/{id}/html` | viewer（组） | 渲染 HTML，带 CSP `report.CSP + "; sandbox"`，并记已读（`server/internal/api/reportrender.go:39`） |
| `GET /api/agent-reports/{id}/pdf` | viewer（组） | 渲染 PDF；无 Chromium 503；记已读（`server/internal/api/reportrender.go:46`） |
| `POST /api/agent-reports/{id}/read` | viewer（组） | 单份标已读，204（`server/internal/api/reportreads.go:53`） |
| `POST /api/agent-reports/read` | viewer（组） | `groupId` 必填；标最近 100 份已读（`server/internal/api/reportreads.go:65`） |
| `GET /api/agent-sessions/{id}/tasks` | viewer（组） | 同 TaskBoard（与上表重复列出以对齐 ROUTES 注册） |

## 定时任务、日历与追踪

| 方法 路径 | 最低角色 | 说明 |
|---|---|---|
| `GET /api/tasks` | viewer（作用域） | 可见任务与组开关状态（`server/internal/api/tasks.go:131`） |
| `PUT /api/tasks/{id}/groups/{groupId}` | viewer（handler 组 admin） | `{enabled:true|false|null}`；null 恢复跟随全局；行锁防并发覆盖；任务不适用该组 400（`server/internal/api/tasks.go:149-206`） |
| `PATCH /api/tasks/{id}` | admin | `{enabled?,customSchedule?}`；空串恢复 YAML 周期；无效周期 400（`server/internal/api/tasks.go:208-249`） |
| `POST /api/tasks/{id}/run` | admin | 所有组未启用 409；记 `runRequestedAt`，202，由单活调度器拉起（`server/internal/api/tasks.go:251-272`） |
| `GET /api/tasks/{id}/runs` | viewer（作用域） | 最近 100 条运行记录，按组裁剪（`server/internal/api/tasks.go:274`） |
| `GET /api/tasks/calendar` | viewer（作用域） | `from/to` RFC3339 且跨度 ≤43 天；`tz` IANA 必填；返回 `{tasks,slots,days,maintenance,truncated}`；周期 ≤1h 的任务不逐次出格子、按天汇总次数（`calendarFrequent`，计入 `days`）；计划格子时长取近 30 天最近 20 次成功运行中位数（下限 1 分钟），无记录按 5 分钟；上限 3000 计划格 / 5000 逐次运行 / 50000 高频运行（只取计数列，留最近），超限置 `truncated`（`server/internal/api/taskcalendar.go:32-44`、`server/internal/api/taskcalendar.go:94-293`） |
| `GET /api/tasks/runs/{sessionId}/trace` | viewer（组） | 定时任务运行的无锁 Trace；未启用返回空骨架（`server/internal/api/ai_observability.go:158-210`） |
| `GET /api/ai/sessions/{sessionId}/artifacts/{ref}` | viewer（按会话绑定鉴权） | 脱敏产物切片懒加载，校验组/事件可见性（`server/internal/api/ai_observability.go:216-260`） |

## 长期记忆与自治总控

| 方法 路径 | 最低角色 | 说明 |
|---|---|---|
| `GET /api/memories` | viewer（作用域） | 最近 1000 条组内记忆，带主机名（`server/internal/api/memories.go:33-72`） |
| `POST /api/memories` | analyst（组） | `{groupId,assetId?,content}`；`memories.Clean` 校验；资产须属该组；超 `memories.Max` 409；返回 `{id}`（`server/internal/api/memories.go:74-116`） |
| `PATCH /api/memories/{id}` | analyst（组） | `{content}`；改后 `source=human`，AI 不再能删；204（`server/internal/api/memories.go:118-141`） |
| `DELETE /api/memories/{id}` | analyst（组） | 204 + 审计（`server/internal/api/memories.go:143`） |
| `GET /api/facts` | viewer（作用域） | `kind`、`retired=1`、`assetId`；最多 1000 条；附持有人名称（`server/internal/api/control.go:128-176`） |
| `POST /api/facts` | admin | `{kind,subject,groupId?,assetId?,holder,shared,content,expiresInDays}`；16 KiB；`facts.ValidateFact/ValidateShared`；有效期 0–3650 天；201（`server/internal/api/control.go:178-246`） |
| `PATCH /api/facts/{id}` | admin | `{holder?,shared?,content?,expiresInDays?}`；审计 `fact_updated`（`server/internal/api/control.go:248-320`） |
| `POST /api/facts/{id}/retire` | admin | 停用；重复 409；204（`server/internal/api/control.go:321-350`） |
| `GET /api/intents` | viewer（作用域） | `active=1` 仅未结束且未过期；非 admin 仅可见登记主机全在作用域内的意图；最多 500（`server/internal/api/control.go:351-398`） |
| `POST /api/intents` | analyst（作用域） | `facts.IntentBody`；登记后推送通知；错误按 `IntentStatus` 映射；201（`server/internal/api/control.go:399-418`） |
| `POST /api/intents/{id}/end` | analyst（本人或 admin） | 结束意图；重复 409；204（`server/internal/api/control.go:419-450`） |
| `GET /api/standing-rules/templates` | viewer | 常设规矩模板（`server/internal/api/standing_rules.go:102`） |
| `GET /api/standing-rules` | viewer（作用域） | 全局 + 可见组规矩，最多 500（`server/internal/api/standing_rules.go:109-125`） |
| `POST /api/standing-rules` | analyst（handler 平台 admin） | `{name,conditionSummary,condition,actionTemplate,actionParams,tier,groupId?,assetIds,maintenanceWindow,cooldownMinutes,enabled}`；32 KiB（`server/internal/api/standing_rules.go:126-217`） |
| `PATCH /api/standing-rules/{id}` | analyst（handler 平台 admin） | 部分更新，`clearGroup` 清组归属；32 KiB（`server/internal/api/standing_rules.go:218-341`） |
| `DELETE /api/standing-rules/{id}` | analyst（handler 平台 admin） | 删除（`server/internal/api/standing_rules.go:342`） |
| `GET /api/standing-rules/{id}/runs` | viewer | 运行记录；`skipped=1` 过滤跳过项（`server/internal/api/standing_rules.go:372-400`） |
| `GET /api/questions` | viewer（作用域） | `status` 默认 `open`，可 `answered/voided`；最多 500；含同批兄弟问题与批量续期汇总（`server/internal/api/questions.go:276-350`） |
| `GET /api/questions/{id}` | viewer（作用域） | 详情、证据与批量续期条目清单，按组过滤关联事件/待办/会话与事实（`server/internal/api/questions.go:352-527`） |
| `POST /api/questions/{id}/answer` | admin | `questions.AnswerInput`（严格字段，16 KiB）；普通问题同事务写回事实或常设规矩、审计、重排关联待办；批量续期按 `items` 或整批 `choice` 逐条独立事务写回与审计（单条失败不连累其余）；200（`server/internal/api/questions.go:529-605`） |

## 用户、审计与入职

| 方法 路径 | 最低角色 | 说明 |
|---|---|---|
| `GET /api/users` | admin | 全部用户，按用户名排序（`server/internal/api/users.go:33`） |
| `POST /api/users` | admin | `{username,password(≥8),role}`；保留名 `commandgate.SystemActor/ReviewerActor` 拒绝；重名 409；201（`server/internal/api/users.go:46-81`） |
| `DELETE /api/users/{id}` | admin | 不能删自己；负责启用中集成 409；同事务清会话、组成员并审计；204（`server/internal/api/users.go:82-140`） |
| `POST /api/users/{id}/password` | admin | `{password(≥8)}`；吊销该用户全部会话；204（`server/internal/api/users.go:141-190`） |
| `GET /api/audit` | admin | 最近 500 条；`q` 关键词；满 500 标 `X-Truncated: 1`（`server/internal/api/users.go:191-229`） |
| `GET /api/audit/chain` | admin | 见“概览与统计”（`server/main.go:378`） |
| `GET /api/notify/health` | viewer | 见“概览与统计” |
| `GET /api/enroll-tokens/status` | viewer | 见“资产与组” |

## 欺骗（decoys）

诱饵管理路由受全局开关管控：`DECEPTION_ENABLED` 或控制台设置关闭时，`GateDeception` 对管理面返回 `404`（`server/main.go:455-459`、`server/internal/api/deception_config.go:14-30`）；`/api/deception/config` 本身 GET 对所有登录用户可读，便于前端隐藏导航。

| 方法 路径 | 最低角色 | 说明 |
|---|---|---|
| `GET /api/deception/config` | viewer | 全局开关与配置视图（`server/internal/api/deception_config.go:39`） |
| `PUT /api/deception/config` | admin | `{enabled}`；1 KiB；锁定时 409（`server/internal/api/deception_config.go:51-75`） |
| `GET /api/decoys`、`GET /api/ssh-decoys` | viewer（组） | 旧路径 `/api/decoys` 转发到 `/api/ssh-decoys`；`groupId` 必填；`offset`（默认 0，≤1000000）；每页 50；安装中超过 3 分钟转 `unconfirmed`（`server/internal/api/decoys.go:27-108`） |
| `POST /api/ssh-decoys` | 组 admin（handler 校验） | `{assetId,profile,port,kind,resource}`；201（`server/internal/api/decoys.go:110-160`） |
| `POST /api/decoys/{id}/revoke`、`POST /api/ssh-decoys/{id}/revoke` | 组 admin | 撤销登记（`server/internal/api/decoys.go:32`、:163） |
| `GET /api/decoy-profiles` | viewer | 多载体诱饵配置档（`server/internal/api/decoys.go:37`） |
| `GET /api/ssh-decoy-profiles` | viewer | SSH 诱饵配置档（`server/internal/api/decoys.go:46`） |
| `GET /api/decoys/{id}/token` 对应 `POST /api/decoys/{id}/token` | 组 admin | 轮换运行时令牌与 marker，`Cache-Control: no-store`；返回 `{token,expiresAt}`；安装结果待确认 409（`server/internal/api/decoyruntime.go:26-75`） |
| `GET /api/decoys/{id}/observations` | viewer（资产作用域） | 观察记录（`server/internal/api/decoyruntime.go:77`） |
| `POST /api/decoys/{id}/observations/{observation}/review` | analyst（组） | 人工复核诱饵观察（`server/internal/api/decoyreview.go:20`） |
| `GET /api/decoys/{id}/revisions` | viewer（资产作用域） | 最近 100 条修订 `{items,more}`（`server/internal/api/deception.go:169`） |
| `POST /api/decoys/{id}/revisions` | 组 admin | `{releaseId,config,expectedRevision?}`；201（`server/internal/api/deception.go:188`） |
| `POST /api/decoys/{id}/stop` | 组 admin | 请求停止（`server/internal/api/deception.go:289`） |
| `GET /api/decoys/{id}/token` 之外运行时接口 | — | `GET /api/decoy-runtime/{id}/config`、`POST /api/decoy-runtime/{id}/events`、`POST /api/decoy-runtime/{id}/lease`：免 cookie，`Authorization: Bearer <诱饵令牌>`，由 `publicMux` 挂载（`server/main.go:1627`、`server/internal/api/decoyruntime.go:204-206`） |
| `GET /api/decoy-install/status` | viewer | 远程安装能力 `{enabled}`（`server/internal/api/decoyinstall.go:38`） |
| `POST /api/decoy-install/{id}` | 组 admin | `{fingerprint,arch,listenHost(默认 127.0.0.1),fileRoot}`；4 KiB 严格 JSON；401/404 依开关（`server/internal/api/decoyinstall.go:44-80`） |
| `GET /api/deception/hosted-status` | viewer | 托管管理器最近心跳与 30 秒在线判定（`server/internal/api/deception.go:46`） |
| `GET /api/deception/hosted-release` | viewer | 当前托管版本或 `null`（`server/internal/api/deception.go:69`） |
| `GET /api/deception/releases` | viewer | 最近 200 个引擎版本（`server/internal/api/deception.go:84`） |
| `POST /api/deception/releases` | admin | `contract.Release`；256 KiB 严格 JSON；201（`server/internal/api/deception.go:98-137`） |
| `POST /api/deception/releases/{id}/disable` | admin | 停用版本并拒绝后续运行认证；204（`server/internal/api/deception.go:138-168`） |
| `/api/deception-runtime/` | 欺骗引擎 | 由 Unix socket 权限保护的引擎控制通道，`publicMux` 免 cookie 挂载；含 `/engine/finished` 等（`server/main.go:1628`、`server/internal/api/deception_host.go:84`） |

## 集成管理（控制台侧）

外部系统集成管理的身份与 Token 在 `/api/system-integrations*`（admin），响应使用集成 JSON 错误体。详见 [外部系统集成](integrations.md)。

| 方法 路径 | 最低角色 | 说明 |
|---|---|---|
| `GET /api/links` | admin | 产品、组、能力状态（回查能力另附只读 `activityStatus`/`activityCheckedAt`/`activityError`）、最近活动、24 小时次数、令牌到期与未使用的接入码编号（`server/internal/api/link_status.go:104`） |
| `POST /api/links` | admin | 登记 `{product,name,groupId,alertIntegrationId?,executorId?,trafficSourceId?}`，引用必须同组且未被占用。执行器编号用执行身份的集成编号 |
| `DELETE /api/links/{id}` | admin | 只删除登记，保留配置与令牌 |
| `POST /api/links/codes` | admin | `{product,groupId,name,capabilities,assetId?,linkId?}`，重接指定 linkId，首次执行指定 assetId。201 仅本次返回接入码 |
| `DELETE /api/links/codes/{id}` | admin | 作废未用接入码 |
| `POST /api/links/{id}/check` | admin | 检查并返回该对接各能力状态 |
| `GET /api/containments/addresses/{ip}` | viewer | 按组返回地址归属、历史、证据和其他组处置数量 |
| `GET /api/system-integrations` | admin | 集成列表（含授权组、scope、解析回写设置）；能写事件的集成另带 `connector: {lastUsedAt,alerts24h,lastAlertAt}`（`server/internal/api/connectoractivity.go:61`）（`server/internal/api/integrations.go:119`） |
| `POST /api/system-integrations` | admin | 新建集成，64 KiB 严格 JSON；201（`server/internal/api/integrations.go:267`） |
| `PUT /api/system-integrations/{id}` | admin | 更新集成，权限版本递增；配了执行器时换组或去掉 `actions:execute` 返回 409（`server/internal/api/integrations.go:268`） |
| `GET /api/system-integrations/{id}/tokens` | admin | Token 列表（不返明文）（`server/internal/api/integrations.go:269`） |
| `POST /api/system-integrations/{id}/tokens` | admin | `{days(默认 90，1–365),scopes[]}`；scope 须在集成授权内；`HOST_CREDENTIAL_KEY` 未配 409；201 仅此次返回 `oxi_...`（`server/internal/api/integrations.go:287-339`） |
| `DELETE /api/system-integrations/{id}/tokens/{tokenId}` | admin | 吊销 Token（`server/internal/api/integrations.go:340`） |
| `GET /api/system-integrations/outbound-allow` | admin | Webhook 内网放行清单与是否被 `INTEGRATION_WEBHOOK_ALLOW` 锁定（`server/internal/api/integrations.go:390`） |
| `PUT /api/system-integrations/outbound-allow` | admin | `{entries[]}`；锁定时 409（`server/internal/api/integrations.go:397-427`） |
| `GET /api/system-integrations/{id}/deliveries` | admin | 订阅投递记录；筛选 `status/subscriptionId/from/to/limit/offset`（每键仅一次）；返回 `{items,total,limit,offset,truncated,summary{counts,oldestPendingAt}}`（`server/internal/api/integrationsubscriptions.go:339-442`） |
| `GET /api/system-integrations/{id}/deliveries/{deliveryId}/attempts` | admin | 最近 100 次尝试（`server/internal/api/integrationsubscriptions.go:443-474`） |
| `POST /api/system-integrations/{id}/deliveries/{deliveryId}/retry` | admin | 重试投递（`server/internal/api/integrationsubscriptions.go:475`） |
| `GET/POST/PUT/DELETE /api/system-integrations/{id}/subscriptions` | admin | 事件订阅配置（前端引用；实现见 `server/internal/api/integrationsubscriptions.go`） |
| `GET/POST /api/system-integrations/traffic-sources`、`PUT/DELETE /{id}`、`POST /{id}/test` | admin | [流量源管理与测试](integrations.md#12-从事件回查流量)（`server/internal/api/traffic_sources.go:34`） |
| `GET/POST /api/system-integrations/change-sources`、`PUT/DELETE /{id}`、`POST /{id}/sync` | admin | 见“变更记录” |
| `GET /api/executors`、`PUT/DELETE /api/executors/{集成 ID}` | admin | 外部执行器配置 `{assetId,alertIntegrationId,label,enabled}`，`alertIntegrationId` 省略即清空；列表另返回开关状态与平台公钥；有未结束的封锁时换主机、删除返回 409（`server/internal/api/executors.go:43`） |
| `GET/POST /api/gateways`、`PUT/DELETE /api/gateways/{id}` | admin | 网关封锁点 `{assetId,label,alertIntegrationIds,enabled,aiApprove,trustForwarded}`；行里带 `online` 与不能封的原因 `unavailable`（`off` / `disabled` / `offline` / `removed` / `no_lease`）；主机或探针集成不合要求 400，主机已是封锁点、还有未结束的封锁时换主机或删除 409（`server/internal/api/gateways.go:36`） |

## 外部系统只读 API

外部系统使用独立 Bearer 身份访问 `/api/integration/v1`（由 `publicMux` 免 cookie 挂载，`server/main.go:1623`），不共享浏览器会话；端点清单与 schema 以 [OpenAPI 契约](../openapi/integration-v1.yaml) 为准，设计细节见 [外部系统集成](integrations.md)。实现位于 `server/internal/integration`。

**认证与通用行为**：

- 凭据：`Authorization: Bearer oxi_<base64url>`；Token 哈希存库，须未吊销、未过期，所属集成启用且负责人用户存在（`server/internal/integration/service.go:204-225`）。
- 游标密钥由 `HOST_CREDENTIAL_KEY` 派生；未配置时整个集成 API 返回 `503 unavailable`（`server/main.go:1587-1594`、`server/internal/integration/service.go:193-196`）。
- 单请求超时 15 秒（`server/internal/integration/service.go:202`）；响应带 `X-Request-ID` 与 `Cache-Control: no-store`。
- 错误体：`{"error":{"code","message","requestId"}}`（`POST /events` 行校验失败另附 `error.lines`）；code 包括 `unauthorized`、`forbidden`、`not_found`、`invalid_argument`、`invalid_cursor`、`rate_limited`、`backpressure`、`not_enabled`、`payload_too_large`、`unavailable`（`server/internal/integration/service.go:167-169`、:186。
- Scope 集合：`assets:read`、`incidents:read`、`tickets:write`、`incidents:resolve`、`suricata:write`、`flows:write`、`av:write`、`events:write`、`intents:write`、`actions:execute`、`intel:read`；**集成与 Token 两者都须包含所需 scope**（`server/internal/integration/service.go:33-34`、:266。
- 限速：读/常规请求按集成令牌桶 20 令牌、每秒补 1；写请求 10 令牌、每 6 秒补 1；超限 429 并带 `Retry-After`（读 1s、写 6s）；`suricata:write`、`flows:write` 与 `av:write` 持续数据流不限速；`POST /events` 按节点和集成独立限速（`CONNECTOR_EVENTS_PER_MINUTE`，默认每分钟 30000 单位，下限 512）。读完正文即扣 `max(行数, ceil(字节数/2048))`，单批封顶 512，校验失败也扣。连接器队列积压超过 1000 条消息或 60 秒内无成功采样时返回 429 `backpressure`（`server/internal/integration/service.go:107-160`、`server/internal/integration/events.go`）。
- 授权组：Token 可见资产与事件限于集成被授予的组（`integration_groups`）；读列表用签名游标分页（`limit` 默认 100、1–500；`cursor` 绑定路径、查询、集成/Token ID、权限版本、scope 与组集合，有效期 1 小时，授权变化即失效）（`server/internal/integration/read.go:72-110`）。
- 写接口要求 `Idempotency-Key`（1–200 字节、无首尾空白与换行）、不接受查询参数、body 上限 16 KiB 且严格字段（`server/internal/integration/tickets.go:53-63`、:70-80）。

**端点**：

| 方法 路径 | 所需 scope | 说明 |
|---|---|---|
| `GET /api/integration/v1/assets` | `assets:read` | 授权组内资产分页，返回 `{items,hasMore,nextCursor,observedAt}`；支持 `limit`、`cursor`（`server/internal/integration/read.go:130-180`） |
| `GET /api/integration/v1/assets/{id}` | `assets:read` | 单资产（须在授权组）（`server/internal/integration/service.go:173`） |
| `GET /api/integration/v1/incidents` | `incidents:read` | 授权组内 incident 分页（`server/internal/integration/read.go:216`） |
| `GET /api/integration/v1/incidents/{id}` | `incidents:read` | 单 incident（`server/internal/integration/service.go:175`） |
| `PUT /api/integration/v1/incidents/{id}/tickets/{externalId}` | `tickets:write` | 回写外部工单 `{url,status,title}`；需 `Idempotency-Key`（`server/internal/integration/tickets.go`） |
| `POST /api/integration/v1/incidents/{id}/resolution` | `incidents:resolve` | 受控结果回写（`server/internal/integration/tickets.go`） |
| `POST /api/integration/v1/suricata/events` | `suricata:write` | 接收 Suricata EVE 告警入持久事件队列（`server/internal/integration/service.go:178`） |
| `POST /api/integration/v1/av/events` | `av:write` | 接收一条 AV 扫描结论入持久事件队列；单条 ≤256 KiB、恰好授权一个组、202（`server/internal/integration/service.go:179`、`:333-349`） |
| `GET /api/integration/v1/av/rules` | `av:write` | 下发全部启用 AV 规则（不按组过滤）；总内容 >4 MiB 返回 503（`server/internal/integration/service.go:180`、`server/internal/integration/avrules.go:15`） |
| `POST /api/integration/v1/flows/{source}/events` | `flows:write` | `source` 为 `ntopng` 或 `nprobe`；要求恰好授权一个组；body ≤256 KiB；202；队列不可用 503（`server/internal/integration/flows.go`） |
| `POST /api/integration/v1/events` | `events:write` | 通用 OCSF 1.10.0（2004/4001/4003）NDJSON 批次接入（≤500 条、≤1 MiB、单条 ≤64 KiB，投影后 ≤256 KiB，`evidences` 最多 32 组）；终身单组；受 `CONNECTOR_INGEST_ENABLED` 开关与 `CONNECTOR_EVENTS_PER_MINUTE` 每节点额度约束；整批校验与单条编码超队列上限均回 400（`error.lines` 含 `code`: `expired`/`clock_ahead`/`too_large`/`invalid`，最多 50 行），整批超 1 MiB 回 413，成功 202，积压/超速 429，未启用 503 `not_enabled`（`server/internal/integration/events.go`） |
| `GET /api/integration/v1/events/{id}` | `events:write` | 回查本集成提交的事件落库状态、归属资产角色及关联/折叠告警；不存在、未落库或属其他集成均返回 404（`server/internal/integration/events.go`） |
| `POST /api/integration/v1/intents` | `intents:write` | 集成身份登记运维意图；主机限于授权组；201 `{id,ref,startsAt,expiresAt,late}`（`server/internal/integration/intents.go`） |
| `POST /api/integration/v1/actions/claim` | `actions:execute` | 外部执行器取已批准的封锁与解封任务，最多 10 条，可长轮询 10 秒（`server/internal/integration/actions.go:50`） |
| `POST /api/integration/v1/actions/{id}/receipt` | `actions:execute` | 回报任务结果；重复提交幂等，结果不同 409（`server/internal/integration/actions.go:79`） |
| `GET /api/integration/v1/intel` | `intel:read` | 导出情报（JSON 或 CSV）：`format`、`kinds`、`sources`；强 ETag / 304，超过 10 万条 503；`blocked` 限授权组（`server/internal/integration/intelexport.go`，见 [情报导出](integrations.md#13-情报导出)） |

## 对接示例

以下示例假设服务端位于 `http://127.0.0.1:8080`（示例地址），使用 `curl` 与 cookie jar。

**1. 登录并查询当前用户**

```bash
curl -s -c cookie.txt -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"<ADMIN_PASSWORD>"}' \
  http://127.0.0.1:8080/api/login
curl -s -b cookie.txt http://127.0.0.1:8080/api/me
```

**2. 检索事件（带覆盖度与游标）**

```bash
curl -s -b cookie.txt \
  'http://127.0.0.1:8080/api/events?from=2026-12-15T00:00:00Z&to=2026-12-16T00:00:00Z&q=192.0.2.10&limit=100'
# 下一页：把上一页 nextCursor 原样放入 cursor，其余条件保持一致
curl -s -b cookie.txt \
  'http://127.0.0.1:8080/api/events?from=2026-12-15T00:00:00Z&to=2026-12-16T00:00:00Z&q=192.0.2.10&limit=100&cursor=<nextCursor>'
```

**3. 批量导入威胁情报（admin）**

```bash
curl -s -b cookie.txt -H 'Content-Type: application/json' \
  -d '{"text":"203.0.113.5\nbad.example\n# 注释行","source":"soc-list","severity":4,"expiresInDays":30,"replace":true}' \
  http://127.0.0.1:8080/api/intel/import
# -> {"imported":2,"updated":0,"skipped":0,"revoked":0}
```

**4. 导出资产清单**

```bash
curl -s -b cookie.txt -H 'Content-Type: application/json' \
  -d '{"format":"csv","selection":{"mode":"filter","groupId":"<group-uuid>","q":"web"}}' \
  -o assets.csv http://127.0.0.1:8080/api/assets/export
# 勾选模式：{"format":"json","selection":{"mode":"ids","ids":["<asset-uuid-1>","<asset-uuid-2>"]}}
```

**5. 外部集成：创建集成、签发 Token、读取资产**

```bash
# 控制台 admin 创建集成与 Token（需 HOST_CREDENTIAL_KEY）
curl -s -b cookie.txt -H 'Content-Type: application/json' \
  -d '{"name":"ticket-sync","purpose":"工单同步","ownerId":"<user-uuid>","enabled":true,"scopes":["assets:read","incidents:read","tickets:write"],"groupIds":["<group-uuid>"]}' \
  http://127.0.0.1:8080/api/system-integrations
curl -s -b cookie.txt -H 'Content-Type: application/json' \
  -d '{"days":90,"scopes":["assets:read","incidents:read","tickets:write"]}' \
  http://127.0.0.1:8080/api/system-integrations/<integration-id>/tokens
# 外部系统使用 Bearer Token
curl -s -H 'Authorization: Bearer oxi_<token>' \
  'http://127.0.0.1:8080/api/integration/v1/assets?limit=100'
curl -s -H 'Authorization: Bearer oxi_<token>' \
  -H 'Idempotency-Key: 7b1c...' -H 'Content-Type: application/json' \
  -X PUT -d '{"url":"https://tickets.example/INC-1","status":"open","title":"Incident"}' \
  http://127.0.0.1:8080/api/integration/v1/incidents/<incident-id>/tickets/INC-1
```

## 失败策略、边界与已知限制

- **控制台错误体非 JSON**：绝大多数 `/api/*` 用 `http.Error` 返回纯文本；对接方应按 `Content-Type` 分支处理，只有集成管理/外部 API 使用 JSON 错误体。
- **作用域外读隐藏存在性**：非 admin 读作用域外对象返回 404，写操作返回 403；全局 admin 不受组作用域限制（`server/internal/api/scope.go`）。
- **minRole 与 handler 双层校验**：多个写接口在 minRole 只要求 `viewer`/`analyst`，真正门槛在 handler（组 admin、平台 admin、发起人本人），改权限时需同时看 `server/internal/auth/auth.go:47-125` 与对应 handler。
- **GET 的 405 缺口**：前缀挂载的 handler（如 custom-rules、containments、system-integrations、ssh-keys、facts/intents 等）自行按方法分派，方法不支持时行为取决于 handler；精确方法路由由 `ServeMux` 返回 405。
- **分页风格不统一**：incidents/findings 用 `limit/offset + X-Total-Count`，events 用签名/不透明游标与响应体 `coverage`，commands/containments 用 `page/pageSize`，集成 API 用 HMAC 游标；对接方需按端点分别处理。
- **请求体上限逐接口设定**：未设 `MaxBytesReader` 的接口依赖 Go HTTP 默认与业务校验；大文本接口（AI 策略、Skill、自定义规则上传、host-import）有显式上限。
- **事件检索覆盖度**：关键词 `q` 不搜索冷块（`keyword_not_searched`），热表关键词检索超时有 `hot_keyword_degraded`，冷读默认关闭（`EVENT_ARCHIVE_READ=1` 才启用）；冷块损坏返回 500 而非部分结果（`server/internal/api/events.go:30-50`、:262-350）。
- **AI 相关接口依赖运行时/模型**：未启用 Pi 时 `agent-sessions` 写入、copilot、fork-copilot 返回 503；未配置模型时事件解读返回 503；`/api/ai/events` 在运行时未启用时 503（`server/internal/api/events.go` 之外见 `server/internal/api/eventai.go:134`、`server/internal/api/ai_observability.go:47`）。
- **诱饵全局开关**：关闭时管理面 404（`GateDeception`），`/api/deception/config` 仍可读；欺骗引擎控制通道走 Unix socket 免 cookie（`server/internal/api/deception_config.go:14-30`、`server/main.go:455-459`）。
- **集成 API 依赖主密钥**：`HOST_CREDENTIAL_KEY` 未配置时 `/api/integration/v1` 返回 503，控制台签发 Token 返回 409；限速状态在进程内，重启清零（`server/internal/integration/service.go:107-160`、:190-193）。
- **批量原子性**：incident 批量结案整批同事务；findings 批量先查全部存在性与组权限；导出在可重复读事务中取快照并限 10000 条 / 30 秒（`server/internal/api/incidentbatch.go:219-301`、`server/internal/api/findings.go:173-215`、`server/internal/api/assetexport.go:134-160`）。
- **（未验证）**：`GET/PUT /api/settings/repair-policy` 的具体方法与请求体、规则启停之外（`PUT /api/rules/{id}/enabled` 已有）的规则接口细节、`GET/POST/PUT/DELETE /api/system-integrations/{id}/subscriptions` 的完整字段、部分诱饵写接口的组角色校验层级，本次未逐行读取对应 handler，以源码为准。

## 源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/auth/auth.go` | 登录/登出/me、cookie 会话、minRole 表、Bootstrap、角色等级 |
| `server/internal/auth/csrf.go` | 跨源写请求保护（CrossOriginProtection + TRUSTED_ORIGINS） |
| `server/internal/auth/throttle.go` | 登录失败指数退避（内存） |
| `server/internal/api/api.go` | 路由总装、incident 列表/详情/结案/批量、资产列表与导出入口 |
| `server/internal/api/scope.go` | 组作用域与可见性判定（scopeOf/requireScope/deny） |
| `server/internal/api/stats.go` | 总览统计与 24h 趋势 |
| `server/internal/api/events.go` | `/api/events` 热表+冷归档合流检索、覆盖度、游标 |
| `server/internal/api/eventai.go` | 事件关联与 AI 解读（aijob） |
| `server/internal/api/telemetry.go` | 匿名遥测设置 `GET/PUT /api/settings/telemetry`、`preview`、`upload-now`、`forget` 与同意审计（详见 [匿名使用遥测](telemetry.md)） |
| `server/internal/api/incidentbatch.go` | incident 归并视图与批量结案 |
| `server/internal/api/processtree.go` | incident 进程树 |
| `server/internal/api/triageruns.go` | 研判运行记录分页 |
| `server/internal/api/report.go`、`reportrender.go`、`reportreads.go` | incident Markdown 报告、Agent 报告 HTML/PDF 渲染、已读标记 |
| `server/internal/api/findings.go`、`finding_decisions.go` | 运维待办列表/状态/批量、执行委托决定 |
| `server/internal/api/groups.go` | 组 CRUD、成员与资产归属、通用 getByPath/withTx |
| `server/internal/api/contacts.go` | 联系人与资产元数据 |
| `server/internal/api/assetexport.go`、`assetretire.go`、`assetuninstall.go` | 资产导出、下线/恢复/停机保留、卸载 agent |
| `server/internal/api/agentconfig.go` | 资产采集配置读写 |
| `server/internal/api/assetmap.go` | 资产图谱、攻击面、区域、画像、响应等级、AI 标注 |
| `server/internal/api/vulns.go` | 单资产漏洞报告与汇总 |
| `server/internal/api/changerecords.go` | 变更记录源管理与资产关联查询 |
| `server/internal/api/identities.go`、`identity.go`、`identity_candidates.go`、`identity_directories.go`、`identity_local_candidates.go`、`identity_merge.go`、`local_accounts.go` | 身份列表/候选/合并、来源观察、目录同步查询、本地账号快照 |
| `server/internal/api/sshkeys.go` | SSH 密钥盘点、认领、移除提议 |
| `server/internal/api/rules.go`、`customrules.go`、`customrules_import.go` | 规则列表/启停/回测、自定义规则 CRUD/校验/导入 |
| `server/internal/api/attack.go` | ATT&CK 覆盖矩阵 |
| `server/internal/api/intel.go`、`intelfeeds.go`、`threatbook.go`、`vtlookup.go` | 情报 CRUD/批量导入/来源（含 `fuzzy`）、订阅源、微步查询、VT 文件查询 |
| `server/internal/api/avrules.go` | 平台 AV 规则 CRUD、校验与审计 |
| `server/internal/api/suppressions.go` | 抑制列表/创建/启停/评审/删除 |
| `server/internal/api/trustedsources.go` | 已知自动化来源 CRUD、撤销、候选诊断 |
| `server/internal/api/commands.go`、`command_verification.go` | 响应指令下发/列表/详情、效果复核记录 |
| `server/internal/api/containments.go` | 自主响应记录、状态、配置、解除、批准/驳回 |
| `server/internal/api/commandpolicy.go` | 组命令名单与审批（requireGroup 实现） |
| `server/internal/api/settings.go`、`accuracy.go`、`ai_knowledge.go` | 通知/AI 设置、用量、准确度、L1' 策略与 Skill 管理 |
| `server/internal/api/ai_observability.go`、`ai_revisions.go` | AI 实时遥测/SSE/Trace/产物、研判版本、Copilot 会话分叉与重置 |
| `server/internal/api/agentsessions.go` | Copilot/任务会话、消息 SSE、steer、交互回复、TaskBoard、产物、取消、报告列表 |
| `server/internal/api/tasks.go`、`taskcalendar.go` | 预设任务列表/组开关/全局启停/运行/日历 |
| `server/internal/api/memories.go` | 组内长期记忆 CRUD |
| `server/internal/api/control.go`、`standing_rules.go`、`questions.go` | 权威事实、运维意图、常设规矩、待答问题 |
| `server/internal/api/users.go`、`auditchain.go`、`setup.go`、`notifyhealth.go`、`ingestion.go` | 用户、审计列表/链、安装协议与引导、通知健康、syslog 状态 |
| `server/internal/api/enrolltokens.go`、`hostimport.go`、`hostimport_ai.go`、`agentconfig.go` | 接入令牌、host-import 预览/提交/凭据/SSH 纳管/AI 解析、agent 配置 |
| `server/internal/api/decoys.go`、`decoyinstall.go`、`decoylease.go`、`decoyreview.go`、`decoyruntime.go`、`deception.go`、`deception_config.go`、`deception_host.go` | SSH/多载体诱饵登记、远程安装、运行时令牌与租约、观察复核、引擎版本、全局开关与控制通道 |
| `server/internal/api/integrations.go`、`integrationsubscriptions.go`、`externaltickets.go` | 集成与 Token 管理、外发白名单、订阅投递与重试、incident 关联工单 |
| `server/internal/integration/*.go` | 外部集成 API：认证、scope、限流、游标分页、资产/incident 读取、工单回写、Suricata/flow 接入、意图登记 |
| `server/internal/feishuapproval/api.go` | 飞书审批状态、配置、绑定与测试路由 |
| `server/main.go` | 路由总装、publicMux、独立 handler 挂载、集成/飞书/repair/SQL 路由 |
| `web/src/api.ts` | 控制台 API 客户端封装（cookie、X-Total-Count/X-Truncated、401 处理、各域请求函数） |
