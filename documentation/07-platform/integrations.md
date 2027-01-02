# 外部系统集成

本页说明 OpenXDR 面向外部系统的集成面：浏览器侧资产导出、机器身份（集成与 Token）、`/api/integration/v1` 只读/写入接口、事件订阅与可靠投递、外部工单与状态回写、运维意图登记、出站白名单，以及 ntopng / nProbe 流量与 Suricata EVE 的标签式接入。源码入口为 `server/internal/integration/`、`server/internal/flowinput/`、`server/internal/api/integrations.go`、`server/internal/api/integrationsubscriptions.go`、`server/internal/api/assetexport.go` 与 `server/internal/incidentstate/`。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[REST API 参考](api.md)、[部署与使用手册](../deployment.md#外部系统集成-api)、[事件模型](../01-overview/events.md)、[Suricata EVE 告警接入](../02-collection/suricata.md)、[自治总控](../04-ai/autonomy-controller.md)、[集群与可观测性](cluster.md)。

## 1. 总览与阶段 A/B/C 状态

设计稿把集成能力拆成 A/B/C 三阶段。按 v0.7.0 源码核实的状态如下（[09-history/open-integrations-design.md](../09-history/open-integrations-design.md) 的"未提交、未部署、未连接厂商生产工单系统"已过时）：

| 阶段 | 能力 | 代码状态（已核实） | 部署/验证边界 |
|---|---|---|---|
| A 资产导出 | `POST /api/assets/export`，CSV / JSON，筛选或勾选，服务端重新授权与审计 | 已实现：`server/internal/api/assetexport.go:100`、`server/internal/api/api.go:190`、`server/internal/auth/auth.go:49`、`web/src/components/ExportAssetsModal.tsx:7` | 同步上限 10,000 条、32 MiB、30 秒；无异步任务（未部署到厂商生产验证） |
| B 集成 API | 集成身份、Token、按组授权、`/api/integration/v1` 只读接口、OpenAPI | 已实现：`server/internal/integration/service.go:170`、`server/internal/api/integrations.go:115`、`documentation/openapi/integration-v1.yaml` | 另含 `flows:write`、`suricata:write`、`av:write`、`events:write`、`intents:write`（超出设计稿 B 的首期范围，已随 v0.7.0 实现） |
| C 事件工单联动 | 事务发件箱、多目标订阅、重试/租约、外部工单、受控回写、重放 | 已实现：`server/internal/integration/worker.go:37`、`server/internal/integration/tickets.go:193`、`server/internal/api/integrationsubscriptions.go:87` | 只提供通用契约，无厂商内置连接器、无可视化工作流；未连接真实厂商生产工单系统（未验证） |

与设计稿相比，当前实现新增了 `flows:write`（ntopng / nProbe 流量）与 `intents:write`（运维意图登记），并把 Suricata EVE 接入并入同一身份体系；`incident` 状态新增 `authorized` 枚举（见 `CHANGELOG.md:101`、`CHANGELOG.md:118`）。阶段 C 的"集成 API 默认关闭"闸门已简化为：控制台里全局管理员启用集成并签发有效 Token，无额外全局开关（`server/main.go:1586`）；但 `HOST_CREDENTIAL_KEY` 未配置时整个集成 API 返回 503、不能签发 Token 或建订阅。

## 2. 集成身份与 Token

### 2.1 身份模型

- 集成独立于 `users`：`integrations` 表存名称（≤100 字）、用途（≤1000 字）、负责人 `owner_id`、`enabled`（默认 false）、`scopes`、`permission_version`（默认 1，每次修改 +1）、回写策略（`resolution_enabled`、`allowed_resolutions`、`allow_malicious_false_positive`），见 `server/ent/schema/integration.go:11`。
- 负责人只用于联系与追责，不继承其权限；删除用户时若仍有启用中的集成负责，返回 409"请先转交或停用该用户负责的系统集成"（`server/internal/api/users.go:108`）。
- 授权组存 `integration_groups`（`integration_id + group_id` 唯一）；空集合表示没有任何资源权限，不表示全部组。集成不开放未分组资源，也没有全局 admin scope（`server/ent/schema/integration.go:26`）。
- 有效权限 = 集成启用 + Token 未吊销未过期 + 集成与 Token 都含所需 scope + 资源处于当前授权组；资源范围每次请求实时查库（`server/internal/integration/service.go:204`、:266、:285）。

### 2.2 Scope 与限制

`server/internal/integration/service.go:34` 定义全部允许的 scope：

| Scope | 接口 | 说明 |
|---|---|---|
| `assets:read` | `GET /assets`、`GET /assets/{id}` | 资产白名单字段 + 选配 `resources` |
| `incidents:read` | `GET /incidents`、`GET /incidents/{id}`、事件订阅 | 订阅还要求集成含此 scope（`server/internal/api/integrationsubscriptions.go:137`） |
| `tickets:write` | `PUT /incidents/{id}/tickets/{externalId}` | 只能操作本集成的工单 |
| `incidents:resolve` | `POST /incidents/{id}/resolution` | 还须管理员开启 `resolutionEnabled` 并在 `allowedResolutions` 列出该状态 |
| `suricata:write` | `POST /suricata/events` | 集成须恰好授权一个组 |
| `flows:write` | `POST /flows/{source}/events` | 集成须恰好授权一个组；`source` 仅 `ntopng` / `nprobe` |
| `av:write` | `POST /av/events`、`GET /av/rules` | AV 扫描结论写入须恰好授权一个组；规则下发只要求 scope（见 [文件检测与 AV](../03-detection/av.md)） |
| `events:write` | `POST /events`、`GET /events/{id}` | 通用 OCSF 1.10.0 连接器事件写入与状态回查；集成终身绑定恰好一个组，建后不可改组 |
| `intents:write` | `POST /intents` | 登记运维意图 |
| `actions:execute` | `POST /actions/claim`、`POST /actions/{id}/receipt` | 外部执行器取封锁任务、报结果；集成须恰好授权一个组，且不能同时有任何 `*:write` 或 `incidents:resolve`（见 [§14](#14-外部执行器取封锁任务)） |
| `intel:read` | `GET /intel` | 导出威胁情报；情报库是全局的，正在封锁的地址只给授权组的（见 [§13](#13-情报导出)） |

`ValidScopes` 要求非空、无重复、全部在白名单内（`server/internal/integration/service.go:45`）。管理员保存集成时另有限制：`resolutionEnabled` 必须同时含 `incidents:resolve` 且有允许状态（`server/internal/api/integrations.go:436`）；含 `suricata:write`、`flows:write`、`events:write` 或 `av:write` 的集成必须恰好授权 1 个组（`server/internal/api/integrations.go:447`）；含 `events:write` 或曾签发过 `events:write` 令牌的集成禁止更改授权组（写过连接器事件的集成必然签发过）（返回 `409 conflict`，换组须新建集成，`server/internal/api/integrations.go:97-111`、`:215-233`）。

### 2.3 Token 生命周期

- 创建：`POST /api/system-integrations/{id}/tokens`（`server/internal/api/integrations.go:287`）。`days` 默认 90（0 省略时），范围 1–365；`scopes` 必须是集成 scope 的子集。明文 `"oxi_" + base64.RawURLEncoding(32 字节随机)`（:465），数据库只存 SHA-256 摘要 `token_hash` 与展示前缀 `prefix`（前 12 字符，:466），明文仅在创建响应返回一次。
- 校验：`Authorization: Bearer oxi_…`，长度 ≤256（`server/internal/integration/service.go:197`）；查 `token_hash` 唯一、未吊销、未过期；集成须启用、负责人用户存在（:219）。Token 不放 URL。
- 吊销：`DELETE /api/system-integrations/{id}/tokens/{tokenId}` 置 `revoked=true`，返回 204（`server/internal/api/integrations.go:340`）。轮换 = 签第二枚 → 切换 → 吊销旧枚，不自动续期。
- 使用元数据：`last_used_at`、`last_remote_addr`，每 ≥1 分钟最多更新一次（`server/internal/integration/service.go:305`）。
- 未配 `HOST_CREDENTIAL_KEY` 时签发 Token 返回 409"签发的 Token 无法使用"（`server/internal/api/integrations.go:306`）。

### 2.4 管理端 API（仅全局 admin）

`server/internal/api/integrations.go:372-382` 的中间件要求 cookie 会话角色为 `admin`；`/api/system-integrations*` 也在 `server/internal/auth/auth.go:51` 要求 admin。路由挂在 `server/internal/api/links.go:59`。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/system-integrations` | 列表（含授权组）；能写事件的集成带令牌最近使用、近 24 小时告警数与最近告警时间 |
| POST / PUT | `/api/system-integrations`、`/api/system-integrations/{id}` | 新建 / 修改；审计 `integration_saved`；修改 `permission_version +1` |
| GET / POST | `/api/system-integrations/{id}/tokens` | 列出 / 签发 Token（审计 `integration_token_created`） |
| DELETE | `/api/system-integrations/{id}/tokens/{tokenId}` | 吊销（审计 `integration_token_revoked`） |
| GET / PUT | `/api/system-integrations/outbound-allow` | 读取 / 保存内网出站放行清单（审计 `integration_outbound_allow`） |
| GET / POST | `/api/system-integrations/{id}/subscriptions` | 列出 / 新建订阅 |
| PUT / DELETE | `/api/system-integrations/{id}/subscriptions/{subscriptionId}` | 修改 / 删除订阅（`cancelled_scope` 未发投递） |
| POST | `/api/system-integrations/{id}/subscriptions/{subscriptionId}/rotate` | 轮换签名密钥（须先暂停） |
| POST | `/api/system-integrations/{id}/subscriptions/{subscriptionId}/test` | 发送 `integration.test` 测试消息（须启用） |
| GET | `/api/system-integrations/{id}/deliveries` | 投递列表，状态/订阅/时间筛选，limit 1–200、offset ≤100000 |
| GET | `/api/system-integrations/{id}/deliveries/{deliveryId}/attempts` | 单投递最近 100 次尝试 |
| POST | `/api/system-integrations/{id}/deliveries/{deliveryId}/retry` | 仅 `dead` 且原消息仍在时可重放 |

浏览器入口为 `web/src/pages/LinksPage.tsx`，高级设置见 `web/src/pages/IntegrationsPage.tsx`（路由 `/integrations`，`web/src/App.tsx:124`）与 `web/src/components/IntegrationSubscriptions.tsx`。审计 actor 为操作人用户；集成 API 的写操作 actor 为 `integration:<集成 UUID>`。

### 2.5 产品对接与换令牌

全局管理员在「系统管理 → 产品对接」查看每个产品和网关。原有的集成身份、令牌、订阅、执行器和流量源等配置都在「高级设置」中。

1. **已有配置**可选「登记为产品对接」，选择产品、资产组和同组未占用的配置。登记和移除登记都保留配置与令牌。
2. **首次接入**选「接入产品」，填写名称并勾选能力。复制接入码到产品端。弹窗显示剩余时间，关闭后无法再查看。未兑换的码可以在列表中作废。
3. **重新接入**从产品卡进入，仅勾选本次要增加或换令牌的能力。回查显示「待确认」时，点「核对回查源」，核实地址和证书配置后测试、启用。

[浅色界面](../images/screenshots/links-zh.png) · [深色界面](../images/screenshots/links-en.png)

管理员在通知设置的 `LinkBase` 填写控制台 HTTPS 源。未保存设置时取 `WEBHOOK_LINK_BASE`。不能带路径、凭据、查询参数或片段。没有可用地址时不签发接入码，处置查询和签名载荷省略链接。主机安装用的 `ENROLL_PUBLIC_URL` 不参与计算。

- 同组每类产品一个对接。WAF 可选告警上报和封锁执行，网络探针可选告警上报、情报接收、流量回查。首次接入封锁执行要指定同组在管主机并配置签名密钥。上报和执行都已接入时，平台自动补上告警来源，已有手工来源保持不变。若组内已有执行器或回查源，请先登记。上报与执行分用独立身份和令牌。新执行器启用，AI 审批默认关，全局响应开关仍生效。
- 管理员生成的接入码只返回一次。四段依次为 `oxl1`、预览头、UUID 和 32 字节随机数，以点分隔。头和随机数采用无填充 base64url。头为 JSON，`u` 是平台源，`p` 是产品类型，`c` 是能力列表。产品确认类型和地址后，用 HTTPS 校验证书，不跟随重定向。头只供预览，实际授权由平台查库。
- 接入码有效 15 分钟，密钥仅存 SHA-256 摘要，错五次作废。每个来源地址在每节点一分钟内最多兑换 20 次。成功时在同一事务中签发 365 天令牌、绑定资源、核销并写审计。响应丢失须重新签发接入码。重接只轮换所选权限，混合令牌保留其他权限。执行器与 AI 审批设置保持不变。
- 回查源的令牌经 Vault 加密。新源或地址、CA 有变时须核对后手动启用，平台不会自动连接待确认的来源，管理员可在高级设置中主动测试。重接地址与 CA 未变时保留启用状态。未提交回查配置时返回 `skipped`，只选了回查则返回 400 并保留接入码。
- 对接卡按分钟汇总最近 24 小时的活动，上报计接收行数（重投也计），封锁计实际领取的任务数，最近联系取执行器在线时间。回查只计成功次数，情报只显示最近拉取时间。检查连接只对已启用且全局允许的回查源发起测试，其余能力检查授权与最近通信。

删除组时一并删除对接登记并作废未用码。入口见 `server/internal/api/links.go:68` 和 `server/internal/api/link_exchange.go:77`。管理接口见 [REST API 参考](api.md)。

## 3. `/api/integration/v1` 全端点

挂载于 `publicMux`（`server/main.go:1623`），不走 cookie 中间件，也不接受 cookie（`server/internal/integration/service.go:170`）。除接入码兑换外，认证链为 `HOST_CREDENTIAL_KEY` 存在 → `CursorKey` ≥32 字节 → `Bearer oxi_` → Token/集成/负责人 → 路由所需 scope → 限流 → 组授权。每次请求 15 秒超时（:199）；响应带 `X-Request-ID`、`Cache-Control: no-store`。

### 3.1 端点表

| 方法与路径（相对 `/api/integration/v1`） | Scope | 请求 | 成功响应 |
|---|---|---|---|
| `GET /assets` | `assets:read` | `q`（≤1000，主机名忽略大小写或 IP 子串）、`groupId`（UUID）、`limit`（1–500，默认 100）、`cursor` | 200 `{items, hasMore, nextCursor, observedAt}` |
| `GET /assets/{id}` | `assets:read` | — | 200 资产 DTO |
| `GET /incidents` | `incidents:read` | `status`（`open/triaged/closed/authorized/false_positive`）、`createdFrom`、`createdTo`（RFC3339Nano，`createdTo` 不含）、`limit`、`cursor` | 200 分页 |
| `GET /incidents/{id}` | `incidents:read` | — | 200 事件摘要 |
| `PUT /incidents/{id}/tickets/{externalId}` | `tickets:write` | `Idempotency-Key` 必填；体 `{url,status,title}` | 200 更新 / 201 新建 |
| `POST /incidents/{id}/resolution` | `incidents:resolve` | `Idempotency-Key` 必填；体 `{externalId,expectedRevision,status,note,operator,confirmMalicious}` | 200 `{incidentId,revision,status}` |
| `POST /suricata/events` | `suricata:write` | 单条 EVE `alert` JSON（≤256 KiB） | 202 |
| `POST /flows/{source}/events` | `flows:write` | 单条 ntopng/nProbe JSON（≤256 KiB） | 202 |
| `POST /av/events` | `av:write` | 单条 AV 扫描结论 JSON（≤256 KiB；`engine/verdict/signature/file/asset/scanner/detail`，见 [文件检测与 AV](../03-detection/av.md)） | 202 |
| `GET /av/rules` | `av:write` | 无请求体；集成不必恰好授权一个组 | 200 `{rules:[{engine,name,version,sha256,content,updatedAt}], generatedAt}`（仅启用规则；启用规则总内容 >4 MiB 返回 503，`server/internal/integration/avrules.go:36`） |
| `POST /link` | 一次性接入码 | `{code,product,version,name,lookup?}` | 200 平台源、组、授权、可选执行器和回查状态 |
| `POST /events/dispositions` | `events:write` | `{ids}`，1–200 个上报编号 | 200 逐项返回入库、告警、事件和封锁状态 |
| `POST /events` | `events:write` | OCSF 1.10.0 NDJSON 批次（1–500 条，≤1 MiB，单条 ≤64 KiB，投影后 ≤256 KiB；受 `CONNECTOR_INGEST_ENABLED` 开关控制） | 202 `{events:[{line,id,unmapped}]}` |
| `GET /events/{id}` | `events:write` | 按本集成提交返回的事件 UUID 查询落库与关联告警状态 | 200 `{id,status,time,classUid,assetId,assetRole,alerts}` |
| `POST /intents` | `intents:write` | `facts.IntentBody`（≤16 KiB） | 201 `{id,ref,startsAt,expiresAt,late}` |
| `POST /actions/claim` | `actions:execute` | `{"wait":0–10}` | 200 `{actions:[{payload,signature}]}`，最多 10 条，没有就是空数组 |
| `POST /actions/{id}/receipt` | `actions:execute` | `{outcome,code,detail,expiresAt}` | 200 |
| `GET /intel` | `intel:read` | `format`（`json` 默认 / `csv`）、`kinds`、`sources`、`If-None-Match`（见 [§13](#13-情报导出)） | 200 JSON 或 CSV / 304 |

路由注册见 `server/internal/integration/service.go:172-185`（`av/events` 与 `av/rules` 在 `:178-179`），兜底 404 在 `:187`。未知路径或方法返回 404 `not_found`（`:266-269`）。

处置查询（`server/internal/integration/dispositions.go:44`）只认当前身份和组。未入库、仍排队、其他来源统一返回 `not_found`。跨组事件不显示。误报和已授权事件返回 `benign`，其他事件按研判结果显示。按本条告警的来源地址取同组生效中的封锁，其次取最近一条。拒绝只返回原因码。建议每分钟只查一次，优先查询近一天未结束的记录。

### 3.2 认证、限流与错误

- 限流按集成 ID 每节点内存令牌桶，重启清零、集群总量随节点数增加（`server/internal/integration/service.go:107`、:133）：所有常规调用 20 令牌突发、每秒补 1（即 60 次/分钟），429 带 `Retry-After: 1`；非 GET 另限 10 令牌、每 6 秒补 1，429 带 `Retry-After: 6`（:278-284）。`suricata:write`、`flows:write` 与 `av:write` 属于持续数据流，不受人工限流（:271）。`POST /events` 不走请求数限流，改为每节点每集成的独立令牌桶（`CONNECTOR_EVENTS_PER_MINUTE`，每分钟默认 30000 单位，下限 512，运行参数热生效）。读完正文、解析前扣 `max(行数, ceil(字节数/2048))`，末尾换行不另计一行，单批上限 512，无效批次也扣（`server/internal/integration/events.go:133-167`、`server/internal/integration/events.go:201-210`）；连接器事件走独立的队列通道，与 agent 等第一方采集互不排队；配置了 NATS 且这条通道积压超过 `DefaultConnectorBacklogLimit`（1000 条消息，每条最多 64 个事件，`server/internal/integration/events.go:29-30`）或最近 60 秒没有成功采样时返回 `429 backpressure`（带 `Retry-After: 10`）。启动后若还没采过样，首次请求先采一次（`server/internal/eventbus/bus.go:60-76`）。单机直连不触发队列背压。拒绝计数导出 `openxdr_integration_rate_limited_total{kind="all"|"write"|"events"|"backpressure"}`（:31）。
- 统一错误 `{error:{code,message,requestId}}`（`server/internal/integration/service.go:167`）；`POST /events` 校验失败时附加 `error.lines=[{code,line,field?,message}]`（最多 50 行，其中 `code` 取 `expired`/`clock_ahead`/`too_large`/`invalid`）。错误码：`invalid_argument`、`invalid_cursor`、`unauthorized`、`forbidden`、`not_found`、`conflict`、`idempotency_conflict`、`payload_too_large`、`rate_limited`、`backpressure`、`not_enabled`、`unavailable`、`locked`、`invalid_request`。
- 状态码：400 参数/游标；401 凭据无效/集成停用/负责人不可用；403 缺 scope 或权限变化；404 不存在或不在授权组（两者同一应答，不给范围外行加锁，见 `server/internal/integration/tickets.go:102`）；409 幂等或版本冲突；413 超 256 KiB（`POST /events` 为 1 MiB）；429 限流或队列积压；503 未配置主密钥、认证/查询/队列不可用，或连接器接入未启用。

- `actions:execute` 的两个接口只受所有常规调用那个令牌桶限制，不走非 GET 的小额度：一批任务会连着回最多 10 条回执（`server/internal/integration/service.go:285`）。

### 3.3 分页与游标

- 查询参数白名单严格：未知参数或重复参数 400（`server/internal/integration/read.go:70`）。`limit` 默认 100、范围 1–500。
- 响应固定 `{items, hasMore, nextCursor, observedAt}`（`:99`）；`nextCursor` 在无下一页时为 `null`。按不可变 UUID 升序 `ID > after` 翻页（`server/internal/integration/read.go:148`、:234）。
- 游标是 HMAC-SHA256 签名的 `base64url(json).base64url(mac)`，内容 `{after, binding, expires}`，有效期 1 小时（`server/internal/integration/read.go:26`、:102），长度 ≤2048（:39）。`binding` 绑定路径、除 `cursor` 外的全部查询参数、集成 ID、Token ID、`permission_version`、集成与 Token 的 scopes、排序后的授权组（:62）；任一变化即 `invalid_cursor`，要求重新分页。密钥由 `HOST_CREDENTIAL_KEY` 经 HKDF-SHA256 派生，用途 `"openxdr/integration-cursor/v1"`（`server/main.go:1590`）；更换主密钥只使 1 小时内旧游标失效。
- 列表读取的是每页当时状态，不是跨页一致性快照；无删除 tombstone，严格增量同步需调用方二次核对。

### 3.4 数据范围与 DTO

- 资产：`WHERE group_id IN (授权组)`（`server/internal/integration/read.go:130`）；DTO 字段 `id, hostname, os, osDisplay, ipAddrs, groupId, agentId, agentVersion, sensorVersion, firstSeen, lastSeen, sensorSeen, resources`（:108）。`resources` 来自 `hostres.ViewOf`（`server/internal/hostres/hostres.go:127`）：最新一份主机资源样本加 `stale`（超过 5 分钟为 true，`server/internal/hostres/hostres.go:24`），无样本为 `null`。
- 事件：`incidentScope` 要求事件**有告警**且**所有告警都归在授权组**（`server/internal/integration/read.go:188`；口径见 `server/internal/alertscope/scope.go:16-38`：有资产看资产当前的组，没有资产看告警自带的 `group_id`）；无告警或含未归属告警的事件不开放，跨组事件任一告警不在范围内即不可见。DTO 仅 `revision, id, createdAt, status, title, resolution, resolvedBy, resolvedAt`（:192），不含原始日志、进程命令行、事件图、AI 研判全文。
- 事件版本 `incidents.integration_revision`（`server/ent/schema/incident.go:28`，默认 0），由 `incidentstate.Record` 在业务事务内 `+1`（`server/internal/incidentstate/events.go:44`）；13 个包/文件调用 `incidentstate.Record`（correlate、triage、api、closurereview、suppressclose、attemptoutcome、assetretire、integration、decoyreview 等），覆盖人工、AI 与后台变更入口。

### 3.5 写接口事务与幂等

`writeTransaction`（`server/internal/integration/tickets.go:60`）统一处理 `PUT tickets` 与 `POST resolution`：

1. 校验 `Idempotency-Key` 必填、1–200 字节、无首尾空白与 CRLF（`:61-65`）；路径 ≤1024 且不接受查询参数（`:66-69`）。
2. 单事务内 `FOR UPDATE` 锁集成与 Token，复核启用、未吊销、未过期、scopes（`:90-93`）；锁事件前先判可见性，锁事件与关联资产后再判一次（`:102-108`、`:131-138`），挡住检查后移组；锁顺序为集成 → Token → 事件 → 资产（按 ID 升序）。
3. 以 `TokenHash(JSON(body))` 作请求摘要，按 `(integration_id, method, path, key)` 查幂等记录（`:143-156`）：未过期且摘要相同则直接回放原状态码与响应体；摘要不同返回 409 `idempotency_conflict`；已过期则删除后重做。幂等记录保存 7 天（`:181`）。
4. `apply` 返回业务状态；≥400 时不写幂等记录并回滚（`:161`–`:174`）。成功时幂等记录、审计、事件状态消息（`incidentstate.Record`）与业务修改同事务提交（`:181-186`）。
5. 业务错误映射：400 `invalid_argument`、403 `forbidden`、409 `conflict`、503 `unavailable`（`:163-174`）。

幂等键按集成 + 方法 + 路径隔离，同一键跨事件复用会因摘要不同返回 409。并发同键请求由唯一索引 `(integration_id, method, path, key)` 兜底（`server/ent/schema/externalticket.go:35`）。

## 4. 事件订阅与游标

### 4.1 事件产生：事务发件箱

`incidentstate.Record(ctx, tx, id, kind, origin, previous)`（`server/internal/incidentstate/events.go:40`）必须接收调用方事务：

- 仅接受 4 种类型：`incident.created`、`incident.triaged`、`incident.evidence_updated`、`incident.status_changed`（`:18`–`:21`）。
- 先 `integration_revision +1`，收集事件全部告警的归属组 ID（未归属用 `uuid.Nil` 标记，排序去重），构造最小载荷 `{schemaVersion:"1", eventId, type, occurredAt, incidentId, revision, origin:{kind,id}, data:{status, previousStatus?}}`（`:62`–`:65`），写入 `integration_events`（不可变载荷；索引 `(incident_id, revision)` 唯一、`(dispatched, occurred_at)`，`server/ent/schema/integrationevent.go:24`）。
- 空组 ID 不会被任何订阅 `covers` 匹配，因此无归属事件不外发。业务修改、revision 与发件箱在同一 PostgreSQL 事务提交，不先提交再插 outbox。

### 4.2 订阅模型

`integration_subscriptions`（`server/ent/schema/integrationsubscription.go:29`）：集成、名称、URL、`group_ids`、`kinds`、`enabled`、`periods`（启用区间）、`version`（每次修改 +1）、`secret`（加密的 HMAC 密钥）、`key_id`、`configurations`（按发生时间固定目标与密钥的历史配置）、`deleted`。仅 `incidents:read` 的集成可建订阅；订阅组必须是集成授权组的子集；`kinds` 限上述 4 种；URL 经 `ValidateTarget`（仅无凭据/查询/片段的 HTTPS，`server/internal/integration/outbound.go:48`）。

- 新建订阅默认只接收生效后的新事件：创建时若 `enabled` 记录 `periods` 起点，暂停期间发生的事件不补发（`server/internal/api/integrationsubscriptions.go:185`–`:190`）；恢复时追加新区间。
- 修改订阅时 `configurations` 追加新版本（旧积压仍按旧目标与旧密钥投递）；仅当 `movePending=true` 才把 `pending` / `dead` 投递改指向新 URL/版本（`:201`–`:210`），默认保留旧目标。
- 签名密钥：创建时 `32 字节随机 → base64`，用 `hostimport.Vault.Seal(secret, "integration-subscription:<id>")` 加密存储（`server/internal/api/integrationsubscriptions.go:54-62`、`server/internal/hostimport/vault.go:59`），明文只在创建或轮换响应返回一次。轮换要求订阅已暂停且无在途租约（`server/internal/api/integrationsubscriptions.go:247`–`:270`），成功后更新订阅 `configurations` 及 `pending/dead` 投递的密钥与 `key_id`，并返回新明文。
- 测试：`POST …/test` 写入独立 `integration.test` 事件与一条投递（`server/internal/api/integrationsubscriptions.go:310`–`:315`），不改真实事件。

### 4.3 投递 Worker

`Worker` 由 `startIntegrationDelivery` 启动（`server/main.go:1753`）：有 `Vault` 时 `Run` 每秒 `Tick` 并每分钟 `Cleanup`；无 `HOST_CREDENTIAL_KEY` 时只 `RunMaintenance`（只分发本地记录与清理，不发 HTTP）。`run` 见 `server/internal/integration/worker.go:41`。所有节点可跑 worker，靠数据库租约协调。

1. **分发** `dispatch`（`:116`）：单事务 `FOR UPDATE SKIP LOCKED` 取最多 100 条 `dispatched=false` 事件（按 `occurred_at`），查启用中的集成及其订阅；按事件**发生时刻**的启用区间 `activeAt` 与 `configAt` 判断资格（类型、组覆盖、目标版本/密钥），满足则创建 `integration_deliveries`（`(subscription_id, event_id)` 唯一）并置事件 `dispatched=true`。暂停订阅的待发投递原地保留。
2. **领取** `claim`（`:156`）：跳过未删除且 `enabled=false` 的暂停订阅；取 `pending` 且 `next_at<=now` 或 `sending` 且租约过期的投递，置 `sending`、租约 30 秒、`lease_generation+1`、`attempts+1`。
3. **发送前复核** `authorized`（`:188`）：订阅未删除且启用、集成启用、集成含 `incidents:read`、负责人存在、事件发生时组被订阅组与当前授权组交集覆盖、事件仍是 `integration.test` 或当前仍对集成可见（`incidentScope`）。失败 → `cancelled_scope`（`:258`）。停用的集成照常领取、复核时取消；暂停订阅的投递在 `deliver` 中退回 `pending` 并推迟 1 分钟（`:244`）。
4. **发送** `deliver`（`:237`）：事件或授权失效 → `cancelled_scope`；`attempts>20` 或距 `retry_window_at` 超过 24 小时 → `dead`（`:260`）；URL 无效/密钥不可解密/密钥长度非 32 字节 → `dead`（`:264`–`:272`）。`POST` 原始 `e.Payload`，头部 `Content-Type: application/json`、`X-OpenXDR-Event-ID`、`X-OpenXDR-Timestamp`（Unix 秒）、`X-OpenXDR-Key-ID`、`X-OpenXDR-Signature`（`:279`–`:284`）。签名 `hex(HMAC-SHA256(key, timestamp + "." + eventID + "." + body))`（`server/internal/integration/outbound.go:112`）。HTTP 客户端超时 10 秒、不跟随重定向（`http.ErrUseLastResponse`，:294），响应体最多读 4 KiB。
5. **结果** `finish`（`:316`）：2xx → `delivered`；408/429/5xx/网络超时 → `pending`（`Retry-After` 支持秒或 HTTP 日期，截断到 1 小时，`:306`–`:312`）；其他状态 → `dead`。退避 10 秒起、指数 ×2 封顶 1 小时，加 UUID 低位抖动，并取 `max(退避, Retry-After)`、`min(…, retry_window_at+24h)`（`:321`–`:326`、`:334`）；`attempts≥20` 或窗口超 24 小时转 `dead`（`:318`）。完成更新带 `lease_generation` 条件，过期 worker 的结果被丢弃（`:332`）；每次尝试写 `integration_attempts`（`delivery_id, started_at, ended_at, http_status, result, lease_generation`，`:345`）。
6. **重放**：`POST …/deliveries/{deliveryId}/retry` 仅允许 `dead`、订阅未删除且原事件仍存在，重置 `pending`、`attempts=0`、重设 `retry_window_at`，审计 `integration_delivery_replayed`（`server/internal/api/integrationsubscriptions.go:475`）。

至少一次投递，不承诺 exactly-once 或顺序；重试沿用原 `eventId`。投递状态机：`pending → sending → delivered | dead | cancelled_scope`（`sending` 租约过期可被重新领取）。

### 4.4 清理与保留

`Cleanup`（`server/internal/integration/cleanup.go:22`）每分钟执行，每类最多 500 条：

- 源事件已删除且非 `integration.test` 的 `pending/sending` 投递 → `cancelled_scope`（`last_error="源事件已清理"`，`:31`–`:41`）。
- `retry_window_at` 超 24 小时的 `pending` 或租约过期的 `sending` → `dead`（`:45`–`:49`）。
- 终态（`delivered/dead/cancelled_scope`）完成满 30 天（`DeliveryRetention`，`:19`）：删尝试与投递，写审计 `integration_delivery_retired`（`:52`–`:64`）。
- `dispatched=true`、发生满 30 天且无投递引用的事件删除（`:68`–`:75`）；仍被引用的不删。
- 源事件已不存在的外部工单标 `source_deleted=true`（`:78`–`:85`）；过期幂等记录删除（`:88`–`:92`）。

`GET …/deliveries` 返回 `{items,total,limit,offset,truncated,summary:{counts,oldestPendingAt}}`（`server/internal/api/integrationsubscriptions.go:339`）。指标见 `server/internal/telemetry/integration.go:19`–`:22`：`openxdr_integration_deliveries{status}`、`openxdr_integration_attempts_retained{result}`、`openxdr_integration_oldest_pending_seconds`、`openxdr_integration_metrics_up`；队列指标是数据库全局快照，跨节点取 max 而非求和。

## 5. 工单回写与外部票

### 5.1 外部工单绑定

`PUT /incidents/{id}/tickets/{externalId}`（`server/internal/integration/tickets.go:193`）：

- 路径 `externalId` 1–200 字符、无 CRLF；体 `{url, status, title}`，`url` ≤2048 且仅 http/https、有主机名、无 userinfo；`title` ≤500、`status` ≤100（`:193`）。外部状态是不透明文本，不映射到事件状态；服务端不访问该 URL。
- 幂等键下按 `(integration_id, external_id)` 查已有工单：无则创建（201）；已关联同一事件则更新（200）；已关联其他事件返回 409"该工单已关联其他事件"（`:208`）。审计 `external_ticket_saved`（`:219`）。
- `external_tickets` 表（`server/ent/schema/externalticket.go:12`）：`integration_id + external_id` 唯一、`incident_id` 索引、`source_deleted` 标记源事件已清理。一个事件可关联多个集成的工单。

### 5.2 受控状态回写

`POST /incidents/{id}/resolution`（`server/internal/integration/tickets.go:239`）：

- 体校验：`expectedRevision` 必填且 ≥0；`externalId` 非空 ≤200；`status ∈ {open, closed, authorized, false_positive}`；`note` ≤2000，且非 `open` 时必填；`operator` ≤200（`:241`）。`operator` 只是调用方声明，不是平台认证用户。
- 集成须 `resolutionEnabled` 且 `allowedResolutions` 含该状态（`:246`）；`expectedRevision` 须等于当前 `integration_revision`（`:249`），否则 409；必须先在本集成下关联该 `externalId` 的工单（`:252`）。
- 若 AI 研判 `verdict="malicious"` 且要改为 `false_positive` 或 `authorized`，须 `allowMaliciousFalsePositive=true` 且 `confirmMalicious=true`（`:263`）。
- 更新事件：`status`、清除 `closure_proposal`；`open` 清空 resolution 字段，其余设 `resolution=note`、`resolution_source="external_integration"`、`resolved_by="integration:<id>"`、`resolved_at=now`（`:267`–`:272`）。审计 `integration_incident_resolved`（含 `externalId/status/note/claimedOperator`），并调用 `incidentstate.Record(StatusChanged, Origin{Kind:"integration", ID:i.ID})` 产生状态变更事件（`:277`–`:280`）；返回 `{incidentId, revision: 旧+1, status}`。
- 外部结案不计入独立人工统计：`fpstats` 不推动抑制草案（`server/internal/fpstats/fpstats.go:174`），准确度页归为 `external`（`server/internal/api/accuracy.go:50`）。

### 5.3 运维意图上报

`POST /intents`（`server/internal/integration/intents.go:19`）复用 `facts.Register`，登记人固定为 `integration:<集成 ID>`：

- 请求体 `{keyFingerprint, sourceAddr, assetIds, category, note, durationMinutes, startedAt}`（`server/internal/facts/facts.go:534`），上限 16 KiB（`server/internal/integration/intents.go:22`）。
- 主机须属于集成授权组（`server/internal/integration/intents.go:26`–`:33`）；再经 `facts.CheckIntent`：1–20 台主机、类别在固定目录（`deploy/troubleshoot/migrate/inspect/test/maintenance/backup`）、时长 ≤4 小时、说明 ≤500 字、不能预登记未来（+1 分钟）、最多补登 2 小时前开始（`server/internal/facts/facts.go:191`–`:220`）。登记的 `keyFingerprint` 与 `sourceAddr` 须为事实库中登记在 `integration:<id>` 名下的钥匙/通道，否则 403 `ErrNotOwner`（:218）。
- 错误映射：`facts.ErrInvalid` → 400 `invalid_request`；`ErrNotOwner` / `ErrForbiddenHost` → 403 `forbidden`；其余 → 503（`server/internal/integration/intents.go:35`–`:41`）。成功 201 `{id, ref, startsAt, expiresAt, late}`，写审计 `intent_registered`；仅陌生组合（近 30 天未以同一集成、钥匙、来源与用途类别登记过本次全部主机，撤销历史不算）、事后补登或历史查询失败通过 `Notify` 推送"运维意图登记"（显示集成名称与 `DISPLAY_TZ` 截止时刻，`server/internal/facts/facts.go:519`–`:530`）。

## 6. 出站白名单与地址校验

- 内网目标默认拒绝，须显式放行。生效清单来源：`INTEGRATION_WEBHOOK_ALLOW`（逗号分隔）非空时作为锁定值、控制台只读；否则读 `settings` 表键 `integration.outbound_allow`（JSON 字符串数组），控制台保存即生效、各节点一致（`server/internal/integration/outbound.go:119`、:127、`server/main.go:433`）。锁定值启动时经 `CleanAllow` 校验，无效则 `os.Exit(1)`（`server/main.go:1760`）。
- `CleanAllow`（`server/internal/integration/outbound.go:160`）：每项须是精确域名（≤253 字符）或 CIDR，小写去重，最多 200 项；保存时审计 `integration_outbound_allow`（`server/internal/api/integrations.go:408`）。锁定状态 `PUT` 返回 409 `locked`（:434）。
- `ParseOutboundPolicy`（`server/internal/integration/outbound.go:30`）：域名与 CIDR 混排，域名不得含 `/ : * ? # @` 或空格。解析失败时报错而不是放宽：`Policy` 错误使本次投递按暂时失败重试（:146–`:155`）。
- 地址判定 `permits`（`:61`）：非全局单播、环回、链路本地单播一律拒绝；始终拒绝 `0.0.0.0/8`、`240.0.0.0/4`、`100.100.100.200/32`（云元数据）、`64:ff9b::/96`、`64:ff9b:1::/48`；私有地址与 `100.64.0.0/10` 仅在精确域名或 CIDR 命中时放行；其余公网地址默认放行。
- 拨号 `transport`（`:87`）：连接超时 5 秒、TLS 握手 5 秒、响应头 10 秒；`LookupNetIP` 解析后**逐个校验**所有地址，使用已校验的第一个地址拨号，TLS 仍按 URL 主机名校验证书（`:94`–`:107`）。不继承 `HTTP_PROXY`，不跟随重定向；重试重新解析校验。
- 目标 URL 校验 `ValidateTarget`（`:48`）：HTTPS、无 userinfo/查询/片段、长度 ≤2048、端口 1–65535。控制台与 API 的订阅创建、测试、发送前均校验。

## 7. flowinput：ntopng / nProbe 流量归一化

`server/internal/flowinput/flow.go` 把标签式 JSON 归一化为内部 `Event`，不信任报文中的平台身份（`metadata`、`group_id`、`command_origin` 等一律忽略）：

| 字段 | 来源键 | 规则 |
|---|---|---|
| 来源 `Source` | 路径 `{source}` | 仅 `ntopng` / `nprobe`，否则 400（`:37`） |
| 端点地址 | `IPV4_SRC_ADDR` / `IPV6_SRC_ADDR`，`IPV4_DST_ADDR` / `IPV6_DST_ADDR` | 字符串或数字均可（`text` 宽松解析）；v4 为空或 `0.0.0.0` 时回退 v6；`netip.ParseAddr`，拒绝 zone、未指定、组播；`Unmap()` 规范 IPv4 映射地址（`:52`–`:69`） |
| 协议 | `PROTOCOL` | 0–255 协议号；映射 `6→tcp, 17→udp, 1→icmp, 58→icmpv6`，其余保留十进制字符串（`:70`–`:78`） |
| 端口 | `L4_SRC_PORT`、`L4_DST_PORT` | 0–65535；非 TCP/UDP 且为空时记 0，TCP/UDP 必须存在（`:79`–`:88`） |
| 时间 | `FLOW_START_MILLISECONDS` 优先，其次 `FLOW_START_SEC`；ntopng 再回退 `FIRST_SWITCHED` | 必须落在 2000-01-01 至 9999-12-31 的 epoch 范围；nProbe 的 `SWITCHED`（uptime）不当绝对时间（`:91`–`:100`） |
| 计数 | `IN_BYTES→bytes_out`、`OUT_BYTES→bytes_in`、`IN_PKTS→packets_out`、`OUT_PKTS→packets_in` | 无符号 64 位，缺省不计；保持精确大整数（`:103`–`:110`） |
| 原文 `Raw` | 全部字段 | `json.Marshal(map)` 按键排序，空白或键顺序不同的重传得到相同原文，用于幂等（`:113`） |

- 会话元组 `ConnTuple()` 为 `协议:src:port>dst:port`，IPv6 加方括号（`:31`）。
- 接入端点 `POST /flows/{source}/events`（`server/internal/integration/flows.go:10`）：集成须恰好授权一个组；`io.ReadAll` 上限 256 KiB；`flowinput.Parse` 失败 400；队列发布失败 503，发送方须保留原始流量重试；成功 202。
- 来源标识由服务端设置：`Origin{Observer: 集成 ID, GroupID: 唯一授权组, Received: 收到时刻}`（`server/internal/integration/flows.go:30`），报文中同名字段不被采信。`FlowEnvelope`（`server/internal/ingest/flow.go:12`）生成 `ClassUID=4001`、`Source=ntopng|nprobe`、`PartitionKey=source|group|observer`、`StableID(source, group, observer, raw)`，`Raw` 包含 `metadata`、`src_endpoint`、`dst_endpoint`、`connection_info`、`flow`（原文）、`traffic`（归一化计数）。
- 消费时 `flowAsset` 复核信封与原文一致（时间、class_uid、元组），仅当收到时刻距事件 ≤5 分钟才按组内当前在线资产（`first_seen<=ts`、`last_seen>=ts-5min`）归属；优先发起端、未匹配再查目的端；不按当前 IP 反推历史流资产（`server/internal/ingest/flow.go:27`–`:58`）。
- 离线样本 `server/internal/flowinput/testdata/ntopng-7.0.261106.jsonl` 来自官方 ntopng 镜像 Syslog 导出（2 条会话，HTTP 与 DNS），测试见 `server/internal/flowinput/flow_test.go:64`；nProbe 官方镜像缺许可证拒绝执行，未标为原生导出（`server/internal/flowinput/testdata/README.md`）。真实部署未见 nProbe 生产接入验证（未验证）。

## 8. Suricata EVE 接入（同一集成身份）

`POST /api/integration/v1/suricata/events`（`server/internal/integration/service.go:318`）与独立接入路径共用 `suricata.Accept`（`server/internal/suricata/http.go:15`）：

- 集成须恰好授权一个组；`s.Suricata` 为空时 503。来源 `Origin{Observer: 集成 ID, GroupID: 唯一授权组, Received: now}`（`server/internal/integration/service.go:328`），EVE 报文内的身份字段不采信。
- 上限 256 KiB（`server/internal/suricata/http.go:11`），只接受 `event_type=alert`（`server/internal/suricata/eve.go:60`）；400/413/503 映射为 `invalid_argument` / `payload_too_large` / `unavailable`（`server/internal/integration/service.go:329-332`）。
- 成功 202 表示已进入持久事件队列，不表示已落库或已研判。`SuricataEnvelope`（`server/internal/ingest/suricata.go:19`）生成 `ClassUID=2004`、`Source=suricata`、稳定 ID；消费时按组内资产 IP 归属、东西向两端各出一份证据并关联，规则标 `target` 只归属该端（`server/internal/ingest/suricata.go:40`）。详见 [Suricata EVE 告警接入](../02-collection/suricata.md)。

## 9. 资产导出（浏览器侧）

`POST /api/assets/export`（`server/internal/api/assetexport.go:100`），cookie 认证，`minRole` 显式允许 `viewer`（`server/internal/auth/auth.go:49`）；handler 用 `scopeOf(ctx, tx, "viewer")` 重新按组授权（`server/internal/api/assetexport.go:137`）。不接收集成 Token。

| 项 | 实现 |
|---|---|
| 请求体 | `{format:"csv"|"json", selection:{mode:"filter"|"ids", q?, groupId?, ids?}}`；体 ≤1 MiB、`DisallowUnknownFields`、单 JSON 对象（`:104`–`:113`） |
| 选择 | `filter` 与 `ids` 互斥；`ids` 去重后 1–10000 条，混入筛选条件 400；`groupId` 可为 UUID 或 `ungrouped`（`:75`–`:98`） |
| 查询 | 单事务 `REPEATABLE READ`（`:132`），超时 30 秒（`:130`），按 ID 升序 `limit 10001`；`ids` 模式结果数不等于请求数时整次 404 不静默漏行（`:166`） |
| 限制 | 超过 10,000 条或编码超过 32 MiB 返回 422（`:170`、`:205`）；不截断 |
| 字段 | 固定白名单 `id, hostname, os, osDisplay, ipAddrs, groupId, groupName, agentId, agentVersion, sensorVersion, firstSeen, lastSeen, sensorSeen, hostState`；不含凭据、令牌、健康 JSON（`:39`） |
| hostState | `imported`（无 agent、无 sensorSeen、lastSeen=epoch）、`silent`（`silentSince` 非空）、`online`（有效 seen 距今 <5 分钟）、`stale`；仅用 `lastSeen` 会误判导入资产（`:57`） |
| CSV | UTF-8 BOM、英文表头、CRLF、多 IP 分号连接；公式防护：以 `=+-@`（忽略前导空白/BOM）或 `\t\r\n` 开头的值前加 `'`（`:247`） |
| JSON | `{schemaVersion:"1", exportedAt, filters, count, items}`（`:272`） |
| 响应 | `Content-Disposition: attachment; filename="openxdr-assets-<UTC>.<fmt>"`、`X-Exported-At`、`X-Export-Count`、`Cache-Control: no-store`（`:227`–`:231`） |
| 审计 | 提交前写 `assets_exported`（格式、筛选、条数、requestId），审计成功才返回附件（`:215`） |

前端入口为资产页「导出」按钮与 `web/src/components/ExportAssetsModal.tsx:7`（`web/src/pages/AssetsPage.tsx:187`）。导出为同步一次性下载，无任务队列；连接中断只记日志，不代表浏览器已保存。

## 10. OpenAPI 契约与差异

`documentation/openapi/integration-v1.yaml`（1529 行，原与旧 `docs/openapi/integration-v1.yaml` 一致，仅第 324 行 Suricata 说明链接为 `documentation/02-collection/suricata.md`；本次补入 `/av/events`、`/av/rules` 及 `AVEvent` / `AVRule` / `AVRulesResponse` schema，以及 `/actions/*` 与 `SignedAction` / `Action` / `ActionReceipt`，另含 `/events`、`/events/{id}` 与 `Connector*` schema，以及 `/intel` 与 `IntelExport`）为 `/api/integration/v1` 的机器契约，servers 为 `/api/integration/v1`，Bearer 方案 `oxi_`。当前差异（按代码核实，契约未覆盖或表述偏差）：

| 项 | 契约 | 代码事实 |
|---|---|---|
| `flows/{source}/events` | 未收录 | 已实现 `POST /api/integration/v1/flows/{source}/events`（`server/internal/integration/flows.go:10`） |
| `av/events`、`av/rules` | 已收录（`av:write`） | 与代码一致：`POST /av/events`（单条 ≤256 KiB、202、恰好一个组）与 `GET /av/rules`（仅启用规则、不按组过滤；总内容 >4 MiB 返回 503）（`server/internal/integration/service.go:338-339`、`server/internal/integration/avrules.go:15`） |
| `intents` | 未收录 | 已实现 `POST /api/integration/v1/intents`（`server/internal/integration/intents.go:19`） |
| 管理端接口 | 未收录 | `/api/system-integrations*` 订阅、Token、投递、出站清单为浏览器 cookie API |
| Suricata 说明 | 已改为 `documentation/02-collection/suricata.md`（`documentation/openapi/integration-v1.yaml:324`） | 与契约一致 |
| 错误码 `invalid_request` | 错误码 schema 未枚举/列出 | `intents` 与 `flows` 校验失败返回 `invalid_request` / `invalid_argument`（`server/internal/integration/intents.go:37`） |
| `Asset` / `Incident` 必填 | 契约将可空字段列入 `required` | 代码 DTO 中 `os/osDisplay/ipAddrs/groupId/agentId/...` 可为 `null`（`server/internal/integration/read.go:108`、:192） |
| `HostResources` | 已包含 `stale`、`sampledUnixMs`、磁盘等 | 与 `hostres.View` 一致（`server/internal/hostres/hostres.go:121`） |
| 回写 `authorized` | `ResolutionInput.status` 含 `authorized` | 代码一致（`server/internal/integration/tickets.go:245`） |

## 11. 失败策略、边界与已知限制

- **无主密钥即关闭**：未配 `HOST_CREDENTIAL_KEY` 时 `/api/integration/v1` 全部 503、不能签发 Token/建订阅；投递 worker 只维护本地队列不发送；不退回弱密钥。
- **权限实时变化**：每次请求查库；`permission_version` 变化使旧游标失效；发送前重新复核授权，失去权限的投递标 `cancelled_scope` 不发送旧载荷；已发出的 HTTP 无法撤回。Token 吊销对在途请求不保证即时取消。
- **至少一次**：超时/网络错误时无法判断对端是否已处理，所有重试沿用原 `eventId`，接收方须按 `eventId` 持久去重；不保证顺序；3xx 不跟随，按配置错误 `dead`；4xx（除 408/429）直接 `dead`。
- **限流是节点级**：内存令牌桶，重启清零、多节点叠加；无集群全局硬额度（需在入口统一限流）。
- **资产/事件同步边界**：游标 1 小时过期；无删除 tombstone 与严格增量同步；资产移组/删除后 CMDB 应二次核对；事件只读白名单不含原始证据；事件无告警或无归属不开放；无事件证据全文接口。
- **回写边界**：必须已关联本集成工单、`expectedRevision` 必须匹配；`false_positive/authorized` 关恶意事件需双开关；`operator` 非认证身份；`resolution_source=external_integration` 不计独立人工统计；回写的 `closed` 同事务确认文件哈希 IOC、`open`/`false_positive`/`authorized` 撤销确认，提交后重载情报索引。
- **外部工单**：仅登记外部状态与 URL，服务端不访问；工单创建幂等由适配器负责；源事件清理后标 `source_deleted` 保留记录。
- **出站**：仅 HTTPS、无重定向、无代理继承、不跳过证书校验；私有/内网地址必须精确域名或 CIDR 放行；解析与拨号使用同一地址，但多地址只拨第一个；放行清单最多 200 项。
- **事件订阅**：仅 4 类 incident 生命周期事件；暂停期间新事件不补发；修改 URL 默认不迁移积压（需 `movePending`）；终态 30 天后清理，之后不可重放；dead 载荷清理后重放 409。
- **通用连接器事件（`POST /events` / `GET /events/{id}`）**：默认关闭，通过运行参数 `CONNECTOR_INGEST_ENABLED=true` 实时开启（关闭时 `POST /events` 返回 `503 not_enabled`）。单批 1–500 条、≤1 MiB（整批超 1 MiB 返回 `413 payload_too_large`，`web/nginx.conf` 对该路径放宽到 `2m` 让后端返回规范 JSON 413）、单条 ≤64 KiB，投影后 ≤256 KiB；仅接受 OCSF 1.10.0 的 `2004` / `4001` / `4003`。整批校验原子（任一行不合格则 400 一条不收，最多返回 50 条行错误 `error.lines=[{code,line,field?,message}]`）；发布前逐条预检编码后单条消息大小（不改变原行顺序），单条超队列上限返回 `400 invalid_argument` 并在 `error.lines` 中按原行号标 `code="too_large"`（避免永久 503），202 响应仍按原行号顺序返回确定性事件 ID 与 `unmapped` 路径；503 时可能已存一部分，保留原批次原样重发即可幂等。`GET /events/{id}` 仅能查本集成已落库的事件（含经 `connector_event_alerts` 折叠命中的告警），未落库或属于其他集成均返回 404。
- **AV**：`av:write` 写入集成只能授权一个组，来源组与观察者由集成授权决定、报文内身份不采信；单条 ≤256 KiB，202 只表示队列已接收；无效 verdict/哈希/TLSH/时间 400；规则下发返回全部启用规则（全局，不按组），启用规则总内容 ≤4 MiB（超出 503）；`clean` 结论只落事件且跳过 Sigma/情报检测；AV 告警带 `integration_id`/`group_id`（按第三方证据只提出处置、不自动执行，`server/internal/ingest/processor.go:502-505`）；外部工单回写 `closed` 确认 IOC、`open`/`false_positive`/`authorized` 撤销（`server/internal/integration/tickets.go:280`）；扫描节点部署见 [deploy/av/README.md](../../deploy/av/README.md)。
- **流量/Suricata**：单条报文 ≤256 KiB；`flows:write` / `suricata:write` / `av:write` 集成只能授权一个组；仅接收时距事件 ≤5 分钟才按当前在线资产归属，历史/延迟数据可能无资产归属；Suricata 只收 `alert`；nProbe 无原生样本验证。
- **集成管理**：仅全局 admin 可管理；无 OAuth、无通用 SQL 查询、无厂商连接器、无主机响应动作（[外部执行器](#14-外部执行器取封锁任务)只领取平台已批准的封锁，不能自己发起）；一个事件可关联多系统工单但每个集成只见自己的；`integration.test` 不模拟真实安全事件。
- **资产导出**：同步上限 10,000 条 / 32 MiB；CSV 有公式转义，不保证逐字往返；无异步导出；未分组资产仅 admin 可见（`server/internal/api/scope.go:31`）。

## 12. 从事件回查流量

### 配置与测试

1. 部署实现[流量查询 v1 合同](../openapi/traffic-query-v1.yaml)的单探针适配器。给它单独签发只读访问令牌，探针凭据只放在适配器端。私网目标须先按[出站白名单](#6-出站白名单与地址校验)放行。
2. 所有 server 节点配置相同的 `HOST_CREDENTIAL_KEY`。全局管理员在「产品对接 → 高级设置」为资产组新建流量源，填写名称、HTTPS 基址（不含 `/v1/query`）、适配器令牌和启用状态。使用私有证书时附加 PEM 格式的 CA 证书。平台校验证书链和主机名，拒绝重定向。
3. 测试连接会查文档示例地址 `192.0.2.1` 最近一分钟的会话，最多一条。空数组也表示测试成功。主连通测试通过后，平台还会顺带用独立额度与熔断探测一次 `activity` 视图（请求总量），记录为「可用」「不支持」或「最近失败」，只在流量源列表与对接状态处只读展示，不影响连通结论和核对封锁。即使总开关或流量源关闭，管理员仍可测试。测试通过后在运行参数中打开 `TRAFFIC_LOOKUP_ENABLED`（默认关闭）。
4. 在事件详情点告警旁的「查看流量」，查看会话或协议记录。告警带 Community ID 时先只列告警那条会话，去掉标签后列出这段时间最近 50 条，可再按对端 IP 或应用协议收窄；没有识别出应用协议的会话按传输协议算。会话计数覆盖整个会话。空列表仅表示本次无匹配，数据可能已过期或未被探针采集。

每组至多一条源，重复创建返回 409。`/api/system-integrations/traffic-sources` 支持 GET 列表与 POST 创建，`/{id}` 支持 PUT 更新与 DELETE 删除，`/{id}/test` 支持 POST 测试（`server/internal/api/traffic_sources.go:34`）。令牌绑定记录 ID 加密，接口只显示尾号。更新时省略 `token` 或 `ca` 保留原值，`ca` 传空串清除。更换地址须重填令牌，更换地址、令牌或 CA 会清空旧的请求总量状态。组不可修改，删除组时一并删除流量源。

### 查询边界与错误

`GET /api/incidents/{id}/alerts/{alertId}/traffic` 要求组内 analyst 或以上角色。全局 admin 拥有各组权限。`view` 必填，取 `sessions` 或 `records`，可选 `peer`、`protocol`、`communityId`。参数错误返回 400，无权或告警不属于该事件返回 404。成功时 `status=ok`，返回流量源名称、地址、起止时间、`clipped`、`truncated` 和所选列表。

平台从已归属资产的连接器原始事件读取 `metadata.asset_role` 对应的 `device.ip`、`src_endpoint.ip` 或 `dst_endpoint.ip`。资产必须仍属告警原组。窗口从 `time` 前 15 分钟到 `end_time` 后 15 分钟，缺少结束时间时取 `time`。超过一小时只保留首小时并标记 `clipped`，终点不晚于当前时间（`server/internal/traffic/resolve.go:54`）。

不可查时返回 200、`status=unavailable` 和 `reason`。

| 原因 | 含义和处理 |
|---|---|
| `disabled` / `no_source` | 总开关关闭，或该组没有启用的流量源 |
| `multi_group` | 事件内告警未归属同一个组，整起事件不可查 |
| `not_connector` | 缺少有效的连接器原始事件，AV 告警也不可查 |
| `no_asset` / `asset_moved` | 未认出资产，或当前组与告警记录的组不一致 |
| `no_address` | 归属端点没有有效 IP。仅凭主机名认出的设备（`metadata.asset_by=hostname`）不使用事件里的 IP，因为没有核实过 |
| `busy` / `circuit_open` | 适配器繁忙或本节点该源已有两个请求在途。每节点每源连续失败五次后暂停五分钟，修改源配置后立即重新计数，参数错误和查询者中途离开不计，空结果算成功 |
| `timeout` / `source_error` | 超时或请求失败。检查放行清单、证书、令牌和适配器可用性 |
| `invalid_answer` | 响应过大、格式错误或有条目越界。整批拒绝，按合同核对适配器 |

单次请求限 10 秒、响应限 1 MiB，最多 50 条。平台按协议白名单过滤 `fields`，丢弃 HTTP 路径中的查询串和片段，清除控制字符、脱敏并将单个字符串限制在 300 字节。返回内容来自外部，需自行核实。源配置变更、连接测试和人工查询均记审计，查询只记事件、告警、视图及筛选条件。原始响应不落库；研判 AI 查到的只把白名单短字段存进结论的证据台账。适配器的过滤、排序和错误格式见[连接器指南](connector-guide.md#community-id-and-traffic-lookup)。

### 研判 AI 回查

总开关打开后，主研判遇到含可回查告警的事件，会多一个工具 `query_traffic`，每个模型会话最多查 6 次。它与人工查询共用上面的地址与时间窗、组隔离、并发和熔断，并发额度也合在一起算，所以研判进行时人工查询可能短暂返回 `busy`。看过流量内容的结论带 `external_evidence`，不自动结案，处置只提建议。没有这类告警的事件和开关关闭时，研判与原来完全一样。字段范围、证据台账与限制见 [AI 事件研判](../03-detection/triage.md#52-流量回查query_traffic)。

## 13. 情报导出

`GET /api/integration/v1/intel` 把平台的情报交给探针、WAF 等设备匹配，需要 `intel:read`（`server/internal/integration/intelexport.go`、`server/internal/intel/export.go`）。只读，对方定期来取，平台不主动推送。

| 参数 | 取值 | 默认 |
|---|---|---|
| `format` | `json` / `csv` | `json` |
| `kinds` | `ip`、`domain`、`hash`，逗号分隔 | 全部 |
| `sources` | 逗号分隔的来源名，见下 | `manual,confirmed,blocked` |

- `manual`（人工添加）与 `confirmed`（事件确认）取自全局情报库；`blocked` 是授权组现有资产上正在生效的公网 IP 与网段封锁，到期时间就是租约，同一地址封在几台主机上只列一条、取最晚的到期时间。没有租约的封锁（人工直接下发的 `block_network` 指令）不在其中。
- 第三方订阅（`feed:<id>`）、`virustotal`、`import` 及自定义导入来源要显式写出才导出，是否允许转给别的设备由管理员按供应商条款判断。库里没有的自定义来源名回 400；整个来源撤销后同样如此，须把它从 `sources` 里去掉。
- 不导出：已过期的、模糊哈希、情报白名单里的、非公网地址，以及写法不合规的取值（如带 `*.` 的域名、网址、只有一级的名字）——接收方遇到一行坏数据通常拒收整份。网段与白名单有重叠就整段不给。白名单放行的是子域、情报是父域时，父域仍会导出，接收方要自己放行那个子域。
- 备注、命中次数、告警与处置原因一律不导出。
- 强 ETag 按内容计算，与生成时刻无关，各节点一致；带 `If-None-Match` 且没有变化回 304（按弱比较，经 nginx 压缩改写的 `W/` 也认）。
- 超过 100,000 条回 503，不截断；收窄 `kinds` 或 `sources`。未知或重复的参数、未知取值回 400。与其他读接口共用限流。

CSV 列为 `type,value,source,confidence,tags,expires`，没有条目时仍有表头。`type` 是 `ip` / `cidr` / `domain` / `md5` / `sha1` / `sha256`，`source` 带 `openxdr:` 前缀，`confidence` 留空，`tags` 是 `severity:1` 到 `severity:5`，`expires` 是 RFC 3339 或空。JSON 为 `{generatedAt, indicators:[{type,value,source,severity,expires}]}`。`blocked` 没有级别，CSV 里 `tags` 为空、JSON 里 `severity` 为 `null`。

接收方命中 `openxdr:blocked` 只宜当佐证：被封的扫描器会一直来，逐次告警就是刷屏。

`source` 只是文件里的一列，别的情报源也能写 `openxdr:manual` 抬高级别，或写 `openxdr:blocked` 把告警压掉。接收方要按自己配置的情报源名认，不能只看这一列。omniel 在告警 `detail` 的 `feed` 里给出配置名，连接器只信名为 `openxdr`（`--openxdr-feed` 可改）的源；没有 `feed` 的旧版 omniel 按普通情报源处理。

## 14. 外部执行器：取封锁任务

WAF 等外部执行器用集成令牌来取「封锁 / 解封单个公网 IP」的任务，并回报结果；平台不连接执行器。每条封锁都已由组管理员或 AI 审计员批准，流程、保护与限额见 [自主响应 §4.9](../05-response/autonomous-response.md#49-外部执行器在-waf-上封锁地址)，字段以 [OpenAPI 契约](../openapi/integration-v1.yaml) 为准。

**接入**

1. 先把全部 server 节点升级到同一版本，再在部署配置设 `EXECUTOR_RESPONSE_ENABLED=true`（还需要 `RESPONSE_ENABLED=true` 与指令签名私钥），重启所有 server 节点。
2. 新建集成：只授权 `actions:execute`（可加只读 scope），恰好一个组，签发令牌。配了执行器之后，要去掉这个 scope 或换组得先删执行器。
3. 在「产品对接 → 高级设置 → 外部执行器」指定保护的主机与网站名；WAF 自己也往平台报告警时，再选它的告警集成，后面有多台主机或多个网站都能覆盖；想不等人批准，再打开「由 AI 审批」；并把页面上的平台公钥抄进执行器配置。执行器不要用首次连接时拿到的公钥。

**取任务**：`POST /actions/claim`，`wait` 是没有任务时最多等几秒。集成没配执行器或组不对时返回 503 `not_enabled`。平台开关关着或执行器停用时仍返回 200，只给解封任务。每次调用都会更新在线时间。

`payload` 是 base64 的 JSON 原文，`signature` 是 base64 的 `Ed25519("openxdr-action-v1\0" + 原文)`（`server/internal/containment/executor.go:747`）。**先对收到的原文验签，再解析**，不要重新序列化。执行器还应核对 `executor`、`group` 是自己，`claimBy` 没过，并按任务 `id` 去重。

```json
{"v":1,"id":"…","executor":"<集成 UUID>","group":"<组 UUID>","action":"block_address",
 "address":"203.0.113.7","reason":"…","issuedAt":"…","claimBy":"…","expiresAt":"…"}
```

签名版本仍为 1。可选字段 `approver` 只给 `ai` 或 `person`，`url` 指向平台地址页。验签后只显示与平台同源的 HTTPS 链接。

解封任务没有 `expiresAt`，多一个 `blocks`，是要解除的那条封锁任务的 `id`；只解除自己按这个 `id` 建的规则。

**回报结果**：`outcome` 为 `succeeded` / `failed` / `unsupported`。

| 动作 | `code` |
|---|---|
| 封锁成功 | `applied`、`already_blocked`（可带现有规则的 `expiresAt`） |
| 解封成功 | `removed`、`already_absent` |
| 不认识任务的版本或动作 | `unsupported`（`outcome` 也是 `unsupported`） |
| 失败 | `allowlisted`、`proxy_not_confirmed`、`no_site`、`not_enforced`、`capacity`、`expired`、`wrong_executor`、`internal` |

同样的回执重复提交返回 200；与已有结果不同，或任务没被领取过，返回 409；不是自己的任务返回 404。失败与不支持不能带成功的 `code`，否则返回 400。`detail` 最多 500 字，换行和控制字符会被去掉。

## 源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/integration/service.go` | Scope 白名单、Token 摘要、限流、认证中间件、路由表、Suricata 接入 handler |
| `server/internal/integration/read.go` | 资产/事件只读 DTO、范围谓词、签名分页游标、查询参数校验 |
| `server/internal/integration/tickets.go` | 外部工单绑定、受控状态回写、写事务与幂等键 |
| `server/internal/integration/worker.go` | 发件箱分发、投递领取/授权复核/发送/重试/租约、状态机 |
| `server/internal/integration/cleanup.go` | 30 天保留期清理、孤儿投递/工单/幂等记录清理 |
| `server/internal/integration/outbound.go` | 出站白名单、目标 URL 校验、SSRF 防护、HMAC 签名、地址校验拨号 |
| `server/internal/integration/flows.go` | `POST /flows/{source}/events` 接入 handler |
| `server/internal/integration/events.go` | `POST /events`、`GET /events/{id}` 通用连接器事件入口、按行数和字节数限流、队列背压与批发布 |
| `server/internal/integration/intents.go` | `POST /intents` 运维意图登记 handler |
| `server/internal/integration/actions.go` | `POST /actions/claim`、`POST /actions/{id}/receipt` 外部执行器接口 |
| `server/internal/integration/*_test.go` | 20 个单元/集成测试文件（含端到端、订阅、投递、重试、清理、AV 接入） |
| `server/internal/integration/avrules.go` | `GET /av/rules` 下发全局启用规则 |
| `server/internal/integration/intelexport.go`、`server/internal/intel/export.go` | `GET /intel` 情报导出：参数、ETag、CSV；筛选、白名单与取值校验 |
| `server/internal/av/` | AV 扫描结论解析校验（`eve.go`）与单条接入 `Accept`（`http.go`） |
| `server/internal/flowinput/flow.go` | ntopng/nProbe 标签式 JSON 归一化与校验 |
| `server/internal/flowinput/testdata/` | ntopng 7.0 原生导出样本与说明 |
| `server/internal/api/integrations.go` | 集成、Token、出站清单管理端 API（仅 admin） |
| `server/internal/api/integrationsubscriptions.go` | 订阅 CRUD、密钥轮换、测试、投递/尝试查询与重放 |
| `server/internal/api/assetexport.go` | 资产导出（筛选/勾选、CSV/JSON、公式防护、审计） |
| `server/internal/api/api.go` | `POST /api/assets/export` 路由（`:183`） |
| `server/internal/incidentstate/events.go` | 事务发件箱 `Record`、revision 递增、事件载荷 |
| `server/internal/ingest/flow.go` | 流量信封构造、消费时资产归属复核 |
| `server/internal/ingest/suricata.go` | Suricata 信封构造、消费时归属与拆分证据 |
| `server/internal/ingest/av.go` | AV 信封构造、消费时组内资产归属与 AV 命中 |
| `server/internal/suricata/http.go`、`eve.go` | EVE 告警解析、报文上限与 `Accept` |
| `server/internal/av/http.go`、`eve.go` | AV 结论解析、报文上限与 `Accept` |
| `server/internal/facts/facts.go` | 运维意图校验与登记（`Register`、`CheckIntent`） |
| `server/internal/telemetry/integration.go` | 集成队列与限流 Prometheus 指标 |
| `server/ent/schema/integration.go` | `integrations`、`integration_groups`、`integration_tokens` |
| `server/ent/schema/integrationsubscription.go` | `integration_subscriptions`、`integration_deliveries`、`integration_attempts` |
| `server/ent/schema/integrationevent.go` | `integration_events` |
| `server/ent/schema/externalticket.go` | `external_tickets`、`integration_idempotencies` |
| `server/ent/schema/incident.go` | `incidents.integration_revision`（`:27`） |
| `server/main.go` | 路由挂载、游标密钥派生、投递 worker 启动（`:403`、`:1528-1531`、`:1536`） |
| `web/src/pages/IntegrationsPage.tsx`、`web/src/components/IntegrationSubscriptions.tsx` | 控制台集成、Token、订阅、投递管理界面 |
| `web/src/components/ExportAssetsModal.tsx`、`web/src/pages/AssetsPage.tsx` | 资产导出入口 |
| `documentation/openapi/integration-v1.yaml` | OpenAPI 3.0.3 契约 |
