# REST API 参考

Base: `http://<server>:8080`。除 `POST /api/login` 外全部需要会话 cookie
（`openxdr_session`）。权限约定：**GET = viewer 及以上，写操作 = analyst 及以上，
`/api/users`、`/api/audit`、`/api/settings` 与 `/api/groups` 写操作 = admin**。

## 认证

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/api/login` | `{"username","password"}` → 设置会话 cookie。失败按源 IP 指数退避 |
| POST | `/api/logout` | 吊销当前会话 |
| GET | `/api/me` | 当前用户 `{username, role}` |

## 事件与告警

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/incidents?status=&assetId=&limit=&offset=` | incident 列表（按创建时间倒序），含派生严重度、告警数、`resolutionSource`（结案来源：`attempt_verified` / `ops_session` / `asset_retired` / `suppression` / `ai_review` / `ai_proposal` / `ai_verdict` / `janitor` / `external_integration`，独立人工复核为空）与 `groupId`（第一条有资产的告警所在资产的组，无则 null）；`status` 另支持 `unresolved`（= open + triaged）与 `review`（需人工复核：未结案，且 AI 未判良性或最高告警级别 ≥ 4，与 Webhook 推送同一口径）；`limit` 默认 50、范围 1..500，`offset` 默认 0；响应头 `X-Total-Count` 为分页前的匹配总数；`assetId` 筛涉及该主机的事件 |
| GET | `/api/incidents/{id}` | 详情：实体图、告警明细（含原始事件）、AI verdict、`resolutionSource`、`groupId` |
| POST | `/api/incidents/{id}/status` | `{"status":"open\|closed\|authorized\|false_positive","note":"…"}`；`closed` 为属实攻击已处置、`authorized` 为授权活动或已知业务（告警准确、行为属实但经授权）、`false_positive` 为误报或良性，三者结案时均须按规则写 `note`（1–2000 字），记录结案人与时间并作为案例喂回研判；改回 `open` 清掉结案信息 |
| GET | `/api/incidents/groups?status=review\|unresolved` | 按规则归并（只是视图，不改 incident）：未结案事件按「主告警的规则 + 主机」分组，主告警取事件里级别最高的告警（同级取最早）；情报命中的规则 ID 形如 `intel:ip:1.2.3.4`，同一目标自然归一组。每组含 `ruleId`、`ruleTitle`、`assetId`、`hostname`、`count`、`severity`、`firstAt` / `lastAt`（事件创建时间）、`verdicts`（`benign` / `suspicious` / `malicious` / `none` 各几个）与组内事件 `incidents`（同列表项）；按事件数、最近时间倒序。`status` 默认 `review`，只接受 `review` / `unresolved`；最多扫最近 2000 个事件，超出时 `X-Truncated: 1`，`X-Total-Count` 为匹配总数 |
| POST | `/api/incidents/batch-status` | 批量结案 `{"ids":[…],"status":"closed\|authorized\|false_positive","note":"…","confirmMalicious":false}`：一次 1–200 个，口径与单个结案一致（理由规则、结案人与时间、作为人工案例回喂研判），一个事务内全部成功或全部不动，逐条写 `incident_status` 审计。任一事件不存在（404）、不在调用者有 analyst 权限的组内（403）、已被结案（409）或需写理由却没写（400）都整批拒绝；含 AI 判恶意的事件按 `false_positive` 或 `authorized` 结案必须 `confirmMalicious: true`，否则 409。说明原样等于这批里某个事件的 AI 结案建议时，整批记为 `resolution_source=ai_proposal`。返回 `{"resolved":n}` |
| GET | `/api/findings?status=&assetId=&ids=&limit=&offset=` | 运维待办（巡检 AI 登记，按组裁剪，可按资产筛选），含主机名、首次与最近发现时间；`limit` 默认 500、范围 1–500，`offset` 默认 0；`X-Total-Count` 返回筛选后总数，仍有后续页时带 `X-Truncated: 1`；可用逗号分隔的 `ids` 精确查询最多 10 条会话引用；无效 `assetId`、空或无效 `ids` 返回 400 |
| POST | `/api/findings/{id}/status` | `{"status":"open\|resolved\|ignored","note":"…"}`，需组内 analyst；resolved / ignored 必须写原因，忽略原因会交给巡检 AI，之后不再登记，写审计 `finding_status`；组管理员发起的 AI 助手对话里 AI 可按用户明确要求代为忽略，口径相同（见 `docs/ai-runtime.md`「运维待办」） |
| GET | `/api/incidents/{id}/report` | 事件报告（Markdown 附件下载）：判定、攻击链、涉及实体、告警时间线、处置记录、处置建议 |
| DELETE | `/api/incidents/{id}/closure-proposal` | analyst（可见范围内）；撤下 AI 结案建议，204，写审计 `incident_proposal_dismissed` |
| GET | `/api/ingestion/syslog` | 当前节点 Syslog 监听、收包与入队计数（仅全局 admin，不返回日志内容） |
| GET | `/api/events` | 原始事件检索，参数见下 |
| GET | `/api/events/{id}/related` | 与这条日志有确定关联的日志，按关联方式分组：ancestor 父进程链 / process 同一进程 / child 子进程 / connection 同一连接 / peer 别的主机连同一远端 / nearby 同主机前后两分钟；只取调用者可见的资产 |
| POST | `/api/events/{id}/explain?lang=&refresh=` | 问 AI（analyst）：发起后台解读并立即返回任务 `{id,status,result,error}`。模型读这条日志与上面的候选，`result` 含判定（benign / suspicious / malicious / unknown）、结论、依据、下一步，以及从候选里挑出的相关日志。已有在跑的或已有结果时直接返回它，`refresh=1` 才重新解读；未配置研判与标注模型时 503 |
| GET | `/api/events/{id}/explain?lang=` | 读自己对这条日志的最近一次解读：`status` 为 none / running / done / failed；前端在 running 时轮询。解读按发起人存，保留 7 天 |
| GET | `/api/stats` | 概览：24h 降噪漏斗、告警趋势、按级别的告警分布（`alertsBySeverity`）、Top 规则、资产在线率；`reviewIncidents` 为需人工复核的事件数（口径同 `status=review`） |
| GET | `/api/rules` | 引擎当前加载的规则（热重载后即时反映），含数据源覆盖标记与 ATT&CK 标签；`enabled` 为是否启用（已禁用的自定义规则也列出），`locked` 为不能单独开关 |
| PUT | `/api/rules/{id}/enabled` | 全局 admin；`{enabled}` 开关单条规则，内置与自定义通用，记审计 `rule_toggled`。内置规则的禁用清单存 `settings` 表的 `disabled_rules`，其他节点下一个 `RULES_RELOAD_SECONDS` 周期生效。信号规则、跨事件时序规则、自主响应快路径依赖的规则与 agent 防篡改规则返回 400 |
| POST | `/api/rules/{id}/backtest?hours=` | viewer；在近期事件上回测单条基础规则（`hours` 默认 24，范围 1–168，最多扫 5000 条）；返回命中数、主机分布与样例。跨事件时序规则返回 400 |
| GET | `/api/custom-rules` | 控制台自定义 Sigma 规则（含原文、启停、修改人；`error` 为本节点加载失败原因） |
| POST | `/api/custom-rules` | 全局 admin；`{content, enabled}` 新建。原文须能编译、显式写 `id`、不是信号规则、不与规则目录重名，否则 400；同 id 已存在 409。本节点立即生效，其他节点下一个 `RULES_RELOAD_SECONDS` 周期生效 |
| PUT / DELETE | `/api/custom-rules/{id}` | 全局 admin；修改（原文 id 须与路径一致）或删除，记审计 |
| POST | `/api/custom-rules/import` | 全局 admin；multipart 上传（字段 `file`，可多个）`.zip` 规则包或 `.yml` / `.yaml`（支持 `---` 多文档），可带 `enabled`（缺省为不启用）。上传 32 MiB、解压 64 MiB、单条规则 64 KiB、单次 5000 条为上限；与内置或已有自定义规则同 id 的跳过，编译不过的计入失败。整批一个事务，返回 `{imported, skipped, failed, enabled, errors}`（失败明细至多 200 条） |
| POST | `/api/custom-rules/batch` | 全局 admin；`{action, ids}` 批量 `enable` / `disable` / `delete`，`ids` 1–2000 个，审计记下点名的规则 ID |
| POST | `/api/custom-rules/check?hours=` | 全局 admin；`{content}` 草稿检查，可加载则按 `/api/rules/{id}/backtest` 同口径回测，不保存、不生效 |
| GET | `/api/attack` | ATT&CK 覆盖矩阵：按杀伤链顺序的战术列与技术格，含未打标签、无数据源的规则数 |
| GET | `/api/temporal-gaps?assetId=&from=&to=&limit=` | 该资产的时序检测缺口（`candidate_limit` / `late`），详见 [时序检测](temporal-detection.md#缺口查询接口) |
| GET | `/api/temporal-rule-snapshots?limit=&alertId=` | 已归档的时序规则版本（**全局 admin / analyst**，角色每次从库里取），按首次使用时间倒序：`{items:[{revision,createdAt,format,baseRuleCount,temporalRules}],truncated}`；`limit` 默认 20、范围 1..100。带 `alertId` 时只返回该告警命中时的版本（单事件告警、旧版本告警或调用者看不到的告警返回空列表） |
| GET | `/api/temporal-rule-snapshots/{revision}?rule=` | 按版本哈希取当时的时序规则：`{revision,createdAt,rules:[{id,title,author,kind,groupBy,severity,windowSeconds,threshold,minAssets,references,source,base}]}`，`base` 为该规则引用的基础规则原文；`rule` 只取一条（不存在 404）。按原文重算版本哈希，归档被改动或格式不支持时 500 拒绝展示。权限同上 |

`GET /api/events` 参数：`from`/`to`（RFC3339，默认近 24h）、`assetId`、
`classUid`（1001 文件 / 1007 进程 / 3002 认证 / 4001 网络 / 4003 DNS /
201002 注册表 / 100001 日志）、
`source`（agent/sensor/syslog/suricata/ntopng/nprobe）、`q`（对事件里的字段值做不区分大小写的子串匹配，通配符按字面量处理；不匹配字段名，口径见 [事件表分区](event-partitioning.md#关键词检索索引)）、
`username`（用户名精确匹配）、`srcIp` / `dstIp` / `srcPort` / `dstPort`、
`processName` / `commandLine` / `filePath`（归一化字段文本精确匹配，多个条件为 AND；字段缺失不匹配）、
`cursor`（上次响应的 `nextCursor`，继续读取更早记录，须保持原起止时间及过滤条件）、
`limit`（≤200，默认 100）。响应是对象 `{items, truncated, coverage, nextCursor?, from, to}`：`items` 为事件行；
`from` / `to` 是本次实际查询时间窗，翻页须复用，避免相对时间漂移。结果按 `(ts, id)` 倒序；单页取满且查询覆盖完整时返回 `nextCursor`，否则省略。
游标边界同时应用于热表和冷归档；范围扫描有缺口时不能继续翻页，应收窄查询条件。
非法时间、起止时间倒置或非法游标返回 400。控制台支持本地时间起止选择，按 RFC3339 转换后查询。
`truncated` 表示返回条数达到 `limit`（可能还有更早的，同时带响应头 `X-Truncated: 1`）；
`coverage` 为 `{hot_searched, cold_searched, scan_complete, reason}`，`reason` 非空即本次没查全——
`hot_keyword_degraded`（关键词检索超出时限，只覆盖最近数据）、`keyword_not_searched`（关键词不搜冷归档）、
`no_archive_schema`、`scan_incomplete`、`before_archive`，冷归档口径见 [冷归档](event-archive.md)。
各类事件的字段 schema 见 [events.md](events.md)。

## 威胁情报

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/api/intel/threatbook/lookup` | 微步公网 IP 分析（analyst/admin），body `{ip}`；成功返回供应商、标签、原始依据、查询时间、缓存到期和缓存命中标记。400 参数错误，429 本地额度耗尽，503 未配置密钥，502 上游/查询失败；不会自动加入 IOC 库 |
| GET | `/api/intel` | IOC 清单（含命中计数） |
| POST | `/api/intel` | 单条：`{"kind":"ip\|domain\|hash","value","source","severity","note","expiresInDays"}`，kind 缺省自动识别 |
| POST | `/api/intel/import` | 批量：`{"text":"一行一条","source","severity","expiresInDays","replace"}`，类型自动识别，`#` 行忽略；同来源重复导入即更新级别与有效期（不产生重复），其他来源已有的值跳过；`replace:true` 撤销该来源下本次没出现的旧条目。返回 `{imported,updated,skipped,revoked}`；来源不能以 `feed:` 开头 |
| GET | `/api/intel/sources` | 自定义与导入情报按来源分组：`[{source,count}]`（不含订阅） |
| DELETE | `/api/intel/{id}` | 删除 |
| DELETE | `/api/intel?source=<来源>` | 撤销该来源全部条目（admin，硬删，记审计 `intel_source_deleted`），返回 `{revoked}`；来源为空或以 `feed:` 开头返回 400 |
| GET | `/api/intel/feeds` | 情报订阅：`{feeds:[{id,name,url,severity,enabled,optional,attribution,custom,count,hits,syncedAt,attemptedAt,error}], hits:[命中过的订阅情报], intervalHours}`。`syncedAt` 为最近成功、`attemptedAt` 为最近尝试；配置读取失败返回 500。`/api/intel` 列表不含订阅条目 |
| PUT | `/api/intel/feeds` | `{"enabled":["feodo",...]}` 保存开关并立即同步（admin）；必须提供数组，全部关闭用 `{"enabled":[]}`，缺失或 null 返回 400，不修改配置 |
| POST | `/api/intel/feeds/sync` | 立即同步（admin） |
| POST | `/api/intel/feeds/custom` | 新建自定义订阅（admin）：`{"name","url","format":"list\|hosts\|threatfox","severity"(1–5),"headerName"?,"headerValue"?}`，地址须 HTTPS；地址与认证头加密保存，未配置 `HOST_CREDENTIAL_KEY` 返回 400；新建即开启并立即同步，返回同 GET，审计 `intel_feed_custom_created` 只记主机名。列表里自定义源 `custom` 为 `{format,headerName?}`（内置源为 null），`url` 只有主机名 |
| DELETE | `/api/intel/feeds/custom/{id}` | 删除自定义订阅（admin）并立即同步清掉其条目，返回同 GET；不存在 404，审计 `intel_feed_custom_deleted` |

## 误报抑制

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/suppressions` | 抑制清单（含压掉次数、内置良性链 `builtinKey`/`builtinTitle`）；非 admin 见本组资产的抑制与仓库内置良性链，人工全局抑制仅 admin 可见 |
| POST | `/api/suppressions` | `{"ruleId","assetId"(空=全局),"reason","expiresInDays"(0=长期)}`；需该资产所在组的 analyst，全局抑制仅 admin，否则 403 |
| PATCH | `/api/suppressions/{id}` | 全局 admin；`{"enabled":true\|false}` 启停内置良性链（`createdBy="builtin"`），保留累计命中数、重启不丢开关，落审计 `suppression_enabled` / `suppression_disabled` |
| DELETE | `/api/suppressions/{id}` | 撤销，权限同创建（按该抑制的资产判断）；内置良性链不可删除（400，用 `PATCH` 停用） |
| POST | `/api/suppressions/{id}/review` | 资产所在组 admin；`{"decision":"approve\|reject","note"}`，处理 AI 提议的抑制草案。仅 `proposed` 且绑定资产的可审批；批准时有效期从批准那一刻重算；已处理返回 409；落审计 `suppression_approved` / `suppression_rejected`。草案平时由 AI 审计员评审（`reviewedBy = ai-reviewer`，审计 `suppression_ai_reviewed`），这里处理仍待批准的 |

## 已知自动化

按 SSH 登录身份认出的运维自动化（平台自动识别或组管理员手动添加），命中的告警不进事件与研判（高危例外除外），见
[检测链路 · 已知自动化](detection.md#已知自动化serverinternalautomation)。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/trusted-sources?groupId=` | 列表（含已停用、已过期，不含已删除；带命中次数与最近命中、`origin`(auto/manual)、`pinned`、`evidence` 识别依据、`revokeCause`(verdict=系统按结论停用)、`revokeIncidentId`）；组内成员可看，`groupId` 可省略（看全部可见组） |
| GET | `/api/trusted-sources/candidates?groupId=` | 组内窗口内的 SSH 登录，按（用户、指纹；非公钥登录按来源地址）归并，带登录天数 / 次数 / 主机数、告警与结论统计和 `reason`：`eligible` / `no_key` / `public` / `scattered` / `flagged` / `irregular` / `quiet` / `pending` / `few_verdicts`，另有 `covered`（已被生效条目覆盖）、`declined`（人停用或删除过）、`disabled`（自动识别已关闭）；组管理员 |
| POST | `/api/trusted-sources` | 手动添加 `{"groupId","name","reason","keyFingerprint","sourceCidr","loginUser","expiresInDays"(1–365)}`；指纹与网段至少一个，只填网段时不宽于 /24；组管理员，落审计 |
| PATCH | `/api/trusted-sources/{id}` | 调整 `{"name","reason","expiresInDays"(1–365，从现在起算),"pinned","enabled"}`，字段可选、至少一个；启用已过期的须同时给有效期；重新启用系统停用的会自动固定；组管理员，落审计（`trusted_source_updated` / `_enabled` / `_revoked`），已删除 409 |
| DELETE | `/api/trusted-sources/{id}` | 删除（隐藏并停用，记录保留，自动识别的不会再被加回）；组管理员，落审计，重复删除 409 |
| POST | `/api/trusted-sources/{id}/revoke` | 停用（保留记录，立即生效），同 `PATCH {"enabled":false}`；组管理员，落审计，重复停用 409 |
| GET | `/api/facts?kind=&assetId=&retired=1` | 自治总控的权威事实（钥匙、通道、资产角色、管理员决定、已授权变更），带编号 `ref`（`F-` 加 UUID 末 8 位）、持有人、`shared`（仅 `key` 事实有效，多人/多机共用钥匙标 `true`）、来源、被引用次数与最近引用；按组裁剪，全局事实所有人可见；默认不含已停用的 |
| POST | `/api/facts` | 录入 `{"kind","subject","assetId","groupId","holder","shared","content","expiresInDays"(0=长期，最多 3650)}`：`key` 的 subject 为 `SHA256:` 指纹（可选 `shared: true` 标记共享钥匙，不作为运维会话自动结案依据；非 `key` 类型传 `shared: true` 返回 400），`channel` 为地址或 CIDR，`decision` 为主题，`asset_role` / `change` 须给 `assetId`（组随资产）；`holder` 写 `user:<用户名>` 或 `integration:<集成 ID>`，意图登记按它核对。只有平台管理员，落审计 `fact_created` |
| PATCH | `/api/facts/{id}` | 改 `{"holder","shared","content","expiresInDays"}`（`shared` 仅 `key` 事实可设为 `true`）；平台管理员，落审计 `fact_updated` |
| POST | `/api/facts/{id}/retire` | 停用（保留记录，引用过它的研判还说得清依据）；平台管理员，落审计 `fact_retired`，重复 409 |
| GET | `/api/intents?active=1` | 运维意图（编号 `ref` 为 `I-` 加 UUID 末 8 位），带主机名、是否进行中、是否事后补登；只列覆盖到自己可见主机的 |
| POST | `/api/intents` | 登记 `{"keyFingerprint","sourceAddr","assetIds","category","note","durationMinutes"(≤240),"startedAt"(可选，补登最多 2 小时前)}`。登记人为 `user:<用户名>`，只能为事实库里持有人是自己的钥匙与通道登记（403），须对全部主机有组内 analyst 权限（403），主机 1–20 台、用途在固定目录（deploy / troubleshoot / migrate / inspect / test / maintenance / backup）里（400）。落审计 `intent_registered`，实时推送到通知渠道；`note` 只给人看，不进模型 |
| POST | `/api/intents/{id}/end` | 提前结束；登记人本人或平台管理员，落审计 `intent_ended`，重复 409 |
| GET | `/api/ssh-keys?assetId=` | SSH 授权钥匙盘点观测（按可见资产裁剪，可选按单机筛选）：返回 `{keys, hostConfigs}`，含短指纹、完整 SHA256 指纹、账号、文件路径、选项、注释（仅作提示）、最近登录时间与来源、活跃状态（`active` 90 天内有登录 / `idle` 闲置，在用排前面）、认领状态（`claimed` / `unclaimed`、`shared` 共享标记及匹配的 `key` 事实引用）、新出现关联的写入会话与移除提议状态，以及配置了 `AuthorizedKeysCommand` 的主机摘要；组 viewer |
| POST | `/api/ssh-keys/claim` | 认领钥匙 `{"fingerprint","holder","shared","machine","purpose","groupId","assetId","expiresInDays"(0=长期，最多 3650)}`：确认持有人、是否共享钥匙（`shared`）、所在机器与用途，写入一条权威 `key` 事实并落审计 `fact_created`（同范围已认领返回 409）；只有平台管理员（AI/Pi 无认领工具） |
| GET | `/api/questions?status=open\|answered` | 总控待答问题（编号 `ref` 为 `Q-` 加 UUID 末 8 位）：类型 `kind`（`owner` / `authorization` / `policy` / `permission`）、主题 `subjectKind` + `subject`（`key` 指纹 / `ip` / `asset` 资产 UUID / `domain` 完整主机名 / `change` `<资产 UUID>/<变更标识>`，存量为裸资产 UUID / `rule` 规矩 UUID / `fact` 到期续期的事实 UUID）与短标签 `subjectLabel`（域名与主机名去掉点号链接化）、域名问题的注册域 `domainGroup`（只用于分组展示）与可选父域范围 `scopes`（共享托管、外带、隧道类域为空）、影响的事件与待办数、被问次数；已答的带结构化 `answer`、写回的 `factRef` / `ruleRef`、作答人与时间。待答按创建时间、已答按作答时间排序，最多 500 条；平台管理员看全部，其他人只看证据涉及自己所在组的 |
| GET | `/api/questions/{id}` | 问题详情：上面的字段加证据 `evidence`（来源 `ask_controller` / `closure_review` / `standing_rule` / `renewal`、关联的事件 / 待办 / 会话、审计快照或规矩编号、提问方原文 `note`——可能是攻击者可控的钥匙注释或命令行，只在这里返回）、关联事件（标题、状态）与关联待办（主机、标题、状态）；可见范围同上 |
| POST | `/api/questions/{id}/answer` | 作答，只有平台管理员（403），未知字段 400，已答 409，不提供批量。按类型：归属 `{"choice":"claim","holder","content"(用途)}` 或 `{"choice":"unknown"}`，钥匙写 `key` 事实、地址写 `channel`、主机认领写 `asset_role`、其余（含主机「不认识」）写决定事实；授权 / 权限 `{"choice":"grant"\|"deny","content"(范围),"expiresInDays"(1–365，默认 30)}`，主机与变更的授权写 `change` 事实（算作主机的已授权变更；变更问题的主题带变更标识，只回答同一项变更，内容写明「仅这一项变更」），不授权与其余对象写 `decision` 事实，主题为 `<类型>:<对象类型>:<对象>`，一律带到期；域名问题可带 `"scope"`：省略为仅此主机名（主题 `<类型>:domain:<主机名>`），或 `scopes` 里的某一级父域（主题 `<类型>:domain-tree:<父域>`，覆盖该父域及其全部子域），其他值 400；非域名问题带 `scope` 也 400；续期问题 `{"choice":"grant","expiresInDays"}` 在原到期时间上延长（审计 `fact_renewed`），`deny` 让它按时失效；策略 `{"choice":"rule","ruleId","tier"}`（问的是规矩时只能改这条，档位须在模板允许范围内，审计 `standing_rule_tier_changed`）或 `{"choice":"decision","content"}`。事实组：证据只涉及一个组写到该组，否则全局，资产类随资产。同一事务内写回、标已答、落审计 `question_answered`，并把因本问题阻塞的关联待办解除阻塞、交回平台、立即重新排队；返回 `{factRef?, ruleRef?, requeuedFindings}` |
| POST | `/api/ssh-keys/{id}/propose-removal` | 为指定钥匙观测生成待批移除提议（写入现有审批队列，批准后按指纹核对移除对应行，从不自动删除；已有待批提议时幂等返回）；组管理员 |
| GET | `/api/standing-rules/templates` | 常设规矩封闭动作模板列表（含内置 8 条与按主机长期授权模板、允许档位、默认维护窗口/冷却与默认回退说明）；组 viewer |
| GET | `/api/standing-rules` | 常设规矩列表（编号 `ref` 为 `R-` 加 UUID 末 8 位），带档位（`auto` / `propose` / `human`）、作用范围、维护窗口、冷却、今日与 30 天命中、今日自动执行、最近执行与连续出错自动降级状态；按组裁剪，全局规矩所有人可见 |
| POST | `/api/standing-rules` | 新建自定义或按主机长期授权规矩 `{"actionTemplate","name","conditionSummary","actionParams","tier","groupId","assetIds","maintenanceWindow","cooldownMinutes","enabled"}`；仅平台管理员，落审计 `standing_rule_created` |
| PATCH | `/api/standing-rules/{id}` | 修改规矩启停、档位、作用范围、维护窗口、冷却或模板参数；仅平台管理员，切档落审计 `standing_rule_tier_changed`（其余 `standing_rule_updated`），显式切档或重新启用同时清除连续出错降级标记 |
| DELETE | `/api/standing-rules/{id}` | 删除自定义常设规矩及其执行记录（内置规矩不可删除，400）；仅平台管理员，落审计 `standing_rule_deleted` |
| GET | `/api/standing-rules/{id}/runs?skipped=` | 单条规矩最近 100 条执行记录（命中摘要、档位、状态、封闭命令、结果与明确回退方式 `rollback`）；按组裁剪，默认不含已跳过的记录（条件未满足或预探针失败暂缓重试） |

`GET /api/events` 的条目与 `GET /api/incidents/{id}` 的告警带 `automation: {id, name, watch}`（来自可信来源时；`watch` 为高危例外）。

## 响应处置

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/commands?incidentId=&assetId=&view=summary` | 指令历史，可按事件或主机筛选；传 `page`（1–100000）和 `pageSize`（1–100，默认 20）返回 `{items,total}`，不传 `page` 保持最多 100 条数组。控制台使用 `summary`，不读取或返回 `cmd/stdout/stderr`，保留结果摘要与检测关联。省略 `view` 或使用 `full` 保留完整返回；其他值返回 400 |
| GET | `/api/commands/{id}/verifications` | 同指令可见范围；最近 100 条人工/系统/AI 来源的复核记录，见 [响应复核](response-verification.md) |
| POST | `/api/commands/{id}/verifications` | 组 analyst（或全局 admin）；提交人工复核判断，固定 human 来源并留存证据，见 [响应复核](response-verification.md) |
| GET | `/api/commands/{id}/verifications/{verificationId}` | 同指令可见范围；单条复核的完整留存快照，包括事件原文 |
| GET | `/api/commands/{id}` | 指令详情，按资产组校验权限，包含完整命令与输出 |
| POST | `/api/commands` | `{"kind":"kill_process\|isolate_host\|unisolate_host\|exec\|block_network\|unblock_network\|quarantine_file\|restore_file\|disable_account\|enable_account\|isolate_container\|unisolate_container\|block_execution\|unblock_execution","assetId","incidentId","pid","target"}`（一律真执行，没有演练模式）；封锁、隔离文件、锁定账号、隔离容器、禁止执行必须带 `target`（IP / 网段 / 域名、文件绝对路径、账号名、容器 ID：docker 系 12–64 位十六进制或 LXC VMID；禁止执行接受与资产系统匹配的 Linux / Windows 文件绝对路径；Linux 需要 execblock 构建与 BPF LSM/IMA 支持，缺少构建特性返回 unsupported，内核加载或哈希失败返回 failed），不合法或会封到 server 自己时 400；`exec` 另带 `"cmd"`（必填）与 `"timeoutMs"`（0 = agent 默认 60s），结果回写 `exitCode` / `stdout` / `stderr` / `truncated`（各截断到 64KB） |

需 server 配置 `RESPONSE_ENABLED=true`；隔离要求 `ISOLATION_ALLOW` 包含 server
的 gRPC 端点，否则 agent 拒绝执行。

## AI 助手、记忆与巡检

会话、Copilot、策略技能、可观测性、报告、审批与名单的完整说明见 [AI 运行时与会话后端](ai-runtime.md#前端接口)，预设任务见 [预设任务](ai-runtime.md#预设任务)，长期记忆见 [长期记忆](ai-runtime.md#长期记忆)。下表只列路径与权限。

| 方法 | 路径 | 权限与说明 |
|---|---|---|
| GET | `/api/copilot/active?groupId=` | 组 viewer；获取当前组 Orchestrator Copilot 活跃会话 |
| POST | `/api/copilot/reset` | 组 analyst；重置当前组 Orchestrator Copilot 会话 |
| GET | `/api/incidents/{id}/revisions` | 事件可见组 viewer；获取事件两阶段研判/增强/追问修订记录（`VerdictRevision`） |
| POST | `/api/incidents/{id}/fork-copilot` | 事件所属组 analyst；基于事件调查分支创建/关联 Copilot 对话 |
| GET | `/api/ai/live-agents` | viewer（按可见组裁剪）；当前活跃 AI 任务列表与 `solarisVersion` |
| GET | `/api/ai/events` | viewer（按可见组裁剪）；全局 AI 运行态 SSE 事件流 |
| GET | `/api/incidents/{id}/trace` | 事件可见组 viewer；脱敏后的事件研判/增强工具调用追踪轨迹 |
| GET | `/api/tasks/runs/{sessionId}/trace` | 会话所属组 viewer；脱敏后的定时任务执行追踪轨迹 |
| GET | `/api/ai/sessions/{sessionId}/artifacts/{ref}?offset=&limit=` | 会话所属组 viewer；分页读取脱敏后的 Solaris 工件内容（跨节点经 NATS 路由） |
| GET | `/api/ai/policies` | viewer（按可见组裁剪）；读取全局与组级 L1' AI 策略 |
| PUT | `/api/ai/policies/{scopeKey}` | `global` 限全局 admin，`group:<uuid>` 限该组 admin；更新策略并热生效 |
| GET | `/api/ai/skills` | viewer；列出 L2/L3 AI 技能定义与启停状态 |
| POST / PUT / DELETE | `/api/ai/skills`、`/api/ai/skills/{id}` | 全局 admin；创建、修改或删除技能并经 NATS 原子热同步 |
| POST | `/api/ai/skills/{id}/reset` | 全局 admin；将内置技能重置为默认内容 |
| POST | `/api/agent-sessions` | 组 analyst；创建会话，`subjects` 可绑定 `incident:<id>` 或 `finding:<id>` |
| GET | `/api/agent-sessions?groupId=` | 组 viewer；最近 100 个会话 |
| GET | `/api/agent-sessions/{id}` | 组 viewer；会话状态与元数据 |
| GET | `/api/agent-sessions/{id}/messages?afterSeq=` | 组 viewer；按 seq 分页，每页最多 1000 条 |
| GET | `/api/agent-sessions/{id}/events` | 组 viewer；单会话 SSE 实时事件流（`snapshot`/`delta`/`tool`/`task_board`/`interaction` 等） |
| POST | `/api/agent-sessions/{id}/messages` | 发起人且仍为组 analyst；会话须 idle/failed，支持 `pageContext`，后台运行，返回 202 |
| POST | `/api/agent-sessions/{id}/steer` | 发起人且仍为组 analyst；向运行中会话注入中途引导，204 |
| POST | `/api/agent-sessions/{id}/interactions/{interactionId}` | 发起人或组 admin；回答运行中会话的 `ask_user` 提问，200 |
| GET | `/api/agent-sessions/{id}/tasks` | 组 viewer；读取会话当前或缓存的 Solaris TaskBoard 排查清单 |
| GET | `/api/agent-sessions/{id}/artifacts/{ref}?offset=&limit=` | 组 viewer；按 UTF-8 字节分页读取脱敏后的超大工具产物原文 |
| POST | `/api/agent-sessions/{id}/cancel` | 发起人或组 admin；写入停止请求，204 |
| GET | `/api/agent-reports?groupId=` | 组 viewer；最近 100 份报告，带摘要与当前用户的已读状态 |
| GET | `/api/agent-reports/{id}` | 组 viewer；报告实体 |
| GET | `/api/agent-reports/{id}/html` | 组 viewer；渲染后的 HTML，带 CSP，打开即标已读 |
| GET | `/api/agent-reports/{id}/pdf` | 组 viewer；headless Chromium 打印，找不到浏览器返回 503 |
| POST | `/api/agent-reports/{id}/read` | 组 viewer；标为当前用户已读，204 |
| POST | `/api/agent-reports/read?groupId=` | 组 viewer；列表中最近 100 份全部标已读 |
| GET | `/api/command-policies?groupId=` | 组 admin；高风险命令名单 |
| POST | `/api/command-policies` | 组 admin；`{groupId,origin,pattern}`，201 |
| DELETE | `/api/command-policies/{id}` | 组 admin；204 |
| GET | `/api/approvals?groupId=` | 组 admin；最近 100 个审批（含终态） |
| POST | `/api/approvals/{id}/decision` | 组 admin；`{approve}` 原子决定，204；重复或过期返回 409 |
| GET | `/api/memories` | viewer，按可见组裁剪；长期记忆，最多 1000 条 |
| POST | `/api/memories` | 组 analyst；`{groupId,assetId?,content}`，本组满 200 条返回 409 |
| PATCH | `/api/memories/{id}` | 组 analyst；改写后即算人工记忆，AI 不能再删 |
| DELETE | `/api/memories/{id}` | 组 analyst；删除，写审计 |
| GET | `/api/tasks` | viewer；预设任务列表，含各组下一次运行时间 |
| PATCH | `/api/tasks/{id}` | admin；全局默认开关与周期 |
| PUT | `/api/tasks/{id}/groups/{groupId}` | 组 admin；该组单独开关，null 恢复跟随全局 |
| POST | `/api/tasks/{id}/run` | admin；立即运行，所有组都未开启时 409 |
| GET | `/api/tasks/{id}/runs` | viewer；最近 100 次运行，按组裁剪 |
| GET | `/api/tasks/calendar?from=&to=&tz=` | viewer；任务日历，`from` / `to` 为 RFC3339、跨度不超过 43 天，`tz` 为 IANA 时区。返回范围内的运行与推算的计划（计划时长取最近成功运行的中位数），周期不超过一小时的任务按组按天汇总次数，启用夜间维护时附各晚维护时段；按组裁剪 |

## 资产与管理

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/assets` | 资产清单（含 `groupId`，未分组为 null；`agentVersion` 为 agent 自报版本；以及 `osDisplay`、`role`、`criticality`、`location`、`cloudRegion`、`notes`、`ownerContactId`、`ownerContactName`、`ownerContactOrg`，不含负责人邮箱与手机；`resources` 为选配的主机资源指标，结构同集成接口的 `HostResources`，含 server 计算的 `stale`，没开或没上报过时为 null，见 [采集端详解](collection.md#主机资源指标选配)）；默认不含已下线的主机，`?retired=1` 一起列出（带 `retiredAt`、`retiredBy`、`retiredReason`） |
| POST | `/api/assets/{id}/retire` | 下线主机（组 admin，body `{"reason"}` 必填）：保留记录与历史证据，清掉 agent_id，agent 与探针注册被拒（旧证书也接不回来），不再下发指令，待审批处置作废、生效中的标记解除；全部告警都落在该台或已下线资产上、且无人工接管或锁定的未结案事件自动以 `closed`（`resolvedBy="system"`、`resolutionSource="asset_retired"`）结案并记 `incident_status` 审计（单活循环 `asset-retire-close` 定期兜底）。已经连着的会话在下次重连时被拒 |
| POST | `/api/assets/{id}/uninstall` | 卸载 agent（组 admin，body `{"reason"}` 必填）。主机已下线或没有 agent 时返回 409，平台记录里还有生效中的处置（pending / active）时也返回 409。下发签名的 `uninstall_agent` 指令后立即返回 202 `{commandId,status}`。agent 会再检查一遍本机状态，还有隔离、封锁、执行拦截或隔离文件就回执失败。回执成功后主机自动下线，记在下发人名下，并落审计 `agent_uninstall_requested` / `asset_retired`。通用的 `POST /api/commands` 不接受 `uninstall_agent` |
| POST | `/api/assets/{id}/restore` | 取消下线（组 admin）；agent 重新注册拿新的 agent_id，已因下线结案的事件不重开。用接入令牌重新接入同样会取消下线 |
| GET | `/api/assets/{id}/config` | 该主机的采集配置 |
| PUT | `/api/assets/{id}/config` | 设置采集配置：`{"fileWatchDirs":[...],"collectFiles":true,"collectAuth":true,"collectPersist":true,"collectNetwork":true,"collectInventory":true,"collapsePeriodic":true,"collectResources":false}`。随 agent 下次注册（重连或重启）生效；`collectResources`（主机资源指标）缺省关闭；`collectNetwork` 在 Linux eBPF 与 Windows ETW 路径生效 |
| GET | `/api/assets/{id}/profile` | 资产画像：区域、暴露级别、云环境、监听端口、依赖、AI 标注，以及 `groupId`、`location`、`notes`、`ownerContact`（组 viewer 省略邮箱与手机）。改标注、指派区域与资产图谱、攻击面、区域定义等接口见 [资产图谱与攻击面](asset-map.md#接口) |
| PUT | `/api/assets/{id}/metadata` | 组 analyst；更新资产负责人（`ownerContactId`，须同组，空串清空）、地理位置（`location`）与备注（`notes`），记审计；资产迁组、退组或删组时自动清空负责人 |
| GET / POST | `/api/contacts` | 组 viewer / 组 admin；按 `?groupId=` 列出组内联系人（含关联资产数；viewer 省略 `email`/`phone`），新建 `{groupId,name,email?,phone?,org?,note?}` 记审计 |
| PUT / DELETE | `/api/contacts/{id}` | 组 admin；修改或删除联系人（删除时资产 `owner_contact_id` 置空），记审计 |
| GET | `/api/vulns/summary` | viewer；组内有软件清单的资产漏洞汇总（可修复、高危、暴露、暂无修复），最多 500 台，见 [软件漏洞](vulns.md) |
| GET | `/api/assets/{id}/vulns` | viewer；单台资产的完整漏洞报告，见 [软件漏洞](vulns.md) |
| GET | `/api/assets/{id}/change-records?limit=` | viewer；按 `(asset_id, committed_at)` 索引返回单台资产最近关联的外部仓库变更记录（默认 20 条、最大 100 条；含仓库、短/长 sha、提交时间、作者、标题与正文、改动文件数与路径、命中线索；仅作时间线佐证，不是权威事实） |
| GET | `/api/asset-map?groupId=` | viewer；资产图谱节点与有向边，见 [资产图谱与攻击面](asset-map.md#接口) |
| GET | `/api/attack-surface?groupId=` | viewer；攻击面汇总、暴露面与盲区 |
| GET / POST | `/api/zones` | viewer / 组 admin；区域定义，同名 409。`responseTier` 为自主响应处置等级 `lab` / `production` / `core`，不传为不指定（区域内资产按 AI 定级） |
| PUT / DELETE | `/api/zones/{id}` | 组 admin；不传 `responseTier` 保持原值，null 清空 |
| PUT | `/api/assets/{id}/zone` | 组 admin；`{zoneId}`，null 回到自动划分 |
| GET | `/api/containments?state=&assetId=&page=&pageSize=` | viewer；自主响应决策记录 `{items,total}`，按组可见，来源主机在别组时不给主机名；`state` 可逗号分隔多个（active / executed / expired / lifted / held / skipped / failed） |
| GET | `/api/audit/chain` | 平台 admin；完整核对审计链：`{enabled,sealedSeq,unsealed,ok,brokenAt,reason}`。没配指令签名私钥时 `enabled:false`，见 [自主响应设计](autonomous-response-design.md#p5-进展2026-11-05) |
| GET | `/api/containments/status` | 登录用户；开关、范围、租约时长、近一小时处置与熔断计数、生效中数量；`unavailable` 表示没开 `RESPONSE_ENABLED`，`enabledLocked` / `scopeLocked` 表示被环境变量锁定 |
| PUT | `/api/containments/config` | 全局 admin；`{enabled, scope}` 开关自主响应、改范围（`lab` / `all`），各节点 5 秒内生效，记审计。被环境变量锁定的字段改动返回 409，没开 `RESPONSE_ENABLED` 时开启返回 409 |
| POST | `/api/containments/{id}/lift` | 组 analyst；`{reason?}` 人工解除封锁、隔离主机、隔离容器，或恢复隔离文件、锁定账号：下发恢复动作，送达才记 lifted；解除之前的证据不再触发同一处置。结束进程撤不回、不在生效中的返回 409 |
| PUT | `/api/assets/{id}/response-tier` | 组 admin；`{tier}` 人工指定自主响应处置等级并锁定（AI 不再覆盖），null 解锁并请 AI 重新定级；运行 OpenXDR server 的资产始终按核心处理，见 [自主响应设计](autonomous-response-design.md) |
| POST | `/api/assets/{id}/annotate` | 组 analyst；请求 AI 重新标注，未配置模型返回 503 |
| PUT | `/api/assets/{id}/services` | 组 analyst；人工标注服务 `{port,name,note?,risk?}` |
| GET | `/api/users` | 用户列表（admin） |
| POST | `/api/users` | 建号：`{"username","password","role"}`（admin） |
| POST | `/api/users/{id}/password` | 重置密码（admin） |
| DELETE | `/api/users/{id}` | 删号（admin） |
| GET | `/api/audit?q=` | 审计日志（admin，最新 500 条）；`q` 对用户名、动作、对象、详情做不区分大小写的子串匹配；取满 500 条时带 `X-Truncated: 1` |
| GET | `/api/settings/notify` | 通知配置 `{url,format,linkBase,minSeverity}`（admin）。未保存过时返回环境变量默认值 |
| PUT | `/api/settings/notify` | 保存通知配置（admin）；`format` 取 generic / dingtalk / feishu / wecom，地址须为 http(s) |
| POST | `/api/settings/notify/test` | 用请求体里的配置（不保存）发一条测试消息（admin），推送失败返回 502 |
| GET | `/api/setup` | 安装初始化状态 `{agreementVersion,accepted,acceptedBy,acceptedAt,onboarded}`（所有登录用户）。已有组或主机的实例 `onboarded` 恒为 true |
| POST | `/api/setup/agreement` | 管理员同意用户协议 `{version}`，版本须与当前 `agreementVersion` 一致，否则 409；落审计 `agreement_accepted` |
| POST | `/api/setup/onboarded` | 结束首次引导 `{skipped:[...]}`（admin），须先同意协议；落审计 `onboarding_finished` 并记下跳过的步骤 |
| GET | `/api/settings/ai` | AI 与外部情报配置（admin）：端点、研判/标注模型、助手模型（`piModel`）、协议与备用服务、反向解析、VT 转情报阈值；密钥只返回是否已设与末四位；`source` 标明每项来自控制台还是环境变量 |
| PUT | `/api/settings/ai` | 修改（admin）：只改出现的字段；密钥传空串表示清空；`reset` 列出的项回到环境变量。未配置 `HOST_CREDENTIAL_KEY` 时拒绝保存密钥 |
| POST | `/api/settings/ai/test` | 用请求体里未保存的值测试（admin）：`target` 为 model / piModel 时发一句最短对话，vt 时查一个公共地址；失败返回 502 |
| GET | `/api/settings/ai/accuracy?days=` | 研判准确度（admin，默认 90 天）：总体、按研判模型、按规则的独立复核数、AI 判良性数与其中的漏判、AI 告警数与其中的误判、采纳 AI 与自动结案数，及最近 10 条漏判与误判。只有人写理由的结案算独立复核 |
| GET | `/api/settings/ai/usage?days=&tz=` | AI 用量（admin）：按天、用途（chat / task / triage / annotate / explain）、模型聚合的 token 与调用次数，及用量最多的 10 个会话 |

## 资产组

一台主机属于至多一个组；用户在每个组内有各自角色（admin / analyst / viewer），
全局 admin 天然是所有组的 admin。实现见 `server/internal/api/groups.go`。

**按组裁剪**：非 admin 用户在资产、事件、告警、incident、指令、采集配置、统计与 incident 报告上
只看得到自己所在组的资产（`server/internal/api/scope.go`）。未分组资产与无归属数据（如 syslog）
只有全局 admin 可见；incident 的全部告警都落在可见资产上才可见，跨组 incident 只有 admin 能看。
写操作在全局角色之外，还要求目标资产所在组内角色达到 analyst，否则 403；读不到的资源一律 404。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/groups` | 当前用户可见的组：`[{"id","name","role","assetCount"}]`，非成员看不到 |
| POST | `/api/groups` | 建组：`{"name"}`（admin） |
| DELETE | `/api/groups/{id}` | 删组：资产退回未分组，成员关系清除（admin） |
| GET | `/api/groups/{id}/members` | 成员名单（组 admin） |
| PUT | `/api/groups/{id}/members/{userId}` | 设定成员角色：`{"role"}`，不存在则添加（admin） |
| DELETE | `/api/groups/{id}/members/{userId}` | 移除成员（admin） |
| PUT | `/api/groups/{id}/assets/{assetId}` | 资产归入该组，离开原组（admin） |
| DELETE | `/api/groups/{id}/assets/{assetId}` | 资产移出该组；不在此组返回 409（admin） |

建组自带 AI 高风险命令名单并自动开通组查询身份；删组一并回收（见 `docs/ai-runtime.md`）。

## 身份

全局身份图（合并规则与边界见 [身份来源与关联](identity-correlation.md#全局身份图)）。读按组成员（viewer 起），
确认/拒绝/撤销要求组内 analyst 以上；不可见与不存在统一 404，列表组外返回空。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/identities?groupId=&q=&kind=&limit=&offset=` | 组内身份列表 `{items,truncated}`；`q` 匹配账号名 / SID / 主机名，`kind` 为 `directory` / `host`，`limit` 1–200 |
| GET | `/api/identities/{id}?hours=` | 身份详情：`identity`、链接的 `accounts`（依据、置信度、证据、来源、近期登录）、`history`（最近 50 条撤销记录）；`hours` 默认 168，1–720 |
| GET | `/api/identities/{id}/candidates` | 合并候选（同名、相似名、SID 对应多个目录账号），最多 50 条，带方向与拒绝记录 |
| POST | `/api/identities/{id}/links` | `{"accountId"}` 确认把账号并入该身份；候选已不成立或已被拒绝时 409；落审计 `identity_link_confirmed` |
| POST | `/api/identities/{id}/rejections` | `{"accountId"}` 判定不是同一人；落审计 `identity_candidate_rejected` |
| DELETE | `/api/identity-links/{id}` | 撤销人工链接，账号回到默认归属；系统链接 409；落审计 `identity_link_revoked` |
| DELETE | `/api/identity-rejections/{id}` | 撤销拒绝；落审计 `identity_candidate_rejection_revoked` |
| GET | `/api/identity-directories?groupId=` | 组成员（viewer 起）；目录来源与最近一次同步状态，见 [目录与同步状态查询](identity-correlation.md#目录与同步状态查询) |
| GET | `/api/identity-directories/{sourceId}/accounts` | 组成员；目录账号，`limit` 1–200，`after` 游标 |
| GET | `/api/identity-directories/{sourceId}/runs` | 组成员；最近同步运行记录 |
| GET | `/api/identity-observations?assetId=` | 观察与资产所在组都须是成员（全局 admin 放行）；`from`/`to` 默认近 24 小时，见 [身份来源与关联](identity-correlation.md) |
| GET | `/api/identity-observations/{eventId}/directory-accounts` | 同上；登录 SID 与目录账号的精确匹配候选，见 [登录记录的目录账号候选](identity-correlation.md#登录记录的目录账号候选) |
| GET | `/api/identity-observations/{eventId}/local-accounts` | 同上；Linux 登录与本地账号快照的候选 |
| GET | `/api/local-account-snapshots?assetId=` | 同上；最近 24 小时本地账号快照，见 [本地账号快照查询](identity-correlation.md#本地账号快照查询) |
| GET | `/api/local-account-snapshots/{eventId}` | 同上；单次快照及账号列表，不可见返回 404 |
| GET | `/api/assets/{id}/identity-accounts?hours=` | 资产账号视图：`accounts`（近期登录与所属身份）、`unmatched`（未关联到账号的 Linux 登录）、`pending`（待后台关联数）；`hours` 默认 24 |

登录观察、本地账号快照与目录状态等只读接口见 [身份来源与关联](identity-correlation.md)。

## 主机接入

文档导入、凭据管理和 SSH 纳管接口见 [文档导入与主机纳管](host-enrollment.md#api)。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/enroll-tokens/status` | 在线接入是否可用：`{enabled, reason, platforms}`，`reason` 说明缺什么配置 |
| GET | `/api/enroll-tokens?groupId=` | 本组令牌列表（组 admin），不含明文 |
| POST | `/api/enroll-tokens` | `{"groupId","days"}` 签发令牌（组 admin），`days` 缺省 7、最长 30；明文 `token` 只在此返回一次 |
| DELETE | `/api/enroll-tokens/{id}` | 撤销令牌（组 admin） |

文档导入与 SSH 纳管接口均为组 admin（`/api/host-import/status` 登录即可），字段细节见 [文档导入与主机纳管](host-enrollment.md#api)：

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/host-import/status` | 登录即可；凭据存储、SSH 纳管与 AI 解析的能力状态 |
| POST | `/api/host-import/extract` | 组 admin；上传文档，返回原文与图片，敏感响应禁止缓存 |
| POST | `/api/host-import/analyze` | 组 admin；后台 AI 解析任务，立即返回 `{id,status}` |
| GET / DELETE | `/api/host-import/analyze?groupId=` | 组 admin；读取最近一次解析结果 / 删除该结果 |
| POST | `/api/host-import/preview`、`/commit` | 组 admin；预览（不含秘密）与单事务提交，提交时重新解析并核对摘要 |
| POST | `/api/host-import/confirm` | 组 admin；确认主机清单，无模型调用 |
| GET | `/api/host-import/credentials?groupId=` | 组 admin；仅凭据元数据 |
| DELETE | `/api/host-import/credentials/{id}` | 组 admin；删除凭据，不卸载 agent、不删资产 |
| POST | `/api/host-import/credentials/{id}/enroll` | 组 admin；`{fingerprint}` 显式安装，成功不代表已在线 |

以下端点**免登录**，由安装脚本调用：

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/enroll/install.sh` | Linux 安装脚本，参数 `<控制台地址> <令牌>` |
| GET | `/api/enroll/install.ps1` | Windows 安装脚本，参数同上 |
| GET | `/api/enroll/uninstall.sh` | Linux agent 卸载脚本，给连不上平台的主机用，`--force` 放弃残留处置。安装时会在主机上留一份 `/usr/local/bin/openxdr-agent-uninstall` |
| GET | `/api/enroll/uninstall.ps1` | Windows agent 卸载脚本，`-Force` 同上。安装时会留一份 `%ProgramData%\OpenXDR\uninstall.ps1` |
| GET | `/api/enroll/agent/{platform}` | agent 安装包，`linux-amd64` / `linux-arm64` / `windows-amd64` |
| GET | `/api/enroll/sensor-install.sh` | 流量探针安装脚本，参数 `<控制台> <令牌> <网卡>`，见 [采集端](collection.md) |
| GET | `/api/enroll/sensor/{platform}` | 流量探针安装包，平台写法同 agent 安装包 |
| POST | `/api/enroll/register` | `Authorization: Bearer <令牌>`，请求体 `{"hostname","os","csr"}`；返回 `{server, ca, cert}`。令牌无效 401，主机名已有在线 agent 或主机已在别组 409，接入未启用 503 |

## 对接示例：定时同步情报源

```bash
# 登录拿 cookie
curl -c cookie.txt -X POST http://xdr:8080/api/login \
  -d '{"username":"feeds-bot","password":"..."}'

# 把情报源导出的清单灌进去，30 天有效期
curl -b cookie.txt -X POST http://xdr:8080/api/intel/import \
  -H 'Content-Type: application/json' \
  -d "{\"text\": \"$(tr '\n' '\\n' < feed.txt)\", \"source\": \"feed-x\", \"expiresInDays\": 30}"
```

## 资产台账导出

`POST /api/assets/export` 使用登录 cookie，viewer 可导出可见组内资产。请求：

```json
{"format":"csv","selection":{"mode":"filter","q":"web","groupId":""}}
```

`format` 为 `csv` 或 `json`。筛选模式匹配主机名（不区分大小写）或 IP 子串，
`groupId` 空表示全部可见组，`ungrouped` 表示未分组（仅全局 admin 可见）。
勾选模式改为 `selection: {"mode":"ids","ids":["UUID"]}`，不能混用筛选条件。
若勾选了无权访问或已删除资产，整次返回 404，不能部分导出。

最多 10,000 条、编码后最多 32 MiB；超过返回 422，应缩小范围，不静默截断。
CSV 为 UTF-8 BOM，固定英文表头，多个 IP 用分号分隔，危险表格公式前加单引号；
JSON 保留原值，结构为 `{schemaVersion, exportedAt, filters, count, items}`。
字段仅含资产标识、主机名、OS、IP、组、agent/sensor 版本与最近心跳及主机状态，
不包含密码、私钥、配置或原始健康数据。

响应带附件文件名、`X-Exported-At`、`X-Export-Count`、`X-Request-ID` 和 `Cache-Control: no-store`。
导出审计表示服务端生成并开始交付，不代表客户端保存成功。

## 外部系统只读 API

机器接口使用 `/api/integration/v1/`，仅接受 `Authorization: Bearer oxi_...`，不接受浏览器 cookie；
该令牌也不能访问浏览器管理 API。契约见 [integration-v1.yaml](openapi/integration-v1.yaml)。

不需要额外环境变量：游标签名密钥由 `HOST_CREDENTIAL_KEY` 派生，未配置主密钥时返回 503。
更换主密钥使旧游标失效，但不会吊销 Token。没有启用的集成和有效 Token 就没有外部访问。
`GET/PUT /api/system-integrations/outbound-allow`（全局管理员）读写事件推送的内网放行清单 `{entries,locked}`，
环境变量 `INTEGRATION_WEBHOOK_ALLOW` 配置时 `locked=true`，修改返回 409。
管理员在「系统集成」创建身份、负责人、授权组和 scope，再签发 1–365 天 Token（默认 90 天）。
空组列表不授予任何资源权限。Token 秘密仅显示一次，后端只存摘要；轮换采用签发新令牌后吊销旧令牌。

| 方法 | 路径 | Scope |
|---|---|---|
| GET | `/api/integration/v1/assets?q=&groupId=&limit=&cursor=` | `assets:read` |
| GET | `/api/integration/v1/assets/{id}` | `assets:read` |
| GET | `/api/integration/v1/incidents?status=&createdFrom=&createdTo=&limit=&cursor=` | `incidents:read` |
| GET | `/api/integration/v1/incidents/{id}` | `incidents:read` |

分页默认 100、最大 500，按 ID 排序，响应含 `items,nextCursor,hasMore,observedAt`。
创建时间范围采用含下界、不含上界。游标有效期一小时，绑定身份、Token、过滤条件、组及权限版本；
权限变化后从第一页重新查询。跨页不保证一致快照，不能仅因一次全量读取缺失就自动删除 CMDB 资产。
跨组 incident 只有全部告警资产都在授权组内才可见；无告警或无归属告警不开放。
每个集成在每个节点平均 60 请求/分钟、突发 20，429 带 `Retry-After`；不等于集群全局硬额度。

资产（列表与单个）带 `resources`：主机资源指标（磁盘、内存、交换区、CPU、负载、开机时长），供北塔等运维大屏按 JSON 拉取。
这是选配采集，主机的采集配置开启 `collectResources` 才有，否则为 null。只保留最新一份样本（agent 每 60 秒采样），
不提供历史；`stale` 由 server 计算，样本超过 5 分钟为 true。`load1/5/15` 只有 Linux 有，`cpuPercent` 在 agent 启动后的首个样本里省略，
都是省略字段而不是填 0。不做阈值告警，阈值由接入方判断。字段见 OpenAPI 的 `HostResources`。

浏览器管理入口（全局 admin，cookie）：`GET/POST /api/system-integrations`、
`PUT /api/system-integrations/{id}`、`GET/POST /api/system-integrations/{id}/tokens`、
`DELETE /api/system-integrations/{id}/tokens/{tokenId}`。集成更新为完整替换，包含
`name,purpose,ownerId,enabled,scopes,groupIds`；令牌签发包含 `days,scopes`。
删除仍负责启用中集成的用户返回 409，须先转交或停用。

### 事件订阅与工单回写

集成增加 `tickets:write` 和 `incidents:resolve` scope。启用回写还必须在集成管理中设置
`resolutionEnabled=true`、`allowedResolutions`（closed/authorized/false_positive/open 的子集）。外部只读查询与 Webhook 推送的 `status` 新增终态枚举 `authorized`（向后注意：老消费者若对 `status` 做严格枚举校验请先适配；入向工单回写仍受 `allowedResolutions` 白名单限制，未勾选 `authorized` 的旧集成不能回写该状态）。
恶意判定按误报关闭还需要 `allowMaliciousFalsePositive` 和调用方 `confirmMalicious=true`。

- `PUT /api/integration/v1/incidents/{id}/tickets/{externalId}`：`{url,status,title}`，只修改本集成工单关联，不改变事件状态。
- `POST /api/integration/v1/incidents/{id}/resolution`：`{externalId,expectedRevision,status,note,operator?,confirmMalicious?}`；必须先关联本集成工单，关闭或误报说明不可为空。
- 两个写接口均要求 `Idempotency-Key`；同键同请求复用结果，同键不同请求返回 409。
  幂等窗口 7 天，复用前重新核验当前权限；过期后仍有版本与工单唯一约束保护。
- `GET /api/incidents/{id}/tickets` 为浏览器查看关联工单的接口，权限与事件详情相同。

`suricata:write` scope 供 Suricata 探针写入告警：`POST /api/integration/v1/suricata/events`，集成须恰好授权一个组，
不受上述限流，详见 [suricata.md](suricata.md)。

管理员 cookie API：

| 方法 | 路径，相对 `/api/system-integrations/{id}` | 说明 |
|---|---|---|
| GET / POST | `/subscriptions` | 列表/创建；创建返回一次性 base64 签名秘密及 keyId |
| PUT | `/subscriptions/{subscriptionId}` | 完整更新 name/url/groupIds/kinds/enabled；movePending 默认 false |
| DELETE | `/subscriptions/{subscriptionId}` | 停用并软删除，取消积压，历史记录保留 |
| POST | `/subscriptions/{subscriptionId}/rotate` | 暂停且无活跃在途租约后轮换密钥，仅返回一次秘密；待发消息改用新密钥 |
| POST | `/subscriptions/{subscriptionId}/test` | 排队 integration.test 消息，不生成真实 incident |
| GET | `/deliveries?status=&subscriptionId=&from=&to=&limit=&offset=` | 状态、订阅与 RFC3339 时间筛选；默认 50 条、最大 200，返回 items/total/limit/offset/truncated 及全集成积压 summary；送达不代表工单创建成功 |
| GET | `/deliveries/{deliveryId}/attempts` | 最近 100 次投递尝试，不存远端完整响应 |
| POST | `/deliveries/{deliveryId}/retry` | 重放 dead 投递，保留 eventId，重置 24 小时尝试窗口 |

订阅事件为 incident.created、incident.triaged、incident.evidence_updated、incident.status_changed。
默认建议订阅 triaged，无 AI 部署可订阅 created。暂停期间新事件不补发；旧积压保留。
URL 更改默认保留旧积压目标；movePending=true 显式改投尚未发送和失败记录，在途请求无法撤回。
签名头为 `X-OpenXDR-Event-ID`、`X-OpenXDR-Timestamp`（Unix 秒）、`X-OpenXDR-Key-ID`、
`X-OpenXDR-Signature`。使用 base64 解码后的秘密，对 UTF-8
`timestamp + "." + eventId + "." + rawBody` 计算 HMAC-SHA256，签名为小写十六进制。
接收方须校验时间窗口（建议 5 分钟）、签名并持久去重。事件可能重复及乱序，使用 revision 防止旧状态覆盖新状态。

### 外部变更记录源（GitHub 提交同步）

把外部代码与基础设施配置仓库的提交记录增量同步入库，确定性抽取资产线索（主机名、`rs-<主机名>` 别名、内网 FQDN、唯一归属 IP、PVE VMID 如 `VM 145` / `pve1 VM 116`、LXC 容器名）关联纳管资产，在研判、Pi 调查与结案审计中作为非权威时间线佐证注入。只读访问令牌使用 `HOST_CREDENTIAL_KEY` 绑定记录 ID 加密存储；只存提交元数据、说明与改动文件路径，不存文件内容与 diff。

浏览器管理入口（全局 admin，cookie）：

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/system-integrations/change-sources` | 返回 `{vaultConfigured, items}`，只暴露令牌是否已配置及尾号提示 `tokenHint`，永不返回密文或明文 |
| POST | `/api/system-integrations/change-sources` | 创建来源 `{provider?:"github", repo:"owner/repo", name?, branch?, token?, enabled}`；携带 `token` 但未配 `HOST_CREDENTIAL_KEY` 返回 503，同仓库重复返回 409 |
| PUT | `/api/system-integrations/change-sources/{id}` | 更新来源；`token` 留空保留原令牌，`clearToken:true` 清除已保存令牌；变更 `repo` 或 `branch` 时重置增量游标 |
| DELETE | `/api/system-integrations/change-sources/{id}` | 删除该变更记录源及其已入库的提交记录与资产关联 |
| POST | `/api/system-integrations/change-sources/{id}/sync` | 立即触发单源增量同步（与后台单活周期循环按源级锁互斥），返回 `{added, source}` |


## 独立欺骗引擎

引擎使用独立运行协议，管理接口仍走 cookie 和组权限。契约类型定义在 `server/deception/contract/engine.go`，实施说明见 [运行包说明](../integrations/dygk/README.md)。

| 方法和路径 | 权限与用途 |
| --- | --- |
| `GET /api/deception/releases` | 登录后读取最近 200 个已登记版本 |
| `GET /api/deception/hosted-release` | 当前托管引擎回报的可用版本，未在线时返回 null |
| `POST /api/deception/releases` | 全局 admin 准入版本，字段 `engine/version/digest/protocol/stateSchema` |
| `POST /api/deception/releases/{id}/disable` | 全局 admin 停用版本，后续运行认证拒绝 |
| `GET /api/decoys/{id}/revisions` | 当前资产组 viewer，最多 100 条并返回 `more` |
| `POST /api/decoys/{id}/revisions` | 组管理员且全局至少 analyst；传 `releaseId/config/expectedRevision`，`config.hosted=true` 由平台统一启动；确认旧实例已停止后创建不可变修订 |
| `POST /api/decoys/{id}/stop` | 同上；只请求停止，202 不代表实例已退出 |
| `GET /api/deception-runtime/v1/deployments/{id}/config` | 单登记 Bearer 令牌，绑定资产当前组和修订 |
| `POST .../handshake` | 实例、修订和精确产物握手并领取 starting 租约 |
| `POST .../lease` | 单实例状态转换，需 `X-Decoy-Instance` 和 `X-Decoy-Revision` |
| `POST .../observations` | 每批 1–100 条白名单事实，按事件 ID 确认持久化；相同 ID 不同内容 409 |
| `GET /api/deception/hosted-status` | 任意已登录用户；托管引擎最近心跳，30 秒内视为在线 |
| `GET /api/decoy-profiles`、`GET /api/ssh-decoy-profiles` | 登录即可；载体与策略元数据，不含模板正文 |
| `GET /api/decoy-install/status` | 登录即可；远程安装的配置开关，不代表目标可安装 |
| `GET /api/ssh-decoys?groupId=` | 组 viewer；每页最多 50 条，返回 `{items, more}` |
| `POST /api/ssh-decoys` | 组 admin；`{assetId, profile, port}`，资产须已分组；`kind` / `resource` 用于多载体登记 |
| `POST /api/ssh-decoys/{id}/revoke` | 组 admin；幂等撤销，保留历史记录 |
| `GET /api/decoys`、`POST /api/decoys` | 同 `/api/ssh-decoys`（别名），见 [多载体诱饵](multi-carrier-decoys.md) |
| `POST /api/decoys/{id}/token` | 组 admin；签发或轮换运行令牌，与审计同事务 |
| `POST /api/decoys/{id}/revoke` | 组 admin；等同 `POST /api/ssh-decoys/{id}/revoke` |
| `GET /api/decoys/{id}/observations` | 资产所在组 viewer；最近 100 条观察，返回 `more` |
| `POST /api/decoys/{id}/observations/{observation}/review` | 组 analyst；对访问类观察提交复核并开单，生命周期事件不能复核 |
| `POST /api/decoy-install/{id}` | 组 admin；经 SSH 远程安装运行端，见 [多载体诱饵](multi-carrier-decoys.md) |
| `GET /api/decoy-runtime/{id}/config`、`POST /api/decoy-runtime/{id}/lease`、`POST /api/decoy-runtime/{id}/events` | 单登记 Bearer 令牌；旧版运行端接口，保留兼容，新协议见 [引擎设计](deception-engine-design.md) |
| `POST /engine/poll`、`POST /engine/finished` | 仅托管引擎控制通道（Unix socket，权限 0600），不在 `:8080` 上；拉取下发任务、回报实例退出 |

观察字段为 `eventId/streamEpoch/sequence/occurredAt/session/kind/count`；不接受 IP、自由文本、平台身份或原始请求体。新协议每登记滚动 24 小时最多 10000 条；旧接口保持每日 1000 条。旧路径不会接受已启用修订的登记，防止协议降级。

### 研判执行记录

`GET /api/incidents/{id}/triage-runs?page=1`：沿用事件的 viewer/组权限，
每页 20 条，按开始时间倒序返回 `{items, more}`。记录字段为 snake_case：
`started_at/ready_at/finished_at`、`trigger`、`status`、`model`、`error_code`、
`duration_ms/model_ms/tool_ms`、`model_calls/tool_calls/tool_errors`、`tool_details`（顺序数组，工具名、duration_ms、failed，可选 returned/truncated；不含查询原文）、
`input_tokens/output_tokens`。`ready_at` 未知时省略；
`lease_replaced` 表示崩溃后接管，结束时刻为发现中断的时刻，不是真实执行结束时刻。
不返回模型凭据、提示词或原始工具结果。仅有本版本上线后的记录。

运行中记录的 `heartbeat_valid` 按事件当前执行身份与心跳判断；为 false 时界面显示未确认，不能据旧 running 记录断言任务仍在运行。

### 运维意图登记

集成 Token 授权 `intents:write` 后，可 POST `/api/integration/v1/intents` 登记运维意图，请求体与控制台的 `POST /api/intents` 相同。
登记人记为 `integration:<集成 ID>`，只能为事实库里持有人是这个集成的钥匙与通道登记，主机限于集成被授权的组；
返回 `{"id","ref","startsAt","expiresAt","late"}`。凯伊等运维会话动生产前用它登记，Token 不放在纳管主机上。
研判怎么用意图见 [自治总控设计](autonomy-controller-design.md)。

### 外部流量接入

集成 Token 授权 `flows:write` 且恰好一个组后，可 POST 一条标签式 JSON 到
`/api/integration/v1/flows/ntopng/events` 或 `/api/integration/v1/flows/nprobe/events`。
报文上限 256 KiB，持久队列确认后返回 202，失败保留原报文重试；重复提交幂等。
字段、时间口径、导入工具与资产归属边界见 [流量接入](../integrations/flows/README.md)。
