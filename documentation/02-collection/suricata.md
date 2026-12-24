# Suricata EVE 告警接入

OpenXDR 接收外部 Suricata 已产生的 EVE `alert` 事件，经独立集成 Token 写入持久事件队列，复用平台的信封归一化、幂等、抑制、去重、关联与 AI 研判管线。Suricata 独立执行自己的 `.rules`：平台不执行该规则格式、不管理规则更新、不替换 [流量探针 sensor](sensor.md)，也不凭单条签名直接下发阻断。源码入口为 `server/internal/suricata/`（EVE 解析与接收）、`server/internal/ingest/suricata.go`（信封与资产归属）与 `server/cmd/suricata-import/main.go`（批量导入工具）。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[事件模型参考](../01-overview/events.md)、[检测与降噪主链路](../03-detection/pipeline.md)、[误报抑制](../03-detection/suppress.md)、[关联引擎与跨主机攻击](../03-detection/correlation.md)、[AI 事件研判](../03-detection/triage.md)、[外部系统集成](../07-platform/integrations.md)、[REST API 参考](../07-platform/api.md)、[部署与使用手册](../deployment.md#外部系统集成-api)、[OpenAPI 契约](../openapi/integration-v1.yaml)。

## 1. 总览与边界

| 项 | 当前实现 |
|---|---|
| 接入端点 | `POST /api/integration/v1/suricata/events`（`server/internal/integration/service.go:160`、`:215-217`） |
| 认证 | `Authorization: Bearer oxi_...` 集成 Token，需 `suricata:write`（`server/internal/integration/service.go:173-239`） |
| 报文 | 每次一个完整 JSON 对象（单条 EVE `alert`），上限 256 KiB（`server/internal/suricata/http.go:11-20`） |
| 事件 | `source=suricata`、`class_uid=2004`；规则 ID `suricata:<gid>:<sid>`（`server/internal/ingest/suricata.go:30`、`server/internal/suricata/eve.go:120`） |
| 平台闸门 | 控制台启用集成并签发有效 Token；未配 `HOST_CREDENTIAL_KEY` 时整个集成 API 返回 503（`server/internal/integration/service.go:169-172`、`server/main.go:1531-1538`） |
| 异步语义 | 202 仅表示已进入持久事件队列，不表示已落库、已出告警或已完成研判（`server/internal/suricata/http.go:27-32`） |
| 不做什么 | 不执行/同步 Suricata 规则；只收 `event_type=alert`（DNS、HTTP、flow 等独立事件不导入，避免与 sensor 重复）；不据单条签名直接阻断（`server/internal/suricata/eve.go:60-62`） |

## 2. 配置

接入走[外部系统集成 API](../deployment.md#外部系统集成-api)，没有 Suricata 专属环境变量。前提是已配置 `HOST_CREDENTIAL_KEY`（base64 编码 32 字节密钥，`server/internal/hostimport/vault.go:51-57`）；`publicMux` 用它经 HKDF 派生游标密钥 `openxdr/integration-cursor/v1`，密钥格式无效则启动即退出，未配置则集成 API 返回 503（`server/main.go:1531-1561`、`server/internal/hostimport/vault.go:42-49`）。

1. 全局管理员在控制台「系统集成」创建并启用集成（`/api/system-integrations`，仅 `admin` 可管理，`server/internal/api/integrations.go:371-380`）。
2. scopes 勾选「Suricata 告警写入」（`suricata:write`），授权组**恰好一个**；保存时含 `suricata:write` 或 `flows:write` 而组数不为 1 直接 400（`server/internal/api/integrations.go:179-183`）。运行时授权组数不为 1 也回 403（`server/internal/integration/service.go:283-285`）。
3. 为该集成签发 Token（`POST /api/system-integrations/{id}/tokens`）：Token scope 必须是集成 scope 子集（`server/internal/api/integrations.go:313-318`）；有效期 `days` 缺省 90、范围 1..365（`server/internal/api/integrations.go:293-299`）；明文 `oxi_` + 32 字节随机数的 base64url，仅在签发响应中出现一次，库里只存 SHA-256 摘要与前 12 字符前缀（`server/internal/api/integrations.go:319-324`、`server/internal/integration/service.go:47-50`）。未配主密钥时签发返回 409（`server/internal/api/integrations.go:300-303`）。
4. 吊销 `DELETE /api/system-integrations/{id}/tokens/{tokenId}` 置 `revoked=true`（`server/internal/api/integrations.go:339-370`）；到期、吊销、集成停用均在下一次请求认证时立即生效（`server/internal/integration/service.go:180-197`）。

`suricata:write` 属于持续数据流，不受面向人工调用的令牌桶限流（`server/internal/integration/service.go:240-253`）：普通调用 20 令牌、每秒补 1，写调用 10 令牌、每 6 秒补 1，Suricata 写入跳过两者，只受 256 KiB 报文上限与队列背压（503）约束。改集成名称不影响幂等与去重（探针身份取集成 ID，`server/internal/integration/service.go:291`）；改授权组只影响之后的投递，不重写已入队信封的来源组。

## 3. 接口：请求、响应与错误

请求体为单条 EVE `alert` JSON 对象；不支持 JSON 数组、JSONL 多对象或 Content-Type 强校验。鉴权与错误响应为 JSON `{"error":{"code","message","requestId"}}`（`server/internal/integration/service.go:149-151`），每个响应带 `X-Request-ID`（`:167`）；成功 202 无响应体（`server/internal/suricata/http.go:32`）。

| HTTP | `error.code` | 触发条件与处理 |
|---|---|---|
| 202 | — | 队列确认持久接收（`server/internal/suricata/http.go:27-32`）；不代表已落库/已研判 |
| 400 | `invalid_argument` | EVE 无效、非 `alert`、时间/IP/协议/告警字段不合法等（`server/internal/suricata/http.go:21-25`、`server/internal/integration/service.go:292-295`）；修正数据，不要盲目重试 |
| 401 | `unauthorized` | 头不是 `Bearer oxi_...` 或超 256 字符、Token 不存在/已吊销/已过期、集成已停用、集成负责人不存在（`server/internal/integration/service.go:173-201`） |
| 403 | `forbidden` | 集成或 Token 缺 `suricata:write`（`:236-239`），或授权组不是恰好一个（`:283-285`） |
| 404 | `not_found` | 方法/路径不在 scope 映射内（`:232-235`）或 mux 未匹配 |
| 413 | `payload_too_large` | 报文超 256 KiB 或读取失败（`server/internal/suricata/http.go:16-20`） |
| 503 | `unavailable` | 未配 `HOST_CREDENTIAL_KEY`（`:152-155`）、认证/授权/令牌使用信息读写失败、`s.Suricata` 回调为空（`:262-265`）、队列发布失败（`server/internal/suricata/http.go:27-31`）；保留原始事件，恢复后重传 |
| 429 | `rate_limited` | 仅非 ingest scope 会触发；`suricata:write` 不会收到（`server/internal/integration/service.go:240-253`） |

> 与旧文档的差异：旧文档列出的 405 在当前中间件下通常表现为 404——`needed` 只按「方法 + 路径」计算，非 POST 进入时 `needed==""` 在 `server/internal/integration/service.go:232-235` 直接 404；仅当请求进入 `mux` 且路径匹配、方法不符时 Go ServeMux 才回 405（当前路径只注册 POST，经中间件难以触发）。

## 4. 数据流与信封

```
Suricata EVE alert
  └─ POST /api/integration/v1/suricata/events（集成 Token 认证、scope、单组校验）
      └─ suricata.Accept：读 ≤256 KiB → Parse 校验/规范化 → Origin{Observer=集成ID, GroupID, Received=now}
          └─ events.Publish(ingest.SuricataEnvelope(origin, event)) → NATS JetStream（按 PartitionKey 分片）
              └─ 消费事务：suricataHit 复核并按组内资产归属/拆分 → 落 events（稳定 ID 幂等）
                  └─ Sigma/情报 + 外部命中 → 抑制 → 去重 upsertAlert → 关联 → 研判
```

- 回调在 `publicMux` 装配：`integrationAPI.Suricata` 直接 `events.Publish(ctx, ingest.SuricataEnvelope(origin, event))`（`server/main.go:1539-1560`），成功才回 202；队列发布失败回 503（`server/internal/suricata/http.go:27-31`）。
- `Origin` 只由服务端设置（`Observer`=集成 ID、`GroupID`=唯一授权组、`Received`=Accept 时刻 UTC），EVE 报文内的同名身份字段、`asset_id`、进程 GUID、平台指令标记一律不采信（`server/internal/suricata/eve.go:18-24`、`server/internal/ingest/suricata.go:17-27`）。
- 信封 `Envelope` 新增 `Suricata *Origin` 字段；`source=suricata` 必须携带完整来源（GroupID 非空、Observer 非空、Received 非零），非 Suricata 事件不得携带（`server/internal/ingest/envelope.go:36`、`:48-53`）。
- `SuricataEnvelope`（`server/internal/ingest/suricata.go:19-34`）：
  - `ID = StableID("suricata", groupID, observer, canonicalRaw)`（`server/internal/ingest/suricata.go:29`、`server/internal/ingest/envelope.go:74-86`，确定性 UUID 私有变体）；
  - `PartitionKey = "suricata|" + groupID + "|" + observer + "|" + attacker`（归属后改为资产 ID，`server/internal/ingest/suricata.go:20-21`、`:30`、`:76`），`attacker` 取规则标出的 `alert.source.ip`，否则连接源端（`server/internal/suricata/eve.go:125-131`）；
  - `Timestamp=event.Time`（UTC）、`ClassUID=2004`、`Source="suricata"`、`ConnTuple=proto:src:port>dst:port`（`server/internal/suricata/eve.go:133-135`）；
  - `FingerprintSuffix = "|" + groupID + "|" + observer + "|" + srcIP + ">" + dstIP`（**不含端口**，`server/internal/ingest/suricata.go:32`）；
  - `Raw` 为 `{metadata{product.name=Suricata, observer, group_id, suricata_scope}, src_endpoint{ip,port}, dst_endpoint{ip,port}, suricata:<规范化 EVE 原文>}`（`server/internal/ingest/suricata.go:22-27`）。

## 5. 字段映射与原始证据

EVE 校验与映射集中在 `suricata.Parse`（`server/internal/suricata/eve.go:55-110`）：

| EVE 字段 | 规则与映射 | 源码 |
|---|---|---|
| `event_type` | 必须为 `alert` | `server/internal/suricata/eve.go:60-62` |
| `timestamp` | 先按 RFC3339Nano，再按 `2006-01-02T15:04:05.999999999-0700`（支持 `+0800` 无冒号时区）；必须带时区，转 UTC 存储；年份 1..9999 | `server/internal/suricata/eve.go:63-73` |
| `src_ip` / `dest_ip` | `netip.ParseAddr` 规范化（去 IPv6 zone、IPv6 压缩、IPv4 映射还原），非法则 400 | `server/internal/suricata/eve.go:75-79`、`:112-118` |
| `src_port` / `dest_port` | `uint16`，缺省为 0，>65535 解析失败 | `server/internal/suricata/eve.go:44-47` |
| `proto` | 小写；`IPv6-ICMP` 规范为 `icmpv6`；须匹配 `^[a-z0-9-]{1,16}$`；未知协议照录 | `server/internal/suricata/eve.go:16`、`:80-87` |
| `alert.gid` / `signature_id` / `signature` | 均须有效：gid、sid 非 0，signature 去空白非空且 ≤1024 字符；`rev` 可为 0 | `server/internal/suricata/eve.go:88-90` |
| `alert.severity` | 接受 1..255；平台级别 = `5 - min(severity, 4)`，即 1→4、2→3、3→2、≥4→1，最高只到 4（不因单条签名标为 critical/5） | `server/internal/suricata/eve.go:91-93`、`:122-123` |
| `alert.source.ip` / `alert.target.ip` | 可选；存在时须规范化后等于本连接的 `src_ip` 或 `dest_ip`，否则 400 | `server/internal/suricata/eve.go:94-101` |
| `flow_id` | 以 `json.Number` + `UseNumber` 解析并重编码，保留 64 位整数精度 | `server/internal/suricata/eve.go:43`、`:102-109` |
| `community_id` 及其他未知字段 | 不解析、不校验，仅随 `raw.suricata` 原样（规范化键序/空白后）保留；当前不用于去重或关联（未验证其参与任何逻辑） | `server/internal/suricata/eve.go:102-109`、`server/internal/suricata/eve_test.go:25` |

- `raw.suricata` 保留完整 EVE JSON（`UseNumber` 重编码，键按 Go map 序列化排序，不承诺字节级原样；`e.Raw` 写入 `raw.suricata` 后入库为 jsonb，`server/internal/ingest/suricata.go:26`、`server/internal/ingest/processor.go:249-254`）。
- 告警规则 ID 为 `suricata:<gid>:<signature_id>`（`server/internal/suricata/eve.go:120`）；`rev` 保留在 `raw.suricata` 与告警 `detail` 中：`<signature>（Suricata gid=.. sid=.. rev=..）`（`server/internal/ingest/suricata.go:57`）。
- 告警标题：关联时 `alertTitle` 对 `suricata:` 规则直接取 `detail`（`server/internal/correlate/suricata.go:26-31`），incident 标题为 `detail @ 主机名` 或 `detail @ unknown`（`server/internal/correlate/engine.go:382-390`）；REST 告警列表在规则目录无标题时也回退 `detail`（`server/internal/api/api.go:358-362`）；研判上下文用规则 ID 并在明细下输出「依据：detail」（`server/internal/triage/engine.go:1015-1031`、`:1055-1062`）。

## 6. 资产归属与未知归属

归属发生在**消费事务内**（`suricataHit`，`server/internal/ingest/suricata.go:40-87`），而非接入时：

1. 重新解析信封内 EVE，并核对 `event.Time == e.Timestamp`、`class_uid==2004`、`conn_tuple` 一致，否则报错（`server/internal/ingest/suricata.go:44-56`）；先清空 `AssetID/AssetOS` 再按当前库重算（`:58`）。
2. 时间闸门：`|Received - Timestamp| > 5 分钟` 则不做资产归属（`server/internal/ingest/suricata.go:59-61`）。`Received` 是接入节点接收时刻，平台自身队列积压不算迟到；历史导入、探针迟到或时钟偏差超 5 分钟保留未知归属。
3. 端点选择：规则标了 `alert.target.ip` 只查该端；否则查 `src_ip` 与 `dest_ip` 两端（`server/internal/ingest/suricata.go:62-65`）。
4. 每端在来源组内查当前资产：`group_id=来源组 AND ip_addrs ? ip AND first_seen <= 事件时刻 AND last_seen >= 事件时刻-5min FOR SHARE`，**恰好 1 台**才归属，重复 IP（count≠1）不猜（`server/internal/ingest/suricata.go:89-115`）。只在来源组内匹配，其他组同私网 IP 不影响（测试 `server/internal/ingest/suricata_integration_test.go:42-43`）；资产 `first_seen/last_seen` 定义见 `server/ent/schema/asset.go:29-32`。
5. 结果：
   - 两端都唯一匹配到（东西向）：拆成两份证据/两条告警，各归属一端；目的端证据 ID 派生为 `StableID("suricata-dest", 原ID)`，重传仍幂等（`server/internal/ingest/suricata.go:67-82`）；若两端映射到同一资产只保留一份（`:72-74`）。
   - 只匹配到一端（或标了 target）：一份证据，归属该端。
   - 都没匹配：保留原信封、`asset_id=NULL`（`server/internal/ingest/suricata.go:83-85`）。探针本身不会被当作受影响资产。
   - 排队期间资产转组：消费时按当前组重查，不再匹配则落为未知（`server/internal/ingest/suricata_integration_test.go:118-131`）。
   - 归属表示「该主机参与连接」，不据此断言已被攻陷；EVE 字段不提升为平台身份、进程或指令标记（`server/internal/ingest/suricata.go:17-18`）。

未知归属告警的隔离与展示：

- `metadata.suricata_scope = groupID|observer|attacker`（`server/internal/ingest/suricata.go:21-23`）；关联时 `externalScope` 读回它（`server/internal/correlate/suricata.go:9-24`），无资产 Suricata 告警按 `suricata|<scope>` 分桶（`server/internal/correlate/window.go:45-65`、`:84-87`），不进入全局 unknown 桶；同来源扫描多台主机/多个端口（指纹按地址对、端口不参与）归入同一 incident，跨组、跨探针、跨来源隔离（测试 `server/internal/correlate/suricata_integration_test.go:125-151`）。有资产告警按 `资产|容器` 分桶（`server/internal/correlate/window.go:55-57`）。
- 权限：告警按资产当前的组授权，没有资产时看告警自带的 `group_id`（`server/internal/alertscope/scope.go:16-33`）。Suricata 告警不写 `group_id`，所以无资产的 Suricata 告警和含它的 incident 对非 admin 均不可见（`server/internal/api/scope.go:21-48`、`:75-80`、`:89-96`；测试 `server/internal/api/suricata_integration_test.go:20-62` 验证未知 incident 返回 404）；因此未知资产事件/告警**仅全局管理员可见**。研判会话的组绑定遇到这类告警返回 nil（`server/internal/triage/session_binding.go:28-48`），同样 fail-closed 为仅 admin。
- 横向移动关联只在同组资产间寻找（`server/internal/correlate/engine.go:478-516`；测试 `server/internal/correlate/suricata_integration_test.go:153-171`），东西向两端各一条告警可经横向关联并入同一 incident（`server/internal/correlate/suricata_integration_test.go:86-123`）；网络类事件在图上是 `conn:<conn_tuple>` 连接节点（`server/internal/correlate/engine.go:587-602`、`:630-660`）。

## 7. 幂等、去重、抑制与检测管线

- **事件幂等**：`INSERT INTO events ... ON CONFLICT DO NOTHING`，主键 `(id, ts)`（`server/internal/ingest/processor.go:249-260`）；已存在则 `stored=false`、不出告警。事件 ID 来自来源组、集成 ID 与规范化 EVE（键序/空白不影响）；不同集成或不同组 ID 不同。冷归档后迟到重传先由 `archivedBefore` 判重（`server/internal/ingest/processor.go:244-246`）。
- **队列重试**：JetStream 发布只对能证明未入队的错误重试（`server/internal/eventbus/bus.go:312-408`）；超时等「可能已入队」错误交给来源重传，由稳定 ID 与 `Nats-Msg-Id` 兜底（`server/internal/eventbus/bus.go:315-317`）。连接超时可能已接收，客户端原样重传即可。
- **告警去重**：指纹 `ruleID|PartitionKey|FingerprintSuffix`（`server/internal/ingest/processor.go:521-545`）：
  - 已归属：`suricata:<gid>:<sid>|<assetID>|<group>|<observer>|<src>><dst>`；东西向两端 `PartitionKey` 不同，各一条告警。
  - 未归属：`suricata:<gid>:<sid>|suricata|<group>|<observer>|<attacker>|<group>|<observer>|<src>><dst>`。
  - 端口不参与指纹：同一签名在同一地址对上的重复命中（换源端口）在窗口内累计到一条告警的 `count/last_ts`（测试 `server/internal/ingest/suricata_integration_test.go:152-178`）；不同目的地址产生不同告警，由关联按 scope 合并。
  - 去重窗口 `ALERT_DEDUP_WINDOW_MINUTES` 默认 5 分钟（`server/main.go:233`、`server/internal/ingest/processor.go:454`）；`alert_dedup_state` 存指纹→告警、`first_ts/last_ts`（建表 `server/internal/ingest/processor.go:54-60`）；事务内 `pg_advisory_xact_lock` 串行同指纹，集群一致（`server/internal/ingest/processor.go:439-443`）。
  - 若原 incident 已 `closed`/`authorized`/`false_positive`，打破去重建新告警（`server/internal/ingest/processor.go:458-459`）；命中并入 `open`/`triaged` 事件时更新 `evidence_at` 触发重研判（`:463-470`）。不同集成（探针）独立去重，不声称解决多探针重复观察同一报文。
- **抑制**：命中 `hit.RuleID = suricata:<gid>:<sid>` 后查 `p.Suppress.SuppressedWithLineage`（`server/internal/ingest/processor.go:348-351`、`server/internal/suppress/store.go:156-158`）；命中则跳过建告警，但事件仍落库（`server/internal/ingest/suricata_integration_test.go:74-76`）。`class_uid=2004` 无进程血缘（`HasLineage` 仅 1007/1001，`server/internal/suppress/lineage.go:32-36`）；抑制条件可匹配信封 raw 字段（如 `dst_endpoint.ip`，测试 `:66`）或 `metadata.suricata_scope`。资产级抑制要求告警已归属该资产（`server/internal/suppress/store.go:194-196`），未归属告警只命中全局（asset 为空）抑制。内置良性链的闸门要求规则在 Sigma 目录中（`server/internal/suppress/builtin.go:113-131`），`suricata:` 规则不在目录中，因此**需人工/条件抑制**才能压制；撤销抑制后恢复告警并复用既有去重窗口（测试 `:77-85`）。命中计数在内存累计后 `Flush` 回写（`server/internal/suppress/store.go:214-245`）。
- **情报**：`intel.Detections` 将基础命中与 `p.Intel.Match(raw, ts)` 合并，外部 Suricata 命中作为附加 hit 追加（`server/internal/ingest/processor.go:320-328`）。情报遍历信封 raw 中键为 `ip`、`hostname`/`sni`、哈希字段的字符串（`server/internal/intel/store.go:296-327`）：`src_endpoint.ip`、`dst_endpoint.ip`、EVE 中 `alert.source.ip`/`target.ip`、HTTP/TLS 上下文等均可能命中，产生独立 `intel:<kind>:<value>` 告警。
- **Sigma / 时序 / 已知来源**：Sigma 按 `class_uid=2004` 与资产 OS 求值（`server/internal/ingest/processor.go:296-303`；`rules/` 当前未见到面向 2004 的规则，自定义规则可覆盖）；时序观察同样按候选规则运行（`:304-315`）。平台指令/已知自动化/容器健康检查只对 `source=agent` 事件计算（`server/internal/ingest/processor.go:335-340`），Suricata 告警 `command_id` 为空，测试 `server/internal/ingest/suricata_integration_test.go:59`。
- **关联与研判**：`suricataHit` 产出的每条信封分别走 `store`（`server/internal/ingest/processor.go:147-163`），告警进入 `correlate`（时间窗 `CORRELATE_WINDOW_MINUTES` 默认 30 分钟，`server/main.go:567`）与 `triage`；研判上下文含规则 ID、detail（含 `rev`）、原始证据（测试 `server/internal/triage/suricata_integration_test.go:15-42`）。未知资产告警不参与自动响应（`containment` 仅取 `AssetIDNotNil`，`server/internal/containment/containment.go:574-583`），研判时跳过资产级 facts/memories（`server/internal/triage/engine.go:1233-1252`、`:1300-1303`）。

## 8. 导入与转发（cmd/suricata-import）

一次性批量导入工具，不启动常驻进程；逐行读取 EVE JSONL，只发送 `alert` 行（`server/cmd/suricata-import/main.go:1-47`）：

```bash
cd server
go build -o /tmp/suricata-import ./cmd/suricata-import
export SURICATA_URL=https://xdr.example.com/api/integration/v1/suricata/events
read -rs SURICATA_TOKEN
export SURICATA_TOKEN
/tmp/suricata-import /var/log/suricata/eve.json   # 传 - 读标准输入
```

| 项 | 行为 |
|---|---|
| 参数与配置 | 恰好 1 个参数（文件路径或 `-`）；`SURICATA_URL` 须无 userinfo/查询串/片段，远程必须 `https`，仅 `127.0.0.1`/`localhost`/`::1` 允许 `http`；`SURICATA_TOKEN` 至少 32 字符（`server/cmd/suricata-import/main.go:19-33`、`:52-61`） |
| HTTP 客户端 | 超时 30 秒，不跟随重定向（`server/cmd/suricata-import/main.go:34`） |
| 行读取 | 空白行忽略；单行上限 256 KiB+1（`bufio.Scanner` 缓冲，`server/cmd/suricata-import/main.go:62-63`、`:107-109`） |
| 行分类 | 非 JSON 或缺 `event_type` → 记入跳过行号；`event_type != alert` → 静默跳过；`alert` 但 `suricata.Parse` 失败 → 记入跳过行号（`server/cmd/suricata-import/main.go:71-85`） |
| 发送 | 请求体为 `Parse` 规范化后的 `event.Raw`，`Authorization: Bearer` + `Content-Type: application/json`（`:86-92`） |
| 状态处理 | 202 计数 +1；400 记入跳过行号继续；网络错误或其他状态码立即停止（`:93-105`） |
| 退出码 | 0 全成功；2 有跳过行（结束打印跳过数与前 20 个行号）；1 配置错误、网络/其他状态码失败或扫描错误（`:36-46`） |
| 重跑 | 服务端按来源组、集成 ID、规范化 EVE 生成稳定 ID；从头重跑不会重复建告警（`:1`、`:40`） |

工具不是持续文件采集器：不维护文件游标、轮转、磁盘缓冲；生产持续转发应由已有采集器负责游标/轮转/缓冲/重试，按单 JSON 协议发送，不要用 `tail | curl` 宣称可靠采集。

## 9. 验证

```bash
cd server
go test ./internal/suricata ./cmd/suricata-import
go test ./internal/ingest -run Suricata        # 非 integration 单元测试：信封稳定性
INTEGRATION_DATABASE_URL='<专用测试库DSN>' go test -tags integration -p 1 \
  ./internal/ingest ./internal/correlate ./internal/api ./internal/triage ./internal/integration \
  -run Suricata -count=1
```

集成测试会清空指定测试库，不能指向生产库。覆盖内容：

| 层 | 测试与覆盖 |
|---|---|
| EVE 解析/接收 | `server/internal/suricata/eve_test.go:17-70`：时间格式、64 位 flow_id、`community_id` 保留、协议/严重度兼容、IP 规范化、`rev=0`、非法输入拒绝；`:72-107`：400/413/202/503 与回调语义 |
| 信封 | `server/internal/ingest/suricata_test.go:13-57`：键序/空白稳定 ID、跨组不同 ID、源端口不影响指纹/分桶、来源校验 |
| 落库/归属/抑制/去重 | `server/internal/ingest/suricata_integration_test.go:34-86`（重传幂等、映射、抑制与撤销）、`:88-149`（东西向拆分、target、转组、重复 IP、迟到/未来、伪造指令标记）、`:152-190`（跨端口去重、未归属去重、队列积压不丢归属） |
| 入口鉴权 | `server/internal/integration/suricata_integration_test.go:19-60`：缺 scope 403、50 次持续写入不受限流、来源取自集成本身、多授权组 403 |
| 关联 | `server/internal/correlate/suricata_integration_test.go:28-83`（HTTP→PostgreSQL→端点+网络同 incident、重传不重复、标题/图）、`:86-123`（东西向同 incident）、`:125-151`（未知隔离）、`:153-171`（横向同组限制） |
| 权限展示 | `server/internal/api/suricata_integration_test.go:20-62`：组内可见、跨组/未知 404、事件列表范围 |
| 研判 | `server/internal/triage/suricata_integration_test.go:15-42`：模拟模型上下文含规则 ID、签名、`rev`、目的 IP，结论落库 |
| 导入工具 | `server/cmd/suricata-import/import_stream_test.go:20-38`（配置校验）、`:40+`（flow_id/未知字段保留、上限行、物理行号、读错误保留计数） |

这些测试不替代真实 Suricata 抓包、生产转发器轮转/断网与真实模型研判验收。

## 10. 失败策略、边界与限制

- **失败即拒绝/不确认**：解析失败 400、超限 413、队列发布失败 503；只有队列确认持久接收才回 202，绝不确认未入队的数据（`server/internal/suricata/http.go:13-33`）。
- **异步与积压**：202 后仍可能因数据库/消费失败由队列重投；平台队列积压不影响归属判定（`Received` 为接收时刻），但接入端故障超时可能已接收，客户端应原样重传。
- **只收 alert**：EVE 的 DNS/HTTP/TLS/flow/anomaly 等事件不导入，字段仅作为 alert 内的上下文保留在 `raw.suricata`；规则执行、规则更新、Suricata 自身配置仍归 Suricata 侧。
- **资产清单非历史租约**：只按「事件时刻在线」的当前资产匹配（`first_seen`/`last_seen` 窗口）；历史导入、迟到 >5 分钟、时钟偏差 >5 分钟均落未知归属；重复 IP 不猜。
- **单条签名不直接阻断**：告警进入统一关联/研判/响应管线；自动响应仍受 `RESPONSE_ENABLED`、签名、保护目标与熔断约束（见 [自主响应与响应处置](../05-response/autonomous-response.md)），且未知归属告警不进入自动处置。
- **多探针**：不同集成 ID 视为不同探针，事件 ID、去重指纹、关联 scope 都不同；同一报文被多个探针看到会产生各自独立的事件/告警，需靠人工或后续关联观察。
- **敏感内容**：EVE 原文可能含 payload、HTTP/TLS 元数据；在 Suricata 侧控制输出字段。平台不会把负载转成可执行工具指令。
- **未验证**：`community_id` 仅保留未参与逻辑；`rules/` 无面向 2004 的内置 Sigma 规则；真实 Suricata 版本/转发器兼容性、真实模型研判质量未由自动化测试覆盖。
- **格式依据**：[Suricata EVE JSON Format](https://docs.suricata.io/en/suricata-8.0.6/output/eve/eve-json-format.html)。

## 11. 源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/suricata/eve.go` | EVE 结构、`Parse` 校验与规范化、`RuleID`/`Severity`/`Attacker`/`ConnTuple`、`Origin` |
| `server/internal/suricata/http.go` | `Accept` 接收、256 KiB 上限、状态码（202/400/413/503）、`Received` 写入 |
| `server/internal/suricata/eve_test.go` | 解析与接收单元测试 |
| `server/internal/integration/service.go` | 集成 API 认证、scope 校验、限流（ingest 豁免）、路由、`suricataEvents` |
| `server/internal/integration/suricata_integration_test.go` | 入口鉴权、来源、限流豁免集成测试 |
| `server/internal/api/integrations.go` | 控制台集成/Token 管理、单组约束、Token 签发与吊销、审计 |
| `server/internal/ingest/suricata.go` | `SuricataEnvelope` 信封构造；`suricataHit` 消费时归属/拆分；`suricataAsset` 组内资产查询 |
| `server/internal/ingest/envelope.go` | `Envelope` 契约与来源校验、`StableID` 确定性 UUID |
| `server/internal/ingest/processor.go` | 事件幂等落库、外部命中追加、抑制、告警去重与 `alert_dedup_state` |
| `server/internal/correlate/suricata.go` | 未知告警 `externalScope`、`alertTitle` 取 detail |
| `server/internal/correlate/window.go` | `correlationBucket`/`bucketScope` 的 `suricata|scope` 分桶、横向源主机 |
| `server/internal/correlate/engine.go` | 关联主流程、连接节点与横向关联 |
| `server/internal/suppress/` | 抑制匹配（`store.go`）、内置闸门（`builtin.go`）、血缘（`lineage.go`） |
| `server/internal/intel/store.go` | 情报遍历匹配（`Match`、`collector.walk`） |
| `server/internal/api/scope.go` | 组作用域过滤（未归属仅 admin 可见） |
| `server/internal/api/api.go` | 告警/incident 展示，Suricata 标题回退 detail |
| `server/internal/triage/engine.go`、`session_binding.go` | 研判上下文与无资产告警的组绑定 |
| `server/internal/containment/containment.go` | 自动响应只取有资产告警 |
| `server/internal/eventbus/bus.go` | JetStream 分片发布、`Nats-Msg-Id`、选主瞬断重试 |
| `server/main.go` | 集成 API 装配、`HOST_CREDENTIAL_KEY` 游标密钥、`ALERT_DEDUP_WINDOW_MINUTES`、`CORRELATE_*` |
| `server/cmd/suricata-import/main.go` | 批量导入 CLI（逐行、跳过/停止策略、退出码） |
| `server/cmd/suricata-import/import_stream_test.go` | 导入工具单元测试 |
| `documentation/openapi/integration-v1.yaml` | `/suricata/events` 机器契约（202/400/401/403/413/503） |
