# 响应效果复核

响应效果复核回答“处置动作是否真的产生了预期安全效果”，而不是“agent 是否回了执行成功”。它把人工复核、系统自动核验与会话 AI 核验按来源分开追加到 `command_verifications`，不覆盖 `commands` 的执行回执，也不自动重试处置。核心实现位于 `server/internal/response/verification.go`、`server/internal/api/command_verification.go`、`server/internal/agentchat/command_status.go` 与 `web/src/components/CommandVerificationDrawer.tsx`。

> 基线：v0.7.0（2026-12-16），以当前代码为准。旧文档标题标注“开发中”；按当前代码，复核表自动迁移、HTTP API、单活自动核验、`verify_command`/`command_status` 工具和资产详情抽屉均已接线，但确定性效果判定仍只覆盖 `kill_process`（见第 6 节）。相关文档：[自主响应与响应处置](autonomous-response.md)、[已遏制威胁结案](contained-closure.md)、[AI 运行时与 Copilot](../04-ai/copilot.md)、[REST API 参考](../07-platform/api.md)、[数据模型与存储](../01-overview/data-model.md)。

## 1. 概念与来源分离

| 概念 | 含义 | 源码依据 |
|---|---|---|
| `succeeded` | agent 动作回执成功，只说明执行器报告完成，不等于预期安全效果成立 | `server/internal/response/hub.go:433`、`server/ent/schema/command.go:25` |
| `unknown` | 投递或执行结果未知（断线、超时、agent 中断等）；不能据此认定动作没有执行 | `server/internal/response/hub.go:540`、`agent/src/receipts.rs:137` |
| `effective` / `ineffective` / `inconclusive` | 复核结论，是判断标签而非动作回执；只有机器结论通过确定性证据校验时才能写前两者 | `server/internal/response/verification.go:421` |

复核记录按 `source` 分开存储，来源之间互不覆盖：

| `source` | 允许的 `method` | `reviewer` 派生 | 写入入口 | 写入函数 |
|---|---|---|---|---|
| `human` | `manual_review`（固定） | 登录用户名 | `POST /api/commands/{id}/verifications`、控制台抽屉 | `RecordVerification`（`server/internal/response/verification.go:177`） |
| `system` | `telemetry_post_action`、`receipt_correlation`、`context_only` | `system:containment` | 单活巡检或 `containment.Engine.Tick` | `RecordMachineVerification`（`server/internal/response/verification.go:266`） |
| `ai` | `telemetry_post_action`、`exec_probe`、`receipt_correlation`、`context_only`、`ai_investigation` | `ai:session:<sessionId>` | 会话工具 `verify_command` | `RecordMachineVerification`（`server/internal/response/verification.go:266`） |

机器验证的 `source` 只能是 `ai` 或 `system`，人工接口固定写 `human`/`manual_review`，模型不能借 POST 接口冒充人（`server/internal/response/verification.go:117`、`server/internal/response/verification.go:246`）。`context_only` 只归档下发前上下文，不能单独判 `effective`/`ineffective`（`server/internal/response/verification.go:155`）。

## 2. 处理流程

```text
人工：POST /api/commands/{id}/verifications
  → 16 KiB 严格 JSON 解码 → RecordVerification 事务（锁用户/指令/资产/成员/事件）
  → 写 command_verifications(source=human, method=manual_review) + audit_logs
  → 返回完整 Verification

系统：RESPONSE_ENABLED≠true 时 leader "command-verification" 每 30s
      或 RESPONSE_ENABLED=true 时 containment.Engine.Tick（5s）末尾
  → AutoVerifyCommands 选近 24h、至多 500 条候选
  → RecordMachineVerification(source=system, reviewer=system:containment)
  → 幂等写 command_verifications(source=system) + audit_logs

AI：会话工具 verify_command
  → RecordMachineVerification(source=ai, 校验会话/组/状态)
  → 写 command_verifications(source=ai, reviewer=ai:session:<id>) + audit_logs

读取：GET 列表（取 101 条、截 100 条、去掉 evidence/context 的 raw）
      GET 详情（按指令 ID + 复核 ID，返回完整留存快照）
```

### 2.1 人工复核

人工复核在单个事务内完成权限、证据、快照和审计写入（`server/internal/response/verification.go:177`）：读取 `users`、`commands`、`assets`（`FOR SHARE`），非全局 admin 还需 `group_members` 中当前资产组的 `analyst`/`admin` 成员资格；逐条从 `events` 取同资产、`ts >= 指令 created_at`、`ts <= 复核时间` 的事件，保存完整 `raw`；随后插入复核行和 `command_verification_recorded` 审计，任一步失败整体回滚。复核不改 `commands` 状态、退出码或完成时间（集成测试 `server/internal/response/verification_integration_test.go:16`）。

### 2.2 系统自动核验

`AutoVerifyCommands` 是单活、有界的周期任务（`server/internal/response/verification.go:501`）。启动时在 `migrateSchema` 中建表（`server/main.go:525`）；`RESPONSE_ENABLED` 非 `true` 时由 `cluster.RunLeader` 的 `command-verification` 任务每 30 秒调用 `RunAutoVerification`（`server/main.go:1022`、`server/main.go:1023`）；`RESPONSE_ENABLED=true` 时 `containment.Engine.Run` 的 `Tick` 末尾调用（`server/main.go:1032`、`server/main.go:1061`、`server/internal/containment/containment.go:173`）。`RunAutoVerification` 在 `interval <= 0` 时退回 30 秒，先立即跑一轮再按 ticker 等待（`server/internal/response/verification.go:478`）。

### 2.3 AI 会话核验

`verify_command` 是会话工具（`server/internal/agentchat/command_status.go:26`），在 `chatAllTools` 与 `taskAllTools` 中，但不在大组只读子巡检员的 `taskWorkerTools` 中（`server/internal/agentchat/solaris.go:78`、`server/internal/agentchat/solaris.go:112`、`server/internal/agentchat/solaris.go:163`）。工具只接受当前运行会话所属组的指令，服务端从会话派生 `source=ai`、`reviewer=ai:session:<id>` 与 `session_id`（`server/internal/agentchat/command_status.go:92`）。它不属于 `replaySafeTool`，任务租约会将 `RunReplaySafe` 置为 `false`（`server/internal/agentchat/task_lease.go:211`、`server/internal/agentchat/command_status_integration_test.go:68`）；已撤销的委托也会阻止它执行（`server/internal/agentchat/service.go:1111`）。

## 3. 关键机制

### 3.1 确定性证据判定（fail-closed）

`evidenceCorroboratesCommand` 只接受结构化、精确匹配的证据（`server/internal/response/verification.go:421`）；`parseProcessActivityAndPID` 要求 `raw.activity_id` 为整数或数字字符串、`raw.process.pid` 为非零 `uint32`（`server/internal/response/verification.go:446`）。

| 结论 | 全部满足的条件 |
|---|---|
| `effective` | 指令 `kind=kill_process` 且 `process_guid` 非空；指令 `status=succeeded`；事件 `source=agent`、`class_uid=1007`、`events.process_guid` 等于指令 `process_guid`；`raw.activity_id=2`（进程退出）；指令 `pid>0` 时 `raw.process.pid` 精确相等 |
| `ineffective` | 同上，但指令 `status=succeeded`；`raw.activity_id=1`（进程启动/存续）；事件 `ts >= completed_at`（`completed_at` 为空时不限制） |
| `inconclusive` | 其他情况：其他动作类型、非 `succeeded` 指令、下发前事件、仅 PID/GUID/IP 字面提及、父进程、普通文件或网络事件等 |

OCSF 1007 的 `activity_id=1` 为进程启动、`2` 为进程退出（`agent/src/collector/mod.rs:365`）。非 `inconclusive` 的机器结论强制要求指令 `status=succeeded`（`server/internal/response/verification.go:316`）；自动核验只写 `effective` 与 `inconclusive`，`ineffective` 目前只能由 AI 核验经该规则写入。测试覆盖了 PID 子串、父进程、备注中的 GUID、文件/网络提及、Syslog 来源、下发前事件等负例（`server/internal/response/audit_machine_verification_integration_test.go:18`）。

证据时序：下发后证据必须属于同一资产且 `ts >= 指令 created_at`、`ts <= 复核 createdAt`；下发前上下文只能放在 `context_event_ids`（`ts < 指令 created_at`），且不得与 `event_ids` 重叠（`server/internal/response/verification.go:340`、`server/internal/response/verification.go:356`、`server/internal/response/verification.go:166`）。下发前事件只归档在 `context`，不作为确定性判定的正向证据；仅用 `context_only` 时结论必须为 `inconclusive`（`server/internal/response/verification.go:155`）。

### 3.2 自动核验巡检

候选查询限定 `kind <> 'exec'`、资产已归组、状态属于 `succeeded`/`failed`/`unsupported`/`unknown`、`created_at` 在 `[now-24h, now]`，按 `created_at, id` 升序最多 500 条（`server/internal/response/verification.go:511`）。入选条件为“尚无同回执状态的 system 记录”，或“`kill_process` 已 `succeeded`、有 `process_guid`、尚无 system `effective` 记录且已出现同资产下发后的 1007 事件”（`server/internal/response/verification.go:518`）。每次调用先执行 `EnsureVerificationSchema`（`server/internal/response/verification.go:505`）。

逐条处理（`server/internal/response/verification.go:565`）：

1. 读取最新一条 `source='system'` 记录的 `outcome` 与 `command_status`；已 `effective` 且回执状态相同则跳过。
   外部执行器的任务（`executor_id` 非空）不参与自动核验：平台看不到 WAF 上的状态。
2. 对 `kill_process` 且 GUID 非空、`status=succeeded` 的指令，用 `findStructuredProcessExit` 在下发后 1007 事件中按 `process_guid` 与 `activity_id=2`、`pid` 精确匹配（`server/internal/response/verification.go:645`）；找到则写 `effective`（`method=telemetry_post_action`，`component=containment`）并结束。
3. 否则若尚无同状态 system 记录，再查下发前退出事件；找到则写 `inconclusive`（`method=context_only`，事件放入 `context`）。
4. 其余情况写 `inconclusive`：`succeeded` 用 `method=telemetry_post_action`，非 `succeeded` 用 `method=receipt_correlation`；说明由 `describeInconclusiveReceipt` 生成，区分 `ESRCH/No such process`、身份闸门拒绝等（`server/internal/response/verification.go:673`）。

后续到达的匹配退出事件会让下轮巡检补记一条 `effective`，不会重发原处置；系统记录 ID 为 `uuid.NewSHA1(NameSpaceOID, "openxdr:sys-verify|"+commandID+"|"+status+"|"+outcome)`，重复或跨节点并发由 `ON CONFLICT (id) DO NOTHING` 吸收（`server/internal/response/verification.go:322`、`server/internal/response/verification.go:388`）。同一指令/状态/结论只留一条 system 记录，但状态变化（如 `unknown` → `succeeded`）会形成新 ID 的新记录。

### 3.3 会话核验的身份与校验

`RecordMachineVerification` 对 `source=ai` 额外校验：会话存在、`group_id` 与输入组一致、`status=running`、未 `cancel_requested_at`、`run_expires_at`/`run_deadline_at` 未过期；指令当前资产组必须存在且等于输入组（`server/internal/response/verification.go:278`、`server/internal/response/verification.go:313`）。`verify_command` 参数上限 16 KiB，未知字段与尾随 JSON 拒绝；返回 `verificationId`、`commandId`、`source`、`method`、`reviewer`、`commandStatus`、`outcome`（`server/internal/agentchat/command_status.go:79`、`server/internal/agentchat/command_status.go:107`）。数据库句柄优先用 `Service.SQL`（主程序传入 `db`，`server/main.go:1399`），否则按 `DATABASE_URL` 或 `INTEGRATION_DATABASE_URL` 临时打开 pgx（`server/internal/agentchat/command_status.go:118`）。

### 3.4 证据快照

证据在写入时从 `events` 复制为 JSONB 快照，字段为 `id`、`ts`、`source`、`classUid`、`processGuid`、`raw`（`server/internal/response/verification.go:27`）。人工复核只序列化 `evidence`；机器核验序列化 `evidence` 与 `context`，两者合计超过 1 MiB 拒绝（`server/internal/response/verification.go:243`、`server/internal/response/verification.go:384`）。列表查询用 `jsonb_agg(e - 'raw')` 去掉原文，详情接口才返回原文（`server/internal/response/verification.go:702`、`server/internal/response/verification.go:732`）。原始事件被清理不影响已保存的快照；复核结论只证明事件来源与时序合规，不自动证明事件足以支持结论。

### 3.5 执行回执的语义边界

带期限的 `block_network` 成功回执仅确认下发时的封锁。agent 离线到期解除不会改写原回执，复核当前效果仍需独立证据（`agent/src/respond/netblock/lease.rs:280-294`）。

`command_status` 只读查询当前会话组内资产的指令最新回执，不依赖该组是否配置 SQL 查询身份；参数仅 `{"command": UUID}`，输出带 `effect=not_assessed_by_this_tool`、`retry=not_authorized_by_this_tool`（`server/internal/agentchat/command_status.go:20`、`server/internal/agentchat/command_status.go:46`、`server/internal/agentchat/command_status.go:56`）。资产换组后旧会话查不到；不存在与组外返回相同错误；不重新执行、不修改状态。

| 情形 | 行为 |
|---|---|
| `command_status` 查询 | 只读；输出 `stdout`/`stderr` 送入模型前各裁到 16 KiB（`modelOutputLimit`，`server/internal/agentchat/service.go:1299`），不评估效果、不批准重试 |
| `exec` 正常终态 | 返回指令字段并附加相同的 `effect`/`retry` 标记；成功、失败或不支持都不等于效果复核（`server/internal/agentchat/service.go:1278`） |
| `exec` 等待收到 `unknown` | 立即报错，带指令 ID、指向 `command_status`、禁止自动重试（`server/internal/agentchat/service.go:1266`） |
| `exec` 等待超时或读库失败 | 错误保留指令 ID，指向 `command_status`，禁止自动重试（`server/internal/agentchat/service.go:1281`） |
| 会话中断后的工具调用 | 补写“未取得完整结果；不代表动作没有执行；先核对已有指令记录和副作用，禁止自动重试”（`server/internal/agentchat/repair.go:9`） |

`exec` 的默认等待超时为 60 秒（`timeout=0` 时），实际等待为 `timeout+15` 秒、每 250ms 轮询；模型看到的是裁剪后的副本，`commands` 表保留完整输出（`server/internal/agentchat/service.go:1257`、`server/internal/agentchat/service.go:1302`）。

### 3.6 Agent 持久回执队列与独立 ACK

agent 在执行前先持久预留，执行后先落盘再上报，重启只补传回执、不恢复执行（`agent/src/main.rs:571`）。

| 项目 | 实现与限制 |
|---|---|
| 目录与锁 | 状态目录按 `OPENXDR_STATE_DIR`（默认 Linux `/var/lib/openxdr/agent`、Windows `C:\ProgramData\OpenXDR\state`）加 `sha256(server\nhostname)` 分作用域，回执在 `receipts/`（`agent/src/delivery.rs:32`、`agent/src/delivery.rs:53`、`agent/src/spool.rs:97`）；与事件缓存共享独占锁（`agent/src/spool.rs:92`） |
| 容量与校验 | 最多 256 条、每条 protobuf 正文最多 1 MiB、前置 32 字节 SHA-256（`agent/src/receipts.rs:17`、`agent/src/receipts.rs:18`）；防重放表 `seen` 最多 4096 条，满时仅淘汰信封 `expires_unix` 最早的一条（`agent/src/receipts.rs:22`） |
| 权限与损坏处理 | Unix 目录 0700、文件 0600，拒绝符号链接；损坏或认不出的文件移入 `receipts/quarantine/`（文件名前加毫秒时间戳）后照常启动（`agent/src/spool.rs:316`、`agent/src/spool.rs:350`、`agent/src/spool.rs:359`） |
| 预留 | `reserve` 写入状态为 `UNSPECIFIED` 的占位和 `seen`；已有记录或 `seen` 命中返回 `false`（不重执行）；记录满或写盘失败拒绝执行新指令（`agent/src/receipts.rs:219`） |
| 完成落盘 | `finish` 写临时文件、同步、原子替换并同步目录；写盘失败保留内存结果每 5 秒重试，不重执行；进程此时退出，下次启动把占位按“执行被打断、结果未知、未重执行”上报（`agent/src/receipts.rs:137`、`agent/src/main.rs:597`） |
| 上报循环 | 每 5 秒一轮，逐条调用 `ReportCommandResult`，单条超时 15 秒；`command_id` 匹配的 ACK 才删除；旧 server 返回 `Unimplemented` 视为已走指令流送达并删除；`NotFound`/`PermissionDenied`/`InvalidArgument` 移入隔离区；身份变更后的旧回执也移入隔离区（`agent/src/receipts.rs:295`、`agent/src/receipts.rs:336`、`agent/src/receipts.rs:385`、`agent/src/receipts.rs:392`） |
| 服务端 ACK | `ReportCommandResult` 校验 UUID、状态枚举与 agent 身份；`Hub.Complete` 持久化成功或指令已有合法终态才 ACK；`ErrReceiptRejected` 返回 `NotFound`，其他失败返回 `Unavailable` 保留重传（`server/internal/grpcsvc/command_receipts.go:17`、`server/internal/response/hub.go:540`） |
| 流兼容 | agent 完成落盘后仍顺着 `Commands` 双向流回一份供旧 server 使用；新 server 重复收到按终态幂等。`Commands` 的 `Complete` 失败会结束流并解除在线通道（`agent/src/main.rs:601`、`server/internal/grpcsvc/commands.go:62`） |
| 健康快照 | 上报可选 `receipts: {pending, incomplete}`：`pending` 是已落盘待确认的终态，`incomplete` 含执行中及中断占位；服务端校验两者各自及合计不超过 256（`agent/src/health.rs:65`、`server/internal/grpcsvc/health.go:152`、`web/src/components/CollectorHealth.tsx:38`） |

`unknown` 表示状态未知，旧 agent 的流回执不具备断线补传保证；已 ACK 删除的记录不是永久防重账本，仍依赖服务端禁止重放旧指令与 `seen` 的过期前保护，不能宣称 exactly-once。建议先升级 server 再升级 agent（旧 server 收不到执行中被中断的未知回执）。

## 4. 接口

### 4.1 HTTP API

路由在 `registerSQLRoutes` 注册并包在 `auth.Middleware` 内（`server/main.go:1513`、`server/main.go:1514`、`server/main.go:1515`、`server/main.go:461`），受会话认证与来源保护约束（`server/internal/auth/auth.go:187`、`server/internal/auth/csrf.go:14`）。

| 方法与路径 | 行为 | 权限 | 主要响应/错误 |
|---|---|---|---|
| `POST /api/commands/{id}/verifications` | 写入人工复核，返回完整 `Verification` | 全局 analyst 以上 + 当前资产组 analyst/admin；未分组仅全局 admin | `400` 参数/UUID/证据非法，`401` 未登录，`403` 无权限或指令不存在，`500` 存储失败 |
| `GET /api/commands/{id}/verifications` | 返回 `{items, truncated}`，最近 100 条，`created_at DESC, id DESC` | 复核时归组与资产当前组的 viewer 以上，或全局 admin | 无权限/无记录返回空列表；`400` 无效指令 ID，`401` |
| `GET /api/commands/{id}/verifications/{verificationId}` | 返回单条完整快照（含事件原文） | 同列表；必须同时匹配指令 ID 与复核 ID | 组外或不存在 `404`；`400` 无效 ID，`401` |

POST 请求体（`server/internal/api/command_verification.go:50`、`server/internal/response/verification.go:20`）：

```json
{
  "outcome": "inconclusive",
  "expected": "隔离后禁止目标业务连接，同时保留管理通道",
  "observed": "目前只有单侧连接记录，无法验证策略完整生效",
  "eventIds": []
}
```

- `outcome` 为 `effective`、`ineffective` 或 `inconclusive`；`expected` 与 `observed` 去空白后非空、各不超过 4000 字节、不含 NUL；`eventIds` 最多 20 个、非零且不重复；非 `inconclusive` 需 1–20 个事件（`server/internal/response/verification.go:87`）。
- 请求体上限 16 KiB，`DisallowUnknownFields` 拒绝 `reviewer`/角色/归组等未知字段，并拒绝尾随 JSON（`server/internal/api/command_verification.go:52`、`server/internal/api/command_verification.go:57`）。超限返回 `400` 而非 `413`。
- 证据必须同资产、发生在指令创建之后且不晚于复核时刻；快照总量最多 1 MiB（`server/internal/response/verification.go:227`、`server/internal/response/verification.go:243`）。列表截断标志由多取一条（`LIMIT 101`）判断（`server/internal/response/verification.go:705`、`server/internal/api/command_verification.go:40`）。

### 4.2 权限与归组

- 中间件门槛：`GET` 为 `viewer`，其他方法默认 `analyst`（`server/internal/auth/auth.go:120`、`server/internal/auth/auth.go:122`）。人工写入还需事务内检查：全局 `admin` 放行；非全局 admin 必须属于资产当前组且组内角色为 `analyst` 或 `admin`；未分组资产只有全局 admin 可写（`server/internal/response/verification.go:203`）。
- 读取条件 `verificationScope` 同时要求用户是复核时 `v.group_id` 的 `viewer`/`analyst`/`admin` 成员，以及资产当前 `a.group_id` 的 `viewer`/`analyst`/`admin` 成员；全局 admin 不受组限制（`server/internal/response/verification.go:694`）。资产换组后，仅属于旧组或仅属于新组的非 admin 用户都看不到该复核；组外与不存在在详情接口统一 `404`。
- 写入记录的 `group_id` 是复核时资产归组，不是指令下发时归组；不能据此声称已追溯旧版指令的历史授权。

### 4.3 管理控制台入口

「资产详情 → 指令 → 效果复核」打开 `CommandVerificationDrawer`（`web/src/pages/AssetDetailPage.tsx:610`、`web/src/components/CommandVerificationDrawer.tsx:46`）。`canEdit` 由 `useCanActIn(asset.groupId)` 计算：全局 admin，或全局非 viewer 且组内为 admin/analyst（`web/src/app/session.tsx:59`、`web/src/app/session.tsx:84`、`web/src/pages/AssetDetailPage.tsx:179`）。

- 表单默认 `outcome=inconclusive`、`eventIds=[]`；校验字节长度（`TextEncoder` ≤4000）、UUID 格式、非零、去重、最多 20 条，明确结论至少 1 条（`web/src/components/CommandVerificationDrawer.tsx:73`、`web/src/components/CommandVerificationDrawer.tsx:80`、`web/src/components/CommandVerificationDrawer.tsx:88`）。
- 保存时禁用表单并显示进度；失败保留输入并提示刷新历史确认是否已保存（`web/src/components/CommandVerificationDrawer.tsx:58`、`web/src/components/CommandVerificationDrawer.tsx:81`）。
- 历史按页展示（每页 10 条，前端分页），截断时显示提示；证据原文仅在展开时请求详情，分别展示下发后证据与下发前上下文；来源、方法、会话 ID、记录者与复核时指令状态分列显示（`web/src/components/CommandVerificationDrawer.tsx:99`、`web/src/components/CommandVerificationDrawer.tsx:101`、`web/src/components/CommandVerificationDrawer.tsx:113`）。
- 查询 key 含用户/角色/组信息 `scope`，`gcTime: 0`，抽屉关闭即移除缓存；抽屉 key 含 `command.id:asset.groupId`，资产换组重建抽屉（`web/src/components/CommandVerificationDrawer.tsx:50`、`web/src/components/CommandVerificationDrawer.tsx:56`、`web/src/pages/AssetDetailPage.tsx:412`）。
- 中文与英文文案成对维护（`web/src/i18n.tsx:244`、`web/src/i18n.tsx:3894`）；API 类型见 `web/src/api.ts:460`。

## 5. 数据模型与存储

`command_verifications` 由原生 SQL 创建，不在 `server/ent/schema/` 中；`EnsureVerificationSchema` 使用 `CREATE TABLE IF NOT EXISTS` 与 `ADD COLUMN IF NOT EXISTS` 幂等升级（`server/internal/response/verification.go:69`），并在启动迁移的 schema 锁内调用（`server/main.go:525`）。

| 字段 | 类型/约束 | 说明 |
|---|---|---|
| `id` | `uuid PRIMARY KEY` | 人工/AI 为随机 UUID；system 为派生幂等 UUID |
| `command_id` | `uuid NOT NULL REFERENCES commands(id) ON DELETE CASCADE` | 删除指令级联删除复核记录 |
| `group_id` | `uuid`（可空） | 复核时资产归组；未分组资产为 NULL |
| `created_at` | `timestamptz NOT NULL` | 复核时间 |
| `reviewer` | `text NOT NULL` | 用户名、`system:<component>` 或 `ai:session:<id>` |
| `command_status` | `text NOT NULL` | 复核时的指令状态快照，不随后续回执更新 |
| `outcome` | `text NOT NULL CHECK IN ('effective','ineffective','inconclusive')` | 复核结论 |
| `expected` / `observed` | `text NOT NULL` | 预期与观察，各 ≤4000 字节 |
| `evidence` | `jsonb NOT NULL` | 下发后证据快照数组，元素含完整 `raw` |
| `source` | `text NOT NULL DEFAULT 'human' CHECK IN ('human','system','ai')` | 来源 |
| `method` | `text NOT NULL DEFAULT 'manual_review'` | 核验方法 |
| `session_id` | `uuid`（可空） | 仅 AI 核验有值 |
| `context` | `jsonb NOT NULL DEFAULT '[]'` | 下发前上下文快照数组 |

索引 `command_verifications_command(command_id, created_at)` 服务列表查询（`server/internal/response/verification.go:83`）。表是追加记录：没有修改或删除复核的 API，也没有自动保留期策略；`janitor` 不清理该表（全仓 `command_verifications` 仅在本包与 API 引用）。写入时在事务内插入 `audit_logs`：`action='command_verification_recorded'`，`target=指令 ID`，`detail` 记录 `verificationId`、`source`、`method`、`outcome`、`eventIds`、`commandStatus`（机器另含 `sessionId`、`contextEventIds`），不复制原始日志；人工记录带 `remote_addr`（主机部分，取 `server/internal/audit/audit.go:59` 的 `RemoteAddr`），机器记录为空串（`server/internal/response/verification.go:250`、`server/internal/response/verification.go:396`）。审计写入失败会使复核整体回滚（集成测试覆盖，`server/internal/response/verification_integration_test.go:16`）。

## 6. 失败策略、边界与已知限制

- **确定性探针范围**：目前只有 `kill_process` 的 `process_guid` + `pid` 精确匹配进程退出/启动事件能支撑机器 `effective`/`ineffective`；网络封锁、主机/容器隔离、文件隔离、账号禁用、执行拦截等尚无确定性后置状态探针，保留 `inconclusive`。`server/internal/closurereview/README.md:47` 明确提醒：机器 `effective` 不能证明服务已恢复、持久化被清除、凭据已轮换、文件完整性已恢复或既有影响已消除。
- **“无新告警”不是证明**：`describeInconclusiveReceipt` 明确写入“仅无新告警不证明处置持续有效”（`server/internal/response/verification.go:676`）；AI 工具说明也禁止用无后续活动判有效（`server/internal/agentchat/command_status.go:29`）。
- **来源与身份边界**：人工 POST 不能伪造来源；AI 只能经会话工具写入且绑定运行中会话；system 由服务端派生组件名；三类意见并存，不互相覆盖。AI 模型对工具语义的遵守不是实测保证，也未新增自动重试策略。
- **审计与回滚**：人工/AI/系统的复核行与审计同一事务，审计失败全部回滚；机器记录在写入已存在幂等 ID 时提前返回且不新增审计（`server/internal/response/verification.go:324`、`server/internal/response/verification.go:390`）。
- **保留期与修改**：无复核自动保留策略、无修改/删除 API；删除指令级联删除复核；事件原文被清理不影响快照。`group_id` 为复核时归组。
- **回执可靠性**：持久回执确认、断线重连与本地重启测试已覆盖；没有实机断电、真实磁盘满和 Windows 故障注入验收，Windows 仅完成交叉 clippy；旧 server 收不到执行中断的未知回执，不宣称 exactly-once。
- **人工状态探针工具**：`deploy/pilot/verify-response.py`（说明见 [deploy/pilot/response-verification.md](../../deploy/pilot/response-verification.md)）在 Windows 上通过平台正常 `exec` 权限链发起只读 PowerShell 探测，输出 `dispatching`/`observed` 与 `state_matches`，不重放处置、不自动写复核结论或结案；2026-10-22 仅对解除隔离做过实机 TCP 探测（`deploy/pilot/verify-response.py:93`、`deploy/pilot/verify-response.py:118`）。
- **尚未完成**：非进程类动作的确定性后置状态探针、失败补偿与重试策略；AI 调查正确性/成本评测及真实模型覆盖率评估；真实环境故障注入与浏览器视觉验收。测试覆盖输入约束、事件时序/资产边界、成员角色、换组隔离、未分组边界、证据留存、审计失败回滚、机器证据负例与自动核验覆盖收敛（`server/internal/response/verification_test.go:10`、`server/internal/response/verification_integration_test.go:132`、`server/internal/response/audit_machine_verification_integration_test.go:170`、`server/internal/api/command_verification_test.go:13`、`server/internal/agentchat/command_status_integration_test.go:18`、`server/internal/grpcsvc/command_receipts_integration_test.go:20`），回归不替代部署后的真实存量指令核对。

## 7. 源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/response/verification.go` | 复核表 DDL、人工/机器写入、确定性证据判定、自动核验、列表与详情查询 |
| `server/internal/api/command_verification.go` | `/api/commands/{id}/verifications` 与单条详情 HTTP 处理、16 KiB 解码、截断 |
| `server/main.go` | 启动迁移（`422`）、自动核验单活接线（`868`、`877`、`894`）、路由注册（`1305`） |
| `server/internal/containment/containment.go` | `Engine.Tick` 末尾调用 `AutoVerifyCommands`（`151`） |
| `server/internal/agentchat/command_status.go` | `command_status`、`verify_command` 工具与服务端身份派生 |
| `server/internal/agentchat/service.go` | `exec` 等待回执与 `effect`/`retry` 标记、工具路由与撤销委托限制 |
| `server/internal/agentchat/repair.go` | 中断工具调用的 `unknownResult` 文案 |
| `server/internal/response/hub.go` | `Hub.Complete`、`resultStatus`、`unknown` 处理与文本入库整理 |
| `server/internal/grpcsvc/command_receipts.go` | `ReportCommandResult` 独立 ACK RPC |
| `server/internal/grpcsvc/commands.go` | `Commands` 双向指令流、迟到回执与持久化失败传播 |
| `proto/agent.proto` | `ReportCommandResult`、`CommandResult`/`CommandResultAck` 契约 |
| `agent/src/receipts.rs` | 持久回执队列、防重放 `seen`、隔离区、上传循环 |
| `agent/src/main.rs` | 指令执行前预留、完成后落盘与流回执 |
| `agent/src/delivery.rs`、`agent/src/spool.rs` | 状态目录作用域、共享锁、权限与隔离文件 |
| `agent/src/health.rs`、`server/internal/grpcsvc/health.go` | `receipts` 健康计数及服务端边界校验 |
| `web/src/components/CommandVerificationDrawer.tsx`、`web/src/pages/AssetDetailPage.tsx`、`web/src/app/session.tsx` | 效果复核抽屉、表单校验、权限与缓存隔离 |
| `web/src/api.ts`、`web/src/i18n.tsx` | 前端类型与中英文文案 |
| `server/internal/auth/auth.go`、`server/internal/auth/csrf.go` | 认证、角色门槛与来源保护 |
| `server/internal/closurereview/README.md`、`deploy/pilot/response-verification.md` | 效果边界提醒与人工状态探针说明 |
| `server/internal/response/verification_test.go`、`verification_integration_test.go`、`audit_machine_verification_integration_test.go` | 输入约束、权限/审计/快照与机器核验回归 |
| `server/internal/agentchat/command_status_integration_test.go`、`server/internal/grpcsvc/command_receipts_integration_test.go` | 会话工具与回执 ACK 回归 |
