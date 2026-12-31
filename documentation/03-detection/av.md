# 文件检测与 AV 接入

文件检测贯穿采集端、检测链路、情报、响应与外部扫描节点：终端 agent 给文件活动事件附 SHA-256 / TLSH、按指令扫描本机文件；集中扫描节点（`server/cmd/avscanner`）把 ClamAV / YARA 结论经集成 API 送入平台；平台把扫描结论落成事件与告警、支持 TLSH 模糊哈希碰撞与白名单、在结案与 AI 研判确认风险时自动写入 IOC，并提供 VirusTotal 文件报告查询与平台 AV 规则下发。入口集中在 `server/internal/av/`、`server/internal/ingest/av.go`、`server/internal/intel/store.go`、`server/internal/intel/confirm.go`、`server/internal/vtlookup/`、`server/internal/containment/signals.go`、`server/cmd/avscanner/`、`agent/src/respond/scan.rs` 与 `server/internal/api/avrules.go`。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[检测与降噪主链路](pipeline.md)、[Sigma 规则引擎](sigma.md)、[事件模型](../01-overview/events.md)、[端点采集 agent](../02-collection/agent.md)、[外部系统集成](../07-platform/integrations.md)、[自主响应](../05-response/autonomous-response.md)、[部署与使用手册](../deployment.md)、[AV 扫描节点部署](../../deploy/av/README.md)。

## 1. 总览

| 能力 | 位置 | 形态 | 要点 |
|---|---|---|---|
| 文件活动哈希 | `agent/src/collector/hash.rs`、`agent/src/collector/fswatch.rs`、`agent/src/collector/fswatch_win.rs` | 采集时补字段 | Create / Update 的 1001 事件带 `file.sha256` 与 `file.tlsh`（≤32 MiB），Delete 不算；进程 exe 仍带 SHA-256 |
| 本机文件扫描 `scan_file` | `agent/src/respond/scan.rs`、`server/internal/response/hub.go`、`server/internal/response/target.go` | 响应指令 | 绝对规范路径；算 SHA-256 / TLSH，可选调用本机 `clamdscan` / `yara`；回执 stdout 为 JSON；只读 |
| 集中扫描节点 `avscanner` | `server/cmd/avscanner/`、`deploy/av/` | 独立 Docker 编排 | 轮询平台规则、可选拉取上游 YARA（写前编译校验）；`POST /scan` 调 `clamdscan` / `yara` 后上报平台，并发受 `AV_MAX_CONCURRENT_SCANS` 限制；不存样本 |
| AV 结论接入 | `server/internal/av/`、`server/internal/ingest/av.go`、`server/internal/integration/service.go` | 集成 API `av:write` | `POST /api/integration/v1/av/events`，单条 ≤256 KiB，202 表示队列已接收；组来自集成授权 |
| AV 告警 | `server/internal/ingest/av.go`、`server/internal/av/eve.go` | 消费事务内 | clean 只落事件且跳过 Sigma/情报检测；非 clean 产出 `av:<engine>:<signature>` 命中，级别 4 / 3；告警带集成 `integration_id` 与组，按第三方证据只提出隔离（不自动执行） |
| TLSH 模糊哈希 | `server/internal/intel/store.go`、`server/internal/intel/confirm.go` | 情报匹配 | `kind=fuzzy`，TLSH 距离 ≤ `FUZZY_MATCH_THRESHOLD`（默认 30）；命中 `intel:fuzzy:<tlsh>`，仅告警，不进自主响应快路径 |
| 确认写入 IOC | `server/internal/intel/confirm.go`、`server/main.go` | 结案 / AI 研判 | 统一 `intel.ApplyStatus`：`closed` 写顶层 `file` 的 sha256 与 TLSH（`source=confirmed`；只收 1001 Create/Update 或 AV 判恶意，排除系统/包管理器路径），`false_positive` / `open` / `authorized` 撤销；AI 判恶意按开关写（默认关）、判良性撤销；`confirmed` IOC 命中只提出处置等人工批准 |
| AV 规则 | `server/internal/api/avrules.go`、`server/internal/integration/avrules.go` | 管理 API + 下发 | `GET/POST/PUT/DELETE /api/av/rules`；`GET /api/integration/v1/av/rules` 只给启用规则，启用规则总内容 ≤4 MiB |
| VT 文件查询 | `server/internal/vtlookup/`、`server/internal/api/vtlookup.go` | analyst 按需 | `POST /api/intel/vt/lookup`；跨节点缓存 48h 与额度；不自动写 IOC |

## 2. 文件活动与进程哈希（agent）

- **文件活动（1001）**：Linux `fswatch.rs` 的 inotify 路径（`agent/src/collector/fswatch.rs:759`）、fanotify 路径（`agent/src/collector/fswatch.rs:1416`）与 Windows RDCW（`agent/src/collector/fswatch_win.rs:185`）把事件交给 `send_file_event`（`agent/src/collector/hash.rs:88`），由全进程唯一的哈希线程补上哈希（`attach_file_hashes`，`agent/src/collector/hash.rs:108`）再上报；文件监控线程只收事件、不读文件内容。等待队列 64 条（`HASH_QUEUE`，`agent/src/collector/hash.rs:25`），满了就不带哈希直接上报，不丢事件。只有 Create(1)/Update(3) 计算，Delete(4) 时文件可能已不存在，不算也不填 null。文件 >32 MiB 不算（`MAX_EVENT_FILE_SIZE`，`agent/src/collector/hash.rs:23`）：被监控目录里普通用户也能反复改写文件，每次改动都要整个重读。
- **SHA-256 与 TLSH 同一次读取**：`hashes_of` 按「路径 + 设备号/inode/ctime + mtime + 大小」缓存（上限 4096 条），文件变化即重算；`file_hashes_uncached`（`agent/src/collector/hash.rs:46`）供按需扫描用，不挤占采集缓存。打开一律用 `O_NONBLOCK`（`open_nonblock`，`agent/src/collector/hash.rs:51`），路径被换成命名管道时立即放弃、不等写端；文件事件不跟随符号链接。进程 exe 与按需扫描的文件 >128 MiB 不算（`MAX_FILE_SIZE`，`agent/src/collector/hash.rs:21`）；TLSH 对 <50 字节或分布过于单一的文件可能失败，此时只填 SHA-256。
- **进程 exe**：进程事件继续带 `process.file.sha256`（`exe_sha256`，`agent/src/collector/hash.rs:130`），供精确哈希情报与 `scan_file` 之外的哈希碰撞使用；进程 exe 不填 TLSH。
- 哈希字段在事件 raw 中位于 `file` 对象（`file.sha256` / `file.tlsh`）或 `process.file` 对象；服务端情报收集器按字段名识别（`server/internal/intel/store.go:428-459`），**不信任任意字段名**，只认 `sha256/sha1/md5/hashes/hash/ja3_hash/ja3s_hash` 与 `tlsh`。
- 采集侧失败即缺省：文件读不到、不是普通文件或过大就不填字段，不拿旧缓存顶替；事件仍照常上报。

## 3. 本机文件扫描 `scan_file`

- **指令**：`POST /api/commands` `{kind:"scan_file", assetId, target:"/abs/path"}`（`server/internal/api/commands.go:102`、`server/internal/response/hub.go:422`）。`scan_file` 需要 `target`（`server/internal/response/target.go:27`、:33`），按文件路径规则校验：规范绝对路径、≤4096 字节、不含 NUL/换行（`server/internal/response/target.go:76`）；Windows 盘符路径接受，但 `..` 段按 `/` 归一后拒绝（`server/internal/response/target.go:79-81`）。
- **权限与审计**：与其它非 exec 指令相同，资产所在组 analyst 可下发；`exec` 的名单 / 审批闸门不适用于 `scan_file`（它只读、不改主机）。`scan_file` 回执与 `exec` 一样保存 `exit_code/stdout/stderr/truncated`（`server/internal/response/hub.go:570`）。
- **agent 执行**：`respond::execute` 分派到 `scan::run`（`agent/src/respond/mod.rs:134`、`agent/src/respond/scan.rs:90`）。`validate_target`（`agent/src/respond/scan.rs:242`）要求绝对路径、无 `..`、非 `/proc` `/sys` `/dev` `/run`（含解析后路径）、存在且是普通文件（拒绝符号链接与目录）。`open_target` 用 `O_NOFOLLOW | O_NONBLOCK` 只打开一次并按句柄复核位置与类型，哈希、ClamAV 与 YARA 都读这个句柄（子进程从标准输入拿），中途换掉路径也不会各看各的文件；读取失败明确失败，不拿空哈希冒充结果。指令与 `exec` 一样并发执行（共用 8 个名额，`agent/src/main.rs`），不挡住后面的隔离与结束进程；哈希与两个扫描器共用一个期限。
- **什么时候能说干净**：有命中就是 `malicious`；没有命中时，任一扫描器出错或超时、扫描期间文件被修改或替换、或文件超过 25 MiB（clamd 对超过 `MaxFileSize` 的文件不扫描也回 OK，发行版自带配置常见的是 25 MiB）而 ClamAV 未命中，都是 `unknown`，原因写在 `detail`。
- **哈希**：文件 ≤128 MiB 时用 `file_hashes_uncached` 算 SHA-256 与 TLSH（`agent/src/respond/scan.rs:116`）；超过则 `hashSkipped: true`，仍执行扫描器。
- **本机扫描器**：环境变量 `OPENXDR_CLAMDSCAN`（默认 `clamdscan`）、`OPENXDR_YARA`（默认 `yara`）、`OPENXDR_YARA_RULES`（默认 `/var/lib/openxdr/yara/rules`，规则文件，或目录里的 `.yar` / `.yara` 文件，`agent/src/respond/scan.rs:34`、`agent/src/respond/scan.rs:277`）。`clamdscan --no-summary` 退出码 0 clean / 1 malicious / 2 错误，取 `... FOUND` 行签名；`yara -w r0:<规则文件> r1:<规则文件>… <path>`（yara 不接受目录，逐个传文件并各给命名空间，同名规则不冲突）的退出码只表示扫描有没有跑成：非 0 记为错误，0 时看 stdout，有命中行才是 malicious（规则名逗号连接），没有输出是 clean（`run_yara`，`agent/src/respond/scan.rs:331`）。扫描器不存在视为未安装；启动失败、超时或出错只记入 `detail`，不让整条指令失败（`agent/src/respond/scan.rs:445`）。超时沿用 `exec::timeout_of(cmd.timeout_ms)`。
- **判定**：`aggregate_verdict`（`agent/src/respond/scan.rs:404`）有 `malicious` → `malicious`，有 `suspicious` → `suspicious`，全部 clean → `clean`，无可用扫描器 → `unknown`。
- **回执**：stdout 为 `ScanReport` JSON（`agent/src/respond/scan.rs:65`）：`path`、`size`、`sha256`、`tlsh`、`hashSkipped`、`verdict`、`engines[{engine,verdict,signature}]`、`detail`；`detail` 是一行摘要（`sha256=... verdict=...（...）`，`agent/src/respond/scan.rs:417`）。`scan_file` **不上报 AV 事件、不自动写 IOC**，结果供人/AI 查看；需要入库时由人或外部流程处理。
- **控制台**：事件详情页 `ResponsePanel` 的带目标动作含 `scan_file`（`web/src/components/ResponsePanel.tsx:20`、:54`），二次确认文案与结果提示见 `web/src/i18n.tsx:1369`、:1337`；指令详情 `CommandDetailDrawer` 显示 JSON stdout。

## 4. 集中扫描节点 `avscanner`（`server/cmd/avscanner`）

独立 Go 服务，默认监听 `:8095`，把本机 `clamdscan` 与 `yara` 包装成 HTTP 扫描入口，同时维护平台规则与可选上游 YARA 规则。部署编排在 `deploy/av/`，使用说明见 [deploy/av/README.md](../../deploy/av/README.md)。

### 4.1 进程与接口

- `main`（`server/cmd/avscanner/main.go:145`）读取配置（`load`，`server/cmd/avscanner/main.go:65`），启动 `platformLoop` 与 `upstreamLoop` 两个后台协程，挂 `GET /healthz` 与 `POST /scan`（`server/cmd/avscanner/main.go:163-164`）。
- **配置校验不降级**：`OPENXDR_TOKEN` 必填；`OPENXDR_URL` 必须是 http(s)；`AV_KEY` 非空时至少 16 字符；`SCAN_TIMEOUT_SECONDS` / `RULES_POLL_SECONDS` / `YARA_UPSTREAM_INTERVAL_SECONDS` / `AV_MAX_CONCURRENT_SCANS`（默认 2）必须为正整数（`envInt`，`server/cmd/avscanner/main.go:53`）；`YARA_UPSTREAM_URLS` 每项须是 http(s) 地址；`CLAMAV_DB_DIR` 缺省为 `AV_RULES_DIR/clamav`。任一不合法进程退出。
- **`POST /scan`**（`scanHandler`，`server/cmd/avscanner/scan.go:475`）：`AV_KEY` 未配置返回 503；`Authorization: Bearer <AV_KEY>` 常量时间比较，失败 401。请求体 ≤16 KiB：`path`（必填）、`asset`（可选 `{hostname, ip}`，主机名截断到 253 字节）、`report`（默认 true）。并发受 `AV_MAX_CONCURRENT_SCANS` 限制，超出返回 503「扫描并发已满，请稍后重试」（`server/cmd/avscanner/scan.go:501-506`、`server/cmd/avscanner/app.go:76-77`）。
  - `validateScanPath`（`server/cmd/avscanner/scan.go:90`）要求绝对规范路径（`path.Clean` 等于自身）、无 NUL/换行、≤4096 字节、不在 `/proc` `/sys` `/dev` `/run` 下；`openTarget` 不跟随符号链接、不等命名管道地打开，再按打开的句柄核对真实位置（上层目录是指向 `/proc` 等的符号链接同样拒绝）与普通文件类型。哈希与两个扫描器都读这个句柄。
  - `hashFile`（`server/cmd/avscanner/scan.go:169`）以 64 KiB 缓冲流式计算 SHA-256 与 TLSH（不整文件读入内存）；>128 MiB 跳过哈希（`hashSkipped: true`），仍扫描；<50 字节或 TLSH 退化时 `tlsh` 留空。
  - `runClamd`（`server/cmd/avscanner/scan.go:280`）执行 `clamdscan --no-summary --fdpass -`（clamd 降权运行，按路径读不了受限文件，由 avscanner 打开后把描述符交过去；>128 MiB 超出 clamd 上限，未命中记 `error`），`runYara`（`server/cmd/avscanner/scan.go:365`）执行 `yara -w <规则文件...> <文件>`，规则文件是平台规则目录与上游规则目录里的全部 `.yar`（`yaraRuleFiles`，`server/cmd/avscanner/scan.go:347`，各给独立命名空间），退出码非 0 记 `error`，0 时按 stdout 有无命中行判 malicious / clean；子进程超时与输出上限见 `runScanner`（`server/cmd/avscanner/scan.go:207`）。`combine`（`server/cmd/avscanner/scan.go:413`）按 `malicious > suspicious > clean` 取最高，没有可用扫描器、或没有命中但有扫描器出错为 `unknown`，主引擎记为 `none`；扫描期间文件被修改或替换、平台规则没有全部生效（没同步过、有规则没通过校验、clamd 没重载成功，`rulesPending`）时，`clean` 同样改为 `unknown` 并在 `detail` 写明原因；`detail` 列出各引擎结果（`scanResponse` 不单列 `engines`，只在 `event.detail` 汇总）。
  - 事件：`eventId = <AV_EVENT_ID_PREFIX 或主机名>:<sha256 或 nohash>:<verdict>:<签名摘要 8 字节 hex 或 nosig>:<RFC3339Nano 时间戳>:<path>`（超 256 字节时路径改用 16 位 SHA-256 摘要，`buildEventID`，`server/cmd/avscanner/scan.go:581`）——同一文件重扫、结论/签名变化或扫描时间不同得到新 ID，与 `events` 主键 `(id, ts)` 语义一致；重传同一事件（ID 不变）幂等。`timestamp` UTC RFC3339Nano、`engine` 取命中引擎（全 clean 有 ClamAV 用 `clamav`，无可用扫描器为 `none`）、`scanner="avscanner/1.0"`、`file.path/sha256/tlsh/size`、`detail`。
  - `reportEvent`（`server/cmd/avscanner/scan.go:601`）POST 到 `OPENXDR_URL/api/integration/v1/av/events`（Bearer `OPENXDR_TOKEN`，15 秒超时），**202** 视为 `accepted`。响应 200 `{event, reported, reportStatus, reportError, hashSkipped}`：`verdict: unknown`（无可用扫描器或没扫完整）时不上报（`reportStatus: "skipped"`，`reportError` 说明），平台只接受 `malicious` / `suspicious` / `clean`；上报失败仍返回 200，`reported:false` 并给原因；调用方可用原事件重试，服务端按稳定 `eventId` 幂等。
- **`GET /healthz`**（`healthzHandler`，`server/cmd/avscanner/main.go:194`）：进程存活即 200，返回 `{ok, clamav:{version,sha256,updatedAt,error}, yara:{...}, lastSyncAt, syncError?, upstream:{sources:[{url,name,sha256,updatedAt,error}], lastSyncAt}}`。`ok` 只表示进程存活；引擎 `error`、`syncError` 与 `upstream.sources[].error` 反映最近一次同步问题，旧规则文件保留。

### 4.2 平台规则与上游规则

- **平台规则通道**：`platformLoop`（`server/cmd/avscanner/app.go:111`）启动即同步一次，随后按 `RULES_POLL_SECONDS` 轮询；`fetchPlatformRules`（`server/cmd/avscanner/sync.go:46`）GET `/api/integration/v1/av/rules`（响应上限 8 MiB，与服务端启用规则总内容 4 MiB 上限对齐；超限报错）。`applyPlatformRules`（`server/cmd/avscanner/sync.go:186`）按 `engine+name+version+sha256` 比较，只处理变化或本地文件缺失的规则。
  - ClamAV：写入 `CLAMAV_DB_DIR/<name>.ndb`（`CLAMAV_DB_DIR` 缺省 `AV_RULES_DIR/clamav`；`name` 以 `.ldb` 或 `.ndb` 结尾保持原名，`platformFilePath`，`server/cmd/avscanner/sync.go:95`）；全部写完后执行 `clamdscan --reload`（`reloadClamd`，`server/cmd/avscanner/sync.go:175`）；删除平台已移除的旧文件同样触发重载（`removeStale`，`server/cmd/avscanner/sync.go:311`，只清 `.ndb`/`.ldb`/`.tmp`，不碰官方库）。重载失败只记错误、保留文件。
  - YARA：写入 `AV_RULES_DIR/yara/<name>.yar`（`name` 已以 `.yar` 结尾保持原名）；写前用 `yara -w <tmp> /dev/null` 编译校验（`validateYaraFile`，`server/cmd/avscanner/sync.go:140`；退出码 0 才通过），失败删临时文件并保留旧版本。
  - 规则名与引擎先由节点再兜底校验（`safeRuleName`，`server/cmd/avscanner/sync.go:81`），非法或 >256 KiB 的条目忽略并记日志；`foo` 与 `foo.yar` 这类对应同一个文件的只下发名称排在前面的一条，另一条记错误；写入一律同目录 `.openxdr.tmp` 再 rename（`writeFileAtomic`，`server/cmd/avscanner/sync.go:127`）。平台拉取失败只记 `syncError`，下一轮重试。
- **上游 YARA 通道**（可选）：`upstreamLoop`（`server/cmd/avscanner/app.go:140`）按 `YARA_UPSTREAM_INTERVAL_SECONDS`（默认 21600）拉取 `YARA_UPSTREAM_URLS`，启动即拉一次（`syncUpstream`，`server/cmd/avscanner/sync.go:394`）。单源 GET（HTTPS/HTTP，带 ETag / `If-None-Match`，≤1 MiB），按 SHA-256 变化写入 `YARA_RULES_DIR/<name>.yar`；写前同样用 `validateYaraFile` 编译校验，坏规则删临时文件、保留旧文件、不更新 ETag，下一轮重试（`server/cmd/avscanner/sync.go:488-507`）；文件名由 URL 末段推导并净化（`upstreamName`，`server/cmd/avscanner/sync.go:367`），同名不同源追加 URL 摘要；失败保留旧文件并在 `/healthz` 的 `upstream.sources[].error` 记录。
- 容器入口 `deploy/av/entrypoint.sh` 在启动前可选运行 `freshclam`（失败最多 3 次、每次间隔 5 秒；已有库则跳过阻塞等待）并在后台按 `FRESHCLAM_INTERVAL_SECONDS` 更新，启动 `clamd`（退出后每 30 秒重新拉起：签名目录为空时它会直接退出，等官方库或平台规则到位即恢复）并等 `/run/clamav/clamd.ctl` 最多 60 秒（签名目录为空则不等），最后 `exec avscanner`；`AV_AUTO_UPDATE_CLAMAV=false` 关闭。`clamd.conf` 与 `freshclam.conf` 的 `DatabaseDirectory` 都指向 `CLAMAV_DB_DIR`（默认 `AV_RULES_DIR/clamav`），官方库与平台 `.ndb`/`.ldb` 同目录，entrypoint 替换占位符（`deploy/av/clamd.conf:5`）。

### 4.3 构建与运行

- 镜像 `deploy/av/Dockerfile`：构建阶段 `golang:1.26.9-alpine3.24` 交叉编译 `./cmd/avscanner`（`deploy/av/Dockerfile:5`、`:15`）；运行阶段 `debian:bookworm-slim` 装 `clamav`、`clamav-daemon`、`clamdscan`、`yara`、`curl`（`deploy/av/Dockerfile:22`），暴露 8095（`deploy/av/Dockerfile:36`）。
- 编排 `deploy/av/docker-compose.yml` 为独立编排（不默认并入 `deploy/install/docker-compose.yml`），构建上下文为仓库根（`deploy/av/docker-compose.yml:16`）；默认只绑 `127.0.0.1:8095`（`deploy/av/docker-compose.yml:38`）；卷 `av-rules`、`av-cache`、`yara-upstream`、`clamav-db`（挂到 `/var/lib/openxdr/av-platform/clamav`）；健康检查 `curl -fsS http://127.0.0.1:8095/healthz`（`deploy/av/docker-compose.yml:45`）；`mem_limit: 2g`（ClamAV 全量库通常占 1–1.5 GiB，`deploy/av/docker-compose.yml:51`）。
- 一键命令（先 `cp deploy/av/.env.example deploy/av/.env` 填 `OPENXDR_URL` / `OPENXDR_TOKEN` / `AV_KEY`）：

```bash
docker compose -f deploy/av/docker-compose.yml --env-file deploy/av/.env up -d --build
```

- 升级：先把**全部 server 节点**升到带 AV 接入的版本，再新建 `av:write` 集成、启动扫描节点。多节点滚动升级期间旧节点不认识 AV 消息，会按普通事件落库、不出告警，事后重传也补不上。
- 集成前置：控制台「产品对接」新建集成，scope 勾 `av:write` 并**恰好授权一个组**（`server/internal/api/integrations.go:447`），签发 Token 写入 `OPENXDR_TOKEN`。节点只需访问 server 的 `/api/integration/v1/av/*`；`/scan` 的 `AV_KEY` 与 `OPENXDR_TOKEN` 都是密钥，放 `.env` 不提交仓库。

## 5. AV 事件接入与告警

### 5.1 `POST /api/integration/v1/av/events`

- 路由与鉴权：`POST /api/integration/v1/av/events` 需 `av:write`（`server/internal/integration/service.go:179`、:239-244），集成须恰好授权一个组，否则 403（`server/internal/integration/service.go:338-339`）。来源组、集成与观察者由服务端设为集成授权组与集成 ID（`av.Origin`，`server/internal/av/eve.go:19`；`IntegrationID` 必须非空，`Valid`，`server/internal/av/eve.go:34`），报文内身份字段一律不采信。
- 接收：`av.Accept`（`server/internal/av/http.go:15`）读单条 JSON ≤256 KiB（`MaxEventBytes`，`server/internal/av/http.go:11`），解析校验成功后 `events.Publish(ctx, ingest.AVEnvelope(origin, event))`（`server/main.go:1617-1618`）；**队列确认持久接收**才返回 202。失败返回 400（事件无效，修正后再发）/ 403（缺 scope 或授权组不是恰好一个）/ 413（超 256 KiB）/ 503（暂时不可用，保留原事件重传）；统一错误体 `{error:{code,message,requestId}}`。`av:write` 属持续数据流，不受人工调用限流（`server/internal/integration/service.go:276-277`）。
- 事件 JSON（`server/internal/av/eve.go:48`）：
  - `eventId`（可选，≤256，无 NUL/换行；缺省由字段确定性拼出，`CanonicalID`，`server/internal/av/eve.go:239`）
  - `timestamp` 带时区 RFC3339（UTC 化）
  - `engine` 小写字母数字 `_ -`，≤32（`clamav` / `yara` 等）
  - `verdict` 只能 `malicious` / `suspicious` / `clean`；`signature` ≤256 字
  - `file`：`path` ≤4096、`sha256` 64 位、`sha1` 40 位、`md5` 32 位十六进制（统一小写）、`tlsh` 70 位小写十六进制（接受带 `T1` 前缀，`NormalizeTLSH`，`server/internal/av/eve.go:164`）、`size`
  - `asset`：`{hostname, ip}`（仅组内匹配线索）
  - `scanner` ≤128、`detail` ≤4000
  - 未知字段不保留；规范化 JSON 存 `raw`（`Parse`，`server/internal/av/eve.go:76`）。
- **信封**（`AVEnvelope`，`server/internal/ingest/av.go:18`）：`Source="av"`、`ClassUID=2004`、`AV *av.Origin`、`AVEvent` 为规范化原文；`ID = StableID("av", group, observer, CanonicalID, 时间)`（复用 `eventId` 却换了时间的是另一条事件）；`partition_key = av|<group>|<observer>|<AssetKey>`（主机名优先、IP 其次、再哈希或路径）；`FingerprintSuffix = |av|<observer>|<engine>|<verdict>|<signature>|<sha256 与 path 的摘要>`。`Validate` 要求 AV 信封带可信来源（含 `integration_id`）、非 AV 信封不得携带（`server/internal/ingest/envelope.go:63-65`）。`raw.metadata.correlation_scope = group|observer|AssetKey`，供未归属 AV 告警关联归并（`server/internal/ingest/av.go:61`、`server/internal/correlate/connector.go:13-28`）。

### 5.2 消费时归属与告警

- 消费事务内 `avHit`（`server/internal/ingest/av.go:92`）重新解析 `AVEvent`，核对时间与 `class_uid=2004` 一致（不一致即报错整批回滚）；按 `avAsset`（`server/internal/ingest/av.go:122`）在授权组内匹配未退役资产：**主机名优先**（恰好一台即归属；命中多台不猜、不再看 IP）；主机名未命中（或未填）再看 IP，恰好一台才归属；否则保持未归属。归属后 `partition_key` 改为资产 ID。
- **clean 只落事件且跳过 Sigma 与情报检测**（`Event.Clean`，`server/internal/av/eve.go:256`；`avHit` 返回 `skipDetection=true`，`server/internal/ingest/av.go:92`；`store` 在 `server/internal/ingest/processor.go:309` 提前返回）——避免原文里的 `asset.hostname` / `file.sha256` 再被规则或情报命中产生重复告警；`malicious` 产出 `intel.Hit{RuleID: av:<engine>:<小写签名>（空签名 unknown，签名里冒号保留）, Severity: 4}`，`suspicious` 为 3（`RuleID`，`server/internal/av/eve.go:199`；`Severity`，:204`）；`detail` 为「判定 签名（引擎，路径）」。非 clean 命中随后照常走 Sigma、情报、统一抑制、去重、关联、研判与通知链路（`server/internal/ingest/processor.go:156`）。
- 告警指纹 = `RuleID|partition_key|FingerprintSuffix`（`server/internal/ingest/processor.go:555`）；同一主机、同一引擎、同一判定与签名、同一路径的同一内容在去重窗口内合并；可疑升级成恶意、同一样本落在另一个路径都单独出告警。AV 事件与告警可与同主机其它事件一起关联成 incident。
- **告警带集成身份**：AV 告警写 `integration_id` 与 `group_id`（取自 `av.Origin`，`server/internal/ingest/processor.go:505-508`），按第三方证据处理：`review.External()` 命中、研判标 `external_evidence`、只提出处置不自动执行、不自动结案；未归属 AV 告警按 `correlation_scope` 归并（`server/internal/correlate/connector.go:74` 对 `av:` 告警取原文标题）。

## 6. TLSH 模糊哈希情报与白名单

- **IOC 类型**：`intels.kind` 与 `intel_allows.kind` 新增 `fuzzy`（`server/ent/schema/intel.go:25`、`server/ent/schema/intelallow.go:25`）。`POST /api/intel` 可显式 `kind:"fuzzy"` + 70 位十六进制 TLSH（可带 `T1` 前缀，`server/internal/api/intel.go:392-395`）；`detectKind` 自动识别 IP、32/40/64 位精确哈希、70 位 TLSH（含 `T1` 前缀，归一为 70 位）与域名（`server/internal/api/intel.go:455-467`）；批量导入 `POST /api/intel/import` 同样按 `detectKind` 识别并归一 `fuzzy` 值（`server/internal/api/intel.go:220-221`）。
- **匹配**：`Store.Match`（`server/internal/intel/store.go:190`）收集事件中所有 `tlsh` 字段（`collector`，`server/internal/intel/store.go:428`），与每个未过期 `fuzzy` IOC 计算 TLSH 距离；`Diff <= FUZZY_MATCH_THRESHOLD`（默认 30，`DefaultFuzzyThreshold`，`server/internal/intel/store.go:70`；可被运行参数覆盖，`server/internal/intel/store.go:288`）即命中，规则 ID `intel:fuzzy:<tlsh>`（`server/internal/intel/store.go:282`）、级别取 IOC 级别。同一事件同一 IOC 只命中一次。阈值越小越严格；0 只匹配完全相同。
- **白名单**：`ParseAllow`（`server/internal/intel/store.go:389`）在 IP / 网段 / 域名之前先认 32/40/64 位精确哈希（`kind=hash`）与 70 位 TLSH（`kind=fuzzy`，`NormalizeTLSH`，`server/internal/intel/store.go:472`）；`POST /api/intel/allowlist` 接受这几种值（`server/internal/api/intelallow.go:71`）。精确哈希放行按小写精确比对（`allowedHash`，`server/internal/intel/store.go:296`）；模糊白名单同样按 TLSH 距离阈值放行，**只有确实撞上未过期 fuzzy IOC 才计白名单命中数，同一事件同一条目只计一次**（`server/internal/intel/store.go:265-275`）。
- 订阅、导入、手工条目与 `confirmed` 来源都受白名单约束；阈值对所有模糊匹配（含白名单）同一口径。

## 7. 确认风险写入 IOC 与撤销

- **统一入口 `intel.ApplyStatus`（批量结案用 `ApplyStatusAll`，整批一起排序加锁）**（`server/internal/intel/confirm.go:230`）：`closed` 调 `confirmIncidents`（`server/internal/intel/confirm.go:59`），`false_positive` / `open` / `authorized` 调 `revokeIncidents`（`server/internal/intel/confirm.go:184`），返回是否产生变化；与状态变更同事务调用，调用方在事务提交后 `intelStore.Reload`。覆盖全部状态写入方：
  - 人工 `PUT /api/incidents/{id}`（`server/internal/api/api.go:469`、提交后重载 `:461`）与批量结案（`server/internal/api/incidentbatch.go:319`、:330`）；
  - 外部工单回写 `POST /api/integration/v1/incidents/{id}/resolution`（`server/internal/integration/tickets.go:280`，写事务提交后重载）；
  - 独立复核 `closurereview`：按 `false_positive` / `authorized`（运维会话）结案时撤销确认，已遏制的 `closed` 不写也不撤（`server/internal/closurereview/review.go:892`、提交后重载 `server/internal/closurereview/review.go:937`）；规则回看噪声结案按 `false_positive` 撤销（`server/internal/closurereview/noise.go:125`、:145`）；已遏制事件新证据重开按 `open` 撤销（`server/internal/closurereview/contained_evidence.go:273`）；
  - 抑制回头结案 `suppressclose` 按 `false_positive` 撤销（`server/internal/suppressclose/close.go:174`、提交后重载）；
  - 尝试验证自动结案后静默成功登录重开按 `open` 撤销（`server/internal/attemptoutcome/closer.go`，经回调注入；关联引擎重开待归并告警经 `attemptoutcome.ReopenForPendingAlertsWithIntel`，`server/internal/correlate/engine.go:150`）。
  - 各后台循环在事务提交后重载内存情报索引；关联引擎每批都会检查重开，只在确实撤销过确认时才重载（`server/internal/correlate/engine.go:125`）。
- **自动结案不写 IOC**：资产退役（`server/internal/assetretire/retire.go:128`）、尝试验证与独立复核已遏制事件的 `closed` 都不是「有人确认文件恶意」，不调用确认；AI 判恶意是否写入只由 `INTEL_CONFIRM_AI_ENABLED` 决定。
- **AI 研判**：`triage.Engine.OnVerdict` 钩子（`server/internal/triage/engine.go:136-137`、:555-556；异步深度增强与重研判、沿用结果、跟进重判同样触发，`server/internal/triage/enrichment.go:673`、`server/internal/triage/enrichment_reuse.go:225`、`server/internal/triage/followup.go:382`）在 `main.go` 挂为 `triageEngine.OnVerdict`（`server/main.go:230`）：调用 `intel.ApplyVerdict`，在事务里锁住事件、按库里当时的状态与结论决定（结论落库后才回调，中间可能已人工结案或又改判）：`malicious` 且 `INTEL_CONFIRM_AI_ENABLED=true`、事件处于「已研判」（`triaged`）时以 `Actor="ai"` 确认（人结案或重开后事件上留着的是旧结论，不据此写回）；`benign` 且事件不是 `closed` 时撤销确认；有变化才重载情报库；`INTEL_CONFIRM_AI_ENABLED` 默认 `false`（`server/internal/intel/confirm.go:33`、`server/internal/runparam/registry.go:130`），关闭时恶意自动写入不执行（良性撤销仍执行）。
- **收集哪些值**：`incidentIOCValues`（`server/internal/intel/confirm.go:299`）读取该 incident 告警引用事件的 `raw`，**只取顶层 `file` 对象**（`file.sha256` 精确 64 位与 `file.tlsh` 70 位归一），不取 `process.file`——进程映像多是 bash / curl / systemctl 等系统工具，按事件确认会把它们变成全网高危 IOC；**只写 SHA-256 与 TLSH，不收 MD5/SHA-1**。只收可确认的文件（`confirmableFile`，`server/internal/intel/confirm.go:377`）：文件活动（`class_uid=1001`）的 Create(1)/Update(3)，或 AV 判恶意（`source=av` 且 `av.verdict=malicious`）；`file.path` 必须非空且不在系统/包管理器目录（`systemOwnedPath`，`server/internal/intel/confirm.go:395`：`/bin/`、`/sbin/`、`/usr/`、`/lib*`、`/etc/`、`/boot/`、`/opt/`、`/snap/`、`/nix/store/`、`/var/lib/dpkg|rpm|apt`、`/var/cache/apt|dnf|yum|apk`、`C:/Windows/`、`C:/Program Files*`，`systemPathPrefixes`），也不是各主机内容相同的用户配置（`sharedUserConfig`，`server/internal/intel/confirm.go:413`：`.bashrc`、`.profile`、`.zshrc`、`authorized_keys` 等，默认内容处处一样，写成 IOC 会让正常账号到处命中），也不是空文件。同一事件可确认多个哈希，同一哈希可被多个事件确认。事件按天分区，查询带告警时间 ±1 小时裁剪。
- **写入语义**：`ConfirmIncident` 对不存在值创建 `intels`（`source=confirmed`、`severity=4`、`note="incident=<id>; by=<actor>"`、到期 = 现在 + `INTEL_CONFIRM_TTL_DAYS`，默认 90 天）；已存在且 `source=confirmed` 时延长到期（已有长期不缩短，取较晚到期；不足 1 分钟的微小顺延不写库，保证幂等重跑安静，`server/internal/intel/confirm.go:131`），由新的事件确认时备注换成该事件（同一事件重复确认不改）；已存在 `manual` / `feed:` 等其它来源未过期时**不覆盖**，只记录确认；已过期的不再参与匹配，由这次确认接管（来源、级别、备注、有效期一起换），订阅同步同样接管过期的 `confirmed` 条目（`server/internal/intel/feeds.go`）。确认、撤销与订阅同步都按「类型、值」的顺序锁住 `intels` 行，首次写入遇到别的事务正写同一个值时等它提交再用那一行；两个事件同时确认、撤销同一个 IOC 不会留下没有确认的 IOC 或指向已删 IOC 的确认。每次确认写 `intel_confirmations`（`incident_id + intel_id` 唯一，重复幂等）；只有 IOC 或确认记录确有变化才写系统审计 `intel_confirmed`（`server/internal/intel/confirm.go:148`）。
- **撤销语义**：`RevokeIncident` 删除该 incident 的全部确认行；某 `confirmed` IOC 若不再被任何事件确认即删除该 IOC；每删一条确认记录写系统审计 `intel_confirmation_revoked`（detail 带 `confirmation=<id>` 与 `iocDeleted=true/false`，`server/internal/intel/confirm.go:217`）；`manual` / `feed` 等来源保留。只删 `source=confirmed`。
- **运行参数**：`INTEL_CONFIRM_TTL_DAYS`（默认 90，1–3650）、`INTEL_CONFIRM_AI_ENABLED`（默认 false）、`FUZZY_MATCH_THRESHOLD`（默认 30，0–200），均属「情报与外部查询」组（`server/internal/runparam/registry.go:129-131`），控制台可改、环境变量设了锁定（`server/main.go:181-183`）。
- **与研判/结案的关系**：确认写入只是把文件哈希沉淀成长期可复用 IOC（供后续事件碰撞与处置）；不改变本次 incident 的结论。误报改判会撤销确认，但被别的事件或手工/订阅仍在用的 IOC 保留。`source=confirmed` 的 IOC 命中在自主响应里只**提出**处置（`planIntel` 置 `propose`，`server/internal/containment/signals.go:254-256`、`server/internal/containment/verdict.go:348-378`），由组管理员批准，不自动执行；哈希条目已不在库里（确认刚被撤销）同样只提出，查库出错时本轮不处置、下一轮重试（`proposeOnly`，`server/internal/containment/signals.go:282`）；精确哈希 `manual` / `feed` 来源仍按快路径自动处置。

## 8. AV 规则（平台下发）

### 8.1 管理 API（控制台）

| 方法 路径 | 权限 | 说明 | 源码 |
|---|---|---|---|
| `GET /api/av/rules` | 已登录 | 全量规则（含停用），按 `engine,name` 排序；行 `{id,engine,name,version,sha256,content,enabled,updatedBy,createdAt,updatedAt}` | `server/internal/api/avrules.go:59` |
| `POST /api/av/rules` | 全局 admin | `{engine:"clamav"|"yara",name,content}`；`name` `^[A-Za-z0-9._-]{1,64}$`；`content` 非空、≤256 KiB、合法 UTF-8；同引擎同名 409；初始 `version=1`、`enabled=true`；审计 `av_rule_created` | `server/internal/api/avrules.go:71`、:114` |
| `PUT /api/av/rules/{id}` | 全局 admin | `{content?,enabled?}` 至少一项；内容变化时 `version+1`、重算 `sha256`、更新 `updatedBy`；仅开关变化不加版本；读到之后被别人改过返回 409；审计 `av_rule_updated` | `server/internal/api/avrules.go:118`、:184` |
| `DELETE /api/av/rules/{id}` | 全局 admin | 删除，204；审计 `av_rule_deleted` | `server/internal/api/avrules.go:189`、:213` |

- 请求体上限 512 KiB（`decodeAVRuleBody`，`server/internal/api/avrules.go:219`）；内容校验见 `validateAVContent`（`server/internal/api/avrules.go:237`）。`PUT/DELETE` 不存在的 id 404，无效 UUID 400。
- `minRole`：`/api/av/rules` 非 GET 要求 admin（`server/internal/auth/auth.go:77`），GET 对登录用户开放；路由挂载在 `server/main.go:373-375`。
- 数据表 `av_rules`（`server/ent/schema/avrule.go:14`）：`engine`、`name`、`version`（默认 1）、`content`、`sha256`、`enabled`（默认 true）、`updated_by`，唯一索引 `(engine, name)`。`intel_confirmations`（`server/ent/schema/intelconfirmation.go:15`）：`incident_id`、`intel_id`、`actor`（用户名或 `ai`），唯一 `(incident_id, intel_id)`，索引 `intel_id`。

### 8.2 集成下发

- `GET /api/integration/v1/av/rules`（`server/internal/integration/avrules.go:15`）需 `av:write`（`server/internal/integration/service.go:180`、:242-244），**不按组过滤**，只返回 `enabled=true` 的规则，响应 `{rules:[{engine,name,version,sha256,content,updatedAt}], generatedAt}`（UTC）；启用的规则总内容超过 4 MiB 返回 503 并提示精简规则（`server/internal/integration/avrules.go:12`、:36-37）。集成不必恰好授权一个组（与写入不同）；不受人工限流。
- 扫描节点按 `engine+name+version+sha256` 判断变化，内容变化才重写并重载 / 重编译；YARA 编译失败保留旧版本；停用或删除的规则由节点 `removeStale` 从平台规则目录清掉（ClamAV 同步重载）。

### 8.3 控制台

- 路由 `/av-rules`（`web/src/App.tsx:116`，admin-only）与导航「检测配置 → AV 规则」（`web/src/app/nav.tsx:60`）；页面 `AVRulesPage`（`web/src/pages/AVRulesPage.tsx:15`）列出规则、按引擎筛选、新建（引擎/名称/内容）、编辑内容（引擎与名称不可改）、启停与删除。API 封装见 `web/src/api.ts:2761`（`fetchAVRules`）、:2721`（`createAVRule`）、:2723`（`updateAVRule`）、:2725`（`deleteAVRule`）。文案中英同步见 `web/src/i18n.tsx:843`、:2073`、:4161`、:5435`。

## 9. VirusTotal 文件报告查询

- **接口**：`POST /api/intel/vt/lookup`，`{hash}`（32/40/64 位十六进制，大小写归一，`NormalizeHash`，`server/internal/vtlookup/client.go:57`）。analyst 可发起（`server/internal/auth/auth.go:74`、`server/internal/api/vtlookup.go:17`）；body ≤4 KiB；处理超时 30 秒。未配 `VT_API_KEY` / 控制台 `vtKey` 返回 503；无效哈希 400；本地额度耗尽 429 带 `Retry-After: 60`；上游失败 502。
- **响应**：`{provider:"virustotal", hash, found, queriedAt, expiresAt, cached, stats:{malicious,suspicious,undetected,harmless}, name?, type?, size?, tlsh?, engines:[{engine,verdict,result}]}`（`EngineHit`，`server/internal/vtlookup/client.go:34-38`；`verdict` 取自上游引擎结果的 `category`，`result` 为签名文本）。`engines` 只列上游类别为 `malicious` / `suspicious` 的引擎，按引擎名、类别（malicious 优先）、结果排序后取前 10（`Query`，`server/internal/vtlookup/client.go:151-158`）。`tlsh` 归一为 70 位小写；上游 404 表示未收录：`found=false`，同样缓存 48 小时。
- **上游边界**：GET `https://www.virustotal.com/api/v3/files/<hash>`（`x-apikey` 头，默认 `DefaultBaseURL`，`server/internal/vtlookup/client.go:23`），禁止重定向（避免把密钥带去别的域名），响应 ≤256 KiB（`maxResponseBytes`，`server/internal/vtlookup/client.go:177`）。401/403 视为 Key 被拒；429 视为额度耗尽；其它非 200 为上游错误。
- **缓存与额度（跨节点）**：`Service.Lookup`（`server/internal/vtlookup/service.go:46`）对同一哈希加 PostgreSQL advisory lock `openxdr:vtfile-query:<hash>`（`server/internal/vtlookup/service.go:65`），跨节点串行同一哈希的查询并贯穿 HTTP 调用；额度锁 `openxdr:vtfile-quota` 只在读/预留/保存额度时短暂持有，不覆盖 HTTP 调用（`server/internal/vtlookup/service.go:82-91`、`unlockAdvisory` 在 `:128`）；不同哈希可并发、共享额度不超发。缓存存 `settings` 表 `vtfile:cache:<hash>`，有效期 48 小时（`CacheTTL`，`server/internal/vtlookup/client.go:180`），命中返回 `cached:true` 且不扣额度；每次成功查询顺带清理 2 天前的缓存行（`server/internal/vtlookup/service.go:111`）。额度存 `settings` 表 `vtfile:quota`，按 UTC 分钟 / 日重置（`reserve`，`server/internal/vtlookup/service.go:29`），**先预留后查询**，响应不确定也计费；额度上限取运行参数 `VT_PER_MINUTE`（默认 4）/ `VT_PER_DAY`（默认 500），与地址背景补全的 `ipinfo` 任务共用同一组参数（`server/main.go:369-372`）。额度记录损坏拒绝查询（不静默清零）。缓存只保留 2 天，避免过期查询记录长期占用 `settings`。
- **不自动写 IOC**：查询结果只作研判参考；控制台提供「人工确认加入 IOC 库」按钮，把该哈希以 `source=virustotal`、severity 4、30 天有效期录入（`web/src/components/VTFileLookup.tsx:94`，已存在 409 时提示）。查询与失败分别记审计 `intel.vt_file.lookup` / `intel.vt_file.lookup_failed`（`server/internal/api/vtlookup.go:53`、:59`）。
- **控制台**：`VTFileLookup`（`web/src/components/VTFileLookup.tsx:12`）挂在「威胁情报」页（`web/src/pages/IntelPage.tsx:307`）；输入哈希后显示统计、文件元信息、TLSH、引擎表（前 10 条，列 `verdict` / `result`）与缓存标记；未配置、额度用尽、无效哈希分别提示（`web/src/i18n.tsx:777`）。「加入 IOC 库」按钮仅 admin 可点（`web/src/components/VTFileLookup.tsx:102`）；威胁情报页的导入、按来源撤销与单条撤销同样仅 admin 可操作（`web/src/pages/IntelPage.tsx:303`、:322`、:346`）。API 封装 `lookupVTFile`（`web/src/api.ts:2732`）。
- **与后台 ipinfo 的区分**：`ipinfo` 单活任务按地址查 `ip_addresses/{ip}`、自动把达阈值的结果写 IOC（`server/internal/assetmap/ipinfo.go`）；文件查询按需、人工发起、不自动写库，两者共用 `VT_PER_MINUTE` / `VT_PER_DAY` 但缓存分开。

## 10. 响应与处置联动

- **AV 恶意文件只提出隔离**：AV 告警带 `integration_id`，不进快路径自动执行（`signalAlerts` 排除 `integration_id` 非空的告警，`server/internal/containment/signals.go:56-62`）；`react` 另查 `avProposalAlerts`（`integration_id` 非空、`av:` 前缀、级别 ≥ 4，`server/internal/containment/signals.go:70-72`、`server/internal/containment/containment.go:667-692`），`planAV`（`server/internal/containment/signals.go:298-330`）核对事件原文 `av.verdict=="malicious"` 且 `file.path` 非空，提出 `quarantine_file` 等组管理员批准（`propose`，`server/internal/containment/verdict.go:364`；有效期取 `RESPONSE_PROPOSAL_TTL_HOURS`，未注入时默认 4 小时，`server/internal/containment/verdict.go:59`、`:368-371`）；核心资产只记跳过，范围外资产跳过；`suspicious`（级别 3）不提出。AV 结论不含进程归属，不结束进程。
- **模糊哈希只告警**：`intel:fuzzy:<tlsh>` 命中不进快路径（`signalAlerts` 排除 `intel:fuzzy:` 前缀，`server/internal/containment/signals.go:60`），也不产生任何自动处置动作——TLSH 距离 ≤ 阈值只表示相似，不等于同一文件；`planIntel` 只处理 `ip` / `domain` / `hash`，`confirmed` IOC 命中只提出。精确哈希 `intel:hash:` 分支行为不变（`manual` / `feed` 来源自动结束进程 + 隔离文件，核心不隔离；`confirmed` 来源只提出）。
- **与 `scan_file` 的区别**：`scan_file` 只在终端本机扫描并回执，不触发平台告警；要让结论进入平台，用集中扫描节点（`avscanner`）或把文件哈希作为 IOC / 走情报确认。`scan_file` 回执里的哈希可由人/AI 查看后手工加入 IOC，或对文件所在主机下发 `quarantine_file` 等处置。
- **处置闸门**：AV 提出隔离与 `confirmed` IOC 提出的处置同样受 `RESPONSE_ENABLED`、指令签名、隔离放行、处置等级、熔断与 TTL 租约约束，批准后按快路径同一流程下发（`Approve`，`server/internal/containment/verdict.go:436`）；详见 [自主响应与响应处置](../05-response/autonomous-response.md)。

## 11. 失败策略、边界与已知限制

- **AV 接入**：报文内身份不采信（组、集成与观察者来自集成）；组内主机名/ IP 匹配到多台或 0 台资产不归属；`clean` 只落事件不出告警；无效 verdict/哈希/TLSH/时间直接 400，不静默修正（哈希与 TLSH 仅做大小写与 `T1` 前缀归一）；202 只表示队列已接收，不表示已落库或已研判，失败 503 需原样重传（稳定 ID 幂等）。AV 告警按第三方证据处理：只提出处置等人工批准，不自动执行、不自动结案。
- **`avscanner`**：没有可用扫描器、或没有命中但扫描不完整（扫描器出错或超时、文件中途变化、超过 ClamAV 上限、平台规则没有全部生效）时 verdict 为 `unknown`（主引擎 `none`）而不是伪造 clean（`combine`，`server/cmd/avscanner/scan.go:413`），且 `unknown` 结论不上报平台（避免伪造结论被 400 或误记）；ClamAV / YARA 不存在时降级并在 `detail` 注明；并发超过 `AV_MAX_CONCURRENT_SCANS`（默认 2）返回 503；`eventId` 含 verdict、签名摘要与扫描时间戳，重扫产生新 ID、同一事件重传幂等；上报失败仍返回 200，由调用方重试；YARA 与 ClamAV 规则写入前都先校验，失败保留旧规则；freshclam / clamd / 上游拉取失败只告警并继续启动；不保存样本，事件只带路径、哈希与判定。
- **`scan_file`**：只读，不改文件；本机未装扫描器时只算哈希、扫描不完整时不下干净结论（verdict 都是 `unknown`）；>128 MiB 跳过哈希（`hashSkipped`）；拒绝相对路径、`..`（含 Windows 反斜杠路径归一后检查）、伪文件系统与符号链接；`exec` 的审批闸门不覆盖 `scan_file`（仅资产组 analyst 权限 + 审计）。回执 stdout 可能较长（引擎输出截断）。
- **TLSH 模糊匹配**：阈值越大误报越多，默认 30 经生产样本调；TLSH 对 <50 字节或低熵文件不可用（字段缺省，不匹配）；只匹配事件里的 `tlsh` 字段（文件与进程 exe 哈希）；模糊命中告警按 `intel:fuzzy:<tlsh>` 去重，不同 IOC 命中同一事件各出一条；**模糊命中只告警，不触发任何自动处置**（相似不等于同一文件）。
- **确认写入 IOC**：只收顶层 `file` 的 SHA-256 与 TLSH（不收 MD5/SHA-1，不取 `process.file` 进程映像）；只收 1001 Create/Update 或 AV 判恶意且 `file.path` 非空、不在系统/包管理器目录、不是共用用户配置的文件；只有人工与外部工单结案会写，自动结案不写；不覆盖 `manual` / `feed` 来源；AI 自动写入受 `INTEL_CONFIRM_AI_ENABLED` 控制（默认关）、AI 判良性自动撤销；TTL 默认 90 天，到期自动失效；`false_positive` / `open` / `authorized` 撤销，只删 `source=confirmed` 且无其它确认的条目；重跑幂等不重复落审计。`confirmed` IOC 命中只提出处置，不自动执行。
- **AV 规则**：全局规则（不按组），所有启用规则下发给所有扫描节点，启用规则总内容 ≤4 MiB（超出 503）；YARA 编译校验在节点完成（平台规则与上游规则都校验），失败保留旧版且上游不更新 ETag；ClamAV 平台规则用 `clamscan` 单独加载校验（`validateClamavRule`），坏规则不进签名目录，免得 clamd 连官方库一起起不来；ClamAV 逻辑签名（`.ldb`）与字节签名（`.ndb`）按文件名后缀落盘；`PUT` 改内容才升版本，只改开关不升版本，节点会通过启用集合变化感知增删。
- **VT 查询**：缓存与额度在 `settings` 表，跨节点共享但依赖数据库；查询会把文件哈希发给 VirusTotal（数据外发边界，见 [安全](../07-platform/security.md#9-外部查询边界)）；免费额度紧，默认每分钟 4 次、每天 500 次；结果不自动写 IOC；404 也缓存 48 小时，新样本可能需要等缓存过期后再查。
- **集中扫描节点是独立可选编排**：不默认加入安装编排；扫描节点需能访问 server 的 `/api/integration/v1/av/*`；容器内以 root 启动 `avscanner` / `clamd`（clamd 降权 `clamav`），读取被扫描文件依赖容器挂载，不要把宿主机敏感目录整体挂给扫描节点。

## 12. 源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/av/eve.go` | 扫描结论结构、`Parse` 校验与规范化、`NormalizeTLSH`、`RuleID` / `Severity` / `AssetKey` / `CanonicalID` / `Clean` |
| `server/internal/av/http.go` | `Accept` 读单条 ≤256 KiB 并交给发布函数，202 / 400 / 413 / 503 |
| `server/internal/ingest/av.go` | `AVEnvelope` 稳定信封（含 `correlation_scope`）、`avHit` 消费事务内归属与命中、`avAsset` / `lookupAsset` 组内资产匹配 |
| `server/internal/ingest/processor.go` | 消费入口调用 `avHit`（`:140`）、clean 跳过检测（`:256`）、告警指纹（`:463`）、AV 告警写 `integration_id`/`group_id`（`:495-498`） |
| `server/internal/integration/service.go` | `av:write` scope、`/av/events` 与 `/av/rules` 路由、scope 检查、限流豁免、`avEvents` |
| `server/internal/integration/avrules.go` | `avRules` 下发全局启用规则 |
| `server/internal/api/avrules.go` | 平台 AV 规则 CRUD、校验、审计 |
| `server/internal/intel/store.go` | `fuzzy` IOC 匹配、阈值、哈希/模糊白名单、`ParseAllow`、`NormalizeTLSH` |
| `server/internal/intel/confirm.go` | `ConfirmIncident` / `RevokeIncident` / `ApplyStatus`、事件 IOC 收集（`incidentIOCValues` / `confirmableFile` / `systemOwnedPath`）、幂等审计、AI 开关与 TTL |
| `server/internal/api/api.go`、`incidentbatch.go`、`server/internal/integration/tickets.go`、`closurereview`、`suppressclose`、`assetretire`、`attemptoutcome` | 各状态写入方同事务调用 `intel.ApplyStatus` 并在提交后重载 |
| `server/internal/vtlookup/client.go`、`service.go` | VT 文件查询客户端（`EngineHit.verdict`）、缓存与跨节点额度、按哈希与额度 advisory lock |
| `server/internal/api/vtlookup.go` | `POST /api/intel/vt/lookup` handler 与审计 |
| `server/internal/containment/signals.go` | `signalAlerts`（排除 AV 与模糊命中）、`avProposalAlerts`、`planAV` 提出隔离、`planIntel`（`proposeOnly` 判断是否只提出）、`fileInfo.has` |
| `server/internal/containment/containment.go`、`verdict.go` | `react` 的 AV 告警另查并 `propose`（`:611-633`）、`plan.propose`、`evidenceActions` 的 AV 文件隔离 |
| `server/internal/response/hub.go`、`target.go`、`api/commands.go` | `scan_file` 指令映射、目标校验、回执 stdout 保存 |
| `agent/src/respond/scan.rs` | agent `scan_file`：路径校验、哈希、本机 clamdscan / yara、判定与 JSON 回执 |
| `agent/src/collector/hash.rs`、`fswatch.rs`、`fswatch_win.rs` | 文件活动 SHA-256 / TLSH 补字段与缓存、进程 exe SHA-256 |
| `server/cmd/avscanner/` | 集中扫描节点：配置、HTTP、平台规则同步、上游 YARA、扫描与上报 |
| `deploy/av/` | 扫描节点镜像、入口脚本、clamd / freshclam 配置、编排与说明 |
| `server/ent/schema/avrule.go`、`intelconfirmation.go`、`intel.go`、`intelallow.go` | `av_rules`、`intel_confirmations`、`intels.kind` / `intel_allows.kind` 新增 `fuzzy` |
| `server/internal/runparam/registry.go` | `INTEL_CONFIRM_TTL_DAYS`（90）/ `INTEL_CONFIRM_AI_ENABLED`（false）/ `FUZZY_MATCH_THRESHOLD`（30） |
| `server/main.go` | 情报确认钩子、VT 与 AV 规则路由、AV 集成发布、containment 阈值注入 |
| `web/src/pages/AVRulesPage.tsx`、`web/src/components/VTFileLookup.tsx`、`web/src/components/ResponsePanel.tsx` | AV 规则页、VT 文件查询卡片、`scan_file` 下发入口 |
