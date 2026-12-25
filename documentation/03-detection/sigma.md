# Sigma 规则引擎与规则体系

OpenXDR 的告警规则层：`server/internal/sigma` 是单事件 Sigma 兼容规则引擎，启动时编译规则目录（`RULES_PATH`，默认 `../rules`），运行期对每条入库事件同步匹配；`server/internal/customrule` 在此之上维护控制台自定义规则（`custom_rules` 表）与内置规则启停（`settings.disabled_rules`），通过 `sigma.Overlay` 叠加。规则目录按来源分为自研规则、SigmaHQ 社区规则、Falco 移植规则、时序信号规则与内置良性链，ATT&CK 标签驱动覆盖矩阵。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[检测与降噪主链路](pipeline.md)、[时序检测](temporal.md)、[误报抑制与良性链](suppress.md)、[检测证据与验证边界](evidence.md)、[规则、验证、工具与发版](../07-platform/tooling.md)。

## 1. 总览与设计原则

| 原则 | 实现 | 源码 |
|---|---|---|
| 拿不准就拒绝加载，不降级匹配 | 未实现的修饰符、未覆盖的 logsource、统计型条件、既无 category 又无 product、未解析的 selection 引用、零匹配的聚合，全部编译期报错或跳过，不会静默按字符串处理 | `server/internal/sigma/engine.go:6-10`、`server/internal/sigma/engine.go:832`、`server/internal/sigma/condition.go:171` |
| 能加载 ≠ 能命中 | `IngestedClass` 标明当前有采集来源的 OCSF class；规则页与 ATT&CK 矩阵显式区分"纸面覆盖"与"真实覆盖" | `server/internal/sigma/engine.go:121-138`、`server/internal/api/rules.go:89`、`server/internal/api/attack.go:45` |
| 单事件同步匹配 | 按 OCSF class 分桶、共享字段缓存、selection 惰性求值；不做跨事件统计 | `server/internal/sigma/engine.go:404-413`、`server/internal/sigma/condition.go:9-12` |
| 热重载原子切换、坏规则隔离 | 目录指纹（路径 + 内容 + `titles.zh.json`）变化才重载；编译失败的规则跳过，旧快照不失效；自定义层与禁用集合独立原子替换 | `server/internal/sigma/engine.go:555-616`、`server/internal/sigma/overlay.go:13-19` |
| 社区规则保留作者与许可 | SigmaHQ 规则原样保留文件与 `author`；命中告警、通知、统计携带作者；中文译名单独放 `titles.zh.json` | `server/internal/sigma/engine.go:188-191`、`server/internal/sigma/engine.go:527-550`、`rules/sigmahq/README.md:6-7` |
| 单事件引擎与跨事件规则共存 | 时序规则独立目录（`TEMPORAL_RULES_PATH`），以 `LoadDirStrict` 严格加载基础规则快照 | `server/internal/sigma/snapshot.go:10-34`、`server/detection_rules.go:11-27` |

## 2. 能力边界

### 2.1 修饰符

`knownModifiers`（`server/internal/sigma/engine.go:1061-1066`）是引擎实现的全部修饰符：

| 修饰符 | 语义 | 说明 |
|---|---|---|
| `contains` / `startswith` / `endswith` | 子串 / 前缀 / 后缀，不区分大小写 | 无通配符走 `strings.Contains/HasPrefix/HasSuffix`；有通配符转正则并加锚点 |
| `re` | 原样正则，默认 `(?i)`；`m`、`s` 标志生效 | `i` 恒为开启，`re|m`、`re|s` 分别按行/跨行 |
| `all` | 多值之间为 AND（默认 OR） | 每个原始值命中任一 windash 变体即可，见 2.8 |
| `cidr` | IP / 网段匹配，`netip.ParsePrefix`，地址 `Unmap()` 后比较 | 非法网段编译失败；IPv4 映射的 IPv6 地址可命中 |
| `windash` | 把参数前缀 `-` / `/` 展开为 `-`、`/`、`–`、`—`、`―` 五种写法 | `windashChars`，`server/internal/sigma/engine.go:1079-1094` |

未列出的修饰符全部拒绝加载，区分两类（`server/internal/sigma/engine.go:1068-1074`）：

- `specModifiers`（Sigma 规范有、引擎未实现）：`base64`、`base64offset`、`utf16`、`utf16le`、`utf16be`、`wide`、`exists`、`expand`、`fieldref`、`cased`、`neq`、`lt`、`lte`、`gt`、`gte`、`minute`、`hour`、`day`、`week`、`month`、`year` → 包装为 `unsupportedError`，`UnsupportedReason` 返回稳定原因（批量导入据此区分"不兼容跳过"与"语法错误"）。
- 规范外修饰符（多半拼错，如 `contians`）→ 普通错误"未知修饰符"。

通配符 `*` / `?` 转为正则：字段值里 `*` 能跨换行（`(?is)`）；关键字 selection 在平铺串上搜，用 `(?i)` 不跨字段（平铺串以换行分隔字段，`server/internal/sigma/engine.go:1139-1145`）。

### 2.2 条件语法

`condition` 由 `parseCondition`（`server/internal/sigma/condition.go:99-111`）解析，优先级 `not` > `and` > `or`，支持括号：

| 语法 | 支持 | 说明 |
|---|---|---|
| `selection`、`and`、`or`、`not`、`( )` | 是 | selection 名在编译期解析为下标，运行期不做字符串查找 |
| `1 of them`、`all of them`、`any of them`、`N of pattern*` | 是 | 通配符在编译期展开为下标集合；`them` 指全部 selection |
| `count() by ... > n`、`near` 等统计型条件 | 否 | `aggregateCond` 正则识别 `count|min|max|avg|sum|near`，整条规则按"暂不支持统计型条件"拒绝（`server/internal/sigma/engine.go:168-169`、`server/internal/sigma/engine.go:846-852`） |

编译期错误（均计入 `Report.Skipped` 的聚合类别，`server/internal/sigma/engine.go:619-639`）：引用不存在的 selection、聚合模式零匹配、多余 token、缺少右括号、意外结束。聚合条件用 `expand` 把 `them` 或 `prefix*` 映射到按名字排序的 selection 下标（`server/internal/sigma/condition.go:210-226`）。

### 2.3 selection 形态

`compileSelection`（`server/internal/sigma/engine.go:937-976`）支持：

| 形态 | 语义 |
|---|---|
| map | 字段匹配；map 内字段 AND；列表型 selection（`- { ... }`）各分支之间 OR |
| 标量列表 / 单个字符串 | 关键字列表：不限字段，在整条事件所有标量拼成的平铺串（`flatten`，小写，换行分隔）里搜，任一命中即可；关键字隐含 `contains` |
| 其它类型（如嵌套列表） | 拒绝加载："暂不支持的 selection 类型" |

`null` 值：`field: null` 编译为 `expectNull`，字段**缺失**（或值为 `nil`）才算命中，存在则失败（`server/internal/sigma/engine.go:328-345`、`server/internal/sigma/engine.go:1012-1015`）。

字段取值规则：

- 未映射字段名按 dot path 直接在事件体里取（`resolve`，`server/internal/sigma/engine.go:372-391`）；`nil` 视为缺失。
- 非字符串标量转文本：JSON 数字解为 `float64`，按 `strconv.FormatFloat(f,'f',-1,64)` 格式化，避免 `1234567` 变成 `1.234567e+06`；规则里写整数 `1234567` 与事件里 `float64(1234567)` 等值命中（`scalar`，`server/internal/sigma/engine.go:395-400`）。
- 无通配符的字面量匹配走小写精确比较；有 `*`/`?` 才编译正则。
- 进程退出事件（`class_uid=1007` 且 `activity_id=2`）在 `Evaluate` / `Matches` 入口直接返回空：退出事件不带命令行与父进程，不能匹配 `process_creation` 规则（`isProcessExit`，`server/internal/sigma/engine.go:653-667`）。

### 2.4 logsource：product 与 category

- `product` 只认 `windows` / `linux` / `macos`（`knownProducts`，`server/internal/sigma/engine.go:210-212`）；其它（`zeek`、`aws`、`m365` 等）按"数据源未覆盖"跳过。
- 求值时 `r.Product` 非空且资产 OS 已知时必须相等；资产 OS 为空不做限制（宁可多看一眼）。OS 在接入侧统一转小写（`server/internal/grpcsvc/agent.go:295`、`server/internal/grpcsvc/sensor.go:191`）。
- `category` 映射到 OCSF `class_uid`（`categoryMap`，`server/internal/sigma/engine.go:86-119`），未知 category 拒绝加载。既无 `category` 又无 `product` 的规则拒绝加载（`server/internal/sigma/engine.go:929-933`）。
- `category` 未写、只写 `product` 的规则 `ClassUID=0`，对所有 class 求值（再按 OS 过滤）。

| category（小写） | class_uid | 当前有采集来源？ |
|---|---|---|
| `process_creation`、`process_access`、`process_tampering`、`create_remote_thread` | 1007 | 是（agent 进程活动；Windows `process_access`/`create_remote_thread` 依赖 Sysmon 事件字段） |
| `file_event`、`file_change`、`file_delete`、`file_access`、`file_rename`、`create_stream_hash` | 1001 | 是（agent 文件监控） |
| `image_load`、`driver_load` | 1005 | 是（agent 内核模块 / 映像加载） |
| `registry_set`、`registry_add`、`registry_event`、`registry_delete` | 201002 | 是（agent 注册表快照） |
| `network_connection` | 4001 | 是（sensor / agent） |
| `dns_query`、`dns` | 4003 | 是（sensor DNS） |
| `proxy`、`webserver` | 4002 | **否**：映射存在但 `ingestedClasses` 不含 4002，规则会加载、不命中 |
| `authentication` | 3002 | 是（agent 登录 / 安全日志） |
| `application`、`antivirus` | 100001 | 是（syslog 接入，私有段与 `internal/syslog.ClassApplicationActivity` 一致） |

`ingestedClasses` 权威清单（`server/internal/sigma/engine.go:121-132`）：1001、1005、1007、3002、201002、4001、4003、100001。`ClassUID=0` 的规则在规则页视为"全部类别"、在矩阵里 `ingested=true`。

### 2.5 字段映射（fieldMap）

`fieldMap`（`server/internal/sigma/engine.go:39-82`）把 Sigma 标准字段名转成 OCSF raw 内的 dot path；未映射字段名按原名作 dot path：

| Sigma 字段 | 事件 dot path | 备注 |
|---|---|---|
| `Image`、`OriginalFileName`、`CommandLine`、`CurrentDirectory`、`ProcessId`、`IntegrityLevel` | `process.file.path`、`process.file.name`、`process.cmd_line`、`process.working_directory`、`process.pid`、`process.integrity` | 进程 |
| `ParentImage`、`ParentCommandLine`、`ParentProcessId` | `process.parent_process.file.path`、`process.parent_process.cmd_line`、`process.parent_process.pid` | 父进程 |
| `User`、`UserName`、`TargetUserName`、`LogonId` | `actor.user.name`、`actor.user.name`、`user.name`、`actor.session.uid` | 用户名也可由事件信封补入，见下 |
| `TargetFileName`、`FileName`、`ImageLoaded`、`Hashes`、`MD5`、`SHA256` | `file.path`、`file.path`、`module.file.path`、`file.hashes`、`file.md5`、`file.sha256` | 文件 / 模块 |
| `DestinationIp`、`DestinationPort`、`DestinationHostname`、`SourceIp`、`SourcePort` | `dst_endpoint.ip`、`dst_endpoint.port`、`dst_endpoint.hostname`、`src_endpoint.ip`、`src_endpoint.port` | 网络 |
| `Initiated`、`Protocol` | `connection_info.direction`、`connection_info.protocol_name` | `Initiated: 'true'/'false'` 对齐为 `outbound`/`inbound`，见 `valueMap` |
| `Query`、`QueryName`、`c-uri`、`cs-uri-stem`、`c-useragent`、`UserAgent`、`c-host`、`Ja3` | `query.hostname`、`query.hostname`、`http_request.url.path`、`http_request.url.path`、`http_request.user_agent`、`http_request.user_agent`、`http_request.hostname`、`tls.ja3_hash` | DNS / HTTP / TLS |
| `TargetObject`、`Details` | `reg_key.path`、`reg_value.data` | 注册表 |

取值对齐（`server/internal/sigma/engine.go:1042-1045`）：

- `Initiated`：Sigma 写 `true`（本机发起）/ `false`，事件里是 `outbound` / `inbound`；`valueMap` 在编译期把规则值换成事件值，字段名仍按 `fieldMap` 映射到 `connection_info.direction`。
- `User`：事件信封上的用户名（`events.username` 列）在求值前由 `sigma.WithActor(raw, e.Username)` 补到 `actor.user.name`；事件体已有 `actor` 不覆盖，入库原始事件不改（`server/internal/sigma/engine.go:1047-1056`，调用点 `server/internal/ingest/processor.go:301`、`server/internal/ingest/temporal_alert.go:58`、`server/internal/ingest/auth_sequence.go:68`）。
- `ParentImage` / `ParentCommandLine`：取 `process.parent_process.*`；进程退出事件 `activity_id=2` 不匹配规则（见 2.3）。

### 2.6 windash 语义

`windash` 在编译期为每个原始取值生成最多 5 个变体（`-`、`/`、`–`、`—`、`―`，只替换开头或空白后的 `-` 或 `/`，正则 `(^|\s)[-/]`）。变体之间恒为 OR；多个原始取值之间默认 OR、带 `|all` 时 AND（每个原始值命中任一写法即可）。示例：`commandline|windash|contains: ' -enc '` 命中 `powershell -enc AAA`、`powershell /enc AAA`、`powershell –enc AAA`（`server/internal/sigma/engine_test.go:639-660`、`server/internal/sigma/engine_test.go:717-731`）。

### 2.7 元数据与 openxdr_signal

- `level` 映射 `severity`（`levelMap`，`server/internal/sigma/engine.go:140-142`）：`informational`=1、`low`=2、`medium`=3、`high`=4、`critical`=5；未写或未知级别默认 3（medium）（`server/internal/sigma/engine.go:878`、`server/internal/sigma/engine.go:894-898`）。
- `id` 为空时用 `title` 作 ID；两者都空则拒绝加载（`server/internal/sigma/engine.go:888-893`）。
- `author` 原样裁剪保存，社区规则（DRL 1.1）命中时告警、通知、规则页携带作者（`server/internal/sigma/engine.go:885-887`、`server/internal/notify/notify.go:528-532`）。
- `openxdr_signal: true` 是 OpenXDR 自有扩展：只接受布尔 `true`，且 `level` 必须为 `informational`，否则拒绝加载；信号规则由 `EvaluateSignals` 返回，命中不单独产生告警，只供时序规则关联（`server/internal/sigma/engine.go:195-197`、`server/internal/sigma/engine.go:899-909`、`server/internal/sigma/engine.go:648-651`）。目录现有 7 条信号规则（`rules/signals/`）。

## 3. 求值

### 3.1 流程

```
事件 (class_uid, asset_os, raw)
  ├─ isProcessExit(1007, activity_id=2) → 直接返回空
  ├─ 取当前 engineState 快照（atomic.Pointer，无锁）
  ├─ 从 sync.Pool 取 evalCtx（memo[maxSels] + fields[fieldCount]）
  ├─ match(byClass[class_uid])：遍历该 class 的规则
  │     ├─ r.Signal != 目标（Evaluate 只取告警规则；EvaluateSignals 只取信号规则）→ 跳过
  │     ├─ r.Product != "" && os != "" && r.Product != os → 跳过
  │     ├─ cond.eval：selection 惰性计算（memo 0/1/2），字段值按 cacheIndex 缓存
  │     └─ 命中 → hits
  ├─ match(anyClass)：ClassUID=0 的规则同样过一遍
  └─ 清空 ctx.raw / fields / flat 后归还 sync.Pool
```

源码：`server/internal/sigma/engine.go:644-718`、`server/internal/sigma/condition.go:18-52`。

### 3.2 索引、缓存与并发

- `engineState`（`server/internal/sigma/engine.go:404-413`）包含 `rules`、`byID`、`byClass`、`anyClass`、`maxSels`、`fieldCount`、`contexts sync.Pool`；`index()`（`server/internal/sigma/engine.go:430-458`）按 class 分桶、为每个字段测试分配共享 `cacheIndex`，同一字段路径在所有规则间只解析一次。
- `Engine` 只有 `state` 与 `fingerprint` 两个 `atomic.Pointer`（`server/internal/sigma/engine.go:415-418`）；热重载整体 `Store` 新 state，`Evaluate` 读到的永远是完整一致的版本；零值 `Engine` 用 `emptyState` 安全求值（`server/internal/sigma/engine.go:421-428`）。
- 每次 `Evaluate` 独占一个 `evalCtx`，结束清空事件引用再归还池；缓存与 memo 不跨事件复用（并发切换测试 `server/internal/sigma/reload_test.go:145-199`）。
- 单事件成本：只遍历本 class 规则 + `anyClass` 规则，且 selection 按需惰性求值（主 selection 不中时 filter 不计算）；`sigmacheck` 对样本事件跑 2000 轮测吞吐（`server/cmd/sigmacheck/main.go:30-47`），`BenchmarkEvaluateRepoRules` 覆盖全小写/混合大小写 Linux 与 Windows 事件（`server/internal/sigma/benchmark_test.go:5-29`）。

### 3.3 热重载

| 项 | 行为 | 源码 |
|---|---|---|
| 默认目录 / 周期 | `RULES_PATH` 默认 `../rules`；`RULES_RELOAD_SECONDS` 默认 30 秒，0 关闭 | `server/main.go:184-185` |
| 指纹 | 所有 `.yml`/`.yaml` 的路径 + 内容 + `titles.zh.json` 内容做 SHA-256；只看 mtime/大小会漏掉等长同时间覆盖写 | `server/internal/sigma/engine.go:584-616` |
| 触发 | `Watch` 周期算指纹，不同则 `loadState` 重建并原子替换；日志"Sigma 规则已热重载" + 跳过规则汇总 | `server/internal/sigma/engine.go:552-582` |
| 失败隔离 | 编译失败的规则跳过并记日志，旧规则集不被破坏；改坏一条只损失那一条 | `server/internal/sigma/engine.go:553-554` |
| 目录不可读 | 记"规则目录读取失败"到 `Report.Skipped`，不 panic | `server/internal/sigma/engine.go:518-521` |
| 严格快照 | 配置 `TEMPORAL_RULES_PATH` 时改用 `temporal.Store.Reload` / `LoadDirStrict`：任一规则失败或重复 ID 整批拒绝；基础规则与时序规则成套热重载 | `server/internal/sigma/snapshot.go:10-34`、`server/detection_rules.go:11-27` |

### 3.4 快照、版本与归档

`LoadDirStrict`（`server/internal/sigma/snapshot.go:12-34`）给时序检测构造完整基础快照：任何加载失败或重复 ID 都拒绝整批。`Revision()`（`server/internal/sigma/snapshot.go:37-48`）只按实际编译的 `ID + 原文哈希` 排序计算，与目录位置、枚举顺序无关；`Sources()` 返回原文副本、`CompileSources` 从归档恢复（`server/internal/sigma/snapshot.go:51-82`）。`LoadDir`（非严格）供单事件模式使用，重复 ID 时 `byID` 保留先到者但 `rules` 仍含全部（`server/internal/sigma/engine.go:513-515`）。

## 4. 规则装载与目录

### 4.1 加载顺序与范围

`loadState`（`server/internal/sigma/engine.go:486-525`）递归遍历规则目录（`filepath.WalkDir`），只认 `.yml`/`.yaml`；**跳过任何名为 `benign-chains` 的目录**（由 `suppress` 单独加载）；非规则文件（README、LICENSE 等）忽略。加载后按 ID 查 `titles.zh.json` 翻译标题（`translate`，`server/internal/sigma/engine.go:544-550`），再 `index()`。`Report`（`server/internal/sigma/engine.go:460-466`）给出 `Total`、`Loaded`、`ByClass`、`Skipped`（原因 → 文件名）。

### 4.2 仓库规则目录

| 目录 | 条数（`.yml`） | 来源与约定 | 关键文件 |
|---|---:|---|---|
| `rules/*.yml` | 87 | 自研规则（`author: OpenXDR`），必须打 ATT&CK 战术与技术标签 | `server/internal/sigma/rulesdir_test.go:63-89` |
| `rules/sigmahq/` | 128 | SigmaHQ 社区规则（`b7920ed`，2026-10-18），DRL 1.1，原样保留作者；只取 `linux/{process_creation,file_event,network_connection}` 与 `network/dns`；`excluded.txt` 记录生产回测剔除项 | `rules/sigmahq/README.md:1-27`、`rules/sigmahq/sync.sh:1-11` |
| `rules/falco/` | 13 | Falco `maturity_stable` 规则逐条改写为 Sigma 格式，Apache 2.0；每条 `description` 写明原规则与差异 | `rules/falco/README.md:1-37` |
| `rules/signals/` | 7 | 时序信号规则（`openxdr_signal: true`、`level: informational`），不单独告警 | `rules/signals/lnx_signal_download_tool.yml:1-16` |
| `rules/benign-chains/` | 11 | 内置已知良性进程链，由 `suppress.LoadBuiltinDir` 加载（`sigma` 遍历时跳过） | `rules/benign-chains/README.md:1-28` |
| `rules/titles.zh.json` | — | 228 条规则 ID → 中文标题译名 | `server/internal/sigma/reload_test.go:230-245` |

`titles.zh.json`：有译名时 `Title` 换成中文、原文标题留在 `TitleEn` 给英文界面；文件缺失或格式错只记日志、规则照常加载原文标题；`go test ./internal/sigma` 校验译名表每个 ID 都对应真实规则（`server/internal/sigma/reload_test.go:230-245`）。

规则目录没有单独的 `local/` 目录约定；部署本地规则放在 `rules/` 下的任意子目录（`sigma` 递归读取），只有 `benign-chains/local/` 有明确的部署约定（`rules/benign-chains/README.md:28`、`deploy/ha/release.sh:88-89`）。

### 4.3 内置良性链同步（SyncBuiltins）

`server/main.go:193-201` 在 `cluster.WithLock("builtin-suppressions")` 单活锁下调用 `suppress.SyncBuiltins(ctx, client, rules, filepath.Join(rulesPath, "benign-chains"))`；失败直接 `os.Exit(1)`：

- `LoadBuiltinDir` 递归读 `.yml`/`.yaml`，`KnownFields(true)` 严格解码，校验 `id`（`^[a-z0-9][a-z0-9-]{2,63}$`）、`title`、`description`、`sample`、`rules`（`*` 或显式 ID 列表，不能混写）、`conditions`（2–12 条，须含可执行路径与血缘条件，同组 `group` 祖先匹配）；按 ID 排序，重复 ID 拒绝（`server/internal/suppress/builtin.go:156-256`、`server/internal/suppress/conditions.go:212-240`）。
- 硬性闸门（`BuiltinAllowedRule`，`server/internal/suppress/builtin.go:101-154`）：只放行 `severity <= 3`；`intel:*` / `decoy:*` 不放行；`xdr:*` 中只放行 `RuleNewProcess`；禁止战术 `credential-access`、`persistence`（通配还禁 `defense-impairment`、`impact`）；禁止技术前缀（凭据窃取、清痕、削弱防御、破坏、容器逃逸、持久化等）。
- 同步语义：新链 `status=active`、`created_by="builtin"`、`builtin_key` 唯一；已存在链更新标题/规则/依据/条件，保留管理员停用状态与累计 `matched_count`；仓库里已移除的链自动 `disabled` 并清 `reviewed_by`（回到仓库可自动恢复）；目录不存在返回 0 不报错（`server/internal/suppress/builtin.go:258-328`）。
- 部署本地链放 `rules/benign-chains/local/`（加载时递归读取，`deploy/ha/release.sh` 同步规则时不删 `local/` 下文件），`id` 不能与仓库链重复。

### 4.4 规则中文译名与平台标签

- 平台标签即 `logsource.product`（`windows` / `linux` / `macos`）与 `category`；规则页显示 `product` 与 `classUid`，`ingested` 表示该 class 当前有采集来源。
- `tags` 解析为 ATT&CK 战术/技术（见第 6 节）；自研规则（排除 `sigmahq/` 与 `benign-chains/`）必须同时有战术与技术标签，由 `TestRepoRulesAllTagged` 守护（`server/internal/sigma/rulesdir_test.go:63-89`）。
- `TestRepoRulesAllLoad` 要求仓库规则全部可加载并抽查关键规则能命中；`TestGapFillingRulesMatch` 校验删卷影、横向远程执行、数据打包规则（`server/internal/sigma/rulesdir_test.go:10-60`、`server/internal/sigma/rulesdir_test.go:91-111`）。

## 5. 自定义规则（customrule / Overlay）

### 5.1 数据模型

| 存储 | 结构 | 说明 | 源码 |
|---|---|---|---|
| `custom_rules` 表 | `id`（主键，规则原文 ID，不可变）、`content`（Sigma YAML 原文）、`enabled`（默认 true）、`created_by`、`updated_by`、`created_at`、`updated_at` | 控制台自定义规则；主键就是原文 `id`，不能与规则目录重复 | `server/ent/schema/customrule.go:10-27`、`server/ent/customrule/customrule.go:29` |
| `settings` 表 `disabled_rules` 键 | JSON 字符串数组（去重排序） | 被禁用的内置规则 ID 列表 | `server/internal/customrule/customrule.go:24-63` |

### 5.2 Overlay 两层模型

`Overlay`（`server/internal/sigma/overlay.go:13-19`）在基础 `Catalog` 之上叠加自定义规则层与禁用集合，三者各自 `atomic.Pointer` 原子替换：

- `Evaluate` = `Base.Evaluate` 去掉禁用 ID + 自定义层 `Evaluate`（`server/internal/sigma/overlay.go:65-67`）。
- `DropDisabled` 从命中里去掉被禁用的内置规则；启用时序快照时，`ingest` 先拿 `EvaluateBase` + `EvaluateCustom` 喂时序候选，再 `DropDisabled`，保证禁用只影响单独告警、不影响给时序规则当输入（`server/internal/sigma/overlay.go:69-83`、`server/internal/ingest/processor.go:306-337`）。
- `CheckCustom` 准入（`server/internal/sigma/overlay.go:109-145`）：能编译、显式写 `id`（建议 UUID）、不是信号规则、不与规则目录重名、新写入 ID 格式校验（非 `.`/`..`、无路径分隔符、无控制字符、无首尾空白）；库里已有的老规则加载时不卡 ID 格式（`SetCustom`）。
- `SetCustom`（`server/internal/sigma/overlay.go:147-168`）：整批原文 `id → YAML` 整体替换自定义层；单条失败记入 `failed` 不影响其他条；原文 `id` 与记录键不符判失败。

### 5.3 各节点热加载

`customrule.Loader`（`server/internal/customrule/customrule.go:93-176`）：

- `Reload` 读 `custom_rules`（`enabled=true`）与 `disabled_rules`，按 ID 排序 + 原文 + 禁用列表算 SHA-256 指纹；指纹不变直接返回；变化时 `SetDisabled` + `SetCustom`，失败条目记入 `failed` 并日志，`Failed()` 供 API 展示本节点加载失败原因；读库失败保留当前已加载状态（`server/main.go:1004-1012` 启动时先 `Reload`，失败只记"先只用规则目录"）。
- `Run` 每 `RULES_RELOAD_SECONDS`（与规则目录共用周期）重读，各节点都跑（`server/internal/customrule/customrule.go:152-165`、`server/main.go:191`）。
- 控制台写操作后本节点立即 `loader.Reload`，其他节点在下一个周期生效（`server/internal/api/customrules.go:150-154`）。

### 5.4 API 与控制台

| 方法 | 路径 | 权限 | 行为 | 源码 |
|---|---|---|---|---|
| GET | `/api/rules` | viewer | 全部规则（基础 + 自定义 + 已禁用自定义）行：`id`、`title`、`titleEn`、`author`、`severity`、`classUid`、`product`、`signal`、`custom`、`enabled`、`locked`、`ingested`、`source`、`tactics`、`techniques`；按严重度降序、标题升序 | `server/internal/api/rules.go:75-135` |
| POST | `/api/rules/{id}/backtest` | viewer（按组资产范围） | 单条基础规则在近 `hours`（1–168，默认 24）热表事件上回测；最多扫 5000 条，返回命中数、主机分布、最多 8 个样本；跨事件时序规则 400；平台指令拉起事件不计 | `server/internal/api/rules.go:137-249` |
| PUT | `/api/rules/{id}/enabled` | admin | 统一开关：自定义规则改 `custom_rules.enabled`；内置规则改 `disabled_rules`；`ruleLocked` 的规则不可单独开关 | `server/internal/api/customrules_import.go:401-460` |
| GET | `/api/attack` | viewer | ATT&CK 覆盖矩阵 | `server/internal/api/attack.go:33-96` |
| GET | `/api/custom-rules` | viewer | 自定义规则列表（含本节点 `error`） | `server/internal/api/customrules.go:63-84` |
| POST | `/api/custom-rules/check` | admin | 草稿检查：能否加载 + 在组可见近期事件上回测 | `server/internal/api/customrules.go:101-114` |
| POST / PUT / DELETE | `/api/custom-rules`、`/api/custom-rules/{id}` | admin | 新建 / 修改（ID 不可改）/ 删除；请求体 `content`、`enabled`，上限 64 KiB；写库后本节点重载并记审计 `custom_rule_created` / `custom_rule_updated` / `custom_rule_deleted` | `server/internal/api/customrules.go:40-61`、`server/internal/api/customrules.go:116-148` |
| POST | `/api/custom-rules/import` | admin | 批量导入 `.zip` / `.yml` / `.yaml`（multipart `file` 或 `files`，`enabled` 表单值）；支持多文档 `---` 拆分；整批一个事务；返回 `imported`、`skipped`、`unsupported`、`failed`、`unsupportedReasons`、`errors`；审计 `custom_rule_imported` | `server/internal/api/customrules_import.go:67-255` |
| POST | `/api/custom-rules/batch` | admin | `action` = `enable` / `disable` / `delete`，`ids` 1–2000；一次写库一次重载；审计 `custom_rule_batch` | `server/internal/api/customrules_import.go:334-377` |

权限来源：`auth.minRole` 对 `/api/custom-rules` 非 GET 与 `/api/rules/` PUT 要求 `admin`，GET 默认 `viewer`（`server/internal/auth/auth.go:47-119`）。导入上限（`server/internal/api/customrules_import.go:26-34`）：上传 32 MiB、解压总计 64 MiB、单文件 64 KiB、单次 5000 条、zip 条目 20000、失败明细 200 条、原因组示例 20 个、批量插入每批 200。

锁定规则（`ruleLocked`，`server/internal/api/customrules_import.go:388-399`）：信号规则 / 跨事件时序规则、自主响应快路径依赖的 4 条 Sigma 规则（`containment.SignalRules()`：`lnx_database_spawns_shell`、`lnx_container_namespace_escape`、`falco/release_agent_container_escape`、`lnx_shell_stdio_to_network`，`server/internal/containment/signals.go:48-50`）、agent 防篡改规则（`agentTamperRules`，`server/internal/api/customrules_import.go:379-386`）不能禁用。

控制台：`/rules` 页三个标签 `list`（规则列表）、`custom`（自定义规则）、`attack`（ATT&CK 矩阵）；老路径 `/attack` 跳转到 `/rules?tab=attack`（`web/src/App.tsx:115-118`、`web/src/pages/RulesPage.tsx:171-181`）。自定义规则页支持筛选（关键字、严重度、分类、平台含「未标平台」、启停/加载失败状态）、筛选后全选、批量启停/删除与导入结果按不支持原因分组展示；导入含任意 `.zip` 时「导入后启用」默认关闭、仅 YAML 时默认开启（`web/src/components/CustomRules.tsx:160-167`、`web/src/components/CustomRules.tsx:230-248`、`web/src/components/CustomRules.tsx:337-396`；详见 [管理控制台](../07-platform/console.md) §8.2）。

## 6. ATT&CK 映射

- `parseAttackTags`（`server/internal/sigma/attack.go:45-82`）：只认 `attack.` / `attack:` 前缀标签；`t\d{4}` 或 `t\d{4}.\d{3}` 解析为技术（统一大写、去重、排序）；其余按战术名处理（下划线转连字符），只接受 `attackTactics` 集合内的 16 个战术（含 ATT&CK v18 新增 `stealth`、`defense-impairment`），按杀伤链顺序排列；`attack.g0016`、`cve.*` 等丢弃（`server/internal/sigma/attack.go:11-43`）。
- `Rule.Tactics` / `Techniques` 不影响匹配，只用于覆盖矩阵（`server/internal/sigma/engine.go:200-202`）。
- `GET /api/attack`（`server/internal/api/attack.go:33-96`）：排除信号规则与被禁用的内置规则；按战术/技术聚合规则数；`untagged` 为无 ATT&CK 标签规则数；`noDataSource` 为有规则但 class 无采集来源的规则数；`hasData` 表示该格至少有一条规则有采集源；全部 16 个战术都出现（含零覆盖空列）。
- `rules/sigmahq/README.md:4` 说明社区规则原样保留、不强制补齐标签；自研规则由 `TestRepoRulesAllTagged` 强制打标（`server/internal/sigma/rulesdir_test.go:63-89`）。

## 7. 工具与验证

| 工具 | 用法 | 行为 | 源码 |
|---|---|---|---|
| `sigmacheck` | `go run ./cmd/sigmacheck [--strict] <规则目录> [样例条数]` | 统计 `Total/Loaded` 兼容率；对样本事件跑 2000 轮吞吐；按 OCSF class 列出已加载规则与"待接入该类遥测"；列出失败原因分布与样例；校验 `benign-chains`；`--strict` 任一规则未加载（或良性链失败）即非零退出 | `server/cmd/sigmacheck/main.go:51-137` |
| `detectcheck` | `go run ./cmd/detectcheck [--strict] [规则目录] [语料目录]` | 回放 `validation/*.yml` 语料到规则引擎 + 内置良性链闸门；命中规则必须标了目标技术（父/子技术互认）；支持 `expect: detected / undetected / signal` 与可选 `level`；输出按技术分组的命中、缺口、不符预期数与覆盖技术数；`--strict` 不符预期即非零退出 | `server/cmd/detectcheck/main.go:69-153`、`server/cmd/detectcheck/main.go:223-299` |
| `backtest` | `DATABASE_URL=... go run ./cmd/backtest [-days 3] [-samples 3] <规则目录>`；`-candidates <ndjson>` 离线读预筛候选；`TEMPORAL_RULES_PATH=...` 时回放时序规则 | 与线上同口径（`WithActor`、平台指令计数、内置良性链吸收）；按小时分段只读扫描、遇 40001 重试；输出每条内置链吸收统计与剩余规则每天命中/主机/级别/样本；`-days` 默认 3 | `server/cmd/backtest/main.go:1-26`、`server/cmd/backtest/main.go:60-101`、`server/cmd/backtest/main.go:386-438` |
| 控制台回测 | `POST /api/rules/{id}/backtest`、`POST /api/custom-rules/check` | 单条规则在组可见近期热表事件上快速回测，最多 5000 条 | `server/internal/api/rules.go:164-249` |
| 规则单测 | `go test ./internal/sigma` | 正反例按规则 ID 对拍 `validation/exact-rule-cases.json`（219 用例，其中 19 signal、66 hit）；仓库规则全部加载、全部打标、译名表一致、并发切换、热重载 | `server/internal/sigma/exact_rule_corpus_test.go:11-58`、`server/internal/sigma/reload_test.go:145-245` |

CI 关卡（`.github/workflows/ci.yml:143-149`）：`go run ./cmd/sigmacheck --strict ../rules` 与 `go run ./cmd/detectcheck --strict`，改动 `rules/**` 触发 server 任务。`validation/` 语料格式与验证边界（验证"规则能否匹配真实命令"，不验证采集端可见性）见 `validation/README.md:1-60` 与 [检测证据与验证边界](evidence.md)；`validation/benign_chains.yml` 覆盖良性链放行与仿冒血缘告警；`validation/exact-rule-cases.json` 按规则 ID 精确对拍。工具全景见 [规则、验证、工具与发版](../07-platform/tooling.md)。

## 8. 规则编写边界与已知缺口

| 限制 / 缺口 | 说明 | 依据 |
|---|---|---|
| 单事件、无跨事件统计 | `count` / `near` / `min` 等聚合条件直接拒绝加载；跨事件场景交给时序规则（`TEMPORAL_RULES_PATH`）或 `xdr:*` 合成检测 | `server/internal/sigma/engine.go:168-169`、`server/internal/sigma/engine.go:846-852` |
| 未实现修饰符 | `base64`、`utf16`、`exists`、`lt/gt` 系列、时间修饰符等拒绝加载；导入时计入 `unsupported` 并按原因分组 | `server/internal/sigma/engine.go:1068-1074`、`server/internal/api/customrules_import.go:160-180` |
| 只认 3 个 product | 规则 `product` 只能 `windows` / `linux` / `macos`；`zeek`、`aws` 等拒绝 | `server/internal/sigma/engine.go:210-212` |
| category 4002 无采集源 | `proxy` / `webserver` 映射到 4002，但当前 `ingestedClasses` 无 4002；规则加载后不会命中，规则页 `ingested=false` | `server/internal/sigma/engine.go:111-112`、`server/internal/sigma/engine.go:121-132` |
| 字段对不上即空转 | `fieldMap` 未覆盖的字段名按 dot path 直接取；Windows Sysmon 字段（`sysmon.provider`、`sysmon.event_id` 等）与 Falco 依赖的 `process.tty` 等需事件体确实带该字段 | `server/internal/sigma/engine.go:37-82`、`rules/win_sysmon_lsass_access.yml:17-19` |
| 进程退出事件不匹配 | `class_uid=1007`、`activity_id=2` 直接跳过所有规则 | `server/internal/sigma/engine.go:653-667` |
| `Product` 未知 OS 放行 | 资产 OS 为空时 product 规则不做限制（宁可多看一眼） | `server/internal/sigma/engine.go:704-706` |
| `not` 与缺失字段 | 字段缺失时 selection 为假，`not selection` 为真；需用 `field: null` 精确表达"字段必须缺失" | `server/internal/sigma/engine.go:328-345` |
| 关键字搜索是平铺串 | 关键字在整条事件所有标量拼成的字符串里搜，不区分字段；`*` 不跨字段（换行分隔） | `server/internal/sigma/engine.go:246-272`、`server/internal/sigma/engine.go:1139-1143` |
| 重复 ID | 非严格加载时 `byID` 保留先到者，但 `rules` 仍包含全部；时序严格快照会整批拒绝重复 ID | `server/internal/sigma/engine.go:513-515`、`server/internal/sigma/snapshot.go:24-30` |
| 社区规则兼容性 | SigmaHQ 仅同步有数据源的四类；不支持的写法由 `sigmacheck --strict` 报出；新增规则需生产回测后加入 `excluded.txt` | `rules/sigmahq/README.md:1-27` |
| 自定义规则 ID 格式 | 新写入要求非 `.`/`..`、无路径分隔符、无控制字符、无首尾空白；库里老 ID 加载时不卡 | `server/internal/sigma/overlay.go:112-122` |
| 禁用规则与信号 | 被禁用规则仍可能作为时序规则输入（`DropDisabled` 只去告警）；信号规则不单独告警 | `server/internal/sigma/overlay.go:69-83`、`server/internal/temporal/snapshot.go:205-215` |
| 规则页回测上限 | 最多扫 5000 条近期热表事件，`truncated` 标明截断；跨事件时序规则不支持单事件快速回测 | `server/internal/api/rules.go:137-163`、`server/internal/api/rules.go:164-190` |

## 9. 源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/sigma/engine.go` | 规则编译（`Compile`）、selection/修饰符/字段映射/category 映射、求值（`Evaluate`/`EvaluateSignals`）、加载与热重载（`LoadDir`/`LoadDirReport`/`Watch`）、`titles.zh.json` 翻译、`WithActor`、合成规则 ID 与标题 |
| `server/internal/sigma/condition.go` | 条件表达式解析与求值（`not`/`and`/`or`/括号/量词），`evalCtx` 与 memo |
| `server/internal/sigma/overlay.go` | 自定义规则层与禁用集合（`Overlay`、`CheckCustom`、`SetCustom`、`DropDisabled`） |
| `server/internal/sigma/snapshot.go` | 严格基础快照（`LoadDirStrict`）、`Revision`、`Sources`、`CompileSources` |
| `server/internal/sigma/attack.go` | ATT&CK 战术表（16 个，按杀伤链顺序）与 `tags` 解析 |
| `server/internal/customrule/customrule.go` | `custom_rules` / `disabled_rules` 读库、`Loader.Reload`/`Run`/`Failed`、单活行锁启停（`SetDisabled`） |
| `server/ent/schema/customrule.go` | `custom_rules` ent schema |
| `server/detection_rules.go` | 启动装配：`RULES_PATH` + 可选 `TEMPORAL_RULES_PATH`，选择 `sigma.LoadDir` 或 `temporal.Store` |
| `server/internal/api/rules.go` | `GET /api/rules`、`POST /api/rules/{id}/backtest` 与单规则回测实现 |
| `server/internal/api/attack.go` | `GET /api/attack` 覆盖矩阵 |
| `server/internal/api/customrules.go` | `/api/custom-rules` 增删改查、草稿检查、保存后重载 |
| `server/internal/api/customrules_import.go` | 批量导入、批量启停/删除、`PUT /api/rules/{id}/enabled`、`ruleLocked` |
| `server/internal/api/api.go:159-160` | `mapRules`、`mapAttack` 注册 |
| `server/internal/suppress/builtin.go` | 内置良性链加载校验（`LoadBuiltinDir`）、闸门（`BuiltinAllowedRule`）、启动同步（`SyncBuiltins`） |
| `server/internal/containment/signals.go:48-50` | 自主响应快路径依赖的 Sigma 规则清单（不可禁用） |
| `server/cmd/sigmacheck/main.go` | 规则兼容率、按 class 分布、失败原因、吞吐、良性链校验 |
| `server/cmd/detectcheck/main.go` | 检测验证对拍（ATT&CK 标注、`level`、`expect`、良性链） |
| `server/cmd/backtest/main.go`、`server/cmd/backtest/temporal.go` | 生产事件回测（规则 + 良性链 + 时序规则） |
| `rules/` | 自研规则、`sigmahq/`、`falco/`、`signals/`、`benign-chains/`、`titles.zh.json` |
| `validation/` | `*.yml` 攻击手法语料、`exact-rule-cases.json`、`benign_chains.yml` |
| `web/src/pages/RulesPage.tsx` | 控制台规则列表 / 自定义规则 / ATT&CK 矩阵三个标签 |
