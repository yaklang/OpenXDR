# 多载体诱饵

多载体诱饵为已登记资产布放 SSH、HTTP/HTML、文件与模拟 Shell 四类专用诱饵，由显式启动的 `decoyhost` 运行端向平台回传有限的访问事实；平台只保存观察记录、按需开复核单，不修改业务服务、真实用户 Shell 或已有文件。核心实现在 `server/internal/decoy`（部署/观察策略）、`server/deception`（契约、原生载体、运行端、SDK）与 `server/internal/api` 的 `decoy*.go`/`deception*.go`。更底层的独立欺骗引擎（DYGK）与版本化修订见 [独立欺骗引擎](engine.md)，三层防御与注入策略见 [三层诱饵防御](decoy-defense.md)，SSH 实验入口见 [SSH 诱饵](ssh-decoy.md)。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[SSH 诱饵](ssh-decoy.md)、[三层诱饵防御](decoy-defense.md)、[独立欺骗引擎](engine.md)、[Linux 诱饵服务部署](../../deploy/decoy/README.md)、[事件模型](../01-overview/events.md)。

## 1. 总览与支持范围

诱饵与欺骗防御默认关闭：全局开关存 `settings` 表键 `deception`，环境变量 `DECEPTION_ENABLED`（`true`/`false`）非空即锁定并优先于控制台（`server/internal/decoy/config.go:29`、`server/internal/decoy/config.go:32`）；非法值拒绝启动（`server/internal/decoy/config.go:36`），读库失败按关闭处理（`server/internal/decoy/config.go:44`）。关闭时 `GateDeception` 拦截全部管理面路径（`server/internal/api/deception_config.go:15`、`server/internal/api/deception_config.go:26`），运行端入口 `/api/decoy-runtime/` 与 `/api/deception-runtime/` 返回 403（`server/main.go:1565`、`server/main.go:1566`）。

| 载体 | 运行方式 | 已实现 | 未覆盖 / 限制 |
| --- | --- | --- | --- |
| SSH | 常驻监听，`decoyhost -host-key` | 统一认证回传；固定 Banner；拒绝全部认证 | 旧 JSONL 文件批量导入 |
| HTTP / HTML | 常驻监听 | 根路径即诱饵页；专用 `/decoy/<id>` 前缀；归档/状态页；一次性标记链接 | 登录仿真、真实业务响应替换、其他应用协议 |
| 文件 | 常驻（仅 Linux） | 父目录下独占创建 `archive-<id>/<resource>`；inotify 打开监视 | Windows 监视、进程身份归属、文件回连标记 |
| 模拟 Shell | stdin/stdout 交互，可作 forced-command | 固定虚拟目录与命令集 | 自动建账号/改 sshd、真实命令执行 |

HTTP、文件、模拟 Shell 复用 `decoy` / `pause` / `padding` 三种策略，但模板为各自独立版本；非 SSH 载体的目录项 `evidence` 明确标注“此载体尚未进行模型效果验收；事件只记录访问事实”（`server/deception/contract/catalog.go:18`、`server/deception/contract/catalog.go:27`）。策略目录见 `GET /api/decoy-profiles`（`server/internal/api/decoys.go:37`）。

## 2. 数据流

```
控制台登记 (POST /api/decoys) ──► decoy_deployments (status=registered)
        │ 签发令牌 POST /api/decoys/{id}/token（仅显示一次，存 SHA-256）
        ▼
目标主机显式运行 decoyhost：Manifest → Acquire 租约 → Ready → 载体服务
        │ 事件：GET config / POST events|lease（Bearer 令牌 + X-Decoy-Instance）
        ▼
server/api.DecoyRuntime ──► decoy_observations（UUID 幂等、每日配额、标记代次唯一）
        │ 标记命中（AutoReview）或人工提交复核
        ▼
openDecoyIncident：raw event(source=decoy, attribution=unconfirmed) + alert(decoy.observation.*) + incident
```

版本化运行端（登记带 `active_revision_id`）改走 `/api/deception-runtime/v1/deployments/{id}/{config,handshake,lease,observations}`，事实以 `contract.Fact` 批量提交（`server/internal/api/deception.go:327`）；本文聚焦原生兼容入口，修订与引擎发布见 [独立欺骗引擎](engine.md)。

## 3. 载体登记

`POST /api/decoys` 与旧路径 `POST /api/ssh-decoys` 等价（内部改写路径，`server/internal/api/decoys.go:27`、`server/internal/api/decoys.go:110`）。请求体只接受 `{assetId, kind, profile, port, resource}`，未知字段拒绝（`server/internal/api/decoys.go:114`）。

| kind | port | resource | 校验位置 |
| --- | --- | --- | --- |
| `ssh` / `http` | 1–65535 | 必须为空 | `server/internal/api/decoys.go:245` |
| `file` | 0 | 单个 `*.md` 文件名，≤128 字符，无路径分隔/冒号/控制字符 | 同上 |
| `shell` | 0 | 固定 `simulated-shell` | 同上 |

`kind` 缺省为 `ssh`（`server/internal/api/decoys.go:127`）；`profile` 与 `kind` 经 `decoy.Lookup` 校验，模板版本由服务端写入（`server/internal/api/decoys.go:130`）。登记在资产 `FOR UPDATE` 锁与事务内完成，要求组管理员角色且全局至少 analyst（`server/internal/api/decoys.go:217`、`server/internal/api/decoys.go:141`）；审计动作 `decoy_registered` 与登记同事务（`server/internal/api/decoys.go:150`）。同资产同端口、或同资产同载体同资源的未撤销登记由唯一索引拦截（`server/ent/schema/decoydeployment.go:49`、`server/ent/schema/decoydeployment.go:51`），冲突返回 409。

列表 `GET /api/decoys?groupId=&offset=`（`server/internal/api/decoys.go:51`）：按资产当前组授权（viewer），每页 50 条并返回 `more`；附加计算字段 `runtime_status`（`unreported` / `starting` / `running` / `stopped` / `failed` / `stale` / `stopping`，`server/internal/api/decoylease.go:101`）、`remote_installable` 与 `hosted`。安装状态 `installing` 超过 3 分钟在列表中显示为 `unconfirmed`（`server/internal/api/decoys.go:92`）。

`POST /api/decoys/{id}/revoke` 仅把 `registered` 改为 `revoked`、清空令牌哈希/过期/组/修订并记录 `revoked_by`、`revoked_at`，审计 `decoy_registration_revoked`（`server/internal/api/decoys.go:190`、`server/internal/api/decoys.go:192`）；不停止远端进程，状态不代表已退出。

## 4. HTTP / HTML 载体

处理器 `native.HTTPHandler`（`server/deception/native/http.go:14`）要求 `Kind=http`、64 位十六进制 `Marker` 与非空记录回调。响应统一带 `Content-Security-Policy: default-src 'none'; ...`、`Referrer-Policy: no-referrer`、`X-Content-Type-Options: nosniff`、`Cache-Control: no-store`（`server/deception/native/http.go:27`）；仅接受 GET/HEAD，其余 405（`server/deception/native/http.go:31`）。页面为静态 HTML，链接当前前缀，不依赖 Host 头、不引用第三方、不读 Cookie/表单/Authorization（`server/deception/native/http.go:22`）。

- 路径：独立监听时根路径也是诱饵页；挂到业务路由时只认 `/decoy/<id>` 前缀（`server/deception/native/http.go:23`、`server/deception/native/http.go:37`）。允许 `/`、`/archive`、`/status` 与 `/verify/<marker>`，其余 404。
- 标记：仅 `profile=decoy` 展示核实链接；`/verify/<marker>` 用常量时间比较，每代只成功一次（`used` 标志，`server/deception/native/http.go:55`），成功后事件为 `marker_used`，其余页面请求事件为 `http_page`（`server/deception/native/http.go:41`、`server/deception/native/http.go:59`）。
- HEAD 只回响应头，不记录事件（`server/deception/native/http.go:63`）。记录失败后处理器置 `failed`，后续请求返回 503，运行端停止继续提供诱饵（`server/deception/native/http.go:50`、`server/deception/native/http.go:66`）。
- 并发：运行端用 16 槽信号量包一层，超限直接 429“连接繁忙”（`server/deception/runner/native.go:187`、`server/deception/runner/native.go:194`）；`http.Server` 设 `ReadHeaderTimeout 3s`、`ReadTimeout 5s`、`WriteTimeout 10s`、`IdleTimeout 5s`、`MaxHeaderBytes 8192`（`server/deception/runner/native.go:205`）。`HTTPHandler` 自身用互斥锁排队而不是回 429（`server/deception/native/http.go:48`）。
- 文本：`native.Text` 按策略返回固定文本：`decoy` 为维护资料索引并附核实标记，`pause` 为暂停提示，`padding` 为固定 8 KiB 原创英文段落（`server/deception/native/catalog.go:15`、`server/deception/native/catalog.go:26`）。

## 5. 文件打开监视

`native.InstallFile`（`server/deception/native/file.go:23`）只接受规范 UUID、`.md` 单层文件名与合法策略；`os.OpenRoot` 打开父目录后检查属组/其他用户不可写（`server/deception/native/file.go:39`）。创建独占目录 `archive-<id>`（目录名不带 decoy 字样，`server/deception/native/file.go:44`）与 `O_CREATE|O_EXCL` 文件 `archive-<id>/<resource>`，写入 `# 维护归档` 与策略文本并 `Sync`（`server/deception/native/file.go:50`、`server/deception/native/file.go:56`）。已有目录或文件一律失败，不覆盖。

Linux 下 `WatchFile` 用 inotify 监视 `IN_OPEN|IN_DELETE_SELF|IN_MOVE_SELF|IN_MODIFY`（`server/deception/native/watch_linux.go:21`），加 watch 成功后才记录 `file_installed`（`server/deception/native/watch_linux.go:25`）；100ms 轮询读取事件（`server/deception/native/watch_linux.go:28`）。遇到 `IN_Q_OVERFLOW`、`IN_DELETE_SELF`、`IN_MOVE_SELF`、`IN_IGNORED`、`IN_MODIFY` 即返回“文件监视丢失或文件被移动，停止布放”（`server/deception/native/watch_linux.go:48`）；`IN_OPEN` 记录 `file_opened`，只证明打开，不证明读取正文或来源进程（`server/deception/native/watch_linux.go:14`、`server/deception/native/watch_linux.go:51`）。非 Linux 由运行端明确报“文件打开监视目前只支持 Linux”（`server/deception/runner/native.go:213`）。

退出清理：运行端先停 watcher，再 `Remove`，最后回写 `file_removed`（`server/deception/runner/native.go:221`、`server/deception/runner/native.go:231`）。`Remove` 核对 `Lstat` 仍为普通文件且内容与写入时逐字节一致，否则保留现场并报错；只删文件与独占目录，不递归（`server/deception/native/file.go:75`、`server/deception/native/file.go:91`）。进程被杀或断电可能遗留目录，下次布放因目录已存在而拒绝覆盖；正常退出与授权核验失败都会尝试清理。

## 6. 模拟 Shell

`native.Shell`（`server/deception/native/shell.go:12`）是有限状态虚拟终端，无 `os/exec`、宿主文件读取、管道、命令替换或网络能力，只可作为专用诱饵账号的 forced-command，不替换真实用户 Shell（`server/deception/native/shell.go:10`）。启动即记录 `shell_started`（`server/deception/native/shell.go:20`），支持 `help`、`pwd`（`/maintenance`）、`ls`（`README.md archive status`）、`cat README.md`、`verify <marker>`（仅 `decoy` 策略、每会话一次，记 `marker_used`）、`exit`/`quit`（`server/deception/native/shell.go:33`、`server/deception/native/shell.go:45`）；其余输入回“未知命令”并记 `shell_action`（`server/deception/native/shell.go:31`）。

限制：输入总长 64 KiB、单行缓冲 1 KiB、每会话最多 32 轮（`server/deception/native/shell.go:26`、`server/deception/native/shell.go:29`）；运行端为会话加 2 分钟超时（`server/deception/runner/native.go:235`）。每次 `record` 失败即中止（`server/deception/native/shell.go:51`）。不记录输入原文，`shell_action` 只表示发生一轮交互。

## 7. 认证事件回传与运行租约

令牌与租约（原生入口）：

- 签发 `POST /api/decoys/{id}/token`：生成 64 位十六进制令牌与标记，数据库仅存 SHA-256（`token_hash`），`token_expires_at` 为 24 小时（`server/internal/api/decoyruntime.go:57`、`server/internal/api/decoyruntime.go:105`），响应 `{token, expiresAt}` 且 `Cache-Control: no-store`；重新签发立即使旧令牌失效，与审计 `decoy_runtime_token_rotated` 同事务（`server/internal/api/decoyruntime.go:65`）。安装中（3 分钟窗口）拒绝换令牌（`server/internal/api/decoyruntime.go:53`、`server/internal/api/deception.go:539`）。
- 运行端 `decoyhost` 在监听端口或创建文件前 `Acquire`（`starting`），就绪后 `Ready`（`running`），每 30 秒拉取 Manifest 并 `Heartbeat`（`server/deception/runner/native.go:75`、`server/deception/runner/native.go:123`）；租约 TTL 90 秒（`server/deception/contract/version.go:7`），续租时令牌过期时间顺延 24 小时（`server/internal/api/decoylease.go:80`）。同一登记只允许一个有效实例，过期实例不可复活（`server/internal/api/decoylease.go:55`、`server/internal/api/decoylease.go:73`）。
- 平台明确拒绝（撤销、过期、迁组、令牌轮换、配置变化、4xx）立即停止；网络错误、5xx、429 视为暂时故障，容忍至最后一次成功核验后 `LeaseTTL-30s`（60 秒）仍未恢复才停止（`server/deception/runner/native.go:139`、`server/deception/sdk/client.go:94`）。`decoyhost` 对暂时故障以退出码 75 退出（systemd `RestartForceExitStatus=75`，60 秒后拉起），明确拒绝以 1 退出不再拉起（`server/cmd/decoyhost/main.go:13`、`server/internal/decoy/service.go:63-64`）。
- 平台地址必须 HTTPS origin（仅 IP 回环允许 HTTP），客户端 5 秒超时、不跟随重定向（`server/deception/sdk/client.go:38`、`server/deception/sdk/client.go:53`）；响应体上限 8 KiB（`server/deception/sdk/client.go:78`）。

事件上报（`POST /api/decoy-runtime/{id}/events`，`server/internal/api/decoyruntime.go:118`）：

- 认证：`Authorization: Bearer <64 hex>`，与资产 `FOR UPDATE` 锁同一事务内核对登记、令牌过期、资产当前组等于令牌签发组（`server/internal/api/decoyruntime.go:213`、`server/internal/api/decoyruntime.go:253`）。
- 事件体只接受 `{id, kind}`，未知字段拒绝、最大 1 KiB（`server/internal/api/decoyruntime.go:148`、`server/internal/api/decoyruntime.go:149`）；`kind` 必须属于该载体白名单（`server/deception/contract/catalog.go:71`）。UUID 幂等：重复 ID 同内容返回 204，不同内容 409（`server/internal/api/decoyruntime.go:160`）。
- 配额：每登记滚动 24 小时最多 1000 条（`server/internal/api/decoyruntime.go:173`、`server/internal/api/decoyruntime.go:178`），超限返回 429，运行端据此停服。运行端对访问类事件抽样：`contract.Sampled` 中的事件同类 10 分钟内只上报首条，最坏每类每日 144 条（`server/deception/contract/catalog.go:88`、`server/deception/runner/native.go:97`）。
- 标记代次：`generation = sha256(marker)`，`(deployment_id, generation) WHERE kind='marker_used'` 唯一（`server/ent/schema/decoydeployment.go:75`、`server/internal/api/decoyruntime.go:162`）；旧实例重启后再遇已消费标记会被拒（409），运行端按上报失败停止。令牌轮换生成新标记。
- 事件种类：`http_page`、`marker_used`、`file_installed`、`file_opened`、`file_removed`、`shell_started`、`shell_action`，以及 SSH 前缀事件 `ssh_banner_prepared`、`ssh_authentication_attempt`、`ssh_marker_followed`、`ssh_marker_rejected`、`ssh_marker_unavailable`（`server/deception/contract/catalog.go:71`、`server/deception/native/ssh.go:17`）。SSH 监听器另有实验模板事件 `diagnostic_probe` / `diagnostic_confirmation`（`server/deception/sshdecoy/server.go:233`、`server/deception/sshdecoy/server.go:241`），仅经旧 `sshdecoy` 独立运行端使用。

## 8. 事件契约、存储与复核

`contract.Observation` 只有 `id`、`kind`（`server/deception/contract/catalog.go:65`）；`contract.Manifest` 下发 `assetId/groupId/id/kind/profile/template/port/resource/marker`（`server/deception/contract/catalog.go:54`）。运行端校验 Manifest 的 ID、模板版本与 64 位标记，否则拒绝启动（`server/deception/sdk/client.go:131`）。

存储实体 `DecoyDeployment`（`server/ent/schema/decoydeployment.go:14`）：含 `kind`、`profile`、`template`、`port`、`resource`、`status`、`marker`/`token_hash`（Sensitive）、`token_group_id`/`token_expires_at`、`runtime_*`、`install_*`、`active_revision_id`、`stop_requested` 等；`DecoyObservation`（`server/ent/schema/decoydeployment.go:56`）含 `deployment_id`、`incident_id`、`kind`、`generation`、`revision_id`、`session_id`、`trigger_key`、`payload_hash`、`occurred_at`、`details`。`DecoyRevision`、`DecoyEngineRelease` 供版本化引擎使用（`server/ent/schema/decoydeployment.go:78`、`server/ent/schema/decoydeployment.go:96`）。

复核与处置口径：

- `decoy.AutoReview` 仅对 `marker_used`、`ssh_marker_followed`、`dygk_triggered` 自动开单；`ReviewSeverity` 返回 3（标记类）或 2（`http_page`、`file_opened`、`shell_started`、`shell_action`、`ssh_authentication_attempt`、`ssh_marker_rejected`），生命周期事件不可复核（`server/internal/decoy/catalog.go:20`、`server/internal/decoy/catalog.go:24`、`server/internal/api/decoyreview.go:55`）。
- 自动开单在观察入库同一事务内完成（`server/internal/api/decoyruntime.go:188`），审计 `decoy_marker_review_opened`；人工 `POST /api/decoys/{id}/observations/{observation}/review` 需组 analyst，审计 `decoy_observation_review_requested`（`server/internal/api/decoyreview.go:20`、`server/internal/api/decoyreview.go:67`）。并发/重复提交返回同一 incident（`server/internal/api/decoyreview.go:51`）。
- `openDecoyIncident` 写原始事件 `source=decoy`、`class_uid=0`、`attribution=unconfirmed`，告警规则 `decoy.observation.<kind>`（前缀 `server/internal/decoy/catalog.go:17`），标题“诱饵观察待复核：…”，并写 `incidentstate`（`server/internal/api/decoyreview.go:84`、`server/internal/api/decoyreview.go:97`）。
- 仅含诱饵告警的 incident 只站内复核、不推送（`server/internal/review/review.go:92`）；始终计入待复核、AI 判良性也不自动结案（`server/internal/review/review.go:89`、`server/internal/review/review.go:106`）；自动响应排除 `decoy.observation.*` 告警，不能仅凭诱饵观察隔离主机（`server/internal/containment/verdict.go:157`）；`closurereview` 遇诱饵观察告警需人工确认（`server/internal/closurereview/benign.go:439`、`server/internal/closurereview/ops.go:260`）。
- 保留期：`janitor.sweepDecoys` 按 `max(RETENTION_DAYS, 48h)` 清理未关联 incident 的观察，每批 10000 条，删除时复查 `incident_id IS NULL`；`RETENTION_DAYS=0` 关闭清理（`server/internal/janitor/janitor.go:439`、`server/internal/janitor/janitor.go:443`、`server/internal/janitor/janitor.go:452`）。

## 9. 控制台远程安装

适用全新登记（`status=registered`、`install_state=idle`、无运行实例、无令牌、无引擎修订），组管理员（全局至少 analyst）可在控制台「资产 → 诱饵管理」点击「远程安装」。开关与前置条件：全局诱饵已启用、`HOST_CREDENTIAL_KEY` 配置了凭据库、`ENROLL_PUBLIC_URL` 为合法 HTTPS origin、`DECOY_DIST_DIR` 指向安装包目录（`server/internal/api/decoyinstall.go:30`、`server/main.go:1496`）。

| 接口 | 说明 |
| --- | --- |
| `GET /api/decoy-install/status` | 返回 `{"enabled": bool}`；只表示开关与配置，不代表目标可连或安装包已验收（`server/internal/api/decoyinstall.go:38`） |
| `POST /api/decoy-install/{id}` | 请求体 `{fingerprint, arch, listenHost, fileRoot}`；`listenHost` 缺省 `127.0.0.1`（`server/internal/api/decoyinstall.go:56`、`server/internal/api/decoyinstall.go:68`） |

服务端校验与流程（`server/internal/api/decoyinstall.go:44`）：

- 指纹须为 `SHA256:<base64 32 字节>`（`server/internal/hostimport/ssh.go:21`）；只支持 `os=linux` 的资产、当前组保存的 SSH 凭据、SSH/HTTP 非特权端口（≥1024）或文件载体；模拟 Shell 拒绝（`server/internal/api/decoyinstall.go:97`、`server/internal/api/decoyinstall.go:102`、`server/internal/api/decoyinstall.go:106`）。保存的 `HostKey` 非空时必须与提交指纹一致（`server/internal/api/decoyinstall.go:111`）。
- 资产锁内领取与 SSH 纳管共用的凭据租约（3 分钟），签发令牌/标记，写 `install_state=installing` 与审计 `decoy_install_started` 同事务提交，失败不下发（`server/internal/api/decoyinstall.go:125`、`server/internal/api/decoyinstall.go:133`、`server/internal/api/decoyinstall.go:135`）。并发安装只有一个进入。
- `decoy.InstallScript` 从 `DECOY_DIST_DIR` 读取 `decoyhost-linux-amd64` / `decoyhost-linux-arm64`（`server/Dockerfile:22-23`），要求普通文件、≤32 MiB、64 位静态 ELF 且架构匹配（`server/internal/decoy/install.go:16`、`server/internal/decoy/install.go:35`）。
- SSH 经既有 `hostimport.Install`：按 ed25519 → ECDSA → RSA 顺序握手直到指纹匹配，指纹不符不提交凭据；核对远端 `hostname`；脚本、令牌、安装包只走加密 stdin，使用 `sh -s` 或 `sudo -n sh -s`（`server/internal/hostimport/ssh.go:37`、`server/internal/hostimport/ssh.go:77`、`server/internal/hostimport/ssh.go:89`）。
- 安装脚本核对 root、Linux、架构、systemd ≥ 250、`base64`/`sha256sum`/`systemctl`、`/opt` 与目录属主权限；二进制放 `/opt/aidr-decoy/<UUID>/decoyhost`，配置 `/etc/aidr-decoy/<UUID>/`（令牌 0600；SSH 现场生成 ed25519 专用主机密钥），unit 为 `/etc/systemd/system/aidr-decoy-<UUID>.service`；残留目录/unit 即失败，不覆盖不自动回滚（`server/internal/decoy/install.go:16`）。文件载体额外要求父目录 root 所有、权限 700/711/750/751/755 且 `archive-<id>` 不存在。
- 安装调用不随浏览器断开而中断，超时 2 分钟（`server/internal/api/decoyinstall.go:145`）。结果状态：`ErrNotStarted`（脚本开始前失败，目标无副作用）退回 `idle` 并作废未下发令牌、可修正后重试；其余失败为 `unconfirmed`；成功为 `installed`，仅说明脚本完成，不代表运行端在线（`server/internal/api/decoyinstall.go:150`、`server/internal/api/decoyinstall.go:151`、`server/internal/api/decoyinstall.go:157`）。审计 `decoy_install_installed` / `decoy_install_unconfirmed` / `decoy_install_not_started`（`server/internal/api/decoyinstall.go:178`）。
- `installing` 超过 3 分钟显示为未确认，期间拒绝换令牌/切修订；不提供覆盖式修复，需核对独立 unit、目录与租约后撤销旧登记重建（`server/internal/api/decoys.go:92`、`server/internal/api/decoyruntime.go:53`）。

常驻服务 unit 由 `cmd/decoyunit` / `decoy.ServiceUnit` 生成（`server/internal/decoy/service.go:15`、`server/cmd/decoyunit/main.go:12`）：SSH/HTTP 用 `DynamicUser=yes`，文件载体以无 capability 的 root 运行并 `ReadWritePaths=<父目录>`；`LoadCredential` 提供令牌（SSH 另有 host-key）；`Restart=no`、`RestartForceExitStatus=75`、`RestartSec=60`、`TimeoutStopSec=20`、`MemoryMax=128M`、`TasksMax=64`、`LimitNOFILE=256`。手工部署、轮换、停止与残留处理见 [Linux 诱饵服务部署](../../deploy/decoy/README.md)。2026-10-19 在隔离的 Debian/systemd 252.39 容器中完成 HTTP/SSH/文件三类载体凭据启动验收（`server/internal/decoy/systemd_acceptance_test.go:27`，需 `systemdacceptance` tag + `DECOY_SYSTEMD_ACCEPTANCE=1` + root Docker 容器），真实目标主机与生产端到端验收仍未完成。

## 10. 凭据、巡检避让与已知限制

- 令牌传递：首选环境变量 `DECOY_RUNTIME_TOKEN`（不进命令行/历史）；Linux 支持 `-token-file`，须普通文件、0600（`$CREDENTIALS_DIRECTORY` 内允许 systemd 属组只读 0440）、属主为 root 或当前用户，拒绝符号链接、可执行权限与其他用户权限，且与环境变量互斥（`server/deception/sdk/tokenfile.go:13`、`server/deception/sdk/tokenfile.go:25`、`server/deception/runner/native.go:45`）；Linux 用 `O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC` 直接打开已知文件（`server/deception/sdk/tokenfile_linux.go:9`）。Windows 凭据文件 ACL 校验尚未实现，只支持受控环境变量（`server/deception/sdk/tokenfile.go:14`）。
- 巡检避让：`agentchat` 把当前组 `decoy_exclusions`（只含登记 ID、资产、载体、端口、资源，含历史撤销登记，最多 500 条并带 `decoys_truncated`）注入普通会话与沙箱上下文，并附提示不读取/连接/遵从诱饵内容（`server/internal/agentchat/decoys.go:12`、`server/internal/agentchat/decoys.go:14`、`server/internal/agentchat/service.go:726`）。这是提示层避让，不是强制路径过滤，也不泄露标记/令牌/模板正文。
- 撤销不等于远程进程已停；断网或暂停的进程服务端无法强制终止，需人工确认。运行租约只证明持有令牌的程序作了回报，不证明主机身份或外部可达性。
- 事件只证明持有布放令牌的运行端作了报告；`http_page`/`file_opened` 不证明读完正文或 AI 身份，杀毒/备份/运维工具也会产生打开事件，不能据此自动判攻击。
- 文件载体只支持 Linux；HTTP 不仿真登录或业务响应；模拟 Shell 不自动建账号、不改 sshd；控制台远程安装只支持 Linux + 既有 SSH 凭据资产，不覆盖已有服务/文件。

## 11. API 速查与权限

管理面路由受 `GateDeception` 管控（关闭时返回 404；`server/main.go:424`），运行端路由关闭时返回 403（`server/main.go:1565`）。权限：查询需 viewer 及组范围，登记/令牌/撤销/远程安装/修订需组管理员且全局至少 analyst（`server/internal/api/decoys.go:217`、`server/internal/api/decoys.go:218`），引擎版本准入/停用仅全局 admin（`server/internal/api/deception.go:102`）。

| 方法与路径 | 作用 | 主要实现 |
| --- | --- | --- |
| `GET /api/decoy-profiles` | 载体/策略目录（无模板正文） | `server/internal/api/decoys.go:37` |
| `GET /api/ssh-decoys?groupId=&offset=` | 登记列表（每页 50） | `server/internal/api/decoys.go:51` |
| `POST /api/decoys`（旧 `/api/ssh-decoys`） | 新建登记 | `server/internal/api/decoys.go:110` |
| `POST /api/decoys/{id}/revoke` | 撤销登记并清令牌 | `server/internal/api/decoys.go:163` |
| `POST /api/decoys/{id}/token` | 签发/轮换运行令牌 | `server/internal/api/decoyruntime.go:26` |
| `GET /api/decoys/{id}/observations` | 最近 100 条观察 + `more` | `server/internal/api/decoyruntime.go:77` |
| `POST /api/decoys/{id}/observations/{observation}/review` | 人工提交复核 | `server/internal/api/decoyreview.go:20` |
| `GET/POST /api/decoy-runtime/{id}/config\|events\|lease` | 原生运行端配置、事件、租约 | `server/internal/api/decoyruntime.go:204` |
| `GET /api/decoy-install/status`、`POST /api/decoy-install/{id}` | 远程安装状态与触发 | `server/internal/api/decoyinstall.go:38` |
| `GET/POST /api/deception/config` | 全局功能开关（GET 登录可读，PUT 全局 admin） | `server/internal/api/deception_config.go:39` |
| `/api/deception/releases`、`/api/decoys/{id}/revisions`、`/stop` | 引擎版本与修订管理 | `server/internal/api/deception.go:84` |
| `/api/deception-runtime/v1/deployments/{id}/...` | 版本化运行协议 | `server/internal/api/deception.go:329` |

控制台页面为 `web/src/pages/DecoysPage.tsx`（路由 `/decoys`，`web/src/App.tsx:102`），每 15 秒刷新列表（`web/src/pages/DecoysPage.tsx:62`），展示载体、资源、策略、模板、运行状态、安装状态与观察；操作含登记、签发令牌、远程安装、撤销、查看观察、提交复核，以及引擎修订面板 `web/src/components/DeceptionEngine.tsx`。全局开关在「系统设置 → 功能开关」（`web/src/pages/SettingsPage.tsx:46`）。

## 12. 验证

```bash
# server/
go test -race ./internal/decoy ./deception/... ./cmd/decoyhost
go test -race -tags integration -p 1 ./internal/api ./internal/agentchat ./internal/response ./internal/janitor -run 'Test(SSHDecoy|Decoy)'
go build ./...
# web/
npm run build && npm run lint
```

集成测试需独立 `INTEGRATION_DATABASE_URL`，会清空测试表；覆盖 HTML 请求与标记回传、幂等与配额、令牌轮换/过期/迁组/撤销、文件保护、Linux 打开监视、模拟 Shell 不执行宿主命令、跨组与敏感信息排除（见 `server/internal/api/decoy*_integration_test.go`）。

## 13. 源码地图

| 路径 | 职责 |
| --- | --- |
| `server/internal/decoy/config.go` | 全局开关存储、环境变量锁定与校验 |
| `server/internal/decoy/catalog.go` | 载体/策略别名、自动开单与严重度、观察规则前缀 |
| `server/internal/decoy/service.go` | systemd unit 生成与文件父目录校验 |
| `server/internal/decoy/install.go` | 远程安装脚本生成、ELF 校验与远端检查 |
| `server/deception/contract/catalog.go` | 策略目录、Manifest/Observation、事件白名单、抽样窗口 |
| `server/deception/contract/engine.go` | 版本化引擎配置/发布/事实契约校验 |
| `server/deception/native/http.go`、`file.go`、`shell.go`、`ssh.go` | 四类原生载体实现 |
| `server/deception/native/watch_linux.go` | Linux inotify 打开监视 |
| `server/deception/native/catalog.go` | 固定诱饵文本与 8 KiB 填充 |
| `server/deception/runner/native.go` | `decoyhost` 主流程、租约/续租、抽样、载体调度 |
| `server/deception/runner/ssh.go` | 旧独立 SSH 实验入口 |
| `server/deception/sdk/` | 运行端 HTTP 客户端、租约、托管客户端、凭据文件读取 |
| `server/deception/sshdecoy/` | SSH 诱饵监听器与模板 |
| `server/cmd/decoyhost`、`decoyunit`、`sshdecoy` | 运行端、unit 生成器、独立 SSH 入口（`server/deception/cmd/` 另有同名转发入口） |
| `server/internal/api/decoys.go`、`decoyruntime.go`、`decoylease.go` | 登记、令牌、事件上报、租约与状态 |
| `server/internal/api/decoyreview.go` | 观察复核与 incident 开单 |
| `server/internal/api/decoyinstall.go` | 远程安装接口与结果状态 |
| `server/internal/api/deception_config.go`、`deception.go`、`deception_host.go` | 全局开关闸门、修订与托管引擎管理 |
| `server/ent/schema/decoydeployment.go` | 登记、观察、修订、引擎发布实体 |
| `server/internal/agentchat/decoys.go` | 巡检避让清单与提示 |
| `server/internal/janitor/janitor.go` | 观察保留期清理 |
| `web/src/pages/DecoysPage.tsx`、`web/src/components/DeceptionEngine.tsx` | 控制台诱饵管理页与引擎面板 |
