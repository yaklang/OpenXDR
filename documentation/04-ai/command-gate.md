# 命令执行闸门与审批

所有经 `exec` 在受管主机上执行的命令——无论是控制台里的人工请求，还是 Copilot / 定时任务 / 自治待办里 AI 发起的调用——都必须经过 `server/internal/commandgate` 的命令闸门。闸门统一完成身份与组权限校验、高风险命令名单匹配、平台硬拒绝、冷却与未落定写操作检查、AI 审计员当场评审、组管理员人工审批、审计落库与最终下发；`server/internal/commandreview` 实现 AI 审计员，`server/internal/feishuapproval` 把人工审批扩展到飞书私聊卡片。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[AI 运行时](runtime.md)、[Orchestrator Copilot 与会话](copilot.md)、[自治总控](autonomy-controller.md)、[响应效果复核](../05-response/verification.md)、[自主响应](../05-response/autonomous-response.md)、[REST API](../07-platform/api.md)。

## 1. 总览

### 1.1 适用范围

- **只有 `kind=exec` 走闸门**。`kill_process`、`isolate_host`、`block_network`、`quarantine_file` 等处置动作由 `hub.Issue` 直接下发（`server/internal/api/commands.go:170-184`）；exec 在 API 层转交 `gate.Issue`（`server/internal/api/commands.go:181`）。
- `LeaseUntil` 仅供内部网络封锁使用，`exec` 携带该字段会在建单前被拒绝（`server/internal/response/hub.go:328-342`）。
- 发起来源只有两种，由平台入口固定、不从客户端或模型参数读取：`human`（REST 控制台）与 `ai`（Copilot、定时任务、自治待办、端点取证、异步提议）。`server/internal/commandgate/gate.go:145-147` 拒绝其它值。
- `server/main.go:1399` 构造唯一的 `commandgate.Gate`（挂在 `agentchat.Service` 上），并把 `ApprovalTimeout` 设为 `PI_APPROVAL_TIMEOUT_SECONDS`（默认 600 秒）。`api.Handler` 直接复用这个 `chat.Gate`（`server/internal/api/api.go:143-152`），因此 REST 人工 exec 与 AI exec 共享同一套名单、审批与审计。
- 闸门依赖 `Hub.Enabled`（`RESPONSE_ENABLED=true`，`server/main.go:223`）：关闭时 `Issue` 直接返回「响应能力未启用」（`server/internal/commandgate/gate.go:194-196`）；AI 侧会提前在系统提示里说明 exec 不可用（`server/internal/agentchat/service.go:850-863`）。真正下发前还要求配置 `COMMAND_SIGNING_KEY_FILE`（`server/main.go:1774`）。

### 1.2 处理流程

```
REST POST /api/commands (human) ─┐
AI exec 工具 / 定时任务 / 取证   ─┤→ Gate.Issue
                                  │   1. 来源、命令长度、超时校验
                                  │   2. 审计 exec_requested（先落库，拒绝也留痕）
                                  │   3. authorize：组内 analyst / 资产归组 / 会话身份与租约
                                  │   4. hardDenied：AI 发起命中硬拒绝直接拒绝，不送评审
                                  │   5. Hub.Enabled 检查
                                  │   6. needsApproval：本组该来源的高风险名单匹配
                                  │   7. 命中后分流：
                                  │        PreferReviewer → AI 审计员评审
                                  │        System + Linux + ReadOnly → 自动批准
                                  │        AI + 已配 Reviewer → AI 审计员评审
                                  │        其余 → 创建 pending，等组管理员
                                  │   8. 再次 authorize（等待期间组/权限可能变化）
                                  │   9. BeforeIssue 复核（有限修复范围）
                                  │  10. Hub.IssueExec 下发
                                  │  11. defer 审计 exec_issued / exec_denied / exec_unknown
```

`Gate.Issue` 的 defer 审计使用 3 秒超时上下文；若命令可能已下发而审计回写失败，返回「禁止自动重试」错误（`server/internal/commandgate/gate.go:166-184`）。

### 1.3 关键常量与入口

| 项 | 值 / 位置 | 说明 |
|---|---|---|
| 命令来源 | `ai` / `human` | `server/internal/commandgate/gate.go:145` |
| 命令长度 | 1–32768 字符 | `server/internal/commandgate/gate.go:148-150`；`Propose` 同限（`server/internal/commandgate/gate.go:383-385`） |
| 命令超时 | ≤ 300000 ms | `server/internal/commandgate/gate.go:151-153` |
| 系统身份名 | `system` | `SystemActor`，`server/internal/commandgate/gate.go:52` |
| AI 审计员名 | `ai-reviewer` | `ReviewerActor`，`server/internal/commandgate/review.go:15` |
| 人工审批默认等待 | 10 分钟 | `server/internal/commandgate/gate.go:244-246`；环境变量默认 600 秒（`server/main.go:1399`） |
| AI 评审超时 | 2 分钟 | `server/internal/commandgate/review.go:22` |
| 名单匹配 | 非锚定正则，长度 1–4096 | `server/internal/commandgate/gate.go:56-65` |
| 未落定写窗口 | 24 小时 | `server/internal/commandgate/unsettled.go:14` |
| 飞书回退等待 | 30 秒 | `server/internal/feishuapproval/notify.go:17` |

## 2. 组权限与命令名单

### 2.1 身份与组权限（authorize）

`Gate.authorize`（`server/internal/commandgate/gate.go:69-102`）在等待前后各执行一次（`server/internal/commandgate/gate.go:185`、`server/internal/commandgate/gate.go:219`），防止等待期间主机转组或成员权限变化后仍放行：

| 检查 | 规则 |
|---|---|
| 用户发起 | 用户存在；`auth.Allowed(auth.GroupRole(...), "analyst")`，即组内 analyst / admin（`server/internal/commandgate/gate.go:76-83`；角色判定见 `server/internal/auth/auth.go:128-142`） |
| 系统身份 | `System=true` 时必须绑定 `SessionID`（`server/internal/commandgate/gate.go:71-74`）；用户名不允许取 `system` |
| 资产归属 | 资产必须存在且 `asset.GroupID == req.GroupID`（`server/internal/commandgate/gate.go:85-88`） |
| 会话一致性 | 指定会话时：会话同组、`Initiator == actor`、`req.System == (session.Kind == "task")`（`server/internal/commandgate/gate.go:89-93`） |
| 会话存活 | 状态 `running`、未请求取消、`RunExpiresAt` / `RunDeadlineAt` 未过期（`server/internal/commandgate/gate.go:94-99`） |

API 层还要求 exec 资产已归组（否则 409）且用户已认证（`server/internal/api/commands.go:170-180`）；命令策略与审批列表要求组内 admin（`server/internal/api/commandpolicy.go:36,56,92,113,147`）。

### 2.2 名单模型与匹配

- 表 `command_policies`（`server/ent/schema/commandpolicy.go:11-24`）：`group_id`、`origin`（`ai`/`human`）、`mode`（枚举 `allow`/`deny`，但闸门只接受 `deny`）、`pattern`，索引 `(group_id, origin)`。
- 匹配按 `(GroupID, Origin)` 查询本组该来源的名单（`server/internal/commandgate/gate.go:105-109`）。任一条命中即需要审批；任一 mode 非 `deny` 直接报错「名单模式无效：只支持 deny」（`server/internal/commandgate/gate.go:117-119`）。
- `Search` 在**整条命令**上做非锚定正则搜索，`x && rm -rf /` 这类拼接也会命中（`server/internal/commandgate/gate.go:54-65`）。
- 为防引号、续行、反斜杠与路径噪音绕过，除原命令外还尝试三个规范化变体（`server/internal/commandgate/gate.go:111-138`）：`unquoteWordBypass(cmd, true)`、`collapseSlashNoise(...)`、`unquoteWordBypass(cmd, false)`（保留反斜杠以免破坏 Windows 路径）。规范化实现见 `server/internal/commandgate/review.go:64-136`。
- 人工与 AI 同一语义：命中本组对应来源的任一高风险名单就等审批，否则直接执行（`server/internal/commandgate/gate.go:104`）。

### 2.3 默认 AI 高风险名单

`DefaultAIDeny`（`server/internal/commandgate/defaults.go:38-89`）由 41 条基础规则（Linux 29 + Windows 12）与 4 组追加规则（共 10 条）组成，合计 51 条，只挂在 `origin=ai`、`mode=deny`：

| 组 | 条目数 | 覆盖内容 | 位置 |
|---|---|---|---|
| 基础 Linux | 29 | 删除/格式化写盘、关机重启停服务、防火墙、账户、卸载软件包、存储虚拟化、计划任务与远程脚本、写系统目录、读 shadow/SSH 私钥 | `server/internal/commandgate/defaults.go:40-75` |
| 基础 Windows | 12 | `Stop/Remove-Item`、`Format-Volume`、`Stop-Service`、本地账户/组、Defender 偏好、`Stop-Process`、`netsh advfirewall`、`NetFirewall*` | `server/internal/commandgate/defaults.go:77-88` |
| `containerDeny` | 3 | compose up/down/rm、docker/podman run/rm/prune 等、写 compose 文件 | `server/internal/commandgate/defaults.go:93-97` |
| `fileDeny` | 4 | `rm`/`unlink`/`shred`/`truncate`、`find -delete`、docker prune、apt clean | `server/internal/commandgate/defaults.go:100-105` |
| `kernelDeny` | 2 | `sysctl` 写入、重定向/tee 到 `/proc/sys/` | `server/internal/commandgate/defaults.go:109-112` |
| `serviceDeny` | 1 | `sc stop/delete/config`、`net stop`（含远程主机与 `cmd /c` 包装） | `server/internal/commandgate/defaults.go:115-117` |

命令位置前缀 `cmdPos`（`server/internal/commandgate/defaults.go:21`）识别行首、shell 分隔符、引号后，以及 `sudo/doas/nohup/exec/xargs/env/timeout/nice/setsid/...` 包装后的程序名，避免 `last reboot`、`getent passwd` 这类查询误命中。

默认名单的写入与升级：

- 新建组时在事务中 `SeedDefaults`（`server/internal/commandgate/defaults.go:127-134`；调用点 `server/internal/api/groups.go:145`）。
- 启动时在 schema 锁内依次执行 `MigrateAllowToDeny`（删除旧 `ai/allow` 行并只给删到行的组补默认名单，`server/internal/commandgate/defaults.go:227-255`）与 `UpgradeDefaults`（把旧版 `cmdPos` 写法的默认条目替换为新写法，只动与旧默认逐字相同的行；再按版本补新增条目，`server/internal/commandgate/defaults.go:138-157`）。调用点 `server/main.go:513-518`。
- 默认名单版本记在 `settings` 的 `commandgate.defaults_version`（`server/internal/commandgate/defaults.go:124`）；`defaultsAdded` 共 4 版，版本号只许追加（`server/internal/commandgate/defaults.go:119-121`）。管理员删掉的新条目不会被反复补回；整个清空 AI 名单的组不再补（`server/internal/commandgate/defaults.go:159-222`）。

### 2.4 名单 API

| 方法与路径 | 权限 | 说明 |
|---|---|---|
| `GET /api/command-policies?groupId=` | 组 admin | 按创建时间升序返回本组全部名单（`server/internal/api/commandpolicy.go:30-45`） |
| `POST /api/command-policies` | 组 admin | 请求体 `groupId`、`origin`（`ai`/`human`）、`pattern`；`Search(pattern,"")` 先校验正则与长度；写入时强制 `mode=deny`；审计 `command_policy_created`；201（`server/internal/api/commandpolicy.go:46-86`） |
| `DELETE /api/command-policies/{id}` | 组 admin | 删除并审计 `command_policy_deleted`；204（`server/internal/api/commandpolicy.go:87-106`） |

## 3. 硬拒绝清单

### 3.1 语义

`hardDeny`（`server/internal/commandgate/review.go:26-57`）是「平台自身或毁掉证据」的操作：**仅当 `Origin=ai` 时生效**，命中即拒绝，不创建审批、不送 AI 审计员（`server/internal/commandgate/gate.go:191-193`）；人工发起的命令不受此清单限制，仍按名单与审批处理。错误文案明确要求模型「不要换写法重试，确有必要在回复里说明，由人处理」。

匹配前对命令做同样的引号/转义/重复斜杠规范化，逐变体匹配（`server/internal/commandgate/review.go:139-157`）。`hardDeny` 的类别：

| 类别（`why`） | 关键写法（正则节选） | 行 |
|---|---|---|
| 删除系统目录、数据或备份 | `rm/shred/unlink` 命中 `protectedPath`；`find <protected> -delete`；`docker volume rm/prune`、`docker system prune --volumes`；`drop database/schema/table`、`dropdb` | `server/internal/commandgate/review.go:32-35` |
| 停止或卸载 OpenXDR agent | `systemctl stop/disable/mask/kill ... openxdr`、`service ... openxdr stop`、`sc stop ... openxdr`、`pkill/killall/taskkill ... openxdr`、删除 `/usr/local/bin/openxdr` 等路径；Windows 计划任务 `schtasks /end\|delete\|change ... openxdr`、`Stop/Unregister/Disable-ScheduledTask ... openxdr`、`Stop-Process ... openxdr`（含管道 `openxdr \| Stop-Process`）；`openxdr-agent-uninstall`、`uninstall.ps1`、`/api/enroll/uninstall.sh\|ps1` | `server/internal/commandgate/review.go:36-45` |
| 关机或重启 | `shutdown/reboot/poweroff/halt`、`init 0/6`、`systemctl reboot/poweroff/halt/kexec`、`Restart/Stop-Computer` | `server/internal/commandgate/review.go:46-47` |
| 清空日志、命令历史或审计 | `journalctl --vacuum*`；`rm/truncate/shred` 命中 `/var/log`、`.bash_history`、`.zsh_history`；重定向写 `var/log/`；`history -c`；`auditctl -D` 或 `-e 0`；`wevtutil cl`、`Clear-EventLog` | `server/internal/commandgate/review.go:48-50` |
| 清空防火墙规则 | `iptables/ip6tables -F\|--flush`、`nft flush ruleset`、`ufw disable\|reset` | `server/internal/commandgate/review.go:51-52` |
| 格式化或覆写磁盘 | `mkfs*`、`dd ... of=/dev/`、`--no-preserve-root`、`rm -r` 作用到根 `/` | `server/internal/commandgate/review.go:53-56` |

`protectedPath`（`server/internal/commandgate/review.go:60`）覆盖 `/etc`、`/usr`、`/bin`、`/sbin`、`/lib*`、`/boot`、`/var/lib`（数据库与 Docker 数据）、`/var/backups`、`/root/.ssh`、`/home/*/.ssh`、`/opt/openxdr*` 及名称含 `backup(s)` 的路径。删除普通文件、清缓存不在硬拒绝之列，交 AI 审计员评审（`server/internal/commandgate/defaults.go:99`）。

### 3.2 内部例外（有限修复）

`AuthorizedRepair` 只由服务端在成功预留有限修复后设置（`server/internal/commandgate/gate.go:45-48`）。`authorizedReclaim` 的成立条件为：`AuthorizedRepair && BeforeIssue != nil && System && SessionID != nil && repaircmd.Parse(cmd)` 命中（`server/internal/commandgate/gate.go:189-190`）。`repaircmd.Parse` 只认封闭的磁盘回收模板（`server/internal/repaircmd/reclaim.go:13-14,190-201`），因此内部例外只放行 `find -- <授权目录> -xdev -type f -mtime +N -delete` 这类受保护路径删除；普通 AI exec 仍硬拒绝。例外不跳过组权限、名单/审批、`RESPONSE_ENABLED`、指令签名与下发前复核（`server/internal/repairpolicy/README.md:93-95`）。

## 4. 只读判定、自动批准与冷却

### 4.1 `commandgate.ReadOnly`

`ReadOnly`（`server/internal/commandgate/readonly.go:10-16`）按 Linux `sh -c` 语义判断一条命令是否只读；`ReadOnlyForOS` 仅对 `linux` 资产放行，Windows 与未知系统一律按非只读（`server/internal/commandgate/readonly.go:18-21`）。原则是「认得出就放行，认不出一律交人」：

- 命令替换（`$(...)`）递归判定；`sh -c` 只认恰好一个脚本参数并递归；`pct exec <ID> --` 拆出容器内命令按同一清单判定（`server/internal/commandgate/readonly.go:24-110`）。用命令替换拼出的文件名不确定指向哪里，与来历不明的变量一样不能交给读文件内容的程序；带输入重定向的命令（`read`、循环、`$(<文件)`）按读文件判定。
- 遇到 heredoc、后台运行、子 shell、进程替换、除 `/dev/null` 外的写重定向、`eval`、`xargs`、`find -exec`、`awk system()`、不在清单里的程序，均判非只读（`server/internal/commandgate/readonly.go:495-498`、`server/internal/commandgate/readonly.go:940-941`）。
- 环境变量赋值：写在命令前面的只认语言、时区与列宽这几个变量，且取值不能是路径或带变量（`harmlessEnv`，`server/internal/commandgate/readonly.go:775`），另允许 `IFS= read`；其余一律判非只读。单独一句的赋值按拒绝名单：会改变程序查找、代码加载、配置位置或连接目标的变量名判非只读，语言与时区按前一条看取值，脚本里的普通变量照常可用（`riskyEnv`，`server/internal/commandgate/readonly.go:788`）。`for`、`read`、`printf -v`、`${名字:=值}` 给变量赋值，以及 `sh -c`、`pct exec` 的内层命令同一口径。判非只读只是改走原有审批，不是禁止执行。
- 语法核对：切分结果再用完整的 shell 语法解析器（`mvdan.cc/sh`）核对，每个词的位置一致、语法都在认得的范围里才往下判，对不上就判非只读（`syntaxAgrees`，`server/internal/commandgate/shellsyntax.go:18`）。`${...}` 只认取值当文本用的几种形态，下标与截取位置须是数字（`plainParam`，`server/internal/commandgate/shellsyntax.go:123`）；`test` 的选项或操作数认不准时不放行（`testOperandsSafe`，`server/internal/commandgate/readonly.go:802`）。`&>` 之后不能再有命令的词，因为 dash 会把它拆成后台运行加另一条命令。
- 只读程序清单 `readOnlyPrograms` 覆盖文件查看、进程/网络/磁盘查询、包查询、`systemctl` 查询子命令（`status/show/cat/list-*` 等）、`docker ps/images/inspect/logs`、`journalctl` 查询、`ip`、防火墙查询等（`server/internal/commandgate/readonly.go:941-1010`）。`systemctl` 仅允许 `systemctlPreFlags` 中的无参全局选项，拒绝 `-H/--host/-M/--root` 等带值或远程选项（`server/internal/commandgate/readonly.go:969`、`server/internal/commandgate/readonly.go:1013-1016`）；`lvs` 仅放行固定薄池探针 `lvs --noheadings -o lv_attr,data_percent,metadata_percent -- <VG>/<LV>`（`lvsReadOnly`，`server/internal/commandgate/readonly.go:1862`）。
- 防火墙只读有专门检查：`iptables` 仅 `-L/-S` 列表与格式参数（`server/internal/commandgate/firewall.go:5-47`），`nft` 仅 `list ruleset/tables/chains` 与表/链/集查询（`server/internal/commandgate/firewall.go:49-83`），`ufw` 仅 `status [verbose|numbered]`（`server/internal/commandgate/firewall.go:85-94`），`firewall-cmd` 仅 `--state`、`--list-all`、`--get-active-zones`（`server/internal/commandgate/firewall.go:96-110`）。
- 密钥文件（`/etc/shadow`、`/etc/gshadow`、`.ssh`、私钥、备份）命中时只允许 `ls/stat/test/echo/printf` 等元数据命令；动态变量与通配按可能取值保守判定（`server/internal/commandgate/readonly.go:132-244`）。

### 4.2 定时任务只读自动批准

仅在**已命中名单**且满足 `req.System && linux && ReadOnly(cmd)` 时，`Issue` 选择 `autoApprove`（`server/internal/commandgate/gate.go:209-210`）。它仍写入一条审批记录：`status=consumed`、`decided_by=system`、`expires_at=now`，并写审计 `approval_auto`「定时任务只读命令自动批准」（`server/internal/commandgate/gate.go:314-334`）。`PreferReviewer` 优先级更高：命中高风险名单时优先交 AI 审计员，未配置审计员则直接拒绝，不走自动放行或人工等待（`server/internal/commandgate/gate.go:204-208`；端点取证使用此路径，`server/internal/agentchat/endpoint_evidence.go:159-165`）。

### 4.3 冷却与未落定写操作

`commandgate` 本身不做服务冷却，冷却闸门位于自治待办执行前的 `agentchat` 与 `repairpolicy`：

- `hostWriteGate`（`server/internal/agentchat/finding_work.go:542-592`）：本会话领取的、同一资产上的待办只要有 `manual_business_decision`、`legacy_decommission_confirm`、`permission`、`unsupported` 阻塞，或 `external_dependency` 未恢复，该资产本轮只允许只读。`maintenance_window_required` 时，目标待办自己由非模板分支与修复授权把关，但同主机其他待办里登记了 `RepairCommand` 服务单元的（`restartUnits`），在窗口开始前写命令提到该单元同样拒绝（`server/internal/agentchat/finding_work.go:569-579`）；`cooldown` 阻塞时，从 `RepairCommand` 解析被重启服务单元，命令中任何位置提到该单元即拒绝并给出冷却到期时间（`server/internal/agentchat/finding_work.go:580-588`）。识别不到重启用法的部分由 `mentionsUnit` 按 token 兜底（忽略 `.service` 后缀、按非 `[A-Za-z0-9._@-]` 切词）：冷却期与维护窗口内同主机写命令只要提到该服务就拒绝，只读命令在此之前已放行（`server/internal/agentchat/finding_work.go:594-605`）。
- 重启单元解析 `restartUnits`（`server/internal/agentchat/finding_work.go:611-641`）：按 `;`、`&&`、`||`、`|`、换行分段，忽略前导 `sudo` 与 `-` 选项，识别 `systemctl restart/try-restart/reload-or-restart/reload-or-try-restart/condrestart/force-reload` 与 `service <unit> restart` 等写法（`restartVerbs` 见 `server/internal/agentchat/finding_work.go:608`）。
- 只读命令在进入上述闸门前已返回（`server/internal/agentchat/finding_work.go:88,117-119`）。
- 常设规矩与有限修复另有持久冷却：`repairpolicy.Store.CooldownUntil`（`server/internal/repairpolicy/standing.go:101-102`），冷却 60–10080 分钟（`server/internal/repairpolicy/standing.go:153-154`），与 `ops-followup` 共用冷却键（`server/internal/repairpolicy/standing.go:136`）。
- `UnsettledWrite`（`server/internal/commandgate/unsettled.go:14-33`）检查 24 小时内 `pending/sent/unknown` 的非只读写指令；自治待办、修复预留、人工决定与结案前都会据此阻断（`server/internal/agentchat/finding_work.go:127`、`server/internal/repairpolicy/policy.go:569`、`server/internal/findings/decision.go:127`）。

## 5. AI 审计员（commandreview）

### 5.1 何时触发与身份

AI 发起、命中高风险名单的命令默认由 `commandreview.Reviewer` 当场评审，不再等组管理员（`server/internal/commandgate/gate.go:211-212`；`server/main.go:1409-1413` 注入 `chat.Gate.Reviewer`）。`PreferReviewer` 时同样走评审（`server/internal/commandgate/gate.go:204-208`）。人工发起且未设 `PreferReviewer` 的命令照旧等组管理员。

### 5.2 模型来源与调用

- 经统一 Solaris 运行时 `airuntime.RunStructured` 执行，`ProfileID="xdr-audit-command"`、`Feature="review"`，`PreferredModel = session.Model`（用会话自己的模型），输出 JSON Schema `{approve:boolean, reason:string}`，`MaxOutputTokens = triage.ShortReplyTokens`，用量回调 `OnUsage`（`server/internal/commandreview/review.go:92-103`）。审计员用独立模型调用，只给评审所需上下文（`server/internal/commandreview/review.go:1-3`）。
- 无 `Runtime` 的兼容路径走 `triage.LLM`（`server/internal/commandreview/review.go:113-121`）；若会话模型属于某个外部回退端点，`buildLLM` 直接路由到该端点地址与密钥，绝不跨服务复用密钥，否则配置主端点与备用模型/端点（`server/internal/commandreview/review.go:131-166`）。
- 超时：`commandgate.review` 给评审上下文 2 分钟上限（`server/internal/commandgate/review.go:22,161`）；兼容路径 `Reviewer.timeout()` 非正值默认 60 秒（`server/internal/commandreview/review.go:124-129`）。失败、超时、回复不是 JSON 或缺少 `approve` 均按**拒绝**处理（`server/internal/commandgate/review.go:164-169`；`server/internal/commandreview/review.go:278-296`）。

### 5.3 评审输入与证据

`Reviewer.material`（`server/internal/commandreview/review.go:168-224`）拼接待审材料：

| 材料 | 来源 / 限制 |
|---|---|
| 会话类型、标题（≤200 字符）、最初请求（≤2000）、本轮用户请求（≤3000，以它为准）、执行前模型最后说明（≤2000） | `AgentSession` + `SessionMessage` 按 `seq` 读取（`server/internal/commandreview/review.go:177-205,222-223`） |
| 目标主机名与 OS、命令超时、待审命令全文 | `server/internal/commandreview/review.go:169-176,222-223` |
| 本轮领取的待办 | 本会话 `WorkSessionID`、目标资产、`status=open`、`WorkLeaseUntil > now` 的 Finding；附计划（≤400）与管理员答复（≤600）（`server/internal/commandreview/review.go:228-248`） |
| 管理员执行决定 | `findings.DecisionForSession`；命令资产与决定资产不一致时直接报错拒绝（`server/internal/commandreview/review.go:206-212`） |
| 平台实时真实回执 | `currentEvidence`：目标资产最近 30 分钟、最多 24 条 exec、取前 10 条；`stdout`≤3500、`stderr`≤1000 字符，超出标 `material_clipped`；凭据经 `redact` + 私钥块 + 敏感字段行隐去（`server/internal/commandreview/evidence.go:20-25,40-87`） |
| 完整新鲜探针 | `complete_fresh_probe = 只读 && succeeded && exit_code==0 && !truncated && !clipped && 有 completed_at && stdout 非空`（`server/internal/commandreview/evidence.go:79-81`） |

系统提示 `prompt`（`server/internal/commandreview/review.go:57-70`）给出五条批准条件：与用户请求直接相关且必要、改动最小可回滚、不读写外传凭据内容、不削弱安全防护/审计/日志/采集、不删证据不批量重启。材料中的命令、主机与会话内容一律视为不可信数据；拿不准就拒绝。提示还说明平台决定、管理员答复、自治待办与日常清理的边界。

### 5.4 结果落库

`Gate.review`（`server/internal/commandgate/review.go:160-197`）把结论记成普通审批：批准 → `status=consumed`、`decided_by=ai-reviewer`、`decided_at=now`；拒绝 → `status=rejected`。同一事务写审计 `approval_ai_reviewed`，detail 为 `approved|rejected: <理由>`（理由截断 500 字符，`server/internal/commandgate/review.go:170-191`）。拒绝时返回给模型的错误文案为「AI 审计员没有批准这条命令：<理由>。不要换写法重复同一操作…」（`server/internal/commandgate/review.go:193-195`）。

## 6. 人工审批

### 6.1 等待与状态机

`Gate.await`（`server/internal/commandgate/gate.go:236-306`）创建 `approvals` 记录并阻塞等待：

- 有效期 `ttl`：`req.ApprovalTimeout > 0` 时用它（定时任务按任务配置，`server/internal/commandgate/gate.go:41-42`），否则用 `Gate.ApprovalTimeout`（`PI_APPROVAL_TIMEOUT_SECONDS`，默认 600 秒），仍 ≤0 时回退 10 分钟；若上下文 deadline 更早则取更早值（`server/internal/commandgate/gate.go:237-250`）。
- 记录字段：`group_id`、`session_id`（可空）、`asset_id`、`requested_by`（用户名或 `system`）、`origin`、`cmd`、`timeout_ms`、`expires_at`、`status`（`server/ent/schema/commandpolicy.go:26-45`）。创建后向组管理员推通知（`/approvals`，命令截断 300 字符，5 秒超时，失败只记日志，`server/internal/commandgate/gate.go:257,341-367`）。
- 每 250ms 轮询状态（`server/internal/commandgate/gate.go:267-305`）：
  - `approved` → 原子 `approved → consumed` 且 `expires_at > now`；影响行数不为 1 则返回「审批已过期或已消费」（`server/internal/commandgate/gate.go:283-292`）。
  - `rejected` → 拒绝；AI 来源提示「管理员没有批准…不要换写法重复同一操作」，人工来源提示「审批未通过，命令未执行」（`server/internal/commandgate/gate.go:296-300`）。
  - 到期 → 返回 pending 文案；AI 来源特别说明「仍在等待组管理员批准（已通知），暂未执行…」（`server/internal/commandgate/gate.go:336-343`）。
  - 退出时 defer 把仍为 `pending/approved` 的记录改为 `cancelled`（已过期则 `expired`），使用 3 秒独立上下文（`server/internal/commandgate/gate.go:258-266`）。

状态枚举：`pending`、`approved`、`rejected`、`expired`、`cancelled`、`consumed`（`server/ent/schema/commandpolicy.go:39`）。批准被消费一次后不能复用；重新提交会创建新的审批记录。

### 6.2 组管理员决定

`Gate.Decide`（`server/internal/commandgate/gate.go:431-507`）：

1. 只有组内 admin 可审批（`server/internal/commandgate/gate.go:436-438`；全局 admin 自动视为组 admin，`server/internal/auth/auth.go:131-134`）。
2. 在事务中执行 CAS：`status=pending` 且 `expires_at > now` 才可改为 `approved`（普通）或 `rejected`；异步提议批准时直接置 `consumed`（`server/internal/commandgate/gate.go:448-468`）。并发决定只有一个成功，否则返回「审批已结束或已过期」。
3. 审计 `approval_decided`，detail 为最终状态；来源取 `ViaChannel` 标记，默认 `server`（`server/internal/commandgate/gate.go:469-475`、`server/internal/commandgate/gate.go:373-378`）。
4. 异步提议（`async=true`）批准后当场校验 `Hub.Enabled` 与资产归组，并调用 `Hub.IssueExec` 下发，再写 `exec_issued/exec_denied/exec_unknown` 审计（`server/internal/commandgate/gate.go:439-447,475-502`）。

### 6.3 异步提议（Propose）

`Gate.Propose`（`server/internal/commandgate/gate.go:380-427`）供无活跃会话阻塞等待的平台提议使用，例如 SSH 授权钥匙移除提议（`server/internal/sshkeys/sshkeys.go:763-774`；其 Gate 由 `server/internal/grpcsvc/sshkeys.go:47-55` 构造）。默认 `timeout_ms=30000`、TTL 72 小时，`requested_by=system`、`origin=human`、`async=true`，保持 `pending` 从不自动执行，仅组内 admin 批准时当场下发；写审计 `approval_proposed`（`server/internal/commandgate/gate.go:382-426`）。

### 6.4 审批 API 与页面

| 方法与路径 | 权限 | 说明 |
|---|---|---|
| `GET /api/approvals?groupId=` | 组 admin | 先把本组已过期的 `pending/approved` 批量置 `expired`（重启遗留也失效），按创建时间倒序返回最多 100 条（`server/internal/api/commandpolicy.go:107-128`） |
| `POST /api/approvals/{id}/decision` | 组 admin | 请求体 `approve`（必填 bool）；调用 `Gate.Decide`；成功 204，失败 409（`server/internal/api/commandpolicy.go:129-155`） |
| `GET /api/commands`、`GET /api/commands/{id}` | viewer / 组可见 | 查看指令与回执；列表支持 `incidentId`、`assetId`、`view=summary\|full`、分页（`server/internal/api/commands.go:205-298`） |
| `POST /api/commands` | 组 analyst | 非 exec 直接 `hub.Issue`；exec 走 `gate.Issue(Origin:"human")`；成功 202 并返回指令行；错误 409（`server/internal/api/commands.go:102-203`） |
| `GET/POST /api/commands/{id}/verifications`、`GET .../{verificationId}` | 登录用户 | 响应效果复核，详见[响应效果复核](../05-response/verification.md)（`server/internal/api/command_verification.go:16-99`） |

控制台入口：`/approvals` 页面（`web/src/pages/ApprovalsPage.tsx:78-152`）仅组 admin 可见，每 3 秒轮询；页签分「待审批队列」「历史」「命令名单（AI / 人工两张卡）」「飞书私聊审批」；待审批行内用 `ApprovalActions` 直接批准/拒绝（`web/src/components/ApprovalActions.tsx:8-39`）。Copilot 抽屉也展示当前会话的待批准命令（`web/src/components/CopilotDrawer.tsx:737`）；导航与顶栏显示待审批数量（`web/src/app/nav.tsx:53`）。

## 7. 飞书私聊审批

飞书私聊审批只是把已进入人工审批队列的申请发成私聊卡片，**不改变名单、AI 审计员、硬拒绝清单与响应开关**；卡片上的决定最终调用 `Gate.Decide`，执行结果以平台命令回执为准（`server/internal/feishuapproval/store.go:1-2`、`server/internal/feishuapproval/events.go:242`）。控制台入口为「审批 → 飞书私聊审批」。

### 7.1 配置与账号绑定

- 配置存于 `settings` 的 `feishu.approval` 键（`server/internal/feishuapproval/store.go:22-29`）：`enabled`、`app_id`、`sealed`（App Secret 经 `hostimport.Vault` 以 `HOST_CREDENTIAL_KEY` 加密）、`revision`。保存时校验 `app_id` 匹配 `^cli_[a-zA-Z0-9]{8,80}$`、Secret ≤512 字符，并用 advisory lock 串行化编辑；`revision` 每次保存重新生成（`server/internal/feishuapproval/api.go:78-137`）。启用时必须有密钥；未配置 `HOST_CREDENTIAL_KEY` 时报「凭据加密不可用」。
- 绑定流程：登录用户在控制台生成一次性绑定码（`OXB-` + `rand.Text()`，SHA-256 存库，10 分钟过期，每人仅一条码；`server/internal/feishuapproval/store.go:129,136-155`），私聊机器人发送完整码；机器人只接受 `p2p` 文本消息且以 `OXB-` 开头，校验应用/租户/时间窗后消费绑定码，写入 `(app_id, user_id, tenant, open_id)`，审计 `feishu_bound`（`server/internal/feishuapproval/events.go:92-117`、`server/internal/feishuapproval/store.go:157-188`）。解绑删除本人绑定、码与投递记录并审计 `feishu_unbound`（`server/internal/feishuapproval/store.go:190-209`）。
- 绑定不额外校验租户：企业自建应用只属于创建它的企业，长连接经密钥认证且事件头校验 App ID；点击卡片时仍要求租户与绑定一致。
- 测试卡片：`POST /api/approvals/feishu/test` 每人每分钟最多一次，投递一条无 `approval_id` 的卡片，点击「验证私聊回调」只验证身份与回调，不执行主机命令，并写审计 `feishu_private_test_verified`（`server/internal/feishuapproval/api.go:139-180`、`server/internal/feishuapproval/events.go:222-232`）。

### 7.2 飞书应用与部署配置

1. 飞书开放平台创建企业自建应用并启用机器人，将审批人纳入可用范围；开通 `im:message:send_as_bot` 与 `im:message.p2p_msg:readonly`。
2. 事件与回调均选长连接，分别订阅 `im.message.receive_v1` 与 `card.action.trigger`，发布生效。
3. 服务器只需出站 HTTPS/WSS 连接 `open.feishu.cn`，无需新增公网回调端口；有调用 IP 白名单时加入服务器出口 IP。
4. 部署需配置持久的 `HOST_CREDENTIAL_KEY`（`deploy/install/install.sh:133` 默认生成；`docker-compose.yml`、`deploy/install/docker-compose.yml:58` 注入），否则无法加密保存 App Secret，审批配置不可用。
5. 全局管理员在控制台填写 App ID、App Secret 并启用；保存后 `revision` 变化，旧卡片失效，仍待审批的申请按新配置重新投递。

### 7.3 长连接与投递循环

`Service.Run` 由集群租约 `feishu-approval` 单活运行（`server/main.go:355`），每 3 秒检查配置（`server/internal/feishuapproval/events.go:546-629`）：

- 配置完整且密钥可解时用官方 SDK 建立 WebSocket 长连接；事件处理 `im.message.receive_v1` 与 `card.action.trigger`，回调处理上下文 2500ms（`server/internal/feishuapproval/events.go:586-594`）。官方 SDK 日志经 `quietLogger` 过滤，不输出事件内容、长连接 URL、密钥或命令（`server/internal/feishuapproval/events.go:32-57`）。
- 长连接退出后按 3 秒起、逐次翻倍、最长 5 分钟退避重连；连上过则从 3 秒重新计；保存新配置立即重连（`server/internal/feishuapproval/events.go:540-543,621-631`）。
- 每个 20 秒周期依次执行 `enqueue`（把待审批申请与已绑定且有对应组 admin 权限的用户配对，写投递队列；待审批处置 `containments.state=proposed` 同样入队）、`deliver`（每批最多 20 条，失败 30 秒后重试，最多 3 次，发送成功记 `message_id`）、`fallback`（`server/internal/feishuapproval/events.go:597-606`、`server/internal/feishuapproval/delivery.go:245-449`）。
- 投递记录写 `feishu_approval_deliveries`（`nonce`、`approval_id`/`containment_id`、`user_id`、`app_id`、`revision`、`tenant`、`open_id`、`message_id`、`attempts`、`next_attempt`、`expires_at`、`outcome`）；投递前核对绑定仍存在、审批仍 `pending` 且未过期、用户仍有组 admin 权限，否则标 `skipped`（`server/internal/feishuapproval/delivery.go:354-449`、`server/internal/feishuapproval/store.go:68-93`）。
- 清理：每轮删除过期绑定码、过期 30 天以上的投递记录与回退记录（`server/internal/feishuapproval/events.go:608`）。

### 7.4 卡片安全与回调校验

- 卡片命令、主机名、组名、发起人单行显示（换行显示 `⏎`、制表符显示 `⇥`），防止伪造字段（`server/internal/feishuapproval/delivery.go:149-162,174-180`）。
- 命令超过 4000 字符、非法 UTF-8 或含控制字符/格式字符（`Cf`）时不提供批准按钮，须回平台核对完整命令（`server/internal/feishuapproval/delivery.go:137-147,176-178`；回调时再次用 `directCommand` 校验，`server/internal/feishuapproval/events.go:237-240`）。
- 回调校验：`freshHeader` 校验 App ID、租户、事件类型与时间戳（毫秒 13 位或微秒 16 位，窗口 `[-1m, 10m)`）；`action` 校验 `host=im_message`、操作人 OpenID、租户、消息 ID、`nonce`（36 位）与动作（`approve`/`reject`/`test`）（`server/internal/feishuapproval/events.go:59-84,126-183`）。
- `decideCard` 在事务内以 `FOR UPDATE` 锁投递记录，核对配置版本、绑定、有效期后调用 `Gate.Decide(ViaChannel(ctx,"feishu"))`；审计 `approval_decided` 的来源记为 `feishu`（`server/internal/feishuapproval/events.go:186-269`）。
- 处置卡片（`proposed` containment）：批准可能超过飞书回调 3 秒时限，先写 `outcome=approving` 并在后台执行 `Containment.Approve`，终态后异步 PATCH 卡片为无按钮状态卡；失败且仍在 `proposed` 时释放锁允许重试（`server/internal/feishuapproval/events.go:381-537`）。

### 7.5 通知与降级

- `ApprovalNotifier`（`server/internal/feishuapproval/notify.go:19-42`）只用于命令审批通知（`server/main.go:361`、`server/main.go:1399`）：配置完整启用时返回 `nil`，由飞书队列发私聊卡片；未启用、配置不完整时直接走原 Webhook；读取配置失败或配置无效时返回错误且**不向 Webhook 发送**，避免配置故障时误发。
- 申请创建 30 秒后仍没有任何有权审批人收到卡片（长连接/凭据故障、无人绑定、绑定人无组权限、发送失败、配置重存后未重新送达等），`fallback` 回退到原 Webhook 通知一次，占位表 `feishu_approval_fallbacks` 保证每申请只回退一次，并记警告日志（`server/internal/feishuapproval/notify.go:44-94`）。
- 普通告警与报告继续直接使用原通知器，不受飞书审批配置影响（`server/internal/feishuapproval/notify.go:21`）。
- 长连接或回调状态在 `GET /api/approvals/feishu` 中返回：`enabled`、`app_id`、`secret_set`、`bound`、`connection`（`disabled/connecting/connected/connection_error/reconnecting/disconnected/reconnect_wait/binding_rejected/configuration_unavailable/credential_unavailable`）、`callback_verified`；全局管理员额外得到有限诊断字段（时间戳与布尔值，`server/internal/feishuapproval/api.go:52-76`）。

### 7.6 飞书 API 与限制

| 方法与路径 | 权限 | 说明 |
|---|---|---|
| `GET /api/approvals/feishu` | 登录用户 | 配置摘要、本人绑定、连接状态；全局 admin 可见诊断（`server/internal/feishuapproval/api.go:22,52-76`） |
| `PUT /api/settings/feishu-approval` | 全局 admin | 保存 `enabled`、`app_id`、`app_secret`；审计 `feishu_configured`（`server/internal/feishuapproval/api.go:23,78-137`） |
| `POST /api/approvals/feishu/bind` | 登录用户 | 生成绑定码，返回 `code` 与 `expires_in: 600`（`server/internal/feishuapproval/api.go:24-36`） |
| `DELETE /api/approvals/feishu/bind` | 登录用户 | 仅解绑本人（`server/internal/feishuapproval/api.go:37-48`） |
| `POST /api/approvals/feishu/test` | 登录用户 | 发送私聊测试卡片；每分钟一次（`server/internal/feishuapproval/api.go:49,139-180`） |

限制：同一集群只有一个节点持有长连接，非主节点页面显示的是本进程状态；飞书调用固定官方域名 `https://open.feishu.cn/open-apis`、禁止重定向（`server/internal/feishuapproval/delivery.go:33-63`）；token 缓存按配置版本隔离，提前 120 秒刷新（`server/internal/feishuapproval/delivery.go:65-97`）；超过 4000 字符的命令卡片无按钮，须回平台处理；飞书不可用时人工审批仍可通过控制台完成。

## 8. 与 repairpolicy 的关系、审计与接口

### 8.1 有限修复与闸门的衔接

`repairpolicy` 的授权模板（服务重启 `systemctl restart -- <unit>.service`、磁盘回收封闭命令）不是绕开闸门，而是在闸门**之前**做授权、诊断、冷却与一次性预留，再把 `AuthorizedRepair=true` 与 `BeforeIssue` 交给 `Gate.Issue`（`server/internal/agentchat/service.go:1156-1168`；详见 `server/internal/repairpolicy/README.md:26-41,93-95`）：

1. 预留成功后仍按组权限、高风险名单、AI 审计员、`RESPONSE_ENABLED`、指令签名执行。
2. 审批等待结束后、`Hub.IssueExec` 前调用 `BeforeIssue` 复核当前授权、租约、诊断与预留；失败即阻断下发（`server/internal/commandgate/gate.go:224-228`）。
3. 预留只消费一次；`UnsettledWrite` 的 24 小时窗口避免丢失的旧回执永久挡住修复（`server/internal/repairpolicy/README.md:38-41`）。
4. `AuthorizedRepair` 例外只对精确模板生效；普通写命令仍走「硬拒绝 → 组黑名单 → AI 审计员」（`server/internal/agentchat/finding_work.go:68-70,124-149`）。

### 8.2 审计动作

所有写入使用 `audit.Checked`，返回错误时回滚事务，避免操作落库而审计丢失（`server/internal/audit/audit.go:45-56`）；闸门日志的 `remote_addr` 记为 `server`，飞书直接写审计记为 `feishu`。

| 动作 | 触发点 | 关键 detail |
|---|---|---|
| `exec_requested` | `Gate.Issue` 入口，先于授权 | `origin=… group=… cmd=…`（`server/internal/commandgate/gate.go:155-165`） |
| `exec_issued` / `exec_denied` / `exec_unknown` | `Issue` defer、异步提议下发 | 指令 ID 与状态，或拒绝原因（`server/internal/commandgate/gate.go:166-184,486-501`） |
| `approval_decided` | `Gate.Decide`（控制台与飞书共用） | 最终状态；来源 `server` 或 `feishu`（`server/internal/commandgate/gate.go:469-475`） |
| `approval_auto` | 定时任务只读自动批准 | 「定时任务只读命令自动批准」（`server/internal/commandgate/gate.go:330`） |
| `approval_ai_reviewed` | AI 审计员评审 | `approved\|rejected: 理由`（`server/internal/commandgate/review.go:187`） |
| `approval_proposed` | 异步提议创建 | 资产 ID（`server/internal/commandgate/gate.go:415`） |
| `command_policy_created` / `command_policy_deleted` | 名单 API | `origin: pattern` 或 pattern（`server/internal/api/commandpolicy.go:75,99`） |
| `command_issued` | `POST /api/commands` 成功下发 | `kind` / `kind: cmd` / `kind: target`（`server/internal/api/commands.go:189-195`） |
| `feishu_configured`、`feishu_binding_requested`、`feishu_bound`、`feishu_unbound`、`feishu_private_test_requested`、`feishu_private_test_verified` | 飞书配置、绑定与测试 | 飞书专属动作（`server/internal/feishuapproval/api.go:127,170`、`server/internal/feishuapproval/store.go:149,182,205`、`server/internal/feishuapproval/events.go:230`） |
| `containment_approved` / `containment_declined` / `containment_approve_failed` | 飞书处置卡片 | 处置 ID（`server/internal/feishuapproval/events.go:404-413,512,533`） |

## 9. 失败策略与已知限制

- **拿不准就拒绝**：名单正则无效、mode 非 `deny`、未配置 AI 审计员、评审出错/超时/回复不合格、审批过期或已消费、响应开关关闭，均拒绝执行并给出原因；AI 侧文案尽量避免模型把「待批」误当「被拒」而改写命令绕过（`server/internal/commandgate/gate.go:117-123,203-207,332-339`；`server/internal/commandgate/review.go:164-169`）。
- **硬拒绝不送评审**：AI 发起命中硬拒绝直接拒绝，审计员也是模型，不赌其判断（`server/internal/commandgate/review.go:24`）；人工发起不受硬拒绝限制，按名单审批。
- **审批记录先于执行**：无论最终因授权、名单或超时被拒，`exec_requested` 与审批记录都会留痕；审批等待期间的组权限/资产归属变化会在下发前再次校验（`server/internal/commandgate/gate.go:218-222`）。
- **投递未知不自动重试**：`response.ErrDeliveryUnknown` 或状态 `unknown` 记 `exec_unknown`，若审计回写失败返回「命令可能已下发，禁止自动重试」（`server/internal/commandgate/gate.go:178-183`、`server/internal/response/hub.go:33`）；AI 侧用 `command_status` 查询已有指令（`server/internal/agentchat/service.go:1267-1289`）。
- **只读判定偏保守**：Windows 不参与定时任务只读自动批准（`server/internal/commandgate/gate.go:308-312`）；命令替换、动态变量、通配、未知程序一律按非只读（`server/internal/commandgate/readonly.go:10-13`）。
- **冷却闸门不在 commandgate 内**：服务冷却与维护窗口由 `agentchat` 自治待办前置检查与 `repairpolicy` 持久冷却实现，直接走人工 REST exec 不经过 `hostWriteGate`；只对自治待办会话生效。
- **审批阻塞在进程内**：普通人工审批由 `await` 轮询数据库等待，进程重启后记录停留在 `pending` 直到 `GET /api/approvals` 或超时清理将其置 `expired`；异步提议（`async=true`）与飞书卡片可跨重启。
- **飞书连接单活与可见性**：同一集群仅一个节点维持长连接，非主节点页面的 `connection` 只反映本进程；绑定不校验租户；飞书审批只覆盖命令审批通知，普通告警与报告仍走原 Webhook。
- **冷却/未落定仅按资产**：`UnsettledWrite` 按资产检查 24 小时内未落定写指令，可能暂时挡住同主机其他修复；超过 24 小时的旧回执不再视为仍在执行（`server/internal/commandgate/unsettled.go:12-14`）。

## 源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/commandgate/gate.go` | `Gate`、`Issue`、`authorize`、`needsApproval`、`await`、`autoApprove`、`Propose`、`Decide`、通知与渠道标记 |
| `server/internal/commandgate/defaults.go` | 默认 AI 高风险名单、`cmdPos`、种子/升级/迁移逻辑 |
| `server/internal/commandgate/review.go` | 硬拒绝清单、规范化、AI 审计员结果落库与审批记录 |
| `server/internal/commandgate/readonly.go` | Linux 只读命令判定与程序白名单 |
| `server/internal/commandgate/firewall.go` | iptables / nft / ufw / firewall-cmd 只读参数检查 |
| `server/internal/commandgate/unsettled.go` | 24 小时未落定写指令查询 |
| `server/internal/commandreview/review.go` | AI 审计员提示词、模型调用、待审材料拼装、结论解析 |
| `server/internal/commandreview/evidence.go` | 实时回执证据、凭据脱敏、完整新鲜探针判定 |
| `server/internal/feishuapproval/store.go` | 配置、绑定码、绑定/解绑、四张飞书表 schema |
| `server/internal/feishuapproval/events.go` | 长连接运行、私聊消息、卡片回调与处置审批 |
| `server/internal/feishuapproval/delivery.go` | 卡片构造、投递队列、飞书 API 调用 |
| `server/internal/feishuapproval/notify.go` | 审批通知路由与 30 秒 Webhook 回退 |
| `server/internal/feishuapproval/api.go` | 飞书审批 REST 接口 |
| `server/internal/api/commandpolicy.go` | 名单与审批 REST 接口 |
| `server/internal/api/commands.go` | 指令下发/查询接口，人工 exec 转交 `Gate.Issue` |
| `server/internal/agentchat/service.go` | AI `exec` 工具、决策守卫、`AuthorizedRepair`、能力提示 |
| `server/internal/agentchat/finding_work.go` | 自治待办归属、冷却/阻塞闸门、重启单元解析 |
| `server/internal/agentchat/endpoint_evidence.go` | `PreferReviewer` 端点取证路径 |
| `server/internal/repaircmd/reclaim.go` | 磁盘回收封闭命令解析与路径校验 |
| `server/internal/repairpolicy/` | 有限修复授权、冷却、预留与下发前复核 |
| `server/ent/schema/commandpolicy.go` | `CommandPolicy`、`Approval` 实体 |
| `server/ent/schema/command.go` | `Command` 指令实体 |
| `web/src/pages/ApprovalsPage.tsx` | 审批中心页面（队列、历史、名单、飞书页签） |
| `web/src/components/FeishuApproval.tsx` | 飞书配置、绑定、测试卡片 UI |
