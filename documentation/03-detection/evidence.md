# 检测证据与验证边界

本页回答"核对一条新增检测时，输入前提是什么、证据从哪来、怎么证明它真的有效"。它覆盖补充单事件规则（Linux 持久化与审计削弱、Windows Sysmon 等）、按来源 IP 的时序关联维度、Sysmon/NTLM/auditd 的采集前提，以及"合成对拍 → 实机回放 → 生产验收"三层验证与已知缺口。规则引擎本身见 [Sigma 规则引擎与规则体系](sigma.md)，时序规则格式与求值见 [时序检测](temporal.md)，验证工具与 CI 关卡见 [规则、验证、工具与发版](../07-platform/tooling.md)。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[检测与降噪主链路](pipeline.md)、[Sigma 规则引擎与规则体系](sigma.md)、[时序检测](temporal.md)、[事件模型](../01-overview/events.md)、[端点采集 agent](../02-collection/agent.md)、[规则、验证、工具与发版](../07-platform/tooling.md)。

## 1. 总览：规则、证据与验证三层

| 层 | 关注点 | 当前入口 |
|---|---|---|
| 规则与依赖事件 | 哪条规则吃哪种事件、依赖哪些字段、前提开关是什么 | `rules/`、`rules/signals/`、`temporal-rules/`、`validation/detection_evidence.yml` |
| 证据采集 | 字段是采集端真实产出还是推导；哪些需要管理员配置 | agent Windows 证据采集、syslog auditd/sshd 解析、`authfields` |
| 验证与边界 | 合成对拍验证规则匹配，实机回放验证可见性，生产回测验证命中量 | `cmd/detectcheck`、`validation/replay/`、`cmd/backtest`、`cmd/sigmacheck` |

补充规则里的 ATT&CK 标签只表示**关联技术**，不代表完整覆盖该技术，也不证明告警行为一定是攻击（见各规则 YAML 的 `description` 与 `falsepositives`）。

## 2. 规则目录与依赖事件

### 2.1 规则目录构成

| 目录 | 当前文件数 | 加载与作用 |
|---|---|---|
| `rules/*.yml` | 87 | 单事件告警规则；`RULES_PATH` 默认 `../rules`（`server/main.go:176`） |
| `rules/signals/` | 7 | 信号规则，`openxdr_signal: true`，不单独告警 |
| `rules/sigmahq/` | 128 | SigmaHQ 社区规则（DRL 1.1） |
| `rules/falco/` | 13 | Falco 风格规则 |
| `rules/benign-chains/` | 11 | 内置良性链，详见 [误报抑制与良性链](suppress.md) |
| `temporal-rules/*.yml` | 28 | 时序规则；默认不启用，需 `TEMPORAL_RULES_PATH`（`server/main.go:178`、`temporal-rules/README.md:3`） |

规则目录递归加载（`filepath.WalkDir`，`server/internal/sigma/engine.go:488`）；`LoadDirStrict` 在任一规则加载失败或 ID 重复时拒绝整批（`server/internal/sigma/snapshot.go:12`）。信号规则只能写 `openxdr_signal: true` 且 `level` 必须为 `informational`，否则拒绝加载（`server/internal/sigma/engine.go:885-892`）；控制台自定义规则（Overlay）不支持信号规则（`server/internal/sigma/overlay.go:135-136`）。`Evaluate` 不返回信号规则，只有 `EvaluateSignals` 返回（`server/internal/sigma/engine.go:646-647`、`server/internal/sigma/engine.go:686`），未启用时序检测时信号完全不生效。

### 2.2 补充单事件规则（Windows / 应用 / AD）

| 规则文件 | 级别 | 说明与依赖事件 |
|---|---|---|
| `win_office_verclsid` | high | Office 拉起 verclsid（T1218.012 / T1559.001），1007 进程 |
| `win_sysmon_image_replaced` | high | Sysmon 25 映像被替换（T1055.012），依赖 `collectSysmon` |
| `win_browser_credential_copy` | high | 命令行复制浏览器凭据库（T1555.003），1007 进程 |
| `win_firewall_disable` | high | netsh / PowerShell 关闭防火墙（T1562.004），1007 进程 |
| `win_fodhelper_shell` | high | fodhelper 拉起 shell（T1548.002），1007 进程 |
| `win_pth_command` | high | `sekurlsa::pth /ntlm:`（T1550.002），1007 进程 |
| `win_regsvr32_scriptlet` | high | regsvr32 加载远程 scriptlet（T1218.010） |
| `win_rundll32_script` | high | rundll32 内嵌 javascript / vbscript（T1218.011） |
| `win_sam_export` | high | `reg save HKLM\SAM`（T1003.002） |
| `win_wevtutil_clear` | high | wevtutil 清日志（T1070.001） |
| `win_sysmon_lsass_access` | medium | Sysmon 10 读 LSASS 内存（T1003.001） |
| `win_sysmon_remote_thread` | medium | Sysmon 8 向系统进程创建远程线程（T1055） |
| `win_powershell_screen_capture` | medium | PowerShell CopyFromScreen（T1113） |
| `win_admin_share_copy` | medium | 向 ADMIN$ / C$ 复制文件（T1570 / T1021.002） |
| `win_script_userdir` | medium | wscript / cscript 跑下载或临时目录脚本（T1059.005 / .007） |
| `win_winrm_exec` | medium | PowerShell Remoting 远程执行（T1021.006） |
| `app_web_path_traversal` | medium | Web 日志路径穿越取敏感文件（T1190），100001 应用日志 |
| `win_ad_discovery` | low | Get-ADUser / Get-NetUser（T1087.002） |

### 2.3 Linux 持久化与审计削弱

| 规则文件 | 级别 | 说明 |
|---|---|---|
| `lnx_rc_local_change` | medium | `/etc/rc.local`、`/etc/rc.d/rc.local` 新建、改写、改属性（T1037.004） |
| `lnx_systemd_timer_file` | medium | `/etc/systemd/system` 下 `.timer` 新建、改写，含启用软链（T1053.006） |
| `lnx_systemd_dropin_override` | medium | `/etc/systemd/system/<单元>.d/*.conf` 新建、改写（T1543.002） |
| `lnx_auditd_config_change` | medium | `/etc/audit/` 下配置与规则新建、改写、删除（T1685.004） |
| `lnx_auditctl_disable` | high | `auditctl -e 0` 关闭内核审计（T1685.004） |
| `app_auditd_disabled` | high | auditd 日志 `CONFIG_CHANGE audit_enabled=0` 且 `res=1`（T1685.004） |
| `lnx_local_account_created` | medium | useradd / adduser（含 BusyBox）新建账号或加组（T1136.001） |

降噪只按**进程完整路径**，不按进程名（comm 可改）或攻击者能随手加的参数：

- 文件类规则排除写入进程是包管理器（`/usr/bin/dpkg`、`/usr/bin/rpm`，定时器与 drop-in 另排除 `/usr/lib/snapd/snapd`）；定时器另排除 PID1（`/usr/lib/systemd/systemd`、`/lib/systemd/systemd`），`systemctl enable` 的启用软链由它代建（`rules/lnx_rc_local_change.yml:24-28`、`rules/lnx_systemd_timer_file.yml:24-31`、`rules/lnx_systemd_dropin_override.yml:18-27`、`rules/lnx_auditd_config_change.yml:17-26`）。
- 写入进程只有 fanotify 采集才有（pid、进程名、可执行文件）：写完就退出的进程（`install`、`sed -i`）常常读不到，inotify 降级主机一律没有——这些情况按路径照常告警，不当良性。
- `systemctl edit` 与运维手工写 drop-in 不排除；`augenrules` 重新生成 `audit.rules` 的写入进程只是 sh，照常告警。
- 账号创建排除两类：父进程是 dpkg 包维护脚本（`/var/lib/dpkg/info/*.preinst|postinst`）的 adduser，以及父进程是 `/usr/sbin/adduser` 的 useradd（`rules/lnx_local_account_created.yml:26-31`）；`-r` / `--system` 不放行，账号名在命令行最后一个位置参数。fanotify 主机上 useradd 改写 `/etc/passwd` 还会命中「敏感文件被修改」。
- 内置良性链不能放行持久化与削弱防御，例行运维按主机窄抑制或交已知自动化与研判（见 [误报抑制与良性链](suppress.md)）。
- 不覆盖：`/usr/lib/systemd/system`、`/lib/systemd/system`、`/run/systemd` 与用户级 `~/.config/systemd/user`；单元文件删除（落盘规则只报增 / 改）；平台指令写这些文件时文件事件不带指令标记，`cmdorigin` 认不出，照常告警。

`lnx_auditctl_disable` 只匹配 `-e 0`（`rules/lnx_auditctl_disable.yml:16-18`），`-e 1` 开启、`-e 2` 锁定（加固）不命中；清空审计规则由 SigmaHQ `proc_creation_lnx_auditctl_clear_rules` 覆盖。`app_auditd_disabled` 依赖客户把 auditd 经 syslog 转发进来（`rules/app_auditd_disabled.yml:5-7`、`:15-17`）；重载审计规则逐条产生的 `remove_rule` 不单独告警，在语料里记为良性对照。

### 2.4 信号规则与时序规则

`rules/signals/` 现有 7 条信号规则，全部被 `temporal-rules/` 引用：

| 信号规则 | 消费它的时序规则 | 说明 |
|---|---|---|
| `win_signal_login_success` | `temporal:wazuh-gap-windows-fail-success` | Windows 登录成功，排除 RDP 类型 10（`rules/signals/win_signal_login_success.yml:19-23`） |
| `win_signal_rdp_success` | `temporal:wazuh-gap-windows-fail-rdp` | Windows RDP 类型 10 登录成功（`rules/signals/win_signal_rdp_success.yml:19-22`） |
| `app_signal_mysql_auth_failure` | `temporal:wazuh-gap-mysql-fail-burst` | MySQL / MariaDB 密码认证失败，需数据库日志经 syslog 接入（`rules/signals/app_signal_mysql_auth_failure.yml:18-25`） |
| `app_signal_postgres_auth_failure` | `temporal:wazuh-gap-postgres-fail-burst` | PostgreSQL 密码认证失败，需被监控数据库日志经 syslog 接入（`rules/signals/app_signal_postgres_auth_failure.yml:18-22`） |
| `lnx_signal_login_success` | `temporal:linux-bruteforce-success-recon` | Linux 成功登录（wtmp / sshd 日志），不单独告警（`rules/signals/lnx_signal_login_success.yml:17-19`） |
| `lnx_signal_download_tool` | `temporal:linux-download-pipe-shell` | curl / wget 输出到 stdout 的启动，兄弟进程链路的一端 |
| `lnx_signal_shell_stdin` | `temporal:linux-download-pipe-shell` | 不带脚本参数的 shell 启动，兄弟进程链路的另一端 |

6 条 `temporal-rules/wazuh-gap-*.yml` 来自本页补充规则：SSH 与 Windows 的「主机 + 来源 IP」2 分钟 ≥ 10 次失败（`group_by: asset_source_ip`，`temporal-rules/wazuh-gap-sshd-fail-burst.yml:5-9`、`temporal-rules/wazuh-gap-windows-fail-burst.yml:5-9`），MySQL / PostgreSQL 同主机 2 分钟 ≥ 10 次失败，Windows 同账号 10 分钟内失败 ×5 后登录成功 / RDP 成功（`temporal-rules/wazuh-gap-windows-fail-success.yml:5-13`、`temporal-rules/wazuh-gap-windows-fail-rdp.yml:5-13`）。完整 28 条时序规则与重叠说明见 [temporal-rules/README.md](../../temporal-rules/README.md) 与 [时序检测](temporal.md)。

- 信号规则只作时序输入；未被任何时序规则引用的信号不落候选、不产生任何效果。
- 时序规则加载约束：`within` 1 秒至 24 小时（`server/internal/temporal/rule.go:62-64`）；`group_by` 只接受 `asset`（默认）、`account`、`asset_source_ip`，未知取值拒绝加载（`server/internal/temporal/rule.go:30-33`、`server/internal/temporal/rule.go:74-80`）；`event_count` 要求 1 条基础规则、`threshold` 2–10000（`server/internal/temporal/rule.go:83-84`）；`sequence` 2–8 步且不设 threshold（`server/internal/temporal/rule.go:87-89`）。基础规则和时序规则必须成套发布。
- `wazuh-gap-windows-fail-success` 按账号维度跨同组主机累计，与内置 `xdr:bruteforce-success` 在「同主机同账号 5 次失败后成功」时并存，但两条告警绑定同一终点事件与资产，关联进同一 incident，不额外增加处置量（`temporal-rules/README.md:71-78`）。
- 时序规则不自动触发额外处置；所有规则只证明同组同实体内的时间先后，不证明同一进程或同一会话的因果关系。

## 3. 按来源 IP 关联（`asset_source_ip`）

新增时序维度 `group_by: asset_source_ip`，按组、目标资产和规范化后的来源 IP 分桶，避免多个不同来源各自的少量失败登录累加成同源暴破（`server/internal/temporal/source_ip.go:9-18`、`server/internal/temporal/postgres.go:214`）。

| 环节 | 行为 | 源码 |
|---|---|---|
| 来源取值 | 优先取事件 `src_endpoint.ip`；只有归一化字段缺失且 `metadata.product.name == "sshd"` 时，按严格 SSH 失败格式回退解析 | `server/internal/authfields/source_ip.go:42-68` |
| 规范化 | IPv4、IPv4-mapped IPv6、IPv6 统一；拒绝主机名、带端口、作用域、未指定/组播/广播地址 | `server/internal/authfields/source_ip.go:13-23` |
| SSH syslog | 只对 `AppName == "sshd"` 且匹配失败登录格式的报文提取来源 IP，写入 `src_endpoint.ip`；转发代理地址不覆盖日志内来源 | `server/internal/syslog/auth_source.go:9-26`、`server/internal/authfields/source_ip.go:25-38` |
| 缺失 / 无效来源 | 记 `no_source_ip` 缺口，不进入该维度，不归并到"未知来源" | `server/internal/temporal/postgres.go:168-174` |
| 候选存储 | `temporal_candidates` 增加可空 `source_entity` 列与部分索引 | `server/internal/temporal/postgres.go:31-32` |
| 告警合并 | 告警仍按资产去重；同一主机被多个来源各自打满阈值只出一条告警、计数累加，说明记「首个来源 IP `<ip>`」 | `server/internal/ingest/temporal_alert.go:19-22`、`:37`、`:44-49` |
| 回测 | 只读历史回测采用同一维度 | `server/cmd/backtest/temporal.go:103`、`temporal-rules/README.md:6`、`validation/temporal/README.md:17-19` |

`server/internal/ingest/temporal_alert.go:44-48` 在写告警前校验终点事件来源 IP 与命中实体一致，不一致即让事务失败，避免归属漂移。

## 4. 证据采集前提

### 4.1 Windows Sysmon：显式开启

`collectSysmon` 缺省 `false`（`agent/src/collector/config.rs:18`、`:37`），经 `GET/PUT /api/assets/{id}/config` 下发（`server/internal/api/agentconfig.go:22`、`:34`、`:60`），在 agent 下次注册 / 重连时生效（`agent/src/collector/config.rs:1-5`）；配置解析失败退回内置默认。开启后 `spawn_sysmon` 订阅 `Microsoft-Windows-Sysmon/Operational` 的 8/10/25（`agent/src/collector/mod.rs:233-234`、`agent/src/collector/authwatch_win.rs:670-685`、`:679`）。该开关只订阅日志，不安装 Sysmon、不改其策略；目标主机须预先安装可信 Sysmon 并配置相应事件。

| 事件 | 证据字段（`raw.sysmon`） | 检测边界 |
|---|---|---|
| 8 CreateRemoteThread | `source_image`、`target_image`、`source_pid`、`target_pid`、`source_process_guid`、`target_process_guid`、`start_module`、`start_function` | 向指定系统进程创建远程线程；不单凭此事件断言线程劫持或镂空（T1055） |
| 10 ProcessAccess | `source_image`、`target_image`、`pid`、规范化 `granted_access`（如 `0x1010`） | 访问 LSASS 的指定权限掩码；不证明凭据已导出，安全软件也可能命中 |
| 25 ProcessTampering | `image`、`tamper_type` | 仅对 `Image is replaced` 匹配映像替换规则（T1055.012） |

证据位于 `raw.sysmon`（`agent/src/collector/windows_evidence.rs:48-106`）：使用独立活动编号 `activity_id = 100 + event_id`（108 / 110 / 125），`class_uid` 为进程活动 1007（`agent/src/collector/authwatch_win.rs:693-698`），不伪装成新进程启动，也不编造进程 GUID 归属。解析要求 XML 含 `Microsoft-Windows-Sysmon`、长度 ≤ 1 MiB；事件 10 的 `GrantedAccess` 须可解析为十六进制，事件 8/10 必含源/目标映像，事件 25 必含映像与 Type，否则丢弃（`agent/src/collector/windows_evidence.rs:49-58`、`:89-105`）。订阅成功只说明日志订阅建立；未安装或无读取权限时能力报 `unavailable`（`agent/src/collector/authwatch_win.rs:685`），仍需通过原始事件验证实际送达。

`win_sysmon_lsass_access` 只匹配 `0x1010 / 0x40 / 0x1410 / 0x1fffff` 等读内存权限（`rules/win_sysmon_lsass_access.yml:21`），按完整路径排除 Defender（MsMpEng）、MDE（MsSense / SenseIR）、WmiPrvSE、任务管理器与系统 svchost（`:24-30`）；`win_sysmon_remote_thread` 目标是 svchost / lsass / explorer（`rules/win_sysmon_remote_thread.yml:19-22`），按完整路径排除 csrss / wininit / winlogon / services 与 Defender/MDE/WMI（`:26-34`）。第三方 EDR、备份、监控与调试器不在排除里，上线前按回测结果按主机窄抑制。

### 4.2 Windows 登录、NTLM 与 PowerShell 4104

- Security 通道订阅 4624/4625/4648/4719/4720/4726/4732/1102（`agent/src/collector/authwatch_win.rs:51-52`、`:408-429`），归一化为 3002 认证事件；4624/4625 滤掉机器账号与服务会话，成功的类型 0/5 也不报（`agent/src/collector/authwatch_win.rs:432-460`）。登录类型写入 `service.name = "logon-type-<n>"`（`:493-498`），`status_id` 成功 1 / 失败 2。
- 认证上下文：补充 `authentication_package`、`logon_process`、`workstation_name`、`ntlm_package`、`authentication_key_length`（`agent/src/collector/windows_evidence.rs:29-46`，合并于 `agent/src/collector/authwatch_win.rs:414`）。这些字段供研判查看；正常认证同样走 NTLM，不能单凭 NTLM 登录确认 Pass-the-Hash 或域账号被盗，当前**没有规则消费这些字段**。
- PowerShell 4104：订阅依赖组策略开启 Script Block Logging（`agent/src/collector/authwatch_win.rs:82-98`）；脚本块归一化成 1007 进程事件，脚本体放 `process.cmd_line`，规则 `CommandLine` 直接作用于脚本内容；分片不拼接，每片各发一条并带 `message_number` / `message_total`（`agent/src/collector/authwatch_win.rs:620-645`）。订阅失败只打日志、不影响 Security 主路。

### 4.3 Linux auditd：单记录归一化

服务端 syslog 对 `auditd` / `audit` / `audispd` / `audisp-syslog` 的独立 `SYSCALL` 与 `CONFIG_CHANGE` 记录提取 `audit` 对象（`server/internal/syslog/audit_fields.go:11-27`、`server/internal/syslog/server.go:245`）。处理顺序是先 SSH 来源提取、再 audit 字段提取。

| 项 | 规则 |
|---|---|
| 来源限制 | 只认上述四个 AppName；非 `SYSCALL` / `CONFIG_CHANGE` 不解析 |
| 长度与格式 | 报文 > 16384 字节、重复键、截断引号、非法片段、空字段直接保留原文（`server/internal/syslog/audit_fields.go:20`、`:35-46`、`:59-61`） |
| 保留字段 | `type`、`timestamp`、`serial`、`record_scope` 及白名单键：`arch syscall success pid ppid auid uid euid gid egid ses tty comm exe op key res audit_enabled old`（`:27-31`） |
| 编码 | 未加引号的 `exe` / `comm` 按十六进制解码；保留原 message，追加 `audit` 对象（`:52-66`） |
| 边界 | `audit.record_scope = "single_record"`，不关联 SYSCALL/EXECVE/PATH 多条记录（`:14`、`:27`） |

需要客户自己配置可信 auditd 日志转发与接入来源；启用 Agent 文件监控不会自动产生这些审计字段。当前消费 `audit.*` 的规则只有 `app_auditd_disabled`（`rules/app_auditd_disabled.yml:15-17`）；`audit.record_scope` 与其余字段先为后续规则与研判保留原文结构。syslog 应用事件 class 为 100001（`server/internal/syslog/server.go:27`），`application` / `antivirus` 映射到 100001（`server/internal/sigma/engine.go:116-117`）。

## 5. 验证边界：三层验证

```
合成对拍（validation/*.yml + exact-rule-cases + temporal 语料）
   └─ 验证：规则匹配逻辑、ATT&CK 标注、级别；不经过采集端
实机回放（validation/replay/*.sh|ps1）
   └─ 验证：采集可见性、事件字段完整性、规则模式匹配实机命令行
生产验收（cmd/backtest + 7 天只读回查）
   └─ 验证：真实命中量、误报、候选量上限；无历史样本不等于零误报
```

### 5.1 合成对拍

| 语料 / 工具 | 内容 | 入口 |
|---|---|---|
| `validation/*.yml` | 15 个文件、280 个用例；真实命令行归一化成事件，按 `expect`（默认 `detected` / `undetected` / `signal`）与可选 `level` 断言 | `cd server && go run ./cmd/detectcheck --strict`（`validation/README.md:7-8`） |
| `validation/detection_evidence.yml` | 58 个用例，本页补充规则的正反例、良性对照与 `signal` 用例 | `cmd/detectcheck` |
| `validation/exact-rule-cases.json` | 219 条、覆盖 47 条规则（66 条命中、19 条信号，4 条信号正例同时记 `hit` 与 `signal`）按规则 ID 对拍，避免宽泛规则掩盖漏报 | `go test ./internal/sigma -run TestExactRuleCorpus`（`server/internal/sigma/exact_rule_corpus_test.go:11`） |
| `validation/temporal/cases.json` | 87 个确定性时序回放用例，覆盖阈值/窗口边界、乱序、重投、跨组、良性对照 | `go test ./internal/temporal -run TestRepositoryTemporalCorpus`（`server/internal/temporal/corpus_test.go:18`） |
| `validation/temporal/auth-burst-cases.json` | `wazuh-gap-*` 六条认证规则：阈值、窗口、乱序、重投、跨主机/组、来源维度（分来源、缺来源、非法来源、IPv6 规范化） | `TestAuthBurstPersistentReplay`（`server/internal/ingest/auth_burst_integration_test.go:18`） |
| 数据库持久回放 | 终点先到、处理器重建、前序补到、全部重投后只命中一条；不模拟 OS 崩溃或电源故障 | `TestRepositoryTemporalRulesPersistLateReplay`（`server/internal/ingest/repository_temporal_integration_test.go:18`） |

判定标准：命中的规则**必须标了该技术**；`level`（可选）要求命中规则里的最高级别正好是它，降噪只降级不删除时良性对照写 `level: low`、同类劫持写 `level: high`（`validation/README.md:22-25`）。`expect: undetected` 有两个用途：记录尚未覆盖的手法，以及良性对照——正常命令变成"命中"同样是回归（`validation/README.md:51-53`）。`expect: signal` 表示没有告警规则命中、但有标了该技术的信号规则命中（`validation/README.md:55-57`）。`detectcheck` 校验 `expect` 与 `level` 取值（`server/cmd/detectcheck/main.go:115-131`），`--strict` 有不符合预期用例即非零退出（`:151`），输出合计与「覆盖技术数：X / Y」（`:255-274`）。`sigmacheck --strict` 守住全部自带规则可加载（`server/cmd/sigmacheck/main.go:53-57`、`:134-135`）。

### 5.2 实机回放

`validation/replay/linux.sh` 与 `validation/replay/windows.ps1` 在已注册 agent 的真实系统上执行**安全子集**（可逆、持久化点当场建删），断言"事件上来了 + 规则命中了"，并直查 PostgreSQL `events` / `alerts` 核对原始字段（`validation/replay/README.md:1-31`）。矩阵覆盖 Windows 11 本机、WSL2 Ubuntu、Win7/2008R2、真 Linux 各采集路径（`validation/replay/README.md:33-61`）；历史轮次记录在 `:63` 起，已知边界见 `:227`。

| 实机回放确认的边界（摘） | 含义 |
|---|---|
| WSL2 无 netlink / wtmp / 短命 cmdline | 轮询兜底与命名空间降级；这些格子由真 Linux 双机补验 |
| Windows 秒退进程 cmdline 竞态 | ETW 触发后回读，进程已退场则 `cmd_line` 为空；注册表/文件事件不受影响 |
| 快照类采集延迟 | persistwatch / kmodwatch 约 30 秒一轮，回放建删需留 ≥35 秒；事件时间晚于真实写入 |
| 平凡退出抑制 | 默认开；`exit 0` 且存活 <2s 不报 Terminate，非零/未知/≥2s 照常报；精确边界由单测覆盖 |
| 用户配置单元 | 只覆盖已加载的 `HKEY_USERS`；注销/离线期间的 HKCU 篡改看不到 |
| 规则写法教训 | 规则里写动作形态而非裸命令名，实机命令行常带引号全路径（`validation/replay/README.md:85-89`） |

`validation/replay/README.md` 记录的实机缺陷（fanotify 路径还原、ETW 会话泄漏、Windows ExitCode 未解析、短命进程 GUID 竞态等）均已修复并回写；`validation/triage/README.md` 的研判证据回归与规则检出率分开验收（`validation/README.md:20`）。

### 5.3 生产验收

编译与合成事件测试**不等同于**端点可见性验收，也不证明零误报。部署后还需：

1. Windows Agent 已更新、Sysmon 通道已配置，8/10/25 的原始字段及主机归属真实送达（能力为 active 不代表事件在流）。
2. NTLM 日志上下文字段、PowerShell 4104 内容及父子进程路径真实可见；4104 分片是否足以命中规则。
3. auditd 转发没有把中继主机当成源主机（`SYSLOG_TRUSTED_RELAYS` 与 `resolveAsset`，`server/internal/syslog/server.go:58`、`:313-335`），且 auid/uid/euid 与原文一致。
4. 在真实历史日志上用 `cmd/backtest` 核查命中量与时序候选上限；无历史样本不能视为零误报证明。`temporal-rules/README.md:165-170` 记录了生产 7 天回测的候选量（全部 22 条规则 2339 条候选，单实体峰值远低于 10000 上限），但明确"尚未做生产误报率评估"（`temporal-rules/README.md:13`）。

这些规则不会自动启用响应处置，也不更改命令审批策略。

## 6. 已知缺口与放行清单

`validation/*.yml` 共 74 条 `expect: undetected`、6 条 `expect: signal`（`detection_evidence.yml` 4 条、`execution.yml` 2 条）。`undetected` 中多数是**良性对照**（包管理器装包、运维重启 agent、docker CLI、`nsenter` 查容器、普通 `sh -c`、内核模块正常加载等），少数是**显式已知缺口**。

| 缺口类别 | 现状 | 依据 |
|---|---|---|
| 时序引擎能力 | 不能引用 UEBA 合成告警；单步只能引用一条基础规则；只能数事件次数、不能数不同取值 | `temporal-rules/README.md:172-179` |
| 管道下载执行 | 脚本内 `curl … bash` 是兄弟进程，单事件规则看不到；由两条信号 + `temporal` 共现覆盖，轮询兜底时短命 curl 仍可能漏 | `temporal-rules/README.md:102-121` |
| 文件类持久化 | 不监控 `/usr/lib/systemd/system`、`/lib/systemd/system`、`/run/systemd`、`~/.config/systemd/user`；只报增/改，单元删除不报；inotify 降级无写入进程 | 本页 §2.3 |
| auditd | 仅单记录；`SYSCALL` / `EXECVE` / `PATH` 未关联；需自配转发 | 本页 §4.3 |
| Sysmon | 8/10 仅说明行为，不证明劫持或凭据导出；第三方 EDR/备份/调试器会命中；需预装与开启 | 本页 §4.1 |
| NTLM / 4719 | NTLM 字段无规则；COM 劫持与审计策略变更（4719）已补规则，语料取自实机原始事件 | `validation/replay/README.md:146-153` |
| WSL2 / Windows | WSL2 无 netlink/wtmp/短命 cmdline；Win 秒退进程 cmdline 竞态；离线用户配置单元不可见 | `validation/replay/README.md:227-237` |
| 时序候选上限 | 窗口候选超过 10000 条记 `candidate_limit` 缺口、不求值（`server/internal/temporal/evaluate.go:59-60`、`server/internal/temporal/postgres.go:258-268`） | 同上 |
| 跨事件归因 | 只证明同组同实体内的时间先后，不证明同一进程/会话因果 | `temporal-rules/README.md:12-13` |

## 7. 失败策略与边界

- **信号规则写错直接拒绝加载**：`openxdr_signal` 非 `true` 或 `level` 非 `informational` 即报错，不猜它该不该告警（`server/internal/sigma/engine.go:885-892`）；自定义规则写 `openxdr_signal` 拒绝（`server/internal/sigma/overlay.go:135-136`）。
- **时序规则未知 `group_by` 拒绝加载**；基础规则引用不存在也拒绝（`server/internal/temporal/rule.go:74-80`、`:115-119`）。
- **缺失来源不凑数**：无来源 IP 记 `no_source_ip`、无用户名记 `no_account`，不归并到默认桶（`server/internal/temporal/postgres.go:168-176`）。
- **候选过多显式失败**：不截断窗口，记 `candidate_limit` 缺口（`server/internal/temporal/evaluate.go:59-60`）。
- **解析失败保留原文**：auditd 解析异常时原样保留 JSON，不产出半截 `audit` 对象（`server/internal/syslog/audit_fields.go:35-46`、`:59-61`）。
- **配置缺失退回默认**：agent 采集配置坏 JSON 也不失败（`agent/src/collector/config.rs:4-5`）；Sysmon 订阅失败能力报 `unavailable`，不影响 Security / PowerShell 通道。
- **规则目录强校验**：`sigmacheck --strict` 与 `detectcheck --strict` 是 CI 关卡；`LoadDirStrict` 任一加载失败拒绝整批（`server/internal/sigma/snapshot.go:12`）。

## 8. 源码地图

| 路径 | 职责 |
|---|---|
| `rules/`、`rules/signals/`、`rules/sigmahq/`、`rules/falco/`、`rules/benign-chains/` | 单事件告警规则、信号规则、社区/Falco 规则、良性链 |
| `temporal-rules/` | 实验性时序规则（28 条，含 6 条 `wazuh-gap-*`）及说明 |
| `agent/src/collector/windows_evidence.rs` | Sysmon 8/10/25 与 Windows 认证上下文归一化（纯解析，可跨平台单测） |
| `agent/src/collector/authwatch_win.rs` | Security / PowerShell / Sysmon 通道订阅与 3002/1007 事件组装 |
| `agent/src/collector/config.rs`、`mod.rs` | 采集配置（`collectSysmon` 默认关）与采集器启动 |
| `server/internal/api/agentconfig.go` | 资产采集配置 GET/PUT（`/api/assets/{id}/config`） |
| `server/internal/syslog/audit_fields.go` | auditd 单记录 `audit.*` 提取 |
| `server/internal/syslog/auth_source.go` | sshd 失败登录来源 IP 写入 `src_endpoint` |
| `server/internal/authfields/source_ip.go` | 来源 IP 规范化、SSH 严格解析、`PeerIP` |
| `server/internal/temporal/source_ip.go`、`rule.go`、`postgres.go`、`evaluate.go` | `asset_source_ip` 实体、`group_by` 约束、候选持久化、缺口与求值 |
| `server/internal/ingest/temporal_alert.go` | 时序命中写告警（来源维度按资产合并） |
| `server/internal/sigma/engine.go`、`overlay.go`、`snapshot.go` | 信号规则加载/求值、Overlay 限制、严格快照 |
| `server/cmd/detectcheck/`、`server/cmd/sigmacheck/` | 规则对拍与规则加载检查 |
| `validation/`（含 `replay/`、`temporal/`、`exact-rule-cases.json`、`detection_evidence.yml`） | 合成对拍语料、实机回放脚本与验证矩阵、时序/研判语料 |
| `validation/temporal/`、`server/internal/temporal/corpus_test.go` | 时序规则确定性回放与数据库持久回放 |
