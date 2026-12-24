package aiskills

// DefaultPolicySpec 默认 L1' 组织防御策略（defense-scope.md）。
const DefaultDefenseScopeMarkdown = `# 组织防御策略（L1' Defense Scope）

> 本策略由安全管理员维护，用于明确本组织的资产优先级、噪声口径与告警升级偏好。
> L0 证据纪律、防编造原则、独立审计隔离与主机命令闸门由平台硬锁定，不受本文档削弱。

## 1. 核心资产与高优保护面
- 生产数据库、认证中心（LDAP/SSO/AD）、堡垒机、K8s 控制面与核心支付/交易节点视为高优资产；
- 上述资产上的反弹 Shell、凭据读取、数据库进程拉起 Shell、内核模块加载或异常 SSH 登录须优先升级排查。

## 2. 已知噪声与排查口径
- 容器健康检查、已登记的可信运维自动化（SSH 钥匙指纹匹配）与常规监控采集，若无提权/外传/清痕迹等高危例外，不得直接判为 malicious；
- 仅凭单次端口扫描、单条低危信息告警或未证实的域名关键词，不触发主机隔离或 IP 永久封禁。

## 3. 升级与人工协同原则
- 当关键归属、变更授权或业务意图缺失且平台权威事实库无记录时，优先通过 ask_controller 向自治总控核询或排队待答问题；
- 外部 Git/变更记录仅作时间线佐证，严禁单独作为良性结论或授权依据。
`

// BuiltinSkillSeed 内置 L2 领域安全排查 Skill 种子。
type BuiltinSkillSeed struct {
	SkillID     string
	Name        string
	Description string
	WhenToUse   string
	Markdown    string
}

// BuiltinSkills 返回随平台预置的 5 套 L2 安全排查与运维方法论 Skill 包（按需发现加载，保护 Prefix Cache）。
func BuiltinSkills() []BuiltinSkillSeed {
	return []BuiltinSkillSeed{
		{
			SkillID:     "domains/linux-intrusion",
			Name:        "Linux 入侵与持久化排查",
			Description: "排查 Linux 反弹 Shell、提权、隐蔽持久化与横向移动取证路径",
			WhenToUse:   "Linux 主机出现可疑 Shell、/dev/tcp 外联、提权、SSH 异常登录、crontab/systemd 或内核模块告警时使用",
			Markdown: `---
name: linux-intrusion
description: 排查 Linux 反弹 Shell、提权、隐蔽持久化与横向移动取证路径
---
# Linux 入侵与持久化排查手册

## 取证优先级
1. **先追进程血缘**：优先用 process_lineage 回溯异常进程的父进程、祖先服务（如 sshd / nginx / postgres / java / containerd）与启动用户。
2. **核对命令原文**：遇到 raw_truncated 时用 query_event_raw 查看完整命令行，确认是否存在 base64/curl|sh、/dev/tcp、python/perl/socat 回连或内存执行（memfd_create）。
3. **检查持久化落点**：重点核查 /etc/cron*、/var/spool/cron、/etc/systemd/system、~/.ssh/authorized_keys、/etc/ld.so.preload 与 /proc/modules 变更。
4. **对照授权与自动化**：核查 SSH 登录公钥指纹、来源 IP 是否命中平台权威事实或已知自动化；无正面授权记录时归入 suspicious，不编造授权。
`,
		},
		{
			SkillID:     "domains/windows-ad",
			Name:        "Windows 与 AD 横向移动排查",
			Description: "排查 Windows 4624/4625/4648 登录、PowerShell 4104、WMI/注册表/服务持久化与 AD 横向",
			WhenToUse:   "Windows 主机出现 PowerShell 混淆脚本、计划任务/服务/注册表/WMI 持久化、Defender 排除项或凭据转储告警时使用",
			Markdown: `---
name: windows-ad
description: 排查 Windows 4624/4625/4648 登录、PowerShell 4104、WMI/注册表/服务持久化与 AD 横向
---
# Windows 与 AD 横向移动排查手册

## 取证优先级
1. **登录与凭据链**：区分 4624 登录类型（Type 3 网络、Type 10 RDP、Type 2 交互）与 4648 显式凭据；结合 4720/4732 账户加组与 1102 日志清空信号判断横向与清痕。
2. **PowerShell 脚本块**：针对 4104 告警，提取完整脚本块或用 sandbox_exec 离线解码 Base64/EncodedCommand 载荷，禁止在目标主机上直接回放可疑命令。
3. **高危持久化面**：核查 Run 键、服务创建、计划任务、IFEO、AppInit_DLLs、CLSID COM 劫持、WMI EventSubscription 与 Defender Exclusion 改动。
4. **凭据窃取特征**：关注 LSASS 访问、SAM/NTDS.dit 导出、Mimikatz/Comsvcs MiniDump 与异常 SMB/WinRM 喷洒。
`,
		},
		{
			SkillID:     "domains/container-escape",
			Name:        "容器逃逸与宿主机异常排查",
			Description: "区分容器内行为与宿主机边界，排查特权容器、Docker Socket、nsenter 与逃逸迹象",
			WhenToUse:   "事件带 container/cgroup 归属，或出现容器内访问宿主机敏感路径、nsenter/mount/cgroup release_agent 告警时使用",
			Markdown: `---
name: container-escape
description: 区分容器内行为与宿主机边界，排查特权容器、Docker Socket、nsenter 与逃逸迹象
---
# 容器逃逸与宿主机异常排查手册

## 取证优先级
1. **明确归属边界**：核对事件 container 字段与 cgroup 归属，区分「宿主机进程」「LXC/Docker 容器内进程」与「健康检查探针」。
2. **逃逸关键原语**：重点排查挂载宿主机根文件系统、访问 /var/run/docker.sock、调用 nsenter 切入 PID 1 命名空间、滥用 CAP_SYS_ADMIN / cgroup release_agent 与内核模块加载。
3. **日志取证注意**：单一 LXC/容器内登录与 Web 行为应锚定对应容器日志；宿主机空日志不证明容器内无活动。
`,
		},
		{
			SkillID:     "domains/web-rce",
			Name:        "Web RCE 与数据库拉起 Shell 排查",
			Description: "排查 Nginx/Java/PHP/Node/数据库服务进程异常衍生 Shell、落盘 Webshell 与外联回连",
			WhenToUse:   "Web 服务器或 MySQL/PostgreSQL/Redis 等数据库进程衍生 sh/bash/cmd/powershell、下载载荷或异常外联时使用",
			Markdown: `---
name: web-rce
description: 排查 Nginx/Java/PHP/Node/数据库服务进程异常衍生 Shell、落盘 Webshell 与外联回连
---
# Web RCE 与数据库拉起 Shell 排查手册

## 取证优先级
1. **确认异常父子链**：核实真实父进程是否确为 Web/DB 业务进程（如 java、php-fpm、nginx、postgres、mysqld、redis-server），排除合法运维脚本或容器启动 entrypoint。
2. **追踪二阶段载荷**：以告警时间点前后 15 分钟做 query_event_context，核查 /tmp、/dev/shm、Web 根目录写入、外联 C2 域名/IP 与后续凭据文件读取（.env / config / shadow）。
3. **核查影响扩散**：若确认为 RCE，联动检查同组其他应用服务器是否出现同源路径、同源外联 IP 或横向连接。
`,
		},
		{
			SkillID:     "domains/ops-remediation",
			Name:        "运维待办与主机健康排查",
			Description: "受控执行只读主机诊断、磁盘/服务修复前后验证与停机保留主机边界",
			WhenToUse:   "处理运维待办（finding）、磁盘告警、失败服务或定时巡检发现的主机异常时使用",
			Markdown: `---
name: ops-remediation
description: 受控执行只读主机诊断、磁盘/服务修复前后验证与停机保留主机边界
---
# 运维待办与主机健康排查手册

## 操作纪律
1. **只读探针先行**：优先使用只读命令定位根因（df -P、free -b、LVM thin 池用固定命令 lvs --noheadings -o lv_attr,data_percent,metadata_percent -- <VG>/<LV>、systemctl status、journalctl -n），不盲目重启服务或清理业务目录。
2. **尊重主机生命周期**：跳过已退役（retired）与停机保留（parked）主机，不对它们下发巡检或修复命令。
3. **独立效果验证**：指令回执 succeeded 不等于故障已消除；磁盘回收必须留存操作前后 df -P 独立对比证据，服务恢复须二次复查运行状态。
`,
		},
	}
}
