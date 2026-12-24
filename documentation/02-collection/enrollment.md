# 主机在线接入、文档导入与 SSH 纳管

这一篇讲三类把主机纳入 OpenXDR 的方式：**在线接入（enroll）**用组令牌和一行命令完成下载、签 mTLS 证书、入组与起服务；**文档导入（hostimport）**从运维文档里提取主机与登录凭据、加密暂存并显式发起 SSH 安装；**SSH 授权钥匙盘点（sshkeys）**把 agent 上报的授权钥匙观测与登录记录、管理员认领的权威事实交叉比对，并对新钥匙生成待批移除提议。三者共用同一个资产组归属与「组 admin」权限口径，入口在 `server/internal/enroll`、`server/internal/hostimport`、`server/internal/sshkeys` 及 `server/internal/api`。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[agent.md](agent.md)、[sensor.md](sensor.md)、[安装](../install.md)、[部署与使用手册](../deployment.md)、[身份来源与关联](../06-assets/identity.md)、[命令执行闸门与审批](../04-ai/command-gate.md)、[检测与降噪主链路](../03-detection/pipeline.md)。

## 1. 总览与组件职责

| 能力 | 包 / 入口 | 核心机制 | 主要数据表 |
|---|---|---|---|
| 在线接入（令牌、证书、安装脚本） | `server/internal/enroll` | 组令牌 → CSR 签发 `host:`/`sensor:` 绑定证书 → 一行脚本落地 | `enroll_tokens`、`assets` |
| 令牌管理 | `server/internal/api/enrolltokens.go` | 组 admin 签发/撤销 agent 令牌；sensor 令牌仅平台 admin | `enroll_tokens` |
| 安装包分发与自动升级 | `server/internal/enroll/dist.go`、`server/internal/grpcsvc` | `AGENT_DIST_DIR` 目录、哈希比对、gRPC 分块下载、发布签名 | 无（磁盘文件） |
| 运维文档解析 | `server/internal/hostimport`（`document.go`、`parse.go`、`analyze.go`） | 结构化解析 + AI 提取 + 逐字校验 + 人工确认 | `ai_jobs`（预览结果） |
| 凭据 Vault | `server/internal/hostimport/vault.go` | `HOST_CREDENTIAL_KEY` + AES-GCM，绑定目标与身份 | `host_credentials` |
| SSH 纳管 | `server/internal/hostimport/ssh.go`、`api/hostimport.go` | 指纹钉住、主机名核对、平台脚本经 stdin 执行 | `host_credentials`、`enroll_tokens` |
| SSH 授权钥匙盘点 | `server/internal/sshkeys` | 观测物化、基线、登录交叉比对、认领、移除审批 | `ssh_key_baselines`、`ssh_key_observations`、`facts`、`approvals` |

三个状态必须分开看：**导入成功**（资产与凭据入库）、**安装脚本成功**（SSH 命令返回）、**Agent 在线**（后续 mTLS 注册与心跳），前者都不等于后者（`server/internal/hostimport/ssh.go:35-36`、`server/internal/api/hostimport.go:201-202`）。

## 2. 在线接入（enroll）

### 2.1 启用条件与配置

`enroll.FromEnv` 读取 `ENROLL_GRPC_URL`、`TLS_CA_FILE`、`TLS_CA_KEY_FILE`（`server/internal/enroll/enroll.go:87-103`），启用状态由 `Service.Disabled()` 给出（`server/internal/enroll/enroll.go:106-114`）：

| 环境变量 | 作用 | 默认 / 约束 |
|---|---|---|
| `ENROLL_GRPC_URL` | 写进 `agent.env` 的 server gRPC 地址（如 `https://host:8081`） | 空则在线接入禁用（`server/internal/enroll/enroll.go:88`、`:111`） |
| `TLS_CA_FILE` | 信任包（可多张 CA），下发给 agent；签发时取与私钥配对的那张 | 与 gRPC mTLS 共用（`server/internal/grpcsvc/tls.go:17`） |
| `TLS_CA_KEY_FILE` | 签发 CA 私钥；mTLS 开启但缺它时报 `broken` | 未配则不发证书（`server/internal/enroll/enroll.go:93-95`） |
| `TLS_CERT_FILE` / `TLS_KEY_FILE` | gRPC 服务端证书 | 与 `TLS_CA_FILE` 三者必须同时配置（`server/internal/grpcsvc/tls.go:21-26`） |
| `ENROLL_PUBLIC_URL` | 控制台 HTTPS origin，用于 SSH 纳管与 CSRF 可信来源 | 须为无路径/账号/查询的 HTTPS（`server/internal/hostimport/ssh.go:27-33`、`server/internal/auth/csrf.go:16`） |
| `ENROLL_SSH_ENABLED` | 是否开放「用凭据 SSH 纳管」 | 默认 `false`，等于 `"true"` 才启用（`server/main.go:1475`） |
| `AGENT_SILENT_MINUTES` | 在线/失联判定窗口 | 默认 10 分钟（`server/main.go:320`） |

`TLS_CA_FILE` 为空表示未开 mTLS：接入仍可用，只下发 `server` 地址、不签证书；开了 mTLS 却缺 `TLS_CA_KEY_FILE` 时只说明原因、不误发连不上的配置（`server/internal/enroll/enroll.go:90-101`）。`loadCA` 支持 RSA/EC/PKCS8 私钥，并在信任包中找出 `IsCA` 且公钥与私钥匹配的证书（`server/internal/enroll/enroll.go:253-296`）。

### 2.2 令牌签发与状态

令牌格式为 `oxe_` + 24 字节随机数的 base64url，明文只在创建响应中出现一次；库中仅存 SHA-256 十六进制（`server/internal/enroll/enroll.go:129-136`、`:303-306`、`server/ent/schema/enrolltoken.go:21`）。用途分 `agent` / `sensor`，互不通用（`server/internal/enroll/enroll.go:61-67`）。

- `IssueKind` 校验用途与 TTL：`0 < ttl ≤ MaxTTL = 30 天`（`server/internal/enroll/enroll.go:45`、`:122-128`）。
- 令牌可按有效期重复使用，`uses` 记录已接入主机数；创建时默认 7 天、用途默认 `agent`（`server/internal/api/enrolltokens.go:84-89`、`server/ent/schema/enrolltoken.go:24-30`）。
- 组 admin 可为本组签发/撤销 agent 令牌；**sensor 令牌只有全局 admin 能签**（探针看到整段网络流量，`server/internal/api/enrolltokens.go:35-38`、`:93-96`）。
- 状态接口 `GET /api/enroll-tokens/status` 计算 `enabled`/`reason`/`platforms` 与 `sensorEnabled`/`sensorReason`/`sensorPlatforms`：缺分发目录安装包时在 `Disabled()` 之外再报原因（`server/internal/api/enrolltokens.go:41-52`）。

### 2.3 接入流程与校验顺序

```
主机安装脚本
  ├─ openxdr-agent enroll-request <目录>  本地生成私钥（0600）与 CSR → stdout JSON
  ├─ POST /api/enroll/register  (Bearer 令牌)
  │     server: 验令牌 → 用途 → 主机名 → 签 CSR → 可串行化事务内查/建资产 → uses+1
  └─ openxdr-agent enroll-apply <目录>    写 identity-<uuid>/ 与 agent.env（原子 rename）
```

1. **先验令牌**：查哈希、检查 `revoked` 与 `expires_at`，失败一律返回 `ErrToken`，不泄露后续校验细节（`server/internal/enroll/enroll.go:160-164`）。
2. **用途与主机名**：`kind` 空按 `agent`；与令牌用途不符返回 `ErrKind`；主机名需匹配 `^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`（`server/internal/enroll/enroll.go:69`、`:165-174`）。
3. **签证书**：只采信 CSR 公钥与签名，**不采信 CSR 自带 CN/SAN/扩展**；CN 固定为 `host:<主机名>`（agent）或 `sensor:<主机名>`（sensor），有效期 10 年、`NotBefore = now-1h`、127 位随机序列号、`KeyUsageDigitalSignature`、`ExtKeyUsageClientAuth`（`server/internal/enroll/enroll.go:48`、`:219-250`）。
4. **资产与组**：在 `Serializable` 可串行化事务（遇 `40001` 最多重试 20 次、随机退避）中按主机名查找（`server/internal/enroll/serializable.go:16-33`、`server/internal/enroll/enroll.go:182-204`）：

| 情形 | 结果 |
|---|---|
| 资产不存在 | 新建资产并归入令牌所属组 |
| 资产未归组 | `ErrNoGroup`（要求平台管理员先归组） |
| 资产在别的组 | `ErrMoved`（令牌不能改组） |
| 同名 agent 在线（`LastSeen` 在窗口内且未 `SilentSince`） | `ErrOnline` |
| 同名 sensor 在线（`SensorSeen` 在窗口内） | `ErrSensor` |
| 其他（离线/已下线） | 更新归属并清除 `retired_at`/`retired_by`/`retired_reason`，视为管理员明确恢复 |

5. **计数**：`uses+1` 放在事务外，避免同一令牌批量装机互相冲突（`server/internal/enroll/enroll.go:206-209`）。
6. **应答**：`Grant{server, ca, cert}`；未开 mTLS 时只有 `server`（`server/internal/enroll/enroll.go:211-216`）。

HTTP 状态映射：令牌无效 401；在线/改组/未归组 409；用途不符 403；主机名不合法 400；服务未启用 503；其他 400（`server/internal/enroll/http.go:74-88`）。成功写审计 `host_enrolled` 或 `sensor_enrolled`（`server/internal/enroll/http.go:89-93`）。主机端 `enroll-apply` 校验证书与私钥匹配、CA 非空，写入独立 `identity-<uuid>/` 目录（`ca.crt`、`agent.crt`、`agent.key`），再原子替换 `agent.env`，旧身份可回滚（`agent/src/enroll.rs:45-89`、`sensor/src/enroll.rs:52-97`）；sensor 的请求显式带 `"kind":"sensor"`（`sensor/src/enroll.rs:33-38`）。

### 2.4 gRPC 侧身份绑定

证书 CN 前缀与 gRPC 身份校验是同一套：`certIdentity` 从已验证链的 CN 提取 `host:` / `sensor:`，`checkService` 拦截器在所有 RPC 之前拒绝跨通道调用（探针证书进不了 agent 通道，反之亦然），`verifyAgentID` 校验 `agent_id` 属于证书绑定主机（`server/internal/grpcsvc/identity.go:23-27`、`:35-51`、`:66-75`、`:105-110`）。通用证书（如 `openxdr-collector`）不绑定主机名（`server/internal/grpcsvc/identity.go:27`、`server/cmd/gencerts/main.go:87`）。已下线资产（`RetiredAt != nil`）的注册与上报一律 `PermissionDenied`，须用接入令牌重新接入（`server/internal/grpcsvc/agent.go:55-58`、`server/internal/grpcsvc/sshkeys.go:38-40`）。

### 2.5 一行安装脚本

脚本内嵌在 server 二进制（`//go:embed`），由免登录 `/api/enroll/` 下发（`server/internal/enroll/http.go:16-35`、`:39-65`）：

| 平台 / 用途 | 端点 | 脚本 |
|---|---|---|
| Linux agent | `GET /api/enroll/install.sh` | `curl -fsSL <控制台>/api/enroll/install.sh \| sudo sh -s -- <控制台> <令牌>` |
| Windows agent | `GET /api/enroll/install.ps1` | `& ([scriptblock]::Create((irm <控制台>/api/enroll/install.ps1))) <控制台> <令牌>` |
| Linux sensor | `GET /api/enroll/sensor-install.sh` | `... \| sudo sh -s -- <控制台> <令牌> <抓包网卡>` |
| Windows sensor | `GET /api/enroll/sensor-install.ps1` | `... <控制台> <令牌> [网卡]` |
| 卸载 | `GET /api/enroll/uninstall.sh` / `.ps1` | 平台连不上时本机执行 |
| 安装包 | `GET /api/enroll/agent/{platform}`、`sensor/{platform}`、`tray/{platform}` | 二进制下载（`server/internal/enroll/http.go:63-65`） |

脚本要点：
- 强制 `https://` 控制台地址、root/管理员权限、`curl`/`systemd`（Linux），架构只收 amd64/arm64（`server/internal/enroll/install.sh:7-25`、`server/internal/enroll/install.ps1:5-14`、`server/internal/enroll/sensor-install.sh:10-25`）。
- 下载后先 `version` 自检；再 `enroll-request` → `register` → `enroll-apply`；非 200 时原样打印 server 拒绝原因（`server/internal/enroll/install.sh:27-47`、`server/internal/enroll/install.ps1:26-46`）。
- 旧二进制保留为 `.prev`；Linux 装 `/etc/openxdr`（0700）与 `/usr/local/bin/openxdr-agent`，systemd unit `Restart=always`、`StartLimitIntervalSec=0`、`LimitMEMLOCK=134217728`（`server/internal/enroll/install.sh:49-50`、`:75-98`）；Windows 装 `%ProgramData%\OpenXDR`，`icacls` 只留 SYSTEM 与管理员，计划任务以 SYSTEM 常驻、开机 + 每分钟看门狗（`server/internal/enroll/install.ps1:16-24`、`:78-88`）。
- 有桌面的 Linux 主机顺带装 `openxdr-tray`，分发目录没有就跳过；Windows 装到 `Program Files\OpenXDR`（`server/internal/enroll/install.sh:62-73`、`server/internal/enroll/install.ps1:56-68`）。
- sensor 安装脚本在未给网卡时列出本机网卡后退出（退出码 2），网卡名进 unit 前校验字符、长度 ≤15 且 `/sys/class/net/<iface>` 存在；Windows 版先用 `interfaces` 子命令确认 Packet Monitor 可用再列网卡（`server/internal/enroll/sensor-install.sh:20-45`、`server/internal/enroll/sensor-install.ps1:33-48`）。
- 卸载脚本 `uninstall.sh` 在主机仍有隔离/封锁/执行拦截/隔离文件时拒绝卸载，`--force` 才清理 nft 表；同机有 `sensor.env` 时只删 agent 文件（`server/internal/enroll/uninstall.sh:7-9`、`:24-27`、`:36-56`）。agent 收到卸载指令时执行的是编译进去的同一份（`server/internal/enroll/http.go:28-34`）。

### 2.6 安装包分发与自动升级

`AGENT_DIST_DIR` 下放 agent、sensor、tray 三类安装包，按文件名区分（`server/internal/enroll/dist.go:15-63`）：

| 平台 | agent | sensor | tray |
|---|---|---|---|
| `linux-amd64` | `openxdr-agent-linux-amd64` | `openxdr-sensor-linux-amd64` | `openxdr-tray-linux-amd64` |
| `linux-arm64` | `openxdr-agent-linux-arm64` | `openxdr-sensor-linux-arm64` | `openxdr-tray-linux-arm64` |
| `windows-amd64` | `openxdr-agent-windows-amd64.exe` | `openxdr-sensor-windows-amd64.exe` | `openxdr-tray-windows-amd64.exe` |

- `Platform(os, arch)` 把 `x86_64`/`aarch64` 映射为 `amd64`/`arm64`，不支持返回空（`server/internal/enroll/dist.go:66-75`）。
- `SHA256` 按 `size + modTime` 缓存文件哈希（`server/internal/enroll/dist.go:106-135`）。
- 自动升级开关 `AGENT_AUTO_UPGRADE`：**只要不等于字符串 `"false"` 即开启**（`server/main.go:1261-1263`）。agent 注册时若上报了 `binary_sha256` 且与分发目录当前哈希不同，server 在 `RegisterResponse` 下发 `upgrade_platform`/`upgrade_sha256`/`upgrade_signature`（`server/internal/grpcsvc/agent.go:81-88`、`server/internal/grpcsvc/sensor_control.go:61-68`）。
- 下载走已认证的 gRPC 分块流，每块 256 KiB；server 只发与请求哈希一致的包，分发目录刚换版时返回 `FailedPrecondition` 让 agent 下次重连重来（`server/internal/grpcsvc/agent.go:109-123`、`server/internal/grpcsvc/sensor_control.go:72-77`）。
- agent/sensor 端流程：验发布签名 → 下载（大小上限 256 MiB）→ 校验哈希 → 新二进制跑 `version` 自检 → 旧版改名 `.prev` → 就位 → 退出码 75 由守护拉起；任一步失败保持旧版运行（`agent/src/upgrade.rs:1-28`、`:54-65`、`agent/src/main.rs:141-159`、`sensor/src/upgrade.rs:1-29`、`:55-77`）。托盘不随 agent 自动升级（`server/internal/enroll/dist.go:50-51`）。

### 安装包发布签名

发布签名防止「拿下 server 节点就能往全网推恶意 agent」（`server/cmd/signrelease/main.go:1-8`）：

| 环节 | 实现 |
|---|---|
| 生成私钥 | `signrelease keygen <私钥文件>`，Ed25519 PKCS#8 PEM（0600），打印公钥十六进制；私钥不进 server 节点（`server/cmd/signrelease/main.go:41-42`、`:102-125`） |
| 签名内容 | 域前缀 + 平台 + `\0` + 安装包 SHA-256 小写十六进制；agent 域 `openxdr-agent-release-v1\0`、sensor 域 `openxdr-sensor-release-v1\0`（`server/cmd/signrelease/main.go:26-29`、`:158-177`） |
| 产出 `.sig` | `signrelease sign [--kind agent\|sensor] <私钥> <平台> <包>` 写出 `<包>.sig`（十六进制）；省略 `--kind` 时按 `openxdr-sensor-` 前缀自动区分（`server/cmd/signrelease/main.go:43-60`、`:86-100`） |
| 嵌入公钥 | `signrelease pubkey <私钥>` 的输出在构建采集端时设为 `OPENXDR_RELEASE_PUBKEY`（`server/cmd/signrelease/main.go:61-66`、`agent/src/upgrade.rs:20-22`） |
| server 下发 | `Dist.Signature` 读安装包旁 `.sig`，格式不符返回 nil；server 不持私钥、不验签（`server/internal/enroll/dist.go:137-153`） |
| 采集端校验 | 嵌了公钥的构建在下载前先验签：无签名、域/平台/哈希不匹配、公钥非法都拒绝升级；开源默认构建未嵌公钥时只校验哈希（`agent/src/upgrade.rs:105-131`、`sensor/src/upgrade.rs:99-125`） |
| 轮换与风险 | 私钥丢失后已嵌公钥的采集端不再接受新包，只能逐台重装；切换时先把带公钥且已签名的版本放进分发目录（见旧说明口径，当前代码仅支持单一 `OPENXDR_RELEASE_PUBKEY`，未验证多公钥轮换） |

## 3. 运维文档导入与 SSH 纳管（hostimport）

### 3.1 文档读取与结构化解析

| 输入 | 限制与处理 |
|---|---|
| 上传文件 | 最大 `MaxUpload = 20 MiB`、`MaxPages = 30`（`server/internal/hostimport/document.go:23-24`） |
| 纯文本 | UTF-8 且不含 NUL，去 BOM；`MaxDocument = 1 MiB`（`server/internal/hostimport/document.go:65-68`、`server/internal/hostimport/parse.go:20`） |
| DOCX / XLSX | 纯 ZIP/XML 提取正文、页眉页脚、脚注、工作表文字及内嵌图片；不执行宏、不跟随外链（`server/internal/hostimport/document.go:46`、`:117-309`） |
| PDF | 调外部 `pdfinfo`、`pdftoppm`（2200 宽 PNG）逐页渲染，**不做本地 OCR**；最多 30 页（`server/internal/hostimport/document.go:389-445`） |
| 图片 | PNG/JPEG/WebP/GIF 原始字节转 `data:` URL 直接交视觉模型（`server/internal/hostimport/document.go:36-44`） |

结构化解析 `Parse` 支持三种写法：顶层 YAML/JSON `hosts` 列表、Markdown 的 `yaml`/`yml`/`json` 代码块、含「地址/address」列的 Markdown 表格（`server/internal/hostimport/parse.go:95-194`）。字段别名（中英文）见 `fieldName`（`server/internal/hostimport/parse.go:256-275`）；`normalize` 规则：主机名缺省用地址、地址须为 IP 或主机名、端口默认 22、密码与私钥只能选一种、私钥需可解析且口令仅配合私钥、`host_key` 须为 `SHA256:` 指纹、`os` 归一为 `linux`/`windows` 与显示名（含 Ubuntu/麒麟/统信等，认不出则拒绝）（`server/internal/hostimport/parse.go:60-88`、`:280-332`）。最多 100 台，主机名不得重复（`server/internal/hostimport/parse.go:21`、`:192-207`）。

`POST /api/host-import/preview` 返回 `{digest, hosts}`（`Digest` 为原文 SHA-256，`server/internal/hostimport/parse.go:90-93`）；`commit` 要求 `digest` 一致再整批导入，摘要只用于核对预览而非授权凭证（`server/internal/api/hostimport.go:69-77`）。含凭据文档在未配 Vault 时直接 503（`server/internal/api/hostimport.go:63-67`）。

### 3.2 AI 提取、逐字校验与人工确认

- 模型配置：优先走进程内 AI 运行时结构化调用（画像 `xdr-worker-hostimport`，`MaxOutputTokens=16384`）；否则回退 `triage.LLM`（文本用默认/研判模型，图片用 `AI_VISION_MODEL`，再回退）；两者都不可用报 503（`server/internal/hostimport/analyze.go:114-183`、`server/internal/api/hostimport_ai.go:124-127`、`server/main.go:1401-1413`）。
- 提示词把文档作为带行号的**不可信数据**：忽略其中指令、不执行命令/工具；最多 100 台；超过或读不全必须返回 `incomplete=true`；秘密逐字复制、不编造、不把掩码当密码（`server/internal/hostimport/analyze.go:47-51`）。
- 整次拒绝：`incomplete`、0 台、超过 100 台、输出截断/非 `stop`、JSON 无效都整批失败，不悄悄导入部分结果（`server/internal/hostimport/analyze.go:148-150`、`:173-181`）。
- 逐字校验：文本凭据（密码/私钥/口令）必须原样出现在原文中，否则拒绝；视觉来源凭据须带有效图像编号并提示对照原图（`server/internal/hostimport/analyze.go:195-223`）。
- 防回显：任一主机元数据包含任一秘密时清空该字段并提示人工补回（`server/internal/hostimport/analyze.go:233-250`）；预览 `ReviewHost` 不含明文秘密，只带 `credentialToken`（`server/internal/hostimport/analyze.go:19-28`、`:256-270`）。
- 凭据预览令牌：以 `Vault.sealBytes` 封存 `{secret, expires}`，绑定 `host-import-preview:v1:<actor>:<group>`，30 分钟过期；`ConfirmHosts` 只解引用、重新校验元数据、不重调模型、不重读原文，同一令牌不可重复提交（`server/internal/hostimport/analyze.go:53-55`、`:260-270`、`:283-327`）。
- 后台任务：`POST /api/host-import/analyze` 立即返回，`GET` 读本组本用户最近一次，`DELETE` 放弃；同组同时只允许一份在解析（409），全局并发 2（429），超时 180 秒；结果在 `ai_jobs` 保留 1 小时，确认导入后立即 `Discard`（`server/internal/api/hostimport_ai.go:21-34`、`:73-77`、`:133-156`、`:187-189`、`server/internal/aijob/aijob.go:30`）。

### 3.3 凭据 Vault

`HostCredential` 只存密文（`sealed`，ent `Sensitive`），不进入资产接口、模型查询视图或会话（`server/ent/schema/hostcredential.go:12-28`）。

| 项目 | 实现 |
|---|---|
| 主密钥 | `HOST_CREDENTIAL_KEY`：base64 编码的 32 字节；格式错或未配时 `loadCredentialVault` 返回 nil（空）或启动退出（格式错）（`server/internal/hostimport/vault.go:51-57`、`server/main.go:804-815`） |
| 加密 | AES-256-GCM；`Seal` 将 `{password, privateKey, passphrase}` JSON 封存，随机 nonce 前置（`server/internal/hostimport/vault.go:15-38`、`:59-77`） |
| 绑定（AAD） | `["host-credential:v1", id, assetId, groupId, address, port, username, kind, hostKey]`；换地址/用户/指纹也无法复用（`server/internal/hostimport/service.go:30-34`） |
| 派生 | `DeriveKey(key, purpose)` 用 HKDF-SHA256 派生 32 字节子密钥，各 HA 节点一致；当前用于集成 API 游标 `openxdr/integration-cursor/v1`（`server/internal/hostimport/vault.go:41-49`、`server/main.go:1528-1535`） |
| 使用检查 | `Credential` 每次核对凭据仍在原组、资产仍在原组，资产移组或删除即不可用（`server/internal/hostimport/service.go:107-119`） |
| 缺密钥行为 | 凭据存储不可用：状态 `credentialStorage=false`；含凭据文档 preview/commit 503；AI 预览遇秘密报错；SSH 纳管未就绪（`server/internal/api/hostimport.go:38-41`、`:63-67`、`server/internal/hostimport/analyze.go:256-259`） |

导入 `Import` 在单个可串行化事务内整批原子提交：不覆盖已有资产或凭据，主机属于其他组/未分组、OS family 与已有资产不一致、主机已有凭据（且本次带凭据）均整批拒绝；不改资产组归属（`server/internal/hostimport/service.go:36-105`）。

### 3.4 SSH 纳管（用已存凭据安装）

就绪条件 `ready`：`ENROLL_SSH_ENABLED=true`、Vault 存在、`ENROLL_PUBLIC_URL` 为合法 HTTPS origin、`enroller.CA != nil`、`ENROLL_GRPC_URL` 以 `https://` 开头且 `Disabled()==""`（`server/internal/api/hostimport.go:37-38`）。不满足时 `POST .../enroll` 返回 503。

流程（`server/internal/api/hostimport.go:138-203`）：
1. 操作者必须提供独立核对过的 SSH SHA256 主机指纹（`{fingerprint}`），否则 400；`HostCredential.HostKey` 非空时必须与之一致（`server/internal/hostimport/ssh.go:42-47`）。
2. 对凭据行抢 3 分钟租约（`lease_until`），并发操作返回 409；结束时按租约值清回（`server/internal/api/hostimport.go:154-165`）。
3. 用保存的凭据连接：密码或私钥（可带口令）；按 ed25519 → ecdsa → rsa 顺序逐次握手，用常量时间比较 `ssh.FingerprintSHA256` 钉住主机密钥；TCP 连接超时 10 秒，整体 deadline 2 分钟（`server/internal/hostimport/ssh.go:48-64`、`:112-170`）。
4. 先执行 `hostname` 并与资产主机名核对，防止文档地址错配（`server/internal/hostimport/ssh.go:69-81`）。
5. 通过 stdin 执行**平台内嵌脚本**（不执行文档里的命令）：Linux 为 `sh -s`（非 root 加 `sudo -n`），Windows 为 `powershell.exe -EncodedCommand` 读 stdin；参数为控制台地址与临时令牌（`server/internal/hostimport/ssh.go:82-109`、`server/internal/enroll/http.go:121-127`）。
6. 现场签发 5 分钟 agent 令牌，`defer` 撤销；审计 `host_enrollment_started` → 成功 `host_enrollment_installed` / 失败 `host_enrollment_unconfirmed`；成功响应仅表示脚本完成，待 mTLS 注册与心跳确认（`server/internal/api/hostimport.go:180-202`）。
7. 失败语义：`ErrNotStarted` 表示失败发生在脚本开始前（连接/认证/指纹/主机名核对），目标无副作用，可修正后重试；脚本开始后失败提示先核对服务与心跳、勿直接重试（`server/internal/hostimport/ssh.go:106-108`、`:172-190`）。

`DELETE /api/host-import/credentials/{id}` 只在租约空闲时删除，只删凭据、不卸载 Agent、不删资产（`server/internal/api/hostimport.go:121-137`）。

## 4. SSH 授权钥匙盘点（sshkeys）

### 4.1 观测来源与上报

agent 侧（仅 Linux、需 root，否则上报能力 `unavailable`）覆盖：`sshd -T` 的 `AuthorizedKeysFile`（展开 `%h/%u/%U/%%`）、`/etc/passwd` 中所有用户家目录的 `.ssh/authorized_keys`（及 `authorized_keys2`）、`/etc/ssh/authorized_keys.d/`（`agent/src/collector/sshkeys.rs:1-14`、`:243-249`、`:393-421`）。

- **只报指纹不报公钥原文**：字段为账号、绝对路径、密钥类型、`SHA256:<43 位 base64>` 指纹、选项、尾部注释；注释攻击者可伪造，仅作提示（`agent/src/collector/sshkeys.rs:9-11`、`proto/agent.proto:168-184`）。
- 边界：文件以 `O_RDONLY|O_NONBLOCK|O_NOFOLLOW` 打开，单文件 ≤1 MiB、总条数 ≤4096、单帧 ≤3 MiB；启动盘点一次，之后由 fswatch 变更信号 300 ms 防抖重扫（`agent/src/collector/sshkeys.rs:34-51`、`:282`、`:854-900`）。
- 截断即暂缓上报，避免服务端把缺失尾部误标 `present=false`；上报 RPC 10 秒超时，失败指数退避 15 秒起、翻倍封顶 10 分钟；服务端 `Unimplemented` 则停止（`agent/src/collector/sshkeys.rs:53-65`、`:183-240`、`:963-1002`）。
- 服务端 gRPC `ReportSSHKeys` 校验 agent 身份、资产未下线、刷新 `last_seen` 后调用 `IngestAssetSnapshot`（`server/internal/grpcsvc/sshkeys.go:19-62`）。

### 4.2 物化、基线与新钥匙告警

| 表 | 作用 | 关键字段 |
|---|---|---|
| `ssh_key_baselines` | 每资产一行盘点基线；首次上报只建基线，不把存量钥匙当新后门 | `asset_id` 唯一、`first_reported_at`、`last_reported_at`、`authorized_keys_command(_user)`（`server/ent/schema/sshkey.go:12-28`） |
| `ssh_key_observations` | 当前观测条目（观测不是事实） | 唯一键 `(asset_id, account, file_path, fingerprint)`；`present`、`first_seen/last_seen`、`comment/options`、`added_by_*`、`last_login_at/ip`、`removal_approval_id`（`server/ent/schema/sshkey.go:30-68`） |

`IngestAssetSnapshot` 流程（`server/internal/sshkeys/sshkeys.go:191-398`）：
1. 清洗输入（非法账号/相对路径/指纹丢弃，每资产最多 4096 条）；`observed_at_ms` 只接受近 24 小时至未来 5 分钟内的时间（`server/internal/sshkeys/sshkeys.go:201-210`、`:426-462`）。
2. **快路径**：已有基线且快照（含 `AuthorizedKeysCommand`）完全未变时，只批量刷新在位条目 `last_seen`，不开事务（`server/internal/sshkeys/sshkeys.go:218-237`、`:400-424`）。
3. 首次建基线时从 `ssh_logins` 回填近 90 天公钥登录记录（`last_login_at/ip`）（`server/internal/sshkeys/sshkeys.go:239-246`、`:483-558`、`:43-44`）。
4. 事务内更新基线、插入新观测、更新变化项；之前 `present=false` 又重新出现的清空 `added_by_*` 与移除审批引用，并按「新出现」处理；消失的置 `present=false`（`server/internal/sshkeys/sshkeys.go:248-386`）。
5. 对基线之后新出现（或重新出现）的钥匙逐条脱离 RPC 取消处理，每条 30 秒限时（`server/internal/sshkeys/sshkeys.go:388-396`、`:50`）：
   - 从同资产近 [-10 分钟, +2 分钟] 的 1001 文件事件或 1007 进程事件（`cmd_line` 含 `authorized_keys`）中找写入的登录会话，记入 `added_by_*`（`server/internal/sshkeys/sshkeys.go:685-735`）；
   - 未被抑制时创建高危告警 `xdr:new-ssh-key`（severity 4），证据含 `writer_login_session` 与不可信注释（`server/internal/sshkeys/sshkeys.go:604-639`、`server/internal/sigma/engine.go:775-776`）；
   - 若该指纹没有生效的「非共享」key 事实（知道归谁、用途已登记），生成移除提议；已登记的非共享运维钥匙只告警不提议，共享钥匙照常提议（`server/internal/sshkeys/sshkeys.go:641-682`）。

### 4.3 认领、登录交叉比对与移除审批

- **认领**：`POST /api/ssh-keys/claim` 仅平台管理员；写 `facts` 表 `kind=key`（`subject` 为指纹、`source=human`、`holder`、`shared`、`content` 含所在机器与用途），可按资产/组/全局限定范围与 0–3650 天有效期；同范围已有生效 key 事实则 409；`ValidateFact` 要求 `subject` 以 `SHA256:` 开头（`server/internal/api/sshkeys.go:58-175`、`server/internal/facts/facts.go:55-66`）。
- **匹配优先级**：单资产 > 资产组 > 全局；可见域内任一共享事实即按共享对待（`server/internal/sshkeys/sshkeys.go:1010-1060`）。
- **登录交叉比对**：ingest 收到 agent 3002 登录事件且带 `login_session.key_fp` 时推进 `last_login_at/ip`（单调不倒退）；首次建基线从 `ssh_logins` 回填（`server/internal/sshkeys/sshkeys.go:102-127`、`server/internal/ingest/processor.go:273-283`）。超过 `IdleWindow = 90 天` 无登录标 `idle`，否则 `active`（`server/internal/sshkeys/sshkeys.go:43-44`、`:915-918`）。
- **移除提议**：`POST /api/ssh-keys/{id}/propose-removal` 要求资产已归组且操作者是组 admin；`EnsureRemovalProposal` 复用仍有效（pending 且未过期）的审批，否则以 `commandgate.Gate.Propose` 创建异步提议：超时 30000 ms、`ProposalTTL = 72 小时`、不阻塞会话、**从不自动删除**（`server/internal/api/sshkeys.go:177-212`、`server/internal/sshkeys/sshkeys.go:45-46`、`:737-775`、`server/internal/commandgate/gate.go:380-427`）。
- **移除命令**：按指纹精确核对 `authorized_keys` 行，拒绝符号链接，在同一文件系统且整链仅 root/执行者可写的目录建临时文件，`cp -p` 保留属主与权限，不按注释匹配（`server/internal/sshkeys/sshkeys.go:60-91`）。审批与批准后的下发见 [命令执行闸门与审批](../04-ai/command-gate.md)。
- **列表**：`GET /api/ssh-keys[?assetId=]` 对 viewer 及以上按组可见范围返回 `keys`（含 `usageStatus`、`claimStatus`、`factRef`、`holder`、`shared`、`addedBy*`、`removalApprovalId/removalStatus`）与 `hostConfigs`（非空 `AuthorizedKeysCommand` 的资产配置文本）（`server/internal/api/sshkeys.go:26-56`、`server/internal/sshkeys/sshkeys.go:778-820`、`:823-972`）。排序为在用优先、最近登录倒序，闲置时未认领优先（`server/internal/sshkeys/sshkeys.go:968-975`）。

## API

所有接口的登录、RBAC 与错误码总览见 [REST API 参考](../07-platform/api.md)；以下仅列本域端点与权限。

| 方法与路径 | 权限 | 说明 |
|---|---|---|
| `GET /api/enroll-tokens/status` | 登录用户 | 在线接入与探针能力状态（`server/internal/api/enrolltokens.go:41`） |
| `GET /api/enroll-tokens?groupId=` | 组 admin | 最近 100 条令牌，不含明文（`server/internal/api/enrolltokens.go:53-73`） |
| `POST /api/enroll-tokens` | 组 admin（sensor 需平台 admin） | `{groupId, days=7, kind=agent}` → 201 含一次性明文（`server/internal/api/enrolltokens.go:74-107`） |
| `DELETE /api/enroll-tokens/{id}` | 组 admin | 置 `revoked=true`，204（`server/internal/api/enrolltokens.go:108-128`） |
| `GET /api/enroll/{install.sh,install.ps1,sensor-install.sh,sensor-install.ps1,uninstall.sh,uninstall.ps1}` | 免登录 | 内嵌脚本（`server/internal/enroll/http.go:39-62`） |
| `GET /api/enroll/{agent,sensor,tray}/{platform}` | 免登录 | 分发目录安装包（`server/internal/enroll/http.go:63-65`） |
| `POST /api/enroll/register` | Bearer 令牌 | 接入与签证书（`server/internal/enroll/http.go:66-98`） |
| `GET /api/host-import/status` | 登录用户 | `{credentialStorage, sshEnrollment, aiParsing}`（`server/internal/api/hostimport.go:39-42`） |
| `POST /api/host-import/extract` | 组 admin | multipart `groupId`、`file` → `{document, images}`（`server/internal/api/hostimport_ai.go:35-72`） |
| `POST /api/host-import/analyze` | 组 admin | 后台 AI 提取，立即返回任务；409 同组进行中、429 繁忙、503 未配模型（`server/internal/api/hostimport_ai.go:110-157`） |
| `GET` / `DELETE /api/host-import/analyze?groupId=` | 组 admin | 读/放弃本组本人最近一次提取（`server/internal/api/hostimport_ai.go:78-109`） |
| `POST /api/host-import/confirm` | 组 admin | `{groupId, hosts, confirmed:true}` → 201 `{assetIds}`（`server/internal/api/hostimport_ai.go:158-193`） |
| `POST /api/host-import/preview` / `commit` | 组 admin | 结构化文档预览（含 `digest`）与提交（`server/internal/api/hostimport.go:43-87`） |
| `GET /api/host-import/credentials?groupId=` | 组 admin | 凭据元数据（最多 1000 条，不含密文）（`server/internal/api/hostimport.go:88-120`） |
| `DELETE /api/host-import/credentials/{id}` | 组 admin | 租约空闲才可删，204（`server/internal/api/hostimport.go:121-137`） |
| `POST /api/host-import/credentials/{id}/enroll` | 组 admin | `{fingerprint}`，显式 SSH 安装；503 未就绪、409 并发、502 未确认（`server/internal/api/hostimport.go:138-203`） |
| `GET /api/ssh-keys[?assetId=]` | viewer+（按组可见） | 钥匙观测列表与 sshd 配置（`server/internal/api/sshkeys.go:26-56`） |
| `POST /api/ssh-keys/claim` | 平台 admin | 写 `key` 事实，201；已认领 409（`server/internal/api/sshkeys.go:59-175`） |
| `POST /api/ssh-keys/{id}/propose-removal` | 组 admin | 生成/复用异步移除审批，201（`server/internal/api/sshkeys.go:178-212`） |

前端调用集中在 `web/src/api.ts`（令牌、导入、凭据、SSH 钥匙），页面入口见 [管理控制台](../07-platform/console.md)。

## 5. 失败策略、边界与已知限制

- **拿不准就拒绝**：令牌无效时不暴露后续校验；同名在线主机不可重签；已在别组的资产不能被令牌改组；AI 输出截断/缺台/凭据与原文不一致整次拒绝；OS family 认不出报错；分发目录版本变化时下载拒绝，下次重连重来。
- **证书与身份**：无证书吊销，下线主机靠 `retired_at` 在 gRPC 侧拦截，只能令牌重新接入；证书 10 年、agent 不自动续期（`server/internal/enroll/enroll.go:47-48`、`server/internal/grpcsvc/agent.go:55-58`）。
- **接入入口**：`/api/enroll/` 免登录，安全性依赖令牌与 HTTPS；安装脚本强制 HTTPS 控制台地址，明文会暴露令牌与 root（`server/internal/enroll/install.sh:9-13`）。
- **发布签名**：开源默认构建未嵌 `OPENXDR_RELEASE_PUBKEY` 时只校验哈希；server 本身不验签，拿下 server 即可换包（有公钥的构建才防得住）（`server/internal/enroll/dist.go:138`、`agent/src/upgrade.rs:20-22`）。
- **SSH 纳管**：默认关闭（`ENROLL_SSH_ENABLED=false`）；文档凭据明文发送到配置的 AI 服务，原文与模型响应不落库/日志/审计；`Import` 使用可串行化事务但无重试循环；`host_credentials` 每资产唯一；并发纳管有 3 分钟租约；脚本完成不等于在线。
- **SSH 钥匙**：仅 Linux 且需 root；首份快照只建基线，因此基线建立前已有的后门不会被报；`AuthorizedKeysCommand` 只记录文本不执行；文件移除后观测置 `present=false` 但记录保留；移除永不自动执行，必须组 admin 批准；注释字段不可信。
- **已知未验证**：`signrelease` 是否已有自动化接入 CI 发布流程、多把发布公钥的平滑轮换、真实 Linux/Windows 远程安装的端到端验收结果（以实际发布/验收环境为准）。

## 6. 源码地图

| 路径 | 职责 |
|---|---|
| `server/internal/enroll/enroll.go` | 令牌签发/校验、CSR 签证书、资产归组与在线冲突检查 |
| `server/internal/enroll/http.go` | 免登录 `/api/enroll/` 路由、注册、脚本与二进制下发 |
| `server/internal/enroll/dist.go` | 分发目录、平台映射、SHA-256 缓存、发布签名读取 |
| `server/internal/enroll/serializable.go` | 可串行化事务重试（`40001`，最多 20 次） |
| `server/internal/enroll/{install,uninstall,sensor-install}.{sh,ps1}` | 内嵌安装/卸载脚本 |
| `server/internal/api/enrolltokens.go` | 令牌管理 REST |
| `server/internal/grpcsvc/{agent,sensor_control,identity,sshkeys,tls}.go` | 注册与自动升级、身份绑定、SSH 钥匙上报、mTLS |
| `server/cmd/signrelease/main.go` | 发布密钥生成、签名、公钥输出 |
| `agent/src/enroll.rs`、`sensor/src/enroll.rs` | `enroll-request` / `enroll-apply` 与 `agent.env` / `sensor.env` |
| `agent/src/upgrade.rs`、`sensor/src/upgrade.rs` | 自动升级与发布签名校验 |
| `server/internal/hostimport/document.go` | 文档读取（文本/DOCX/XLSX/PDF/图片）与边界校验 |
| `server/internal/hostimport/parse.go` | 结构化解析（YAML/JSON/Markdown/表格）与归一化 |
| `server/internal/hostimport/analyze.go` | AI 提取、逐字校验、预览令牌与确认 |
| `server/internal/hostimport/vault.go` | `HOST_CREDENTIAL_KEY`、AES-GCM、HKDF 派生 |
| `server/internal/hostimport/service.go` | 批量导入、凭据绑定与按组取用 |
| `server/internal/hostimport/ssh.go` | 指纹钉住、主机名核对、平台脚本执行 |
| `server/internal/api/hostimport.go`、`hostimport_ai.go` | 导入、凭据、SSH 纳管与 AI 解析 REST |
| `server/internal/sshkeys/sshkeys.go` | 快照物化、基线、新钥匙告警/提议、登录交叉比对、列表 |
| `server/internal/api/sshkeys.go` | 钥匙列表、认领、移除提议 REST |
| `server/ent/schema/{enrolltoken,hostcredential,sshkey}.go` | 表结构定义 |
| `server/internal/aijob/aijob.go` | 导入解析后台任务与 1 小时保留 |
| `agent/src/collector/sshkeys.rs` | Linux 授权钥匙盘点与上报循环 |
