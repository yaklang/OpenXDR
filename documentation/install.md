# 安装

一台 Linux 服务器、一行命令。本文同时写给人和 AI agent：按顺序做，每一步都有可核对的结果。
从源码构建、全部配置项见 [部署与使用手册](deployment.md)，高可用见 [高可用部署](../deploy/ha/README.md)，主机接入细节见 [主机在线接入](02-collection/enrollment.md)，整体架构见 [系统架构总览](01-overview/architecture.md)。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[部署与使用手册](deployment.md)、[高可用部署](../deploy/ha/README.md)、[文档索引](README.md)、[CHANGELOG](../CHANGELOG.md)。

## 1. 准备

| 项 | 要求 |
|---|---|
| 系统 | Linux，x86_64 或 arm64 |
| 被纳管主机 | agent：Linux x86_64 / arm64（静态链接）、Windows x86_64；流量探针：Linux x86_64 / arm64、Windows x86_64（Windows 11 / Server 2022 及以上，基于系统 Packet Monitor，`server/internal/enroll/sensor-install.ps1:3-4`） |
| 资源 | 建议 2 核 4 GB 以上（`deploy/install/RELEASE_NOTES.md:3`）；磁盘按主机数与保留期加，事件默认保留 30 天（`RETENTION_DAYS`，`deploy/install/docker-compose.yml:102`）；脚本不校验资源 |
| Docker | `docker` 可用、守护进程在运行、带 Compose v2 的 `docker compose` 子命令（逐项检查，`deploy/install/install.sh:37-40`）。没有 Docker 可 `curl -fsSL https://get.docker.com \| sh` |
| 端口 | 80、443（Caddy 对外提供控制台 HTTPS）与 8081（server gRPC mTLS 接入）本机空闲且防火墙放行；脚本检查占用（`deploy/install/install.sh:95-104`）。server 的 8080 只在容器网络内（`server/main.go:274`） |
| 地址 | 一个被纳管主机能访问到的域名或 IP，控制台、证书与接入都用它。省略参数时脚本用 `ip -4 route get 1.1.1.1` 取本机源地址（`deploy/install/install.sh:53-58`），仍建议显式传入 |

地址决定控制台证书怎么来（`deploy/install/install.sh:61-73`）：

- **解析到公网 IPv4 的域名**：自动申请 Let's Encrypt 证书，浏览器与主机直接信任；要求公网能访问这台机器的 80 与 443。判定用 `getent ahostsv4`，解析不到或解析到私有地址都按内网处理（`deploy/install/install.sh:68-71`）。
- **内网 IP / 内网域名 / IPv6 / 解析不到的域名**：安装时生成自建 CA，Caddy 用自签服务端证书。浏览器首次访问会提示不受信任；被纳管主机要先信任这张 CA（安装结束会打印命令与 SHA256 指纹）。

可选环境变量（放在 `sudo` 后面，如 `sudo OPENXDR_DIR=/data/openxdr sh -s -- <地址>`）：

| 变量 | 默认 | 说明 |
|---|---|---|
| `OPENXDR_DIR` | `/opt/openxdr` | 安装目录（`deploy/install/install.sh:20`） |
| `OPENXDR_VERSION` | 脚本所属版本；仓库内未替换时取 `latest` | 指定版本，如 `v0.7.0`（`deploy/install/install.sh:17-19`） |
| `OPENXDR_TLS` | 按地址自动判断 | `acme` 强制 Let's Encrypt，`internal` 强制自建 CA；其它值报错（`deploy/install/install.sh:65-73`） |
| `OPENXDR_EMAIL` | 空 | Let's Encrypt 联系邮箱；格式在本地校验（`deploy/install/install.sh:74-80`） |
| `OPENXDR_BASE_URL` | GitHub Release 下载前缀 | 内网镜像 Release 附件时覆盖下载源（`deploy/install/install.sh:22`） |

## 2. 一行安装

```bash
curl -fsSL https://github.com/yaklang/OpenXDR/releases/latest/download/install.sh | sudo sh -s -- <域名或 IP>
```

发版时 Release 附件里的 `install.sh` 已把版本号钉住（`sed` 替换 `__OPENXDR_VERSION__`，`.github/workflows/release.yml:339`）。脚本流程：

| 步骤 | 做什么 | 依据 |
|---|---|---|
| 1 检查 | 需要 root；检查 Docker、Compose v2、守护进程；校验地址；检查 80 / 443 / 8081 是否被占用（OpenXDR 自己的容器不算） | `deploy/install/install.sh:37-59`、`deploy/install/install.sh:83-104` |
| 2 下载 | 下载该版本的 `docker-compose.yml` 与 `nats.conf` 到 `$OPENXDR_DIR` | `deploy/install/install.sh:107-123` |
| 3 密钥 | 生成并写入 `.env`（权限 600）：`POSTGRES_PASSWORD`（24 字节随机）、`ADMIN_PASSWORD`（12 字节随机）、`HOST_CREDENTIAL_KEY`（32 字节随机 base64）；写 `OPENXDR_HOST`、`OPENXDR_VERSION`。已有值原样保留 | `deploy/install/install.sh:125-136` |
| 4 镜像 | 拉取 `ghcr.io/yaklang/openxdr-server:<版本>` | `deploy/install/install.sh:138-149` |
| 5 证书 | 首次安装、地址变了或缺 `certs/command-signing.key` 时，用镜像内 `openxdr-gencerts` 签发 CA、server 证书与指令签名私钥；沿用已有 CA；`certs/` 属主设为 uid 10001，私钥 600 | `deploy/install/install.sh:151-158` |
| 6 最小暴露 | Caddy 只挂 `caddy-certs/`：internal 模式放 `ca.crt`、`server.crt`、`server.key`；acme 模式只放 `ca.crt`（给主机下载），不含 `ca.key` 与 `command-signing.key` | `deploy/install/install.sh:160-183` |
| 7 入口 | 生成 `Caddyfile`：acme 模式反向代理 `web:80`；internal 模式 `auto_https off` + `default_sni`，HTTPS 终止后反代 `web:80`，HTTP 只提供 `/openxdr-ca.crt` 与跳转 HTTPS；HSTS 由 Caddy 发 | `deploy/install/install.sh:185-227`、`web/nginx.conf:19-25` |
| 8 启动 | `docker compose up -d --remove-orphans`；证书或 Caddyfile 变化时重启 `server` 与 `caddy`；轮询 `server` 的 `/readyz`，最长 3 分钟（90 次 × 2 秒） | `deploy/install/install.sh:229-243` |
| 9 输出 | 打印控制台地址、admin 口令、安装目录、CA 指纹与信任命令、下一步 | `deploy/install/install.sh:245-276` |

编排文件（`deploy/install/docker-compose.yml`）的服务、端口与卷：

| 服务 | 镜像 | 对外端口 | 卷 / 挂载 | 依据 |
|---|---|---|---|---|
| `caddy` | `caddy:2.11.7-alpine` | 80、443 | `Caddyfile`、`caddy-certs/`（只读）、`caddydata` | `deploy/install/docker-compose.yml:151-163` |
| `web` | `ghcr.io/yaklang/openxdr-web:<版本>` | 无（Caddy 反代） | — | `deploy/install/docker-compose.yml:141-149` |
| `server` | `ghcr.io/yaklang/openxdr-server:<版本>` | 8081（mTLS gRPC） | `certs/`（只读）、`deception-control`、`solarisdata` | `deploy/install/docker-compose.yml:37-116` |
| `postgres` | `postgres:16-alpine` | 无 | `pgdata` | `deploy/install/docker-compose.yml:22-35` |
| `nats` | `nats:2.11-alpine` | 无 | `natsdata`、`nats.conf`（只读） | `deploy/install/docker-compose.yml:13-20` |
| `deception`（仅 `dygk` profile） | `ghcr.io/yaklang/openxdr-deception:<DYGK_VERSION>` | `127.0.0.1:18080-18179` | `deception-control`、`deception-data` | `deploy/install/docker-compose.yml:118-139` |

固定网段 `172.31.250.0/24`、server 固定地址 `172.31.250.250`（`deploy/install/docker-compose.yml:169`、`deploy/install/docker-compose.yml:114`），`TRUSTED_PROXIES` 与之一致；`web` 依赖 `server` 且 `restart: true`，单独重建 server 后控制台不会 502（`deploy/install/docker-compose.yml:146-149`）。server 镜像已内置默认规则、预设任务、时序规则与 agent / sensor 安装包（`server/Dockerfile:49-55`），在线采集端随镜像版本自动升级。

### 离线安装

目标机器不能联网时，先在一台能联网、装了 Docker 的机器上打包，再拷过去安装。

1. **打包**：下载同一 Release 的 `bundle.sh`，写明版本和目标机器的架构：

   ```bash
   sh bundle.sh v0.9.0 amd64      # ARM 服务器用 arm64
   ```

   得到 `openxdr-<版本>-linux-<架构>-offline.tar` 和它的 `.sha256`，里面是安装脚本、编排文件与全部镜像（`deploy/install/bundle.sh`）。只打架构与本机不同的包时，本机上同名镜像的标签会指到另一种架构，用完按需重新拉取。
2. **安装**：把两个文件拷到目标机器，核对后解开执行。离线时脚本推断不出本机地址，要写明域名或 IP：

   ```bash
   sha256sum -c openxdr-v0.9.0-linux-amd64-offline.tar.sha256
   tar xf openxdr-v0.9.0-linux-amd64-offline.tar
   sudo sh openxdr-v0.9.0-linux-amd64-offline/install.sh <内网 IP 或域名>
   ```

脚本发现旁边有 `images-<架构>.tar.gz` 就走离线：先按 `SHA256SUMS` 校验，架构不符或缺镜像时停下，不会转去联网（`deploy/install/install.sh:23-31`、`deploy/install/install.sh:41-52`）。升级时换新版的包再执行一遍。

- 目标机器要自己先装好 Docker 与 Compose v2，包里没有。
- 采集端安装包在 server 镜像里，添加主机不需要联网。
- AI 模型要填内网能访问的端点；没有模型时照常采集、检测和告警，只是没有 AI 研判。
- 外部情报订阅和漏洞库同步需要联网，离线时会反复记同步失败的警告，不影响其他功能。
- 可选的独立欺骗引擎镜像不在包里。

## 3. 核对

```bash
cd /opt/openxdr
docker compose ps                     # nats、postgres、server、web、caddy 都是 running
curl -fsS https://<地址>/ -o /dev/null -w '%{http_code}\n'   # internal 模式加 --cacert certs/ca.crt；应为 200
curl -fsS https://<地址>/readyz        # 返回 ready；/healthz 返回 ok
```

- `/healthz` 恒返回 `ok`；`/readyz` 检查数据库连通与事件队列就绪，未就绪返回 503（`server/main.go:1629-1636`）。
- 用 `admin` 与安装打印的口令登录。首次登录看到欢迎页与用户协议；管理员同意后进入四步引导：推理模型、资产组、接入主机、告警通知，每步都能跳过，跳过的步骤记审计（`web/src/welcome/WelcomeFlow.tsx:20`、`web/src/welcome/WelcomeFlow.tsx:254-257`、`web/src/welcome/copy.ts:30`、`server/internal/api/setup.go:124-125`）。
- 协议版本由 `server/internal/api/setup.go:15` 固定（当前 `2026-10-19`）；同意协议与结束引导只有全局 admin 能做（`server/internal/auth/auth.go:54`），读取对已登录用户开放（`server/internal/api/setup.go:54-76`）。协议同意前，其他账号看到等待页（`web/src/welcome/WelcomeFlow.tsx:331`、`web/src/welcome/copy.ts:53-54`）。
- 已有资产组或资产的实例（升级上来的）只补同意协议，不再走四步引导（`server/internal/api/setup.go:60-64`、`server/internal/api/setup.go:74`）。
- 初始化状态存在 `settings` 表 `setup` 键（`server/internal/api/setup.go:17`、`server/internal/api/setup.go:42-52`）。
- 忘了口令：`grep ADMIN_PASSWORD /opt/openxdr/.env`。`ADMIN_PASSWORD` 只在首次启动、用户表为空时用于创建 admin（`server/internal/auth/auth.go:157-181`），之后改口令请在控制台改，改 `.env` 不会改库里的口令。

## 4. 接上 AI 与主机

### AI 模型

1. 控制台「系统设置 → AI 模型」填任意 OpenAI 兼容端点、模型名与密钥（`web/src/i18n.tsx:2502`）。不填也能用检测与降噪，只是没有 AI 研判与 AI 助手。
2. 控制台保存过的项优先于环境变量，各节点读库并缓存约 15 秒，十几秒内生效、无需重启（`server/internal/aiconf/aiconf.go:2-3`、`server/internal/aiconf/aiconf.go:25`）。密钥用 `HOST_CREDENTIAL_KEY` 加密落库，缺这把钥匙时控制台不能保存密钥，只能用环境变量（`server/internal/aiconf/aiconf.go:474`）；一行安装脚本会自动生成。
3. 一行安装的编排把 `AI_BASE_URL`、`AI_MODEL`、`AI_API_KEY`、`PI_MODEL`、`PI_MAX_OUTPUT_TOKENS`、`PI_CONTEXT_WINDOW`、`AI_CONTEXT_WINDOW`、`AI_MAX_OUTPUT_TOKENS`、`AI_TIMEOUT_SECONDS`、`AI_MAX_RETRIES`、`SCHEDULE_MAX_RUNNING`、`DISPLAY_TZ`、`PI_GROUP_DAILY_TOKENS` 作为环境变量默认值透传给 server（`deploy/install/docker-compose.yml:75-93`）；`AI_MODEL` 用于研判与资产标注，`PI_MODEL` 用于 AI 助手与定时任务。
4. 自部署推理服务出现测试连接空内容、思考耗尽预算或回复截断时，在控制台「系统设置 → AI 模型 → 默认推理强度」设为 `none`（字段对应 `AI_REASONING_EFFORT`，`web/src/i18n.tsx:2725`、`server/main.go:901`）。一行安装编排未透传 `AI_REASONING_EFFORT`，在控制台设置即可；从源码 `docker compose` 可用该变量（`./docker-compose.yml:64`）。推理服务模板不认这个参数时关不掉思考，需在服务侧关闭。
5. 代理：server 默认不走环境代理（`AI_USE_ENV_PROXY=false`，`server/main.go:796`）。若自维护编排向容器注入 `HTTP_PROXY` 访问内网模型端点，设置 `NO_PROXY` 覆盖该端点，或设 `AI_USE_ENV_PROXY=true`；一行安装编排不向 server 注入代理变量（`deploy/install/docker-compose.yml:48-106`）。

### 信任 CA（仅自建 CA 模式）

在每台要纳管的主机上执行安装结束时打印的命令（`deploy/install/install.sh:256-271`）。命令先从 `http://<地址>/openxdr-ca.crt` 下载 CA，核对 SHA256 指纹，一致才装进系统信任库，不一致报错停下；`certs/ca.crt` 与指纹打印在安装输出末尾。Debian / Ubuntu、RHEL / CentOS / Rocky、Windows（管理员 PowerShell）三种写法均已给出。公网域名（acme）模式无需此步。

### 添加主机

「资产 → 添加主机」选组，复制命令到主机执行（`web/src/i18n.tsx:1825`；Linux root / Windows 管理员）：

```bash
# Linux
curl -fsSL https://<地址>/api/enroll/install.sh | sudo sh -s -- https://<地址> <接入令牌>
# Windows（管理员 PowerShell）
& ([scriptblock]::Create((irm https://<地址>/api/enroll/install.ps1))) https://<地址> <接入令牌>
```

| 机制 | 说明 | 依据 |
|---|---|---|
| 脚本与令牌 | 脚本、二进制、注册端点均免登录，注册靠 Bearer 令牌；脚本强制控制台为 HTTPS；失败时原样打印 server 给出的原因 | `server/internal/enroll/http.go:39-66`、`server/internal/enroll/install.sh:11`、`server/internal/enroll/install.ps1:7` |
| 令牌 | 按组签发、默认 7 天、最长 30 天、可撤销；agent 令牌组 admin 可签，流量探针令牌只有平台 admin 能签；令牌分用途，互不通用 | `server/internal/api/enrolltokens.go:37-39`、`server/internal/api/enrolltokens.go:84-95`、`server/internal/enroll/enroll.go:45`、`server/internal/enroll/enroll.go:60-68` |
| 身份 | 私钥在主机本机生成，server 只签 CSR；证书 CN 为 `host:<主机名>`（agent）或 `sensor:<主机名>`（探针），有效期 10 年 | `server/internal/enroll/enroll.go:66-68`、`server/internal/enroll/enroll.go:48` |
| 落盘 | Linux：`/etc/openxdr/`（700）、`/usr/local/bin/openxdr-agent`、systemd 单元 `openxdr-agent.service`（`Restart=always`、`StartLimitIntervalSec=0`、`NoNewPrivileges`）；Windows：`C:\ProgramData\OpenXDR\`（仅 SYSTEM 与管理员）、SYSTEM 计划任务 `OpenXDR Agent`，开机启动 + 每分钟看门狗 | `server/internal/enroll/install.sh:14-16`、`server/internal/enroll/install.sh:75-95`、`server/internal/enroll/install.ps1:16-24`、`server/internal/enroll/install.ps1:78-87` |
| 卸载脚本 | 安装时留一份在本地（Linux `/usr/local/bin/openxdr-agent-uninstall`，Windows `uninstall.ps1`）；桌面主机顺带装只读托盘 | `server/internal/enroll/install.sh:54-73`、`server/internal/enroll/install.ps1:56-76` |
| 自动升级 | server 镜像自带 `AGENT_DIST_DIR` 安装包；在线 agent 按哈希收敛到分发版本，新版先自检再替换，旧版留作 `.prev` | `server/Dockerfile:53-55`、`agent/src/upgrade.rs:1-4`、`agent/src/upgrade.rs:190-211` |
| 启用条件 | 配了 `ENROLL_GRPC_URL`；开了 mTLS 还需 `TLS_CA_KEY_FILE`；镜像里没有安装包时控制台提示原因 | `server/internal/enroll/enroll.go:88-111`、`server/internal/api/enrolltokens.go:41-48` |
| 常见拒绝 | 令牌无效/过期/撤销 401；已有在线 agent、已在其他组、已登记但无组 409；用途不符 403；主机名不合法 400 | `server/internal/enroll/http.go:74-87`、`server/internal/enroll/enroll.go:52-58` |
| 日志 | Linux：`journalctl -u openxdr-agent`；Windows：`C:\ProgramData\OpenXDR\logs\agent.log`，每行 UTC 时间与 pid，10 MiB 滚动留 5 份 | `agent/src/log.rs:5-7`、`agent/src/log.rs:20-22` |

### 旧 Linux 内核的采集检查

Linux Agent 的 systemd 单元设置 `LimitMEMLOCK=134217728`（128 MiB 上限，不是预分配内存，`server/internal/enroll/install.sh:91`）；Agent 进程在首次加载 eBPF 前也会主动把 `RLIMIT_MEMLOCK` 抬到 128 MiB，兼容二进制热升级的存量主机（`agent/src/collector/linux.rs:230-256`）。
旧内核（5.11 之前）的 eBPF map 计入锁定内存，默认 64 KiB 可能不足，map 创建失败会退回 netlink。
若宿主机或容器安全策略限制了 `CAP_SYS_RESOURCE`，可在 `systemctl edit openxdr-agent` 的 `[Service]` 中设置 `LimitMEMLOCK=134217728`，执行 `systemctl daemon-reload` 与 `systemctl restart openxdr-agent`，再核对控制台采集能力、事件与缓存回执。
不要仅凭服务 running 判断 eBPF 已启用。旧内核缺少 fanotify 名字报告时仍降级为 inotify，提高 memlock 不能消除该限制。

## 放一台流量探针（可选）

在公网入口（反代网关）上或交换机镜像口旁放一台 sensor，就能看到只握手不发请求的扫描、TLS 指纹（JA3 / JA3S）、证书与明文 HTTP 头。sensor 只出会话元数据，不存报文（`deploy/install/RELEASE_NOTES.md:31-32`）。

1. **签发命令**：平台管理员在「资产 → 添加主机」切到「流量探针」，选组（探针所在主机归入这个组），填抓包网卡后生成命令（`web/src/i18n.tsx:1844-1845`）。探针令牌只有平台管理员能签：探针看到的会话按地址归到任何组的资产上（`server/internal/api/enrolltokens.go:37-39`、`server/internal/api/enrolltokens.go:93-95`）。
2. **选网卡**：Linux 命令末尾是抓包网卡名。不知道填哪块就先不带网卡执行一次，脚本列出本机网卡（名称、状态、地址）后退出（`server/internal/enroll/sensor-install.sh:32-36`）；网卡名会校验字符、长度与 `/sys/class/net/<名>` 是否存在（`server/internal/enroll/sensor-install.sh:38-45`）。

   ```bash
   curl -fsSL https://<地址>/api/enroll/sensor-install.sh | sudo sh -s -- https://<地址> <令牌>            # 只列网卡
   curl -fsSL https://<地址>/api/enroll/sensor-install.sh | sudo sh -s -- https://<地址> <令牌> <网卡名>   # 安装
   ```

   Windows（Windows 11 / Server 2022 及以上，Packet Monitor；不指定网卡则抓所有网卡，指定时填网卡名或描述片段；安装前先确认系统支持）：

   ```powershell
   & ([scriptblock]::Create((irm https://<地址>/api/enroll/sensor-install.ps1))) https://<地址> <令牌> [网卡]
   ```

   反代网关上抓它的公网口；镜像口场景抓接镜像流量的那块网卡。
3. **核对**：`systemctl status openxdr-sensor` 为 running；控制台资产列表里这台主机的来源有 `sensor` 标签，资产详情「流量探针」卡片显示抓包状态「已启用」、包/秒与会话/分钟在动（`web/src/i18n.tsx:1853-1854`、`web/src/i18n.tsx:299-304`）。抓包降级、不可用或探针失联走「主机采集异常」通知（`server/internal/liveness/health.go:246`）。

与 agent 同一套机制：私钥在本机生成，证书 CN 为 `sensor:<主机名>`，只能进探针通道；安装包同样内置在 server 镜像里，升级 OpenXDR 后在线探针按哈希自动升级（失败继续跑旧版，旧版留作 `openxdr-sensor.prev`，`server/internal/enroll/sensor-install.sh:5`）。同一台主机可同时装 agent 与 sensor，两者共用 `/etc/openxdr`，配置分别是 `agent.env` 与 `sensor.env`（`server/internal/enroll/sensor-install.sh:16`、`server/internal/enroll/uninstall.sh:47-56`）。

## 5. 升级、备份与卸载

- **升级**：再执行一遍安装命令（已有的口令、密钥与 CA 保留不动，`deploy/install/install.sh:8`），或改 `.env` 的 `OPENXDR_VERSION` 后 `docker compose pull && docker compose up -d`（离线环境见[离线安装](#离线安装)，`deploy/install/install.sh:280`、`deploy/install/docker-compose.yml:3`）。0.x 版本升级前看 [CHANGELOG](../CHANGELOG.md)；v0.7.0 起 AI 会话、任务看板与大产物存在 `solarisdata` 卷（`CHANGELOG.md:82`、`deploy/install/docker-compose.yml:110`），一行安装已带，手动维护编排的部署须补该卷，否则重建容器丢会话。
- **备份**：`.env`、`certs/` 与数据库：`docker compose exec -T postgres pg_dump -U openxdr openxdr > openxdr.sql`。`.env` 里的 `HOST_CREDENTIAL_KEY` 丢了，库里加密的主机凭据与模型密钥就解不开（`deploy/install/docker-compose.yml:57-58`）；`certs/command-signing.key` 换了，agent 首次注册固定公钥后全网指令都会被拒；`certs/ca.key` 用于在线签发主机证书（`deploy/install/docker-compose.yml:63-65`）。命名卷 `pgdata`、`natsdata`、`solarisdata`、`caddydata` 等见 `deploy/install/docker-compose.yml:172-177`。
- **HA 备份**：节点外逻辑备份与恢复验收见 [高可用部署的备份与恢复](../deploy/ha/backup-recovery.md) 与 `deploy/ha/backup.py`；脚本导出角色、运行时配置与数据库（`deploy/ha/backup.py:55-65`），不含 NATS 队列、其他节点独有配置，也不含 `solarisdata` 卷（以脚本文件清单为准，`deploy/ha/backup.py:56-61`）。
- **卸载服务端**：`cd /opt/openxdr && docker compose down -v`（`-v` 会删掉全部数据卷），再删目录。
- **卸载主机上的 agent**：
  - **平台连得上**：组管理员在资产详情点「卸载 agent」并填写原因（`POST /api/assets/{id}/uninstall`，`server/internal/api/api.go:187`、`server/internal/api/assetuninstall.go:16-20`）。平台记着生效中的自主响应处置时拒绝（`server/internal/api/assetuninstall.go:42-51`）；需要 `RESPONSE_ENABLED=true`（编排默认 `false`，`deploy/install/docker-compose.yml:94`、`server/internal/response/hub.go:62-66`）。平台下发签名指令，agent 回执成功后自动下线，不产生「agent 被卸载」告警（`server/internal/response/hub.go:593-594`）。旧版 agent 收到卸载指令会回执失败，需先升级（`CHANGELOG.md:164`）。
  - **平台连不上**：先在控制台把这台主机下线，否则平台会按 agent 被卸载告警（`server/internal/enroll/uninstall.sh:4`）。再在主机执行本地卸载脚本：Linux `sudo sh /usr/local/bin/openxdr-agent-uninstall`，Windows 管理员 PowerShell `& "$env:ProgramData\OpenXDR\uninstall.ps1"`。较早安装的主机没有这份脚本，可从控制台下载：`curl -fsSL https://<地址>/api/enroll/uninstall.sh | sudo sh`，或 `& ([scriptblock]::Create((irm https://<地址>/api/enroll/uninstall.ps1)))`（`server/internal/enroll/http.go:55-61`）。
  - **还有处置在生效时拒绝卸载**：主机隔离、网络封锁、执行拦截，或隔离区里还有文件，卸载等于悄悄撤掉这些处置（`server/internal/enroll/uninstall.sh:24`、`server/internal/enroll/uninstall.ps1:22-31`）。本机脚本加 `--force`（Windows 为 `-Force`）放弃网络封锁与隔离文件：Linux 一并删 `openxdr_isolation` / `openxdr_block` nft 表（`server/internal/enroll/uninstall.sh:36-40`），Windows 删 `OpenXDR Block` 防火墙组（`server/internal/enroll/uninstall.ps1:39-41`）；Windows 的主机隔离与执行拦截只有 agent 撤得掉，`-Force` 也不跳过（`server/internal/enroll/uninstall.ps1:7`）。
  - **只删 agent 自己的东西**：同一主机上的探针（`sensor.env` 与它的证书）不受影响（`server/internal/enroll/uninstall.sh:47-56`、`server/internal/enroll/uninstall.ps1:46-55`）。要重新接入，再执行一次安装命令即可。

## 6. 常见问题

| 现象 | 处理 |
|---|---|
| 端口被占用 | 停掉占用 80 / 443 / 8081 的服务，或换一台机器；OpenXDR 自己占用的不算（`deploy/install/install.sh:102`）。没有 `ss` / `netstat` 时脚本跳过检查，冲突由 Docker 启动报错（`deploy/install/install.sh:98-101`） |
| Let's Encrypt 申请失败 | 确认域名解析到本机公网 IPv4、公网能访问 80 与 443；内网环境改用 `OPENXDR_TLS=internal` |
| 主机上执行安装命令报证书错误 | 自建 CA 模式下主机还没信任 CA，见「信任 CA」 |
| agent 连不上 | 主机到 `<地址>:8081` 的网络与防火墙；`docker compose logs server` 看拒绝原因 |
| 处置时提示「响应能力未启用」 | 处置功能默认关闭。在 `.env` 加 `RESPONSE_ENABLED=true` 后 `docker compose up -d server`；签名私钥 `certs/command-signing.key` 一行安装已生成。隔离主机还要配 `ISOLATION_ALLOW`（含 server 的 `<地址>:8081`），见 [部署与使用手册](deployment.md#5-响应处置)（`deploy/install/docker-compose.yml:94-96`） |
| 控制台登录被拒（403） | 自建反代改写 `Host` 且控制台走明文 HTTP 时，把控制台来源写进 `.env` 的 `TRUSTED_ORIGINS`（逗号分隔）后重建 server（`deploy/install/docker-compose.yml:68-69`、`CHANGELOG.md:144`） |
| 探针安装报「令牌用途不符」 | 用了 agent 令牌装探针（或反过来）；在「添加主机」里切到对应类型重新生成（`server/internal/enroll/enroll.go:57`） |
| 探针抓包状态「不可用」或一直没状态 | `journalctl -u openxdr-sensor` 看原因；常见是网卡名写错或网卡没起来，改 `/etc/systemd/system/openxdr-sensor.service` 的 `SENSOR_IFACE`（`server/internal/enroll/sensor-install.sh:92`）或重新执行安装命令；Windows 看 `openxdr-sensor` 计划任务与 `C:\ProgramData\OpenXDR\sensor.env`（`server/internal/enroll/sensor-install.ps1:68`） |
| Windows agent 不在线或采集异常 | 看 `C:\ProgramData\OpenXDR\logs\agent.log`（UTC 与 pid，10 MiB 滚动留 5 份，需管理员，`agent/src/log.rs:5-7`）；Linux 用 `journalctl -u openxdr-agent` |
| Windows agent 自动升级后好几分钟才回来 | 旧版安装脚本每 5 分钟才检查一次进程（`CHANGELOG.md:820-821`）；重新执行安装命令（新脚本为每分钟检查，`server/internal/enroll/install.ps1:81`），或管理员 PowerShell 执行 `$t = Get-ScheduledTask 'OpenXDR Agent'; ($t.Triggers \| ? { $_.Repetition.Interval }).Repetition.Interval = 'PT1M'; Set-ScheduledTask -InputObject $t` |
| 报告 PDF 下载返回 503「未找到 Chromium」 | server 镜像已内置 chromium、中文字体与 poppler（`server/Dockerfile:36-40`）；自建镜像或裸机运行时安装 Chromium 或用 `CHROMIUM_PATH` 指定路径（默认 `chromium`，`server/main.go:1424`、`server/internal/api/reportrender.go:52-53`）。HTML 预览不受影响 |
| 内网推理端点被代理转发或测试连接失败 | 见「AI 模型」第 5 条：设置 `NO_PROXY` 或 `AI_USE_ENV_PROXY=true`；模型端点连通性用控制台「测试连接」核对 |
| 拉镜像慢或失败 | 给 Docker 配镜像加速或代理；镜像在 `ghcr.io/yaklang/` 下（`deploy/install/RELEASE_NOTES.md:35`） |

## 7. 可选组件与附加配置

### 队列持久确认

安装脚本同时下载该 Release 的 `nats.conf`，编排将其只读挂载给 NATS（`deploy/install/install.sh:111-122`、`deploy/install/docker-compose.yml:20`）。配置包含 4 MiB 消息上限、`max_file_store: 20GB`（与默认 `QUEUE_MAX_BYTES_GB=20` 对齐，避免未设上限时 NATS 按所在分区空闲空间的 75% 重算而在同盘 PostgreSQL 增长或小盘部署时拒绝恢复事件流）与 `sync_interval: 1s`（每秒落盘，断电最多丢 1 秒已确认事件，`deploy/nats.conf:1-12`）；升级时 `nats.conf` 有变化，脚本会重启 nats 与 server 使其生效（`deploy/install/install.sh:118-121`）。手动安装也需下载同版本配置，不能退回只带 `--jetstream` 的默认启动方式。宿主机磁盘较小时，可在首次启动前在 `.env` 调小 `QUEUE_MAX_BYTES_GB` 与 `RETENTION_DAYS`；启动报 `JetStream 初始化失败`（`insufficient storage resources available`）多是旧版 `nats.conf` 未设 `max_file_store`，换新版配置并重启 `nats` 即可。分片、副本与故障恢复见 [队列、集群与可观测性](07-platform/cluster.md)。

### 独立欺骗引擎

DYGK 使用同一份 `.env` 和主启动命令：在 `.env` 设置 `COMPOSE_PROFILES=dygk` 后继续 `docker compose up -d`（`deploy/install/docker-compose.yml:119`）。平台自动识别版本、下发配置并签发运行身份；可用 `DYGK_VERSION` 独立锁定引擎镜像，默认只把 `18080-18179` 绑到宿主回环，需要对外时设 `DYGK_BIND_IP`、`DYGK_PORT_RANGE`（`deploy/install/docker-compose.yml:120-133`）。状态和控制通道使用命名卷。使用与回退见 [独立欺骗引擎运行包](../integrations/dygk/README.md)。

自行构建引擎镜像时，源码来源在 `.env` 选择：默认 `DYGK_SOURCE=local`，显式设 `remote` 才拉远端，缺失源码不会自动回退（`./docker-compose.yml:169`、`integrations/dygk/README.md:57`）；预构建镜像运行时无需这些构建选项。

### 情报订阅

内置的 Feodo Tracker 与 Emerging Threats 免密钥、默认开启。需要密钥的源（如 abuse.ch ThreatFox、URLhaus）在「威胁情报 → 添加订阅」填入带密钥的下载地址自行接入（需 `HOST_CREDENTIAL_KEY`，`web/src/pages/IntelPage.tsx:120`），地址写法见 [部署、使用与配置](deployment.md)。微步 Key 为 `THREATBOOK_API_KEY`，默认限速 `THREATBOOK_PER_MINUTE=5`、`THREATBOOK_PER_DAY=100`（`deploy/install/docker-compose.yml:53-55`、`server/main.go:367`）。不要把密钥或含密钥的下载链接提交到仓库；添加后在「威胁情报」看该源的最近成功时间与条目数验收。

### 可选 Syslog 接入

默认安装不开放 Syslog。需要时在安装目录下载与当前版本一致的 `docker-compose.syslog.yml`（Release 附件，`.github/workflows/release.yml:340`），执行：

```bash
docker compose -f docker-compose.yml -f docker-compose.syslog.yml up -d
```

该编排启用 `SYSLOG_ADDR=:5514`（容器以非 root uid 10001 运行，监听不了 1024 以下端口，`server/Dockerfile:40`、`server/Dockerfile:56`），宿主机把 TCP / UDP 514 映射到容器 5514；514 被本机 rsyslog 占用时在 `.env` 设 `SYSLOG_PORT` 改宿主机端口（`deploy/install/docker-compose.syslog.yml:2-11`）。受信转发器用 `.env` 的 `SYSLOG_TRUSTED_RELAYS` 配置（逗号分隔 IP/CIDR，格式不对 server 拒绝启动，`server/main.go:1285-1287`）。升级和日常重建时保持两个 `-f` 参数。旧版默认映射宿主机 1514，升级后把转发设备改指 514，或写 `SYSLOG_PORT=1514` 保持原端口。协议、rsyslog 示例与限制见 [日志接入](deployment.md#日志接入)。

## 8. 给 AI agent 的说明

如果你是替用户安装 OpenXDR 的 AI agent，请：

1. 先只读地检查环境：系统与架构、`docker compose version`、80 / 443 / 8081 是否被占用、磁盘与内存。缺 Docker 时**先问用户**是否允许安装。
2. **问用户**控制台用哪个域名或 IP，并说明公网域名与内网地址在证书上的区别（见第 1 节）。不要自己猜一个地址。
3. 执行第 2 节安装命令，完整保留输出。失败时按第 6 节排查，不要关闭防火墙、不要改与 OpenXDR 无关的系统配置。
4. 按第 3 节核对，全部通过后向用户报告：控制台地址、admin 口令、自建 CA 时被纳管主机要执行的信任命令与 SHA256 指纹，以及第 4 节的后续步骤。
5. `.env` 里除 admin 口令外的内容（数据库口令、`HOST_CREDENTIAL_KEY`）不要输出到对话里，提醒用户备份即可。
6. 替用户装流量探针时：Linux 先不带网卡执行一次安装命令拿到网卡列表，**问用户**抓哪块网卡，不要自己挑；装完按「放一台流量探针」核对，并把抓包状态原样告诉用户。

可直接复制给 AI agent 的提示词（中文，与 [README](../README.md) 一致）：

```text
请在这台服务器上安装 OpenXDR，严格按照 https://github.com/yaklang/OpenXDR/blob/master/documentation/install.md 操作：
先检查环境并问我控制台用哪个域名或 IP，再执行安装，最后把控制台地址、admin 口令，以及被纳管主机信任 CA 的命令告诉我。
```

English prompt（与 [README.en](../README.en.md) 及 `deploy/install/RELEASE_NOTES.md:20` 一致）：

```text
Install OpenXDR on this server, strictly following https://github.com/yaklang/OpenXDR/blob/master/documentation/install.md:
check the environment first and ask me which domain or IP the console should use, then install, and finally tell me the console URL, the admin password, and the command for enrolled hosts to trust the CA.
```

## 9. 失败策略、边界与限制

- 脚本全程 `set -eu`，前置检查失败即停（`deploy/install/install.sh:15`）；地址、`OPENXDR_TLS`、`OPENXDR_EMAIL` 在本地校验，非法即退出（`deploy/install/install.sh:59-80`）。重复执行是升级：已有口令、密钥与 CA 保留，只在首次安装、地址变化或缺指令签名私钥时重签服务端证书（`deploy/install/install.sh:151-158`）。
- 端口检查依赖 `ss` 或 `netstat`，都没有时跳过并提示（`deploy/install/install.sh:82-101`）；自建 CA 浏览器首次访问必报不受信任，主机未信任 CA 前无法接入。
- Let's Encrypt 依赖公网可达 80 / 443；判定只用 IPv4 解析（`getent ahostsv4`），只有 AAAA 记录或内网域名会落到自建 CA。
- 安装编排只给 server 暴露 8081；PostgreSQL、NATS 不对外。`nats.conf` 必须与版本一起下载并挂载，否则断电可能丢更多已确认事件（`deploy/nats.conf:1-12`）。
- 一行安装与离线包都不含 Syslog、DYGK、外部备份、HA；这些是可选组件或另行部署（见第 7 节与 [高可用部署](../deploy/ha/README.md)）。
- 采集端证书有效期 10 年（`server/internal/enroll/enroll.go:48`）；agent / sensor 自动升级任一环节失败都保留旧版继续运行（`.prev`），下次重连再试（`agent/src/upgrade.rs:1-5`、`sensor/src/upgrade.rs:1-5`）。
- 卸载 agent 时若平台仍记着生效处置会被拒；本机脚本的 `--force` 只覆盖部分处置，Windows 的主机隔离与执行拦截仍需先在控制台解除（`server/internal/enroll/uninstall.ps1:7`）。
- `ADMIN_PASSWORD`、`HOST_CREDENTIAL_KEY` 只在首次生成后写进 `.env`；改 `.env` 的 `ADMIN_PASSWORD` 不会改已有 admin 口令（`server/internal/auth/auth.go:159-181`）。

## 10. 源码地图

| 路径 | 职责 |
|---|---|
| `deploy/install/install.sh` | 一行安装与升级：环境/端口检查、密钥、证书、Caddyfile、启动与就绪等待 |
| `deploy/install/docker-compose.yml` | 单机编排：nats、postgres、server、web、caddy、可选 deception；固定网段与命名卷 |
| `deploy/install/docker-compose.syslog.yml` | 可选 Syslog 接入覆盖编排（`SYSLOG_ADDR=:5514`、宿主机端口映射） |
| `deploy/nats.conf` | JetStream 配置：4 MiB 消息上限、`max_file_store: 20GB`、`sync_interval: 1s` |
| `deploy/install/RELEASE_NOTES.md` | Release 说明模板：安装命令、AI 提示词、附件与镜像清单 |
| `.github/workflows/release.yml` | 发版：注入版本号、打包安装脚本/编排/安装包、生成 `SHA256SUMS` 与 Release |
| `server/internal/enroll/` | 在线接入：令牌、CSR 签发、`install.sh/ps1`、`sensor-install.sh/ps1`、`uninstall.sh/ps1`、分发目录 |
| `server/internal/api/enrolltokens.go` | 接入令牌 API：签发、列表、撤销、用途与平台 admin 限制 |
| `server/internal/api/setup.go` | 用户协议与首次引导状态（`settings` 表 `setup` 键） |
| `server/internal/api/assetuninstall.go` | 平台下发卸载 agent：组 admin、原因、处置检查、审计 |
| `server/internal/auth/auth.go` | 首次启动创建 admin（`ADMIN_PASSWORD`）、登录与 RBAC 门槛 |
| `server/internal/hostimport/vault.go` | `HOST_CREDENTIAL_KEY` 校验（base64 32 字节）与加密封装 |
| `server/internal/aiconf/aiconf.go` | 控制台 AI / 情报配置、环境变量优先级、加密与缓存刷新 |
| `server/internal/report/report.go` | 报告 PDF 渲染（headless Chromium）与 `ErrNoChromium` |
| `server/internal/response/hub.go` | 响应指令下发与卸载回执后的自动下线 |
| `server/internal/liveness/health.go` | 采集异常与探针健康通知 |
| `server/Dockerfile` | server 镜像：内置规则、预设任务、时序规则、agent/sensor 安装包、Chromium/字体/poppler、uid 10001 |
| `web/src/welcome/WelcomeFlow.tsx`、`web/src/welcome/copy.ts` | 欢迎页、用户协议、四步引导与等待页 |
| `web/nginx.conf` | 控制台静态资源、安全头与 API 反代 |
| `agent/src/collector/linux.rs`、`agent/src/log.rs`、`agent/src/upgrade.rs` | eBPF memlock 抬升、Windows 日志滚动、自动升级与 `.prev` |
| `deploy/ha/backup.py`、`deploy/ha/backup-recovery.md` | HA 节点外逻辑备份与隔离恢复验收 |
| `docker-compose.yml` | 从源码构建的本地编排（含 `DYGK_SOURCE` 与 AI 环境变量默认值） |

?????????? `client.crt` ? Agent ????????????????????????????????
