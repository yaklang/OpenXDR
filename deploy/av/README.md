# 集中扫描节点（AV Scanner）

`deploy/av/` 是 OpenXDR 的集中扫描节点：一个 Docker 镜像内打包 **ClamAV**（`clamd` + `clamdscan` + `freshclam`）、**YARA** 与 Go 适配器 **`server/cmd/avscanner`**。它定时从平台拉取自定义规则，接受运维侧 `POST /scan` 请求，扫描共享目录或集中存放的文件，计算 SHA-256 与 TLSH，并把结果作为 AV 事件上报平台 `/api/integration/v1/av/events`。

- 用途：对**集中/共享目录**（NFS、Samba、备份目录、样本区）做批量或按需扫描，把恶意/可疑/干净结论汇入平台，配合平台的三层文件检测（哈希 IOC、ClamAV/YARA 内容检测、行为兜底）与人工/AI 确认后写入 IOC。
- 与终端 agent 的 `scan_file` 指令区分：`scan_file` 由平台下发给终端 agent，在**终端本机**计算哈希并可选调用本机 `clamdscan`/`yara`；扫描节点用于**扫描节点能看到的文件**，不需要终端 agent，也不需要 `scan_file` 指令。
- 不保存样本：节点只在本地读取被扫描文件并计算哈希/扫描，不把文件内容上传到平台；事件只携带路径、哈希与判定。

## 前置：在控制台创建集成

1. 以全局管理员登录控制台 →「系统集成」→ 新建集成。
2. Scope 勾选 **`av:write`**；授权组**恰好选择一个组**（`av:write` 的集成只能授权一个组，事件与规则归属该组）。
3. 启用集成并签发 Token（`oxi_…`，仅显示一次），写入 `.env` 的 `OPENXDR_TOKEN`。
4. 可选：另取一个至少 16 字符的随机串写入 `AV_KEY`，作为运维调用 `POST /scan` 的 Bearer 共享密钥（如 `openssl rand -hex 24`）。不配置 `AV_KEY` 时 `/scan` 返回 503，但后台规则同步仍运行。

## 一键构建与启动

```bash
cp deploy/av/.env.example deploy/av/.env
# 编辑 deploy/av/.env：填 OPENXDR_URL、OPENXDR_TOKEN、AV_KEY 等
docker compose -f deploy/av/docker-compose.yml --env-file deploy/av/.env up -d --build
```

- 构建上下文是**仓库根目录**（`deploy/av/docker-compose.yml` 里 `context: ../..`），因为需要编译 `server/cmd/avscanner` 且 `go.mod` 在 `server/`。
- 首次启动 `entrypoint.sh` 会先跑 `freshclam` 拉取 ClamAV 官方库（失败最多重试 3 次、每次间隔 5 秒；已有库则跳过阻塞等待），再启动 `clamd` 并轮询 `/run/clamav/clamd.ctl` 最多 60 秒，最后 `exec avscanner`。
- 默认只把 8095 绑定到宿主机回环 `127.0.0.1`；需要让内网其他机器调用时设置 `AV_BIND=0.0.0.0` 或前置反向代理。
- 扫描节点是**可选独立编排**，不默认加入 `deploy/install/docker-compose.yml`；可在同一台主机或单独主机运行，只要能访问 server 的 8080/443。
- 查看状态：`docker compose -f deploy/av/docker-compose.yml ps`；日志：`docker compose -f deploy/av/docker-compose.yml logs -f avscanner`。

## 规则来源（双通道）

| 引擎 | 自动/上游通道 | 平台自定义通道（`/api/av/rules`） |
|---|---|---|
| ClamAV | `freshclam` 定时拉官方库到 `CLAMAV_DB_DIR`（默认 `AV_RULES_DIR/clamav`；`AV_AUTO_UPDATE_CLAMAV`、`FRESHCLAM_INTERVAL_SECONDS`、`CLAMAV_MIRROR`） | 平台规则写入同一 `CLAMAV_DB_DIR/<name>.ndb` 或 `.ldb`（`name` 以 `.ldb` 结尾保持逻辑签名，否则 `.ndb`）；写前用 `clamscan` 只加载这一个文件校验，坏规则保留旧版本；写完后执行 `clamdscan --reload`，删除平台已移除的旧文件（只清 `.ndb`/`.ldb` 与自己的 `.openxdr.tmp`，不碰官方库与 freshclam 下载中的文件） |
| YARA | `YARA_UPSTREAM_URLS` 列出的 URL 定时 GET（HTTPS/HTTP，单文件 ≤1 MiB，支持 ETag），写前用 `yara -w <tmpfile> /dev/null` 编译校验（坏规则保留旧文件、不更新 ETag，下一轮重试），按 sha256 变化原子写入 `YARA_RULES_DIR/<name>.yar` | 平台规则写入 `AV_RULES_DIR/yara/<name>.yar`（`name` 已以 `.yar` 结尾保持原名）；写前同样编译校验，失败保留旧版本 |

- 平台规则由控制台「系统设置 → AV 规则」（或管理员 API `/api/av/rules`）维护；节点按 `RULES_POLL_SECONDS` 轮询 `GET /api/integration/v1/av/rules`（响应上限 8 MiB，与服务端启用规则总内容 ≤4 MiB 上限对齐；服务端超限返回 503），比较 `engine+name+version+sha256`，只下发有变化的规则。
- `clamd.conf` 与 `freshclam.conf` 的 `DatabaseDirectory` 都指向 `CLAMAV_DB_DIR`（默认 `AV_RULES_DIR/clamav`，entrypoint 替换占位符）：ClamAV 只有一个签名目录，所以官方库与平台自定义 `.ndb`/`.ldb` 同放一处；YARA 扫描时传入 `AV_RULES_DIR/yara` 与 `YARA_RULES_DIR` 里的全部 `.yar` 文件（yara 不接受目录），同名规则由命名空间隔开。
- 所有写入先写同目录 `.tmp` 再 rename；每个引擎在 `/healthz` 记录 `{version, sha256, updatedAt, error}`，平台同步失败另记 `syncError`。
- `YARA_UPSTREAM_URLS` 为空时只使用平台 YARA 规则；上游规则名按 URL 末段推导并净化（同名不同源追加摘要避免覆盖）。

## 扫描调用

```bash
curl -X POST "http://127.0.0.1:8095/scan" \
  -H "Authorization: Bearer $AV_KEY" \
  -H "Content-Type: application/json" \
  -d '{"path":"/data/share/payload.bin","asset":{"hostname":"fileserver-01","ip":"10.0.0.21"}}'
```

请求字段（body ≤16 KiB）：

| 字段 | 说明 |
|---|---|
| `path` | 必填；绝对、规范路径（`path.Clean` 等于自身）、无 NUL/换行、≤4096 字节；必须是普通文件（拒绝目录、符号链接，以及 `/proc` `/sys` `/dev` `/run` 前缀） |
| `asset` | 可选 `{hostname, ip}`（主机名截断到 253 字节）；用于平台把事件归属到资产，缺省时平台按路径/哈希仍可记录事件 |
| `report` | 默认 `true`；`false` 只扫描不向平台上报（返回 `reportStatus: "skipped"`） |

执行与返回：

- 计算 SHA-256 与 TLSH（64 KiB 缓冲流式读取，不整文件读入内存；`<50` 字节或 TLSH 退化时 `tlsh` 为空；文件 >128 MiB 跳过哈希并标 `hashSkipped: true`，仍扫描）。
- 文件只打开一次，哈希与两个扫描器都读这个句柄。运行 `clamdscan --no-summary --fdpass -`（把打开的文件交给 clamd，`clamav` 用户读不了的文件也能扫；退出码 0 clean / 1 malicious / 2 error，命中行 `...: <Signature> FOUND` 取签名）与 `yara -w <规则文件...> <文件>`（有 `.yar` 规则才跑；退出码非 0 是规则或文件出错，记 error；0 时有命中行为 malicious，没有输出为 clean）。超时 `SCAN_TIMEOUT_SECONDS`。
- 判定优先级：有 `malicious` → `malicious`，有 `suspicious` → `suspicious`，全部 clean → `clean`，没有可用扫描器 → `unknown`（主引擎 `none`）；没有命中但扫描不完整也是 `unknown`：有扫描器出错或超时、扫描期间文件被修改或替换、文件超过 128 MiB（clamd 不扫描也回 OK）、平台规则没有全部生效（没同步过、有规则没通过校验、clamd 没重载成功；重载失败每轮重试）；`detail` 列出各引擎结果，`clamdscan`/`yara` 不存在时降级并注明。
- 构建事件：`eventId=<AV_EVENT_ID_PREFIX 或主机名>:<sha256 或 nohash>:<verdict>:<签名摘要 8 字节 hex 或 nosig>:<RFC3339Nano 时间戳>:<path>`（超过平台 256 字节上限时路径改用 16 位 SHA-256 摘要，仍保持确定性）——同一文件重扫、结论/签名变化或扫描时间不同得到新 ID，与平台 `events` 主键 `(id, ts)` 语义一致；重传同一事件（ID 不变）幂等。`timestamp` 为 UTC RFC3339Nano，`engine` 取最高优先级命中的引擎（全 clean 时有 ClamAV 用 `clamav`），`scanner="avscanner/1.0"`。
- `report: true` 时 POST 到 `/api/integration/v1/av/events`（15 秒超时），**202** 视为成功。返回 200 JSON `{event, reported, reportStatus, reportError, hashSkipped}`；`verdict: unknown`（无可用扫描器或没扫完整）时不上报（`reportStatus: "skipped"` 并在 `reportError` 说明），因为平台只接受 `malicious` / `suspicious` / `clean`；上报失败仍返回 200，`reported: false` 且 `reportError` 给出原因，调用方可原样重试（`eventId` 稳定，服务端按幂等处理）。
- 并发：同时最多 `AV_MAX_CONCURRENT_SCANS`（默认 2）个扫描，超出返回 503「扫描并发已满，请稍后重试」。
- 状态码：认证失败 401；`AV_KEY` 未配置 503；并发已满 503；路径/请求/文件错误 400；未知路由或方法 404/405。

## 健康检查

```bash
curl -s http://127.0.0.1:8095/healthz
```

返回 200：`{ok: true, clamav: {version, sha256, updatedAt, error}, yara: {...}, lastSyncAt, syncError?, upstream: {sources: [{url, name, sha256, updatedAt, error}], lastSyncAt}}`。`ok` 表示进程存活；各引擎的 `error` 与 `upstream.sources[].error` 反映最近一次同步/拉取问题（失败会保留旧规则文件）。容器 healthcheck 使用 `curl -fsS http://127.0.0.1:8095/healthz`。

## 环境变量

| 变量 | 默认值 | 说明 |
|---|---|---|
| `OPENXDR_URL` | `http://127.0.0.1:8080` | 平台地址（扫描节点需能访问 `/api/integration/v1/av/*`） |
| `OPENXDR_TOKEN` | 必填 | 集成 Token `oxi_…`，需 `av:write` |
| `AV_LISTEN` | `:8095` | avscanner 监听地址 |
| `AV_KEY` | 空 | `POST /scan` Bearer 共享密钥（≥16 字符）；空则 `/scan` 503，规则同步仍运行 |
| `AV_RULES_DIR` | `/var/lib/openxdr/av-platform` | 平台规则目录（`clamav/`、`yara/` 子目录） |
| `CLAMAV_DB_DIR` | `AV_RULES_DIR/clamav` | ClamAV 签名目录（官方库 + 平台 `.ndb`/`.ldb`），entrypoint 写入 clamd/freshclam 配置 |
| `AV_CACHE_DIR` | `/var/lib/openxdr/av-cache` | 缓存目录（预留） |
| `CLAMDSCAN` | `clamdscan` | clamdscan 可执行路径 |
| `CLAMSCAN` | `clamscan` | 写入前校验平台 ClamAV 规则用的 clamscan 路径 |
| `YARA` | `yara` | yara 可执行路径 |
| `YARA_RULES_DIR` | `/var/lib/openxdr/yara/rules` | 上游 YARA 规则目录 |
| `SCAN_TIMEOUT_SECONDS` | `60` | 单引擎扫描超时（秒） |
| `RULES_POLL_SECONDS` | `60` | 平台规则轮询周期（秒） |
| `YARA_UPSTREAM_URLS` | 空 | 逗号分隔的 YARA 上游 URL（可选） |
| `YARA_UPSTREAM_INTERVAL_SECONDS` | `21600` | YARA 上游拉取周期（秒） |
| `AV_EVENT_ID_PREFIX` | 主机名 | `eventId` 前缀 |
| `AV_MAX_CONCURRENT_SCANS` | `2` | `POST /scan` 并发上限（正整数；超出 503） |
| `AV_AUTO_UPDATE_CLAMAV` | `true` | entrypoint 是否运行 freshclam |
| `FRESHCLAM_INTERVAL_SECONDS` | `21600` | freshclam 后台更新周期（秒） |
| `CLAMAV_MIRROR` | `database.clamav.net` | entrypoint 写入 `freshclam.conf` 的镜像 |
| `AV_BIND` / `AV_PORT` | `127.0.0.1` / `8095` | compose 宿主机绑定地址与端口 |

## 安全与资源

- **不存样本**：节点只读文件，事件仅含路径、SHA-256/TLSH、大小与判定；样本本身留在原处。
- **内存**：ClamAV 全量官方库加载通常占用 1–1.5 GiB，compose 设 `mem_limit: 2g`；库更大或并发更高时按实际调整。`MaxThreads 4`、`MaxQueue 100` 限制并发。
- **容器权限**：`avscanner` 与 `clamd` 在容器内以 root 启动（clamd 降权为 `clamav`），读取被扫描文件需要容器内可见的挂载；不要把宿主机敏感目录整体挂载给扫描节点。
- **网络**：默认仅内网/本机暴露 8095；`/scan` 只接受 `AV_KEY` Bearer；`OPENXDR_TOKEN` 与 `AV_KEY` 放 `.env`（已被 `.gitignore` 忽略或由运维自行忽略），不要提交进仓库。
- **失败策略**：freshclam/clamd/上游规则失败只告警并继续启动，保留旧规则；平台规则校验失败保留旧版；clamd 退出后每 30 秒重新拉起；没有可用扫描器或扫描不完整时返回 `verdict: unknown` 而非伪造 clean，且不上报平台。
- **路径**：拒绝目录、符号链接与 `/proc` `/sys` `/dev` `/run`（含经上层目录符号链接绕过去的），避免扫描伪文件系统阻塞；`path` 必须规范，避免同一文件产生不同 `eventId`。
