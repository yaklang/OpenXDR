# 规则、验证、工具与发版

面向贡献代码、编写与回测规则、跑验证以及发版的人：本篇梳理仓库顶层结构、`rules/` 与 `validation/` 验证体系、`server/cmd` 全部命令行工具、本地构建与测试命令、CI 与 Release 流水线、容器编排与部署脚本，以及团队开发约定。核心事实均取自当前代码与工作流文件；更细的规则引擎、时序、研判与部署机制见对应主题文档。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[Sigma 规则引擎](../03-detection/sigma.md)、[时序检测](../03-detection/temporal.md)、[检测与降噪主链路](../03-detection/pipeline.md)、[AI 事件研判](../03-detection/triage.md)、[部署与使用手册](../deployment.md)、[安装](../install.md)、[REST API](api.md)、[控制台](console.md)。

## 1. 仓库结构总览

| 路径 | 用途 | 关键入口 |
|---|---|---|
| `server/` | Go 1.26 服务端（REST/gRPC、检测、研判、响应、集群） | `server/main.go`、`server/internal/`、`server/cmd/`、`server/ent/`、`server/pb/`、`server/deception/` |
| `agent/` | Rust 端点采集（Linux/Windows），crate `openxdr-agent` | `agent/Cargo.toml`、`agent/src/` |
| `sensor/` | Rust 全流量探针，crate `openxdr-sensor` | `sensor/Cargo.toml`、`sensor/src/` |
| `web/` | 管理控制台（React 19 + TS + Vite + antd 6） | `web/package.json`、`web/src/`、`web/Dockerfile` |
| `pages/` | 项目主页（React + Vite + Tailwind），仅由 Pages 工作流部署 | `pages/package.json` |
| `proto/` | gRPC 契约 `agent.proto` / `sensor.proto` | `server/pb/` 为已提交生成物 |
| `rules/` | 单事件 Sigma 兼容规则与内置良性链、信号规则 | `rules/*.yml`、`rules/{sigmahq,falco,signals,benign-chains}/` |
| `temporal-rules/` | 实验性时序规则（默认不启用） | `temporal-rules/*.yml`、`temporal-rules/README.md` |
| `validation/` | 检测、时序、关联、研判、控制台、诱饵、容量验证语料与脚本 | `validation/README.md` 及各子目录 README |
| `tasks/` | 预设定时任务 YAML（服务端 `TASKS_PATH` 加载） | `tasks/` |
| `deploy/` | 安装、HA、集群、运维、沙箱、诱饵、试点与查询脚本 | `deploy/install/`、`deploy/ha/`、`deploy/sandbox/` 等 |
| `integrations/` | 独立集成与运行时，含独立欺骗引擎 `integrations/dygk/` | `integrations/dygk/Dockerfile` |
| `schema/` | `001_init.sql` 设计参考 DDL（实际表结构以 `server/ent/schema/` 为准） | `schema/` |
| `documentation/` | 文档树（v2 编号分部，含 `09-history/` 历史稿）；旧 `docs/` 已删除 | `documentation/README.md` |
| `.github/workflows/` | CI、Release、Pages、独立欺骗引擎发布 | `ci.yml`、`release.yml`、`pages.yml`、`deception-engine.yml` |
| 根文件 | 项目说明、贡献指南、代理约定、变更记录 | `README.md`、`CONTRIBUTING.md`、`AGENTS.md`、`CHANGELOG.md` |

`server/go.mod:3` 声明 `go 1.26.0`；`agent/Cargo.toml:19` 与 `:21` 提供可选特性 `ebpf`、`execblock`；`sensor/Cargo.toml:14` 提供 `xdp`；默认构建均不依赖外部二进制（protoc 由 crate 分发）。

## 2. 规则与验证体系

### 2.1 `rules/` 目录

| 子目录/文件 | 数量（实测） | 用途 | 入口 |
|---|---|---|---|
| `rules/*.yml` | 87 条 | 平台自研单事件规则（进程/文件/网络/认证/注册表/日志等） | 文件名前缀 `lnx_` / `win_` / `net_` / `app_` / `dns_` / `pve_` / `cred_` / `lin_` |
| `rules/signals/` | 7 条 | 信号规则（`openxdr_signal: true`，informational，只作时序规则输入，不单独告警） | 见 [时序检测](../03-detection/temporal.md) |
| `rules/benign-chains/` | 11 条 | 内置已知良性链，随服务启动幂等写入 `suppressions`（`created_by = "builtin"`） | `rules/benign-chains/README.md:3` |
| `rules/sigmahq/` | 128 条 | SigmaHQ 社区规则（DRL 1.1，原样保留作者字段） | `rules/sigmahq/README.md:4-7` |
| `rules/falco/` | 13 条 | 由 Falco 稳定规则逐条改写为 Sigma 格式（Apache 2.0） | `rules/falco/README.md:3-5` |
| `rules/titles.zh.json` | 228 条译名 | 规则 ID → 中文标题，不修改规则文件 | `go test ./internal/sigma` 校验 ID 对应真实规则 |

- **内置良性链安全闸门**：仅放行 `severity <= 3`；`high`（4）与 `critical`（5）永不放行；情报（`intel:*`）、诱饵（`decoy:*`）及凭据窃取、清痕、削弱防御、破坏、持久化、容器逃逸类别永不放行；每条链须同时约束当前进程路径、命令行与父进程/多跳祖先血缘（`rules/benign-chains/README.md:7-10`）。`conditions` 为 2–12 条 AND 条件，`ancestor.<path>` 沿 `parent_process_guid` 回溯，同正整数 `group` 须命中同一祖先。部署本地链放 `rules/benign-chains/local/`（递归加载，`rules/benign-chains/README.md:26`）。
- **SigmaHQ 同步**：`rules/sigmahq/README.md:11` 记录引入前用 `cmd/backtest` 在生产只读副本回测近 3 天（907 万条）；低价值/误报/重复规则列在 `excluded.txt`。更新流程为 `sh rules/sigmahq/sync.sh <上游目录>` → `sigmacheck --strict` → `detectcheck --strict` → `backtest`，新增规则须在 `rules/titles.zh.json` 补译名（`rules/sigmahq/README.md:24-25`）。
- **Falco 移植**：`rules/falco/README.md:7` 逐条列出已移植规则与差异；尚需系统调用钩子或文件打开事件的规则见 `rules/falco/README.md:27`；改动后跑 `sigmacheck --strict`、`go test ./internal/sigma`（正反例在 `validation/exact-rule-cases.json`，219 条）与 `cmd/backtest`（`rules/falco/README.md:34`）。

### 2.2 `temporal-rules/`

独立于单事件 `rules/`，默认不启用：只有设置 `TEMPORAL_RULES_PATH` 才加载，容器需只读挂载；同时保持 `RULES_PATH` 指向配套基础规则，两者必须成套发布（`temporal-rules/README.md:1`）。当前 28 条规则（认证侦察、下载执行后持久化、管道下载、凭据外传、防御削弱等）。

- 取值原则（`temporal-rules/README.md:17`）：窗口不超过 15 分钟；序列优先于计数；第二步选运维少做的动作；同时间戳不算先后；先后不可信时用 `temporal` 共现；信号规则只被引用才落候选。
- 引擎约束：`group_by` 可为 `asset`（默认）、`account`、`asset_source_ip`，未知值拒绝加载（`temporal-rules/README.md:6`）；`rules/signals/` 的信号规则不单独告警，供时序链路引用（`temporal-rules/README.md:10-11`）。
- 发布：HA 按不可变版本目录发布并原子切换 `current` 链接，版本目录带 `SHA256SUMS`；详见 [时序检测 · 不可变版本目录发布](../03-detection/temporal.md#不可变版本目录发布)。

### 2.3 `validation/` 验证体系

根目录语料 + `cmd/detectcheck` 是**合成对拍**：验证规则引擎能否匹配真实攻击命令及 ATT&CK 标注是否一致；**不验证采集端可见性**（`validation/README.md:11`）。实机回放矩阵与各专项回放补上采集层与端到端链路。

| 入口 | 验证对象 | 运行方式 | 说明 |
|---|---|---|---|
| `validation/*.yml` | 单事件规则与良性链 | `cd server && go run ./cmd/detectcheck --strict` | 15 个文件约 280 条用例；用例格式见 `validation/README.md:27` |
| `validation/exact-rule-cases.json` | 规则正反例精确匹配 | `go test ./internal/sigma` | 219 条；Falco 与自研规则回归 |
| `validation/benign_chains.yml` | 良性链放行与仿冒血缘告警 | 由 `detectcheck --strict` 一并回放 | 26 条（`rules/benign-chains/README.md:21`） |
| `validation/replay/` | 实机端到端（事件上来 + 规则命中） | `bash validation/replay/linux.sh` 或 `powershell ... windows.ps1` | 只跑安全可逆子集；矩阵见 `validation/replay/README.md:33` |
| `validation/campaign/` | 告警→incident 关联与升级 | `go test -tags integration -p 1 ./internal/correlate -run TestCampaignReplay -count=1 -v` | 需独立测试 PostgreSQL；语料格式见 `validation/campaign/README.md:14` |
| `validation/temporal/` | 时序规则单元/持久回放 | `go test ./internal/temporal -run TestRepositoryTemporalCorpus -count=1 -v`；集成 `go test -tags integration -p 1 ./internal/ingest -run TestRepositoryTemporalRulesPersistLateReplay -count=1 -v` | `cases.json` 87 例 + `auth-burst-cases.json` 54 例（共 141；`validation/temporal/README.md:21` 仍写 81，见 [时序检测](../03-detection/temporal.md)） |
| `validation/triage/` | AI 研判证据与建议质量 | 离线 `go test ./internal/triage ./internal/triageeval ./cmd/triagecheck`、`go run ./cmd/triagecheck`；真实模型加 `-live` | 31 个评分校准项；边界见 `validation/triage/README.md:79` |
| `validation/web/` | 控制台离线浏览器回归 | `npm --prefix web ci && npm --prefix web run build` 后用 Playwright 跑 `validation/web/smoke.py` | 固定数据替代全部 API，1440/390 双宽度；见 `validation/web/README.md:7` |
| `validation/ssh-decoy/` | SSH 诱饵受限实验 | Python 脚本 + Docker，见 `validation/ssh-decoy/README.md:10` | BoxPwnr/PentestGPT 对照与 Banner 可见性 |
| `validation/ingest/` | 入库容量与队列监控验收记录 | 人工按 README 执行 | `2026-10-30-capacity/README.md`、`2026-10-31-queue-monitor/README.md` |

判定口径（`validation/README.md:22`）：命中规则必须标了该技术；`expect` 可取 `detected`（默认）、`undetected`（已知缺口或良性对照）、`signal`（仅信号规则命中）；可选 `level` 约束命中规则的最高级别必须正好等于它。`validation/README.md:59` 强调命令行须抄真实手法过程，不得自编“应该能匹配”的命令。

## 3. `server/cmd` 工具集

`server/cmd/` 下实测 **22 个**工具目录；另 `server/deception/cmd/` 下还有 `decoyhost`、`sshdecoy` 两个独立构建入口（见本节末尾），`server/internal/ipdb/testdata/gen` 为测试数据生成器。所有工具均在 `server/` 下以 `go run ./cmd/<name>` 运行。

| 工具 | 用途 | 用法与主要参数 | 依赖 |
|---|---|---|---|
| `avscanner` | 集中 AV 扫描节点：ClamAV + YARA 扫描、平台规则轮询、上游 YARA 同步、`POST /scan` 上报（部署见 [deploy/av/README.md](../../deploy/av/README.md)） | `OPENXDR_URL`、`OPENXDR_TOKEN`（`av:write` 集成 Token）、`AV_KEY`、`AV_LISTEN`（`:8095`）、`AV_RULES_DIR`、`YARA_RULES_DIR`、`YARA_UPSTREAM_URLS` 等；`GET /healthz`、`POST /scan` | 容器内 `clamdscan` / `yara` / `freshclam`（`deploy/av/Dockerfile`）；详见 [文件检测与 AV](../03-detection/av.md) |
| `backtest` | 用真实事件回测规则、良性链与时序规则 | `DATABASE_URL=... go run ./cmd/backtest [-days 3] [-samples 3] <规则目录>`；`-from/-to`（RFC3339，时序模式）、`-candidates <ndjson>` | PostgreSQL 只读副本；`TEMPORAL_RULES_PATH` 开启时序模式（`server/cmd/backtest/main.go:10`、:61`） |
| `compressbench` | 测量事件批次压缩字节与吞吐 | `go run ./cmd/compressbench [--source agent\|sensor] [--input events.ndjson] [--n 50000] [--batch 128,500] [--out result.csv] [--seed 1]` | 纯离线，不连库（`server/cmd/compressbench/README.md:1`） |
| `decoyhost` | 通过独立引擎运行已授权载体 | 无参数，读环境/凭据；平台暂时不可达退出码 75（EX_TEMPFAIL） | 平台网络 + 载具令牌（`server/cmd/decoyhost/main.go:13`） |
| `decoyunit` | 生成待审查的 systemd unit | `-platform <HTTPS origin> -deployment <UUID> -kind ssh\|http\|file [-listen-host 127.0.0.1] [-file-root <dir>]` | 离线，仅读参数（`server/cmd/decoyunit/main.go:13`） |
| `detectcheck` | 检测验证对拍：真实命令回放规则与良性链闸门 | `go run ./cmd/detectcheck [--strict] [规则目录] [语料目录]` | 本地规则与 `validation/`（`server/cmd/detectcheck/main.go:11`、:71`） |
| `eventarchive` | 冷归档阶段 A（影子归档）与冷热切换/恢复 | `DATABASE_URL=... eventarchive <子命令>`：`ensure-schema`、`shadow -from -to -confirm`、`verify`、`status`、`backfill-locator`、`report`、`locate`、`materialize`、`plan`、`swap`、`restore` | PostgreSQL；`shadow/swap/restore` 等须 `-confirm`（`server/cmd/eventarchive/main.go:68`） |
| `eventpartition` | 老库普通 `events` 表在线迁移为按天分区 | `DATABASE_URL=... eventpartition [-pgdata <dir>] [-confirm] check\|prepare\|copy\|index\|verify\|repair\|switch\|rollback\|finish\|abort`；`-retention-days 30`、`-chunk 1h`、`-pause`、`-lock-timeout 5s`、`-day` | PostgreSQL；`-pgdata` 核对磁盘余量（`server/cmd/eventpartition/main.go:32`） |
| `gencerts` | 生成自签 CA、服务端证书、采集端通用证书与按主机绑定证书，并写指令签名私钥 | `go run ./cmd/gencerts <输出目录> [server 域名或 IP] [agent 主机名...]` | 仅标准库，无外部依赖（`server/cmd/gencerts/main.go:4`） |
| `graphaudit` | 只读核对时间窗内网络事件与资产图谱 | `-since <RFC3339> -until <RFC3339> [-max-events 100000] [-timeout 2m] [-replica-only]` | PostgreSQL；`-replica-only` 强制备库（`server/cmd/graphaudit/main.go:24`） |
| `graphrebuild` | 从保留原始网络事件重建图谱计数 | `-since <RFC3339> -apply [-max-events 100000] [-timeout 10m]` | PostgreSQL；必须 `-apply`（`server/cmd/graphrebuild/main.go:24`） |
| `ingestload` | 用专用测试机身份发送有界、明确标记的合成事件 | `-agent-id -run-id -source-ip -rate（≤1000/s）-duration（≤60s）` | `OPENXDR_SERVER`、`OPENXDR_CA`、`OPENXDR_CERT`、`OPENXDR_KEY`（`server/cmd/ingestload/main.go:71`） |
| `integrationexec` | 作为 `go test -exec` 包装，按包分配独立测试库 | `INTEGRATION_DATABASE_URL=... go test -tags integration -p 4 -exec <integrationexec> ./...` | PostgreSQL；未设 URL 时原样启动（`server/cmd/integrationexec/main.go:2`） |
| `ipdb` | 下载/更新离线 IP 归属库（DB-IP Lite，ASN + 国家 mmdb） | `openxdr-ipdb [-dir <目录>] [-month YYYY-MM]` | 公网下载；默认取 `IPDB_DIR`，当月未发布退回上月（`server/cmd/ipdb/main.go:5`、:39`） |
| `queueleader` | 预览/迁移事件队列 Leader 到已同步节点 | `-url nats://127.0.0.1:4222 -from openxdr-witness -to <节点> [-apply]` | NATS；默认只预览（`server/cmd/queueleader/main.go:24`） |
| `sandboxd` | 离线数据处理沙箱守护进程，承接 `POST /exec` | `SANDBOXD_ADDR`（默认 `:8090`）、`SANDBOXD_KEY`（≥32 字符）、TLS、`SANDBOX_IMAGE`、`SANDBOX_MEMORY 1g`、`SANDBOX_CPUS 1.5`、`SANDBOX_PIDS 256`、`SANDBOX_WORK_SIZE 512m`、`SANDBOX_MAX_RUNS 4`、`SANDBOX_MAX_MINUTES 60` | Docker；仅 `GET /healthz` 与 `POST /exec`（`server/cmd/sandboxd/main.go:44`、:305`） |
| `sigmacheck` | 统计规则目录兼容性（可加载数、失败原因分布） | `go run ./cmd/sigmacheck [--strict] <规则目录> [样例条数]` | 本地规则目录；`--strict` 任一加载失败即非零退出（`server/cmd/sigmacheck/main.go:2`、:56`） |
| `signrelease` | 给 agent/sensor 安装包做 Ed25519 发布签名 | `keygen <私钥文件>`、`sign [--kind agent\|sensor] <私钥> <平台> <包>`、`pubkey <私钥文件>` | 离线；域分离前缀与采集端升级验签一致（`server/cmd/signrelease/main.go:4`、:26-29） |
| `sshdecoy` | SSH 诱饵独立运行入口 | 无参数，委托 `runner.SSHRun()` | 诱饵引擎与凭据（`server/cmd/sshdecoy/main.go:10`） |
| `suricata-import` | 顺序导入 EVE 中的 alert | `SURICATA_URL=... SURICATA_TOKEN=... suricata-import eve.json`（`-` 读标准输入） | HTTP 到平台集成接口；无效行跳过并报行号，重跑由服务端幂等去重（`server/cmd/suricata-import/main.go:21`） |
| `telemetryd` | 匿名遥测自建接收端：接收 gzip/JSON 批次、Schema 校验、按 `installId/batchId` 幂等落盘、按安装删除 | `TELEMETRYD_ADDR`/`-addr :8090`、`TELEMETRYD_DIR`/`-dir ./telemetry-data`、`TELEMETRYD_TOKEN`/`-token`、`TELEMETRYD_MAX_BYTES`（默认 5 MB）；`POST /v1/batches`、`DELETE /v1/install/{installId}`、`GET /healthz`、`GET /v1/stats` | 无外部依赖（文件存储）；可选 Bearer Token；详见 [匿名使用遥测](telemetry.md) |
| `triagecheck` | 研判回归：离线校验或显式调用真实模型 | `-cases ../validation/triage/cases.json`、`-live`、`-out <jsonl>`（拒绝覆盖）、`-repeats 2`、`-revision`、`-judge-no-thinking`、`-judge-max-tokens 8192` | 默认不连库/主机；`-live` 需 `AI_BASE_URL`/`AI_MODEL`/`AI_API_KEY`（`server/cmd/triagecheck/main.go:27`） |

要点与边界：

- **回测与对拍同口径**：`backtest` 与线上用同一规则引擎，并补上信封用户名；平台指令拉起的进程（带 `platform_command`）线上不进事件，回测单独计数；低危非高危命中按内置良性链压掉并单独统计（`server/cmd/backtest/main.go:4`）。按小时分段流式读取，副本长查询被取消时重试；`-candidates` 与 `TEMPORAL_RULES_PATH` 互斥（`server/cmd/backtest/main.go:71-73`）。
- **会改库的步骤都要 `-confirm`**：`eventpartition` 与 `eventarchive` 没有演练模式；`check`/`verify`/`status`/`locate`/`plan` 只读；`copy`/`index` 可中断续跑（`server/cmd/eventpartition/main.go:1`、`server/cmd/eventarchive/main.go:4`）。
- **证书与签名**：`gencerts` 目录已有 `ca.crt`/`ca.key` 时沿用旧 CA，重签 CA 会使已发证书全部失效；按主机发证 CN 为 `host:<hostname>`，server 强制该证书只能以对应主机身份注册、上报与认领指令（`server/cmd/gencerts/main.go:6`、:9`）。同时生成 `command-signing.key`（Ed25519，`server/cmd/gencerts/main.go:198` 起）。`signrelease` 的 `agentContext`/`sensorContext` 前缀分别对应 `agent/src/upgrade.rs`、`sensor/src/upgrade.rs`。
- **`integrationexec`**：库名按 `<基础库名>_<包目录摘要>` 生成，不存在自动建；各包互不清表，故可并行（`server/cmd/integrationexec/main.go:2`）。
- **两个 `deception/cmd` 入口**：`server/deception/cmd/decoyhost/main.go` 与 `server/deception/cmd/sshdecoy/main.go` 直接调用 `deception/runner`，`server/Dockerfile:21` 构建 `decoyhost` 静态二进制供独立欺骗引擎镜像使用；`server/cmd/decoyhost` 与 `server/cmd/sshdecoy` 为薄包装入口。
- **`sandboxd` 约束**：`SANDBOXD_KEY` 少于 32 字符拒绝启动；`SANDBOXD_TLS_CERT` 与 `SANDBOXD_TLS_KEY` 必须同时配置；每次执行启动 `--network none` 只读容器，结束/超时/取消即销毁（`server/cmd/sandboxd/main.go:55` 起）。

## 4. 构建与测试命令

| 子系统 | 命令（工作目录） | 说明 |
|---|---|---|
| Server | `cd server && gofmt -l .`（须无输出）、`go build ./...`、`go vet ./...`、`go test ./...` | CI 单测用 `go test -race ./...` |
| Server 集成 | `cd server && INTEGRATION_DATABASE_URL=postgres://... sh integration-test.sh` | 默认并行 4 包（`INTEGRATION_PARALLEL`），失败包串行重跑一次（`server/integration-test.sh:14`、:24`） |
| Server 规则/对拍 | `cd server && go run ./cmd/sigmacheck --strict ../rules && go run ./cmd/detectcheck --strict` | 改 `rules/` 必跑；检测能力变化同步 `validation/` |
| Python 回归 | 仓库根 `python3 -m unittest discover -s deploy/ha/logs -p 'test_*.py'`；`python3 -m unittest discover -s deploy/pilot -p 'test_*.py'` | 日志归档与处置复核脚本，CI server job 执行 |
| Agent / Sensor | `cd agent` 或 `cd sensor`：`cargo fmt --check`、`cargo build --locked`、`cargo clippy --all-targets -- -D warnings`、`cargo test` | 默认特性开箱即用 |
| 内核特性 | `cargo build --release --features ebpf`（agent）、`--features xdp`（sensor）；agent 另有 `execblock` | 需 nightly + rust-src + `bpf-linker 0.10.4`；agent 需 clang |
| Windows 交叉 | `cargo clippy --all-targets --target x86_64-pc-windows-gnu -- -D warnings`（agent 与 sensor） | 需 `gcc-mingw-w64-x86-64`；Linux CI 靠它守 Windows cfg 分支 |
| Web | `cd web && npm ci && npm run lint && npm run build` | `build` = `tsc -b && vite build`（`web/package.json:8`），`lint` = `oxlint`（:9`） |
| Pages | `cd pages && npm ci && npm run build` | `tsc --noEmit && vite build`（`pages/package.json:8`） |
| 文档校验 | 仓库根 `python3 documentation/tools/check_docs.py`（`--cites` 只查行号引用，`--links` 只查链接） | 改 `documentation/` 或被引用源码行号后必跑；规则见 [文档维护](doc-maintenance.md) |
| 研判回归 | `cd server && go test ./internal/triage ./internal/triageeval ./cmd/triagecheck && go run ./cmd/triagecheck` | 不调用模型；真实模型另加 `-live` |
| 控制台冒烟 | 构建 `web/dist` 后按 `validation/web/README.md:7` 建 venv、装 Playwright 并运行 `smoke.py` | 不连真实后端 |

集成测试前置：`docker compose up -d postgres` 起 PostgreSQL，测试库用户须为超级用户（`testdb.New` 清表时暂停外键）；建议关闭落盘保证（`ALTER SYSTEM SET fsync / synchronous_commit / full_page_writes = off`）。`server/internal/testdb/testdb.go:33` 的 `New` 每个测试开始清空 public 下全部表、拆掉残留月归档分区；schema 指纹不变时不重复迁移（:63`）。只跑单包可直接 `go test -tags integration ./internal/<包>/`（共用基础库，不可并行）。

## 5. CI 与发布流水线

### 5.1 `ci.yml`

触发：push 到 `main`/`master`、pull_request、workflow_dispatch；同分支新推送取消旧运行（`.github/workflows/ci.yml:6` 起）。`changes` job 用 `dorny/paths-filter@v3` 按改动路径决定跑哪些子系统，改 `ci.yml` 或手动触发时全量跑（`.github/workflows/ci.yml:19`）。主要路径过滤：`server`（`server/**`、`proto/**`、`rules/**`、`tasks/**`、`temporal-rules/**`、`validation/**`、`deploy/ha/logs/**`、`deploy/sandbox/**`、`deploy/pilot/**`、`integrations/dygk/**`，:44`）、`deception`（:56`）、`web`（:64`）、`pages`（:67`）、`agent`（:70`）、`sensor`（:74`）、`images_server`（:78`）、`images_web`（:85`）、`images_sandbox`（:88`）。矩阵脚本在 `:91` 起生成（`docs` job 不走路径过滤，每次 CI 都跑）：agent → `{crate: agent, feature: ebpf,execblock}`，sensor → `{crate: sensor, feature: xdp}`。

| Job | 运行器 | 步骤要点 | 源码 |
|---|---|---|---|
| `changes` | ubuntu-latest | 路径过滤 + 采集端矩阵 | `.github/workflows/ci.yml:19` |
| `server` | ubuntu-latest | gofmt、两个 Python unittest、build、vet、`go test -race ./...`、`sigmacheck --strict ../rules`、`detectcheck --strict` | `.github/workflows/ci.yml:115`、:127`、:143`、:147` |
| `server-integration` | ubuntu-latest + postgres:16 service | 按配置准备 DYGK 依赖；`ALTER SYSTEM SET fsync/synchronous_commit/full_page_writes = off`；`sh integration-test.sh`；透传 `DECEPTION_NODE` | `.github/workflows/ci.yml:151`、:179`、:188`、:193` |
| `deception-runtime` | ubuntu-latest | `integrations/dygk` 的 npm 测试、上游准备与测试、staging；`go test -race ./deception/... ./internal/decoy`；校验 `docker compose --profile dygk config` 与独立镜像 `--print-release` | `.github/workflows/ci.yml:200`、:233`、:235` |
| `web` | ubuntu-latest | Node 22：`npm ci`、`npm run lint`、`npm run build` | `.github/workflows/ci.yml:243` |
| `pages` | ubuntu-latest | Node 22：`npm ci`、`npm run build` | `.github/workflows/ci.yml:263` |
| `collectors` | ubuntu-latest | stable + rustfmt/clippy：`cargo fmt --check`、`build --locked`、`clippy --all-targets -- -D warnings`、`test` | `.github/workflows/ci.yml:282` |
| `collectors-arm64` | ubuntu-24.04-arm | 原生 arm64：build、clippy、test（无 fmt） | `.github/workflows/ci.yml:314` |
| `kernel-collectors` | ubuntu-latest | nightly + rust-src；agent 装 clang；缓存/安装 `bpf-linker 0.10.4`；`cargo build --features ...`；agent 跑 `cargo test --locked --features execblock execblock_linux` | `.github/workflows/ci.yml:343`、:376`、:379` |
| `windows-target` | ubuntu-latest | mingw；`x86_64-pc-windows-gnu` 下 agent/sensor `cargo clippy --all-targets -- -D warnings` | `.github/workflows/ci.yml:385`、:406`、:410` |
| `images` | ubuntu-latest | 构建但不推送：server（context `.`，`server/Dockerfile`）、web（context `web`）、sandbox（context `deploy/sandbox`） | `.github/workflows/ci.yml:414`、:423`、:433`、:442` |
| `docs` | ubuntu-latest | 每次 CI 都运行 `python3 documentation/tools/check_docs.py`（行号引用与链接校验，见 [文档维护](doc-maintenance.md)） | `.github/workflows/ci.yml:452`、:462` |

### 5.2 `release.yml`

触发：推送 `v*` 标签（`.github/workflows/release.yml:6`）。并行编采集端、离线 IP 库与 web 镜像 → 原生双架构构建 server 镜像并按 digest 推 GHCR → 合并多架构 manifest → 建 GitHub Release。

| Job | 产物/动作 | 关键点 | 源码 |
|---|---|---|---|
| `binaries-agent` | Linux amd64（musl + `ebpf,execblock`）、Windows amd64；`openxdr-tray` | 校验 eBPF 符号 `inet_sock_set_state`；musl 静态链接 | `.github/workflows/release.yml:19`、:51-52 |
| `binaries-sensor` | Linux amd64（musl）、Windows amd64 | Windows 版基于 Packet Monitor | `.github/workflows/release.yml:69` |
| `binaries-arm64` | Linux arm64 的 agent（带 eBPF）、sensor、tray | 原生 `ubuntu-24.04-arm` runner | `.github/workflows/release.yml:103`、:136` |
| `ipdb` | 当月 DB-IP Lite 两份 mmdb + `SHA256SUMS` | 只拉取校验一次供双架构镜像共享；失败即发版失败 | `.github/workflows/release.yml:161` |
| `image-web` | `ghcr.io/<owner>/openxdr-web:<tag>`（amd64 + arm64） | 预发布标签（含 `-`）不动 `latest` | `.github/workflows/release.yml:184` |
| `image-server` | 原生 amd64/arm64 各自构建 `openxdr-server`，按 digest 推送 | `build-contexts` 注入 `agents=out`、`ipdb=ipdb-out`；避免 arm64 在 QEMU 下 `apk add chromium` | `.github/workflows/release.yml:220` |
| `images` | 合并多架构 manifest 并打 `:<tag>` / `:latest` | `docker buildx imagetools create` | `.github/workflows/release.yml:284` |
| `release` | GitHub Release 附件与说明 | 附件：安装包、`install.sh`（`__OPENXDR_VERSION__` 替换为本标签）、`docker-compose.yml`、`docker-compose.syslog.yml`、`nats.conf`、`SHA256SUMS`；说明 = `deploy/install/RELEASE_NOTES.md` 加 `CHANGELOG.md` 对应版本段；含 `-` 的标签标 prerelease | `.github/workflows/release.yml:318`、:346`、:357` |

### 5.3 `pages.yml` 与 `deception-engine.yml`

- `pages.yml`：push 到 `master` 且改动 `pages/**` 或该工作流时（也可手动触发）执行 `build`（Node 22、`npm ci`、`npm run build`）与 `deploy`（GitHub Pages），并发组取消进行中的旧运行（`.github/workflows/pages.yml:4`、:21`、:42`）。
- `deception-engine.yml`：`workflow_dispatch` 或推送 `dygk-v*` 标签（`.github/workflows/deception-engine.yml:4`、:6`）。`native` job 跑 `go test -race ./deception/...`，构建 linux amd64/arm64 的 `decoyhost` 并生成 `SHA256SUMS`（:12`）；`image` job 仅在仓库变量 `DYGK_DISTRIBUTION_AUTHORIZED == 'true'` 时运行（上游当前 UNLICENSED），多架构构建 `ghcr.io/<owner>/openxdr-deception`，标签发布推版本标签与 `:latest`，master 手动触发更新 `:latest`（:37`）。

## 6. 部署与容器

### 6.1 Compose 编排

| 文件 | 服务 | 用途与要点 | 源码 |
|---|---|---|---|
| `docker-compose.yml` | nats、postgres、server、deception（profile `dygk`）、web | 本地开发/单机自建：server 以仓库根为上下文构建，挂载 `./rules`、`./tasks`、`./certs`、`./dist`；暴露 8080/8081；web 5173→80；NATS 监控只绑 `127.0.0.1:8222`；server `stop_grace_period: 30s` | `./docker-compose.yml:7`、:8`、:19`、:33`、:159`、:189` |
| `docker-compose.cluster.yml` | postgres、nats1–3、server1–3、haproxy、web、nats-exporter、prometheus、grafana | 三节点 NATS 集群（`QUEUE_REPLICAS: 3`）、HAProxy 前置 8080/8081、Prometheus + Grafana 可观测 | `./docker-compose.cluster.yml:75`、:88`、:101`、:114`、:137`、:143`、:153` |
| `docker-compose.ha-node.yml` | patroni、nats、haproxy、server、keepalived、web、nats-exporter、prometheus、grafana | 每应用节点：Patroni 管 PostgreSQL 16、Keepalived 持 VIP、HAProxy 仅转 primary；`network_mode: host`；详见 [高可用](../../deploy/ha/README.md) | `./docker-compose.ha-node.yml:2`、:29`、:39`、:46`、:174`、:185` |
| `docker-compose.syslog.yml` | 覆盖 server | 追加 `SYSLOG_ADDR: ":5514"` 并映射宿主 `${SYSLOG_PORT:-514}` tcp/udp | `./docker-compose.syslog.yml:3` |
| `deploy/install/docker-compose.yml` | nats、postgres、server、deception（profile `dygk`）、web、caddy | 一行安装所用：server 用 GHCR 镜像，固定网段 `172.31.250.0/24`，Caddy 对外 80/443；server 只暴露 8081；deception 只读根、drop ALL caps、`mem_limit 512m`、`pids_limit 64` | `deploy/install/docker-compose.yml:13`、:22`、:37`、:115`、:138`、:148`、:162` |
| `deploy/install/docker-compose.syslog.yml` | 覆盖 server | 同可选 syslog 接入 | `deploy/install/docker-compose.syslog.yml:3` |
| `deploy/ha/docker-compose.logs.yml` | 覆盖 server/web | 容器日志改 journald，供跨发布留存 | `deploy/ha/docker-compose.logs.yml:2` |
| `deploy/ha/docker-compose.dygk.yml` | 补充 server/deception | HA 节点启用独立欺骗引擎的覆盖文件 | `deploy/ha/docker-compose.dygk.yml:3` |

### 6.2 镜像构建

| 镜像/Dockerfile | 构建上下文 | 要点 | 源码 |
|---|---|---|---|
| `server/Dockerfile` | 仓库根 | 构建阶段 `--platform=$BUILDPLATFORM golang:1.26.9-alpine3.24`，交叉编译 `openxdr-server`、`openxdr-gencerts`、`openxdr-ipdb` 与 linux amd64/arm64 `decoyhost`；运行阶段 `alpine:3.22.6` 装 chromium、`font-noto-cjk`、`poppler-utils`，非 root 用户 `openxdr`（uid 10001）；内置 `rules/`、`tasks/`、`temporal-rules/`、安装包与 IP 库；`EXPOSE 8080 8081` | `server/Dockerfile:5`、`:42`、`:47`、`:50`、`:53`、`:54` |
| `web/Dockerfile` | `web/` | Node 22 构建 `dist`，拷贝到 `nginx:1.30.6-alpine3.24`；支持 `NPM_REGISTRY` 构建参数 | `web/Dockerfile:2`、`:11` |
| `deploy/av/Dockerfile` | 仓库根 | 构建阶段 `golang:1.26.9-alpine3.24` 交叉编译 `./cmd/avscanner`；运行阶段 `debian:bookworm-slim` 装 `clamav`、`clamav-daemon`、`yara`、`ca-certificates`、`curl`；`EXPOSE 8095`；入口 `entrypoint.sh` 先 freshclam/clamd 再 `exec avscanner`；独立编排 `deploy/av/docker-compose.yml`（不默认并入安装编排） | `deploy/av/Dockerfile:5`、`:15`、`:22`、`:36`、`deploy/av/docker-compose.yml:16`、:37` |
| `deploy/sandbox/Dockerfile` | `deploy/sandbox/` | `debian:bookworm-slim` + `bash`、`jq`、`python3`、`bsdextrautils`、`procps`；非 root 用户 `agent`（uid 10010）；`jq` 薄包装对误写 SQL `->` 给提示；不含 Node、凭据或模型密钥 | `deploy/sandbox/Dockerfile`、`deploy/sandbox/README.md:1` |
| `integrations/dygk/Dockerfile` | 仓库根 | `native` 阶段编 `decoyhost`；`prepare` 阶段按 `DYGK_SOURCE`（local/remote）准备运行时并注入 secret `dygk_upstream_token`；运行阶段 `node:24.22.1-bookworm-slim`，`USER 10001:10001`，`CMD node web/manager.mjs` | `integrations/dygk/Dockerfile:3`、`:13`、`:22`、`:29` |
| `deploy/ha/patroni/Dockerfile`、`deploy/ha/keepalived/Dockerfile` | 各自目录 | HA 节点数据库与 VIP 组件（版本见 `docker-compose.ha-node.yml`） | `./docker-compose.ha-node.yml:2`、:174` |
| `validation/ssh-decoy/Dockerfile` | `validation/ssh-decoy/` | SSH 诱饵受限实验的攻击方/靶场镜像 | `validation/ssh-decoy/README.md:10` |

`server/Dockerfile` 镜像本地构建时不注入 `agents`/`ipdb` 上下文，二者为空目录：启动日志说明库缺失、归属字段留空，不影响其余功能（`server/Dockerfile:26` 起）。构建参数 `GOPROXY`、`NPM_REGISTRY`、`ALPINE_MIRROR`、`APT_MIRROR` 便于受限网络；构建参数 `OPENXDR_VERSION` 以 `-ldflags -X main.version` 注入版本号，`release.yml` 构建 server 镜像时传 `OPENXDR_VERSION=${{ github.ref_name }}`，用于匿名遥测的版本标识（见 [匿名使用遥测](telemetry.md)）。

### 6.3 `deploy/` 目录

| 路径 | 内容 | 入口 |
|---|---|---|
| `deploy/install/` | `install.sh`、单机 compose（含 syslog）、`RELEASE_NOTES.md` | `deploy/install/install.sh:5`、`deploy/install/RELEASE_NOTES.md:1` |
| `deploy/ha/` | Patroni/HAProxy/Keepalived/NATS 配置、witness 编排、证书与运行时准备脚本、`release.sh` 滚动发布、`backup.py`/`verify-backup.py`、`guard.sh`、Prometheus 告警、日志留存 `logs/`、`systemd/` 单元、`dygk.md` | `deploy/ha/README.md:1`、:17`、:97`、:128`；`deploy/ha/release.sh:2` |
| `deploy/ha/logs/` | 业务日志跨发布留存：`archive.py`、`export.py`、journald 配置、systemd timer 与测试 | `deploy/ha/logs/README.md:1`、:13` |
| `deploy/cluster/` | 集群 compose 用的 `haproxy.cfg`、`prometheus.yml`、`openxdr-alerts.yml`、`grafana/provisioning` | `./docker-compose.cluster.yml:115`、:143` |
| `deploy/operations/` | `registry-access.nft` + `registry-access.service`，限制镜像仓库入口仅接受已核实消费者 | `deploy/operations/registry-access.nft:1` |
| `deploy/sandbox/` | 沙箱镜像 `Dockerfile`、`jq` 包装、`sandboxd.service`、`README.md` | `deploy/sandbox/README.md:11` |
| `deploy/av/` | 集中扫描节点：`Dockerfile`、`entrypoint.sh`、`clamd.conf`、`freshclam.conf`、`docker-compose.yml`、`.env.example`、`README.md`（一键命令 `deploy/av/README.md:18`） | `deploy/av/README.md:18`、`deploy/av/docker-compose.yml:21` |
| `deploy/decoy/` | Linux 诱饵服务部署说明（systemd 250+，`decoyunit` 生成配置后显式安装） | `deploy/decoy/README.md:5`、:24` |
| `deploy/pilot/` | Windows 处置后只读状态复核 `verify-response.py` 与实测记录 | `deploy/pilot/response-verification.md:1` |
| `deploy/kei-intent/` | Claude Code `PreToolUse` 钩子 `kei-intent-hook.py`，自动登记运维意图 | `deploy/kei-intent/README.md:1` |
| `deploy/pi-query/` | `group-views.sql`：为组建立 Pi query 专用只读视图与角色（`security_barrier`） | `deploy/pi-query/group-views.sql:1`、:15` |
| `deploy/nats.conf` | 根 compose 与安装包共用的 NATS 配置 | `./docker-compose.yml:8`、`deploy/install/docker-compose.yml:13` |

### 6.4 `deploy/install/install.sh` 流程要点

1. **前置检查**（`deploy/install/install.sh:26`）：须 root、Docker、Docker Compose v2、Docker 守护运行；参数 `<控制台域名或 IP>` 缺省时从默认路由推断本机地址；校验 80/443/8081 未被他人占用。
2. **TLS 模式判定**（`:44-60`）：`OPENXDR_TLS=acme` 或 `internal`；默认按地址判断，解析到公网 IP 的域名用 acme，其余（私有/回环/IP）用 internal；`OPENXDR_EMAIL` 校验格式。
3. **下载与密钥**（`:85` 起）：下载对应版本 `docker-compose.yml`、`nats.conf`；`.env` 权限 600，缺失时生成 `POSTGRES_PASSWORD`、`ADMIN_PASSWORD`、`HOST_CREDENTIAL_KEY`；已有值原样保留，可重复执行升级。
4. **拉取与证书**（`:109`、`:115`）：拉 `ghcr.io/yaklang/openxdr-server:<version>`；首次安装、地址变化或缺少 `command-signing.key` 时用镜像内 `openxdr-gencerts` 签发证书；`certs/` 属主设为 uid 10001、私钥 600；`caddy-certs/` 只放 Caddy 需要的 CA 与服务端证书，不暴露 `ca.key` 与签名私钥。
5. **Caddyfile**（`:147`、`:160`）：acme 模式由 Caddy 自动申请 Let's Encrypt；internal 模式自建 CA、关闭 `auto_https`、设 `default_sni`，明文口仅提供 `/openxdr-ca.crt` 下载与跳转 HTTPS；HSTS 只在这一层发。
6. **拉起与就绪**（`:190`、`:194`）：`docker compose up -d --remove-orphans`；证书或 Caddyfile 变化时重启 `server caddy`；轮询 `http://127.0.0.1:8080/readyz`（最多约 3 分钟）。
7. **输出**（`:200`）：打印控制台地址、admin 口令、安装目录；internal 模式给出带 SHA-256 指纹核对的 CA 信任命令（Debian/Ubuntu、RHEL 系、Windows）。

`deploy/install/RELEASE_NOTES.md:1` 给出面向用户与 AI agent 的一行安装说明与附件表；Release 工作流会替换其中 `__OPENXDR_VERSION__` 并追加 `CHANGELOG.md` 对应版本段。

## 7. 测试策略

- **Go 单元测试**：就近放在包内 `*_test.go`；CI 以 `go test -race ./...` 运行；`cmd` 下的工具各有单测（如 `sigmacheck`、`detectcheck`、`triagecheck`、`compressbench`）。
- **Go 集成测试**：以 `//go:build integration` 标记，依赖真实 PostgreSQL（全仓约 380 个文件带该标签）；`testdb.New` 统一清表、拆残留月归档分区，schema 指纹不变时跳过迁移。`integration-test.sh` 经 `cmd/integrationexec` 为每包分独立库并行（默认 4 路），并行失败的包串行重跑一次，重跑通过会提示“对负载敏感需修”（`server/integration-test.sh:24`、:28`）。
- **Rust**：默认特性下 fmt/build/clippy/test；arm64 原生 runner 再跑 build/clippy/test；`kernel-collectors` 单独构建 `ebpf,execblock` / `xdp` 并跑 agent 的 `execblock_linux` 测试；`windows-target` 用交叉 clippy 守 ETW / Packet Monitor / 注册表代码。
- **Web / Pages**：无单测，靠 `tsc` 类型检查 + oxlint + 构建把关；另有 `validation/web/` 离线浏览器回归验证列表、分页、错误状态、交接链接、规则开关与待办操作。
- **检测能力回归**：`detectcheck --strict` 用 `validation/` 语料验证规则匹配真实命令且 ATT&CK 标注正确；`validation/replay/` 的实机回放矩阵覆盖 Windows 11、WSL2、Win7/2008R2、真 Linux 的采集可见性（`validation/replay/README.md:33`）；`validation/temporal/` 覆盖时序规则（`cases.json` 87 例 + `auth-burst-cases.json` 54 例）；`validation/campaign/` 覆盖关联与升级；`validation/triage/` 覆盖研判证据与建议；`validation/ssh-decoy/` 覆盖诱饵实验。
- **Python 脚本回归**：`deploy/ha/logs/test_archive.py`（重复启动、保留期、检索、失败保留游标）与 `deploy/pilot/test_verify_response.py`（字面量转义、探测目标边界、IPv6、未知动作）在 CI `server` job 运行。
- **DYGK 运行时**：`integrations/dygk` 的 npm 测试、上游测试、staging，以及 Go 侧 `go test -race ./deception/... ./internal/decoy` 与独立镜像 `--print-release` 校验（`.github/workflows/ci.yml:200`）。

## 8. 开发约定

- **语言**：代码注释、日志、文档使用简体中文；控制台可见文案中英文同时维护（`pages/` 见 `pages/README.md`）。标识符与提交信息遵循各目录现状。
- **格式与静态检查**：Go 必须 `gofmt -l .` 无输出、`go vet ./...` 通过；Rust 必须 `cargo fmt --check` 与 `clippy --all-targets -- -D warnings`；Web 必须 `oxlint` 与 `tsc -b && vite build` 通过。
- **失败策略**：拿不准就拒绝或降级，绝不静默产出错误数据——未实现修饰符的 Sigma 规则拒绝加载；Windows 规则不在 Linux 资产上求值；坏采集配置退回内置默认；TLS 三个变量须同时配置否则报错；`eventpartition`/`eventarchive` 改库步骤必须显式 `-confirm`；`compressbench` 每批断言无损往返，不一致立即失败。
- **安全闸门**：响应处置与命令执行改动（`server/internal/response`、`containment`、`response/sign.go`、`grpcsvc/commands.go`、`commandgate`、agent `respond/`）不得绕过 `RESPONSE_ENABLED`、端到端 Ed25519 指令签名（`COMMAND_SIGNING_KEY_FILE`）、`ISOLATION_ALLOW`、自主响应保护与熔断、组权限/命令名单/审批/硬拒绝清单与审计落库；指令一律真执行，无演练模式。
- **规则与验证改动**：改 `rules/` 后必跑 `sigmacheck --strict ../rules` 与 `detectcheck --strict`；检测能力变化同步 `validation/`；新规则上线前用 `cmd/backtest` 在真实数据上回测；改 `rules/titles.zh.json` 后跑 `go test ./internal/sigma`；Falco 移植变更同步 `validation/exact-rule-cases.json`。
- **采集端改动**：注意 `cfg(target_os)` 分支，Windows 代码用 `x86_64-pc-windows-gnu` 交叉 clippy 守编译；内核特性 CI 单独构建。
- **部署改动**：改安装流程同步 `documentation/install.md`；改响应/审批文档保持 [自主响应](../05-response/autonomous-response.md) 与 [命令执行闸门](../04-ai/command-gate.md) 的闸门描述一致；`deploy/ha/release.sh` 同步规则时不删 `rules/benign-chains/local/`。
- **提交与 PR**：一个 PR 只做一件事；行为、配置、接口、界面或 CI 变化在同一个 PR 同步更新 `documentation/` 对应篇目，按 [文档维护](doc-maintenance.md) 查改动 → 文档映射并跑 `python3 documentation/tools/check_docs.py`；历史稿在 `09-history/`，旧 `docs/` 已删除。不要提交密钥、证书等本地产物。

## 9. 失败策略、边界与已知限制

- **合成对拍 ≠ 采集可见性**：`detectcheck` 绕过采集层，语料能过不代表 ETW/netlink/eBPF 真的报出该事件；采集层由实机回放矩阵覆盖（`validation/README.md:11`、`validation/replay/README.md:1`）。
- **时序规则尚未做生产误报率评估**：所有规则只证明同组同实体内时间先后，不证明同一进程或同一会话因果；需结合原始证据复核（`temporal-rules/README.md:1` 起）。
- **回测只读且可能压满副本 IO**：`backtest` 建议连只读副本并按小时分段；可用 `-candidates` 先预筛后离线反复跑，但离线模式内置良性链只按事件自带父进程判定血缘（`server/cmd/backtest/main.go:12`）。
- **研判回归的真实模型结论须另跑**：离线检查只验证程序与语料，不调用模型、不代表研判质量通过；真实模型评测需安全注入 `AI_BASE_URL`/`AI_MODEL`/`AI_API_KEY` 并显式 `-live`（`validation/triage/README.md:41`、:53`）。
- **控制台冒烟不替代真实部署验收**：`validation/web/smoke.py` 用固定数据替代全部 API，未知 API、未定义写操作、外部资源请求与未捕获页面异常均使测试失败；不验证实际情报源或生产部署（`validation/web/README.md:3-5`）。
- **独立欺骗引擎镜像默认不发布**：上游当前 UNLICENSED，`deception-engine.yml` 的 `image` job 需管理员开启 `DYGK_DISTRIBUTION_AUTHORIZED`；`native` job 仍产出 `decoyhost` 安装包（`.github/workflows/deception-engine.yml:37`）。
- **服务端镜像内置时序规则但默认不启用**：需设 `TEMPORAL_RULES_PATH`（如 `/opt/openxdr/temporal-rules` 或 HA 的 `/temporal-rules/current`）才加载（`server/Dockerfile:52`、`docker-compose.ha-node.yml` 挂载注释）。
- **安装脚本假设 Linux + Docker**：需要 Docker、Compose v2、80/443/8081 可用；`internal` 模式需被纳管主机先信任自建 CA（`deploy/install/install.sh:26`、:213`）。
- **本地链与部署差异**：带内网域名/私有仓库地址的良性链不进仓库，放节点 `rules/benign-chains/local/`，ID 不得与仓库重复（`rules/benign-chains/README.md:26-28`）。

## 源码地图

| 路径 | 职责 |
|---|---|
| `rules/*.yml`、`rules/{sigmahq,falco,signals,benign-chains}/` | 单事件规则、社区/移植/信号规则、内置良性链与译名表 |
| `temporal-rules/` | 实验性时序规则与说明 |
| `validation/` | 检测对拍语料、实机回放、时序/关联/研判/控制台/诱饵/容量验证 |
| `server/cmd/` | 22 个运维、验证、回测、迁移、归档、沙箱、AV 扫描与发版工具 |
| `server/deception/cmd/` | `decoyhost`、`sshdecoy` 独立引擎入口 |
| `server/integration-test.sh`、`server/cmd/integrationexec/` | 集成测试按包分库并行与失败串行重跑 |
| `server/internal/testdb/testdb.go` | 集成测试连接、迁移指纹与清表 |
| `server/Dockerfile`、`web/Dockerfile`、`deploy/sandbox/Dockerfile`、`deploy/av/Dockerfile`、`integrations/dygk/Dockerfile` | 五类镜像构建定义 |
| `docker-compose*.yml`、`deploy/install/docker-compose*.yml` | 开发、集群、HA 节点与安装编排 |
| `deploy/install/` | 一行安装脚本、安装编排、发版说明 |
| `deploy/ha/`、`deploy/ha/logs/`、`deploy/ha/release.sh` | 高可用部署、滚动发布、备份恢复、日志留存 |
| `deploy/{cluster,operations,sandbox,av,decoy,pilot,kei-intent,pi-query}/` | 集群观测、镜像仓库访问控制、沙箱、集中 AV 扫描节点、诱饵、复核、意图登记、只读查询视图 |
| `.github/workflows/ci.yml` | 路径过滤、Go/Rust/Web/Pages/DYGK/镜像 CI 关卡与文档校验 `docs` job |
| `.github/workflows/release.yml` | `v*` 标签发版：采集端产物、IP 库、多架构镜像、GitHub Release |
| `.github/workflows/pages.yml`、`deception-engine.yml` | 项目主页部署、独立欺骗引擎发布 |
| `CONTRIBUTING.md`、`AGENTS.md` | 贡献流程与代理开发约定 |
| `documentation/tools/check_docs.py` | 文档校验脚本：行号引用、相对链接与锚点（本地与 CI `docs` job 共用） |
