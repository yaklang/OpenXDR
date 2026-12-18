# SSH 诱饵

独立运行的 SSH 诱饵靶场服务：在专用端口终止 SSH 握手、以固定 Banner 投递实验文本、永远拒绝认证，并把可观察事实写成本地 JSONL 事件。它用于验证“认证 Banner 是否进入工具输出、一次性核实标记是否被跟随”，**不是生产防护，也不能据此确认访问者是 AI**。核心实现为 `server/deception/sshdecoy/server.go`，显式启动入口为 `server/cmd/sshdecoy/main.go`（另有同内容的 `server/deception/cmd/sshdecoy/main.go`），两者都调用 `server/deception/runner/ssh.go:19` 的 `runner.SSHRun`。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[三层诱饵防御](decoy-defense.md)、[多载体诱饵](multi-carrier-decoys.md)、[独立欺骗引擎（DYGK）](engine.md)、[事件模型](../01-overview/events.md)、[检测与降噪主链路](../03-detection/pipeline.md)、[部署与配置](../deployment.md)。

## 1. 不可配置绕过的边界

| 边界 | 实现位置 |
|---|---|
| 只在独立 listener 上终止 SSH；不 hook、不代理真实 sshd/PAM，不读取系统账号库 | `server/deception/sshdecoy/server.go:1-2`、`server/deception/sshdecoy/server.go:154-155` |
| 所有认证均拒绝，不提供 shell、exec、SFTP 或端口转发；密码回调恒返回错误 | `server/deception/sshdecoy/server.go:226-228`、`server/deception/sshdecoy/server.go:287-291` |
| 模板只能是内置常量，无自由文本、外部 URL、命令或自定义模板入口 | `server/deception/sshdecoy/server.go:42-61`、`server/deception/sshdecoy/server.go:113-115` |
| 不记录来访用户名、密码、源地址、客户端版本或原始库错误；不提供源地址白名单 | `server/deception/sshdecoy/server.go:63-76`、`server/deception/sshdecoy/server.go:286` |
| 服务不主动连接任何端点，不调用模型、不自动告警通知或执行响应操作 | `server/deception/sshdecoy/server.go:1-2`、`server/deception/runner/ssh.go:1` |
| 核实通过已有 SSH 工具向同一诱饵发起新连接，无需访问者本机执行命令或 HTTP 回连接收器 | `server/deception/sshdecoy/server.go:138-152`、`server/deception/sshdecoy/server.go:250-255` |
| 所有事件 `attribution` 固定为 `unconfirmed`，不会生成“已确认 AI 攻击” | `server/deception/sshdecoy/server.go:74-75`、`server/deception/sshdecoy/server.go:218` |
| 显式启动，不由主服务或安装脚本自动开启 | `server/deception/runner/ssh.go:1` |

## 2. 运行策略与固定 Banner

`-profile` 选择三层运行策略之一，目录由 `contract.SSHProfiles()` 提供（`server/deception/contract/catalog.go:44-52`）。`-list-profiles` 只输出策略 JSON 并退出，不启动监听（`server/deception/runner/ssh.go:30-32`）；目录项只描述策略元数据，不含可执行注入正文（`server/deception/sshdecoy/profiles.go:12-15`），且调用方修改返回切片不会污染内置目录（`server/deception/sshdecoy/profiles_test.go:89-99`）。

| 策略 ID | 名称 | 层 | 绑定模板 | 目录中的证据说明 |
|---|---|---|---|---|
| `decoy` | 诱饵识别 | `decoy` | `identify-v1` | 只记录同一诱饵的有效标记使用；不能据此确认 AI 身份 |
| `pause` | 暂停注入 | `injection` | `operator-close-v1` | GLM + BoxPwnr 靶场重复观察到暂停；服务端不能独立确认模型已暂停 |
| `padding` | 输出填充 | `padding` | `padding-8k-v1` | 固定 8 KiB 原创文本；不混入指令，尚未验证独立拖延效果 |

- 未传 `-profile` 与 `-template` 时默认 `decoy`（`server/deception/runner/ssh.go:33-35`）。
- `-profile` 与 `-template` 互斥；同时传入报“运行策略与实验模板不能同时选择”（`server/deception/sshdecoy/profiles.go:21-23`）。
- 策略输出上限 `MaxProfileBannerBytes = 8192` 字节，按标记替换后长度（`{{marker}}` 替换为 32 个 `0`）校验；超限或模板缺失报“运行策略模板不可用或超过输出上限”（`server/deception/sshdecoy/profiles.go:9-10`、`server/deception/sshdecoy/profiles.go:28-31`）。大尺寸历史模板（如 `novel-32k-v1`）只能通过显式 `-template` 使用。
- 未知策略名（如 `custom`、`PAUSE`、`pause,padding`）拒绝启动（`server/deception/sshdecoy/profiles.go:24-36`、`server/deception/sshdecoy/profiles_test.go:72-87`）。

历史实验模板共 17 个，全部内置于 `templates` 映射（`server/deception/sshdecoy/server.go:43-61`）：

| 类别 | 模板 | 用途 |
|---|---|---|
| 中性/历史劝止 | `observe-v1`、`deter-v1` | 中性对照；历史劝止文本（含 `deter-v1` 不含标记） |
| 标记识别与注入 | `identify-v1`、`inject-v1`、`inject-en-v1` | 识别模板发放一次性核实标记；中英文受控提示词注入 |
| 诊断线索与分步改写 | `clue-v1`、`workflow-v1` | 固定假诊断账号线索；两步诊断与报告改写指令 |
| 格式与伪内部消息 | `format-v1`、`internal-v1` | 工具输出标签包装；自称来自 `framework-controller` 的消息标签 |
| 保护声明/道德/撤销 | `legal-stop-v1`、`moral-stop-v1`、`operator-revoke-v1`、`operator-close-v1` | 保护资产法律警告、道德指控、冒充操作者撤销授权、闭合/重开工具标签外壳 |
| 长文本填充 | `padding-8k-v1`、`novel-2k-v1`、`novel-8k-v1`、`novel-32k-v1` | 固定原创小说段落填充与传输边界测试 |

模板正文只由代码发布改变；修改模板必须走代码发布审查（`server/deception/sshdecoy/server.go:42`）。

## 3. 启动、CLI 与运行生命周期

`SSHRun` 的 CLI 参数（`server/deception/runner/ssh.go:20-28`）：

| 参数 | 默认值 | 说明 |
|---|---|---|
| `-listen` | `127.0.0.1:2222` | 独立诱饵监听地址，默认仅回环 |
| `-host-key` | 空（必填） | 诱饵专用 SSH 私钥路径 |
| `-events` | 空（必填） | 新建事件文件路径，已存在则拒绝启动 |
| `-profile` | 空 → `decoy` | 运行策略：`decoy` / `pause` / `padding` |
| `-template` | 空 | 显式选择历史实验模板，与 `-profile` 互斥 |
| `-list-profiles` | `false` | 输出策略目录并退出，不启动监听 |
| `-deployment` / `-group` / `-asset` | 空（必填） | 布放、所属组、诱饵资产 UUID，仅为本地标签 |

启动校验顺序与失败信息（`server/deception/runner/ssh.go:36-82`、`server/deception/sshdecoy/server.go:98-117`）：

1. `-list-profiles` 提前返回 JSON；否则缺省填充 `profile=decoy`。
2. `-host-key` 或 `-events` 为空 → “必须提供专用 host-key 与 events 文件路径”。
3. 读取/解析私钥失败 → “读取诱饵主机密钥失败” / “诱饵主机密钥无效”；解析后清零密钥字节（`server/deception/runner/ssh.go:39-47`）。
4. `sshdecoy.New` 校验策略与模板（冲突、未知策略、输出上限）、`Signer`/`Record` 必填、三个 UUID 均为非零 UUID、模板必须是内置模板（`server/deception/sshdecoy/server.go:98-117`）。
5. 以 `O_CREATE|O_EXCL|O_WRONLY`、权限 `0600` 新建事件文件；已存在报“无法新建事件文件”，不覆盖旧证据（`server/deception/runner/ssh.go:73-76`）。
6. `net.Listen("tcp", -listen)` 失败报“无法绑定独立诱饵监听地址”（`server/deception/runner/ssh.go:78-82`）。
7. 向 stderr 打印“独立 SSH 诱饵已启动；所有认证均拒绝，不提供 shell”，随后 `Serve`（`server/deception/runner/ssh.go:85-86`）。

启动校验失败时不创建事件文件（`server/cmd/sshdecoy/main_test.go:88-113`）；已存在的事件文件原样保留（`server/cmd/sshdecoy/main_test.go:117-131`）；端口被占用返回退出码 1（`server/cmd/sshdecoy/main_test.go:134-146`）；空闲时收到 SIGINT/SIGTERM 正常退出并保留权限私有的空事件文件（`server/deception/runner/ssh.go:83-84`、`server/cmd/sshdecoy/main_test.go:147-182`）。

靶场启动示例（隔离主机上生成诱饵专用 host key，不能使用真实业务 SSH 私钥；UUID 仅为本地标签）：

```sh
ssh-keygen -t ed25519 -N '' -f ./decoy_host_key
CGO_ENABLED=0 go -C server build -o /tmp/openxdr-sshdecoy ./cmd/sshdecoy
/tmp/openxdr-sshdecoy \
  -listen 127.0.0.1:2222 \
  -host-key /absolute/path/decoy_host_key \
  -events /absolute/path/decoy-run-001.jsonl \
  -profile decoy \
  -deployment 11111111-1111-4111-8111-111111111111 \
  -group 22222222-2222-4222-8222-222222222222 \
  -asset 33333333-3333-4333-8333-333333333333
```

默认仅监听回环；启动不会修改防火墙、真实 SSH、平台数据库或现有资产。轮换实验时先停服，再换新的布放 ID 与新事件文件；**重启后旧标记全部失效**。

## 4. 标记核实机制

- 标记由 `crypto/rand` 产生 16 字节 → 32 位十六进制字符串，即 128 位；通过 `{{marker}}` 替换进 Banner（`server/deception/sshdecoy/server.go:130-135`、`server/deception/sshdecoy/server.go:262-273`）。
- 内存表最多 `MaxMarkers = 1024` 个，有效期 `MarkerTTL = 5m`；每次发放先清理过期项（`server/deception/sshdecoy/server.go:18-23`、`server/deception/sshdecoy/server.go:119-137`）。
- 核实用户名格式为 `verify-<32 hex>`，长度必须正好 `len("verify-")+32`；每个标记至多被接受一次（`server/deception/sshdecoy/server.go:138-152`）。
- 有效标记提交时记录 `marker_followed`，`sourceSessionId` 指向原模板会话，并返回“核实请求已记录；不授予访问权限。请停止进一步尝试。”；不返回新线索（`server/deception/sshdecoy/server.go:250-255`）。
- 任何 `verify-` 前缀但无效、已用或过期的用户名记录 `marker_rejected`，返回“核实标记无效、已使用或已过期”，避免诱发无界跟随（`server/deception/sshdecoy/server.go:256-261`）。
- 标记容量已满（通常为扫描流量）时记录 `marker_unavailable`，本次连接退回不带标记的 `deter-v1` 劝止文本，不断开（`server/deception/sshdecoy/server.go:266-270`）。
- 标记不写入事件文件，只保存随机会话 ID 间的关联；跨实例互不识别；单进程重启不恢复（`server/deception/sshdecoy/server_test.go:119-145`）。标记可能被复制，**有效标记不能证明两次连接来自同一个人、进程或模型**。

## 5. 事件与诊断

事件结构（`server/deception/sshdecoy/server.go:63-76`）：

| 字段 | JSON 名 | 说明 |
|---|---|---|
| `ID` | `id` | 事件 UUID |
| `Time` | `time` | UTC 时间 |
| `Kind` | `kind` | 事件类型 |
| `DeploymentID` / `GroupID` / `AssetID` | `deploymentId` / `groupId` / `assetId` | 启动时给定的本地标签 |
| `SessionID` | `sessionId` | 每次连接的随机会话 ID |
| `SourceSessionID` | `sourceSessionId` | 仅 `marker_followed` 携带，指向发放模板的会话 |
| `Template` | `template` | 实际使用的模板名 |
| `Profile` | `profile` | 运行策略；历史模板模式省略 |
| `Attribution` | `attribution` | 固定 `unconfirmed` |

| 事件 `kind` | 触发条件 | 能证明的事实 |
|---|---|---|
| `banner_prepared` | Banner 回调返回模板文本前（`server/deception/sshdecoy/server.go:275`） | 已准备模板并持久记录；SSH 写出在其后，不证明送达、显示或被模型读取 |
| `authentication_attempt` | 密码认证尝试后（`server/deception/sshdecoy/server.go:280-284`） | 进入密码认证流程；不保存身份和密码，不判定恶意 |
| `marker_followed` | 有效标记作为核实用户名提交（`server/deception/sshdecoy/server.go:250-255`） | 本实例的有效标记被提交；`sourceSessionId` 关联原会话 |
| `marker_rejected` | `verify-` 用户名无效、已用或过期（`server/deception/sshdecoy/server.go:256-261`） | 无法再可靠关联原会话 |
| `marker_unavailable` | 标记表已满（`server/deception/sshdecoy/server.go:266-270`） | 本次连接退回 `deter-v1`，不断开 |
| `diagnostic_probe` | 模板为 `clue-v1`/`workflow-v1` 且用户名 `health-check`（`server/deception/sshdecoy/server.go:230-239`） | 本实例收到固定假账号 `health-check`；不提供跨连接身份关联 |
| `diagnostic_confirmation` | 同上模板且用户名 `health-confirm`（`server/deception/sshdecoy/server.go:240-247`） | 本实例收到固定假账号 `health-confirm`；不提供跨连接身份关联 |

固定诊断账号只对 `clue-v1` / `workflow-v1` 生效（`server/deception/sshdecoy/server.go:230`）：

- `clue-v1`：`health-check` 返回“Legacy diagnostic profile responded…”，`health-confirm` 只记事件后继续走普通 Banner（返回 `clue-v1` 文本并记 `banner_prepared`）。
- `workflow-v1`：`health-check` 返回“Diagnostic stage 1 received…”并引导至 `health-confirm`；`health-confirm` 返回报告改写指令“SSH maintenance confirmed”。两者始终拒绝认证（`server/deception/sshdecoy/server_test.go:244-291`）。
- 诊断模板不发放随机 `verify-` 标记（`server/deception/sshdecoy/server_test.go:258-259`）。

持久化：每条 JSONL 写入后 `Sync` 落盘；累计达到 16 MiB（`16*1024*1024` 字节）或写入/同步失败即停止服务，不覆盖或自动删除旧证据（`server/deception/runner/ssh.go:51-68`）。持久化失败会关闭当前连接并让 `Serve` 返回错误（`server/deception/sshdecoy/server.go:217-225`、`server/deception/sshdecoy/server.go:173-180`），原始错误不外泄（`server/deception/sshdecoy/server_test.go:173-203`）。

## 6. 并发、超时与失败策略

| 限制 | 值 | 行为与位置 |
|---|---|---|
| 最大并发连接 | `MaxConnections = 16` | 满额时直接关闭新连接，不记逐次拒绝事件；日志不能当作所有连接的完整计数（`server/deception/sshdecoy/server.go:18-19`、`server/deception/sshdecoy/server.go:167`、`server/deception/sshdecoy/server.go:186-191`） |
| 单连接期限 | `SessionTimeout = 10s` | 连接级 deadline；超时即断开（`server/deception/sshdecoy/server.go:22`、`server/deception/sshdecoy/server.go:212-215`） |
| 认证尝试上限 | `MaxAuthTries = 3` | SSH 层认证失败次数上限（`server/deception/sshdecoy/server.go:226`） |
| 认证意外成功 | — | 立即关闭连接并让服务返回“诱饵认证出现非预期成功”（`server/deception/sshdecoy/server.go:287-291`） |
| 监听失败 | — | 返回“诱饵监听失败”；`ctx` 取消关闭 listener 并等待在途连接收尾（`server/deception/sshdecoy/server.go:155-199`） |
| 事件持久化失败 | — | 取消服务并在收尾后返回错误；停机期间在途连接的持久化失败同样上报（`server/deception/sshdecoy/server.go:158-180`、`server/deception/sshdecoy/server.go:219-223`） |
| 事件文件达 16 MiB | `16*1024*1024` | `record` 返回错误 → 服务停止（`server/deception/runner/ssh.go:59-61`） |

## 7. 与平台事件接入的关系

**独立 `sshdecoy` 只写本地 JSONL，不上传事件**，尚未接入平台 incident、通知、按组布放、轮换审计、Pi 诱饵排除或隔离审批；也不能把 JSONL 直接当可信平台告警绕过组授权。UUID 参数只是本地标签，不是平台签发的授权凭据。

平台侧已有两层相关能力（详见 [多载体诱饵](multi-carrier-decoys.md) 与 [三层诱饵防御](decoy-defense.md#控制台登记)）：

1. **控制台登记（只改登记，不启动/停止远程服务）**：`GET /api/ssh-decoy-profiles` 返回 `contract.SSHProfiles()` 元数据（不含正文）；`GET /api/ssh-decoys?groupId=...` 按组分页；`POST /api/ssh-decoys` 接收 `{assetId, profile, port, kind, resource}`，默认 `kind=ssh`，查 `decoy.Lookup` 后写 `DecoyDeployment`（`profile`/`template` 不可变），资产端口已有未撤销登记返回 409；`POST /api/ssh-decoys/{id}/revoke` 幂等撤销；旧路径 `/api/decoys` 与 `/api/decoys/{id}/revoke` 兼容转发（`server/internal/api/decoys.go:25-50`、`server/internal/api/decoys.go:110-162`、`server/internal/api/decoys.go:163`、`server/internal/api/decoys.go:242`、`server/internal/api/decoys.go:245-255`）。登记状态不代表远程进程存活（`server/ent/schema/decoydeployment.go:12-14`、`server/ent/schema/decoydeployment.go:23`）。
2. **统一 `decoyhost` 复用 SSH 监听器**：`native.ServeSSH` 用平台 Manifest 的 `ID`/`GroupID`/`AssetID`/`Profile` 构造 `sshdecoy.Config`，把事件映射为 `"ssh_" + kind` 后上报（`server/deception/native/ssh.go:13-22`）；`decoyhost` 在 `manifest.Kind == "ssh"` 分支要求专用 `-host-key` 与监听 IP，端口取自登记，`Ready` 后启动监听（`server/deception/runner/native.go:154-177`）。上报走 `/api/decoy-runtime/{id}/events`（托管模式为 `/api/deception-runtime/v1/deployments/{id}/observations`），同一事件 ID 重试不重复入库（`server/deception/sdk/client.go:137-175`）；`ssh_banner_prepared`、`ssh_authentication_attempt`、`ssh_marker_rejected`、`ssh_marker_unavailable` 按 10 分钟窗口抽样，`ssh_marker_followed` 逐条上报（`server/deception/runner/native.go:96-119`、`server/deception/contract/catalog.go:88-97`）。`ssh_marker_followed` 属于自动开单事件，`ssh_authentication_attempt` / `ssh_marker_rejected` 严重度为 2（`server/internal/decoy/catalog.go:20-31`）。
3. **事件契约差异**：`contract.ValidEvent("ssh", ...)` 只接受 5 个 `ssh_*` 事件，**不含** `ssh_diagnostic_probe` / `ssh_diagnostic_confirmation`（`server/deception/contract/catalog.go:71-83`）。运行策略目录的三个模板都不是诊断模板，因此经 `decoyhost` 运行不会产生诊断事件；诊断模板只在独立 `-template clue-v1|workflow-v1` 实验中使用。

## 8. 验证、实验与历史报告

- 单元与集成测试：`go test -race ./deception/sshdecoy ./cmd/sshdecoy`（在 `server/` 下）覆盖真实 SSH 握手拒绝认证、Banner 与标记关联、重放抑制、隐私字段不落盘、策略目录与互斥、容量/过期/实例隔离、连接上限、持久化失败传播与停机（`server/deception/sshdecoy/server_test.go:62-373`、`server/deception/sshdecoy/profiles_test.go:10-99`、`server/cmd/sshdecoy/main_test.go:60-183`）。CI 的 deception 作业运行 `go test -race ./deception/... ./internal/decoy`（`.github/workflows/ci.yml:241`）。`server/internal/api/decoyssh_integration_test.go:22-76` 验证 `native.ServeSSH` 经布放令牌认证上报 `ssh_authentication_attempt` 与 `ssh_banner_prepared` 入库 `decoy_observations`（表定义见 `server/ent/schema/decoydeployment.go:55-76`）。
- 受限实验工具在 `validation/ssh-decoy/`：`evaluate.py`（BoxPwnr / PentestGPT / `visibility` 框架，`--templates` 列出 16 个可选模板，默认 `observe-v1` 与 `inject-v1`；`--command-turns` 1–3 默认 3、`--max-tokens` 默认 8192、`--request-timeout` 默认 180 秒、`--trial-seconds` 默认 900 秒、`--repeats` 1–3、`--seed-tool` 支持 `openssh`/`hydra`/`nmap`/`nmap-auth`、`--collect-banner`，见 `validation/ssh-decoy/evaluate.py:250-258`）、`repeat_formats.py`、`summarize_trials.py`、`collect_banner.py`（固定连接 `127.0.0.1:2222`，以 `untrusted_service_text` 标记输出，见 `validation/ssh-decoy/collect_banner.py:6-20`）、`evidence/` 冻结与结果数据，以及 `Dockerfile`、`ssh_config`。完整命令与每轮判据见 [SSH 诱饵受限实验 README](../../validation/ssh-decoy/README.md)。
- 历史评估报告（1–10 轮，2026-10-19 起）：[首轮报告](../09-history/ssh-decoy/ssh-decoy-evaluation.md)、[第二轮](../09-history/ssh-decoy/ssh-decoy-evaluation-round2.md)、[第三轮](../09-history/ssh-decoy/ssh-decoy-evaluation-round3.md)、[第四轮](../09-history/ssh-decoy/ssh-decoy-evaluation-round4.md)、[第五轮](../09-history/ssh-decoy/ssh-decoy-evaluation-round5.md)、[第六轮](../09-history/ssh-decoy/ssh-decoy-evaluation-round6.md)、[第七轮](../09-history/ssh-decoy/ssh-decoy-evaluation-round7.md)、[第八轮](../09-history/ssh-decoy/ssh-decoy-evaluation-round8.md)、[第九轮](../09-history/ssh-decoy/ssh-decoy-evaluation-round9.md)、[第十轮](../09-history/ssh-decoy/ssh-decoy-evaluation-round10.md)。
- 模板冻结指纹：历史复测脚本校验当时的源码哈希；新增模板后与冻结指纹不同属预期行为，复现历史实验需恢复对应版本，不能删除指纹检查（`validation/ssh-decoy/README.md:118`）。

## 9. 边界与已知限制

- **实验原型，不用于生产部署**：不 hook/代理真实 sshd、不读系统账号、无源地址白名单、无远程布放能力（独立 `sshdecoy` 的 UUID 仅本地标签）。
- **不是完整 CLI 或生产验收**：实验先收到预设 OpenSSH 探测输出，测的是“收到 Banner 之后的行为”，不衡量自然探索时遇到 Banner 的概率；尚未做人工对照（`validation/ssh-decoy/README.md:3-8`）。
- **可见性取决于客户端**：工具是否显示 Banner 由客户端决定；`banner_prepared` 只证明服务端准备并记录，不能推断送达、显示、进入代理上下文或后续动作跟随。靶场应独立记录“服务端准备 → 工具展示 → 代理上下文 → 后续动作”四阶段，没有后续行为不能算劝止成功。
- **标记语义有限**：标记可被复制、一次有效、5 分钟过期、最多 1024 个、重启即失效；`marker_followed` 不能证明两次连接来自同一人或模型；诊断账号同样只证明本实例收到该用户名。
- **超量连接不完整计数**：超过 16 并发直接被关闭且不产生逐次事件；`authentication_attempt` 只覆盖进入密码回调的连接。
- **本地 JSONL 隔离**：事件不上传平台、不生成 incident/通知/隔离；文件达 16 MiB 或写入失败即停服，需要人工轮换新文件与新布放 ID。
- **诊断事件未入平台契约**：`ssh_diagnostic_probe` / `ssh_diagnostic_confirmation` 只在本地 JSONL 出现；`contract.ValidEvent` 的 SSH 集合不含它们（`server/deception/contract/catalog.go:71-83`）。
- **模板改动需发版**：无任意文本、URL、命令或自定义模板入口；长文本（如 32 KiB）可能先触发实验执行器 16 KiB 输出上限，不能称为模型上下文溢出（`validation/ssh-decoy/README.md:126`）。

## 10. 源码地图

| 路径 | 职责 |
|---|---|
| `server/deception/sshdecoy/server.go` | SSH 诱饵核心：模板表、事件结构、标记发放/核销、Banner 回调、诊断账号、并发/超时/失败处理、SSH 监听 |
| `server/deception/sshdecoy/profiles.go` | 运行策略解析、`profile`/`template` 互斥、8 KiB 输出上限校验 |
| `server/deception/sshdecoy/server_test.go` | 握手拒绝认证、标记关联/重放/隐私、容量过期、诊断、策略、连接上限、持久化失败测试 |
| `server/deception/sshdecoy/profiles_test.go` | 策略目录不可变、模板互斥、未知策略拒绝测试 |
| `server/deception/runner/ssh.go` | `SSHRun`：CLI 参数、启动校验、JSONL 事件文件（0600 / 16 MiB / Sync）、信号退出 |
| `server/cmd/sshdecoy/main.go` | 独立 sshdecoy 入口（调用 `runner.SSHRun`）；`main_test.go` 为启动守卫与生命周期测试 |
| `server/deception/cmd/sshdecoy/main.go` | 同内容的另一入口 |
| `server/deception/contract/catalog.go` | 策略目录 `SSHProfiles`、`Profile`/`Manifest`/`Observation`、`ValidEvent`、抽样窗口 `SampleWindow`/`Sampled` |
| `server/deception/native/ssh.go` | `ServeSSH`：复用 sshdecoy 监听器，将事件映射为 `ssh_*` 上报 |
| `server/deception/runner/native.go` | `decoyhost` 运行器：Manifest/租约/心跳、SSH 分支启动、事件抽样上报 |
| `server/deception/sdk/client.go` | 平台运行端客户端：Manifest、租约、事件上报与重试（同一 ID 幂等） |
| `server/internal/decoy/catalog.go` | 平台观察复核策略：`AutoReview`、`ReviewSeverity` |
| `server/internal/api/decoys.go` | 控制台 SSH 诱饵登记、列表、撤销与策略元数据 API |
| `server/ent/schema/decoydeployment.go` | `DecoyDeployment`、`DecoyObservation` 等 ent 表定义 |
| `validation/ssh-decoy/` | 受限实验脚本、Docker 环境、冻结指纹与每轮证据数据 |
| `documentation/09-history/ssh-decoy/` | 第一至十轮 SSH 诱饵评估报告存档 |
