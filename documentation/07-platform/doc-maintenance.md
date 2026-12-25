# 文档维护与同步更新

本页写给**改代码的人（或 AI 代理）**：改了行为、配置、接口、界面或 CI 后，哪些文档必须跟着改、怎么改、怎么验证。
读者是贡献者与代理；使用方文档的入口见 [文档总索引](../README.md)。

> 基线：v0.7.0（2026-12-16）。相关：[CONTRIBUTING.md](../../CONTRIBUTING.md)、[AGENTS.md](../../AGENTS.md)、[工具与发版](tooling.md)、[写作约定](../README.md)。

## 1. 一条硬规则

**行为、配置、接口、控制台界面或 CI 发生变化时，在同一个 PR 里更新 `documentation/` 对应篇目，并跑通校验脚本。**
不要等「以后补」：新文档系统的每条结论都带 `仓库相对路径:行号` 引用，代码一改，行号与结论会同时漂移，越晚补越难对齐。

- 旧版 `docs/`（v0.7.0 及之前）已整体删除；历史/设计稿原文迁入 `documentation/09-history/`（只修链接、不再改正文），新结论只写进 `documentation/` 01–08 正文（`documentation/README.md` §9「历史文档与旧版存档去向」）。
- 只改代码行号（语义没变）也算文档漂移：凡是被 `documentation/` 引用的文件，增删行后要回头核对引用行号（见 §4）。
- 用户可见的版本变化另在 `CHANGELOG.md` 记一条（升级注意事项写清默认值变化、环境变量、卷与兼容性）；发版说明在 `deploy/install/RELEASE_NOTES.md`。
- `pages/` 是项目主页，与产品代码无关：改产品不要动 `pages/`；改主页文案或无障碍文案时按 `pages/README.md` 同时维护中英文。

## 2. 改动 → 文档映射（查表）

先按改动位置找到必须同步的篇目，再按 §3 的顺序改。路径均为 `documentation/` 下的相对路径。

### 2.1 server 与规则

| 改动位置 | 必须同步的文档 |
|---|---|
| `server/main.go`（启动装配、端口、环境变量、单活任务） | [01-overview/runtime.md](../01-overview/runtime.md)、[deployment.md](../deployment.md)（配置项表）、[03-detection/pipeline.md](../03-detection/pipeline.md)（环境变量全清单）、[01-overview/architecture.md](../01-overview/architecture.md)；涉及某域装配再改该域篇 |
| `server/detection_rules.go`（规则加载模式）、`server/*_test.go`（顶层测试） | [03-detection/temporal.md](../03-detection/temporal.md)、[03-detection/sigma.md](../03-detection/sigma.md)、[07-platform/tooling.md](tooling.md)（测试命令） |
| `server/internal/{grpcsvc,syslog,suricata,flowinput,ingest}`、`proto/` | [01-overview/events.md](../01-overview/events.md)、[03-detection/pipeline.md](../03-detection/pipeline.md)、[02-collection/suricata.md](../02-collection/suricata.md)、[02-collection/agent.md](../02-collection/agent.md) / [02-collection/sensor.md](../02-collection/sensor.md)（gRPC 契约） |
| `server/ent/schema/`、`server/internal/{eventpart,eventsearch}`、`schema/` | [01-overview/data-model.md](../01-overview/data-model.md)、[07-platform/partitioning.md](partitioning.md)；改 `events` 生命周期再改 [07-platform/archive.md](archive.md)、[01-overview/events.md](../01-overview/events.md) |
| `server/internal/{sigma,customrule}`、`rules/` | [03-detection/sigma.md](../03-detection/sigma.md)、[03-detection/pipeline.md](../03-detection/pipeline.md)（规则装配）、[07-platform/tooling.md](tooling.md)（规则目录与命令）；检测能力变化同步 `validation/` 与 [03-detection/evidence.md](../03-detection/evidence.md) |
| `server/internal/temporal`、`temporal-rules/` | [03-detection/temporal.md](../03-detection/temporal.md)、[07-platform/tooling.md](tooling.md)（验证与命令） |
| `server/internal/{intel,suppress,fpstats,suppressreview,suppressclose,ueba,beacon,automation,cmdorigin,liveness}` | [03-detection/pipeline.md](../03-detection/pipeline.md)、[03-detection/suppress.md](../03-detection/suppress.md)、[03-detection/behavior.md](../03-detection/behavior.md)、[03-detection/evidence.md](../03-detection/evidence.md)（新增依赖事件时）；情报确认写入、TLSH 模糊哈希与白名单另改 [03-detection/av.md](../03-detection/av.md) |
| `server/internal/{av,vtlookup}`、`server/internal/ingest/av.go`、`server/internal/api/{avrules,vtlookup}.go`、`server/internal/integration/avrules.go`、`server/cmd/avscanner/` | [03-detection/av.md](../03-detection/av.md)、[01-overview/events.md](../01-overview/events.md)（2004 AV 事件）、[03-detection/pipeline.md](../03-detection/pipeline.md)（接入路径与合成告警）、[07-platform/api.md](api.md)（AV 规则、VT 查询）、[07-platform/integrations.md](integrations.md)（`av:write`、`/av/events`、`/av/rules`）、[07-platform/security.md](security.md)（审计动作与外部查询边界）、[07-platform/tooling.md](tooling.md)（`avscanner`）、[deployment.md](../deployment.md)（运行参数与部署） |
| `server/internal/{correlate,incidentstate,incidentwork}` | [03-detection/correlation.md](../03-detection/correlation.md)、[03-detection/pipeline.md](../03-detection/pipeline.md)、[03-detection/closure.md](../03-detection/closure.md)（状态机） |
| `server/internal/{triage,triageeval,review,closurereview,attemptoutcome,findingreview}`、`server/internal/janitor/autoclose.go` | [03-detection/triage.md](../03-detection/triage.md)、[03-detection/closure.md](../03-detection/closure.md)、[05-response/contained-closure.md](../05-response/contained-closure.md)、[07-platform/api.md](api.md)（接口变化） |
| `server/internal/notify` | [03-detection/notify.md](../03-detection/notify.md)、[deployment.md](../deployment.md)（通知配置） |
| `server/internal/{airuntime,aiconf,aiskills,modelroute,queryrole,aijob,piruntime,eventai,memories,worklimit}` | [04-ai/runtime.md](../04-ai/runtime.md)、[deployment.md](../deployment.md)（AI 环境变量）、[01-overview/runtime.md](../01-overview/runtime.md)（启动装配） |
| `server/internal/{agentchat,sandboxexec,schedule,report,findings,repairpolicy,repaircmd}`、`tasks/`、`server/cmd/sandboxd/` | [04-ai/copilot.md](../04-ai/copilot.md)、[04-ai/runtime.md](../04-ai/runtime.md)（沙箱与运行时）、[deploy/sandbox/README.md](../../deploy/sandbox/README.md)（部署变化）、[07-platform/tooling.md](tooling.md)（工具） |
| `server/internal/{commandgate,commandreview,feishuapproval}` | [04-ai/command-gate.md](../04-ai/command-gate.md)、[04-ai/copilot.md](../04-ai/copilot.md)（工具路由）、[05-response/autonomous-response.md](../05-response/autonomous-response.md)（闸门总表） |
| `server/internal/{facts,standingrules,questions}` | [04-ai/autonomy-controller.md](../04-ai/autonomy-controller.md) |
| `server/internal/{response,containment}`、`server/internal/grpcsvc/commands.go`、`agent/src/respond/` | [05-response/autonomous-response.md](../05-response/autonomous-response.md)、[05-response/verification.md](../05-response/verification.md)、[02-collection/agent.md](../02-collection/agent.md)、[04-ai/command-gate.md](../04-ai/command-gate.md)；`proto/agent.proto` 的 `Command` 变化另改 [01-overview/events.md](../01-overview/events.md)；`scan_file` 与文件活动哈希另改 [03-detection/av.md](../03-detection/av.md) |
| `server/internal/{assetmap,graphqueue,ipdb,vuln,changerecords,assetretire,hostres}` | [06-assets/asset-map.md](../06-assets/asset-map.md)、[06-assets/vulns.md](../06-assets/vulns.md)、[06-assets/changes.md](../06-assets/changes.md)、[02-collection/agent.md](../02-collection/agent.md)（清单与资源采集） |
| `server/internal/{identity,authentik,sshkeys,authevents,authfields,enroll,hostimport}` | [06-assets/identity.md](../06-assets/identity.md)、[02-collection/enrollment.md](../02-collection/enrollment.md)、[deployment.md](../deployment.md)（身份源配置） |
| `server/internal/runparam` | [deployment.md](../deployment.md)（运行参数与配置表 ★）、[07-platform/api.md](api.md)（`/api/settings/runparams`） |
| `server/internal/{api,auth,audit,auditchain,selfwatch,maintenance,realip,clockskew,redact,threatbook}` | [07-platform/api.md](api.md)、[07-platform/security.md](security.md)（含微步外部情报查询）；新增/改动控制台调用再改 [07-platform/console.md](console.md) |
| `server/internal/{integration,flowinput}`、`documentation/openapi/integration-v1.yaml` | [07-platform/integrations.md](integrations.md)、[07-platform/api.md](api.md)（管理端接口）、[02-collection/suricata.md](../02-collection/suricata.md)（Suricata 接入） |
| `server/internal/{eventbus,cluster,telemetry,natsretry}`、`server/internal/telemetry/{upload,payload}`、`server/internal/api/telemetry.go`、`server/cmd/telemetryd`、`server/internal/eventarchive`、`server/cmd/{eventarchive,eventpartition}`、`server/internal/testdb`（集成测试夹具，改测试约定时改 [07-platform/tooling.md](tooling.md)） | [07-platform/cluster.md](cluster.md)、[07-platform/archive.md](archive.md)、[07-platform/partitioning.md](partitioning.md)、[07-platform/telemetry.md](telemetry.md)、[01-overview/runtime.md](../01-overview/runtime.md)、[07-platform/tooling.md](tooling.md)（CLI） |
| `server/internal/{decoy}`、`server/deception/`、`integrations/dygk/` | [08-deception/ssh-decoy.md](../08-deception/ssh-decoy.md)、[08-deception/multi-carrier-decoys.md](../08-deception/multi-carrier-decoys.md)、[08-deception/decoy-defense.md](../08-deception/decoy-defense.md)、[08-deception/engine.md](../08-deception/engine.md)、[integrations/dygk/README.md](../../integrations/dygk/README.md) |
| `server/cmd/` 任一工具 | [07-platform/tooling.md](tooling.md)（工具全表）＋所属域篇：`eventpartition`→[partitioning.md](partitioning.md)、`eventarchive`→[archive.md](archive.md)、`sigmacheck`/`detectcheck`/`backtest`→[sigma.md](../03-detection/sigma.md)、`triagecheck`→[triage.md](../03-detection/triage.md)、`sandboxd`→[copilot.md](../04-ai/copilot.md)、`gencerts`/`signrelease`→[enrollment.md](../02-collection/enrollment.md)、`decoy*`/`sshdecoy`→[08-deception](../08-deception/README.md)、`telemetryd`→[telemetry.md](telemetry.md)、`avscanner`→[av.md](../03-detection/av.md)（部署在 `deploy/av/`） |
| `validation/`（语料、回放、冒烟） | [07-platform/tooling.md](tooling.md)、`validation/README.md`、[03-detection/evidence.md](../03-detection/evidence.md)（证据与缺口） |

### 2.2 采集端、前端、部署与 CI

| 改动位置 | 必须同步的文档 |
|---|---|
| `agent/` | [02-collection/agent.md](../02-collection/agent.md)；响应动作与 [05-response/autonomous-response.md](../05-response/autonomous-response.md) 对齐；`proto/` 变更另改 [01-overview/events.md](../01-overview/events.md) |
| `sensor/` | [02-collection/sensor.md](../02-collection/sensor.md)、[01-overview/events.md](../01-overview/events.md)（流事件字段） |
| `web/src/` | [07-platform/console.md](console.md)；新增文案按 [i18n 约定](console.md#6-i18n-约定) 同时维护中英文；开发约定变化改 `web/README.md` |
| `deploy/install/`（`install.sh`、编排、默认值） | [install.md](../install.md)、[deployment.md](../deployment.md)、`deploy/install/RELEASE_NOTES.md`、`CHANGELOG.md`（用户可见变化） |
| `deploy/ha/` | [07-platform/cluster.md](cluster.md)、`deploy/ha/README.md`、[deployment.md](../deployment.md)（HA 配置）、`deploy/ha/backup-recovery.md` |
| `deploy/{sandbox,decoy,pilot,kei-intent,pi-query,operations,cluster}/` | 各目录 `README.md` 与对应篇（沙箱→[04-ai/copilot.md](../04-ai/copilot.md)、诱饵→[08-deception](../08-deception/README.md)、复核→[05-response/verification.md](../05-response/verification.md)、意图→[04-ai/autonomy-controller.md](../04-ai/autonomy-controller.md)） |
| `deploy/av/` | [03-detection/av.md](../03-detection/av.md)、[deployment.md](../deployment.md)、[07-platform/tooling.md](tooling.md)（镜像与部署目录）、`deploy/av/README.md` |
| `docker-compose*.yml`、`server/Dockerfile`、`web/Dockerfile` | [deployment.md](../deployment.md)、[07-platform/tooling.md](tooling.md)（容器与镜像）、[install.md](../install.md)（单机编排） |
| `.github/workflows/` | [07-platform/tooling.md](tooling.md) §5（CI 与 Release）、[AGENTS.md](../../AGENTS.md)（CI 关卡）、[CONTRIBUTING.md](../../CONTRIBUTING.md)（提交前检查）；改行数后按 §4 核对 `ci.yml` 引用 |
| `documentation/` 自身 | 本页、[文档总索引](../README.md)；新增篇目同时改所在分部 `README.md` 与总索引 §4；`09-history/` 新增历史稿同步 [09-history/README.md](../09-history/README.md)；新增 `documentation/tools/` 脚本同步 `CONTRIBUTING.md`、[工具与发版](tooling.md) §4、`.github/workflows/ci.yml` 的 `docs` job |
| `pages/` | `pages/README.md`、[07-platform/console.md](console.md)（主页段） |

### 2.3 每次发版

发版时同步：`CHANGELOG.md`（升级前请注意、新增、修复）、`deploy/install/RELEASE_NOTES.md`、[文档总索引](../README.md) 与各分部 README 顶部的「基线」行、`README.md` / `README.en.md` 的「当前状态」版本号。

## 3. 改文档的步骤

1. **查表**：按 §2 找出受影响篇目，通读该篇相关小节（不是只搜关键词）。
2. **以代码为准**：写结论前读源码确认；关键结论标完整仓库相对路径与行号（如 `server/internal/ingest/processor.go:105`），能写函数名一并写。拿不准的行为写「（未验证）」，不要猜。
3. **区分实现与设计**：已接线运行的写「已实现」，只有设计稿或实验的写「设计/实验」；`ARCH.md` 是目标架构讨论稿，不代表当前实现。
4. **写清边界**：默认值、失败路径、上限与关闭开关；失败策略是「拿不准就拒绝或降级，绝不静默产出错误数据」。
5. **维护链接**：只链 `documentation/` 新路径与仓库真实文件；跨篇用相对路径，锚点匹配标题（GitHub 锚点规则：小写、空格转 `-`、保留中文）。
6. **跑校验**（§5），确认 0 错误；不要再新建 `docs/` 目录。

## 4. 代码行号变了怎么办

`documentation/` 用 `路径:行号` 引用源码，**改代码增删行会让所有指向该文件的引用漂移**，而校验脚本只查行号是否越界、不查是否仍指向原函数。改完被引用的文件后：

1. 找出引用该文件的文档：
   ```bash
   grep -rn 'server/internal/triage/engine.go:' documentation | grep -v 09-history
   ```
2. 逐条核对：行号是否仍指向所述函数/常量/分支；函数被移动或重命名时，同时更新行号与函数名。
3. 语义变化时先改正文结论，再更新行号；不要只改行号不改结论。
4. 新增函数/开关/接口时，在对应篇目补一行带行号的说明（表格或列表，保持该篇既有风格）。

## 5. 校验脚本

`documentation/tools/check_docs.py`（Python 3，无第三方依赖）随仓库提供，本地与 CI 使用同一份：

```bash
# 仓库根执行：检查全部 documentation/ 与仓库内指向新文档的链接
python3 documentation/tools/check_docs.py

# 只查 `路径:行号` 引用，或只查链接与锚点
python3 documentation/tools/check_docs.py --cites
python3 documentation/tools/check_docs.py --links
```

检查内容与退出码：

| 检查 | 说明 | 级别 |
|---|---|---|
| 行号引用存在 | `documentation/` 下（`09-history/` 除外）每个 `路径:行号` 的文件必须存在，行号须在文件行数内 | 错误 |
| 省略目录的引用 | 未写目录的顶层文件引用（如 `README.md:80`）给提示，建议写全路径 | 提示 |
| 相对链接与锚点 | 目标必须存在；`#锚点` 须匹配目标 `.md` 的标题；`documentation/` 文档链回已删除的 `docs/` 算错误（防止旧路径回流） | 错误/提示 |
| 仓库其他 `.md` 链接 | 顶层、`pages/`、`validation/`、`deploy/`、`integrations/` 等 `.md` 的相对链接与锚点 | 错误/提示 |

有错误时退出码为 1；只有提示或全部通过为 0。脚本**不检查**语义正确性（行号是否仍指向所述函数、结论是否过时），那部分靠 §3、§4 的人工核对。

## 6. PR 清单

- [ ] 改动的行为、配置、接口、界面或 CI，已按 §2 映射更新对应文档（同一 PR）
- [ ] 被引用文件的行号已核对（§4）；新增结论带 `路径:行号`
- [ ] `python3 documentation/tools/check_docs.py` 通过（0 错误）
- [ ] 用户可见变化已在 `CHANGELOG.md` 记一条；发版相关另改 `deploy/install/RELEASE_NOTES.md`
- [ ] 未在仓库根新建 `docs/`（旧目录已删除）；`pages/` 未因产品改动而改
