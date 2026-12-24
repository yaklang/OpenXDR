<p align="center"><img src="documentation/images/readme/hero-zh.jpg" alt="OpenXDR：开源的自治 XDR，从察觉到处置，它自己走完" width="100%"></p>

<p align="center">
  <a href="https://github.com/yaklang/OpenXDR/actions/workflows/ci.yml"><img src="https://github.com/yaklang/OpenXDR/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License"></a>
  <br>
  中文 | <a href="README.en.md">English</a>
</p>

<h3 align="center">开源的自治 XDR：EDR + SIEM + 全流量分析</h3>
<p align="center"><b>从察觉到处置，它自己走完；你只需审阅，或者推翻。</b></p>

## 从察觉到处置

<p align="center"><img src="documentation/images/readme/loop-zh.jpg" alt="闭环流程：采集、检测、降噪、AI 研判、处置、复核与撤回、结案审计" width="100%"></p>

确定性信号秒级遏制，研判结论分级处置；每个决定写下理由，每次处置都能撤回。
详见 [自主响应与自身防护](documentation/05-response/autonomous-response.md)、[检测链路](documentation/03-detection/pipeline.md)、[已遏制事件自动结案](documentation/05-response/contained-closure.md)。

## 能力

<p align="center"><img src="documentation/images/readme/caps-zh.jpg" alt="能力：接入与采集、检测与降噪、AI 研判与巡检、自主响应、平台自身防护、资产与攻击面" width="100%"></p>

| 能力 | 文档 |
|---|---|
| 接入与采集 | [采集端](documentation/02-collection/agent.md) · [文档导入与主机纳管](documentation/02-collection/enrollment.md) |
| 检测与降噪 | [检测链路](documentation/03-detection/pipeline.md) · [时序检测](documentation/03-detection/temporal.md) · [跨主机关联](documentation/03-detection/correlation.md) |
| AI 研判与巡检 | [AI 运行时与巡检](documentation/04-ai/runtime.md) · [AI 原生架构](documentation/09-history/ai-native.md) |
| 自主响应与自身防护 | [自主响应与自身防护](documentation/05-response/autonomous-response.md) |
| 资产、攻击面与漏洞 | [资产图谱与攻击面](documentation/06-assets/asset-map.md) · [软件漏洞](documentation/06-assets/vulns.md) |

## 架构

<p align="center"><img src="documentation/images/readme/arch-zh.jpg" alt="架构：agent、流量探针、syslog 接入 server，经 NATS JetStream 与 PostgreSQL 输出到控制台、通知与签名处置指令；高可用为两节点加 witness" width="100%"></p>

详见 [架构](documentation/01-overview/architecture.md)、[高可用部署](deploy/ha/README.md)、[集群与可观测性](documentation/07-platform/cluster.md)。

## 自治总控

<p align="center"><img src="documentation/images/readme/ctrl-zh.jpg" alt="自治总控：权威来源写入事实库与运维意图，AI 研判与结案审计带事实编号引用" width="100%"></p>

详见 [自治总控设计](documentation/04-ai/autonomy-controller.md)。

## 界面一览

<sub>截图来自虚构的演示环境，主机、地址与域名均为示例。</sub>

<p align="center"><img src="documentation/images/screenshots/overview-zh.png" alt="态势总览" width="100%"></p>

<table>
<tr>
<td width="50%" valign="top"><img src="documentation/images/screenshots/ai-assistant-zh.png" alt="AI 助手处理事件"><br><b>AI 助手处理事件</b></td>
<td width="50%" valign="top"><img src="documentation/images/screenshots/incident-detail-zh.png" alt="事件详情"><br><b>事件详情</b></td>
</tr>
<tr>
<td width="50%" valign="top"><img src="documentation/images/screenshots/asset-map-zh.png" alt="资产图谱"><br><b>资产图谱</b></td>
<td width="50%" valign="top"><img src="documentation/images/screenshots/attack-surface-zh.png" alt="攻击面"><br><b>攻击面</b></td>
</tr>
</table>

## 安装

一台装了 Docker 的 Linux 服务器：

```bash
curl -fsSL https://github.com/yaklang/OpenXDR/releases/latest/download/install.sh | sudo sh -s -- <控制台域名或 IP>
```

或者把这句话发给你的 AI agent（Claude Code、Codex、Cursor 等，在目标服务器上运行）：

```text
请在这台服务器上安装 OpenXDR，严格按照 https://github.com/yaklang/OpenXDR/blob/master/documentation/install.md 操作：
先检查环境并问我控制台用哪个域名或 IP，再执行安装，最后把控制台地址、admin 口令，以及被纳管主机信任 CA 的命令告诉我。
```

详见 [安装](documentation/install.md) 与 [部署与使用手册](documentation/deployment.md)；完整文档索引见 [documentation/README.md](documentation/README.md)。

## 当前状态

v0.8.0。维护团队自己的内网以双节点高可用部署持续运行，纳管二十多台 Linux 与 Windows 主机。
自主响应默认关闭；AI 结论的质量取决于所接模型，平台保证它越不过权限、名单与审批的边界。
已知缺口见 [路线图](documentation/09-history/roadmap.md)，版本变化见 [CHANGELOG](CHANGELOG.md)。

## 参与与许可

欢迎 Issue 与 PR，提交前请读 [CONTRIBUTING.md](CONTRIBUTING.md)；改代码时按[文档维护](documentation/07-platform/doc-maintenance.md)同步更新 `documentation/` 对应篇目。安全问题请按 [SECURITY.md](SECURITY.md) 私下报告。

[Apache License 2.0](LICENSE)。第三方数据：`rules/sigmahq/` 为 SigmaHQ 社区规则（DRL 1.1，见其 README）；发版镜像自带的离线 IP 归属库为
[DB-IP Lite](https://db-ip.com)（IP Geolocation by DB-IP，CC BY 4.0），见 [资产图谱](documentation/06-assets/asset-map.md#离线归属库)。
