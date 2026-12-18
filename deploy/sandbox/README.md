# 离线数据处理沙箱（sandboxd）

在进程内 Solaris 运行时下，Agent 推理循环、工具编排与全部模型 API Key 均留在 Go `server` 进程内；`sandboxd` 只负责承接按需延迟工具 `sandbox_exec` 的 `POST /exec` 请求，启动一次性完全断网（`--network none`）的只读容器执行离线数据处理（如解码混淆脚本、`python3`/`jq` 加工日志样本），执行结束或超时后立即 `docker rm -f` 销毁容器。

详细设计与配置见 [AI 运行时与会话后端 · 沙箱模式](../../documentation/04-ai/copilot.md#沙箱模式)。

- `Dockerfile`：基于 `debian:bookworm-slim` 的轻量工具镜像（`bash`、`jq`、`python3`、`bsdextrautils`、`procps`，非 root 用户 `agent` UID `10010`），不含任何 Node 运行时、平台凭据或模型密钥。
- `jq`：装在 `/usr/local/bin/jq` 的薄包装。过滤式里误写 SQL `->` 导致语法错时在 stderr 补充点路径提示，其余输出与退出码原样透传 `/usr/bin/jq`。
- `server/cmd/sandboxd`：沙箱主机守护进程，仅暴露 `GET /healthz` 与 `POST /exec`，要求 `Bearer` 共享密钥，生产必须配置 TLS。

## 部署

沙箱主机应是独立机器或 VM，只装 Docker 与 `sandboxd`，并且宿主机防火墙仅向 OpenXDR `server` 节点开放 `SANDBOXD_ADDR`（默认 `:8090`）。因为容器始终使用 `--network none` 完全断网，不再需要为模型端点维护容器出口防火墙。

```bash
# 1. 构建镜像与守护进程（在构建机上）
docker build -t openxdr-sandbox:latest deploy/sandbox
(cd server && CGO_ENABLED=0 go build -o sandboxd ./cmd/sandboxd)

# 2. 在沙箱主机安装 sandboxd（TLS 证书私钥与密钥只放本机，仅 sandboxd 用户可读）
useradd -r -s /usr/sbin/nologin -G docker sandboxd
install -m 0755 sandboxd /usr/local/bin/sandboxd
mkdir -p /etc/openxdr
install -m 0644 sandboxd.crt /etc/openxdr/
install -o root -g sandboxd -m 0640 sandboxd.key /etc/openxdr/
(umask 077 && cat > /etc/openxdr/sandboxd.env) <<'X'
SANDBOXD_KEY=<至少 32 个字符>
SANDBOXD_TLS_CERT=/etc/openxdr/sandboxd.crt
SANDBOXD_TLS_KEY=/etc/openxdr/sandboxd.key
X
install -m 0644 deploy/sandbox/sandboxd.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now sandboxd
```

OpenXDR `server` 侧配置 `SANDBOX_URL=https://<沙箱主机>:8090`、`SANDBOX_KEY`、`SANDBOX_CA_FILE`（签发 `sandboxd` 证书的 CA）即可按需向 AI 助手暴露 `sandbox_exec`。
