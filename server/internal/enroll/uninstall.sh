#!/bin/sh
# 卸载 OpenXDR agent（Linux）。
# 平台连得上时，请在控制台的资产详情里点「卸载 agent」：平台先核对处置，卸载成功后自动下线这台主机，不会告警。
# 连不上平台时在主机上执行（先在控制台把这台主机下线，否则平台会按「agent 被卸载」告警）：
#   sudo sh /usr/local/bin/openxdr-agent-uninstall
#   curl -fsSL <控制台>/api/enroll/uninstall.sh | sudo sh
# 本机还在主机隔离、网络封锁、执行拦截或留有隔离文件时拒绝卸载：卸载等于悄悄撤掉这些处置。
# 确认放弃这些处置加 --force：隔离与封锁规则一并删除，隔离区里的文件随状态目录删除。
# 只删 agent 自己的文件；同一主机上的探针（sensor.env 与它的证书）不动。
set -u

FORCE=
case "${1:-}" in
  --force) FORCE=1 ;;
  '') ;;
  *) echo "用法：$0 [--force]" >&2; exit 2 ;;
esac
[ "$(id -u)" = 0 ] || { echo "需要 root 权限，请用 sudo 执行" >&2; exit 1; }

DIR=/etc/openxdr
BIN=/usr/local/bin/openxdr-agent

# 处置状态只有 agent 说得准（Windows 的隔离规则脚本根本看不到），检查交给它；二进制已经没了就没什么可查
if [ -z "$FORCE" ] && [ -x "$BIN" ] && ! "$BIN" uninstall-check; then
  echo "先在控制台解除上述处置再卸载；确认放弃这些处置，加 --force 重新执行" >&2
  exit 1
fi

echo "停止 agent"
systemctl disable --now openxdr-agent >/dev/null 2>&1 || true
rm -f /etc/systemd/system/openxdr-agent.service
rm -rf /etc/systemd/system/openxdr-agent.service.d
systemctl daemon-reload
systemctl reset-failed openxdr-agent >/dev/null 2>&1 || true

if [ -n "$FORCE" ] && command -v nft >/dev/null; then
  # agent 不在了就没人解除，也没人在开机后恢复：现在删掉，免得主机一直隔离到重启
  nft delete table inet openxdr_isolation >/dev/null 2>&1 || true
  nft delete table inet openxdr_block >/dev/null 2>&1 || true
fi

echo "删除 agent 文件"
rm -f "$BIN" "$BIN.prev" /usr/local/bin/openxdr-tray /usr/local/bin/openxdr-agent-uninstall
rm -f /etc/xdg/autostart/openxdr-tray.desktop /etc/profile.d/openxdr-agent.sh
rm -rf /var/lib/openxdr/agent
rmdir /var/lib/openxdr 2>/dev/null || true
if [ -f "$DIR/sensor.env" ]; then
  # 探针还在用这个目录：只删 agent 的配置、证书与处置状态
  rm -f "$DIR"/agent.env "$DIR"/agent.env.new "$DIR"/agent.key.pending
  rm -f "$DIR"/isolation.nft "$DIR"/isolation.nft.tmp "$DIR"/netblock.nft "$DIR"/netblock.nft.tmp "$DIR"/exec-block.json*
  for d in "$DIR"/identity-*; do
    [ -f "$d/agent.crt" ] && rm -rf "$d"
  done
else
  rm -rf "$DIR"
fi

# agent 发起的卸载由 systemd 在 /run 下执行这份脚本，用完删掉
case "$0" in /run/openxdr-agent-uninstall*) rm -f "$0" ;; esac
echo "完成：OpenXDR agent 已卸载"
