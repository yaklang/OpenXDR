#!/bin/sh
# OpenXDR 集中扫描节点入口：准备 ClamAV 目录与配置 → 可选拉取官方库 → 启动 clamd → exec avscanner。
# 所有路径/开关来自环境变量，均有默认值；任何可选步骤失败只打印警告，不阻断 avscanner 启动。
set -eu

AV_RULES_DIR="${AV_RULES_DIR:-/var/lib/openxdr/av-platform}"
AV_CACHE_DIR="${AV_CACHE_DIR:-/var/lib/openxdr/av-cache}"
YARA_RULES_DIR="${YARA_RULES_DIR:-/var/lib/openxdr/yara/rules}"
# ClamAV 签名目录（官方库 + 平台 .ndb/.ldb 规则）默认位于平台规则目录下的 clamav 子目录
CLAMAV_DB_DIR="${CLAMAV_DB_DIR:-$AV_RULES_DIR/clamav}"
CLAMAV_MIRROR="${CLAMAV_MIRROR:-database.clamav.net}"
AV_AUTO_UPDATE_CLAMAV="${AV_AUTO_UPDATE_CLAMAV:-true}"
FRESHCLAM_INTERVAL_SECONDS="${FRESHCLAM_INTERVAL_SECONDS:-21600}"
CLAMD_CONF="${CLAMD_CONF:-/etc/clamav/clamd.conf}"
FRESHCLAM_CONF="${FRESHCLAM_CONF:-/etc/clamav/freshclam.conf}"
CLAMD_SOCKET="${CLAMD_SOCKET:-/run/clamav/clamd.ctl}"

log() { echo "[entrypoint] $*"; }

# 1. 必填项检查
if [ -z "${OPENXDR_TOKEN:-}" ]; then
  echo "[entrypoint] 缺少 OPENXDR_TOKEN（控制台签发的 oxi_ Token，scope av:write）" >&2
  exit 1
fi

# 2. 目录与权限：Docker 卷默认 root 所有，freshclam 会降权到 clamav 用户写入
mkdir -p "$AV_RULES_DIR/clamav" "$AV_RULES_DIR/yara" "$AV_CACHE_DIR" "$YARA_RULES_DIR" \
         "$CLAMAV_DB_DIR" /var/log/clamav /run/clamav
chown -R clamav:clamav "$CLAMAV_DB_DIR" /var/log/clamav /run/clamav 2>/dev/null || true
chmod 755 "$CLAMAV_DB_DIR" /var/log/clamav /run/clamav 2>/dev/null || true
# avscanner 以 root 写平台规则，clamd 以 clamav 读取；官方库由 freshclam 写入同一目录
chmod -R a+rX "$AV_RULES_DIR" 2>/dev/null || true

# 3. 渲染配置：把占位符替换为实际路径/镜像
if [ -f "$CLAMD_CONF" ]; then
  sed -i "s#__CLAMAV_DB_DIR__#${CLAMAV_DB_DIR}#g" "$CLAMD_CONF" || true
fi
if [ -f "$FRESHCLAM_CONF" ]; then
  sed -i "s#__CLAMAV_DB_DIR__#${CLAMAV_DB_DIR}#g" "$FRESHCLAM_CONF" || true
  sed -i "s#__CLAMAV_MIRROR__#${CLAMAV_MIRROR}#g" "$FRESHCLAM_CONF" || true
fi

# 4. ClamAV 官方库更新
if [ "$AV_AUTO_UPDATE_CLAMAV" = "true" ]; then
  if [ -s "$CLAMAV_DB_DIR/main.cvd" ] || [ -s "$CLAMAV_DB_DIR/main.cld" ] || [ -s "$CLAMAV_DB_DIR/daily.cvd" ] || [ -s "$CLAMAV_DB_DIR/daily.cld" ]; then
    log "已存在 ClamAV 库，跳过阻塞式首次更新"
  else
    log "首次拉取 ClamAV 官方库（最多 3 次）"
    attempt=1
    while [ "$attempt" -le 3 ]; do
      if freshclam --config-file="$FRESHCLAM_CONF" --quiet; then
        log "ClamAV 官方库拉取成功"
        break
      fi
      log "freshclam 第 ${attempt} 次失败，5 秒后重试（可能镜像较慢或网络受限，继续启动）"
      attempt=$((attempt + 1))
      sleep 5
    done
  fi
  # 后台周期更新
  (
    while true; do
      sleep "$FRESHCLAM_INTERVAL_SECONDS"
      freshclam --config-file="$FRESHCLAM_CONF" --quiet || true
    done
  ) &
fi

# 5. 启动 clamd 并等待 socket 就绪。签名目录为空时 clamd 会直接退出，等官方库或平台规则到位后由循环重新拉起
if command -v clamd >/dev/null 2>&1; then
  log "启动 clamd"
  (
    while true; do
      clamd --foreground --config-file "$CLAMD_CONF" || true
      log "clamd 已退出，30 秒后重新启动"
      sleep 30
    done
  ) &
  waited=0
  # 目录还空着就不等：平台规则要靠下面的 avscanner 去拉
  [ -n "$(ls -A "$CLAMAV_DB_DIR" 2>/dev/null)" ] || waited=60
  while [ "$waited" -lt 60 ]; do
    if [ -S "$CLAMD_SOCKET" ]; then
      log "clamd socket 就绪：$CLAMD_SOCKET"
      break
    fi
    sleep 1
    waited=$((waited + 1))
  done
  if [ ! -S "$CLAMD_SOCKET" ]; then
    log "警告：clamd 尚未就绪，就绪前的扫描不会给出干净结论"
  fi
else
  log "警告：未找到 clamd，avscanner 将把 ClamAV 标为不可用并继续运行"
fi

# 6. 前台运行 avscanner（接管进程与信号）
log "启动 avscanner"
exec /usr/local/bin/avscanner
