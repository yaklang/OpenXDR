#!/bin/sh
# 打离线安装包：在能联网、装了 Docker 的机器上运行，产物拷进内网解开后执行 install.sh。
#   sh bundle.sh <版本，如 v0.8.0> [amd64|arm64] [输出目录]
#
# 包里有：安装脚本、编排文件、nats.conf、全部镜像与 SHA256SUMS。目标机器仍要自己装好 Docker 与 Compose v2。
# 放在仓库的 deploy/install 里运行就用仓库的编排文件；单独下载这个脚本则取对应版本 Release 的附件。
set -eu

die() { printf '错误：%s\n' "$*" >&2; exit 1; }

VERSION=${1:-}
ARCH=${2:-amd64}
OUT=${3:-.}
case $VERSION in v[0-9]*) ;; *) die "请写明版本，如 v0.8.0（离线包不能用 latest）" ;; esac
case $VERSION in *[!A-Za-z0-9._-]*) die "版本不合法：$VERSION" ;; esac
case $ARCH in amd64 | arm64) ;; *) die "架构只能是 amd64 或 arm64" ;; esac
docker compose version >/dev/null 2>&1 || die "需要 Docker 与 Compose v2"

HERE=$(cd "$(dirname "$0")" && pwd)
NAME=openxdr-$VERSION-linux-$ARCH-offline
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
WORK=$(mktemp -d "$OUT/.$NAME.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
trap 'exit 1' INT TERM
DIR=$WORK/$NAME
mkdir "$DIR"

if [ -f "$HERE/install.sh" ] && [ -f "$HERE/../nats.conf" ]; then
  sed "s/__OPENXDR_VERSION__/$VERSION/" "$HERE/install.sh" >"$DIR/install.sh"
  cp "$HERE/docker-compose.yml" "$HERE/docker-compose.syslog.yml" "$HERE/../nats.conf" "$DIR/"
else
  for f in install.sh docker-compose.yml docker-compose.syslog.yml nats.conf; do
    curl -fsSL "https://github.com/yaklang/OpenXDR/releases/download/$VERSION/$f" -o "$DIR/$f" || die "下载失败：$f"
  done
  grep -q 'images-' "$DIR/install.sh" || die "$VERSION 的安装脚本还不支持离线安装"
fi

# 镜像清单以编排文件为准；这里的口令与密钥只为让编排能解析，不进包
IMAGES=$(cd "$DIR" && OPENXDR_VERSION=$VERSION POSTGRES_PASSWORD=x ADMIN_PASSWORD=x HOST_CREDENTIAL_KEY=x OPENXDR_HOST=x \
  docker compose config --images | sort -u)
[ -n "$IMAGES" ] || die "编排文件里没有读到镜像"
for image in $IMAGES; do
  echo "==> $image"
  docker pull --quiet --platform "linux/$ARCH" "$image" >/dev/null
  got=$(docker image inspect --format '{{.Architecture}}' "$image")
  [ "$got" = "$ARCH" ] || die "$image 是 $got，不是 $ARCH"
done
echo "==> 导出镜像"
# shellcheck disable=SC2086 # 镜像名里没有空白，要拆成多个参数
docker save -o "$WORK/images.tar" $IMAGES
gzip -c "$WORK/images.tar" >"$DIR/images-$ARCH.tar.gz"
rm "$WORK/images.tar"

(cd "$DIR" && sha256sum -- * >SHA256SUMS)
tar -C "$WORK" -cf "$WORK/$NAME.tar" "$NAME"
mv "$WORK/$NAME.tar" "$OUT/$NAME.tar"
(cd "$OUT" && sha256sum "$NAME.tar" >"$NAME.tar.sha256")
echo "已生成 $OUT/$NAME.tar（$(du -h "$OUT/$NAME.tar" | cut -f1)）"
