# OpenXDR 集中扫描节点镜像：ClamAV + YARA + avscanner 适配器。
# 构建上下文为仓库根目录（需要编译 server/cmd/avscanner，go.mod 在 server/）。
# 示例：docker compose -f deploy/av/docker-compose.yml --env-file deploy/av/.env up -d --build
# 编译阶段跑在构建机架构上，Go 交叉编译到目标架构。
FROM --platform=$BUILDPLATFORM golang:1.26.9-alpine3.24 AS build
ARG TARGETOS TARGETARCH
# 网络受限时可指向镜像源，例如 --build-arg GOPROXY=https://goproxy.cn,direct
ARG GOPROXY=https://proxy.golang.org,direct
ENV GOPROXY=${GOPROXY}
WORKDIR /src
COPY server/go.mod server/go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY server/ ./
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -o /avscanner ./cmd/avscanner

FROM debian:bookworm-slim
# 国内构建可传 APT_MIRROR（如 https://mirrors.ustc.edu.cn），默认官方源
ARG APT_MIRROR=""
RUN if [ -n "$APT_MIRROR" ]; then sed -i -E "s#https?://deb.debian.org#$APT_MIRROR#g" /etc/apt/sources.list.d/debian.sources; fi \
 && apt-get update \
 && apt-get install -y --no-install-recommends clamav clamav-daemon clamdscan yara ca-certificates curl \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /var/lib/openxdr/av-platform/clamav /var/lib/openxdr/av-platform/yara \
             /var/lib/openxdr/av-cache /var/lib/openxdr/yara/rules \
             /var/log/clamav /run/clamav \
 && chown -R clamav:clamav /var/log/clamav /run/clamav \
 && chmod 755 /var/log/clamav

COPY --from=build /avscanner /usr/local/bin/avscanner
COPY deploy/av/entrypoint.sh /entrypoint.sh
COPY deploy/av/clamd.conf /etc/clamav/clamd.conf
COPY deploy/av/freshclam.conf /etc/clamav/freshclam.conf
RUN chmod 0755 /entrypoint.sh && chmod 0644 /etc/clamav/clamd.conf /etc/clamav/freshclam.conf

EXPOSE 8095
ENTRYPOINT ["/entrypoint.sh"]
