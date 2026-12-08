# OpenXDR 离线数据处理沙箱镜像：供 sandboxd POST /exec 在 --network none 下一次性执行
# 脚本解码、日志解析、JSON/文本加工等无外网计算任务；不含任何平台凭据、模型 API Key 或 Node 运行时。
FROM debian:bookworm-slim
# 国内构建可传 APT_MIRROR（如 https://mirrors.ustc.edu.cn），默认官方源
ARG APT_MIRROR=""
RUN if [ -n "$APT_MIRROR" ]; then sed -i -E "s#https?://deb.debian.org#$APT_MIRROR#g" /etc/apt/sources.list.d/debian.sources; fi \
 && apt-get update && apt-get install -y --no-install-recommends bash jq python3 bsdextrautils procps \
 && rm -rf /var/lib/apt/lists/*
# jq 薄包装：过滤式里误写了 SQL 的 -> 而报语法错时补一句提示，其余行为与退出码不变
COPY jq /usr/local/bin/jq
RUN useradd -m -u 10010 agent
USER agent
ENV HOME=/home/agent
WORKDIR /home/agent
ENTRYPOINT ["/bin/sh"]
