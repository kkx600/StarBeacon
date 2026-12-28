# 采集器运行环境，包含检测引擎。程序不在镜像中，由版本目录挂载；检测引擎的升级需要重新构建本镜像。
ARG SB_REGISTRY=docker.io
FROM ${SB_REGISTRY}/library/ubuntu:24.04
ARG SB_APT_MIRROR=
ARG SB_SURICATA_PPA=https://ppa.launchpadcontent.net/oisf/suricata-8.0/ubuntu
COPY oisf.asc /etc/apt/keyrings/oisf.asc
RUN if [ -n "$SB_APT_MIRROR" ]; then sed -i "s|http://[a-z.]*ubuntu.com/ubuntu|$SB_APT_MIRROR|g" /etc/apt/sources.list.d/ubuntu.sources; fi \
    && apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && echo "deb [signed-by=/etc/apt/keyrings/oisf.asc] $SB_SURICATA_PPA noble main" > /etc/apt/sources.list.d/oisf.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends suricata tcpdump bubblewrap util-linux iproute2 ethtool tzdata \
    && chmod -R a+rX /etc/suricata \
    && rm -rf /var/lib/apt/lists/*
