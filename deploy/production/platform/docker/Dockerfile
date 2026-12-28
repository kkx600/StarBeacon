# 平台运行环境。程序不在镜像中，由版本目录挂载，升级时不需要更换镜像。
ARG SB_REGISTRY=docker.io
FROM ${SB_REGISTRY}/library/ubuntu:24.04 AS runtime
ARG SB_APT_MIRROR=
RUN if [ -n "$SB_APT_MIRROR" ]; then sed -i "s|http://[a-z.]*ubuntu.com/ubuntu|$SB_APT_MIRROR|g" /etc/apt/sources.list.d/ubuntu.sources; fi \
    && apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates bubblewrap tzdata \
    && rm -rf /var/lib/apt/lists/*

# MinIO 社区版不再提供新的官方镜像，从最后一个正式版本的源码构建。已有 S3 或 AIStor 时不需要这一层。
FROM ${SB_REGISTRY}/library/golang:1.27.4-alpine AS minio-build
ARG SB_GOPROXY=https://proxy.golang.org,direct
RUN CGO_ENABLED=0 GOPROXY="$SB_GOPROXY" go install -trimpath -ldflags "-s -w \
    -X github.com/minio/minio/cmd.Version=2025-10-15T17:29:55Z -X github.com/minio/minio/cmd.ReleaseTag=RELEASE.2025-10-15T17-29-55Z" \
    github.com/minio/minio@RELEASE.2025-10-15T17-29-55Z
FROM scratch AS minio
COPY --from=minio-build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=minio-build /go/bin/minio /minio
USER 65532:65532
ENTRYPOINT ["/minio"]

# 拉取不到官方镜像时使用，内容与官方镜像中的两个程序相同。
FROM ${SB_REGISTRY}/library/golang:1.27.4-alpine AS step-build
ARG SB_GOPROXY=https://proxy.golang.org,direct
ENV CGO_ENABLED=0
RUN GOPROXY="$SB_GOPROXY" go install -trimpath -ldflags "-s -w" github.com/smallstep/certificates/cmd/step-ca@v0.30.2
RUN GOPROXY="$SB_GOPROXY" go install -trimpath -ldflags "-s -w" github.com/smallstep/cli/cmd/step@v0.30.2
FROM ${SB_REGISTRY}/library/alpine:3.23 AS step-ca
ENV STEPPATH=/home/step
COPY --from=step-build /go/bin/step-ca /go/bin/step /usr/local/bin/
RUN adduser -D -u 1000 step && mkdir -p /home/step && chown step:step /home/step
USER 1000:1000
WORKDIR /home/step
