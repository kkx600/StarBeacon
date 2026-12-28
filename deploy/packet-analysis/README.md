# PCAP 取证解析器

平台按固定的 `tshark-4.6.9-offline-v1` 配置运行取证任务。解析器和平台从不同文件系统读取材料，作业只映射一份经 SHA-256 核验的原始捕获文件。

## 构建

使用 Wireshark 4.6.9 上游签名清单核对源代码包和包哈希。构建还会独立校验固定 SHA-256。上游材料见 [Wireshark 4.6.9 源文件](https://www.wireshark.org/download/src/all-versions/wireshark-4.6.9.tar.xz)、[签名清单](https://www.wireshark.org/download/src/all-versions/SIGNATURES-4.6.9.txt)及 [签名公钥](https://www.wireshark.org/download/gerald_at_wireshark_dot_org.gpg)。

在仓库根目录执行以下命令。将已核验的源代码包放入独立临时构建目录。

```sh
mkdir -p .local/packet-analysis/build/internal/packetanalysis .local/packet-analysis/build/deploy
cp go.mod go.sum .local/packet-analysis/build/
cp internal/packetanalysis/command.go .local/packet-analysis/build/internal/packetanalysis/
cp -R deploy/packet-analysis .local/packet-analysis/build/deploy/
docker build -f deploy/Dockerfile.packet-analysis -t starbeacon/packet-analysis:4.6.9 .local/packet-analysis/build
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  --memory 4g --cpus 2 --pids-limit 64 starbeacon/packet-analysis:4.6.9 --version
```

改动启动参数、解析代码或升级 TShark 后，在 `home_dev` 用真实解析器核对摘要与完整协议树是否一致：

```sh
PACKET_ANALYSIS_ROOTFS=<导出的根文件系统> go test -tags packetnative -run Native ./internal/packetanalysis
```

镜像同时包含 `sharkd`，供平台逐包查看使用。访问不到 Debian 官方源时可加 `--build-arg SB_DEBIAN_MIRROR=<镜像站地址>`，软件包仍由 apt 核验签名。

## 部署

将镜像导出到专用于该版本的根文件系统。部署目录由运维账号持有，平台服务只读，权限以 0755 为上限。采用仓库验收使用的 Bubblewrap 0.13.0，并给平台运行环境配置独立的命名空间策略。将 `SB_PACKET_ANALYSIS_ROOTFS` 指向该只读根目录，并启用原包存储。平台启动时验证隔离环境和解析器版本。

案件负责人可使用短期授权核验 TLS／QUIC。如果启用此入口，`SB_PACKET_ANALYSIS_KEY_REFERENCES` 指向平台服务可读的专属私有目录，目录权限为 0700。运营方通过授权流程登记同名的 `<引用>.json` 和 `<引用>.keylog`，文件权限为 0600 或 0400。引用至少 16 个字符，由字母、数字、下划线或连字符组成。

授权清单记录 `tenant_id`、`actor_id`、`case_id`、`capture_sha256`、`key_sha256` 和 RFC 3339 格式的 `expires_at`，有效期最长一天。授权绑定正在处理的案件、负责人和原包摘要，移除授权清单即可撤销。核验最多读取 16 MiB 已冻结原包。结果记录因本次授权新增的应用协议及包序号，普通取证和 PCAP 导出仍使用原始捕获材料。

作业镜像内使用 UID 65532，挂载原始输入只读，内核命名空间内只有回环接口。Bubblewrap 在初始隔离完成后加载系统调用过滤器，禁止解析器创建或加入新的命名空间。运行入口使用固定参数进行两遍解析，限制地址空间、CPU 时间、文件大小及打开文件数。平台每 8 个处理器核心同时运行 1 个任务，最少 1 个，最多 4 个，每租户最多排队或运行 2 个任务。每个任务最多占用 4 GiB 内存和约 3 GiB 暂存空间。

取证包保全延长应用管理的派生制品留存。对象桶保留策略、对象锁和探针原包保全在生产存储验收中单独确认。运行平台容器时使用经批准的命名空间策略和只读挂载。
