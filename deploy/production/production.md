# 星烽 StarBeacon 生产安装手册

平台 ZIP 包含主控平台、事件接入、Worker、管理程序与平台前端。采集器 ZIP 包含采集器与本地管理前端。每个包提供对应的 `systemd/` 单元、`config/` 配置和本手册。从同一个版本的两个 ZIP 安装，在实际运行主机上核对程序、证书、依赖和数据路径。

## 拓扑与前置条件

- 使用与 ZIP 一致的 Linux 架构。主机启用时间同步，安装 Nginx、OpenSSL 及支持 `LoadCredential=` 与 `%d` 的 systemd。部署验证基线为 Ubuntu 24.04 的 systemd 255。替换所有 `example.invalid` 域名、主机地址和探针标识后再启用服务。
- 平台、接入和 Worker 可放在同一平台主机，各以独立系统用户运行。拓展到多个实例时，各角色须使用一致的 PostgreSQL 数据库、Elasticsearch 布局、NATS 命名空间和流预算。平台签名密钥与配置加密密钥通过受控渠道按角色分发。
- 发行依赖起点为 PostgreSQL 18.6、Elasticsearch 9.5.4、NATS 2.15.0、Redis 8.10.2、Suricata 8.0.7 及以上、bubblewrap 0.13.0 以及 step-ca 0.30.2。对象存储使用部署方维护的 MinIO AIStor 或已验收的 S3 兼容服务。准备各发行物、许可证、受信证书和自有数据卷。

| 连接 | 授权来源 | 配置 |
| --- | --- | --- |
| 平台与本地管理 HTTPS | 平台授权客户端、采集器管理网段 | Nginx 443，分别配置域名与证书 |
| 平台、采集器、接入和 Worker 的 HTTP 健康入口 | 对应主机回环 | 28080、28081、28180、28181，生产使用 HTTPS |
| 探针控制／事件上报 | 已登记探针的管理网段 | 29091／29090，TLS 1.3 双向认证 |
| PostgreSQL、ES、NATS、Redis、S3 和探针 CA | 使用该服务的平台角色或运维网段 | 5432、9200、4222、6379、存储端口、9000，均在依赖网络启用 TLS |
| 存储复制、NATS 路由、Sentinel 与运维接口 | 同一依赖集群或限定维护来源 | 独立依赖网络，按节点清单放行 |

在负载均衡器、主机防火墙或安全组落实上述路径。采集或镜像网卡独立于管理网络，避免为镜像网卡配置管理地址。仅经授权的 Linux 转发网关安装网关模板。出站通知和模型服务根据需要启用对端和 CA。

平台默认不访问任何内网地址。使用内网的模型、通知或情报服务时，在 `platform.env` 和 `worker.env` 中把目标网段写入 `SB_OUTBOUND_PRIVATE_NETWORKS`，多个网段用逗号分隔，例如 `10.20.0.0/16,172.20.5.0/24`，然后重启平台和 Worker。只填写实际使用的网段。内网模型可以使用 HTTP，此时密钥和提问内容在网络中不加密；使用自签名证书的内网模型，在模型配置中保持“验证证书”关闭即可。

## 从 ZIP 安装程序

使用可信渠道取得发布页的 `checksums.json`，核对 ZIP 名称、字节数和 SHA-256 后在空目录解压。核对 `manifest.json` 的版本、完整提交号和架构，再运行包内各程序的 `--version`。检查文件的来源和两个 ZIP 属于同一个发布回执。对旧版本回退使用原版的回执与核验程序。

以下命令在新主机以管理员身份运行，将 `SB_VERSION` 改为发布版本。当前目录为解压后的 `starbeacon-platform`。

```sh
SB_VERSION=v1.0.0
for account in starbeacon-platform starbeacon-ingest starbeacon-worker; do
  useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$account"
done
install -d -m 0755 /etc/starbeacon /etc/starbeacon/tls /opt/starbeacon/platform/releases
install -d -m 0700 /etc/starbeacon/credentials
mkdir "/opt/starbeacon/platform/releases/$SB_VERSION"
cp -R . "/opt/starbeacon/platform/releases/$SB_VERSION/"
ln -s "releases/$SB_VERSION" /opt/starbeacon/platform/current
install -m 0640 config/platform.env config/ingest.env config/worker.env /etc/starbeacon/
install -m 0644 systemd/*.service /etc/systemd/system/
install -m 0644 config/nginx-production.conf /etc/nginx/conf.d/starbeacon-platform.conf
```

采集器主机在解压后的 `starbeacon-collector` 目录执行以下安装。规则模板和注册材料完成后再启动采集器。

```sh
SB_VERSION=v1.0.0
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin starbeacon-collector
install -d -m 0755 /etc/starbeacon /etc/starbeacon/tls /opt/starbeacon/collector/releases
install -d -m 0700 /etc/starbeacon/credentials
install -d -m 0700 -o starbeacon-collector -g starbeacon-collector /var/lib/starbeacon-collector
mkdir "/opt/starbeacon/collector/releases/$SB_VERSION"
cp -R . "/opt/starbeacon/collector/releases/$SB_VERSION/"
ln -s "releases/$SB_VERSION" /opt/starbeacon/collector/current
install -m 0640 config/collector.env /etc/starbeacon/
install -d -m 0755 /etc/starbeacon/libexec
install -m 0755 config/bwrap /etc/starbeacon/libexec/bwrap
install -m 0644 systemd/starbeacon-collector.service 'systemd/starbeacon-mirror@.service' systemd/starbeacon-nic.service systemd/starbeacon-nic.path /etc/systemd/system/
install -m 0644 config/nginx-production.conf /etc/nginx/conf.d/starbeacon-collector.conf
```

`/opt/starbeacon` 下的发行目录和服务配置由管理员拥有。服务状态位于 systemd 的 `StateDirectory`。平台证据暂存与采集器 WAL、原包路径可挂载到各自的数据盘，运行账号需要对应文件的读写权限。前端静态文件由 Nginx 只读提供。

## 平台依赖与凭据

**PostgreSQL**　管理员创建专属数据库和迁移角色。启用 `ssl=on`，服务证书 SAN 与连接名一致，`pg_hba.conf` 使用 `hostssl` 和 `scram-sha-256`，限制到平台管理网段与维护来源。应用容器或主机校验服务器证书。

```sql
CREATE ROLE starbeacon_owner LOGIN CREATEROLE NOSUPERUSER NOBYPASSRLS;
\password starbeacon_owner
CREATE DATABASE starbeacon OWNER starbeacon_owner;
REVOKE CONNECT, TEMPORARY ON DATABASE starbeacon FROM PUBLIC;
```

管理员配发迁移和运行连接串。两者使用 `postgresql://账号:编码后的密码@数据库名对应的DNS:5432/starbeacon?sslmode=verify-full&sslrootcert=/etc/starbeacon/tls/postgres-ca.crt`。`migration-url` 使用迁移账号，`database-url` 仅使用 `starbeacon_app`。`db-app-password` 与运行连接串对应，至少 24 字节。以下文件位于 `/etc/starbeacon/credentials/`，由管理员写入，权限 `0600`。关闭 shell 跟踪后运行一次迁移、授权和管理账号初始化。

```sh
set +x
ctl=/opt/starbeacon/platform/current/bin/starbeaconctl
export SB_MIGRATION_DATABASE_URL="$(cat /etc/starbeacon/credentials/migration-url)"
"$ctl" migrate
SB_RUNTIME_DB_PASSWORD="$(cat /etc/starbeacon/credentials/db-app-password)" "$ctl" runtime-role
SB_BOOTSTRAP_PASSWORD="$(cat /etc/starbeacon/credentials/bootstrap-password)" \
  "$ctl" bootstrap --tenant tenant_local --name 星烽安全中心 --username admin
unset SB_MIGRATION_DATABASE_URL
```

核对运行角色具备登录与业务表权限，`rolsuper` 和 `rolbypassrls` 为假。迁移及初始化凭据保管在管理员侧，单元仅加载运行连接。主备使用相同的数据库身份、TLS 与受支持的主库入口。

**Elasticsearch**　配置节点间加密、HTTP HTTPS 和授权。节点的证书和私钥放在 Elasticsearch 配置目录下。以三个数据节点、副本一作为标准档起点。为平台检索和 Worker 分别签发 API Key，限制到 StarBeacon 索引与所需集群操作。平台需要读取、查看映射和探测集群，Worker 需要维护索引模板和生命周期并写入、查询与执行保留清理。把实际 HTTPS 地址写入 `platform.env`、`worker.env`。相关角色统一 `SB_ES_REPLICAS` 与索引布局。把 `encoded` API Key 分别写入 `platform-es-api-key`、`worker-es-api-key`。以下权限足以运行全部功能，分别作为 `POST /_security/api_key` 的 `role_descriptors`。

```json
{"platform": {"cluster": ["monitor"],
  "indices": [{"names": ["sb-*"], "privileges": ["read", "view_index_metadata", "monitor"]}]}}
{"worker": {"cluster": ["monitor", "manage_index_templates", "manage_ilm"],
  "indices": [{"names": ["sb-*"], "privileges": ["create_index", "read", "write", "manage", "view_index_metadata"]}]}}
```

**NATS**　同一 JetStream 域配置三个节点、独立存储目录和路由 TLS。客户端端口使用 TLS 和受限 NATS 账号认证，允许该命名空间的事件主题和必要 JetStream API。接入与 Worker 共同配置 `SB_NATS_REPLICAS=3`，流预算、分区和命名空间保持一致。参考预算 `SB_STREAM_BYTES=2147483648` 须结合副本、保留与现场积压复算。`nats-url` 存放真实 `tls://账号:编码后的密码@队列入口:4222`。路由端口和监控接口仅在管理面可达。[NATS TLS 配置](https://docs.nats.io/running-a-nats-service/configuration/securing_nats/tls)

**Redis**　启用 TLS 端口与 ACL 认证，应用用独立账号访问本项目键及必需的读写、事务与脚本命令。配置主从与跨故障域 Sentinel 后，通过已验收的透明主库入口提供稳定地址，入口证书名与连接串匹配。平台 `redis-url` 使用真实 `rediss://账号:编码后的密码@入口:6379/0`。[Redis TLS](https://redis.io/docs/latest/operate/oss_and_stack/management/security/encryption/)、[Redis Sentinel](https://redis.io/docs/latest/operate/oss_and_stack/management/sentinel/)

**MinIO／S3**　配置 HTTPS、版本控制和平台专用身份。`starbeacon-evidence` 保存样本和原包，`starbeacon-audit` 保存签名审计归档，启用保全时按组织策略设置对象锁定和保留。冷热拆分时用独立版本桶。分配桶、前缀、指定版本读取以及产品使用的上传、列举与维护权限，审计保全的归档身份和生命周期管理按实际策略设置。`platform.env` 填实际 endpoint 和桶名，`s3-access-key`、`s3-secret-key` 存放运行凭据。平台主机的系统信任库应包含依赖服务使用的私有 CA。

**并发与连接数**　Worker 的 `SB_INDEX_CONCURRENCY` 是每条数据流同时处理的批次数，默认 96，范围 1–128。探针多、每批事件少时，吞吐随并发提高；每条数据流同时处理的消息总量不超过 24 MiB。平台、接入和 Worker 的 `SB_DATABASE_CONNECTIONS` 是单个进程的数据库连接上限，默认 16，范围 4–256。全部进程的连接上限之和须低于 PostgreSQL 的 `max_connections`。Elasticsearch 写入延迟升高或拒绝请求时调低前者。实测见[实施与容量规划](../../docs/实施与容量规划.md)第 7.5 节。

服务的 `LoadCredential=` 从管理员私有文件加载数据，应用环境中保存相应文件路径。平台单元在启动时将任务签名私钥和 CA 授权 JWK 复制到权限 `0700` 的运行目录，两个文件均为服务账号独占的 `0400`，由 systemd 随服务清理。平台与 Worker 的 `credential-key` 使用同一份 `openssl rand -hex 32` 生成的值。管理员将 `starbeaconctl command-keys --dir /etc/starbeacon/credentials` 生成的 `command.key` 留在平台，将 `command.pub` 安装至采集器 `/etc/starbeacon/command.pub`。[systemd 255 凭据](https://github.com/systemd/systemd/blob/v255/docs/CREDENTIALS.md)

## TLS、探针 CA 与注册

| 材料 | 安装位置与用途 |
| --- | --- |
| `platform-web.crt`、`collector-web.crt` | `/etc/starbeacon/tls/`，由 Nginx 面向各自管理域名使用。私钥同名 `.key` 放 `/etc/starbeacon/credentials/` |
| `platform-backend.crt`、`collector-backend.crt` | `/etc/starbeacon/tls/`，环回 HTTPS，SAN 匹配模板中的 `proxy_ssl_name`。将签发根安装为 `backend-ca.crt`。对应私钥供各单元加载 |
| `platform-control.crt`、`ingest.crt`、`worker.crt` | `/etc/starbeacon/tls/`，平台和接入使用实际管理网 DNS SAN。Worker 证书 SAN 用于环回就绪核对。对应私钥在 `/etc/starbeacon/credentials/` |
| `control-ca.crt` | 采集器的 `/etc/starbeacon/tls/`，用于验证两个 gRPC 服务 |
| `probe-ca.crt`、`probe-ca.jwk` | 证书根安装于平台、接入和采集器的 `/etc/starbeacon/tls/`。JWK 仅安装在平台的 `/etc/starbeacon/credentials/` |

使用组织的 PKI 签发服务端证书，包含实际域名 SAN 和 `serverAuth`。Nginx 向后端启用 SNI、证书链及主机名校验。部署时可用 `openssl x509 -in 文件 -noout -ext subjectAltName` 对照域名。[Nginx 上游 TLS](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_ssl_verify)

探针的客户端证书由独立 step-ca 签发。平台 ZIP 包含专属初始化工具、签发模板和固定镜像 Compose 示例。CA 主机使用管理员预先创建的父目录、非 root 的 CA 运行 UID/GID 以及正常可信的镜像。将 `--dns` 改为实际 CA 服务名，平台通过管理网络验证其证书。

```sh
install -d -m 0700 /srv/starbeacon
cd /opt/starbeacon/platform/current
python3 scripts/init_step_ca.py --directory /srv/starbeacon/probe-pki \
  --dns probe-ca.example.invalid,localhost --uid 1000 --gid 1000
```

CA 服务挂载 `ca/` 内的配置、签发证书、受限模板及 `db/`，根私钥 `offline/` 移交离线保管。CA 与平台同机时可在发布目录使用以下方式部署，并将 `SB_PROBE_CA_URL` 改为 `https://localhost:29000`。

```sh
cat > /etc/starbeacon/step-ca-local.yaml <<'YAML'
services:
  step-ca:
    ports:
      - "127.0.0.1:29000:9000"
YAML
SB_STEP_CA_DIRECTORY=/srv/starbeacon/probe-pki/ca docker compose -p starbeacon-probe-ca \
  -f deploy/compose.pki.yaml -f /etc/starbeacon/step-ca-local.yaml --profile pki up -d
```

独立 CA 主机通过受控管理网络提供入口。安装 `platform/root_ca.crt` 为 `probe-ca.crt`，安装 `platform/provisioner.jwk` 为 `probe-ca.jwk`。验证 CA 健康、证书链及密钥目录归属。

平台及其依赖就绪后，由租户管理员在探针的“注册与证书”创建一次性凭据。用私有渠道交付采集器，写入仅采集器账号可读的 `/run/starbeacon-enroll/token`。从同版本、同架构的平台 ZIP 提取并核对 `bin/starbeaconctl`，以 `0755` 模式安装到管理员管理的 `/opt/starbeacon/enroll/`。采集器先装好探针 CA 根和访问平台 Web 入口的根证书 `platform-web-ca.crt`，然后以采集器账号完成注册。

```sh
runuser -u starbeacon-collector -- /opt/starbeacon/enroll/starbeaconctl enroll-agent \
  --dir /var/lib/starbeacon-collector/identity --token-file /run/starbeacon-enroll/token \
  --ca-file /etc/starbeacon/tls/probe-ca.crt --platform-ca-file /etc/starbeacon/tls/platform-web-ca.crt \
  --platform-url https://starbeacon.example.invalid
```

把返回的 `registration_id` 写入私有 `registration-id` 凭据文件，`collector.env` 的租户及探针编号须与注册记录一致。设置私有 `local-password`。采集器生成并持有本地私钥，后续自动续签，管理员在平台核对指纹、证书状态和心跳。注册完成后由部署方清理本次临时令牌。

采集器从 `collector.env` 读取 `SB_HEARTBEAT_SECONDS`。默认每 10 秒上报一次，可设为 1 至 10 的整数秒。修改后重启采集器服务，使新的周期生效。

## 采集与网关前置条件

在实际探针主机安装 Suricata、tcpdump、bubblewrap 和受信任的检测规则。Suricata 须为 8.0.7 及以上，Ubuntu 可使用 OISF 的 `ppa:oisf/suricata-8.0`。升级引擎后先在采集器管理端核对协议能力，再重新检查并重放当前规则包。`SB_SURICATA_BINARY` 指向实际的 Suricata 可执行文件，动态库安装到隔离环境可读的系统目录，例如 `/usr/lib`。用 `command -v tcpdump` 核对 `SB_BPF_COMPILER` 路径。将 Suricata 配置模板放在 `SB_SURICATA_CONFIG` 指定的位置，规则、日志和数据目录使用实际路径。确认服务账号可读模板、可写本机状态及原包盘，按配置使用 `suricata -T -c /etc/starbeacon/suricata/suricata.yaml` 核对语法。托管模式从采集器管理端选定实际 Ethernet 网卡和待采集方向。按网络速率预留原包盘和 64 MiB／接口的归档抓包环。较高并发的规则回放需另配 CPU 和暂存。

### Ubuntu 24.04 采集主机

OISF 软件包会自动启用自己的 `suricata` 服务。采集器管理独立的引擎进程，先停用软件包的服务。`/etc/suricata` 只允许 `suricata` 组读取，把模板和辅助文件复制到采集器可读的目录，并让 `SB_SURICATA_CONFIG` 指向副本。升级软件包后重新复制。

```sh
systemctl disable --now suricata
install -d -m 0755 /etc/starbeacon/suricata
install -m 0644 /etc/suricata/suricata.yaml /etc/suricata/classification.config \
  /etc/suricata/reference.config /etc/suricata/threshold.config /etc/starbeacon/suricata/
```

系统默认限制非特权用户命名空间，规则检查、离线重放和脚本隔离都依赖 bubblewrap。将下面的内容保存为 `/etc/apparmor.d/bwrap`，运行 `apparmor_parser -r /etc/apparmor.d/bwrap` 载入。

```text
abi <abi/4.0>,
include <tunables/global>
profile bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,
  include if exists <local/bwrap>
}
```

镜像网卡只接收流量，不要给它配置地址。用 `systemctl enable --now starbeacon-nic.path starbeacon-nic.service` 启用网卡配置单元后，可以在采集器管理页面的“网卡列表”设置镜像网卡的启用状态、MTU、报文合并、只接收和接收缓冲，重启后自动恢复。采集服务本身没有网络管理权限，由该单元复核后执行。已配置地址、承担默认路由、加入网桥或聚合的网卡以及虚拟网卡一律拒绝改动。需要安装 `ethtool`。

不使用管理页面时，可以改用 `systemctl enable --now starbeacon-mirror@网卡名`，它会启用网卡、关闭 IPv6 和 ARP 应答，并关闭 GRO 与 LRO。同一张网卡只选一种方式。

使用发行版的 `tcpdump` AppArmor 配置时，将下面的读取规则加到 `/etc/apparmor.d/local/usr.bin.tcpdump`。如果调整了 `SB_STATE_PATH`，规则路径使用对应的状态目录。运行 `apparmor_parser -r /etc/apparmor.d/usr.bin.tcpdump` 重载配置，再通过采集器管理端保存并回读实际过滤器。

```text
owner /var/lib/starbeacon-collector/capture-filter-*/input/filter.bpf r,
```

联动设备、日志接收和原包留存的本机配置文件含有凭据或来源约束，要求由采集器账号所有。建议统一放在 `/etc/starbeacon/private`，目录权限 `0700`，文件权限 `0600`，再用 `SB_RESPONSE_CONNECTORS_FILE`、`SB_SYSLOG_SOURCES_FILE`、`SB_PACKET_RETENTION_FILE` 指向它们。配置有误时采集器拒绝启动，原因写在 `journalctl -u starbeacon-collector` 中。

规则包超过数万条时，首次装载可能需要一分钟。采集器启动后先恢复心跳和日志接收，引擎在后台装载，状态在平台探针页面显示。

核对 `/usr/bin/bwrap` 版本和 util-linux 提供的 `/usr/bin/setpriv`。包内启动脚本先去除继承的 `CAP_NET_RAW`，再执行 bubblewrap，采集服务自身保留抓包能力。以 `runuser -u starbeacon-collector -- /etc/starbeacon/libexec/bwrap --unshare-all --ro-bind / / -- /usr/bin/true` 验证用户、挂载、PID 和网络 namespace。若发行版限制非特权用户 namespace，按发行版在专用探针上为 bubblewrap 程序配置受控策略。实际回放与脚本作业使用产品自带的隔离参数和预算。平台启用本地逐包解析时，平台节点也需安装 bubblewrap 和对应的解析工具。

受管 Linux 转发网关使用采集器 ZIP 中的 `config/nftables.conf`。在获授权的转发节点先执行 `nft --check --file config/nftables.conf`，确认流量路径、表名和既有规则的顺序，再纳入该节点持久防火墙配置。仅为明确承担受管动作的进程提供 `CAP_NET_ADMIN`，平台登记网关、保护名单和租约，由签名任务调用并独立回读。

## 启动与核对

在平台主机完成证书、依赖与凭据后启动平台角色，再核对 Nginx。采集器注册后按相同步骤启动其单元。若服务器存在发行版默认站点，按现有站点管理方式配置域名与监听。运行目录及文件见“从 ZIP 安装程序”。

```sh
systemd-analyze verify /etc/systemd/system/starbeacon-platform.service \
  /etc/systemd/system/starbeacon-ingest.service /etc/systemd/system/starbeacon-worker.service
systemctl daemon-reload
systemctl enable --now starbeacon-ingest starbeacon-worker starbeacon-platform
nginx -t
systemctl enable --now nginx
systemctl reload nginx
```

采集器主机以 `starbeacon-collector.service` 进行单元验证与启用，并检查 Nginx 的采集器站点。用各自证书 SAN 作主机名，在主机环回验证 HTTPS `/readyz`。可使用 `curl --resolve 实际证书名:28080:127.0.0.1 --cacert /etc/starbeacon/tls/backend-ca.crt https://实际证书名:28080/readyz`，其他角色换相应端口与 CA。验证同源 Web 入口加载，平台 `/api/v1/auth/me` 和采集器 `/api/local/v1/auth/me` 的无会话请求返回 `401`，使用正常登录验证授权。

正式部署回执记录五个程序来源、TLS 证书身份、运行角色、管理面和依赖网络可达性、JetStream 副本、ES 主副本、Redis 主从入口、对象版本与保留、实际采集和原生隔离。记载部署拓扑与实际故障域、未运行的验证和部署日期。发布包、运行服务、备份介质和密钥履历依据各自的运维周期管理。
