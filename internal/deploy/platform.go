package deploy

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/upgrade"
)

const (
	platformState  = "/var/lib/starbeacon-platform"
	platformRoot   = "/opt/starbeacon/platform"
	parserRoot     = "/opt/starbeacon/packet-analysis/rootfs"
	publicKeyFile  = configDirectory + "/release.pub"
	credentials    = configDirectory + "/credentials/"
	certificates   = configDirectory + "/tls/"
	dependencies   = configDirectory + "/dependencies/"
	trustDirectory = configDirectory + "/trust"
	probeCA        = configDirectory + "/probe-pki"
	composeEnv     = configDirectory + "/docker/%s.env"
)

// 随附依赖在本机的端口。只监听回环地址，避开各自的默认端口，不与主机上已有的服务冲突。
const (
	postgresAddress = "127.0.0.1:25432"
	redisAddress    = "127.0.0.1:26379"
	elasticAddress  = "127.0.0.1:29200"
	minioAddress    = "127.0.0.1:29002"
	pdfAddress      = "http://127.0.0.1:23003"
	probeCAAddress  = "https://localhost:29000"
)

// ProbeCANames 是随附探针 CA 的服务名称，与 probeCAAddress 对应。
const ProbeCANames = "localhost,127.0.0.1"

// 依赖服务在各自镜像中的运行账号。
var dependencyOwners = map[string]owner{"postgres": {999, 999}, "redis": {999, 999}, "nats": {0, 0}, "elasticsearch": {1000, 0}, "minio": {65532, 65532}}

func random(size int) []byte {
	raw := make([]byte, size)
	// 系统随机源不可用时 crypto/rand 直接终止程序，不会返回弱随机数。
	_, _ = rand.Read(raw)
	return raw
}

func token() string { return base64.RawURLEncoding.EncodeToString(random(30)) }

// secret 返回已有的凭据，没有时生成并保存。更换部署方式后属主不同，因此已有的凭据也要重新设置。
func (h Host) secret(name string, who owner, generate func() string) (string, error) {
	content, err := h.read(credentials + name)
	if err == nil {
		return strings.TrimSpace(content), h.own(h.path(credentials+name), who.uid, who.gid)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	value := generate()
	return value, h.write(credentials+name, value+"\n", 0400, who)
}

// Platform 准备平台的目录、证书、凭据和配置。release 是解压后的发行包，external 是外部依赖的连接信息，使用随附依赖时为空。
func (h Host) Platform(p Plan, release string, external map[string]string, memory int64, now time.Time) error {
	if err := p.validate(); err != nil {
		return err
	}
	if p.Product != upgrade.ProductPlatform || p.Mode == upgrade.ModeDocker && !p.Bundled && len(external) == 0 || !p.Bundled && len(external) == 0 {
		return errors.New("请选择随附依赖或提供外部依赖的连接信息")
	}
	service := owner{p.UID, p.GID}
	// 裸机方式由 systemd 把凭据交给服务，文件只属于 root；容器直接挂载文件，需要归运行账号所有。
	holder := owner{}
	if p.Mode == upgrade.ModeDocker {
		holder = service
	}
	if err := errors.Join(h.skeleton(p.Mode, platformRoot, platformState, service), h.directory("/opt/starbeacon/packet-analysis", 0755, owner{})); err != nil {
		return err
	}
	if p.Mode == upgrade.ModeDocker {
		if err := h.directory("/var/lib/starbeacon-worker", 0700, service); err != nil {
			return err
		}
	}
	ca, err := h.authority(now)
	if err != nil {
		return err
	}
	if _, err := h.certificates(ca, p); err != nil {
		return err
	}
	if err := h.write(trustDirectory+"/"+authorityName+".crt", ca.encoded, 0644, owner{}); err != nil {
		return err
	}
	if _, err := h.secret("credential-key", holder, func() string { return hex.EncodeToString(random(32)) }); err != nil {
		return err
	}
	if err := h.commandKeys(holder); err != nil {
		return err
	}
	if _, err := h.secret("bootstrap-password", owner{}, token); err != nil {
		return err
	}
	appPassword, err := h.secret("db-app-password", owner{}, token)
	if err != nil {
		return err
	}
	links := external
	if p.Bundled {
		if links, err = h.bundled(p); err != nil {
			return err
		}
		if err := h.probeAuthority(holder); err != nil {
			return err
		}
	} else if err := h.external(links); err != nil {
		return err
	}
	application, err := applicationURL(links["MIGRATION_URL"], appPassword)
	if err != nil {
		return err
	}
	for name, value := range map[string]string{"database-url": application, "redis-url": links["REDIS_URL"], "nats-url": links["NATS_URL"], "s3-access-key": links["S3_ACCESS_KEY"], "s3-secret-key": links["S3_SECRET_KEY"]} {
		if err := h.write(credentials+name, value+"\n", 0400, holder); err != nil {
			return err
		}
	}
	if err := h.write(credentials+"migration-url", links["MIGRATION_URL"]+"\n", 0400, owner{}); err != nil {
		return err
	}
	// 随附的 Elasticsearch 启动后才能签发 API Key，由 Connect 写入。
	for name, value := range map[string]string{"platform-es-api-key": links["ES_PLATFORM_API_KEY"], "worker-es-api-key": links["ES_WORKER_API_KEY"]} {
		var err error
		if value != "" {
			err = h.write(credentials+name, value+"\n", 0400, holder)
		} else if h.HasKey(name) {
			err = h.own(h.path(credentials+name), holder.uid, holder.gid)
		}
		if err != nil {
			return err
		}
	}
	if err := h.platformSettings(p, release, links); err != nil {
		return err
	}
	if err := h.site(p, release); err != nil {
		return err
	}
	if p.Bundled || p.Mode == upgrade.ModeDocker {
		heap, buffers := sizing(memory)
		if err := h.configure(fmt.Sprintf(composeEnv, p.Product), "", []setting{{"SB_UID", strconv.Itoa(p.UID)}, {"SB_GID", strconv.Itoa(p.GID)}, {"SB_DATA", p.Data}, {"SB_ES_HEAP", heap}, {"SB_POSTGRES_BUFFERS", buffers}}, 0600, owner{}); err != nil {
			return err
		}
	}
	if err := h.upgradeConfig(p); err != nil {
		return err
	}
	return h.save(p)
}

// skeleton 建立两种产品共用的目录。
func (h Host) skeleton(mode, root, state string, service owner) error {
	private := os.FileMode(0700)
	if mode == upgrade.ModeDocker {
		// 容器按文件挂载凭据，目录只允许穿过，不允许列出。
		private = 0711
	}
	return errors.Join(
		h.directory(configDirectory, 0755, owner{}), h.directory(configDirectory+"/tls", 0755, owner{}), h.directory(trustDirectory, 0755, owner{}),
		h.directory(configDirectory+"/credentials", private, owner{}), h.directory(configDirectory+"/nginx", 0755, owner{}), h.directory(configDirectory+"/docker", 0755, owner{}),
		h.directory(root+"/status", 0755, owner{}), h.directory(state, 0700, service), h.directory(state+"/upgrade", 0700, service))
}

// certificates 签发或更换本机的服务端证书，返回换过的证书名称。
func (h Host) certificates(ca authority, p Plan) ([]string, error) {
	service, root := owner{p.UID, p.GID}, owner{}
	if p.Mode != upgrade.ModeDocker {
		service = root
	}
	entry := func(name string, who owner, names ...string) server {
		return server{name: name, certificate: certificates + name + ".crt", key: credentials + name + ".key", names: sanList(names...), owner: who, readable: true}
	}
	var wanted []server
	if p.Product == upgrade.ProductCollector {
		wanted = []server{entry("collector-web", root, p.Names...), entry("collector-backend", service, "collector-backend")}
	} else {
		wanted = []server{entry("platform-web", root, p.Names...), entry("platform-backend", service, "platform-backend"),
			entry("platform-control", service, append([]string{"platform"}, p.Names...)...), entry("ingest", service, append([]string{"ingest"}, p.Names...)...), entry("worker", service, "worker")}
		if p.Bundled {
			for _, name := range []string{"postgres", "redis", "nats", "elasticsearch", "minio"} {
				who := dependencyOwners[name]
				directory := dependencies + name
				if err := h.directory(directory, 0755, root); err != nil {
					return nil, err
				}
				names := []string{"localhost", "127.0.0.1", name}
				if name == "nats" {
					names = append(names, "nats-1", "nats-2", "nats-3")
				}
				wanted = append(wanted, server{name: name, certificate: directory + "/tls.crt", key: directory + "/tls.key", names: sanList(names...), owner: who, readable: true})
				if err := h.write(directory+"/ca.crt", ca.encoded, 0644, root); err != nil {
					return nil, err
				}
			}
		}
	}
	var replaced []string
	for _, item := range wanted {
		changed, err := h.ensure(ca, item)
		if err != nil {
			return nil, fmt.Errorf("证书 %s：%w", item.name, err)
		}
		if changed {
			replaced = append(replaced, item.name)
		}
	}
	return replaced, nil
}

// bundled 生成随附依赖的配置，返回平台使用的连接信息。
func (h Host) bundled(p Plan) (map[string]string, error) {
	secrets := map[string]string{}
	for _, name := range []string{"postgres-admin", "postgres-owner", "redis-password", "nats-password", "elastic-password", "minio-user", "minio-password"} {
		value, err := h.secret(name, owner{}, token)
		if err != nil {
			return nil, err
		}
		secrets[name] = value
	}
	files := []struct{ service, name, content string }{
		{"postgres", "password", secrets["postgres-admin"]},
		{"postgres", "pg_hba.conf", "local all all trust\nhostssl all all all scram-sha-256\nhostnossl all all all reject\n"},
		{"postgres", "init.sql", "CREATE ROLE starbeacon_owner LOGIN CREATEROLE NOSUPERUSER NOBYPASSRLS PASSWORD '" + secrets["postgres-owner"] + "';\nCREATE DATABASE starbeacon OWNER starbeacon_owner;\nREVOKE CONNECT, TEMPORARY ON DATABASE starbeacon FROM PUBLIC;\n"},
		{"redis", "redis.conf", "port 0\ntls-port 6379\ntls-cert-file /etc/redis/tls.crt\ntls-key-file /etc/redis/tls.key\ntls-ca-cert-file /etc/redis/ca.crt\ntls-auth-clients no\nappendonly yes\nuser default off\nuser starbeacon on >" + secrets["redis-password"] + " ~* &* +@all -@admin -@dangerous +info +keys\n"},
		{"elasticsearch", "elasticsearch.env", "discovery.type=single-node\nELASTIC_PASSWORD=" + secrets["elastic-password"] + "\nxpack.security.enabled=true\nxpack.security.http.ssl.enabled=true\nxpack.security.http.ssl.certificate=/usr/share/elasticsearch/config/certs/tls.crt\nxpack.security.http.ssl.key=/usr/share/elasticsearch/config/certs/tls.key\nxpack.security.http.ssl.certificate_authorities=/usr/share/elasticsearch/config/certs/ca.crt\nxpack.ml.enabled=false\ningest.geoip.downloader.enabled=false\n"},
		{"minio", "minio.env", "MINIO_ROOT_USER=" + secrets["minio-user"] + "\nMINIO_ROOT_PASSWORD=" + secrets["minio-password"] + "\nMINIO_BROWSER=off\n"},
	}
	for i := 1; i <= 3; i++ {
		var routes []string
		for j := 1; j <= 3; j++ {
			if i != j {
				routes = append(routes, fmt.Sprintf(`"nats-route://nats-%d:6222"`, j))
			}
		}
		files = append(files, struct{ service, name, content string }{"nats", fmt.Sprintf("nats-%d.conf", i), fmt.Sprintf(`server_name: nats-%d
listen: 0.0.0.0:4222
tls { cert_file: "/etc/nats/tls.crt", key_file: "/etc/nats/tls.key", ca_file: "/etc/nats/ca.crt" }
authorization { users: [ { user: starbeacon, password: "%s" } ] }
jetstream { store_dir: "/data", max_file_store: 20G }
max_payload: 8MB
cluster {
  name: starbeacon
  listen: 0.0.0.0:6222
  # 程序只经本机端口访问，不使用容器网络内的地址。
  no_advertise: true
  routes: [%s]
  tls { cert_file: "/etc/nats/tls.crt", key_file: "/etc/nats/tls.key", ca_file: "/etc/nats/ca.crt", verify: true }
}
`, i, secrets["nats-password"], strings.Join(routes, ", "))})
	}
	for _, file := range files {
		who := dependencyOwners[file.service]
		if strings.HasSuffix(file.name, ".env") {
			// 变量文件由 docker compose 读取，不进入容器。
			who = owner{}
		}
		if err := h.write(dependencies+file.service+"/"+file.name, file.content, 0400, who); err != nil {
			return nil, err
		}
	}
	for name, who := range map[string]owner{"postgres": dependencyOwners["postgres"], "redis": dependencyOwners["redis"], "nats-1": {}, "nats-2": {}, "nats-3": {}, "elasticsearch": dependencyOwners["elasticsearch"], "minio": dependencyOwners["minio"]} {
		// 已有数据的目录由依赖服务自己管理权限。
		if directory := filepath.Join(p.Data, name); !h.exists(directory) {
			if err := h.directory(directory, 0700, who); err != nil {
				return nil, err
			}
		}
	}
	user := url.UserPassword
	nats := make([]string, 3)
	for i := range nats {
		nats[i] = (&url.URL{Scheme: "tls", User: user("starbeacon", secrets["nats-password"]), Host: fmt.Sprintf("127.0.0.1:%d", 24222+i)}).String()
	}
	return map[string]string{
		"MIGRATION_URL": (&url.URL{Scheme: "postgresql", User: user("starbeacon_owner", secrets["postgres-owner"]), Host: postgresAddress, Path: "/starbeacon", RawQuery: "sslmode=verify-full&sslrootcert=" + certificates + authorityName + ".crt"}).String(),
		"REDIS_URL":     (&url.URL{Scheme: "rediss", User: user("starbeacon", secrets["redis-password"]), Host: redisAddress, Path: "/0"}).String(),
		"NATS_URL":      strings.Join(nats, ","), "NATS_REPLICAS": "3", "ES_URL": "https://" + elasticAddress, "ES_REPLICAS": "0",
		"S3_ENDPOINT": minioAddress, "S3_BUCKET": "starbeacon-evidence", "S3_AUDIT_BUCKET": "starbeacon-audit", "S3_ACCESS_KEY": secrets["minio-user"], "S3_SECRET_KEY": secrets["minio-password"],
		"PROBE_CA_URL": probeCAAddress, "REPORT_PDF_URL": pdfAddress,
	}, nil
}

// commandKeys 生成平台下发任务使用的签名密钥。已有时保留，更换后所有采集器都要重新安装公钥。
func (h Host) commandKeys(holder owner) error {
	private, public := h.path(credentials+"command.key"), h.path(certificates+"command.pub")
	if h.exists(credentials + "command.key") {
		return h.own(private, holder.uid, holder.gid)
	}
	if err := control.GenerateKeys(private, public); err != nil {
		return err
	}
	return errors.Join(os.Chmod(private, 0400), h.own(private, holder.uid, holder.gid), os.Chmod(public, 0644))
}

// probeAuthority 安装随附探针 CA 的根证书和签发授权。CA 由 init_step_ca.py 预先建立，根私钥不参与运行。
func (h Host) probeAuthority(holder owner) error {
	for _, item := range []struct {
		source, target string
		mode           os.FileMode
		who            owner
	}{{"root_ca.crt", certificates + "probe-ca.crt", 0644, owner{}}, {"provisioner.jwk", credentials + "probe-ca.jwk", 0400, holder}} {
		content, err := h.read(probeCA + "/platform/" + item.source)
		if err != nil {
			return fmt.Errorf("探针 CA 还没有建立：%w", err)
		}
		if err := h.write(item.target, content, item.mode, item.who); err != nil {
			return err
		}
	}
	return nil
}

// externalNames 列出外部依赖必须提供的连接信息。
var externalNames = []string{"MIGRATION_URL", "REDIS_URL", "NATS_URL", "NATS_REPLICAS", "ES_URL", "ES_REPLICAS", "ES_PLATFORM_API_KEY", "ES_WORKER_API_KEY",
	"S3_ENDPOINT", "S3_BUCKET", "S3_AUDIT_BUCKET", "S3_ACCESS_KEY", "S3_SECRET_KEY", "PROBE_CA_URL", "PROBE_CA_ROOT", "PROBE_CA_JWK"}

// external 核对外部依赖的连接信息，并安装探针 CA 与依赖证书。
func (h Host) external(links map[string]string) error {
	for _, name := range externalNames {
		if links[name] == "" || strings.ContainsAny(links[name], "\r\n") {
			return fmt.Errorf("外部依赖缺少 %s", name)
		}
	}
	for source, target := range map[string]struct {
		name string
		mode os.FileMode
	}{"PROBE_CA_ROOT": {certificates + "probe-ca.crt", 0644}, "PROBE_CA_JWK": {credentials + "probe-ca.jwk", 0400}, "DEPENDENCY_CA": {trustDirectory + "/dependencies.crt", 0644}} {
		if links[source] == "" {
			continue
		}
		raw, err := os.ReadFile(links[source])
		if err != nil {
			return fmt.Errorf("读取 %s：%w", source, err)
		}
		if err := h.write(target.name, string(raw), target.mode, owner{}); err != nil {
			return err
		}
	}
	return nil
}

// ParseLinks 读取 KEY=VALUE 格式的外部依赖连接信息。
func ParseLinks(content string) map[string]string {
	links := map[string]string{}
	for _, line := range strings.Split(content, "\n") {
		if key, value, found := strings.Cut(strings.TrimSpace(line), "="); found && !strings.HasPrefix(key, "#") {
			links[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	return links
}

// applicationURL 由迁移账号的连接信息得到运行账号的连接信息，两者只有账号不同。
func applicationURL(migration, password string) (string, error) {
	u, err := url.Parse(migration)
	if err != nil || u.Scheme != "postgresql" && u.Scheme != "postgres" || u.Host == "" || u.User == nil || u.Query().Get("sslmode") != "verify-full" {
		return "", errors.New("数据库连接信息必须是带账号的 postgresql:// 地址，并使用 sslmode=verify-full")
	}
	u.User = url.UserPassword("starbeacon_app", password)
	return u.String(), nil
}

// Links 返回随附依赖的管理信息，用于签发访问凭据和建立存储桶。
type Links struct {
	CA, ElasticURL, ElasticPassword, StorageAddress, StorageUser, StoragePassword string
	Buckets                                                                       []string
}

func (h Host) Links() (Links, error) {
	p, err := h.Load(upgrade.ProductPlatform)
	if err != nil {
		return Links{}, err
	}
	if !p.Bundled {
		return Links{}, errors.New("外部依赖由部署方维护，不需要这一步")
	}
	out := Links{ElasticURL: "https://" + elasticAddress, StorageAddress: minioAddress, Buckets: []string{"starbeacon-evidence", "starbeacon-audit"}}
	for name, target := range map[string]*string{certificates + authorityName + ".crt": &out.CA, credentials + "elastic-password": &out.ElasticPassword, credentials + "minio-user": &out.StorageUser, credentials + "minio-password": &out.StoragePassword} {
		content, err := h.read(name)
		if err != nil {
			return out, err
		}
		*target = strings.TrimSpace(content)
	}
	return out, nil
}

// HasKey 表示检索凭据已经签发。
func (h Host) HasKey(name string) bool { return h.exists(credentials + name) }

// SaveKey 保存签发给平台或 Worker 的检索凭据。
func (h Host) SaveKey(name, value string) error {
	p, err := h.Load(upgrade.ProductPlatform)
	if err != nil {
		return err
	}
	who := owner{}
	if p.Mode == upgrade.ModeDocker {
		who = owner{p.UID, p.GID}
	}
	return h.write(credentials+name, value+"\n", 0400, who)
}

func (h Host) platformSettings(p Plan, release string, links map[string]string) error {
	parser := ""
	if h.exists(parserRoot) {
		parser = parserRoot
	}
	listen := func(port int) string { return "0.0.0.0:" + strconv.Itoa(port) }
	trust := setting{"SSL_CERT_DIR", trustDirectory}
	files := map[string][]setting{
		"platform": {{"SB_ALLOWED_ORIGIN", p.origin()}, {"SB_GRPC_ADDR", listen(p.ControlPort)}, {"SB_ES_URL", links["ES_URL"]}, {"SB_ES_REPLICAS", links["ES_REPLICAS"]},
			{"SB_PROBE_CA_URL", links["PROBE_CA_URL"]}, {"SB_REPLAY_S3_ENDPOINT", links["S3_ENDPOINT"]}, {"SB_REPLAY_S3_BUCKET", links["S3_BUCKET"]}, {"SB_AUDIT_ARCHIVE_BUCKET", links["S3_AUDIT_BUCKET"]},
			{"SB_REPORT_PDF_URL", links["REPORT_PDF_URL"]}, {"SB_PACKET_ANALYSIS_ROOTFS", parser}, {"SB_GEOIP_DATABASE", platformRoot + "/current/share/geoip/ip2region_v4.xdb"},
			{"SB_OUTBOUND_PRIVATE_NETWORKS", p.Networks}, {"SB_UPGRADE_INBOX", platformState + "/upgrade"}, {"SB_UPGRADE_REPORT", platformRoot + "/status"}, {"SB_UPGRADE_PUBLIC_KEY", publicKeyFile}, trust},
		"ingest": {{"SB_GRPC_ADDR", listen(p.IngestPort)}, {"SB_NATS_REPLICAS", links["NATS_REPLICAS"]}, {"SB_ES_REPLICAS", links["ES_REPLICAS"]}, trust},
		"worker": {{"SB_ES_URL", links["ES_URL"]}, {"SB_ES_REPLICAS", links["ES_REPLICAS"]}, {"SB_NATS_REPLICAS", links["NATS_REPLICAS"]}, {"SB_OUTBOUND_PRIVATE_NETWORKS", p.Networks}, trust},
	}
	for role, settings := range files {
		template, err := os.ReadFile(filepath.Join(release, "config", role+".env"))
		if err != nil {
			return err
		}
		if err := h.configure(configDirectory+"/"+role+".env", string(template), settings, 0640, owner{}); err != nil {
			return err
		}
	}
	return nil
}

// site 生成 Nginx 站点配置。裸机方式直接放入 Nginx 的配置目录，容器方式由挂载提供。
func (h Host) site(p Plan, release string) error {
	template, err := os.ReadFile(filepath.Join(release, "config/nginx.conf"))
	if err != nil {
		return err
	}
	domain := "starbeacon.example.invalid"
	if p.Product == upgrade.ProductCollector {
		domain = "collector.example.invalid"
	}
	content := strings.NewReplacer(
		"listen 443 ssl;", "listen "+strconv.Itoa(p.WebPort)+" ssl;",
		"server_name "+domain+";", "server_name _;",
		p.Product+"-backend.example.invalid", p.Product+"-backend",
		"backend-ca.crt", authorityName+".crt").Replace(string(template))
	name := configDirectory + "/nginx/" + p.Product + ".conf"
	if p.Mode == upgrade.ModeSystemd {
		name = "/etc/nginx/conf.d/starbeacon-" + p.Product + ".conf"
		if err := h.directory("/etc/nginx/conf.d", 0755, owner{}); err != nil {
			return err
		}
	}
	return h.write(name, content, 0644, owner{})
}

// sizing 按主机内存分配检索和数据库的缓存，给程序和其他服务留出余量。
func sizing(memory int64) (heap, buffers string) {
	gigabytes := memory >> 30
	return fmt.Sprintf("%dg", min(max(gigabytes/4, 1), 16)), fmt.Sprintf("%dMB", min(max(gigabytes*1024/16, 256), 8192))
}

func (h Host) upgradeConfig(p Plan) error {
	ready := func(port int, name string) upgrade.Ready {
		return upgrade.Ready{URL: fmt.Sprintf("https://127.0.0.1:%d/readyz", port), CA: certificates + authorityName + ".crt", ServerName: name}
	}
	c := upgrade.Config{SchemaVersion: 1, Product: p.Product, Mode: p.Mode, PublicKey: publicKeyFile, Credentials: strings.TrimSuffix(credentials, "/")}
	if p.Product == upgrade.ProductCollector {
		c.Root, c.Inbox, c.Report, c.DataDir = collectorRoot, collectorState+"/upgrade", collectorRoot+"/status", collectorState
		c.Units, c.Services = []string{"starbeacon-collector.service"}, []string{"collector", "web"}
		c.Ready = []upgrade.Ready{ready(28081, "collector-backend")}
	} else {
		c.Root, c.Inbox, c.Report, c.Database, c.Backups = platformRoot, platformState+"/upgrade", platformRoot+"/status", true, "/var/backups/starbeacon"
		c.Units, c.Services = []string{"starbeacon-ingest.service", "starbeacon-worker.service", "starbeacon-platform.service"}, []string{"ingest", "worker", "platform", "web"}
		c.Ready = []upgrade.Ready{ready(28180, "ingest"), ready(28181, "worker"), ready(28080, "platform-backend")}
		if p.Bundled {
			c.DatabaseService = "postgres"
		}
	}
	if p.Mode == upgrade.ModeSystemd {
		c.Services, c.Reload = nil, []string{"nginx.service"}
	} else {
		c.Units = nil
	}
	if p.Mode == upgrade.ModeDocker || p.Bundled {
		c.ComposeEnv, c.Project = fmt.Sprintf(composeEnv, p.Product), "starbeacon-"+p.Product
	}
	encoded, err := c.Encode()
	if err != nil {
		return err
	}
	return h.write(configDirectory+"/"+p.Product+"-upgrade.json", string(encoded), 0644, owner{})
}
