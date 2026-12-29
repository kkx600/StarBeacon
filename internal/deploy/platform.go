package deploy

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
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
	dependencyCA   = trustDirectory + "/dependencies.crt"
)

// 随附依赖在本机的端口。只监听回环地址，避开各自的默认端口，不与主机上已有的服务冲突。
const (
	postgresAddress = "127.0.0.1:25432"
	redisAddress    = "127.0.0.1:26379"
	elasticAddress  = "127.0.0.1:29200"
	storageAddress  = "127.0.0.1:29002"
	pdfAddress      = "http://127.0.0.1:23003"
	probeCAAddress  = "https://localhost:29000"
)

// defaultBuckets 依次保存证据和审计归档。
var defaultBuckets = []string{"starbeacon-evidence", "starbeacon-audit"}

// ProbeCANames 是随附探针 CA 的服务名称，与 probeCAAddress 对应。
const ProbeCANames = "localhost,127.0.0.1"

// directories 是各依赖服务的配置目录。
var directories = map[string]string{Postgres: "postgres", Redis: "redis", NATS: "nats", Elasticsearch: "elasticsearch", Storage: "rustfs"}

// 依赖服务在各自镜像中的运行账号。
var dependencyOwners = map[string]owner{"postgres": {999, 999}, "redis": {999, 999}, "nats": {0, 0}, "elasticsearch": {1000, 0}, "rustfs": {10001, 10001}}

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

// Platform 准备平台的目录、证书、凭据和配置。release 是解压后的发行包，own 是自有服务的连接信息，没有提供的服务使用随附的容器。
func (h Host) Platform(p Plan, release string, own map[string]string, memory int64, now time.Time) error {
	p.Hosted = hosted(own)
	p.Bundled = len(p.Hosted) > 0
	if err := p.validate(); err != nil {
		return err
	}
	if p.Product != upgrade.ProductPlatform {
		return errors.New("这份连接信息只用于安装平台")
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
	access, err := Resolve(own, h.databasePassword)
	if err != nil {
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
	links, err := h.bundled(p)
	if err != nil {
		return err
	}
	if p.hosts(probeAuth) {
		if err := h.probeAuthority(holder); err != nil {
			return err
		}
	}
	maps.Copy(links, access.Links)
	if err := h.trust(access, holder); err != nil {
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
	// 更换数据库后，原来的备份账号仍指向旧库。由安装程序建立的账号在 Connect 中写入。
	if err := os.Remove(h.path(credentials + upgrade.BackupCredential)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if value := links["BACKUP_URL"]; value != "" {
		if err := h.SaveBackup(value); err != nil {
			return err
		}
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
			for _, service := range []string{Postgres, Redis, NATS, Elasticsearch, Storage} {
				if !p.hosts(service) {
					continue
				}
				name := directories[service]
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
	for service, names := range map[string][]string{Postgres: {"postgres-admin", "postgres-owner"}, Redis: {"redis-password"}, NATS: {"nats-password"}, Elasticsearch: {"elastic-password"}, Storage: {"storage-user", "storage-password"}} {
		for _, name := range names {
			if !p.hosts(service) {
				continue
			}
			value, err := h.secret(name, owner{}, token)
			if err != nil {
				return nil, err
			}
			secrets[name] = value
		}
	}
	running := map[string]bool{}
	for service, name := range directories {
		running[name] = p.hosts(service)
	}
	files := []struct{ service, name, content string }{
		{"postgres", "password", secrets["postgres-admin"]},
		{"postgres", "pg_hba.conf", "local all all trust\nhostssl all all all scram-sha-256\nhostnossl all all all reject\n"},
		{"postgres", "init.sql", "CREATE ROLE starbeacon_owner LOGIN CREATEROLE NOSUPERUSER NOBYPASSRLS PASSWORD '" + secrets["postgres-owner"] + "';\nCREATE DATABASE starbeacon OWNER starbeacon_owner;\nREVOKE CONNECT, TEMPORARY ON DATABASE starbeacon FROM PUBLIC;\n"},
		{"redis", "redis.conf", "port 0\ntls-port 6379\ntls-cert-file /etc/redis/tls.crt\ntls-key-file /etc/redis/tls.key\ntls-ca-cert-file /etc/redis/ca.crt\ntls-auth-clients no\nappendonly yes\nuser default off\nuser starbeacon on >" + secrets["redis-password"] + " ~* &* +@all -@admin -@dangerous +info +keys\n"},
		{"elasticsearch", "elasticsearch.env", "discovery.type=single-node\nELASTIC_PASSWORD=" + secrets["elastic-password"] + "\nxpack.security.enabled=true\nxpack.security.http.ssl.enabled=true\nxpack.security.http.ssl.certificate=/usr/share/elasticsearch/config/certs/tls.crt\nxpack.security.http.ssl.key=/usr/share/elasticsearch/config/certs/tls.key\nxpack.security.http.ssl.certificate_authorities=/usr/share/elasticsearch/config/certs/ca.crt\nxpack.ml.enabled=false\ningest.geoip.downloader.enabled=false\n"},
		{"rustfs", "rustfs.env", "RUSTFS_ACCESS_KEY=" + secrets["storage-user"] + "\nRUSTFS_SECRET_KEY=" + secrets["storage-password"] + "\n"},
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
		if !running[file.service] {
			continue
		}
		who := dependencyOwners[file.service]
		if strings.HasSuffix(file.name, ".env") {
			// 变量文件由 docker compose 读取，不进入容器。
			who = owner{}
		}
		if err := h.write(dependencies+file.service+"/"+file.name, file.content, 0400, who); err != nil {
			return nil, err
		}
	}
	for name, who := range map[string]owner{"postgres": dependencyOwners["postgres"], "redis": dependencyOwners["redis"], "nats-1": {}, "nats-2": {}, "nats-3": {}, "elasticsearch": dependencyOwners["elasticsearch"], "rustfs": dependencyOwners["rustfs"]} {
		service, _, _ := strings.Cut(name, "-")
		// 已有数据的目录由依赖服务自己管理权限。
		if directory := filepath.Join(p.Data, name); running[service] && !h.exists(directory) {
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
	links := map[string]string{
		"MIGRATION_URL": (&url.URL{Scheme: "postgresql", User: user("starbeacon_owner", secrets["postgres-owner"]), Host: postgresAddress, Path: "/starbeacon", RawQuery: "sslmode=verify-full&sslrootcert=" + certificates + authorityName + ".crt"}).String(),
		"REDIS_URL":     (&url.URL{Scheme: "rediss", User: user("starbeacon", secrets["redis-password"]), Host: redisAddress, Path: "/0"}).String(),
		"NATS_URL":      strings.Join(nats, ","), "NATS_REPLICAS": "3", "ES_URL": "https://" + elasticAddress, "ES_REPLICAS": "0",
		"S3_ENDPOINT": storageAddress, "S3_BUCKET": defaultBuckets[0], "S3_AUDIT_BUCKET": defaultBuckets[1], "S3_ACCESS_KEY": secrets["storage-user"], "S3_SECRET_KEY": secrets["storage-password"],
		"PROBE_CA_URL": probeCAAddress,
	}
	if p.hosts(reportPDF) {
		links["REPORT_PDF_URL"] = pdfAddress
	}
	return links, nil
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

// trust 安装自有服务的 CA，以及自有探针 CA 的根证书和签发授权。
func (h Host) trust(access Access, holder owner) error {
	if access.CA != "" {
		if err := h.write(dependencyCA, access.CA, 0644, owner{}); err != nil {
			return err
		}
	}
	for source, target := range map[string]struct {
		name string
		mode os.FileMode
		who  owner
	}{"PROBE_CA_ROOT": {certificates + "probe-ca.crt", 0644, owner{}}, "PROBE_CA_JWK": {credentials + "probe-ca.jwk", 0400, holder}} {
		if access.Links[source] == "" {
			continue
		}
		raw, err := os.ReadFile(access.Links[source])
		if err != nil {
			return fmt.Errorf("读取 %s：%w", source, err)
		}
		if err := h.write(target.name, string(raw), target.mode, target.who); err != nil {
			return err
		}
	}
	return nil
}

// ParseLinks 读取 KEY=VALUE 格式的自有服务连接信息。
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
	if err != nil {
		return "", errors.New("数据库连接信息无效")
	}
	u.User = url.UserPassword("starbeacon_app", password)
	return u.String(), nil
}

// Access 返回初始化依赖服务使用的管理信息。随附服务的凭据来自本机，自有服务的来自安装时填写的 own，重新执行时可以不提供。
func (h Host) Access(own map[string]string) (Access, error) {
	p, err := h.Load(upgrade.ProductPlatform)
	if err != nil {
		return Access{}, err
	}
	out, err := Resolve(own, h.databasePassword)
	if err != nil {
		return out, err
	}
	wanted := map[string]*string{}
	if p.Bundled {
		wanted[certificates+authorityName+".crt"] = new(string)
	}
	if p.hosts(Elasticsearch) {
		out.ElasticURLs, out.ElasticUser = []string{"https://" + elasticAddress}, "elastic"
		wanted[credentials+"elastic-password"] = &out.ElasticPassword
	}
	if p.hosts(Storage) {
		out.StorageAddress, out.StorageTLS, out.Buckets = storageAddress, true, defaultBuckets
		wanted[credentials+"storage-user"], wanted[credentials+"storage-password"] = &out.StorageUser, &out.Secret
	}
	for name, target := range wanted {
		content, err := h.read(name)
		if err != nil {
			return out, err
		}
		*target = strings.TrimSpace(content)
	}
	if ca := wanted[certificates+authorityName+".crt"]; ca != nil {
		out.CA += *ca + "\n"
	}
	return out, nil
}

// SetReplicas 记录检索索引的副本数，由集群的数据节点数决定。
func (h Host) SetReplicas(count int) error {
	for _, role := range []string{"platform", "ingest", "worker"} {
		if err := h.configure(configDirectory+"/"+role+".env", "", []setting{{"SB_ES_REPLICAS", strconv.Itoa(count)}}, 0640, owner{}); err != nil {
			return err
		}
	}
	return nil
}

func (h Host) databasePassword(role string) (string, error) {
	return h.secret(map[string]string{ownerRole: "postgres-owner", BackupRole: "postgres-backup"}[role], owner{}, token)
}

// SaveBackup 保存备份账号的连接信息。它可以读取所有租户的数据，不提供给平台服务。
func (h Host) SaveBackup(address string) error {
	return h.write(credentials+upgrade.BackupCredential, address+"\n", 0400, owner{})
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
	plain, storageTLS := setting{"SB_DEPENDENCY_PLAINTEXT", ""}, setting{"SB_REPLAY_S3_SECURE", ""}
	if links["ALLOW_PLAINTEXT"] != "" {
		plain.value = "true"
	}
	if links["S3_TLS"] == "no" {
		storageTLS.value = "false"
	}
	files := map[string][]setting{
		"platform": {plain, storageTLS, {"SB_ALLOWED_ORIGIN", p.origin()}, {"SB_GRPC_ADDR", listen(p.ControlPort)}, {"SB_ES_URL", links["ES_URL"]}, {"SB_ES_REPLICAS", links["ES_REPLICAS"]},
			{"SB_PROBE_CA_URL", links["PROBE_CA_URL"]}, {"SB_REPLAY_S3_ENDPOINT", links["S3_ENDPOINT"]}, {"SB_REPLAY_S3_BUCKET", links["S3_BUCKET"]}, {"SB_AUDIT_ARCHIVE_BUCKET", links["S3_AUDIT_BUCKET"]},
			{"SB_REPORT_PDF_URL", links["REPORT_PDF_URL"]}, {"SB_PACKET_ANALYSIS_ROOTFS", parser}, {"SB_GEOIP_DATABASE", platformRoot + "/current/share/geoip/ip2region_v4.xdb"},
			{"SB_OUTBOUND_PRIVATE_NETWORKS", p.Networks}, {"SB_UPGRADE_INBOX", platformState + "/upgrade"}, {"SB_UPGRADE_REPORT", platformRoot + "/status"}, {"SB_UPGRADE_PUBLIC_KEY", publicKeyFile}, trust},
		"ingest": {plain, {"SB_GRPC_ADDR", listen(p.IngestPort)}, {"SB_NATS_REPLICAS", links["NATS_REPLICAS"]}, {"SB_ES_REPLICAS", links["ES_REPLICAS"]}, trust},
		"worker": {plain, {"SB_ES_URL", links["ES_URL"]}, {"SB_ES_REPLICAS", links["ES_REPLICAS"]}, {"SB_NATS_REPLICAS", links["NATS_REPLICAS"]}, {"SB_OUTBOUND_PRIVATE_NETWORKS", p.Networks}, {"SB_ES_INDEX_SHARDS", h.shards(p)}, trust},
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

// shards 返回协议记录每天使用的分片数，空值表示默认的一个。同一分片的写入有锁竞争，处理器较多时两个分片约快五分之一。
// 按天建立索引并保留 180 天，每多一个分片就多占 180 个名额，单节点默认上限为 1,000，因此不自动使用更多。已经设置过的值保持不变。
func (h Host) shards(p Plan) string {
	if content, err := h.read(configDirectory + "/worker.env"); err == nil {
		if value := ParseLinks(content)["SB_ES_INDEX_SHARDS"]; value != "" {
			return value
		}
	}
	if p.hosts(Elasticsearch) && h.cores() >= 16 {
		return "context=2"
	}
	return ""
}

func (h Host) cores() int {
	if h.Cores > 0 {
		return h.Cores
	}
	return runtime.NumCPU()
}

// sizing 按主机内存分配检索和数据库的缓存，给程序和其他服务留出余量。
func sizing(memory int64) (heap, buffers string) {
	// 系统可见的内存比标称略少，16 GB 的主机约为 15.6 GB。
	gigabytes := (memory + 1<<29) >> 30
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
		if p.hosts(Postgres) {
			c.DatabaseService = "postgres"
		} else if p.Bundled || p.Mode == upgrade.ModeDocker {
			c.DatabaseService = upgrade.DatabaseClient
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
