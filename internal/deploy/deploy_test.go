package deploy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/config"
	"github.com/kkx600/StarBeacon/internal/probepki"
	"github.com/kkx600/StarBeacon/internal/transport"
	"github.com/kkx600/StarBeacon/internal/upgrade"
)

var now = time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)

// bench 用临时目录代替主机根目录，并记录每个文件最终的属主。
type bench struct {
	Host
	// owners 按 inode 记录，文件先写临时名称再改名后仍能对应。
	owners  map[uint64]owner
	release string
}

func newBench(t *testing.T) *bench {
	t.Helper()
	b := &bench{owners: map[uint64]owner{}, release: t.TempDir()}
	b.Host = Host{Root: t.TempDir(), Own: func(name string, uid, gid int) error {
		info, err := os.Lstat(name)
		if err == nil {
			b.owners[info.Sys().(*syscall.Stat_t).Ino] = owner{uid, gid}
		}
		return err
	}}
	for _, product := range []string{"platform", "collector"} {
		source := "../../deploy/production/" + product
		names, _ := filepath.Glob(source + "/*.env")
		for _, name := range append(names, source+"/bwrap") {
			if raw, err := os.ReadFile(name); err == nil {
				b.release = place(t, b.release, "config/"+filepath.Base(name), raw)
			}
		}
	}
	return b
}

func place(t *testing.T, root, name string, content []byte) string {
	t.Helper()
	target := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, content, 0644); err != nil {
		t.Fatal(err)
	}
	return root
}

func (b *bench) nginx(t *testing.T, product string) {
	raw, err := os.ReadFile("../../deploy/production/" + product + "/nginx.conf")
	if err != nil {
		t.Fatal(err)
	}
	place(t, b.release, "config/nginx.conf", raw)
}

func (b *bench) text(t *testing.T, name string) string {
	t.Helper()
	content, err := b.read(name)
	if err != nil {
		t.Fatal(err)
	}
	return content
}

func (b *bench) authorityFiles(t *testing.T) {
	place(t, b.Root, probeCA+"/platform/root_ca.crt", []byte(selfSigned(t, "probe root")))
	place(t, b.Root, probeCA+"/platform/provisioner.jwk", []byte(`{"kty":"OKP"}`))
}

func selfSigned(t *testing.T, name string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{Subject: pkix.Name{CommonName: name}, NotBefore: now, NotAfter: now.Add(time.Hour)}
	certificate, _, err := sign(template, template, key, key)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

func platformPlan(mode string) Plan {
	return Plan{SchemaVersion: 1, Product: upgrade.ProductPlatform, Mode: mode, Names: []string{"192.0.2.10", "soc.example.test"}, WebPort: 8443, ControlPort: 29091, IngestPort: 29090, Data: "/srv/data", Networks: "198.51.100.0/24", UID: 901, GID: 902}
}

// loads 用生成的配置按生产要求启动各角色，而不只是核对文件存在。secrets 的值是凭据文件名。
func (b *bench) loads(t *testing.T, role string, secrets map[string]string) config.Config {
	t.Helper()
	var c config.Config
	t.Run(role, func(t *testing.T) {
		name := role
		if role == "agent" {
			name = "collector"
		}
		// 测试环境自带开发用的连接信息，先清空。
		for _, key := range []string{"SB_DATABASE_URL", "SB_REDIS_URL", "SB_NATS_URL", "SB_ES_URL"} {
			t.Setenv(key, "")
		}
		for key, value := range ParseLinks(b.text(t, configDirectory+"/"+name+".env")) {
			if strings.HasPrefix(key, "SB_") {
				t.Setenv(key, value)
			}
		}
		for _, key := range map[string][]string{"platform": {"SB_TLS_KEY", "SB_HTTP_TLS_KEY", "SB_COMMAND_SIGNING_KEY", "SB_PROBE_CA_JWK"}, "ingest": {"SB_TLS_KEY"}, "worker": {"SB_TLS_KEY"}, "agent": {"SB_HTTP_TLS_KEY"}}[role] {
			t.Setenv(key, "/run/credentials/key")
		}
		for key, value := range secrets {
			t.Setenv("SB_"+key, "")
			t.Setenv("SB_"+key+"_FILE", b.path(credentials+value))
		}
		var err error
		if c, err = config.Load(role); err != nil {
			t.Fatalf("生成的配置不能使用：%v", err)
		}
	})
	return c
}

func TestBundledPlatformConfigurationStartsEveryRole(t *testing.T) {
	for _, mode := range []string{upgrade.ModeDocker, upgrade.ModeSystemd} {
		t.Run(mode, func(t *testing.T) {
			b := newBench(t)
			b.nginx(t, "platform")
			p := platformPlan(mode)
			if err := b.Platform(p, b.release, nil, 32<<30, now); err == nil || !strings.Contains(err.Error(), "探针 CA") {
				t.Fatalf("没有探针 CA 时应明确说明：%v", err)
			}
			b.authorityFiles(t)
			if err := b.Platform(p, b.release, nil, 32<<30, now); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"platform-es-api-key", "worker-es-api-key"} {
				if b.HasKey(name) {
					t.Fatal("检索服务启动之前不应有凭据")
				}
				if err := b.SaveKey(name, "issued"); err != nil {
					t.Fatal(err)
				}
			}
			platform := b.loads(t, "platform", map[string]string{"DATABASE_URL": "database-url", "REDIS_URL": "redis-url", "ES_API_KEY": "platform-es-api-key", "CREDENTIAL_KEY": "credential-key", "REPLAY_S3_ACCESS_KEY": "s3-access-key", "REPLAY_S3_SECRET_KEY": "s3-secret-key"})
			if platform.AllowedOrigin != "https://192.0.2.10:8443" || platform.GRPCAddr != "0.0.0.0:29091" || platform.OutboundNetworks != "198.51.100.0/24" || len(platform.CredentialKey) != 64 {
				t.Errorf("平台配置不正确：来源 %s，监听 %s", platform.AllowedOrigin, platform.GRPCAddr)
			}
			b.loads(t, "ingest", map[string]string{"DATABASE_URL": "database-url", "NATS_URL": "nats-url"})
			b.loads(t, "worker", map[string]string{"DATABASE_URL": "database-url", "NATS_URL": "nats-url", "ES_API_KEY": "worker-es-api-key", "CREDENTIAL_KEY": "credential-key"})

			// 裸机由 systemd 转交凭据，文件只属于 root；容器直接挂载，归运行账号。迁移账号在两种方式下都只属于 root。
			holder := owner{}
			site := "/etc/nginx/conf.d/starbeacon-platform.conf"
			if mode == upgrade.ModeDocker {
				holder, site = owner{901, 902}, configDirectory+"/nginx/platform.conf"
			}
			for name, want := range map[string]owner{"database-url": holder, "command.key": holder, "probe-ca.jwk": holder, "platform-backend.key": holder, "platform-es-api-key": holder, "migration-url": {}, "bootstrap-password": {}, "platform-web.key": {}, "deploy-ca.key": {}} {
				if got := b.owner(credentials + name); got != want {
					t.Errorf("%s 的属主是 %v，应为 %v", name, got, want)
				}
				if info, err := os.Stat(b.path(credentials + name)); err != nil || info.Mode().Perm()&0077 != 0 {
					t.Errorf("%s 可被其他账号读取", name)
				}
			}
			if content := b.text(t, site); !strings.Contains(content, "listen 8443 ssl;") || strings.Contains(content, "example.invalid") || !strings.Contains(content, "proxy_ssl_name platform-backend;") {
				t.Errorf("站点配置不正确：\n%s", content)
			}
			c, err := upgrade.LoadConfig(b.path(configDirectory + "/platform-upgrade.json"))
			if err != nil || c.Mode != mode || c.DatabaseService != "postgres" || len(c.Ready) != 3 {
				t.Errorf("升级配置不正确：%+v %v", c, err)
			}
			compose := ParseLinks(b.text(t, configDirectory+"/docker/platform.env"))
			if compose["SB_ES_HEAP"] != "8g" || compose["SB_POSTGRES_BUFFERS"] != "2048MB" || compose["SB_UID"] != "901" {
				t.Errorf("容器变量不正确：%v", compose)
			}
		})
	}
}

func (b *bench) owner(name string) owner {
	info, err := os.Stat(b.path(name))
	if err != nil {
		return owner{-1, -1}
	}
	return b.owners[info.Sys().(*syscall.Stat_t).Ino]
}

// 处理器较多时协议记录自动使用两个分片，手工设置的数量在重新安装后保留。
func TestIndexShardsFollowTheProcessorCount(t *testing.T) {
	b := newBench(t)
	b.nginx(t, "platform")
	b.authorityFiles(t)
	worker := configDirectory + "/worker.env"
	for _, step := range []struct {
		cores        int
		manual, want string
	}{{8, "", ""}, {16, "", "context=2"}, {64, "", "context=2"}, {8, "context=4,logs=2", "context=4,logs=2"}, {32, "", "context=4,logs=2"}} {
		b.Cores = step.cores
		if step.manual != "" {
			if err := b.write(worker, mergeSettings(b.text(t, worker), []setting{{"SB_ES_INDEX_SHARDS", step.manual}}), 0640, owner{}); err != nil {
				t.Fatal(err)
			}
		}
		if err := b.Platform(platformPlan(upgrade.ModeDocker), b.release, nil, 32<<30, now); err != nil {
			t.Fatal(err)
		}
		if got := ParseLinks(b.text(t, worker))["SB_ES_INDEX_SHARDS"]; got != step.want {
			t.Errorf("%d 核时分片设置为 %q，应为 %q", step.cores, got, step.want)
		}
	}
	if got := (Host{}).cores(); got < 1 {
		t.Error("没有读到本机的处理器数量", got)
	}
}

func TestRepeatedInstallKeepsSecretsAndLocalChanges(t *testing.T) {
	b := newBench(t)
	b.nginx(t, "platform")
	b.authorityFiles(t)
	p := platformPlan(upgrade.ModeSystemd)
	if err := b.Platform(p, b.release, nil, 8<<30, now); err != nil {
		t.Fatal(err)
	}
	kept := map[string]string{}
	for _, name := range []string{"credential-key", "command.key", "bootstrap-password", "migration-url", "redis-url", "deploy-ca.key", "platform-control.key"} {
		kept[name] = b.text(t, credentials+name)
	}
	// 组织自己的页面证书不能被部署程序覆盖。
	custom := selfSigned(t, "corporate")
	place(t, b.Root, certificates+"platform-web.crt", []byte(custom))
	place(t, b.Root, configDirectory+"/platform.env", []byte(strings.Replace(b.text(t, configDirectory+"/platform.env"), "SB_REPLAY_BACKEND", "# 现场调整\nSB_REPLAY_BYTES=2147483648\nSB_REPLAY_BACKEND", 1)))
	p.WebPort, p.Networks = 443, ""
	if err := b.Platform(p, b.release, nil, 8<<30, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for name, content := range kept {
		if b.text(t, credentials+name) != content {
			t.Errorf("重复安装更换了 %s", name)
		}
	}
	if b.text(t, certificates+"platform-web.crt") != custom {
		t.Error("覆盖了现场换上的证书")
	}
	values := ParseLinks(b.text(t, configDirectory+"/platform.env"))
	if values["SB_REPLAY_BYTES"] != "2147483648" || values["SB_ALLOWED_ORIGIN"] != "https://192.0.2.10" || values["SB_OUTBOUND_PRIVATE_NETWORKS"] != "" {
		t.Errorf("配置没有按新的选择更新，或丢失了现场的改动：%v", values)
	}
}

// 卸载后换一种部署方式时沿用原来的密钥，属主要随之改变，否则服务读不到。
func TestSwitchingModeHandsCredentialsOver(t *testing.T) {
	b := newBench(t)
	b.nginx(t, "platform")
	b.authorityFiles(t)
	names := []string{"credential-key", "command.key", "database-url", "platform-backend.key", "worker-es-api-key"}
	for _, step := range []struct {
		mode string
		want owner
	}{{upgrade.ModeSystemd, owner{}}, {upgrade.ModeDocker, owner{901, 902}}, {upgrade.ModeSystemd, owner{}}} {
		if err := b.Platform(platformPlan(step.mode), b.release, nil, 8<<30, now); err != nil {
			t.Fatal(err)
		}
		if !b.HasKey("worker-es-api-key") {
			if err := b.SaveKey("worker-es-api-key", "issued"); err != nil {
				t.Fatal(err)
			}
		}
		for _, name := range names {
			if got := b.owner(credentials + name); got != step.want {
				t.Errorf("%s 方式下 %s 的属主是 %v，应为 %v", step.mode, name, got, step.want)
			}
		}
	}
}

func TestCertificatesAreRenewedBeforeExpiry(t *testing.T) {
	b := newBench(t)
	b.nginx(t, "platform")
	b.authorityFiles(t)
	if _, err := b.Renew(upgrade.ProductPlatform, now); err == nil {
		t.Fatal("没有安装时不应更换证书")
	}
	if err := b.Platform(platformPlan(upgrade.ModeDocker), b.release, nil, 8<<30, now); err != nil {
		t.Fatal(err)
	}
	if replaced, err := b.Renew(upgrade.ProductPlatform, now.Add(300*24*time.Hour)); err != nil || len(replaced) != 0 {
		t.Fatalf("有效期充足时不应更换：%v %v", replaced, err)
	}
	later := now.Add(340 * 24 * time.Hour)
	replaced, err := b.Renew(upgrade.ProductPlatform, later)
	if err != nil || len(replaced) != 10 {
		t.Fatalf("到期前应更换全部证书：%v %v", replaced, err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(b.text(t, certificates+"deploy-ca.crt")))
	for name, host := range map[string]string{certificates + "platform-control.crt": "192.0.2.10", certificates + "platform-web.crt": "soc.example.test", certificates + "platform-backend.crt": "platform-backend", dependencies + "nats/tls.crt": "nats-2", dependencies + "postgres/tls.crt": "127.0.0.1"} {
		certificate, err := parseCertificate(b.text(t, name))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := certificate.Verify(x509.VerifyOptions{Roots: roots, DNSName: host, CurrentTime: later.Add(390 * 24 * time.Hour)}); err != nil {
			t.Errorf("%s 不能用于 %s：%v", name, host, err)
		}
	}
	if _, err := b.Renew(upgrade.ProductPlatform, now.Add(9*365*24*time.Hour)); err == nil {
		t.Error("部署 CA 即将到期时应当提示")
	}
}

// ownServices 是全部使用自有服务时的连接信息，只填写地址和管理账号。
func ownServices(t *testing.T) map[string]string {
	t.Helper()
	files := t.TempDir()
	place(t, files, "root.crt", []byte(selfSigned(t, "dependency root")))
	return map[string]string{"POSTGRES_ADDRESS": "db.example.test", "POSTGRES_USER": "admin", "POSTGRES_PASSWORD": "a/b:c@d",
		"ES_URL": "https://es-1.example.test:9200, https://es-2.example.test:9200", "ES_USER": "elastic", "ES_PASSWORD": "secret",
		"REDIS_ADDRESS": "redis.example.test:6380", "REDIS_PASSWORD": "p@ss", "NATS_ADDRESS": "n1.example.test,n2.example.test,n3.example.test:4333", "NATS_USER": "sb", "NATS_PASSWORD": "x y",
		"S3_ENDPOINT": "s3.example.test:9000", "S3_ACCESS_KEY": "c", "S3_SECRET_KEY": "d", "DEPENDENCY_CA": files + "/root.crt"}
}

func TestOwnServicesNeedOnlyAddressesAndAdministrators(t *testing.T) {
	b := newBench(t)
	b.nginx(t, "platform")
	b.authorityFiles(t)
	p := platformPlan(upgrade.ModeDocker)
	own := ownServices(t)
	if err := b.Platform(p, b.release, own, 16<<30, now); err != nil {
		t.Fatal(err)
	}
	saved, err := b.Load(upgrade.ProductPlatform)
	if err != nil || !slices.Equal(saved.Containers(), []string{"step-ca", "report-pdf"}) {
		t.Fatal("自有服务仍要在本机启动容器", saved.Containers(), err)
	}
	password := strings.TrimSpace(b.text(t, credentials+"postgres-owner"))
	if migration := strings.TrimSpace(b.text(t, credentials+"migration-url")); migration != "postgresql://starbeacon_owner:"+password+"@db.example.test:5432/starbeacon?sslmode=verify-full&sslrootcert=/etc/starbeacon/trust/dependencies.crt" {
		t.Error("迁移账号的连接信息不正确", migration)
	}
	if got := strings.TrimSpace(b.text(t, credentials+"nats-url")); got != "tls://sb:x%20y@n1.example.test:4222,tls://sb:x%20y@n2.example.test:4222,tls://sb:x%20y@n3.example.test:4333" {
		t.Error("NATS 连接信息不正确", got)
	}
	if got := strings.TrimSpace(b.text(t, credentials+"redis-url")); got != "rediss://:p%40ss@redis.example.test:6380/" {
		t.Error("Redis 连接信息不正确", got)
	}
	// 管理账号只用于初始化，不能留在主机上。
	_ = filepath.WalkDir(b.Root, func(name string, entry os.DirEntry, _ error) error {
		if raw, err := os.ReadFile(name); err == nil && !entry.IsDir() && (strings.Contains(string(raw), "a/b:c@d") || strings.Contains(string(raw), "a%2Fb%3Ac%40d")) {
			t.Error("管理密码写入了", name)
		}
		return nil
	})
	if b.exists(credentials+"elastic-password") || b.exists(dependencies+"postgres/init.sql") {
		t.Error("没有使用的随附服务仍生成了配置")
	}
	access, err := b.Access(own)
	if err != nil || access.PostgresAdmin == "" || len(access.ElasticURLs) != 2 || access.ElasticUser != "elastic" || !access.StorageTLS || !strings.Contains(access.CA, "CERTIFICATE") {
		t.Fatal("初始化缺少管理信息", access.ElasticURLs, err)
	}
	if err := b.SetReplicas(1); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"platform-es-api-key", "worker-es-api-key"} {
		if err := b.SaveKey(name, "key"); err != nil {
			t.Fatal(err)
		}
	}
	b.loads(t, "worker", map[string]string{"DATABASE_URL": "database-url", "NATS_URL": "nats-url", "ES_API_KEY": "worker-es-api-key", "CREDENTIAL_KEY": "credential-key"})
	application := b.text(t, credentials+"database-url")
	if !strings.Contains(application, "//starbeacon_app:"+strings.TrimSpace(b.text(t, credentials+"db-app-password"))+"@") {
		t.Error("运行账号与迁移账号没有分开")
	}
}

func TestStreamBytesMatchTheShippedConfiguration(t *testing.T) {
	for _, name := range []string{"ingest", "worker"} {
		raw, err := os.ReadFile("../../deploy/production/platform/" + name + ".env")
		if shipped := ParseLinks(string(raw)); err != nil || shipped["SB_STREAM_BYTES"] != strconv.Itoa(StreamBytes) || shipped["SB_NATS_NAMESPACE"] != QueueNamespace {
			t.Error("核对使用的队列额度与发行包不一致", name, err)
		}
	}
}

func TestServicesCanBeMixed(t *testing.T) {
	b := newBench(t)
	b.nginx(t, "platform")
	b.authorityFiles(t)
	own := map[string]string{"ES_URL": "http://es.example.test:9200", "ES_USER": "elastic", "ES_PASSWORD": "secret", "REDIS_URL": "redis://redis.example.test:6379/3"}
	if err := b.Platform(platformPlan(upgrade.ModeDocker), b.release, own, 16<<30, now); err == nil || !strings.Contains(err.Error(), "ALLOW_PLAINTEXT") {
		t.Fatal("没有确认就接受了明文连接", err)
	}
	own["ALLOW_PLAINTEXT"] = "yes"
	if err := b.Platform(platformPlan(upgrade.ModeDocker), b.release, own, 16<<30, now); err != nil {
		t.Fatal(err)
	}
	saved, err := b.Load(upgrade.ProductPlatform)
	if want := []string{"postgres", "nats-1", "nats-2", "nats-3", "rustfs", "step-ca", "report-pdf"}; err != nil || !slices.Equal(saved.Containers(), want) {
		t.Fatal("随附的服务不正确", saved.Containers(), err)
	}
	if !b.exists(credentials+"postgres-admin") || b.exists(credentials+"redis-password") || b.exists("/srv/data/elasticsearch") || !b.exists("/srv/data/nats-1") {
		t.Error("随附服务的凭据或数据目录不正确")
	}
	for _, name := range []string{"platform-es-api-key", "worker-es-api-key"} {
		if err := b.SaveKey(name, "key"); err != nil {
			t.Fatal(err)
		}
	}
	c := b.loads(t, "worker", map[string]string{"DATABASE_URL": "database-url", "NATS_URL": "nats-url", "ES_API_KEY": "worker-es-api-key", "CREDENTIAL_KEY": "credential-key"})
	if c.ESURL != "http://es.example.test:9200" || !strings.Contains(b.text(t, credentials+"redis-url"), "redis://redis.example.test") {
		t.Error("自有服务的地址没有生效", c.ESURL)
	}
	access, err := b.Access(own)
	if err != nil || access.PostgresAdmin != "" || access.StorageAddress != storageAddress || access.ElasticURLs[0] != "http://es.example.test:9200" {
		t.Fatal("初始化信息没有区分随附与自有", access.StorageAddress, access.ElasticURLs, err)
	}
}

// 备份账号能读取所有租户的数据，只留在主机上。更换数据库后不能再用原来的账号导出旧库。
func TestBackupAccountFollowsTheDatabase(t *testing.T) {
	b := newBench(t)
	b.nginx(t, "platform")
	b.authorityFiles(t)
	address := func(role string) string {
		return "postgresql://" + role + ":secret@db.example.test/starbeacon?sslmode=verify-full"
	}
	install := func(own map[string]string) {
		t.Helper()
		if err := b.Platform(platformPlan(upgrade.ModeDocker), b.release, own, 16<<30, now); err != nil {
			t.Fatal(err)
		}
	}
	own := map[string]string{"MIGRATION_URL": address(ownerRole), "BACKUP_URL": address(BackupRole)}
	install(own)
	if saved := strings.TrimSpace(b.text(t, credentials+upgrade.BackupCredential)); saved != own["BACKUP_URL"] {
		t.Error("没有保存备份账号", saved)
	}
	delete(own, "BACKUP_URL")
	install(own)
	if b.exists(credentials + upgrade.BackupCredential) {
		t.Error("更换数据库后仍使用原来的备份账号")
	}
	access, err := b.Access(map[string]string{"POSTGRES_ADDRESS": "db.example.test", "POSTGRES_USER": "dba", "POSTGRES_PASSWORD": "secret"})
	if err != nil || !strings.Contains(access.Backup, BackupRole+":") || strings.Contains(access.Backup, "secret") || access.Backup == access.Links["MIGRATION_URL"] {
		t.Error("备份账号没有独立的密码", err)
	}
}

func TestOwnServicesRejectUnusableInput(t *testing.T) {
	template, err := os.ReadFile("../../deploy/production/platform/external.env")
	if err != nil {
		t.Fatal(err)
	}
	known := ParseLinks(strings.ReplaceAll(string(template), "\n# ", "\n"))
	complete := ownServices(t)
	for name := range complete {
		if _, found := known[name]; !found {
			t.Errorf("模板没有说明 %s", name)
		}
	}
	owner := func(string) (string, error) { return "generated", nil }
	for _, change := range []map[string]string{
		{"POSTGRES_USER": ""}, {"POSTGRES_ADDRESS": "https://db.example.test"}, {"POSTGRES_ADDRESS": "a:1,b:2"}, {"POSTGRES_TLS": "no"}, {"MIGRATION_URL": "db.example.test"},
		{"MIGRATION_URL": "postgresql://owner:x@db/starbeacon?sslmode=require"}, {"ES_URL": "es.example.test:9200"}, {"ES_URL": "http://es.example.test:9200"}, {"ES_USER": ""},
		{"REDIS_TLS": "no"}, {"NATS_TLS": "no"}, {"NATS_URL": "nats://n1:4222"}, {"S3_TLS": "no"}, {"S3_SECRET_KEY": ""}, {"S3_ENDPOINT": "https://s3.example.test"}, {"S3_BUCKET": "starbeacon-audit"},
		{"PROBE_CA_URL": "https://ca.example.test"}, {"DEPENDENCY_CA": "/nonexistent"}, {"REDIS_PASSWORD": "a\nb"},
	} {
		broken := maps.Clone(complete)
		maps.Copy(broken, change)
		if _, err := Resolve(broken, owner); err == nil {
			t.Error("无效的连接信息被接受", change)
		}
	}
	broken := maps.Clone(complete)
	broken["REDIS_TLS"] = "no"
	if access, err := Resolve(Only(Elasticsearch, broken), owner); err != nil || access.Links["ES_URL"] == "" || access.Links["REDIS_URL"] != "" {
		t.Error("核对一项服务时受到其他服务影响", err)
	}
	plain := maps.Clone(complete)
	maps.Copy(plain, map[string]string{"ALLOW_PLAINTEXT": "yes", "POSTGRES_TLS": "no", "S3_TLS": "no", "NATS_TLS": "no", "REDIS_TLS": "no", "ES_URL": "http://es.example.test:9200", "DEPENDENCY_CA": ""})
	access, err := Resolve(plain, owner)
	if err != nil || access.StorageTLS || !strings.HasSuffix(access.PostgresAdmin, "sslmode=disable") || !strings.HasPrefix(access.Links["NATS_URL"], "nats://") || access.Links["S3_TLS"] != "no" {
		t.Error("确认后没有使用明文连接", access.Links, err)
	}
}

func TestCollectorJoinsWithExportedKit(t *testing.T) {
	platform := newBench(t)
	platform.nginx(t, "platform")
	platform.authorityFiles(t)
	if err := platform.Platform(platformPlan(upgrade.ModeDocker), platform.release, nil, 8<<30, now); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "kit.json")
	if err := Main(context.Background(), []string{"kit", "--root", platform.Root, "--output", target}, io.Discard, Services{}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	// 接入文件会经邮件或即时通信传递，不能带有任何秘密。
	entries, _ := os.ReadDir(platform.path(credentials))
	for _, entry := range entries {
		if secret := strings.TrimSpace(platform.text(t, credentials+entry.Name())); len(secret) > 8 && strings.Contains(string(raw), secret) {
			t.Errorf("接入文件包含 %s", entry.Name())
		}
	}
	kit, err := ParseKit(raw)
	if err != nil || kit.PlatformURL != "https://192.0.2.10:8443" || kit.ControlAddr != "192.0.2.10:29091" || kit.IngestAddr != "192.0.2.10:29090" {
		t.Fatalf("接入文件不正确：%+v %v", kit, err)
	}
	credential, err := probepki.NewCredential(transport.SensorIdentity{TenantID: "tenant_local", SensorID: "sensor_branch", RegistrationID: "registration_1"}, "enrollment_1")
	if err != nil {
		t.Fatal(err)
	}
	b := newBench(t)
	b.nginx(t, "collector")
	p := Plan{SchemaVersion: 1, Product: upgrade.ProductCollector, Mode: upgrade.ModeDocker, Names: []string{"192.0.2.20"}, WebPort: 443, Data: collectorState, UID: 903, GID: 904}
	if err := b.Collector(p, b.release, kit, "invalid", now); err == nil {
		t.Error("无效令牌不应继续")
	}
	if err := b.Collector(p, b.release, kit, credential, now); err != nil {
		t.Fatal(err)
	}
	agent := b.loads(t, "agent", map[string]string{"REGISTRATION_ID": "registration-id", "LOCAL_PASSWORD": "local-password"})
	if agent.SensorID != "sensor_branch" || agent.RegistrationID != "registration_1" || agent.PlatformAddr != kit.ControlAddr || agent.AllowedOrigin != "https://192.0.2.20" {
		t.Errorf("采集器配置不正确：%s %s %s", agent.SensorID, agent.PlatformAddr, agent.AllowedOrigin)
	}
	if info, err := os.Stat(b.path(configDirectory + "/libexec/bwrap")); err != nil || info.Mode().Perm() != 0755 {
		t.Errorf("沙箱包装不可执行：%v", err)
	}
	if replaced, err := b.Renew(upgrade.ProductCollector, now.Add(350*24*time.Hour)); err != nil || !slices.Equal(replaced, []string{"collector-web", "collector-backend"}) {
		t.Errorf("采集器证书更换：%v %v", replaced, err)
	}
	for _, damage := range []func(*Kit){func(k *Kit) { k.PlatformURL = "http://192.0.2.10" }, func(k *Kit) { k.ControlAddr = "192.0.2.10" }, func(k *Kit) { k.ProbeCA = "" }, func(k *Kit) { k.CommandKey = "" }} {
		broken := kit
		damage(&broken)
		encoded, _ := json.Marshal(broken)
		if _, err := ParseKit(encoded); err == nil {
			t.Errorf("接受了损坏的接入文件：%+v", broken)
		}
	}
}

func TestPlanRejectsUnusableChoices(t *testing.T) {
	for name, change := range map[string]func(*Plan){
		"产品": func(p *Plan) { p.Product = "other" }, "方式": func(p *Plan) { p.Mode = "podman" }, "没有地址": func(p *Plan) { p.Names = nil }, "地址注入": func(p *Plan) { p.Names = []string{"a;rm"} },
		"端口相同": func(p *Plan) { p.ControlPort = p.WebPort }, "端口范围": func(p *Plan) { p.WebPort = 70000 }, "数据目录": func(p *Plan) { p.Data = "relative" }, "根目录": func(p *Plan) { p.Data = "/" },
		"root 运行": func(p *Plan) { p.UID = 0 }, "网段": func(p *Plan) { p.Networks = "10.0.0.0" }, "版本": func(p *Plan) { p.SchemaVersion = 2 },
	} {
		p := platformPlan(upgrade.ModeDocker)
		change(&p)
		if p.validate() == nil {
			t.Errorf("接受了无效的选择：%s", name)
		}
	}
	six := platformPlan(upgrade.ModeDocker)
	six.Names = []string{"2001:db8::1"}
	if six.validate() != nil || six.origin() != "https://[2001:db8::1]:8443" || six.endpoint(29091) != "[2001:db8::1]:29091" {
		t.Errorf("IPv6 地址：%s", six.origin())
	}
	for _, arguments := range [][]string{nil, {"unknown"}, {"init", "extra"}, {"connect"}, {"init", "--product", "collector", "--kit", "/missing"}, {"renew", "--root", t.TempDir(), "--product", "platform"}, {"enroll", "--token-file", "/missing"}} {
		if err := Main(context.Background(), arguments, io.Discard, Services{}); err == nil {
			t.Errorf("接受了 %v", arguments)
		}
	}
}
