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
	return Plan{SchemaVersion: 1, Product: upgrade.ProductPlatform, Mode: mode, Bundled: true, Names: []string{"192.0.2.10", "soc.example.test"}, WebPort: 8443, ControlPort: 29091, IngestPort: 29090, Data: "/srv/data", Networks: "198.51.100.0/24", UID: 901, GID: 902}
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

func TestExternalDependenciesMustBeComplete(t *testing.T) {
	b := newBench(t)
	b.nginx(t, "platform")
	raw, err := os.ReadFile("../../deploy/production/platform/external.env")
	if err != nil {
		t.Fatal(err)
	}
	links := ParseLinks(string(raw))
	for _, name := range externalNames {
		if _, found := links[name]; !found {
			t.Errorf("模板缺少 %s", name)
		}
	}
	files := t.TempDir()
	place(t, files, "root.crt", []byte(selfSigned(t, "probe root")))
	place(t, files, "key.jwk", []byte("{}"))
	maps.Copy(links, map[string]string{"MIGRATION_URL": "postgresql://starbeacon_owner:secret@db.example.test:5432/starbeacon?sslmode=verify-full", "NATS_URL": "tls://nats.example.test:4222", "REDIS_URL": "rediss://redis.example.test:6379/0", "ES_PLATFORM_API_KEY": "a", "ES_WORKER_API_KEY": "b", "S3_ACCESS_KEY": "c", "S3_SECRET_KEY": "d", "PROBE_CA_ROOT": files + "/root.crt", "PROBE_CA_JWK": files + "/key.jwk", "DEPENDENCY_CA": files + "/root.crt"})
	p := platformPlan(upgrade.ModeSystemd)
	p.Bundled = false
	if err := b.Platform(p, b.release, nil, 8<<30, now); err == nil {
		t.Error("没有连接信息时不应继续")
	}
	for _, change := range []struct{ key, value string }{{"REDIS_URL", ""}, {"MIGRATION_URL", "postgresql://owner:x@db/starbeacon?sslmode=require"}, {"MIGRATION_URL", "db.example.test"}, {"PROBE_CA_JWK", files + "/missing"}} {
		broken := maps.Clone(links)
		broken[change.key] = change.value
		if err := b.Platform(p, b.release, broken, 8<<30, now); err == nil {
			t.Errorf("%s 为 %q 时不应继续", change.key, change.value)
		}
	}
	if err := b.Platform(p, b.release, links, 8<<30, now); err != nil {
		t.Fatal(err)
	}
	b.loads(t, "worker", map[string]string{"DATABASE_URL": "database-url", "NATS_URL": "nats-url", "ES_API_KEY": "worker-es-api-key", "CREDENTIAL_KEY": "credential-key"})
	application, migration := b.text(t, credentials+"database-url"), b.text(t, credentials+"migration-url")
	if !strings.Contains(application, "//starbeacon_app:"+strings.TrimSpace(b.text(t, credentials+"db-app-password"))+"@") || !strings.Contains(migration, "//starbeacon_owner:") {
		t.Error("运行账号与迁移账号没有分开")
	}
	if _, err := b.Links(); err == nil {
		t.Error("外部依赖不应由部署程序签发凭据")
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
	if err := Main(context.Background(), []string{"kit", "--root", platform.Root, "--output", target}, io.Discard, nil); err != nil {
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
		if err := Main(context.Background(), arguments, io.Discard, nil); err == nil {
			t.Errorf("接受了 %v", arguments)
		}
	}
}
