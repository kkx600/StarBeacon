package deploy

import (
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"
)

// 可以逐个选择随附或自有的依赖服务。
const (
	Postgres      = "postgres"
	Redis         = "redis"
	NATS          = "nats"
	Elasticsearch = "elasticsearch"
	Storage       = "storage"
	probeAuth     = "probe-ca"
	reportPDF     = "report-pdf"
)

// ServiceNames 按安装时询问和核对的顺序排列。
var ServiceNames = []string{Postgres, Elasticsearch, Redis, NATS, Storage}

// containers 是各依赖服务在 compose.yaml 中的名称。
var containers = map[string][]string{Postgres: {"postgres"}, Redis: {"redis"}, NATS: {"nats-1", "nats-2", "nats-3"}, Elasticsearch: {"elasticsearch"}, Storage: {"rustfs"}, probeAuth: {"step-ca"}, reportPDF: {"report-pdf"}}

// externalKeys 填写任意一项就表示该服务由部署方提供。
var externalKeys = map[string][]string{
	Postgres:      {"POSTGRES_ADDRESS", "MIGRATION_URL"},
	Redis:         {"REDIS_ADDRESS", "REDIS_URL"},
	NATS:          {"NATS_ADDRESS", "NATS_URL"},
	Elasticsearch: {"ES_URL"},
	Storage:       {"S3_ENDPOINT"},
	probeAuth:     {"PROBE_CA_URL"},
	reportPDF:     {"REPORT_PDF_URL"},
}

// Provided 判断连接信息中是否填写了这项自有服务。
func Provided(service string, links map[string]string) bool { return external(service, links) }

func external(service string, links map[string]string) bool {
	return slices.ContainsFunc(externalKeys[service], func(key string) bool { return links[key] != "" })
}

// Only 去掉其他服务的连接信息，逐项核对时不会把别的服务的问题算到这一项。
func Only(service string, links map[string]string) map[string]string {
	out := maps.Clone(links)
	for name, keys := range externalKeys {
		if name == service {
			continue
		}
		for _, key := range keys {
			delete(out, key)
		}
	}
	return out
}

// hosted 返回由随附容器提供的依赖。全部依赖都由部署方提供时，不再为导出 PDF 单独安装容器。
func hosted(links map[string]string) []string {
	var names []string
	for _, name := range append(slices.Clone(ServiceNames), probeAuth) {
		if !external(name, links) {
			names = append(names, name)
		}
	}
	if len(names) > 0 && !external(reportPDF, links) {
		names = append(names, reportPDF)
	}
	return names
}

// hosts 判断服务是否由随附的容器提供。早期的安装记录只有 bundled，表示全部随附。
func (p Plan) hosts(service string) bool {
	return p.Bundled && (len(p.Hosted) == 0 || slices.Contains(p.Hosted, service))
}

// Containers 返回需要在本机运行的依赖容器。
func (p Plan) Containers() []string {
	var names []string
	for _, service := range append(slices.Clone(ServiceNames), probeAuth, reportPDF) {
		if p.hosts(service) {
			names = append(names, containers[service]...)
		}
	}
	return names
}

// Access 是核对和初始化自有服务使用的管理信息。只在安装过程中使用，不写入磁盘。
type Access struct {
	// Links 是平台使用的连接信息，名称与 external.env 相同。
	Links map[string]string
	// PostgresAdmin 为空时，表示数据库和迁移账号已由部署方建立。
	PostgresAdmin, Database string
	// Backup 是待建立的备份账号的地址，账号已由部署方建立时为空。
	Backup                              string
	ElasticURLs                         []string
	ElasticUser, ElasticPassword        string
	StorageAddress, StorageUser, Secret string
	StorageTLS                          bool
	Buckets                             []string
	// CA 是核对服务证书使用的证书，留空时使用系统信任的证书。
	CA string
}

func enabled(value string, fallback bool) bool {
	switch strings.ToLower(value) {
	case "":
		return fallback
	case "yes", "true", "on", "1":
		return true
	}
	return false
}

func addresses(value, port string) ([]string, error) {
	var list []string
	for _, item := range strings.Split(value, ",") {
		item = strings.TrimSpace(item)
		if _, _, err := net.SplitHostPort(item); err != nil {
			item = net.JoinHostPort(strings.Trim(item, "[]"), port)
		}
		if host, _, err := net.SplitHostPort(item); err != nil || host == "" || strings.ContainsAny(item, "/@ ") {
			return nil, fmt.Errorf("地址 %q 无效，应为 主机:端口", item)
		}
		list = append(list, item)
	}
	return list, nil
}

const ownerRole = "starbeacon_owner"

// BackupRole 只用于导出自有数据库。业务表对属主也强制行级隔离，迁移账号导不出全部数据。
const BackupRole = "starbeacon_backup"

// StreamBytes 是单条事件队列的额度，与发行包中的 SB_STREAM_BYTES 一致。
const StreamBytes = 2 << 30

// QueueNamespace 是平台在消息队列中的名称前缀，与发行包中的 SB_NATS_NAMESPACE 一致。
const QueueNamespace = "sb"

// Resolve 核对自有服务的连接信息并换算成平台使用的形式。password 返回数据库账号的密码，只在需要建立账号时使用。
func Resolve(links map[string]string, password func(role string) (string, error)) (Access, error) {
	for name, value := range links {
		if strings.ContainsAny(value, "\r\n") {
			return Access{}, fmt.Errorf("%s 不能包含换行", name)
		}
	}
	out := Access{Links: map[string]string{}}
	plaintext := enabled(links["ALLOW_PLAINTEXT"], false)
	secure := func(service, value string) (bool, error) {
		if enabled(value, true) {
			return true, nil
		}
		if !plaintext {
			return false, fmt.Errorf("%s 没有启用 TLS，账号和数据会以明文经过网络。确认网络可信时填写 ALLOW_PLAINTEXT=yes", service)
		}
		out.Links["ALLOW_PLAINTEXT"] = "yes"
		return false, nil
	}
	for _, step := range []struct {
		service string
		run     func() error
	}{
		{Postgres, func() error { return out.postgres(links, secure, password) }}, {Redis, func() error { return out.redis(links, secure) }},
		{NATS, func() error { return out.nats(links, secure) }}, {Elasticsearch, func() error { return out.elastic(links, secure) }}, {Storage, func() error { return out.storage(links, secure) }},
	} {
		if !external(step.service, links) {
			continue
		}
		if err := step.run(); err != nil {
			return Access{}, err
		}
	}
	if external(probeAuth, links) {
		for _, name := range []string{"PROBE_CA_URL", "PROBE_CA_ROOT", "PROBE_CA_JWK"} {
			if out.Links[name] = links[name]; links[name] == "" {
				return Access{}, fmt.Errorf("使用自有的探针 CA 时需要填写 %s", name)
			}
		}
	}
	out.Links["REPORT_PDF_URL"] = links["REPORT_PDF_URL"]
	for _, name := range strings.Split(links["DEPENDENCY_CA"], ",") {
		if name = strings.TrimSpace(name); name == "" {
			continue
		}
		raw, err := os.ReadFile(name)
		if err != nil {
			return Access{}, fmt.Errorf("读取 DEPENDENCY_CA：%w", err)
		}
		if block, _ := pem.Decode(raw); block == nil || block.Type != "CERTIFICATE" {
			return Access{}, fmt.Errorf("%s 不是 PEM 格式的证书", name)
		}
		out.CA += strings.TrimSpace(string(raw)) + "\n"
	}
	return out, nil
}

type tlsChoice func(service, value string) (bool, error)

func (a *Access) postgres(links map[string]string, secure tlsChoice, password func(role string) (string, error)) error {
	if value := links["MIGRATION_URL"]; value != "" {
		for _, name := range []string{"MIGRATION_URL", "BACKUP_URL"} {
			if value = links[name]; value == "" {
				continue
			}
			u, err := url.Parse(value)
			if err != nil || u.Scheme != "postgresql" && u.Scheme != "postgres" || u.Host == "" || u.User == nil {
				return fmt.Errorf("%s 必须是带账号的 postgresql:// 地址", name)
			}
			if u.Query().Get("sslmode") != "verify-full" {
				if _, err := secure("PostgreSQL", "no"); err != nil {
					return err
				}
			}
			a.Links[name] = value
		}
		return nil
	}
	list, err := addresses(links["POSTGRES_ADDRESS"], "5432")
	if err != nil || len(list) != 1 {
		return errors.Join(errors.New("PostgreSQL 填写一个地址"), err)
	}
	if links["POSTGRES_USER"] == "" || links["POSTGRES_PASSWORD"] == "" {
		return errors.New("PostgreSQL 需要管理账号和密码，用来建立平台使用的账号和数据库")
	}
	a.Database = links["POSTGRES_DATABASE"]
	if a.Database == "" {
		a.Database = "starbeacon"
	}
	encrypted, err := secure("PostgreSQL", links["POSTGRES_TLS"])
	if err != nil {
		return err
	}
	query := "sslmode=disable"
	if encrypted {
		// 同一地址也供 pg_dump 使用，它不会自动读取系统证书，因此写明文件。
		query = "sslmode=verify-full&sslrootcert=" + dependencyCA
		if links["DEPENDENCY_CA"] == "" {
			query = "sslmode=verify-full&sslrootcert=/etc/ssl/certs/ca-certificates.crt"
		}
	}
	owner, err := password(ownerRole)
	if err != nil {
		return err
	}
	backup, err := password(BackupRole)
	if err != nil {
		return err
	}
	address := func(user, password, database string) string {
		return (&url.URL{Scheme: "postgresql", User: url.UserPassword(user, password), Host: list[0], Path: "/" + database, RawQuery: query}).String()
	}
	a.PostgresAdmin, a.Links["MIGRATION_URL"] = address(links["POSTGRES_USER"], links["POSTGRES_PASSWORD"], "postgres"), address(ownerRole, owner, a.Database)
	a.Backup = address(BackupRole, backup, a.Database)
	return nil
}

func (a *Access) redis(links map[string]string, secure tlsChoice) error {
	value := links["REDIS_URL"]
	if value == "" {
		list, err := addresses(links["REDIS_ADDRESS"], "6379")
		if err != nil || len(list) != 1 {
			return errors.Join(errors.New("Redis 填写一个地址"), err)
		}
		u := url.URL{Scheme: "rediss", Host: list[0], Path: "/" + links["REDIS_DATABASE"]}
		if links["REDIS_USER"] != "" || links["REDIS_PASSWORD"] != "" {
			u.User = url.UserPassword(links["REDIS_USER"], links["REDIS_PASSWORD"])
		}
		if !enabled(links["REDIS_TLS"], true) {
			u.Scheme = "redis"
		}
		value = u.String()
	}
	a.Links["REDIS_URL"] = value
	if !strings.HasPrefix(value, "rediss://") {
		_, err := secure("Redis", "no")
		return err
	}
	return nil
}

func (a *Access) nats(links map[string]string, secure tlsChoice) error {
	value := links["NATS_URL"]
	if value == "" {
		list, err := addresses(links["NATS_ADDRESS"], "4222")
		if err != nil {
			return err
		}
		scheme := "tls"
		if !enabled(links["NATS_TLS"], true) {
			scheme = "nats"
		}
		urls := make([]string, len(list))
		for i, address := range list {
			u := url.URL{Scheme: scheme, Host: address}
			if links["NATS_USER"] != "" {
				u.User = url.UserPassword(links["NATS_USER"], links["NATS_PASSWORD"])
			}
			urls[i] = u.String()
		}
		value = strings.Join(urls, ",")
	}
	a.Links["NATS_URL"], a.Links["NATS_REPLICAS"] = value, links["NATS_REPLICAS"]
	if a.Links["NATS_REPLICAS"] == "" {
		a.Links["NATS_REPLICAS"] = "3"
	}
	for _, item := range strings.Split(value, ",") {
		if !strings.HasPrefix(strings.TrimSpace(item), "tls://") {
			_, err := secure("NATS", "no")
			return err
		}
	}
	return nil
}

func (a *Access) elastic(links map[string]string, secure tlsChoice) error {
	for _, item := range strings.Split(links["ES_URL"], ",") {
		u, err := url.Parse(strings.TrimSpace(item))
		if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || u.User != nil || strings.Trim(u.Path, "/") != "" {
			return fmt.Errorf("Elasticsearch 地址 %q 无效，应为 https://主机:9200，多个节点用逗号分隔", item)
		}
		if u.Scheme == "http" {
			if _, err := secure("Elasticsearch", "no"); err != nil {
				return err
			}
		}
		a.ElasticURLs = append(a.ElasticURLs, u.Scheme+"://"+u.Host)
	}
	a.Links["ES_URL"], a.Links["ES_REPLICAS"] = strings.Join(a.ElasticURLs, ","), links["ES_REPLICAS"]
	a.Links["ES_PLATFORM_API_KEY"], a.Links["ES_WORKER_API_KEY"] = links["ES_PLATFORM_API_KEY"], links["ES_WORKER_API_KEY"]
	a.ElasticUser, a.ElasticPassword = links["ES_USER"], links["ES_PASSWORD"]
	if a.ElasticUser == "" && (links["ES_PLATFORM_API_KEY"] == "" || links["ES_WORKER_API_KEY"] == "") {
		return errors.New("Elasticsearch 需要填写管理账号 ES_USER 和 ES_PASSWORD，或两个已经签发的 API Key")
	}
	return nil
}

func (a *Access) storage(links map[string]string, secure tlsChoice) error {
	list, err := addresses(links["S3_ENDPOINT"], "443")
	if err != nil || len(list) != 1 {
		return errors.Join(errors.New("对象存储填写一个地址，不带 https://"), err)
	}
	if links["S3_ACCESS_KEY"] == "" || links["S3_SECRET_KEY"] == "" {
		return errors.New("对象存储需要 S3_ACCESS_KEY 和 S3_SECRET_KEY")
	}
	if a.StorageTLS, err = secure("对象存储", links["S3_TLS"]); err != nil {
		return err
	}
	a.StorageAddress, a.StorageUser, a.Secret, a.Buckets = list[0], links["S3_ACCESS_KEY"], links["S3_SECRET_KEY"], slices.Clone(defaultBuckets)
	for i, name := range []string{"S3_BUCKET", "S3_AUDIT_BUCKET"} {
		if links[name] != "" {
			a.Buckets[i] = links[name]
		}
		a.Links[name] = a.Buckets[i]
	}
	if a.Buckets[0] == a.Buckets[1] {
		return errors.New("证据和审计归档必须使用不同的存储桶")
	}
	a.Links["S3_ENDPOINT"], a.Links["S3_ACCESS_KEY"], a.Links["S3_SECRET_KEY"] = a.StorageAddress, a.StorageUser, a.Secret
	if !a.StorageTLS {
		a.Links["S3_TLS"] = "no"
	}
	return nil
}
