package connect

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/redis/go-redis/v9"

	"github.com/kkx600/StarBeacon/internal/bus"
	"github.com/kkx600/StarBeacon/internal/deploy"
	"github.com/kkx600/StarBeacon/internal/store"
)

const timeout = 10 * time.Second

// client 是核对自有服务使用的连接设置。
type client struct {
	deploy.Access
	tls *tls.Config
}

func newClient(access deploy.Access) (client, error) {
	c := client{Access: access, tls: &tls.Config{MinVersion: tls.VersionTLS12}}
	if access.CA != "" {
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM([]byte(access.CA)) {
			return c, errors.New("CA 证书无效")
		}
		c.tls.RootCAs = pool
	}
	return c, nil
}

func (c client) http() *http.Client {
	return &http.Client{Timeout: timeout, Transport: &http.Transport{TLSClientConfig: c.tls, DisableKeepAlives: true}}
}

// Check 连接一项自有服务，核对版本和必要的功能，返回一行说明。不修改服务中的任何内容。
func Check(ctx context.Context, service string, own map[string]string) (string, error) {
	access, err := deploy.Resolve(deploy.Only(service, own), func(string) (string, error) { return "unused", nil })
	if err != nil {
		return "", err
	}
	c, err := newClient(access)
	if err != nil {
		return "", err
	}
	probes := map[string]func(context.Context) (string, error){deploy.Postgres: c.postgres, deploy.Redis: c.redis, deploy.NATS: c.nats, deploy.Elasticsearch: c.elastic, deploy.Storage: c.storage}
	probe := probes[service]
	if probe == nil {
		return "", fmt.Errorf("没有 %q 这项服务", service)
	}
	if !deploy.Provided(service, own) {
		return "", errors.New("没有填写这项服务的地址")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*timeout)
	defer cancel()
	result, err := probe(ctx)
	return result, explain(err)
}

// explain 把常见的连接错误换成能直接处理的说明，其余原样返回。
func explain(err error) error {
	var authority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var plain tls.RecordHeaderError
	var dial *net.OpError
	var refused *pgconn.PgError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &refused) && (refused.Code == "28P01" || refused.Code == "28000"),
		strings.HasPrefix(err.Error(), "WRONGPASS"), strings.HasPrefix(err.Error(), "NOAUTH"), errors.Is(err, nats.ErrAuthorization):
		return errors.New("账号或密码不正确，或者服务不允许这个账号从本机登录")
	case minio.ToErrorResponse(err).StatusCode == http.StatusForbidden:
		return errors.New("访问密钥不正确，或者没有访问存储桶的权限")
	case errors.As(err, &authority):
		return errors.New("服务证书不是受信任的 CA 签发的，请填写签发该证书的 CA 文件")
	case errors.As(err, &hostname):
		return fmt.Errorf("服务证书不包含所填的地址：%w", hostname)
	case errors.As(err, &plain), strings.Contains(err.Error(), "server gave HTTP response to HTTPS client"), errors.Is(err, nats.ErrSecureConnWanted):
		return errors.New("服务没有启用 TLS，而连接信息要求使用 TLS")
	case errors.As(err, &dial) && dial.Op == "dial":
		return fmt.Errorf("连接不上：%w", dial)
	case errors.Is(err, context.DeadlineExceeded):
		return errors.New("连接超时，请检查地址和防火墙")
	}
	return err
}

// atLeast 比较以点分隔的主次版本。
func atLeast(version string, major, minor int) bool {
	parts := strings.SplitN(version+".0", ".", 3)
	first, _ := strconv.Atoi(parts[0])
	second, _ := strconv.Atoi(parts[1])
	return first > major || first == major && second >= minor
}

// postgresConfig 解析数据库地址。地址中的证书文件在安装时才写入，这里直接使用所填的证书。
func (c client) postgresConfig(address string) (*pgx.ConnConfig, error) {
	invalid := errors.New("数据库连接信息无效")
	u, err := url.Parse(address)
	if err != nil {
		return nil, invalid
	}
	query := u.Query()
	query.Del("sslrootcert")
	u.RawQuery = query.Encode()
	config, err := pgx.ParseConfig(u.String())
	if err != nil {
		return nil, invalid
	}
	if config.TLSConfig != nil {
		config.TLSConfig.RootCAs = c.tls.RootCAs
	}
	config.ConnectTimeout = timeout
	return config, nil
}

func (c client) postgres(ctx context.Context) (string, error) {
	address, prepared := c.PostgresAdmin, c.PostgresAdmin == ""
	if prepared {
		address = c.Links["MIGRATION_URL"]
	}
	config, err := c.postgresConfig(address)
	if err != nil {
		return "", err
	}
	db, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		return "", err
	}
	defer db.Close(ctx)
	var version string
	var number, connections int
	var create, role, bypass bool
	if err := db.QueryRow(ctx, `SELECT current_setting('server_version'), current_setting('server_version_num')::int, current_setting('max_connections')::int, rolcreatedb OR rolsuper, rolcreaterole OR rolsuper, rolbypassrls OR rolsuper FROM pg_roles WHERE rolname=current_user`).Scan(&version, &number, &connections, &create, &role, &bypass); err != nil {
		return "", err
	}
	switch {
	case number < 180000:
		return "", fmt.Errorf("PostgreSQL 版本是 %s，需要 18 或更高", version)
	case !role || !prepared && !create:
		return "", errors.New("账号权限不足，需要 CREATEROLE；由安装程序建立数据库时还需要 CREATEDB")
	case connections < 60:
		return "", fmt.Errorf("max_connections 是 %d，至少需要 60", connections)
	}
	if prepared && c.Links["BACKUP_URL"] != "" {
		if config, err = c.postgresConfig(c.Links["BACKUP_URL"]); err != nil {
			return "", err
		}
		account, err := pgx.ConnectConfig(ctx, config)
		if err != nil {
			return "", fmt.Errorf("备份账号：%w", explain(err))
		}
		defer account.Close(ctx)
		if err := account.QueryRow(ctx, "SELECT rolbypassrls OR rolsuper FROM pg_roles WHERE rolname=current_user").Scan(&bypass); err != nil {
			return "", err
		}
	}
	if !bypass {
		version += "。账号没有 BYPASSRLS 权限，平台不能备份这个数据库，升级前需自行备份"
	}
	return "PostgreSQL " + version, nil
}

func (c client) redis(ctx context.Context) (string, error) {
	options, err := redis.ParseURL(c.Links["REDIS_URL"])
	if err != nil {
		return "", errors.New("Redis 连接信息无效")
	}
	if options.TLSConfig != nil {
		options.TLSConfig.RootCAs = c.tls.RootCAs
	}
	options.MaxRetries, options.DialTimeout = -1, timeout
	cache := redis.NewClient(options)
	defer cache.Close()
	info, err := cache.Info(ctx, "server", "cluster").Result()
	if err != nil {
		return "", err
	}
	field := func(name string) string {
		_, rest, _ := strings.Cut(info, name+":")
		value, _, _ := strings.Cut(rest, "\r\n")
		return value
	}
	version := field("redis_version")
	if !atLeast(version, 7, 0) {
		return "", fmt.Errorf("Redis 版本是 %s，需要 7.0 或更高", version)
	}
	if field("cluster_enabled") == "1" {
		return "", errors.New("暂不支持 Redis Cluster 分片模式，请使用单实例或主从实例的主节点地址")
	}
	// 登录限流和会话依赖脚本，权限不足时要在安装前发现。
	if err := cache.Eval(ctx, "return redis.call('SET', KEYS[1], '1', 'PX', 1000)", []string{"sb:install-check"}).Err(); err != nil {
		return "", fmt.Errorf("账号需要读写和脚本权限：%w", err)
	}
	return "Redis " + version, nil
}

func (c client) nats(ctx context.Context) (string, error) {
	options := []nats.Option{nats.Name("starbeacon-install"), nats.Timeout(timeout), nats.MaxReconnects(0)}
	if strings.HasPrefix(c.Links["NATS_URL"], "tls://") {
		options = append(options, nats.Secure(c.tls))
	}
	connection, err := nats.Connect(c.Links["NATS_URL"], options...)
	if err != nil {
		return "", err
	}
	defer connection.Close()
	queue, err := jetstream.New(connection)
	if err != nil {
		return "", err
	}
	if _, err := queue.AccountInfo(ctx); err != nil {
		return "", fmt.Errorf("NATS 没有为这个账号启用 JetStream：%w", err)
	}
	replicas, err := strconv.Atoi(c.Links["NATS_REPLICAS"])
	if err != nil || replicas < 3 || replicas > 5 {
		return "", errors.New("NATS_REPLICAS 须为 3 至 5，平台要求事件队列有三个副本。没有三节点集群时请使用随附的 NATS")
	}
	// 只有实际建立多副本的流才能确认节点数和存储额度足够，随后立即删除。
	required, existing := bus.RequiredStorage(deploy.StreamBytes), &bus.Bus{Namespace: deploy.QueueNamespace}
	// 重新安装时队列已经存在，额度已经预留。
	for _, stream := range bus.StreamNames() {
		if info, err := queue.Stream(ctx, existing.StreamName(stream)); err == nil {
			required -= info.CachedInfo().Config.MaxBytes
		}
	}
	required = max(required, 1<<20)
	name := "sb_install_check_" + store.RandomID("")
	if _, err = queue.CreateStream(ctx, jetstream.StreamConfig{Name: name, Subjects: []string{"sb.install." + name}, Replicas: replicas, MaxBytes: required}); err != nil {
		if strings.Contains(err.Error(), "insufficient storage") {
			return "", fmt.Errorf("NATS 的存储额度不足，每个节点的 JetStream 至少需要 %d GiB 可用（max_file_store 和磁盘空间）", (required+1<<30-1)>>30)
		}
		return "", fmt.Errorf("不能建立 %d 副本的队列，需要至少 %d 个节点的 JetStream 集群：%w", replicas, replicas, err)
	}
	if err := queue.DeleteStream(ctx, name); err != nil {
		return "", err
	}
	return fmt.Sprintf("NATS %s，%d 副本", connection.ConnectedServerVersion(), replicas), nil
}

func (c client) elastic(ctx context.Context) (string, error) {
	version := ""
	for _, address := range c.ElasticURLs {
		var info struct {
			Version struct {
				Number string `json:"number"`
			} `json:"version"`
		}
		if err := c.request(ctx, http.MethodGet, address+"/", "", &info); err != nil {
			return "", fmt.Errorf("%s：%w", address, explain(err))
		}
		if version = info.Version.Number; !atLeast(version, 9, 0) {
			return "", fmt.Errorf("Elasticsearch 版本是 %s，需要 9.0 或更高", version)
		}
	}
	nodes, err := c.dataNodes(ctx)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("Elasticsearch %s，%d 个数据节点", version, nodes), nil
}

func (c client) dataNodes(ctx context.Context) (int, error) {
	var health struct {
		Nodes int `json:"number_of_data_nodes"`
	}
	err := c.request(ctx, http.MethodGet, c.ElasticURLs[0]+"/_cluster/health", "", &health)
	return health.Nodes, err
}

func (c client) request(ctx context.Context, method, address, body string, target any) error {
	request, err := http.NewRequestWithContext(ctx, method, address, strings.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	if c.ElasticUser != "" {
		request.SetBasicAuth(c.ElasticUser, c.ElasticPassword)
	} else {
		request.Header.Set("Authorization", "ApiKey "+c.Links["ES_WORKER_API_KEY"])
	}
	response, err := c.http().Do(request)
	if err != nil {
		var wrapped *url.Error
		if errors.As(err, &wrapped) {
			err = wrapped.Err
		}
		return err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	switch {
	case err != nil:
		return err
	case response.StatusCode == http.StatusUnauthorized:
		return errors.New("账号或密码不正确")
	case response.StatusCode == http.StatusForbidden:
		return errors.New("账号权限不足")
	case response.StatusCode >= 300:
		return fmt.Errorf("Elasticsearch 返回 %d", response.StatusCode)
	}
	return json.Unmarshal(raw, target)
}

func (c client) objects() (*minio.Client, error) {
	return minio.New(c.StorageAddress, &minio.Options{Creds: credentials.NewStaticV4(c.StorageUser, c.Secret, ""), Secure: c.StorageTLS, Transport: &http.Transport{TLSClientConfig: c.tls, ResponseHeaderTimeout: timeout}, Region: "us-east-1", MaxRetries: 2})
}

func (c client) storage(ctx context.Context) (string, error) {
	objects, err := c.objects()
	if err != nil {
		return "", err
	}
	for i, name := range c.Buckets {
		found, err := objects.BucketExists(ctx, name)
		if err != nil {
			return "", err
		}
		if !found || i != 1 {
			continue
		}
		if state, _, _, _, err := objects.GetObjectLockConfig(ctx, name); err != nil || state != "Enabled" {
			return "", fmt.Errorf("存储桶 %s 没有开启对象锁定，只能在建立时开启。请换一个名称，由安装程序建立", name)
		}
	}
	return "对象存储可以访问", nil
}
