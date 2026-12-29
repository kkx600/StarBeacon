// Package connect 在随附的依赖服务启动后签发最小权限的访问凭据，并建立存储桶。
package connect

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/minio/minio-go/v7"

	"github.com/kkx600/StarBeacon/internal/deploy"
)

// 平台只读，Worker 维护索引。两者都不能管理集群或其他索引。
var roles = map[string]string{
	"platform-es-api-key": `{"name":"starbeacon-platform","role_descriptors":{"platform":{"cluster":["monitor"],"indices":[{"names":["sb-*"],"privileges":["read","view_index_metadata","monitor"]}]}}}`,
	"worker-es-api-key":   `{"name":"starbeacon-worker","role_descriptors":{"worker":{"cluster":["monitor","manage_index_templates","manage_ilm"],"indices":[{"names":["sb-*"],"privileges":["create_index","read","write","manage","view_index_metadata"]}]}}}`,
}

// Run 初始化依赖服务：建立数据库和迁移账号，签发检索凭据，建立存储桶。已经完成的部分保持不变，可以重复执行。
func Run(ctx context.Context, h deploy.Host, own map[string]string) error {
	access, err := h.Access(own)
	if err != nil {
		return err
	}
	return provision(ctx, h, access)
}

type keys interface {
	HasKey(name string) bool
	SaveKey(name, value string) error
	SetReplicas(count int) error
	SaveBackup(address string) error
}

func provision(ctx context.Context, h keys, access deploy.Access) error {
	c, err := newClient(access)
	if err != nil {
		return err
	}
	if access.PostgresAdmin != "" {
		if err := c.database(ctx); err != nil {
			return fmt.Errorf("初始化数据库：%w", explain(err))
		}
		// 管理账号没有 BYPASSRLS 权限时不能建立备份账号，核对时已经说明，由部署方自行备份。
		var refused *pgconn.PgError
		err := c.backup(ctx)
		if err == nil {
			err = h.SaveBackup(access.Backup)
		} else if errors.As(err, &refused) && refused.Code == "42501" {
			err = nil
		}
		if err != nil {
			return fmt.Errorf("建立备份账号：%w", explain(err))
		}
	}
	for name, body := range roles {
		if len(c.ElasticURLs) == 0 || c.ElasticUser == "" || h.HasKey(name) {
			continue
		}
		var key string
		if err := retry(ctx, func() (err error) { key, err = c.issue(ctx, body); return err }); err != nil {
			return fmt.Errorf("签发检索凭据：%w", explain(err))
		}
		if err := h.SaveKey(name, key); err != nil {
			return err
		}
	}
	// 只有一个数据节点时副本无法分配，索引会一直处于未就绪状态。
	if access.Links["ES_URL"] != "" && access.Links["ES_REPLICAS"] == "" {
		nodes, err := c.dataNodes(ctx)
		if err != nil {
			return fmt.Errorf("读取检索集群的节点数：%w", explain(err))
		}
		if err := h.SetReplicas(min(1, max(0, nodes-1))); err != nil {
			return err
		}
	}
	if c.StorageAddress == "" {
		return nil
	}
	storage, err := c.objects()
	if err != nil {
		return err
	}
	for i, name := range access.Buckets {
		// 审计归档需要对象锁定，只能在建立时开启。
		if err := retry(ctx, func() error { return bucket(ctx, storage, name, i == 1) }); err != nil {
			return fmt.Errorf("建立存储桶 %s：%w", name, explain(err))
		}
	}
	return nil
}

// database 建立迁移账号和数据库。库中已有其他内容时停止，不改动部署方的数据。
func (c client) database(ctx context.Context) error {
	migration, err := c.postgresConfig(c.Links["MIGRATION_URL"])
	if err != nil {
		return err
	}
	if db, err := pgx.ConnectConfig(ctx, migration); err == nil {
		// 上一次安装已经建立完成。
		return db.Close(ctx)
	}
	config, err := c.postgresConfig(c.PostgresAdmin)
	if err != nil {
		return err
	}
	db, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		return err
	}
	defer db.Close(ctx)
	// 账号名称是固定的。另一个平台正在使用时，改动密码会使它断开连接。
	var occupied string
	err = db.QueryRow(ctx, "SELECT datname FROM pg_database WHERE pg_get_userbyid(datdba)=$1 AND datname<>$2 LIMIT 1", migration.User, c.Database).Scan(&occupied)
	if err == nil {
		return fmt.Errorf("数据库账号 %s 正由数据库 %s 使用，一套 PostgreSQL 只能供一个平台使用。请换一套 PostgreSQL，或确认 %s 不再需要后删除", migration.User, occupied, occupied)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	var found bool
	if err := db.QueryRow(ctx, "SELECT EXISTS (SELECT FROM pg_database WHERE datname=$1)", c.Database).Scan(&found); err != nil {
		return err
	}
	if found {
		inside := config.Copy()
		inside.Database = c.Database
		target, err := pgx.ConnectConfig(ctx, inside)
		if err != nil {
			return err
		}
		var tables int
		err = target.QueryRow(ctx, "SELECT count(*) FROM pg_class WHERE relkind IN ('r','p') AND relnamespace NOT IN (SELECT oid FROM pg_namespace WHERE nspname IN ('pg_catalog','information_schema','pg_toast'))").Scan(&tables)
		if err = errors.Join(err, target.Close(ctx)); err != nil {
			return err
		}
		if tables > 0 {
			return fmt.Errorf("数据库 %s 已有 %d 张表，不会覆盖。请换一个数据库名称，或确认不再需要后删除", c.Database, tables)
		}
	}
	role, name := pgx.Identifier{migration.User}.Sanitize(), pgx.Identifier{c.Database}.Sanitize()
	var privileged *bool
	if err := db.QueryRow(ctx, "SELECT bool_or(rolsuper OR rolbypassrls) FROM pg_roles WHERE rolname=$1", migration.User).Scan(&privileged); err != nil {
		return err
	}
	if privileged != nil && *privileged {
		return fmt.Errorf("数据库账号 %s 已存在并且可以绕过行级隔离，请删除或改名后重试", migration.User)
	}
	action, attributes := "CREATE", " NOSUPERUSER NOBYPASSRLS"
	if privileged != nil {
		// 重新安装时账号已经存在。非超级用户不能提及这两项属性，即使没有改变。
		action, attributes = "ALTER", ""
	}
	// 建立账号的语句不接受参数。密码由安装程序生成，只含字母、数字、横线和下划线。
	statements := []string{action + " ROLE " + role + " LOGIN CREATEROLE" + attributes + " PASSWORD '" + migration.Password + "'",
		// 管理账号不是超级用户时，必须先成为该角色的成员才能把数据库交给它。
		"GRANT " + role + " TO CURRENT_USER"}
	if found {
		statements = append(statements, "ALTER DATABASE "+name+" OWNER TO "+role)
	} else {
		statements = append(statements, "CREATE DATABASE "+name+" OWNER "+role)
	}
	for _, statement := range append(statements, "REVOKE CONNECT, TEMPORARY ON DATABASE "+name+" FROM PUBLIC") {
		if _, err := db.Exec(ctx, statement); err != nil {
			return err
		}
	}
	return nil
}

// backup 建立只读的备份账号。管理账号没有 BYPASSRLS 权限时数据库拒绝建立，由调用方决定是否继续。
func (c client) backup(ctx context.Context) error {
	account, err := c.postgresConfig(c.Backup)
	if err != nil {
		return err
	}
	if db, err := pgx.ConnectConfig(ctx, account); err == nil {
		return db.Close(ctx)
	}
	config, err := c.postgresConfig(c.PostgresAdmin)
	if err != nil {
		return err
	}
	db, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		return err
	}
	defer db.Close(ctx)
	action := "CREATE"
	var found bool
	if err := db.QueryRow(ctx, "SELECT EXISTS (SELECT FROM pg_roles WHERE rolname=$1)", account.User).Scan(&found); err != nil {
		return err
	}
	if found {
		action = "ALTER"
	}
	owner, err := c.postgresConfig(c.Links["MIGRATION_URL"])
	if err != nil {
		return err
	}
	role := pgx.Identifier{account.User}.Sanitize()
	for _, statement := range []string{action + " ROLE " + role + " LOGIN BYPASSRLS PASSWORD '" + account.Password + "'",
		"ALTER ROLE " + role + " SET default_transaction_read_only = on",
		"GRANT " + pgx.Identifier{owner.User}.Sanitize() + " TO " + role} {
		if _, err := db.Exec(ctx, statement); err != nil {
			return err
		}
	}
	return nil
}

func (c client) issue(ctx context.Context, body string) (string, error) {
	var out struct {
		Encoded string `json:"encoded"`
	}
	if err := c.request(ctx, http.MethodPost, c.ElasticURLs[0]+"/_security/api_key", body, &out); err != nil {
		return "", err
	}
	if out.Encoded == "" {
		return "", errors.New("Elasticsearch 没有返回凭据")
	}
	return out.Encoded, nil
}

func bucket(ctx context.Context, storage *minio.Client, name string, locked bool) error {
	found, err := storage.BucketExists(ctx, name)
	if err != nil {
		return err
	}
	if !found {
		if err := storage.MakeBucket(ctx, name, minio.MakeBucketOptions{ObjectLocking: locked}); err != nil {
			return err
		}
	}
	return storage.EnableVersioning(ctx, name)
}

func retry(ctx context.Context, do func() error) error {
	for {
		err := do()
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(2 * time.Second):
		}
	}
}
