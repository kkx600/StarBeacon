// Package admin 提供受控初始化工具，迁移权限不进入在线平台账号。
package admin

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/kkx600/StarBeacon/internal/assistant"
	"github.com/kkx600/StarBeacon/migrations"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"
)

// Latest 表示迁移到程序自带的最高编号。
const Latest = -1

// WaitDatabase 等待数据库可以连接。账号、密码或库名不对时立即返回，等待也不会变好。
func WaitDatabase(ctx context.Context, dsn string, limit time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	for {
		connection, err := pgx.Connect(ctx, dsn)
		if err == nil {
			return connection.Close(ctx)
		}
		var refused *pgconn.PgError
		if errors.As(err, &refused) && (strings.HasPrefix(refused.Code, "28") || refused.Code == "3D000") {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(2 * time.Second):
		}
	}
}

// Migrate 把数据库结构调整到指定编号。编号低于现状时执行回退，只有认识当前结构的程序才能回退。
func Migrate(ctx context.Context, dsn string, target int64) error {
	db, e := sql.Open("pgx", dsn)
	if e != nil {
		return e
	}
	defer db.Close()
	locker, e := lock.NewPostgresSessionLocker()
	if e != nil {
		return e
	}
	provider, e := goose.NewProvider(goose.DialectPostgres, db, migrations.FS, goose.WithSessionLocker(locker))
	if e != nil {
		return e
	}
	defer provider.Close()
	pool, e := pgxpool.New(ctx, dsn)
	if e != nil {
		return e
	}
	defer pool.Close()
	connection, e := pool.Acquire(ctx)
	if e != nil {
		return e
	}
	defer connection.Release()
	// 队列迁移与业务迁移均只在管理命令执行，不扩大在线账号的 DDL 权限。
	if _, e = connection.Exec(ctx, `SELECT pg_advisory_lock(782301026)`); e != nil {
		return e
	}
	defer func() {
		clean, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if _, err := connection.Exec(clean, `SELECT pg_advisory_unlock(782301026)`); err != nil {
			_ = connection.Conn().Close(clean)
		}
	}()
	if _, e = connection.Exec(ctx, `CREATE SCHEMA IF NOT EXISTS starbeacon_jobs`); e != nil {
		return e
	}
	migrator, e := rivermigrate.New(riverpgxv5.New(pool), &rivermigrate.Config{Schema: assistant.QueueSchema})
	if e != nil {
		return e
	}
	// 上游迁移含枚举变更，其后续版本必须看到前一版本已提交的值。
	// 持有会话级锁串行化迁移，但让 River 为每个版本独立提交事务。
	if _, e = migrator.Migrate(ctx, rivermigrate.DirectionUp, nil); e != nil {
		return fmt.Errorf("后台作业数据库迁移失败：%w", e)
	}
	// 业务删除策略引用队列执行状态，首次安装必须先准备独立队列 schema。
	if target == Latest {
		_, e = provider.Up(ctx)
		return e
	}
	current, e := provider.GetDBVersion(ctx)
	if e != nil {
		return e
	}
	sources := provider.ListSources()
	if last := sources[len(sources)-1].Version; target < 1 || target > last || current > last {
		return fmt.Errorf("本程序支持的数据库编号为 1 至 %d，当前是 %d，不能调整到 %d", last, current, target)
	}
	if target < current {
		_, e = provider.DownTo(ctx, target)
	} else {
		_, e = provider.UpTo(ctx, target)
	}
	return e
}

// Schema 返回程序自带的最高迁移编号，写入发行包清单。
func Schema() (int64, error) {
	provider, e := goose.NewProvider(goose.DialectPostgres, new(sql.DB), migrations.FS)
	if e != nil {
		return 0, e
	}
	sources := provider.ListSources()
	return sources[len(sources)-1].Version, nil
}
