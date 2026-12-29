package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/buildinfo"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/deploy"
	"github.com/kkx600/StarBeacon/internal/deploy/connect"
	"github.com/kkx600/StarBeacon/internal/probepki"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/upgrade"
)

func run() error {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Printf("StarBeacon starbeaconctl %s (%s)\n", buildinfo.Version, buildinfo.Commit)
		return nil
	}
	if len(os.Args) < 2 {
		return fmt.Errorf("用法: starbeaconctl upgrade|deploy|rules|schema|migrate|bootstrap|inspect-admin|recover-admin|dev-pki|enroll-agent|provision-agent|runtime-role|command-keys")
	}
	command := os.Args[1]
	if command == "rules" {
		return rules(os.Args[2:], os.Stdout)
	}
	if command == upgrade.Command || command == deploy.Command {
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		if command == upgrade.Command {
			return upgrade.Main(ctx, os.Args[2:], os.Stdout, upgrade.Collector{})
		}
		// 依赖服务首次启动较慢，五分钟内没有就绪时报错，修正后可以重新执行。
		ctx, stop := context.WithTimeout(ctx, 5*time.Minute)
		defer stop()
		return deploy.Main(ctx, os.Args[2:], os.Stdout, deploy.Services{Check: connect.Check, Connect: connect.Run})
	}
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	tenant := flags.String("tenant", "tenant_local", "租户标识")
	name := flags.String("name", "本地安全中心", "名称")
	username := flags.String("username", "admin", "管理员账号")
	role := flags.String("role", "admin", "账号角色")
	ifMissing := flags.Bool("if-missing", false, "已存在且配置匹配时保留账号")
	sensor := flags.String("sensor", "sensor_local", "探针标识")
	dir := flags.String("dir", ".local/pki", "制品目录")
	ca := flags.String("ca-dir", ".local/pki", "签发 CA 目录")
	hosts := flags.String("server-hosts", "", "服务证书附加 DNS/IP，使用逗号分隔")
	userID := flags.String("user-id", "", "恢复管理员的固定账号标识")
	expectedRevision := flags.Int64("expected-revision", 0, "恢复前核对的账号修订")
	requestID := flags.String("request-id", "", "恢复请求标识，同一请求确认时保持不变")
	reason := flags.String("reason", "", "管理员恢复原因，不得包含密码")
	platformURL := flags.String("platform-url", "", "平台 HTTPS 来源")
	tokenFile := flags.String("token-file", "", "私有注册令牌文件")
	caFile := flags.String("ca-file", "", "预置信任的探针 CA 根证书")
	schema := flags.Int64("to", admin.Latest, "迁移到指定的数据库编号，默认最新")
	platformCAFile := flags.String("platform-ca-file", "", "预置信任的平台 HTTPS CA 根证书")
	if e := flags.Parse(os.Args[2:]); e != nil {
		return e
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("不接受额外位置参数")
	}
	if command == "schema" {
		version, err := admin.Schema()
		if err == nil {
			_, err = fmt.Println(version)
		}
		return err
	}
	if command == "dev-pki" {
		var names []string
		if *hosts != "" {
			names = strings.Split(*hosts, ",")
		}
		return admin.DevPKI(*dir, names)
	}
	if command == "command-keys" {
		if e := os.MkdirAll(*dir, 0700); e != nil {
			return e
		}
		return control.GenerateKeys(filepath.Join(*dir, "command.key"), filepath.Join(*dir, "command.pub"))
	}
	if command == "enroll-agent" {
		token, err := probepki.ReadTokenFile(*tokenFile)
		if err != nil {
			return err
		}
		credential, err := probepki.ParseCredential(token)
		if err != nil {
			return err
		}
		identity, err := probepki.OpenLocal(*dir, *caFile, credential.Identity)
		if err != nil {
			return err
		}
		defer identity.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err = identity.Enroll(ctx, *platformURL, *platformCAFile, token); err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(identity.Status())
	}
	dsn := os.Getenv("SB_MIGRATION_DATABASE_URL")
	if dsn == "" {
		return fmt.Errorf("缺少 SB_MIGRATION_DATABASE_URL")
	}
	if command == "migrate" {
		return migrate(dsn, *schema)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var recovery admin.RecoveryInput
	if command == "recover-admin" {
		password, err := admin.RecoveryPassword(os.Getenv("SB_RECOVERY_PASSWORD"), os.Getenv("SB_RECOVERY_PASSWORD_FILE"))
		if err != nil {
			return err
		}
		recovery = admin.RecoveryInput{TenantID: *tenant, UserID: *userID, ExpectedRevision: *expectedRevision, RequestID: *requestID, Reason: *reason, NewPassword: password}
		if err := recovery.Validate(); err != nil {
			return err
		}
	}
	p, e := store.Open(ctx, dsn)
	if e != nil {
		if command == "recover-admin" || command == "inspect-admin" {
			return admin.RecoveryFailure(e)
		}
		return e
	}
	defer p.Close()
	switch command {
	case "inspect-admin":
		result, err := admin.InspectAdministrator(ctx, p, *tenant, *username)
		if err != nil {
			return admin.RecoveryFailure(err)
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	case "recover-admin":
		result, err := admin.RecoverAdministrator(ctx, p, recovery)
		if err != nil {
			return admin.RecoveryFailure(err)
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	case "bootstrap":
		if *ifMissing {
			return admin.BootstrapIfMissing(ctx, p, *tenant, *name, *username, os.Getenv("SB_BOOTSTRAP_PASSWORD"), *role)
		}
		return admin.Bootstrap(ctx, p, *tenant, *name, *username, os.Getenv("SB_BOOTSTRAP_PASSWORD"), *role)
	case "runtime-role":
		return admin.CreateRuntimeRole(ctx, p, os.Getenv("SB_RUNTIME_DB_PASSWORD"))
	case "provision-agent":
		id, e := admin.Provision(ctx, p, *tenant, *sensor, *name, *ca, *dir)
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(id)
	default:
		return fmt.Errorf("未知管理命令")
	}
}

// migrate 调整数据库结构。提供运行账号密码时随后更新它的授权，新增的表才能被服务访问。
func migrate(dsn string, target int64) error {
	// 大表增加索引可能需要较长时间。
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	// 主机重启后恢复被中断的升级时，数据库可能还在启动。
	if err := admin.WaitDatabase(ctx, dsn, 3*time.Minute); err != nil {
		return err
	}
	if err := admin.Migrate(ctx, dsn, target); err != nil {
		return err
	}
	password := os.Getenv("SB_RUNTIME_DB_PASSWORD")
	latest, err := admin.Schema()
	// 回退后的结构缺少新版本的表，授权在当初安装该版本时已经设置。
	if err != nil || password == "" || target != admin.Latest && target != latest {
		return err
	}
	p, err := store.Open(ctx, dsn)
	if err != nil {
		return err
	}
	defer p.Close()
	return admin.CreateRuntimeRole(ctx, p, password)
}

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, "管理操作失败:", e)
		os.Exit(1)
	}
}
