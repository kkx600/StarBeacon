//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/agent"
	"github.com/kkx600/StarBeacon/internal/console"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/transport"
	"github.com/kkx600/StarBeacon/internal/upgrade"
)

func collectorPackage(t *testing.T, version string, key ed25519.PrivateKey) []byte {
	t.Helper()
	directory, output := t.TempDir(), filepath.Join(t.TempDir(), "package.zip")
	require(t, os.WriteFile(directory+"/README.md", []byte(version), 0644))
	_, err := upgrade.Seal(directory, upgrade.Manifest{Product: upgrade.ProductCollector, Version: version, Commit: strings.Repeat("a", 40), Arch: "amd64", BuiltAt: time.Unix(1_800_000_000, 0)}, key)
	require(t, err)
	require(t, upgrade.Archive(directory, output))
	raw, err := os.ReadFile(output)
	require(t, err)
	return raw
}

// 平台只负责转交升级包，采集器用自己保存的公钥再次核对，之后由主机上的升级服务执行。
func TestCollectorUpgradeTravelsThroughTunnelAndIsVerifiedTwice(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	f := newIsolatedDatabase(t, ctx)
	tenant, other, password := store.RandomID("it_upgrade_"), store.RandomID("it_upgrade_b_"), store.Token()
	for _, name := range []string{tenant, other} {
		require(t, admin.Bootstrap(ctx, f.Owner, name, "升级验收", name, password, "admin"))
	}
	identity := transport.SensorIdentity{TenantID: tenant, SensorID: "sensor_owned", RegistrationID: "registration_1"}
	_, err := f.Owner.Pool.Exec(ctx, `INSERT INTO sensors(tenant_id,id,name,registration_id,active,last_seen) VALUES($1,$2,'机房探针',$3,true,now())`, tenant, identity.SensorID, identity.RegistrationID)
	require(t, err)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require(t, err)
	keys, state := t.TempDir(), t.TempDir()
	_, err = upgrade.GenerateKeys(keys)
	require(t, err)
	signer, err := upgrade.LoadPrivateKey(keys + "/release.key")
	require(t, err)
	hub := console.NewHub()
	api := func() *platform.API {
		return &platform.API{DB: f.Runtime, Signer: private, Consoles: hub, Upgrades: upgrade.Desk{Inbox: state + "/platform/upgrade", Report: state + "/platform/status", PublicKey: keys + "/release.pub"}}
	}
	client := authenticatedFaultHTTP(t, ctx, f.Runtime, api(), tenant, password)
	foreign := authenticatedFaultHTTP(t, ctx, f.Runtime, api(), other, password)

	path := filepath.Join(t.TempDir(), "agent.db")
	wal, err := agent.OpenWAL(path, tenant, identity.SensorID, identity.RegistrationID, 4<<20)
	require(t, err)
	defer wal.Close()
	collector := upgrade.Desk{Inbox: state + "/collector/upgrade", Report: state + "/collector/status", PublicKey: keys + "/release.pub"}
	wal.EnableUpgrades(collector)
	up, down := make(chan []byte), make(chan []byte)
	link, stop := context.WithCancel(ctx)
	defer stop()

	input := map[string]string{"version": "v1.1.0"}
	client.request("POST", "/upgrade/collectors/sensor_owned", "", input, nil, 409)
	client.request("PUT", "/upgrade/collectors/package", "", collectorPackage(t, "v1.1.0", nil), nil, 422)
	client.request("PUT", "/upgrade/collectors/package", "", collectorPackage(t, "v1.1.0", signer), nil, 200)
	client.request("POST", "/upgrade/collectors/sensor_owned", "", input, nil, 503)

	go func() {
		_ = console.Serve(link, consolePipe{link, up, down}, agent.ConsoleHandler(wal, public, path, nil))
	}()
	go func() { _ = hub.Serve(link, identity, consolePipe{link, down, up}) }()
	for hub.Tunnel(tenant, identity.SensorID) == nil && ctx.Err() == nil {
		time.Sleep(5 * time.Millisecond)
	}
	var listed struct {
		Enabled bool             `json:"enabled"`
		Package *upgrade.Summary `json:"package"`
	}
	client.request("GET", "/upgrade/collectors", "", nil, &listed, 200)
	if !listed.Enabled || listed.Package == nil || listed.Package.Version != "v1.1.0" {
		t.Fatal("平台没有保存采集器升级包", listed)
	}
	client.request("POST", "/upgrade/collectors/sensor_owned", "", map[string]string{"version": "v9.9.9"}, nil, 409)
	foreign.request("POST", "/upgrade/collectors/sensor_owned", "", input, nil, 404)

	var status struct {
		Pending bool             `json:"pending"`
		Package *upgrade.Summary `json:"package"`
	}
	client.request("POST", "/upgrade/collectors/sensor_owned", "", input, nil, 202)
	client.request("GET", "/sensors/sensor_owned/console/upgrade", "", nil, &status, 200)
	if !status.Pending || status.Package == nil || status.Package.Version != "v1.1.0" {
		t.Fatal("采集器没有收到升级请求", status)
	}
	raw, err := os.ReadFile(collector.Inbox + "/request.json")
	require(t, err)
	var request upgrade.Request
	require(t, json.Unmarshal(raw, &request))
	if request.Action != upgrade.ActionApply || request.Actor != "平台："+tenant {
		t.Fatal("升级请求没有记录实际操作人", request)
	}
	// 采集器只信任自己保存的公钥。平台换了签名来源时，采集器拒绝安装。
	untrusted := t.TempDir()
	_, err = upgrade.GenerateKeys(untrusted)
	require(t, err)
	if _, err := (upgrade.Desk{Inbox: t.TempDir(), Report: t.TempDir(), PublicKey: untrusted + "/release.pub"}).Receive(ctx, upgrade.ProductCollector, bytes.NewReader(collectorPackage(t, "v1.1.0", signer))); !errors.Is(err, upgrade.ErrSignature) {
		t.Fatal("采集器接受了其他来源签名的升级包", err)
	}
	// 请求被取走之前不能重复提交。
	client.request("POST", "/upgrade/collectors/sensor_owned", "", input, nil, 502)
	require(t, f.Runtime.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		var uploads, applies int
		if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE action='sensor.upgrade.upload'), count(*) FILTER (WHERE action='sensor.upgrade.apply' AND object_id='sensor_owned/v1.1.0') FROM operation_audits`).Scan(&uploads, &applies); err != nil {
			return err
		}
		if uploads != 2 || applies != 2 {
			t.Error("平台没有记录探针升级操作", uploads, applies)
		}
		return nil
	}))
}

// 升级失败或回退时由较新的程序退回结构，之后再次升级必须得到可用的数据库。
func TestDatabaseSchemaMovesBackAndForward(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	f := newIsolatedDatabase(t, ctx)
	latest, err := admin.Schema()
	require(t, err)
	tenant := store.RandomID("it_schema_")
	require(t, admin.Bootstrap(ctx, f.Owner, tenant, "迁移验收", tenant, store.Token(), "admin"))
	version := func() (out int64) {
		require(t, f.Owner.Pool.QueryRow(ctx, `SELECT version_id FROM goose_db_version ORDER BY id DESC LIMIT 1`).Scan(&out))
		return out
	}
	for _, target := range []int64{latest - 1, latest, latest - 3, latest} {
		require(t, admin.Migrate(ctx, f.OwnerDSN, target))
		if got := version(); target == latest && got != latest {
			t.Fatalf("迁移到 %d 后是 %d", target, got)
		}
		var kept int
		require(t, f.Owner.Pool.QueryRow(ctx, `SELECT count(*) FROM tenants WHERE id=$1`, tenant).Scan(&kept))
		if kept != 1 {
			t.Fatalf("调整到 %d 时丢失了业务数据", target)
		}
	}
	for _, target := range []int64{0, latest + 1} {
		if admin.Migrate(ctx, f.OwnerDSN, target) == nil {
			t.Errorf("接受了超出范围的编号 %d", target)
		}
	}
	// 重新升级后要更新运行账号的授权，否则新表不能访问。
	config, err := pgx.ParseConfig(f.RuntimeDSN)
	require(t, err)
	require(t, admin.CreateRuntimeRole(ctx, f.Owner, config.Password))
	require(t, f.Runtime.VerifyRuntimeRole(ctx))
	require(t, f.Runtime.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		var count int
		return tx.QueryRow(ctx, `SELECT count(*) FROM analysis_attachments`).Scan(&count)
	}))
	// 较旧的程序遇到较新的结构时必须拒绝，而不是按自己的认识改动。
	_, err = f.Owner.Pool.Exec(ctx, `INSERT INTO goose_db_version(version_id,is_applied) VALUES($1,true)`, latest+1)
	require(t, err)
	if admin.Migrate(ctx, f.OwnerDSN, latest) == nil {
		t.Error("旧程序不应处理更新的数据库结构")
	}
}

// 断电后恢复升级时数据库往往还在启动，需要等待；账号不对则立即说明。
func TestMigrationWaitsForStartingDatabase(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := newIsolatedDatabase(t, ctx)
	require(t, admin.WaitDatabase(ctx, f.OwnerDSN, 10*time.Second))
	started := time.Now()
	if admin.WaitDatabase(ctx, "postgres://owner:x@127.0.0.1:1/starbeacon?sslmode=disable", 3*time.Second) == nil || time.Since(started) < 2*time.Second {
		t.Error("数据库没有启动时应等待到期限")
	}
	started = time.Now()
	if admin.WaitDatabase(ctx, testDatabaseURL(t, f.OwnerDSN, "", "starbeacon_owner", "wrong-password"), 30*time.Second) == nil || time.Since(started) > 10*time.Second {
		t.Error("密码不对时应立即返回")
	}
}
