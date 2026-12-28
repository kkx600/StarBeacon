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
	"github.com/kkx600/StarBeacon/internal/enginehealth"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/rollout"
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

// 主机上的升级服务由用例扮演：取走请求，核对后写出结果。
type upgradeHost struct {
	t    *testing.T
	desk upgrade.Desk
}

func (h upgradeHost) take(ctx context.Context, action string) upgrade.Request {
	h.t.Helper()
	var request upgrade.Request
	eventually(h.t, ctx, "采集器没有收到"+action+"请求", func() bool {
		raw, err := os.ReadFile(h.desk.Inbox + "/request.json")
		return err == nil && json.Unmarshal(raw, &request) == nil
	})
	if request.Action != action {
		h.t.Fatal("采集器收到的操作不符", request)
	}
	return request
}

func (h upgradeHost) finish(request upgrade.Request, state upgrade.State, phase, message string) {
	h.t.Helper()
	now := time.Now().UTC()
	state.SchemaVersion, state.Product, state.Mode = 1, upgrade.ProductCollector, upgrade.ModeSystemd
	state.History = []upgrade.Operation{{ID: request.ID, Kind: request.Action, Phase: phase, Message: message, Started: now, Finished: &now}}
	require(h.t, upgrade.Publish(h.desk.Report, state))
	require(h.t, os.Remove(h.desk.Inbox+"/request.json"))
}

// 平台转交升级包并按批次推进，采集器用自己保存的公钥再次核对。异常的采集器回到原版本，后续批次不再开始。
func TestUpgradeRolloutObservesCanaryRevertsAnomalyAndStopsLaterBatches(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	f := newIsolatedDatabase(t, ctx)
	tenant, other, password := store.RandomID("it_upgrade_"), store.RandomID("it_upgrade_b_"), store.Token()
	for _, name := range []string{tenant, other} {
		require(t, admin.Bootstrap(ctx, f.Owner, name, "升级验收", name, password, "admin"))
	}
	identity := transport.SensorIdentity{TenantID: tenant, SensorID: "sensor_owned", RegistrationID: "registration_1"}
	exec := func(sql string, arguments ...any) {
		t.Helper()
		_, err := f.Owner.Pool.Exec(ctx, sql, append([]any{tenant}, arguments...)...)
		require(t, err)
	}
	for id, registration := range map[string]string{"sensor_owned": identity.RegistrationID, "sensor_remote": "registration_2"} {
		exec(`INSERT INTO sensors(tenant_id,id,name,registration_id,active,last_seen,health) VALUES($1,$2,$2,$3,true,now(),'{"version":"v1.0.0"}')`, id, registration)
	}
	// beat 写入一次心跳。engine 为假时检测引擎异常。
	beat := func(version string, engine bool) {
		t.Helper()
		health := model.HostHealth{Version: version, ObservedAt: time.Now().UTC(), EngineHealth: &enginehealth.Report{SchemaVersion: enginehealth.Schema, State: "observed"}}
		if !engine {
			health.EngineHealth.State = "unavailable"
		}
		raw, err := json.Marshal(health)
		require(t, err)
		exec(`UPDATE sensors SET health=$2,last_seen=now() WHERE tenant_id=$1 AND id='sensor_owned'`, raw)
	}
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
	host := upgradeHost{t, upgrade.Desk{Inbox: state + "/collector/upgrade", Report: state + "/collector/status", PublicKey: keys + "/release.pub"}}
	wal.EnableUpgrades(host.desk)
	up, down := make(chan []byte), make(chan []byte)
	link, stop := context.WithCancel(ctx)
	defer stop()

	input := rollout.UpgradeCreate{ID: "upgrade_first", Spec: rollout.UpgradeSpec{Name: "升级到 v1.1.0", Product: rollout.ProductCollector, Version: "v1.1.0", Sensors: []string{"sensor_owned", "sensor_remote"}, AutoRollback: true,
		Schedule: rollout.Schedule{CanaryCount: 1, BatchSize: 1, ObservationSeconds: 30, TimeoutSeconds: 3600}}}
	client.request("POST", "/upgrade-rollouts", "", input, nil, 409)
	client.request("PUT", "/upgrade/collectors/package", "", collectorPackage(t, "v1.1.0", nil), nil, 422)
	client.request("PUT", "/upgrade/collectors/package", "", collectorPackage(t, "v1.1.0", signer), nil, 200)
	foreign.request("POST", "/upgrade-rollouts", "", input, nil, 404)
	wrong := input
	wrong.Spec.Version = "v9.9.9"
	client.request("POST", "/upgrade-rollouts", "", wrong, nil, 409)

	go func() {
		_ = console.Serve(link, consolePipe{link, up, down}, agent.ConsoleHandler(wal, public, path, nil))
	}()
	go func() { _ = hub.Serve(link, identity, consolePipe{link, down, up}) }()
	eventually(t, ctx, "管理通道没有建立", func() bool { return hub.Tunnel(tenant, identity.SensorID) != nil })
	beat("v1.0.0", true)
	client.request("POST", "/upgrade-rollouts", "", input, nil, 200)
	client.request("POST", "/upgrade-rollouts", "", input, nil, 200)
	repeated := input
	repeated.ID = "upgrade_overlap"
	client.request("POST", "/upgrade-rollouts", "", repeated, nil, 409)
	foreign.request("GET", "/upgrade-rollouts/upgrade_first", "", nil, nil, 404)
	run, halt := context.WithCancel(ctx)
	defer halt()
	go api().RunUpgradeRollouts(run, 50*time.Millisecond)
	detail := func(id string) (out rollout.Upgrade) {
		t.Helper()
		client.request("GET", "/upgrade-rollouts/"+id, "", nil, &out, 200)
		return out
	}
	// hurry 让调度立即再次核对，并把计时起点提前。
	hurry := func(assignment string) {
		t.Helper()
		if assignment != "" {
			exec(assignment)
		}
		exec(`UPDATE upgrade_rollouts SET next_at=now() WHERE tenant_id=$1 AND finished_at IS NULL`)
	}
	reach := func(id string, problem string, done func(rollout.Upgrade) bool) rollout.Upgrade {
		t.Helper()
		var out rollout.Upgrade
		eventually(t, ctx, problem, func() bool { hurry(""); out = detail(id); return done(out) })
		return out
	}

	request := host.take(ctx, upgrade.ActionApply)
	if request.Actor != "平台："+tenant || !strings.HasPrefix(request.ID, "upgrade_") {
		t.Fatal("升级请求没有记录实际操作人", request)
	}
	if summary, err := host.desk.Uploaded(); err != nil || summary.Version != "v1.1.0" {
		t.Fatal("采集器没有收到升级包", err)
	}
	if current := detail("upgrade_first"); current.Targets[1].State != "queued" {
		t.Fatal("首批完成之前开始了后续批次", current.Targets)
	}
	upgraded := upgrade.State{Current: &upgrade.Release{Version: "v1.1.0"}, Previous: &upgrade.Release{Version: "v1.0.0"}}
	host.finish(request, upgraded, upgrade.PhaseDone, "")
	reach("upgrade_first", "没有读到升级结果", func(u rollout.Upgrade) bool { return u.Targets[0].State == "observing" })
	if current := detail("upgrade_first"); current.State != "running" || current.ObservationStartedAt != nil {
		t.Fatal("没有新心跳时开始了观察", current)
	}
	beat("v1.1.0", true)
	reach("upgrade_first", "没有开始观察", func(u rollout.Upgrade) bool { return u.State == "observing" })
	hurry(`UPDATE upgrade_rollouts SET observation_started_at=now()-interval '31 seconds' WHERE tenant_id=$1`)
	reach("upgrade_first", "观察通过后没有进入下一批", func(u rollout.Upgrade) bool { return u.CurrentBatch == 1 && u.Targets[1].State == "active" })
	hurry(`UPDATE upgrade_rollout_targets SET step_at=now()-interval '3 minutes' WHERE tenant_id=$1 AND state='active'`)
	first := reach("upgrade_first", "没有通道的采集器没有结束", func(u rollout.Upgrade) bool { return u.FinishedAt != nil })
	if first.State != "blocked" || first.Targets[0].State != "succeeded" || first.Targets[1].Code != "console_disconnected" {
		t.Fatal("升级结论不符", first)
	}

	// 升级后检测引擎异常：只有这一台回到原版本，其余目标不再开始。
	beat("v1.0.0", true)
	exec(`UPDATE sensors SET health='{"version":"v1.0.0"}' WHERE tenant_id=$1 AND id='sensor_remote'`)
	second := input
	second.ID = "upgrade_second"
	client.request("POST", "/upgrade-rollouts", "", second, nil, 200)
	host.finish(host.take(ctx, upgrade.ActionApply), upgraded, upgrade.PhaseDone, "")
	reach("upgrade_second", "没有读到升级结果", func(u rollout.Upgrade) bool { return u.Targets[0].State == "observing" })
	beat("v1.1.0", false)
	eventually(t, ctx, "没有记录异常", func() bool {
		hurry("")
		var anomaly string
		require(t, f.Owner.Pool.QueryRow(ctx, `SELECT anomaly FROM upgrade_rollout_targets WHERE tenant_id=$1 AND rollout_id='upgrade_second' AND ordinal=0`, tenant).Scan(&anomaly))
		return anomaly == "engine_health_failed"
	})
	if current := detail("upgrade_second"); current.Targets[0].State != "observing" {
		t.Fatal("短暂异常立即触发了回退", current.Targets[0])
	}
	hurry(`UPDATE upgrade_rollout_targets SET anomaly_since=now()-interval '2 minutes' WHERE tenant_id=$1 AND anomaly<>''`)
	host.finish(host.take(ctx, upgrade.ActionRollback), upgrade.State{Current: &upgrade.Release{Version: "v1.0.0"}}, upgrade.PhaseDone, "")
	reverted := reach("upgrade_second", "回退没有完成", func(u rollout.Upgrade) bool { return u.FinishedAt != nil })
	if reverted.State != "blocked" || reverted.Code != "target_anomaly" || reverted.Targets[0].State != "reverted" || reverted.Targets[0].Code != "engine_health_failed" || reverted.Targets[1].State != "stopped" {
		t.Fatal("异常处理不符", reverted)
	}

	// 检测引擎升级使用同一套编排。采集器自行还原时如实记录原因，管理员停止后不再开始新的目标。
	beat("v1.1.0", true)
	engine := input
	engine.ID, engine.Spec.Product, engine.Spec.Version = "upgrade_engine", rollout.ProductEngine, ""
	client.request("POST", "/upgrade-rollouts", "", engine, nil, 200)
	request = host.take(ctx, upgrade.ActionEngine)
	client.request("POST", "/upgrade-rollouts/upgrade_engine/stop", "", rollout.Stop{Reason: "改到维护窗口"}, nil, 200)
	client.request("POST", "/upgrade-rollouts/upgrade_engine/stop", "", rollout.Stop{Reason: "改到维护窗口"}, nil, 200)
	client.request("POST", "/upgrade-rollouts/upgrade_engine/stop", "", rollout.Stop{Reason: "其他原因"}, nil, 409)
	if current := detail("upgrade_engine"); current.FinishedAt != nil {
		t.Fatal("正在升级的采集器还没有结果就结束了", current)
	}
	host.finish(request, upgraded, upgrade.PhaseRestored, "检测引擎 8.0.10 没有开始检测")
	stopped := reach("upgrade_engine", "停止没有完成", func(u rollout.Upgrade) bool { return u.FinishedAt != nil })
	if stopped.State != "stopped" || stopped.Targets[0].State != "failed" || !strings.Contains(stopped.Targets[0].Message, "没有开始检测") || stopped.Targets[1].State != "stopped" {
		t.Fatal("停止后的记录不符", stopped)
	}

	var page store.UpgradeRolloutPage
	client.request("GET", "/upgrade-rollouts?limit=10", "", nil, &page, 200)
	if len(page.Items) != 3 || page.Items[0].ID != "upgrade_engine" || page.Items[2].ID != "upgrade_first" || page.NextCursor != "" {
		t.Fatal("升级记录没有按时间倒序", page)
	}
	require(t, f.Runtime.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		var uploads, created, notices int
		if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE action='sensor.upgrade.upload'), count(*) FILTER (WHERE action='sensor.upgrade.rollout.create'),
			(SELECT count(*) FROM response_notification_outbox WHERE object_id IN ('upgrade_first','upgrade_second')) FROM operation_audits`).Scan(&uploads, &created, &notices); err != nil {
			return err
		}
		if uploads != 2 || created != 3 || notices != 2 {
			t.Error("审计或通知数量不符", uploads, created, notices)
		}
		return nil
	}))
	// 采集器只信任自己保存的公钥。平台换了签名来源时，采集器拒绝安装。
	untrusted := t.TempDir()
	_, err = upgrade.GenerateKeys(untrusted)
	require(t, err)
	if _, err := (upgrade.Desk{Inbox: t.TempDir(), Report: t.TempDir(), PublicKey: untrusted + "/release.pub"}).Receive(ctx, upgrade.ProductCollector, bytes.NewReader(collectorPackage(t, "v1.1.0", signer))); !errors.Is(err, upgrade.ErrSignature) {
		t.Fatal("采集器接受了其他来源签名的升级包", err)
	}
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
