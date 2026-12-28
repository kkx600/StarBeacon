//go:build integration

package integration

import (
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
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/platform"
	responseapi "github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/secrets"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/transport"
)

// deviceExecutor 是一台实际运行联动服务的采集器，经管理通道接收配置，执行平台签名的任务。
type deviceExecutor struct {
	t       *testing.T
	db      *store.Postgres
	id      transport.SensorIdentity
	service *agent.ResponseService
	public  ed25519.PublicKey
}

func startDeviceExecutor(t *testing.T, ctx context.Context, db *store.Postgres, hub *console.Hub, id transport.SensorIdentity, public ed25519.PublicKey) *deviceExecutor {
	t.Helper()
	directory := t.TempDir()
	wal, err := agent.OpenWAL(filepath.Join(directory, "agent.db"), id.TenantID, id.SensorID, id.RegistrationID, 4<<20)
	require(t, err)
	t.Cleanup(func() { _ = wal.Close() })
	service, err := agent.NewResponseService(wal, "", "127.0.0.9:443")
	require(t, err)
	require(t, service.EnableManaged(filepath.Join(directory, "response-devices")))
	wal.EnableManagedDevices(service)
	go func() { _ = service.Run(ctx) }()
	up, down := make(chan []byte), make(chan []byte)
	go func() {
		_ = console.Serve(ctx, consolePipe{ctx, up, down}, agent.ConsoleHandler(wal, public, filepath.Join(directory, "agent.db"), nil))
	}()
	go func() { _ = hub.Serve(ctx, id, consolePipe{ctx, down, up}) }()
	return &deviceExecutor{t: t, db: db, id: id, service: service, public: public}
}

func (e *deviceExecutor) beat(ctx context.Context) {
	e.t.Helper()
	require(e.t, e.db.Heartbeat(ctx, e.id, model.HostHealth{ObservedAt: time.Now().UTC(), CommandSignerSHA256: control.Digest(e.public),
		TaskCapabilities: []string{"response.block", "response.read", "response.revoke"}, ResponseConnectors: e.service.Health(), ResponseManaged: e.service.ManagedStatus()}))
}

// work 取得并执行一项任务，返回签名命令中的动作。
func (e *deviceExecutor) work(ctx context.Context) responseapi.Action {
	e.t.Helper()
	task, err := e.db.NextTask(ctx, e.id)
	require(e.t, err)
	if task == nil {
		e.t.Fatal("没有收到任务", e.id.SensorID)
	}
	c, err := control.Decode(task.Command, task.Signature, e.public, e.id.TenantID, e.id.SensorID, e.id.RegistrationID, time.Now())
	require(e.t, err)
	started := time.Now().UTC()
	raw, code, err := e.service.Execute(ctx, c)
	require(e.t, err)
	finished := time.Now().UTC()
	require(e.t, e.db.SaveReceipt(ctx, e.id, control.Receipt{CommandID: c.ID, CommandSHA256: control.Digest(task.Command), State: "succeeded", Code: code, Result: raw, StartedAt: started, FinishedAt: &finished}))
	action, err := responseapi.ReadAction(c.Payload)
	require(e.t, err)
	return action
}

// 设备由平台集中配置。主执行采集器离线后由备用采集器接管，并能解除对方建立的封禁。
func TestManagedResponseDeviceSyncsFailsOverAndReleasesPreviousLease(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	f := newIsolatedDatabase(t, ctx)
	tenant, other, password := store.RandomID("it_device_"), store.RandomID("it_device_b_"), store.Token()
	for _, name := range []string{tenant, other} {
		require(t, admin.Bootstrap(ctx, f.Owner, name, "设备验收", name, password, "admin"))
	}
	exec := func(sql string, arguments ...any) {
		t.Helper()
		_, err := f.Owner.Pool.Exec(ctx, sql, append([]any{tenant}, arguments...)...)
		require(t, err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require(t, err)
	vault, err := secrets.New(store.Token())
	require(t, err)
	hub := console.NewHub()
	var executors []*deviceExecutor
	for _, sensor := range []string{"sensor_main", "sensor_backup"} {
		id := transport.SensorIdentity{TenantID: tenant, SensorID: sensor, RegistrationID: "registration_" + sensor}
		exec(`INSERT INTO sensors(tenant_id,id,name,registration_id,active) VALUES($1,$2,$2,$3,true)`, id.SensorID, id.RegistrationID)
		executors = append(executors, startDeviceExecutor(t, ctx, f.Runtime, hub, id, public))
	}
	primary, backup := executors[0], executors[1]
	api := func() *platform.API {
		return &platform.API{DB: f.Runtime, Signer: private, Consoles: hub, Vault: vault}
	}
	client := authenticatedFaultHTTP(t, ctx, f.Runtime, api(), tenant, password)
	foreign := authenticatedFaultHTTP(t, ctx, f.Runtime, api(), other, password)
	go api().RunResponseDevices(ctx, 50*time.Millisecond)

	device := newGenericHTTPDevice(t, t.TempDir())
	ca, err := os.ReadFile(device.config.CAFile)
	require(t, err)
	token, err := os.ReadFile(device.config.TokenFile)
	require(t, err)
	change := store.ResponseDeviceChange{Name: "边界防火墙", Executors: []string{"sensor_main", "sensor_backup"}, Secrets: map[string]string{"token": string(token)},
		Device: responseapi.ManagedDevice{ID: "firewall_edge", DeviceID: "device_protocol", DeviceVersion: "protocol-fixture/1", Origin: device.config.Origin, CA: string(ca), AllowedTargets: []string{"198.51.100.0/24"}, ProtectedTargets: []string{"198.51.100.1/32"}, MaxTTLSeconds: 3600}}
	for name, broken := range map[string]func(*store.ResponseDeviceChange){
		"域名地址": func(c *store.ResponseDeviceChange) { c.Device.Origin = "https://firewall.example" }, "缺少证书": func(c *store.ResponseDeviceChange) { c.Device.CA = "" },
		"缺少凭据": func(c *store.ResponseDeviceChange) { c.Secrets = map[string]string{"token": ""} }, "没有执行采集器": func(c *store.ResponseDeviceChange) { c.Executors = nil },
	} {
		bad := change
		broken(&bad)
		t.Log(name)
		client.request("POST", "/response-devices", "", bad, nil, 400)
	}
	foreign.request("POST", "/response-devices", "", change, nil, 404)
	var saved store.ResponseDevice
	client.request("POST", "/response-devices", "", change, &saved, 200)
	client.request("POST", "/response-devices", "", change, nil, 409)
	raw, err := json.Marshal(saved)
	require(t, err)
	if saved.Revision != 1 || saved.ActiveSensor != "sensor_main" || strings.Contains(string(raw), string(token)) || len(saved.SecretNames) != 1 {
		t.Fatal("保存结果不符，或返回了凭据", string(raw))
	}

	listing := func() store.ResponseDevice {
		t.Helper()
		var out struct {
			Items []store.ResponseDevice `json:"items"`
		}
		client.request("GET", "/response-devices", "", nil, &out, 200)
		if len(out.Items) != 1 {
			t.Fatal("设备目录不符", out)
		}
		return out.Items[0]
	}
	ready := func(executor *deviceExecutor, revision int64) {
		t.Helper()
		eventually(t, ctx, executor.id.SensorID+" 没有应用设备配置", func() bool {
			executor.beat(ctx)
			health := executor.service.Health()
			return executor.service.ManagedStatus().Revisions["firewall_edge"] == revision && len(health) == 1 && health[0].Ready(time.Now()) && health[0].ConfigSHA256 == saved.Device.SHA256()
		})
		// 平台读取的是心跳中的状态。
		executor.beat(ctx)
	}
	ready(primary, 1)
	ready(backup, 1)
	if current := listing(); current.Executors[0].State != "ready" || !current.Executors[0].Active || current.Executors[1].State != "ready" || current.Executors[1].Active {
		t.Fatal("执行采集器状态不符", current.Executors)
	}

	block := func(target, key string) string {
		t.Helper()
		var out struct {
			ID string `json:"id"`
		}
		client.request("POST", "/sensors/sensor_main/response-tasks", key, responseapi.Request{Kind: "response.block", Intent: responseapi.Intent{ConnectorID: "firewall_edge", ConfigSHA256: saved.Device.SHA256(), TargetIP: target, TTLSeconds: 600, Reason: "人工确认"}}, &out, 202)
		return out.ID
	}
	first := block("198.51.100.20", "block_first_request")
	if action := primary.work(ctx); action.LeaseID != first || action.TakenOver() || device.writes != 1 {
		t.Fatal("首选采集器没有执行封禁", action)
	}
	// 有生效中的处置时不能更换地址，更换凭据不受影响。
	moved := change
	moved.ExpectedRevision, moved.Device.MaxTTLSeconds = 1, 1800
	client.request("POST", "/response-devices", "", moved, nil, 409)
	client.request("DELETE", "/response-devices/firewall_edge?revision=1", "", nil, nil, 409)
	rotated := change
	rotated.ExpectedRevision, rotated.Name, rotated.Secrets = 1, "边界防火墙（主备）", map[string]string{"token": ""}
	client.request("POST", "/response-devices", "", rotated, &saved, 200)
	exec(`UPDATE response_device_executors SET synced_at=NULL WHERE tenant_id=$1`)
	ready(primary, 2)
	ready(backup, 2)

	// 首选采集器离线。宽限期内不换台，之后由备用采集器接管。
	exec(`UPDATE sensors SET last_seen=now()-interval '2 minutes' WHERE tenant_id=$1 AND id='sensor_main'`)
	unready := func() (at *time.Time) {
		require(t, f.Owner.Pool.QueryRow(ctx, `SELECT unready_since FROM response_devices WHERE tenant_id=$1`, tenant).Scan(&at))
		return at
	}
	eventually(t, ctx, "没有发现首选采集器离线", func() bool { backup.beat(ctx); return unready() != nil })
	if current := listing(); current.ActiveSensor != "sensor_main" {
		t.Fatal("宽限期内换了执行采集器", current)
	}
	// 已投递、没有回执的任务到期之前不能换台，否则两台采集器可能同时写设备。
	exec(`INSERT INTO sensor_tasks(tenant_id,id,sensor_id,registration_id,kind,idempotency_key,request_sha256,command,signature,command_sha256,created_by,expires_at,retain_until,state,delivery_count)
		SELECT tenant_id,'task_inflight',sensor_id,registration_id,kind,'inflight_request',request_sha256,command,signature,command_sha256,created_by,now()+interval '30 seconds',retain_until,'delivered',1 FROM sensor_tasks WHERE tenant_id=$1 AND id=$2`, first)
	exec(`UPDATE response_devices SET unready_since=now()-interval '2 minutes' WHERE tenant_id=$1`)
	require(t, f.Runtime.SweepResponseExecutors(ctx, tenant))
	if current := listing(); current.ActiveSensor != "sensor_main" {
		t.Fatal("原采集器还有未到期的任务时换了台", current)
	}
	exec(`UPDATE sensor_tasks SET expires_at=now()-interval '2 minutes',state='unknown' WHERE tenant_id=$1 AND id='task_inflight'`)
	eventually(t, ctx, "备用采集器没有接管", func() bool { backup.beat(ctx); return listing().ActiveSensor == "sensor_backup" })
	if current := listing(); current.SwitchReason != "原执行采集器离线" {
		t.Fatal("没有说明换台原因", current)
	}

	// 页面仍按原采集器提交，实际由备用采集器解除对方建立的封禁，并执行新的封禁。
	exec(`DELETE FROM sensor_tasks WHERE tenant_id=$1 AND id='task_inflight'`)
	client.request("POST", "/sensors/sensor_main/response-tasks", "revoke_first_request", responseapi.Request{Kind: "response.revoke", Intent: responseapi.Intent{ConnectorID: "firewall_edge", ConfigSHA256: saved.Device.SHA256(), OriginalTaskID: first, Reason: "误报"}}, nil, 202)
	if action := backup.work(ctx); action.LeaseID != first || action.OriginSensorID != "sensor_main" || device.leases[first].State != "revoked" || device.deletes != 1 {
		t.Fatal("接管后没有解除原封禁", action, device.leases[first])
	}
	backup.beat(ctx)
	second := block("198.51.100.21", "block_second_request")
	if action := backup.work(ctx); action.LeaseID != second || action.TakenOver() || device.writes != 2 {
		t.Fatal("接管后没有执行新的封禁", action)
	}

	require(t, f.Runtime.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		var audits, notices int
		if err := tx.QueryRow(ctx, `SELECT count(*),(SELECT count(*) FROM response_notification_outbox WHERE kind='executor_switched') FROM operation_audits WHERE action='response.device.takeover'`).Scan(&audits, &notices); err != nil {
			return err
		}
		if audits != 1 || notices != 1 {
			t.Error("换台没有审计或通知", audits, notices)
		}
		return nil
	}))

	// 原采集器恢复后不自动换回，由管理员在任务结束后切换。
	ready(primary, 2)
	if current := listing(); current.ActiveSensor != "sensor_backup" || current.Executors[0].State != "ready" {
		t.Fatal("恢复后的状态不符", current)
	}
	client.request("POST", "/response-devices/firewall_edge/switch", "", map[string]string{"sensor_id": "sensor_other"}, nil, 409)
	client.request("POST", "/response-devices/firewall_edge/switch", "", map[string]string{"sensor_id": "sensor_main"}, &saved, 200)
	if saved.ActiveSensor != "sensor_main" || saved.SwitchReason != "管理员切换" {
		t.Fatal("没有切换到选定的采集器", saved)
	}
	primary.beat(ctx)
	client.request("POST", "/sensors/sensor_backup/response-tasks", "revoke_second_request", responseapi.Request{Kind: "response.revoke", Intent: responseapi.Intent{ConnectorID: "firewall_edge", ConfigSHA256: saved.Device.SHA256(), OriginalTaskID: second, Reason: "处置结束"}}, nil, 202)
	if action := primary.work(ctx); action.OriginSensorID != "sensor_backup" || device.leases[second].State != "revoked" {
		t.Fatal("切换后没有解除备用采集器建立的封禁", action)
	}

	foreign.request("DELETE", "/response-devices/firewall_edge?revision=2", "", nil, nil, 404)
	client.request("DELETE", "/response-devices/firewall_edge?revision=1", "", nil, nil, 409)
	client.request("DELETE", "/response-devices/firewall_edge?revision=2", "", nil, nil, 204)
	for _, executor := range executors {
		eventually(t, ctx, "删除后采集器仍保留设备", func() bool {
			executor.beat(ctx)
			return len(executor.service.ManagedStatus().Revisions) == 0 && len(executor.service.Health()) == 0
		})
	}
	var kept string
	require(t, f.Owner.Pool.QueryRow(ctx, `SELECT secrets FROM response_devices WHERE tenant_id=$1`, tenant).Scan(&kept))
	if kept != "" {
		t.Fatal("删除设备后仍保留凭据")
	}
	if _, err := f.Runtime.SwitchResponseExecutor(ctx, model.Principal{TenantID: tenant, ID: "user_absent", Role: "admin"}, "firewall_edge", "sensor_main", "request"); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("不存在的账号可以切换执行采集器", err)
	}
}
