//go:build integration

package integration

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/agent"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/inventory"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/transport"
)

func saveIsolationAsset(t *testing.T, ctx context.Context, db *isolatedDatabase, u model.Principal, id, address, criticality string, revision int64, binding *inventory.EDRBinding) inventory.Record {
	t.Helper()
	raw, err := json.Marshal(inventory.Asset{Name: id, NetworkDomain: "验收", Criticality: criticality, Active: true,
		Interfaces: []inventory.Interface{{Name: "eth0", IPs: []string{address}}}, EDR: binding})
	require(t, err)
	out, err := db.Runtime.SaveInventory(ctx, u, "assets", id, revision, raw, "验收终端绑定")
	require(t, err)
	return out
}

func checkProductionIsolation(t *testing.T, db *isolatedDatabase, u model.Principal, password string, signer ed25519.PrivateKey, plugins *agent.PluginService, wal *agent.WAL) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	pub := signer.Public().(ed25519.PublicKey)
	live, err := agent.NewResponseService(wal, "", "127.0.0.1:443", "192.0.2.25:443")
	require(t, err)
	defer live.Close()
	live.Plugins = plugins
	engine := &agent.Engine{WAL: wal, Plugins: plugins, Response: live}
	manager, err := agent.NewTaskManager(wal, pub, engine)
	require(t, err)
	running, stop := context.WithCancel(ctx)
	managerDone := make(chan error, 1)
	go func() { managerDone <- manager.Run(running) }()
	defer func() {
		stop()
		require(t, <-managerDone)
	}()
	identity := transport.SensorIdentity{TenantID: u.TenantID, SensorID: wal.SensorID, RegistrationID: wal.RegistrationID}
	refresh := func() response.Health {
		t.Helper()
		// 每次需要刷新心跳时启动一轮真实设备检查，保留脚本请求预算供本轮动作使用。
		start := time.Now()
		probe, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { done <- live.Run(probe) }()
		defer func() {
			cancel()
			require(t, <-done)
		}()
		limit := start.Add(7 * time.Second)
		for ctx.Err() == nil && time.Now().Before(limit) {
			connectors := live.Health()
			now := time.Now().UTC()
			if len(connectors) == 1 && connectors[0].ObservedAt.After(start) && connectors[0].Ready(now) && connectors[0].Supports(response.IsolateKind) {
				raw, err := json.Marshal(model.HostHealth{ObservedAt: now, CommandSignerSHA256: control.Digest(pub),
					TaskCapabilities: engine.Capabilities(), ResponseConnectors: connectors})
				require(t, err)
				require(t, db.Owner.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
					_, err := tx.Exec(ctx, `INSERT INTO sensors(tenant_id,id,name,registration_id,active,last_seen,health)
						VALUES($1,$2,'受控 EDR 夹具',$3,true,now(),$4)
						ON CONFLICT (tenant_id,id) DO UPDATE SET last_seen=now(),health=EXCLUDED.health`,
						u.TenantID, identity.SensorID, identity.RegistrationID, raw)
					return err
				}))
				return connectors[0]
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("已批准的 EDR 脚本未声明生产隔离能力")
		return response.Health{}
	}
	connector := refresh()
	binding := inventory.EDRBinding{SensorID: identity.SensorID, RegistrationID: identity.RegistrationID,
		ConnectorID: connector.ConnectorID, ConfigSHA256: connector.ConfigSHA256, DeviceID: connector.DeviceID, HostID: "terminal_owned"}
	asset := saveIsolationAsset(t, ctx, db, u, "asset_isolated", "192.0.2.20", "normal", 0, &binding)
	protected := binding
	protected.HostID, protected.Protected = "terminal_platform_protected", true
	protectedAsset := saveIsolationAsset(t, ctx, db, u, "asset_protected", "192.0.2.21", "normal", 0, &protected)
	protected.HostID, protected.Protected = "terminal_protected", false
	localAsset := saveIsolationAsset(t, ctx, db, u, "asset_local_guard", "192.0.2.22", "normal", 0, &protected)
	management := binding
	management.HostID = "terminal_management"
	managementAsset := saveIsolationAsset(t, ctx, db, u, "asset_management", "192.0.2.25", "normal", 0, &management)
	api := authenticatedFaultHTTP(t, ctx, db.Runtime, &platform.API{DB: db.Runtime, Signer: signer}, u.Username, password)
	path := "/sensors/" + identity.SensorID + "/response-tasks"
	var devices store.ResponseConnectorPage
	api.request("GET", "/response-connectors?status=ready&limit=10", "", nil, &devices, 200)
	if len(devices.Items) != 1 || !devices.Items[0].TaskSupported || !devices.Items[0].IsolationSupported {
		t.Fatal("设备目录未独立发布已核验的封禁与隔离能力", devices)
	}
	body := response.Request{Kind: response.IsolateKind, Confirmed: true, Intent: response.Intent{ConnectorID: binding.ConnectorID,
		ConfigSHA256: binding.ConfigSHA256, Asset: &response.AssetRef{AssetID: asset.ID, AssetRevision: asset.Revision},
		TTLSeconds: 30, Reason: "核对受控终端的生产租约"}}
	send := func(key string, request response.Request) string {
		t.Helper()
		var result map[string]string
		api.request("POST", path, key, request, &result, 202)
		return result["id"]
	}
	var latest *store.TaskDelivery
	execute := func(id string) control.Receipt {
		t.Helper()
		pending, err := db.Runtime.NextTask(ctx, identity)
		require(t, err)
		if pending == nil || pending.ID != id {
			t.Fatal("未投递预期的签名终端任务", id, pending)
		}
		latest = pending
		require(t, manager.Accept(pending.Command, pending.Signature))
		receipt := waitPluginReceipt(t, ctx, manager, id)
		require(t, db.Runtime.SaveReceipt(ctx, identity, receipt))
		return receipt
	}
	observe := func(id, kind, original, state string) response.Action {
		t.Helper()
		receipt := execute(id)
		var task store.SensorTask
		api.request("GET", "/response-actions/"+id, "", nil, &task, 200)
		action := task.ResponseAction
		if receipt.State != "succeeded" || action == nil || action.Host == nil || action.Host.AssetRef != *body.Asset ||
			action.Host.HostID != binding.HostID || len(action.Host.Addresses) != 1 || action.Host.Addresses[0] != "192.0.2.20" ||
			action.LeaseID != original || action.ExpiresAt.Sub(action.RequestedAt) != 30*time.Second {
			t.Fatal("终端任务未固定原绑定、所有者与租约", task.Kind, task.State, action, receipt.State, receipt.Code)
		}
		result, err := response.ReadResult(receipt.Result, *action, kind, *receipt.FinishedAt)
		require(t, err)
		if result.Observation.State != state || result.Observation.HostID != binding.HostID || result.Effect != "not_observed" {
			t.Fatal("设备独立回读与原签名内容不符", result)
		}
		return *action
	}
	follow := func(kind, original string) response.Request {
		return response.Request{Kind: kind, Intent: response.Intent{ConnectorID: binding.ConnectorID,
			ConfigSHA256: binding.ConfigSHA256, OriginalTaskID: original, Reason: "跟踪原隔离租约"}}
	}
	unconfirmed := body
	unconfirmed.Confirmed = false
	api.request("POST", path, "isolate_no_confirmation", unconfirmed, nil, 400)
	guarded := body
	guarded.Asset = &response.AssetRef{AssetID: protectedAsset.ID, AssetRevision: protectedAsset.Revision}
	api.request("POST", path, "isolate_platform_protected", guarded, nil, 409)
	guarded.Asset = &response.AssetRef{AssetID: localAsset.ID, AssetRevision: localAsset.Revision}
	denied := execute(send("isolate_local_protected", guarded))
	if denied.State != "failed" || denied.Code != "response_scope_invalid" {
		t.Fatal("采集器未拒绝本地保护终端", denied)
	}
	guarded.Asset = &response.AssetRef{AssetID: managementAsset.ID, AssetRevision: managementAsset.Revision}
	denied = execute(send("isolate_management_guard", guarded))
	if denied.State != "failed" || denied.Code != "response_scope_invalid" {
		t.Fatal("资产的地址命中采集器管理通道仍允许隔离", denied.State, denied.Code)
	}
	original := send("isolate_manual", body)
	if send("isolate_manual", body) != original {
		t.Fatal("重试变成了新的隔离授权")
	}
	isolated := observe(original, response.IsolateKind, original, "active")
	signedOriginal, err := control.Decode(latest.Command, latest.Signature, pub, identity.TenantID, identity.SensorID, identity.RegistrationID, time.Now().UTC())
	require(t, err)
	api.request("POST", path, "isolate_duplicate", body, nil, 409)
	if _, err := db.Runtime.CreateResponseTask(ctx, u, identity.SensorID, "isolate_wrong_followup", follow("response.read", original), signer); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("普通 IP 回读接受了终端隔离租约", err)
	}
	readID := send("isolate_read_original", follow(response.IsolationReadKind, original))
	read := observe(readID, response.IsolationReadKind, original, "active")
	critical := saveIsolationAsset(t, ctx, db, u, asset.ID, "192.0.2.20", "critical", asset.Revision, &binding)
	api.request("POST", path, "isolate_stale_revision", body, nil, 409)
	revokeID := send("isolate_release_original", follow(response.ReleaseKind, original))
	revoked := observe(revokeID, response.ReleaseKind, original, "revoked")
	if !isolated.Equal(read) || !isolated.Equal(revoked) {
		t.Fatal("回读或解除改写了原签名授权")
	}
	if _, code, err := live.Execute(ctx, signedOriginal); !errors.Is(err, response.ErrUnknown) || code != "result_unknown" {
		t.Fatal("采集器重收原命令补发了已解除的隔离", code, err)
	}
	now := time.Now().UTC()
	page, err := db.Runtime.ResponseActions(ctx, u, response.CatalogQuery{Start: now.Add(-time.Minute), End: now.Add(10 * time.Second), Kind: response.IsolateKind, TargetIP: "192.0.2.20", Limit: 10})
	require(t, err)
	if len(page.Items) != 1 || page.Items[0].ID != original {
		t.Fatal("资产地址没有定位到原隔离记录", page)
	}
	asset = saveIsolationAsset(t, ctx, db, u, asset.ID, "192.0.2.20", "normal", critical.Revision, &binding)
	body.Asset = &response.AssetRef{AssetID: asset.ID, AssetRevision: asset.Revision}
	emergencyTask := send("isolate_for_emergency", body)
	observe(emergencyTask, response.IsolateKind, emergencyTask, "active")
	stopRecord, err := db.Runtime.StopDeviceActions(ctx, u, "isolate_emergency", true)
	require(t, err)
	require(t, db.Runtime.QueueEmergencyRevocation(ctx, identity, signer))
	emergencyPage, err := db.Runtime.ResponseEmergency(ctx, u, stopRecord.ID, "", 10)
	require(t, err)
	if len(emergencyPage.Items) != 1 || emergencyPage.Items[0].SourceKind != response.IsolateKind ||
		emergencyPage.Items[0].OriginalTaskID != emergencyTask || emergencyPage.Items[0].TaskID == "" {
		t.Fatal("应急停止没有对原终端租约签发解除", emergencyPage)
	}
	observe(emergencyPage.Items[0].TaskID, response.ReleaseKind, emergencyTask, "revoked")
	emergencyPage, err = db.Runtime.ResponseEmergency(ctx, u, stopRecord.ID, "", 10)
	require(t, err)
	if emergencyPage.Items[0].State != "revoked" || emergencyPage.Items[0].VerifiedAt == nil {
		t.Fatal("应急解除缺少原租约确认", emergencyPage)
	}
	_, err = db.Runtime.ResumeDeviceActions(ctx, u, stopRecord.ID)
	require(t, err)
	expiring := send("isolate_native_expiry", body)
	lease := observe(expiring, response.IsolateKind, expiring, "active")
	select {
	case <-ctx.Done():
		t.Fatal("等待原生租约实际到期超时")
	case <-time.After(time.Until(lease.ExpiresAt) + 20*time.Millisecond):
	}
	refresh()
	reopened := send("isolate_read_after_expiry", follow(response.IsolationReadKind, expiring))
	observe(reopened, response.IsolationReadKind, expiring, "expired")
}
