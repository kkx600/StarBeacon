//go:build integration

package integration

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/decision"
	"github.com/kkx600/StarBeacon/internal/gatewayblock"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/platform"
	responseapi "github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/transport"
)

func requireEmergencyDisconnect(t *testing.T, ctx context.Context, db *isolatedDatabase, query string, perform func(*store.Postgres) error) {
	t.Helper()
	fault, tracer := disconnectedStore(t, ctx, db.RuntimeDSN, query)
	err := perform(fault)
	fault.Close()
	if err == nil || !tracer.fired.Load() {
		t.Fatal("数据库断连未使应急事务失败", query, err)
	}
}

func TestEmergencyStopAndResumeRollBackOnDatabaseDisconnect(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	db, actor, signer, input, _ := responseTaskFixture(t, ctx)
	task, err := db.Runtime.CreateResponseTask(ctx, actor, "sensor_response", "emergency_atomic_pending", input, signer)
	require(t, err)
	const key = "emergency_atomic_operation"
	for _, query := range []string{
		"SELECT pg_advisory_xact_lock(hashtextextended",
		"SELECT id,revoke_active,started_at,resumed_at FROM response_emergencies",
		"INSERT INTO response_emergencies",
		"UPDATE sensor_tasks SET state='cancelled'",
		"UPDATE gateway_block_requests SET state='denied'",
		"WITH blocks AS",
		"INSERT INTO operation_audits",
	} {
		requireEmergencyDisconnect(t, ctx, db, query, func(fault *store.Postgres) error {
			_, err := fault.StopDeviceActions(ctx, actor, key, true)
			return err
		})
		page, err := db.Runtime.ResponseEmergency(ctx, actor, "", "", 20)
		require(t, err)
		current, err := db.Runtime.Task(ctx, actor.TenantID, task)
		require(t, err)
		if page.Emergency != nil || current.State != "queued" {
			t.Fatal("失败的急停部分改变了持久状态", query, page, current.State)
		}
	}
	run, err := db.Runtime.StopDeviceActions(ctx, actor, key, true)
	require(t, err)
	for _, query := range []string{
		"SELECT id,revoke_active,started_at,resumed_at FROM response_emergencies",
		"SELECT original_task_id,sensor_id,source_kind",
	} {
		requireEmergencyDisconnect(t, ctx, db, query, func(fault *store.Postgres) error {
			_, err := fault.ResponseEmergency(ctx, actor, run.ID, "", 20)
			return err
		})
	}
	for _, query := range []string{
		"SELECT pg_advisory_xact_lock(hashtextextended",
		"SELECT id,revoke_active,started_at,resumed_at FROM response_emergencies",
		"UPDATE response_emergencies",
		"INSERT INTO operation_audits",
	} {
		requireEmergencyDisconnect(t, ctx, db, query, func(fault *store.Postgres) error {
			_, err := fault.ResumeDeviceActions(ctx, actor, run.ID)
			return err
		})
		if _, err := db.Runtime.CreateResponseTask(ctx, actor, "sensor_response", "emergency_atomic_blocked", input, signer); !errors.Is(err, responseapi.ErrEmergencyStopped) {
			t.Fatal("失败的恢复解除了急停", query, err)
		}
	}
	resumed, err := db.Runtime.ResumeDeviceActions(ctx, actor, run.ID)
	require(t, err)
	if resumed.ResumedAt == nil {
		t.Fatal("事务回滚后仍无法恢复原应急操作", resumed)
	}
}

func TestEmergencyGatewayAdmissionDispatchAndNoReplay(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	f := newGatewayFixture(t, ctx, gatewayblock.Scope{Sources: []netip.Prefix{netip.MustParsePrefix("10.203.35.0/24")},
		Destinations: []netip.Prefix{netip.MustParsePrefix("10.203.36.0/24")}})
	f.policies(20)
	f.settings(true, 10)
	binding := gatewayblock.LocalConfig{Enabled: true, Scope: f.scope}.Binding()
	f.heartbeat(&binding)
	saveAutomationCeiling(t, ctx, f.db, f.user, decision.Approval, false)
	const src, dst = "10.203.35.3", "10.203.36.3"
	before := f.observe("1003340", src, dst, 41700)
	require(t, f.db.Runtime.RecordGatewayBlockMatches(ctx, f.id.TenantID, []model.Alert{before}))
	f.client.request("GET", "/gateway-block/requests/gateway_"+store.Hash(f.id.TenantID + "/" + before.EventID)[:40], "", nil, nil, 404)
	saveAutomationCeiling(t, ctx, f.db, f.user, decision.Conditional, false)
	waiting := f.observe("1003340", src, dst, 41701)
	require(t, f.db.Runtime.RecordGatewayBlockMatches(ctx, f.id.TenantID, []model.Alert{waiting}))
	f.client.request("POST", "/decision-automation/pause", "", nil, nil, 200)
	f.blocked(waiting.EventID, "automation_restricted")
	paused := f.observe("1003340", src, dst, 41702)
	require(t, f.db.Runtime.RecordGatewayBlockMatches(ctx, f.id.TenantID, []model.Alert{paused}))
	saveAutomationCeiling(t, ctx, f.db, f.user, decision.Conditional, false)
	require(t, f.db.Runtime.RecordGatewayBlockMatches(ctx, f.id.TenantID, []model.Alert{paused}))
	f.client.request("GET", "/gateway-block/requests/gateway_"+store.Hash(f.id.TenantID + "/" + paused.EventID)[:40], "", nil, nil, 404)

	auto := f.observe("1003340", src, dst, 41703)
	require(t, f.db.Runtime.RecordGatewayBlockMatches(ctx, f.id.TenantID, []model.Alert{auto}))
	manual := f.observe("1003341", src, dst, 41704)
	f.indexAlerts(manual)
	f.refreshAlerts()
	review := f.assessment(manual, 0, "confirmed")
	var stopped responseapi.Emergency
	body := map[string]bool{"revoke_active": false}
	f.viewer.request("POST", "/decision-automation/emergency", "emergency_viewer", body, nil, 403)
	f.client.request("POST", "/decision-automation/emergency", "emergency_gateway", body, &stopped, 200)
	f.client.request("POST", "/alerts/"+manual.EventID+"/gateway-blocks", "emergency_manual", review, nil, 409)
	f.blocked(auto.EventID, "emergency_stopped")
	f.peer.request("GET", "/decision-automation/emergency?id="+stopped.ID, "", nil, nil, 404)
	f.viewer.request("GET", "/decision-automation/emergency", "", nil, nil, 403)
	var state decision.AutomationState
	f.viewer.request("GET", "/decision-automation", "", nil, &state, 200)
	if !state.Settings.EmergencyStopped {
		t.Fatal("值守接口未读到已持久的应急状态", state)
	}
	var again responseapi.Emergency
	f.client.request("POST", "/decision-automation/emergency", "emergency_gateway", body, &again, 200)
	if again.ID != stopped.ID {
		t.Fatal("重试产生了不同的应急操作", again)
	}
	f.client.request("POST", "/decision-automation/emergency", "emergency_gateway", map[string]bool{"revoke_active": true}, nil, 409)
	f.client.request("POST", "/decision-automation/emergency", "emergency_duplicate", body, nil, 409)
	f.client.request("POST", "/decision-automation/emergency/"+stopped.ID+"/resume", "", nil, &again, 200)
	f.client.request("POST", "/decision-automation/emergency/"+stopped.ID+"/resume", "", nil, nil, 200)
	if again.ResumedAt == nil || again.ID != stopped.ID {
		t.Fatal("恢复未绑定原应急操作", again)
	}
	require(t, f.db.Runtime.RecordGatewayBlockMatches(ctx, f.id.TenantID, []model.Alert{auto}))
	fresh := f.observe("1003340", src, dst, 41705)
	require(t, f.db.Runtime.RecordGatewayBlockMatches(ctx, f.id.TenantID, []model.Alert{fresh}))
	active := f.next()
	_, action := f.command(active, gatewayblock.Rule)
	if action.EventID != fresh.EventID {
		t.Fatal("恢复后补发了旧动作", action)
	}
	f.receipt(active, gatewayblock.Result{RequestID: action.RequestID, ConfigSHA256: action.ConfigSHA256,
		Flow: action.Flow, LeaseUntil: action.LeaseUntil, VerifiedAt: time.Now().UTC()}, false)

	operation, err := f.db.Runtime.StopDeviceActions(ctx, f.user, "emergency_gateway_revoke", true)
	require(t, err)
	require(t, f.db.Runtime.QueueEmergencyRevocation(ctx, f.id, f.signer))
	if revoke, err := f.db.Runtime.NextTask(ctx, f.id); err != nil || revoke != nil {
		t.Fatal("未声明撤销能力的网关取得了撤销任务", revoke, err)
	}
	f.heartbeat(&binding, gatewayblock.RevokeKind)
	require(t, f.db.Runtime.QueueEmergencyRevocation(ctx, f.id, f.signer))
	revoke, err := f.db.Runtime.NextTask(ctx, f.id)
	require(t, err)
	if revoke == nil {
		t.Fatal("已登记的网关未收到原租约撤销任务")
	}
	command, err := control.Decode(revoke.Command, revoke.Signature, f.signer.Public().(ed25519.PublicKey),
		f.id.TenantID, f.id.SensorID, f.id.RegistrationID, time.Now().UTC())
	require(t, err)
	lease, err := gatewayblock.ReadRevocation(command.Payload, command.IssuedAt, command.ExpiresAt)
	require(t, err)
	if command.Kind != gatewayblock.RevokeKind || lease.OriginalTaskID != active.ID ||
		lease.Flow != action.Flow || lease.ConfigSHA256 != action.ConfigSHA256 || !lease.LeaseUntil.Equal(action.LeaseUntil) {
		t.Fatal("撤销任务没有严格绑定已生效的网关租约", lease)
	}
	verified := time.Now().UTC()
	result := gatewayblock.RevocationResult{Revocation: lease, State: "revoked", VerifiedAt: verified}
	result.Flow.DestinationPort++
	raw, err := json.Marshal(result)
	require(t, err)
	receipt := control.Receipt{CommandID: revoke.ID, CommandSHA256: control.Digest(revoke.Command), State: "succeeded",
		StartedAt: verified, FinishedAt: &verified, Result: raw}
	if err := f.db.Runtime.SaveReceipt(ctx, f.id, receipt); !errors.Is(err, gatewayblock.ErrUnknown) {
		t.Fatal("接受了其他连接的撤销回读", err)
	}
	result.Flow = lease.Flow
	receipt.Result, err = json.Marshal(result)
	require(t, err)
	require(t, f.db.Runtime.SaveReceipt(ctx, f.id, receipt))
	page, err := f.db.Runtime.ResponseEmergency(ctx, f.user, operation.ID, "", 20)
	require(t, err)
	if len(page.Items) != 1 || page.Items[0].OriginalTaskID != active.ID || page.Items[0].TaskID != revoke.ID ||
		page.Items[0].State != "revoked" || page.Items[0].VerifiedAt == nil {
		t.Fatal("网关撤销回读未记录在原应急操作", page)
	}
}

func TestEmergencyResponseRevocationUsesOriginalLeaseAndRecordsResults(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	db, user, signer, input, password := responseTaskFixture(t, ctx)
	client := authenticatedFaultHTTP(t, ctx, db.Runtime, &platform.API{DB: db.Runtime, Signer: signer}, user.Username, password)
	id := transport.SensorIdentity{TenantID: user.TenantID, SensorID: "sensor_response", RegistrationID: "registration_response"}
	taskID, err := db.Runtime.CreateResponseTask(ctx, user, id.SensorID, "emergency_original", input, signer)
	require(t, err)
	delivery, err := db.Runtime.NextTask(ctx, id)
	require(t, err)
	if delivery == nil || delivery.ID != taskID {
		t.Fatal("原签名任务未投递", delivery)
	}
	task, err := db.Runtime.Task(ctx, user.TenantID, taskID)
	require(t, err)
	action := *task.ResponseAction
	save := func(d *store.TaskDelivery, a responseapi.Action, state string) {
		t.Helper()
		now := time.Now().UTC()
		proof := responseapi.Result{SchemaVersion: "response.result.v1", ConnectorID: a.ConnectorID, ConfigSHA256: a.ConfigSHA256, Verified: true, Effect: "not_observed",
			Observation: responseapi.Lease{SchemaVersion: responseapi.LeaseSchema, DeviceID: a.DeviceID, LeaseID: a.LeaseID, OwnerSHA256: a.OwnerSHA256,
				TargetIP: a.TargetIP, ExpiresAt: a.ExpiresAt, State: state, ObservedAt: now}}
		raw, err := json.Marshal(proof)
		require(t, err)
		receipt := control.Receipt{CommandID: d.ID, CommandSHA256: control.Digest(d.Command), State: "succeeded", StartedAt: now, FinishedAt: &now, Result: raw}
		require(t, db.Runtime.SaveReceipt(ctx, id, receipt))
		require(t, db.Runtime.SaveReceipt(ctx, id, receipt))
	}
	save(delivery, action, "active")
	undelivered, err := db.Runtime.CreateResponseTask(ctx, user, id.SensorID, "emergency_undelivered", input, signer)
	require(t, err)
	var operation responseapi.Emergency
	client.request("POST", "/decision-automation/emergency", "emergency_response", map[string]bool{"revoke_active": true}, &operation, 200)
	reopened, err := store.Open(ctx, db.RuntimeDSN)
	require(t, err)
	defer reopened.Close()
	client = authenticatedFaultHTTP(t, ctx, reopened, &platform.API{DB: reopened, Signer: signer}, user.Username, password)
	settings, err := reopened.DecisionAutomation(ctx, user)
	require(t, err)
	if !settings.Settings.EmergencyStopped {
		t.Fatal("重连后急停状态丢失", settings)
	}
	cancelled, err := reopened.Task(ctx, user.TenantID, undelivered)
	require(t, err)
	if cancelled.State != "cancelled" {
		t.Fatal("尚未投递的新动作未取消", cancelled)
	}
	if _, err := reopened.CreateResponseTask(ctx, user, id.SensorID, "emergency_must_stop", input, signer); !errors.Is(err, responseapi.ErrEmergencyStopped) {
		t.Fatal("应急停止后还能签发人工处置", err)
	}
	if got, err := reopened.CreateResponseTask(ctx, user, id.SensorID, "emergency_original", input, signer); err != nil || got != taskID {
		t.Fatal("原请求确认受到了急停影响", got, err)
	}
	var page responseapi.EmergencyPage
	client.request("GET", "/decision-automation/emergency?id="+operation.ID+"&limit=10", "", nil, &page, 200)
	if len(page.Items) != 1 || page.Items[0].OriginalTaskID != taskID || page.Items[0].State != "queued" {
		t.Fatal("撤销快照未只包含有效的原动作", page)
	}
	_, wrong, err := ed25519.GenerateKey(nil)
	require(t, err)
	require(t, reopened.QueueEmergencyRevocation(ctx, id, wrong))
	for _, query := range []string{
		"SELECT EXISTS(SELECT 1 FROM response_emergency_revocations",
		"SELECT health,last_seen FROM sensors",
		"UPDATE sensor_tasks SET state='expired'",
		"SELECT EXISTS(SELECT 1 FROM sensor_tasks",
		"SELECT q.emergency_id,q.original_task_id,q.source_kind",
		"SELECT command,signature,command_sha256,expires_at,sensor_id,registration_id FROM sensor_tasks",
		"INSERT INTO sensor_tasks",
		"UPDATE response_emergency_revocations SET state=$4",
		"INSERT INTO operation_audits",
	} {
		requireEmergencyDisconnect(t, ctx, db, query, func(fault *store.Postgres) error {
			return fault.QueueEmergencyRevocation(ctx, id, signer)
		})
		current, err := reopened.ResponseEmergency(ctx, user, operation.ID, "", 20)
		require(t, err)
		delivery, err := reopened.NextTask(ctx, id)
		require(t, err)
		if delivery != nil || len(current.Items) != 1 || current.Items[0].State != "queued" || current.Items[0].TaskID != "" {
			t.Fatal("故障后残留了可投递命令或错误的撤销记录", query, current, delivery)
		}
	}
	require(t, reopened.QueueEmergencyRevocation(ctx, id, signer))
	require(t, reopened.QueueEmergencyRevocation(ctx, id, signer))
	revoke, err := reopened.NextTask(ctx, id)
	require(t, err)
	if revoke == nil {
		t.Fatal("撤销未作为签名任务下发")
	}
	command, err := control.Decode(revoke.Command, revoke.Signature, signer.Public().(ed25519.PublicKey), id.TenantID, id.SensorID, id.RegistrationID, time.Now().UTC())
	require(t, err)
	frozen, err := responseapi.ReadAction(command.Payload)
	require(t, err)
	if command.Kind != "response.revoke" || frozen != action {
		t.Fatal("撤销任务扩大了原租约", command.Kind, frozen)
	}
	save(revoke, action, "revoked")
	client.request("GET", "/decision-automation/emergency", "", nil, &page, 200)
	if len(page.Items) != 1 || page.Items[0].State != "revoked" || page.Items[0].TaskID != revoke.ID || page.Items[0].VerifiedAt == nil {
		t.Fatal("逐条撤销回读未持久化", page)
	}
	client.request("POST", "/decision-automation/emergency/"+operation.ID+"/resume", "", nil, nil, 200)
	var count int
	require(t, db.Owner.TenantTx(ctx, user.TenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM operation_audits WHERE tenant_id=$1 AND action LIKE 'response.emergency.%'`, user.TenantID).Scan(&count)
	}))
	if count != 4 {
		t.Fatal("停止、签发、回读和恢复审计未各写一次", count)
	}
}

func TestEmergencyDecisionKeepsConfirmationAndCancelsUndeliveredAutomation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	f, candidate, signer, job, _ := continuousAutomationFixtureWithLimit(t, ctx, "automatic", decision.Full, decision.Full, 2)
	actor := candidate.Principal
	_, queued := completeContinuous(t, ctx, f, candidate, job, signer)
	if queued.TaskID == "" {
		t.Fatal("测试需要一个尚未投递的自动任务", queued)
	}
	operation, err := f.Runtime.StopDeviceActions(ctx, actor, "emergency_decision", false)
	require(t, err)
	pendingJob := insertContinuousTriage(t, ctx, f, actor, job, "triage_emergency_pending", "event_emergency_pending", "192.0.2.81")
	evaluation, pending := completeContinuous(t, ctx, f, candidate, pendingJob, signer)
	if pending.State != "awaiting_confirmation" || pending.TaskID != "" {
		t.Fatal("应急期间的方案仍签发了自动任务", pending)
	}
	if _, err := f.Runtime.CreateDecisionResponse(ctx, actor, evaluation.ID, "emergency_confirmation", boundDecisionRequest(pending), pendingJob.Evidence, signer); !errors.Is(err, responseapi.ErrEmergencyStopped) {
		t.Fatal("应急停止时仍可确认签发", err)
	}
	task, err := f.Runtime.Task(ctx, actor.TenantID, queued.TaskID)
	require(t, err)
	if task.State != "cancelled" {
		t.Fatal("未投递的自动动作仍然有效", task)
	}
	_, err = f.Runtime.ResumeDeviceActions(ctx, actor, operation.ID)
	require(t, err)
	replay := insertContinuousTriage(t, ctx, f, actor, job, "triage_emergency_replay", "event_emergency_replay", "192.0.2.83")
	_, result := completeContinuous(t, ctx, f, candidate, replay, signer)
	if result.TaskID != "" || result.State != "awaiting_confirmation" {
		t.Fatal("恢复后为旧观测自动补发了动作", result)
	}
	_, err = f.Runtime.CreateDecisionResponse(ctx, actor, evaluation.ID, "emergency_confirmation", boundDecisionRequest(pending), pendingJob.Evidence, signer)
	require(t, err)
}

func TestEmergencyAuditFailureRollsBackStopAndMissingReceiptBecomesUnknown(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	db, actor, signer, input, _ := responseTaskFixture(t, ctx)
	id := transport.SensorIdentity{TenantID: actor.TenantID, SensorID: "sensor_response", RegistrationID: "registration_response"}
	original, err := db.Runtime.CreateResponseTask(ctx, actor, id.SensorID, "emergency_expiry_source", input, signer)
	require(t, err)
	d, err := db.Runtime.NextTask(ctx, id)
	require(t, err)
	if d == nil || d.ID != original {
		t.Fatal("缺少原签名任务")
	}
	now := time.Now().UTC()
	require(t, db.Runtime.SaveReceipt(ctx, id, control.Receipt{CommandID: original, CommandSHA256: control.Digest(d.Command),
		State: "unknown", Code: "result_unknown", StartedAt: now, FinishedAt: &now, Result: json.RawMessage(`{}`)}))
	_, err = db.Owner.Pool.Exec(ctx, "REVOKE INSERT ON operation_audits FROM starbeacon_app")
	require(t, err)
	_, stopErr := db.Runtime.StopDeviceActions(ctx, actor, "emergency_expire_lease", true)
	_, err = db.Owner.Pool.Exec(ctx, "GRANT INSERT ON operation_audits TO starbeacon_app")
	require(t, err)
	if stopErr == nil {
		t.Fatal("没有审计仍报告急停成功")
	}
	settings, err := db.Runtime.DecisionAutomation(ctx, actor)
	require(t, err)
	if settings.Settings.EmergencyStopped {
		t.Fatal("审计回滚后仍遗留急停状态")
	}
	run, err := db.Runtime.StopDeviceActions(ctx, actor, "emergency_expire_lease", true)
	require(t, err)
	require(t, db.Owner.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		_, e := tx.Exec(ctx, `UPDATE response_emergency_revocations SET lease_until=now()-interval '1 second'
			WHERE tenant_id=$1 AND emergency_id=$2 AND original_task_id=$3`, actor.TenantID, run.ID, original)
		return e
	}))
	for range 2 {
		require(t, db.Runtime.ExpireEmergencyRevocations(ctx, actor.TenantID))
	}
	page, err := db.Runtime.ResponseEmergency(ctx, actor, run.ID, "", 20)
	require(t, err)
	if len(page.Items) != 1 || page.Items[0].State != "unknown" || page.Items[0].VerifiedAt != nil || page.Items[0].Code != "receipt_missing" {
		t.Fatal("没有回执的条目被标记为已解除", page)
	}
	var audits int
	require(t, db.Owner.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM operation_audits WHERE tenant_id=$1 AND action='response.emergency.revoke.unknown'`,
			actor.TenantID).Scan(&audits)
	}))
	if audits != 1 {
		t.Fatal("缺失回执未生成唯一审计", audits)
	}
}
