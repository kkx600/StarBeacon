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
	"github.com/kkx600/StarBeacon/internal/accounts"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/decision"
	"github.com/kkx600/StarBeacon/internal/gatewayblock"
	"github.com/kkx600/StarBeacon/internal/inventory"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/triage"
)

func TestDecisionPolicyPermissionAndSequentialApproval(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	f, admin, signer, original, input, evidence, _ := decisionResponseFixture(t, ctx, 2)
	active, access, revoked := true, true, false
	password := store.Token()
	grant := func(key, name string) (accounts.Record, model.Principal) {
		t.Helper()
		record, err := f.Runtime.CreateUser(ctx, admin, key, accounts.Create{
			Username: name, Password: password, Role: "viewer", Active: &active, DecisionPolicyAccess: &access,
		})
		require(t, err)
		operator, _, err := f.Runtime.Password(ctx, record.Username)
		require(t, err)
		if !record.DecisionPolicyAccess || operator.Role != "viewer" || !operator.CanManageDecisionPolicies() {
			t.Fatal("登录未加载单项策略权限", operator.Role)
		}
		return record, operator
	}
	firstRecord, first := grant("grant_strategy_one", "策略协作人员")
	_, second := grant("grant_strategy_two", "第二位策略人员")
	client := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime}, first.Username, password)
	client.request("GET", "/decision-evaluations/"+original.ID, "", nil, nil, 200)
	client.request("GET", "/decision-evaluations/"+original.ID+"/response/approvals", "", nil, nil, 200)
	client.request("GET", "/decision-evaluations/"+original.ID+"/response/approvals?other=1", "", nil, nil, 400)
	client.request("GET", "/decision-evaluations/missing_evaluation/response/approvals", "", nil, nil, 404)
	var catalogue struct {
		Items []map[string]json.RawMessage `json:"items"`
	}
	client.request("GET", "/decision-policies/providers", "", nil, &catalogue, 200)
	if len(catalogue.Items) != 1 || string(catalogue.Items[0]["id"]) != `"provider_archive"` {
		t.Fatal("策略研判目录没有返回可选模型标识")
	}
	for field := range catalogue.Items[0] {
		switch field {
		case "id", "name", "revision", "enabled", "has_key":
		default:
			t.Fatal("策略研判目录返回了未授权的模型配置字段", field)
		}
	}
	client.request("GET", "/decision-policies/providers?other=1", "", nil, nil, 400)
	client.request("GET", "/decision-policies/gateways", "", nil, nil, 200)
	client.request("GET", "/decision-policies/gateways?other=1", "", nil, nil, 400)
	client.request("GET", "/alert-triage/jobs/"+original.Result.TriageID, "", nil, nil, 404)
	client.request("GET", "/users", "", nil, nil, 403)
	responsePath := "/decision-evaluations/" + original.ID + "/response"
	client.request("POST", responsePath, "strategy_evidence_unavailable", input, nil, 503)
	for _, read := range []struct {
		method, path, prefix string
		body                 any
	}{
		{"GET", "/decision-policies/providers", "SELECT p.id,p.revision,p.public", nil},
		{"GET", "/decision-policies/gateways", "SELECT id,revision,definition->>'sensor_id'", nil},
		{"GET", responsePath, "SELECT v.tenant_id,v.id,v.created_by,v.evaluation_id,v.task_id", nil},
		{"POST", responsePath, "SELECT input_hash FROM decision_responses", input},
	} {
		broken, tracer := disconnectedStore(t, ctx, f.RuntimeDSN, read.prefix)
		fault := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: broken}, first.Username, password)
		fault.request(read.method, read.path, "strategy_dependency_failure", read.body, nil, 503)
		if !tracer.fired.Load() {
			t.Fatal("策略接口未执行被验证的读取步骤", read.method, read.path)
		}
	}
	if _, err := f.Runtime.DecisionResponseApprovals(ctx, first, "不合法的编号"); !errors.Is(err, decision.ErrInput) {
		t.Fatal("审批接口接受不合约的评估编号", err)
	}
	shadow := original.Policy.Definition
	shadow.Mode, shadow.AutomationLevel, shadow.Continuous, shadow.ApprovalCount = "shadow", decision.Observe, nil, 0
	change := decision.Change{ID: "delegated_decision_shadow", Name: "策略协作场景", Active: &active, Definition: shadow}
	var delegated decision.Record
	client.request("POST", "/decision-policies", "delegated_shadow_create", change, &delegated, 200)
	if delegated.CreatedBy != first.ID || delegated.Revision != 1 {
		t.Fatal("统一策略权限未按授权账号登记策略")
	}
	change.ExpectedRevision, change.Name = delegated.Revision, "协作场景修订"
	client.request("POST", "/decision-policies", "delegated_shadow_change", change, &delegated, 200)
	if delegated.Revision != 2 || delegated.Name != change.Name {
		t.Fatal("统一策略权限未允许修订场景")
	}
	if _, err := f.Runtime.CreateDecisionResponse(ctx, first, original.ID, "approval_legacy", input, evidence, signer); !errors.Is(err, decision.ErrApprovals) {
		t.Fatal("单次确认入口绕过了人数要求", err)
	}
	for _, prefix := range []string{
		"SET LOCAL lock_timeout",
		"SELECT u.active,u.role,u.revision,t.active,u.decision_policy_access",
		"SELECT EXISTS(SELECT 1 FROM decision_responses v WHERE",
		"SELECT a.actor_id,a.created_at,a.step,a.input_hash,a.request",
		"INSERT INTO decision_response_approvals",
		"INSERT INTO operation_audits",
	} {
		failed, tracer := disconnectedStore(t, ctx, f.RuntimeDSN, prefix)
		if _, _, err := failed.SubmitDecisionResponse(ctx, first, original.ID, "approval_first", input, evidence, signer); err == nil || !tracer.fired.Load() {
			t.Fatal("审批事务断连后返回成功或未命中预期步骤", prefix, err)
		}
		status, err := f.Runtime.DecisionResponseApprovals(ctx, second, original.ID)
		require(t, err)
		if len(status.Approvals) != 0 || status.Request != nil {
			t.Fatal("断连留下部分审批或冻结输入", prefix, status)
		}
	}
	_, progress, err := f.Runtime.SubmitDecisionResponse(ctx, first, original.ID, "approval_first", input, evidence, signer)
	require(t, err)
	if progress == nil || progress.Required != 2 || len(progress.Approvals) != 1 || progress.Approvals[0].ActorID != first.ID {
		t.Fatal("第一位审批未正确登记", progress)
	}
	_, repeat, err := f.Runtime.SubmitDecisionResponse(ctx, first, original.ID, "approval_repeat", input, evidence, signer)
	require(t, err)
	if repeat == nil || len(repeat.Approvals) != 1 {
		t.Fatal("同一账号重复计入人数", repeat)
	}
	bad := input
	bad.Reason = "其他未审批依据"
	if _, _, err := f.Runtime.SubmitDecisionResponse(ctx, second, original.ID, "approval_changed", bad, evidence, signer); !errors.Is(err, decision.ErrApprovals) {
		t.Fatal("审批后仍可更改冻结输入", err)
	}
	tasks, err := f.Runtime.Tasks(ctx, admin.TenantID, input.SensorID)
	require(t, err)
	if len(tasks) != 0 {
		t.Fatal("人数不足时已签发任务")
	}
	next, err := f.Runtime.CreateDecisionEvaluation(ctx, first, "strategy_other_owner", decision.EvaluationRequest{
		PolicyID: original.Policy.ID, ExpectedRevision: original.Policy.Revision, TriageID: original.Result.TriageID,
	})
	require(t, err)
	other := input
	other.EvaluationSHA256 = next.SHA256
	_, later, err := f.Runtime.SubmitDecisionResponse(ctx, first, next.ID, "approval_new_evaluation", other, evidence, signer)
	require(t, err)
	if later == nil || len(later.Approvals) != 1 {
		t.Fatal("新评估复用了原审批", later)
	}
	broken, trace := disconnectedStore(t, ctx, f.RuntimeDSN, "SELECT a.actor_id,a.created_at,a.step,a.input_hash,a.request")
	if _, err := broken.DecisionResponseApprovals(ctx, second, next.ID); err == nil || !trace.fired.Load() {
		t.Fatal("审批记录查询中断后返回成功", err)
	}
	network, err := json.Marshal(inventory.Network{
		Name: "研判关联网络域", Prefix: "192.0.2.0/24", NetworkDomain: "研判域", Purpose: "internal", Active: true,
	})
	require(t, err)
	_, err = f.Runtime.SaveInventory(ctx, admin, "networks", "decision_scope_network", 0, network, "登记原评估的业务域")
	require(t, err)
	scope := response.DeviceScopeChange{DeviceScope: response.DeviceScope{
		SensorID: input.SensorID, RegistrationID: input.RegistrationID, ConnectorID: input.ConnectorID,
		DeviceID: "device_protocol", ConfigSHA256: input.ConfigSHA256, NetworkDomain: "研判域",
		ObserverSensorID: input.SensorID, ObserverRegistrationID: input.RegistrationID,
	}}
	updated, err := f.Runtime.ChangeResponseDeviceScope(ctx, admin, scope)
	require(t, err)
	if _, _, err := f.Runtime.SubmitDecisionResponse(ctx, second, original.ID, "approval_final", input, evidence, signer); !errors.Is(err, response.ErrDeviceScope) {
		t.Fatal("最终确认绕过了登记的观测探针约束", err)
	}
	require(t, f.Owner.TenantTx(ctx, admin.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO sensors(tenant_id,id,name,registration_id,active)
			VALUES($1,'sensor_owned','验收观测探针','registration_owned',true)`, admin.TenantID)
		return err
	}))
	scope.ExpectedRevision = updated.Revision
	scope.ObserverSensorID, scope.ObserverRegistrationID = "sensor_owned", "registration_owned"
	_, err = f.Runtime.ChangeResponseDeviceScope(ctx, admin, scope)
	require(t, err)
	confirmed, status, err := f.Runtime.SubmitDecisionResponse(ctx, second, original.ID, "approval_final", input, evidence, signer)
	require(t, err)
	if status != nil || confirmed.TaskID == "" || confirmed.CreatedBy != second.ID {
		t.Fatal("第二位确认后未取得原评估的签名任务", confirmed, status)
	}
	if _, _, err := f.Runtime.SubmitDecisionResponse(ctx, first, original.ID, "approval_already_confirmed", input, evidence, signer); !errors.Is(err, store.ErrConflict) {
		t.Fatal("共享评估已获授权后仍可重复确认", err)
	}
	token, _, err := f.Runtime.CreateSession(ctx, first)
	require(t, err)
	record, err := f.Runtime.ChangeUser(ctx, admin, first.ID, "revoke_strategy_access", accounts.Change{
		ExpectedRevision: firstRecord.Revision, Role: "viewer", Active: &active, DecisionPolicyAccess: &revoked,
	})
	require(t, err)
	if record.DecisionPolicyAccess {
		t.Fatal("撤权未持久化")
	}
	if _, err := f.Runtime.Session(ctx, token); !errors.Is(err, model.ErrUnauthenticated) {
		t.Fatal("撤权后旧会话仍有效", err)
	}
	client.request("POST", "/decision-policies", "delegated_shadow_rejected", change, nil, 401)
	client.login(first.Username, password)
	client.request("POST", "/decision-policies", "delegated_shadow_rejected", change, nil, 403)
	client.request("GET", "/decision-policies/providers", "", nil, nil, 403)
	client.request("GET", "/decision-evaluations/"+next.ID+"/response/approvals", "", nil, nil, 403)
	if _, err := f.Runtime.DecisionResponseApprovals(ctx, first, next.ID); !errors.Is(err, decision.ErrPermission) {
		t.Fatal("撤权后旧身份仍可读取审批", err)
	}
	if _, err := f.Runtime.DecisionGatewayOptions(ctx, first); !errors.Is(err, decision.ErrPermission) {
		t.Fatal("撤权后旧身份仍可读取网关策略目录", err)
	}
	if out, err := f.Runtime.DecisionResponseApprovals(ctx, second, next.ID); err != nil || !out.Revoked {
		t.Fatal("另一审批仍将撤权的确认计为有效", out, err)
	}
	tasks, err = f.Runtime.Tasks(ctx, admin.TenantID, input.SensorID)
	require(t, err)
	if len(tasks) != 1 || tasks[0].ID != confirmed.TaskID {
		t.Fatal("完成顺序确认后应只有一条任务", tasks)
	}
}

func TestDecisionNotificationRespectsAutomationAndFrozenApproval(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	f, u, signer, _, _ := responseTaskFixture(t, ctx)
	p, input := decisionArchiveFixture(t, ctx, f, u)
	edit := decisionPolicyEdit(p)
	edit.Definition.CandidateAction = decision.NotifyResponse
	p, err := f.Runtime.SaveDecisionPolicy(ctx, u, "notification_shadow_policy", edit)
	require(t, err)
	input.ExpectedRevision = p.Revision
	_, err = f.Runtime.CreateDecisionEvaluation(ctx, u, "notification_shadow_proof", input)
	require(t, err)
	base, err := f.Runtime.AlertTriage(ctx, u, input.TriageID)
	require(t, err)
	base.Answer.Recommendation = "notify"
	edit = decisionPolicyEdit(p)
	edit.Definition.Mode = "automatic"
	edit.Definition.Continuous = &decision.ContinuousConfig{
		ProviderID: base.Request.ProviderID, ProviderRevision: base.Request.ProviderRevision,
		Automatic: &decision.AutomaticConfig{SensorID: "sensor_owned", RegistrationID: "registration_owned",
			CooldownSeconds: 300, MaxHourlyActions: 2, AcceptUncalibratedScore: true},
	}
	p, err = f.Runtime.SaveDecisionPolicy(ctx, u, "notification_automatic_policy", edit)
	require(t, err)
	candidate := store.DecisionCandidate{Principal: u, Policy: p}

	saveAutomationCeiling(t, ctx, f, u, decision.Observe, false)
	source := insertContinuousTriage(t, ctx, f, u, base, "decision_notify_observe", "event_notify_observe", "192.0.2.10")
	_, observed := completeContinuous(t, ctx, f, candidate, source, signer)
	if observed.Code != "observation_only" || observed.Channel != nil {
		t.Fatal("仅观察场景产生了通知授权", observed)
	}
	saveAutomationCeiling(t, ctx, f, u, decision.Approval, false)
	source = insertContinuousTriage(t, ctx, f, u, base, "decision_notify_manual", "event_notify_manual", "192.0.2.10")
	eval, pending := completeContinuous(t, ctx, f, candidate, source, signer)
	if pending.State != "awaiting_confirmation" || pending.Channel != nil {
		t.Fatal("人机协同未等待确认", pending)
	}
	repeatedSource := insertContinuousTriage(t, ctx, f, u, base, "decision_notify_pending_repeat", "event_notify_manual", "192.0.2.10")
	_, repeatedPlan := completeContinuous(t, ctx, f, candidate, repeatedSource, signer)
	if repeatedPlan.Code != "plan_already_recorded" || repeatedPlan.State == "awaiting_confirmation" || repeatedPlan.Channel != nil {
		t.Fatal("同一告警登记了第二份待确认通知", repeatedPlan)
	}
	quotaSource := insertContinuousTriage(t, ctx, f, u, base, "decision_notify_pending_quota", "event_notify_pending_quota", "192.0.2.10")
	quotaEval, quotaPlan := completeContinuous(t, ctx, f, candidate, quotaSource, signer)
	if quotaPlan.State != "awaiting_confirmation" || quotaPlan.Channel != nil {
		t.Fatal("预算核对用的通知方案未等待确认", quotaPlan)
	}
	request := decision.ResponseRequest{EvaluationSHA256: eval.SHA256, Channel: decision.NotifyResponse, Reason: "核对原告警后通知值班", Confirmed: true}
	saveAutomationCeiling(t, ctx, f, u, decision.Observe, false)
	if _, _, err := f.Runtime.SubmitDecisionResponse(ctx, u, eval.ID, "notify_when_observing", request, source.Evidence, signer); !errors.Is(err, decision.ErrPermission) {
		t.Fatal("仅观察级别允许确认处置通知", err)
	}
	saveAutomationCeiling(t, ctx, f, u, decision.Approval, false)
	tampered := request
	tampered.SensorID = "other_sensor"
	if _, _, err := f.Runtime.SubmitDecisionResponse(ctx, u, eval.ID, "notify_bad_scope", tampered, source.Evidence, signer); !errors.Is(err, decision.ErrInput) {
		t.Fatal("通道请求接受自定义设备", err)
	}
	stale := source.Evidence
	stale.SHA256 = store.Hash("失配的冻结材料")
	if _, _, err := f.Runtime.SubmitDecisionResponse(ctx, u, eval.ID, "notify_changed_evidence", request, stale, signer); !errors.Is(err, decision.ErrSource) {
		t.Fatal("通知使用了与原评估不同的材料", err)
	}
	failed, tracer := disconnectedStore(t, ctx, f.RuntimeDSN, "INSERT INTO decision_responses")
	if _, _, err := failed.SubmitDecisionResponse(ctx, u, eval.ID, "notify_confirm_once", request, source.Evidence, signer); err == nil || !tracer.fired.Load() {
		t.Fatal("独立处置档案写失败仍得到通知回执", err)
	}
	var count int
	require(t, f.Runtime.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM response_notification_outbox WHERE tenant_id=$1 AND kind='decision_notification'`, u.TenantID).Scan(&count)
	}))
	if count != 0 {
		t.Fatal("档案写失败仍留下可投递通知", count)
	}
	receipt, _, err := f.Runtime.SubmitDecisionResponse(ctx, u, eval.ID, "notify_confirm_once", request, source.Evidence, signer)
	require(t, err)
	if receipt.TaskID != "" || receipt.Channel == nil || receipt.Channel.RecordID != eval.ID {
		t.Fatal("通知回执与原评估脱离", receipt)
	}
	again, _, err := f.Runtime.SubmitDecisionResponse(ctx, u, eval.ID, "notify_confirm_once", request, source.Evidence, signer)
	require(t, err)
	if again.SHA256 != receipt.SHA256 {
		t.Fatal("幂等请求改写通知回执", again)
	}

	saveAutomationCeiling(t, ctx, f, u, decision.Conditional, false)
	base.Evidence.ObservedAt = time.Now().UTC()
	source = insertContinuousTriage(t, ctx, f, u, base, "decision_notify_automatic", "event_notify_automatic", "192.0.2.10")
	_, queued := completeContinuous(t, ctx, f, candidate, source, signer)
	if queued.State != "queued" || queued.Channel == nil || queued.TaskID != "" {
		t.Fatal("条件自动未登记小影响通知", queued)
	}
	source = insertContinuousTriage(t, ctx, f, u, base, "decision_notify_repeated", "event_notify_automatic", "192.0.2.10")
	_, repeat := completeContinuous(t, ctx, f, candidate, source, signer)
	if repeat.Code != "event_already_authorized" || repeat.Channel != nil {
		t.Fatal("同一原告警换研判记录后重复登记通知", repeat)
	}
	source = insertContinuousTriage(t, ctx, f, u, base, "decision_notify_quota", "event_notify_quota", "192.0.2.10")
	_, capped := completeContinuous(t, ctx, f, candidate, source, signer)
	if capped.Code != "hourly_quota" || capped.Channel != nil {
		t.Fatal("自动与人工通知没有共享小时预算", capped)
	}
	request.EvaluationSHA256 = quotaEval.SHA256
	if _, _, err := f.Runtime.SubmitDecisionResponse(ctx, u, quotaEval.ID, "notify_quota_confirmation", request, quotaSource.Evidence, signer); !errors.Is(err, decision.ErrQuota) {
		t.Fatal("待确认方案绕过共享小时预算", err)
	}
	require(t, f.Runtime.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM response_notification_outbox WHERE tenant_id=$1 AND kind='decision_notification'`, u.TenantID).Scan(&count)
	}))
	if count != 2 {
		t.Fatal("授权与同事务通知登记数不一致", count)
	}
}

func TestDecisionGatewayRequiresConfirmedAlertAndCurrentGrant(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	f := newGatewayFixture(t, ctx, gatewayblock.Scope{
		Sources: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, Destinations: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
	})
	binding := gatewayblock.LocalConfig{Enabled: true, Scope: f.scope}.Binding()
	f.heartbeat(&binding)
	f.settings(true, 10)
	f.policies(18)
	var options struct {
		Items []store.DecisionGatewayOption `json:"items"`
	}
	f.client.request("GET", "/decision-policies/gateways", "", nil, &options, 200)
	f.viewer.request("GET", "/decision-policies/gateways", "", nil, nil, 403)
	if len(options.Items) != 1 || options.Items[0].ID != testReviewPolicy ||
		options.Items[0].Revision != 1 || options.Items[0].RegistrationID != f.id.RegistrationID {
		t.Fatal("策略目录未准确限定到已启用的网关研判策略", options)
	}
	p, input := decisionArchiveFixture(t, ctx, f.db, f.user)
	edit := decisionPolicyEdit(p)
	edit.Definition.CandidateAction = decision.BlockConnection
	p, err := f.db.Runtime.SaveDecisionPolicy(ctx, f.user, "gateway_shadow_policy", edit)
	require(t, err)
	input.ExpectedRevision = p.Revision
	_, err = f.db.Runtime.CreateDecisionEvaluation(ctx, f.user, "gateway_shadow_proof", input)
	require(t, err)
	job, err := f.db.Runtime.AlertTriage(ctx, f.user, input.TriageID)
	require(t, err)
	edit = decisionPolicyEdit(p)
	edit.Definition.Mode = "approval"
	edit.Definition.Continuous = &decision.ContinuousConfig{
		ProviderID: job.Request.ProviderID, ProviderRevision: job.Request.ProviderRevision,
		Gateway: &decision.GatewayPolicyRef{ID: testReviewPolicy, Revision: 1},
	}
	p, err = f.db.Runtime.SaveDecisionPolicy(ctx, f.user, "gateway_approval_policy", edit)
	require(t, err)
	alert := f.observe("1003341", "192.0.2.3", "198.51.100.3", 42120)
	alert.RawSHA256 = store.Hash(alert.EventID)
	job.Answer.Recommendation = "block_source"
	job.Evidence, err = triage.Freeze(alert)
	require(t, err)
	job = insertContinuousTriage(t, ctx, f.db, f.user, job, "decision_gateway_review", alert.EventID, alert.Source.IP)
	eval, err := f.db.Runtime.CreateDecisionEvaluation(ctx, f.user, "gateway_approval_evaluation", decision.EvaluationRequest{
		PolicyID: p.ID, ExpectedRevision: p.Revision, TriageID: job.ID,
	})
	require(t, err)
	request := decision.ResponseRequest{EvaluationSHA256: eval.SHA256, Channel: decision.BlockConnection, Reason: "核对已登记网关处置", Confirmed: true}
	if _, _, err := f.db.Runtime.SubmitDecisionResponse(ctx, f.user, eval.ID, "gateway_decision_confirm", request, job.Evidence, f.signer, &alert); !errors.Is(err, gatewayblock.ErrIneligible) {
		t.Fatal("缺少确认告警仍接受网关处置", err)
	}
	f.indexAlerts(alert)
	f.assessment(alert, 0, "confirmed")
	active, granted, revoked := true, true, false
	password := store.Token()
	user, err := f.db.Runtime.CreateUser(ctx, f.user, "gateway_policy_operator", accounts.Create{
		Username: "网关策略审批人员", Password: password, Role: "viewer", Active: &active, DecisionPolicyAccess: &granted,
	})
	require(t, err)
	operator, _, err := f.db.Runtime.Password(ctx, user.Username)
	require(t, err)
	tampered := alert
	tampered.Destination.IP = "198.51.100.7"
	if _, _, err := f.db.Runtime.SubmitDecisionResponse(ctx, operator, eval.ID, "gateway_changed_alert", request, job.Evidence, f.signer, &tampered); !errors.Is(err, gatewayblock.ErrIneligible) {
		t.Fatal("相同标识的告警字段与冻结材料不一致时仍接受网关处置", err)
	}
	missingReceiptTime := alert
	missingReceiptTime.ReceivedAt = time.Time{}
	if _, _, err := f.db.Runtime.SubmitDecisionResponse(ctx, operator, eval.ID, "gateway_missing_time", request, job.Evidence, f.signer, &missingReceiptTime); !errors.Is(err, gatewayblock.ErrIneligible) {
		t.Fatal("缺少原生接收时间仍接受网关处置", err)
	}
	for _, prefix := range []string{
		"WITH effects AS (",
		"SELECT revision,enabled,per_minute,updated_at FROM gateway_block_settings",
		"SELECT revision FROM alert_assessments",
		"SELECT count(*) FROM gateway_block_requests",
		"INSERT INTO gateway_block_requests",
		"INSERT INTO decision_gateway_origins",
		"INSERT INTO decision_responses",
	} {
		failed, trace := disconnectedStore(t, ctx, f.db.RuntimeDSN, prefix)
		if _, _, err := failed.SubmitDecisionResponse(ctx, operator, eval.ID, "gateway_decision_confirm", request, job.Evidence, f.signer, &alert); err == nil || !trace.fired.Load() {
			t.Fatal("网关资格核对或登记失败仍返回授权", prefix, err)
		}
	}
	platformAPI := &platform.API{DB: f.db.Runtime, ES: f.es, Signer: f.signer, Wakeup: f.wake}
	wake, stopWatching := f.wake.Watch(f.user.TenantID, f.id.SensorID)
	defer stopWatching()
	api := authenticatedFaultHTTP(t, ctx, f.db.Runtime, platformAPI, operator.Username, password)
	path := "/decision-evaluations/" + eval.ID + "/response"
	var receipt decision.ResponseRecord
	api.request("POST", path, "gateway_decision_confirm", request, &receipt, 202)
	if receipt.TaskID != "" || receipt.Channel == nil || receipt.Channel.Action != decision.BlockConnection {
		t.Fatal("受控网关请求未保留独立受理回执", receipt)
	}
	select {
	case <-wake:
	default:
		t.Fatal("受理后未通知已登记网关")
	}
	var replay decision.ResponseRecord
	api.request("POST", path, "gateway_decision_confirm", request, &replay, 200)
	if replay.SHA256 != receipt.SHA256 {
		t.Fatal("同一请求键改写了网关授权记录", replay)
	}
	_, err = f.db.Runtime.ChangeUser(ctx, f.user, user.ID, "gateway_policy_revoke", accounts.Change{
		ExpectedRevision: user.Revision, Role: "viewer", Active: &active, DecisionPolicyAccess: &revoked,
	})
	require(t, err)
	f.heartbeat(&binding)
	if delivery := f.next(); delivery != nil {
		t.Fatal("撤权后仍签发网关任务")
	}
	status, err := f.db.Runtime.GatewayBlockRequest(ctx, f.user, receipt.Channel.RecordID)
	require(t, err)
	if status.State != "denied" || status.Code != "authorization_revoked" {
		t.Fatal("网关没有记录撤权拒绝原因", status)
	}

	edit = decisionPolicyEdit(p)
	edit.Definition.Mode = "automatic"
	edit.Definition.Continuous.Automatic = &decision.AutomaticConfig{SensorID: f.id.SensorID, RegistrationID: f.id.RegistrationID,
		CooldownSeconds: 300, MaxHourlyActions: 10, AcceptUncalibratedScore: true}
	p, err = f.db.Runtime.SaveDecisionPolicy(ctx, f.user, "gateway_automatic_policy", edit)
	require(t, err)
	saveAutomationCeiling(t, ctx, f.db, f.user, decision.Conditional, false)
	runFor := func(alert model.Alert, id string, confirmed bool) decision.ContinuousRecord {
		t.Helper()
		alert.RawSHA256 = store.Hash(alert.EventID)
		source := job
		var err error
		source.Evidence, err = triage.Freeze(alert)
		require(t, err)
		f.indexAlerts(alert)
		if confirmed {
			f.assessment(alert, 0, "confirmed")
		}
		source = insertContinuousTriage(t, ctx, f.db, f.user, source, id, alert.EventID, alert.Source.IP)
		candidate := store.DecisionCandidate{Principal: f.user, Policy: p, TriageID: source.ID}
		record, err := f.db.Runtime.CreateDecisionEvaluation(ctx, f.user, candidate.Key(),
			decision.EvaluationRequest{PolicyID: p.ID, ExpectedRevision: p.Revision, TriageID: source.ID})
		require(t, err)
		_, _, err = platformAPI.SweepContinuousDecisions(ctx, "")
		require(t, err)
		run, err := f.db.Runtime.ContinuousDecision(ctx, f.user, record.ID)
		require(t, err)
		if run == nil {
			t.Fatal("持续决策服务未保存对原告警的判断")
		}
		return *run
	}
	external := f.observe("1003341", "192.0.2.4", "198.51.100.4", 42122)
	skipped := runFor(external, "gateway_without_confirmation", false)
	if skipped.Code != "device_unavailable" || skipped.Channel != nil {
		t.Fatal("缺少独立研判仍自动授权网关请求", skipped)
	}
	external = f.observe("1003341", "192.0.2.5", "198.51.100.5", 42123)
	queued := runFor(external, "gateway_external_endpoint", true)
	if queued.State != "queued" || queued.Channel == nil || queued.TaskID != "" || queued.Plan.Impact != "small" {
		t.Fatal("小影响动作没有通过已登记通道受理", queued)
	}
	f.heartbeat(&binding)
	delivery := f.next()
	if delivery == nil {
		t.Fatal("已授权的受控网关没有收到限时签名任务")
	}
	status, err = f.db.Runtime.GatewayBlockRequest(ctx, f.user, queued.Channel.RecordID)
	require(t, err)
	if status.TaskID != delivery.ID || status.State != "authorized" {
		t.Fatal("派发记录与原通道标识不一致", status)
	}
	_, action := f.command(delivery, gatewayblock.Review)
	f.receipt(delivery, gatewayblock.Result{RequestID: action.RequestID, ConfigSHA256: action.ConfigSHA256,
		Flow: action.Flow, LeaseUntil: action.LeaseUntil, VerifiedAt: time.Now().UTC()}, false)

	domain, err := json.Marshal(inventory.Network{Name: "登记的网关网段", Prefix: "198.51.100.0/24",
		NetworkDomain: "业务域", Purpose: "internal", Active: true})
	require(t, err)
	_, err = f.db.Runtime.SaveInventory(ctx, f.user, "networks", "registered_gateway_network", 0, domain, "登记内部端点范围")
	require(t, err)
	newAlert := f.observe("1003341", "192.0.2.6", "198.51.100.6", 42124)
	run := runFor(newAlert, "gateway_internal_endpoint", true)
	if run.State != "awaiting_confirmation" || run.Channel != nil || run.Plan == nil || run.Plan.Impact != "high" ||
		run.ConfirmationDeadline().After(newAlert.ObservedAt.Add(gatewayblock.ReviewFreshness)) {
		t.Fatal("条件自动未按已登记端点和观测时限等待确认", run)
	}
	saveAutomationCeiling(t, ctx, f.db, f.user, decision.Full, false)
	newAlert = f.observe("1003341", "192.0.2.7", "198.51.100.7", 42125)
	highImpact := runFor(newAlert, "gateway_high_impact_full_ceiling", true)
	if highImpact.State != "queued" || highImpact.Channel == nil || highImpact.Plan == nil || highImpact.Plan.Impact != "high" {
		t.Fatal("已登记端点未按全自动上限登记待派发记录", highImpact)
	}
	saveAutomationCeiling(t, ctx, f.db, f.user, decision.Conditional, false)
	f.heartbeat(&binding)
	if delivery := f.next(); delivery != nil {
		t.Fatal("降级后仍派发高影响的网关任务")
	}
	status, err = f.db.Runtime.GatewayBlockRequest(ctx, f.user, highImpact.Channel.RecordID)
	require(t, err)
	if status.State != "denied" || status.Code != "authorization_revoked" {
		t.Fatal("高影响任务未记录派发前的权限拒绝", status)
	}
}

func TestResponseDeviceScopeCASAndTargetBinding(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	f, u, signer, request, password := responseTaskFixture(t, ctx)
	network, err := json.Marshal(inventory.Network{
		Name: "受控设备网段", Prefix: "198.51.100.0/24", NetworkDomain: "业务域", Purpose: "internal", Active: true,
	})
	require(t, err)
	_, err = f.Runtime.SaveInventory(ctx, u, "networks", "network_response_domain", 0, network, "登记设备网络域")
	require(t, err)
	scope := response.DeviceScopeChange{DeviceScope: response.DeviceScope{
		SensorID: "sensor_response", RegistrationID: "registration_response", ConnectorID: request.Intent.ConnectorID,
		DeviceID: "device_protocol", ConfigSHA256: request.Intent.ConfigSHA256, NetworkDomain: "业务域",
		ObserverSensorID: "sensor_response", ObserverRegistrationID: "registration_response",
	}}
	api := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime, Signer: signer}, u.Username, password)
	path := "/response-device-scopes/" + scope.SensorID + "/" + scope.ConnectorID
	var view response.DeviceScopeView
	api.request("GET", path, "", nil, &view, 200)
	if view.Item != nil || len(view.Domains) != 1 || view.Domains[0] != scope.NetworkDomain {
		t.Fatal("网络域目录不一致", view)
	}
	bad := scope
	bad.ObserverRegistrationID = "registration_wrong"
	api.request("GET", path+"?unknown=1", "", nil, nil, 400)
	api.request("PUT", path, "", map[string]string{"unexpected": "value"}, nil, 400)
	api.request("PUT", path, "", map[string]string{"sensor_id": "other_sensor"}, nil, 400)
	api.request("PUT", path, "", bad, nil, 409)
	bad = scope
	bad.ExpectedRevision = 1
	api.request("PUT", path, "", bad, nil, 409)
	bad = scope
	bad.RegistrationID = "registration_wrong"
	api.request("PUT", path, "", bad, nil, 409)
	bad = scope
	bad.ConfigSHA256 = store.Hash("其他设备配置")
	api.request("PUT", path, "", bad, nil, 409)
	bad = scope
	bad.ConfigSHA256 = "invalid"
	api.request("PUT", path, "", bad, nil, 400)
	api.request("GET", "/response-device-scopes/"+scope.SensorID+"/UPPERCASE", "", nil, nil, 400)
	for _, prefix := range []string{
		"SELECT registration_id,device_id,config_sha256,network_domain,observer_sensor_id",
		"SELECT health FROM sensors",
		"SELECT EXISTS(SELECT 1 FROM sensors WHERE",
		"INSERT INTO response_device_scopes",
		"INSERT INTO operation_audits",
	} {
		failed, tracer := disconnectedStore(t, ctx, f.RuntimeDSN, prefix)
		if _, err := failed.ChangeResponseDeviceScope(ctx, u, scope); err == nil || !tracer.fired.Load() {
			t.Fatal("设备范围校验或写入断连后返回成功", prefix, err)
		}
		fresh, err := f.Runtime.ResponseDeviceScope(ctx, u, scope.SensorID, scope.ConnectorID)
		require(t, err)
		if fresh.Item != nil {
			t.Fatal("设备范围在断连后未回滚", prefix, fresh.Item)
		}
	}
	failed, tracer := disconnectedStore(t, ctx, f.RuntimeDSN, "SELECT DISTINCT data->>'network_domain'")
	if _, err := failed.ResponseDeviceScope(ctx, u, scope.SensorID, scope.ConnectorID); err == nil || !tracer.fired.Load() {
		t.Fatal("网络域目录读取失败后返回成功", err)
	}
	var saved response.DeviceScopeRecord
	api.request("PUT", path, "", scope, &saved, 200)
	retry, err := f.Runtime.ChangeResponseDeviceScope(ctx, u, scope)
	require(t, err)
	if saved != retry || saved.Revision != 1 {
		t.Fatal("重复提交改写范围修订", saved, retry)
	}
	view, err = f.Runtime.ResponseDeviceScope(ctx, u, scope.SensorID, scope.ConnectorID)
	require(t, err)
	if view.Item == nil || *view.Item != saved {
		t.Fatal("当前范围记录不完整", view)
	}
	access, active := true, true
	operator, err := f.Runtime.CreateUser(ctx, u, "device_scope_policy_only", accounts.Create{
		Username: "只有策略权限的设备观察者", Password: password, Role: "viewer", Active: &active, DecisionPolicyAccess: &access,
	})
	require(t, err)
	viewer := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime}, operator.Username, password)
	viewer.request("GET", path, "", nil, nil, 403)
	viewer.request("PUT", path, "", scope, nil, 403)
	outside := request
	outside.Intent.TargetIP = "203.0.113.10"
	if _, err := f.Runtime.CreateResponseTask(ctx, u, scope.SensorID, "outside_device_domain", outside, signer); !errors.Is(err, response.ErrDeviceScope) {
		t.Fatal("不在登记网络域的目标仍可签发", err)
	}
	excluded := request
	excluded.Intent.TargetIP = "198.51.100.23"
	raw, err := json.Marshal(inventory.Network{
		Name: "范围内排除目标", Prefix: "198.51.100.23/32", NetworkDomain: scope.NetworkDomain, Purpose: "excluded", Active: true,
	})
	require(t, err)
	_, err = f.Runtime.SaveInventory(ctx, u, "networks", "device_excluded_target", 0, raw, "登记排除目标")
	require(t, err)
	if _, err := f.Runtime.CreateResponseTask(ctx, u, scope.SensorID, "excluded_device_target", excluded, signer); !errors.Is(err, response.ErrDeviceScope) {
		t.Fatal("范围内被排除的目标仍可签发", err)
	}
	id, err := f.Runtime.CreateResponseTask(ctx, u, scope.SensorID, "known_device_domain", request, signer)
	require(t, err)
	if id == "" {
		t.Fatal("已登记范围请求没有签名任务")
	}
}

func TestIsolationLeaseBlocksConflictingDeviceForSameAsset(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	f, u, signer, _, _ := responseTaskFixture(t, ctx)
	upsert := func(binding inventory.EDRBinding) {
		t.Helper()
		now := time.Now().UTC()
		health, err := json.Marshal(model.HostHealth{
			ObservedAt: now, CommandSignerSHA256: control.Digest(signer.Public().(ed25519.PublicKey)),
			TaskCapabilities: []string{response.IsolateKind, response.IsolationReadKind, response.ReleaseKind},
			ResponseConnectors: []response.Health{{
				ConnectorID: binding.ConnectorID, DeviceID: binding.DeviceID, ConfigSHA256: binding.ConfigSHA256,
				Version: "fixture/1", Status: "ready", ObservedAt: now, MaxTTLSeconds: 3600, Capabilities: []string{"isolate"},
			}},
		})
		require(t, err)
		require(t, f.Owner.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO sensors(tenant_id,id,name,registration_id,active,last_seen,health)
				VALUES($1,$2,'隔离租约设备夹具',$3,true,now(),$4)
				ON CONFLICT(tenant_id,id) DO UPDATE SET health=EXCLUDED.health,last_seen=EXCLUDED.last_seen`,
				u.TenantID, binding.SensorID, binding.RegistrationID, health)
			return err
		}))
	}
	first := inventory.EDRBinding{SensorID: "sensor_response", RegistrationID: "registration_response",
		ConnectorID: "connector_first", DeviceID: "device_first", ConfigSHA256: store.Hash("first"), HostID: "terminal_first"}
	second := inventory.EDRBinding{SensorID: "sensor_secondary", RegistrationID: "registration_secondary",
		ConnectorID: "connector_second", DeviceID: "device_second", ConfigSHA256: store.Hash("second"), HostID: "terminal_second"}
	upsert(first)
	upsert(second)
	asset := saveIsolationAsset(t, ctx, f, u, "asset_shared_isolation", "192.0.2.60", "normal", 0, &first)
	for _, network := range []inventory.Network{
		{Name: "验收网段", Prefix: "192.0.2.0/24", NetworkDomain: "验收", Purpose: "internal", Active: true},
		{Name: "其他验收网段", Prefix: "198.51.100.0/24", NetworkDomain: "其他验收域", Purpose: "internal", Active: true},
	} {
		raw, err := json.Marshal(network)
		require(t, err)
		_, err = f.Runtime.SaveInventory(ctx, u, "networks", store.RandomID("isolation_network_"), 0, raw, "登记隔离联动范围")
		require(t, err)
	}
	isolate := func(binding inventory.EDRBinding, revision int64, key string) (string, error) {
		return f.Runtime.CreateResponseTask(ctx, u, binding.SensorID, key, response.Request{
			Kind: response.IsolateKind, Confirmed: true, Intent: response.Intent{
				ConnectorID: binding.ConnectorID, ConfigSHA256: binding.ConfigSHA256,
				Asset:      &response.AssetRef{AssetID: asset.ID, AssetRevision: revision},
				TTLSeconds: 90, Reason: "核对同资产的现有隔离租约",
			},
		}, signer)
	}
	scope := response.DeviceScopeChange{DeviceScope: response.DeviceScope{
		SensorID: first.SensorID, RegistrationID: first.RegistrationID, ConnectorID: first.ConnectorID,
		DeviceID: first.DeviceID, ConfigSHA256: first.ConfigSHA256, NetworkDomain: "其他验收域",
		ObserverSensorID: first.SensorID, ObserverRegistrationID: first.RegistrationID,
	}}
	saved, err := f.Runtime.ChangeResponseDeviceScope(ctx, u, scope)
	require(t, err)
	if _, err := isolate(first, asset.Revision, "isolating_other_network_domain"); !errors.Is(err, response.ErrDeviceScope) {
		t.Fatal("EDR 任务绕过了资产网络域范围", err)
	}
	scope.ExpectedRevision, scope.NetworkDomain = saved.Revision, "验收"
	_, err = f.Runtime.ChangeResponseDeviceScope(ctx, u, scope)
	require(t, err)
	_, err = isolate(first, asset.Revision, "hold_owned_terminal")
	require(t, err)
	moved := saveIsolationAsset(t, ctx, f, u, asset.ID, "192.0.2.60", "normal", asset.Revision, &second)
	if _, err := isolate(second, moved.Revision, "conflicting_owned_terminal"); !errors.Is(err, store.ErrConflict) {
		t.Fatal("更换设备注册绕过了原资产隔离租约", err)
	}
}
