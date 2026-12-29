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
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/decision"
	"github.com/kkx600/StarBeacon/internal/inventory"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/transport"
	"github.com/kkx600/StarBeacon/internal/triage"
	"github.com/kkx600/StarBeacon/internal/watchlist"
)

func isolationTestDevice(t *testing.T, ctx context.Context, db *isolatedDatabase, u model.Principal, signer ed25519.PrivateKey, request response.Request) inventory.EDRBinding {
	t.Helper()
	now := time.Now().UTC()
	binding := inventory.EDRBinding{SensorID: "sensor_response", RegistrationID: "registration_response", DeviceID: "device_protocol",
		ConnectorID: request.ConnectorID, ConfigSHA256: request.ConfigSHA256, HostID: "host_owned"}
	sensor := transport.SensorIdentity{TenantID: u.TenantID, SensorID: binding.SensorID, RegistrationID: binding.RegistrationID}
	require(t, db.Runtime.Heartbeat(ctx, sensor, model.HostHealth{ObservedAt: now,
		CommandSignerSHA256: control.Digest(signer.Public().(ed25519.PublicKey)),
		TaskCapabilities:    []string{response.IsolateKind, response.IsolationReadKind, response.ReleaseKind},
		ResponseConnectors: []response.Health{{ConnectorID: binding.ConnectorID, DeviceID: binding.DeviceID, Version: "edr-fixture/1",
			ConfigSHA256: binding.ConfigSHA256, Status: "ready", MaxTTLSeconds: 90, ObservedAt: now, Capabilities: []string{"isolate"}}}}))
	return binding
}

func TestDecisionIsolationUniqueNetworkBindingMandatoryConfirmationAndFullCeiling(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second)
	defer cancel()
	db, u, signer, connector, _ := responseTaskFixture(t, ctx)
	assetBinding := isolationTestDevice(t, ctx, db, u, signer, connector)
	asset := saveIsolationAsset(t, ctx, db, u, "asset_ai_owned", "192.0.2.10", "normal", 0, &assetBinding)
	_, initial := decisionArchiveFixture(t, ctx, db, u)
	source, err := db.Runtime.AlertTriage(ctx, u, initial.TriageID)
	require(t, err)
	source.Evidence.Facts = append(source.Evidence.Facts, triage.Fact{ID: "network.transport", Label: "传输协议", Value: "tcp"})
	source = insertContinuousTriage(t, ctx, db, u, source, "triage_isolation_shadow", "event_isolation_shadow", "192.0.2.10")
	proposal := decisionPolicyInput("policy_isolate")
	proposal.Definition.CandidateAction = decision.IsolateHost
	shadow, err := db.Runtime.SaveDecisionPolicy(ctx, u, "isolation_shadow_save", proposal)
	require(t, err)
	shadowEvaluation, err := db.Runtime.CreateDecisionEvaluation(ctx, u, "isolation_shadow_eval",
		decision.EvaluationRequest{PolicyID: shadow.ID, ExpectedRevision: shadow.Revision, TriageID: source.ID})
	require(t, err)
	if shadowEvaluation.Isolation == nil || shadowEvaluation.Isolation.AssetID != asset.ID || shadowEvaluation.Result.ExecutionAuthorized {
		t.Fatal("影子评估未定位唯一资产或有执行副作用", shadowEvaluation)
	}
	edit := decisionPolicyEdit(shadow)
	edit.Definition.Mode, edit.Definition.AutomationLevel = "automatic", decision.Full
	edit.Definition.Continuous = &decision.ContinuousConfig{ProviderID: source.Request.ProviderID, ProviderRevision: source.Request.ProviderRevision,
		Automatic: &decision.AutomaticConfig{SensorID: assetBinding.SensorID, RegistrationID: assetBinding.RegistrationID, ConnectorID: assetBinding.ConnectorID,
			ConfigSHA256: assetBinding.ConfigSHA256, TTLSeconds: 60, CooldownSeconds: 300, MaxHourlyActions: 2, AcceptUncalibratedScore: true}}
	policy, err := db.Runtime.SaveDecisionPolicy(ctx, u, "isolation_publish_policy", edit)
	require(t, err)
	candidate := store.DecisionCandidate{Principal: u, Policy: policy}
	source.Answer.Recommendation, source.Answer.References = decision.IsolateHost, []string{"source.ip", "rule.id"}
	ceiling := saveAutomationCeiling(t, ctx, db, u, decision.Conditional, false)
	qualifyDevice(t, db.Owner, u.TenantID, assetBinding.SensorID, assetBinding.ConnectorID, assetBinding.ConfigSHA256, response.IsolateKind)
	newJob := func(id, address string, prompt triage.Answer) triage.Job {
		t.Helper()
		job := source
		job.Answer = &prompt
		job.Evidence.Facts = append([]triage.Fact(nil), source.Evidence.Facts...)
		job.Evidence.Facts = append(job.Evidence.Facts, triage.Fact{ID: "destination.ip", Label: "目的 IP", Value: "192.0.2.79"})
		job.Evidence.ObservedAt = time.Now().UTC()
		return insertContinuousTriage(t, ctx, db, u, job, "triage_"+id, "event_"+id, address)
	}
	job := newJob("isolation_pending", "192.0.2.10", *source.Answer)
	evalInput := decision.EvaluationRequest{PolicyID: policy.ID, ExpectedRevision: policy.Revision, TriageID: job.ID}
	early, err := db.Runtime.CreateDecisionEvaluation(ctx, u, "isolation_eval_before_plan", evalInput)
	require(t, err)
	earlyRequest := decision.ResponseRequest{EvaluationSHA256: early.SHA256, Asset: &early.Isolation.AssetRef, SensorID: assetBinding.SensorID,
		RegistrationID: assetBinding.RegistrationID, ConnectorID: assetBinding.ConnectorID, ConfigSHA256: assetBinding.ConfigSHA256,
		TTLSeconds: 60, Reason: "禁止跳过原待确认方案", Confirmed: true}
	if _, err := db.Runtime.CreateDecisionResponse(ctx, u, early.ID, "isolation_without_plan", earlyRequest, job.Evidence, signer); !errors.Is(err, decision.ErrPermission) {
		t.Fatal("自动策略允许独立评估直接确认", err)
	}
	evaluation, pending := completeContinuous(t, ctx, db, candidate, job, signer)
	if pending.State != "awaiting_confirmation" || pending.Plan == nil || pending.Plan.Level != decision.Conditional ||
		pending.Plan.Impact != "high" || pending.Plan.Isolation == nil || pending.Plan.Isolation.HostID != assetBinding.HostID || pending.TaskID != "" {
		t.Fatal("条件自动签发了隔离或遗漏高影响方案", pending)
	}
	actions, err := db.Runtime.Tasks(ctx, u.TenantID, assetBinding.SensorID)
	require(t, err)
	if len(actions) != 0 {
		t.Fatal("条件自动持久化了设备任务", actions)
	}
	request := boundDecisionRequest(pending)
	request.Asset = &pending.Plan.Isolation.AssetRef
	wrong := request
	wrong.Asset = &response.AssetRef{AssetID: asset.ID, AssetRevision: asset.Revision + 1}
	if _, err := db.Runtime.CreateDecisionResponse(ctx, u, evaluation.ID, "isolation_wrong_asset", wrong, job.Evidence, signer); !errors.Is(err, response.ErrHostBinding) {
		t.Fatal("人工确认替换了冻结资产", err)
	}
	wrong = request
	wrong.TTLSeconds++
	if _, err := db.Runtime.CreateDecisionResponse(ctx, u, evaluation.ID, "isolation_wrong_deadline", wrong, job.Evidence, signer); !errors.Is(err, decision.ErrSource) {
		t.Fatal("人工确认延长了冻结期限", err)
	}
	check := func(id, ip, state string, answer triage.Answer) {
		t.Helper()
		c := newJob(id, ip, answer)
		_, run := completeContinuous(t, ctx, db, candidate, c, signer)
		if run.State != "skipped" || run.Code != state || run.TaskID != "" {
			t.Fatal("应拒绝的终端方案进入了执行", id, run)
		}
	}
	badRef := *source.Answer
	badRef.References = []string{"destination.ip", "rule.id"}
	check("isolation_ref", "192.0.2.10", "references_incomplete", badRef)
	check("isolation_no_binding", "192.0.2.78", "isolation_binding_unavailable", *source.Answer)
	saveIsolationAsset(t, ctx, db, u, "asset_ai_duplicate_address", "192.0.2.10", "normal", 0, nil)
	check("isolation_ambiguous", "192.0.2.10", "isolation_binding_unavailable", *source.Answer)
	if _, err := db.Runtime.CreateDecisionResponse(ctx, u, evaluation.ID, "isolation_stale_plan", request, job.Evidence, signer); !errors.Is(err, response.ErrHostBinding) {
		t.Fatal("原确认期间新增歧义没有拒绝执行", err)
	}
	require(t, db.Owner.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE inventory_objects SET active=false WHERE tenant_id=$1 AND id='asset_ai_duplicate_address'`, u.TenantID)
		return err
	}))
	list, err := db.Runtime.SaveWatchlist(ctx, u, "isolation_protect_late", responseProtectionList("list_isolation_late", "192.0.2.10"))
	require(t, err)
	if _, err := db.Runtime.CreateDecisionResponse(ctx, u, evaluation.ID, "isolation_protected_plan", request, job.Evidence, signer); !errors.Is(err, watchlist.ErrProtected) {
		t.Fatal("人工确认没有重新读取保护范围", err)
	}
	deactivate := responseProtectionList(list.ID, "192.0.2.10")
	inactive := false
	deactivate.ExpectedRevision, deactivate.Active = list.Revision, &inactive
	_, err = db.Runtime.SaveWatchlist(ctx, u, "isolation_unprotect_late", deactivate)
	require(t, err)
	wrongEvidence := job.Evidence
	wrongEvidence.ObservedAt = wrongEvidence.ObservedAt.Add(time.Second)
	if _, err := db.Runtime.CreateDecisionResponse(ctx, u, evaluation.ID, "isolation_tampered_evidence", request, wrongEvidence, signer); !errors.Is(err, decision.ErrSource) {
		t.Fatal("改写证据时间后仍签发隔离", err)
	}
	// 真实连接故障必须整体回滚，原确认仍可安全重试。
	for _, prefix := range []string{
		"SELECT id,revision,updated_at FROM inventory_objects",
		"SELECT data FROM inventory_objects",
		"SELECT EXISTS(SELECT 1 FROM inventory_objects",
		"SELECT EXISTS(SELECT 1 FROM sensor_tasks t",
		"INSERT INTO decision_responses",
	} {
		fault, cut := disconnectedStore(t, ctx, db.RuntimeDSN, prefix)
		_, got := fault.CreateDecisionResponse(ctx, u, evaluation.ID, "isolation_confirm_known", request, job.Evidence, signer)
		fault.Close()
		if got == nil || !cut.fired.Load() {
			t.Fatal("故障未阻止隔离事务", prefix, got)
		}
		assertResponseProtectionCounts(t, ctx, db, u.TenantID, 0, 0)
	}
	duplicate := insertContinuousTriage(t, ctx, db, u, job, "triage_isolation_duplicate", job.Request.EventID, "192.0.2.10")
	_, duplicatePlan := completeContinuous(t, ctx, db, candidate, duplicate, signer)
	if duplicatePlan.Code != "plan_already_recorded" || duplicatePlan.TaskID != "" {
		t.Fatal("重复证据产生多个待确认隔离方案", duplicatePlan)
	}
	cooldownJob := newJob("isolation_cooldown", "192.0.2.10", *source.Answer)
	cooldownEvaluation, cooldown := completeContinuous(t, ctx, db, candidate, cooldownJob, signer)
	confirmed, err := db.Runtime.CreateDecisionResponse(ctx, u, evaluation.ID, "isolation_confirm_known", request, job.Evidence, signer)
	require(t, err)
	archived, err := db.Runtime.ResponseAction(ctx, u, confirmed.TaskID)
	require(t, err)
	if confirmed.Isolation == nil || *confirmed.Isolation != *pending.Plan.Isolation ||
		archived.Kind != response.IsolateKind || archived.ResponseAction == nil || archived.ResponseAction.Host == nil ||
		archived.ResponseAction.Host.AssetRef != *request.Asset || archived.ResponseProtection == nil {
		t.Fatal("确认和签名任务之间未绑定原隔离范围", confirmed, archived)
	}
	cooldownRequest := boundDecisionRequest(cooldown)
	cooldownRequest.Asset = &cooldown.Plan.Isolation.AssetRef
	if _, err := db.Runtime.CreateDecisionResponse(ctx, u, cooldownEvaluation.ID, "isolation_early_retry", cooldownRequest, cooldownJob.Evidence, signer); !errors.Is(err, store.ErrConflict) {
		t.Fatal("原终端的重复处置绕过冷却范围", err)
	}
	boundToNewHost := assetBinding
	boundToNewHost.HostID = "host_next"
	fullAsset := saveIsolationAsset(t, ctx, db, u, "asset_ai_next", "192.0.2.15", "normal", 0, &boundToNewHost)
	excluded, err := json.Marshal(inventory.Network{Name: "保护测试网段", Prefix: "192.0.2.16/32", NetworkDomain: "验收", Purpose: "excluded", Active: true})
	require(t, err)
	_, err = db.Runtime.SaveInventory(ctx, u, "networks", "isolation_excluded", 0, excluded, "隔离保护边界")
	require(t, err)
	guard := boundToNewHost
	guard.HostID = "host_excluded"
	saveIsolationAsset(t, ctx, db, u, "asset_ai_excluded", "192.0.2.16", "normal", 0, &guard)
	check("isolation_excluded", "192.0.2.16", "target_protected", *source.Answer)
	guard.HostID = "host_critical"
	saveIsolationAsset(t, ctx, db, u, "asset_ai_critical", "192.0.2.17", "critical", 0, &guard)
	check("isolation_critical", "192.0.2.17", "target_protected", *source.Answer)
	guard.HostID = boundToNewHost.HostID
	duplicateBinding, err := json.Marshal(inventory.Asset{Name: "重复终端", NetworkDomain: "验收", Criticality: "normal", Active: true,
		Interfaces: []inventory.Interface{{Name: "eth0", IPs: []string{"192.0.2.30"}}}, EDR: &guard})
	require(t, err)
	if _, err := db.Runtime.SaveInventory(ctx, u, "assets", "asset_ai_duplicate_host", 0, duplicateBinding, "禁止重复终端"); !errors.Is(err, store.ErrConflict) {
		t.Fatal("同一租户重复活动终端绑定被接受", err)
	}
	viewer := u
	viewer.Role = "viewer"
	if _, err := db.Runtime.SaveInventory(ctx, viewer, "assets", "asset_ai_viewer", 0, duplicateBinding, "只读账号"); !errors.Is(err, response.ErrPermission) {
		t.Fatal("只读账号维护了隔离相关的资产信息", err)
	}
	different := boundToNewHost
	different.HostID, different.ConfigSHA256 = "host_mismatched_device", store.Hash("changed-private-config")
	saveIsolationAsset(t, ctx, db, u, "asset_ai_mismatched", "192.0.2.18", "normal", 0, &different)
	check("isolation_mismatched_device", "192.0.2.18", "isolation_binding_unavailable", *source.Answer)
	cutJob := newJob("isolation_changed_source", "192.0.2.10", *source.Answer)
	keyed := candidate
	keyed.TriageID = cutJob.ID
	cutEvaluation, err := db.Runtime.CreateDecisionEvaluation(ctx, u, keyed.Key(),
		decision.EvaluationRequest{PolicyID: policy.ID, ExpectedRevision: policy.Revision, TriageID: cutJob.ID})
	require(t, err)
	for _, prefix := range []string{"SELECT EXISTS(SELECT 1 FROM decision_continuous_runs", "SELECT id,revision,updated_at FROM inventory_objects"} {
		fault, cut := disconnectedStore(t, ctx, db.RuntimeDSN, prefix)
		_, got := fault.CompleteContinuousDecision(ctx, keyed, cutEvaluation.ID, cutJob.Evidence, signer)
		fault.Close()
		if got == nil || !cut.fired.Load() {
			t.Fatal("无法读取来源时仍保存了处置计划", prefix, got)
		}
	}
	supplied := cutJob.Evidence
	supplied.SHA256 = store.Hash("不同材料")
	changed, err := db.Runtime.CompleteContinuousDecision(ctx, keyed, cutEvaluation.ID, supplied, signer)
	require(t, err)
	if changed.Code != "evidence_changed" || changed.TaskID != "" {
		t.Fatal("计划允许变更原研判材料", changed)
	}
	paused := true
	_, err = db.Runtime.ChangeDecisionAutomation(ctx, u, &decision.AutomationChange{ExpectedRevision: ceiling.Revision, Ceiling: decision.Full, Paused: &paused})
	require(t, err)
	_, held := completeContinuous(t, ctx, db, candidate, newJob("isolation_paused", "192.0.2.15", *source.Answer), signer)
	if held.State != "awaiting_confirmation" || held.Plan.Level != decision.Approval || held.TaskID != "" {
		t.Fatal("暂停后仍自动签发隔离", held)
	}
	_, err = db.Runtime.StopDeviceActions(ctx, u, "isolation_cancel_pending", false)
	require(t, err)
	settings, err := db.Runtime.DecisionAutomation(ctx, u)
	require(t, err)
	emergency, err := db.Runtime.ResponseEmergency(ctx, u, "", "", 10)
	require(t, err)
	if emergency.Emergency == nil || !settings.Settings.EmergencyStopped {
		t.Fatal("验证没有进入急停状态")
	}
	_, err = db.Runtime.ResumeDeviceActions(ctx, u, emergency.Emergency.ID)
	require(t, err)
	saveAutomationCeiling(t, ctx, db, u, decision.Full, false)
	stale := newJob("isolation_stale_observation", "192.0.2.15", *source.Answer)
	fullAsset = saveIsolationAsset(t, ctx, db, u, fullAsset.ID, "192.0.2.15", "normal", fullAsset.Revision, &boundToNewHost)
	_, withheld := completeContinuous(t, ctx, db, candidate, stale, signer)
	if withheld.State != "skipped" || withheld.Code != "isolation_binding_unavailable" {
		t.Fatal("已变化资产为早先观测提供了自动授权", withheld)
	}
	isolationTestDevice(t, ctx, db, u, signer, connector)
	_, automatic := completeContinuous(t, ctx, db, candidate, newJob("isolation_full", "192.0.2.15", *source.Answer), signer)
	if automatic.State != "queued" || automatic.Plan == nil || automatic.Plan.Level != decision.Full ||
		automatic.Plan.Impact != "high" || automatic.Plan.Isolation == nil || automatic.Plan.Isolation.AssetRevision != fullAsset.Revision || automatic.TaskID == "" {
		t.Fatal("全自动的显式隔离策略没有签发限定任务", automatic)
	}
	saveAutomationCeiling(t, ctx, db, u, decision.Conditional, false)
	quotaBinding := assetBinding
	quotaBinding.HostID = "host_quota"
	saveIsolationAsset(t, ctx, db, u, "asset_ai_quota", "192.0.2.19", "normal", 0, &quotaBinding)
	quotaJob := newJob("isolation_quota", "192.0.2.19", *source.Answer)
	quotaEvaluation, quota := completeContinuous(t, ctx, db, candidate, quotaJob, signer)
	quotaRequest := boundDecisionRequest(quota)
	quotaRequest.Asset = &quota.Plan.Isolation.AssetRef
	if _, err := db.Runtime.CreateDecisionResponse(ctx, u, quotaEvaluation.ID, "isolation_exceeded_quota", quotaRequest, quotaJob.Evidence, signer); !errors.Is(err, response.ErrQuota) {
		t.Fatal("隔离的人工确认绕过了共同处置额度", err)
	}
}
