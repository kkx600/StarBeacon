package store

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/decision"
	"github.com/kkx600/StarBeacon/internal/gatewayblock"
	"github.com/kkx600/StarBeacon/internal/notify"
	"github.com/kkx600/StarBeacon/internal/playbook"
	responseapi "github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/triage"
	"github.com/kkx600/StarBeacon/internal/watchlist"
)

type playbookAction struct {
	intent       responseapi.Intent
	policy       gatewayblock.Policy
	devicePolicy decision.Record
	gateway      gatewayEvidence
	level        decision.Level
	approvals    int
	review       bool
}

func playbookGatewayDispatchable(ctx context.Context, tx pgx.Tx, tenant string, request gatewayEvidence,
	policy gatewayblock.Policy, settings decision.AutomationSettings, now time.Time) (bool, error) {
	var automatic bool
	err := tx.QueryRow(ctx, `SELECT automation IS NOT NULL FROM playbook_runs WHERE tenant_id=$1 AND id=$2 AND expires_at>now()`, tenant, request.PlaybookRunID).Scan(&automatic)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !automatic {
		return manualPlaybookGatewayDispatchable(ctx, tx, tenant, request, policy, settings, now)
	}
	run, err := loadAutomaticPlaybook(ctx, tx, tenant, request.PlaybookRunID)
	if err != nil {
		return false, err
	}
	if run.actor.ID != request.ActorID || run.Alert.EventID != request.EventID || run.Alert.RawSHA256 != request.RawSHA256 ||
		settings.Paused || run.Automation.State != "running" || len(run.Automation.Effects) == 0 {
		return false, nil
	}
	effect := run.Automation.Effects[len(run.Automation.Effects)-1]
	step, ok := run.Definition.Step(effect.StepID)
	if !ok || step.Kind != "gateway" || effect.Reference != request.ID || effect.State != "pending" || step.Gateway.ID != policy.ID ||
		step.Gateway.Revision != policy.Revision || !step.Flow.Scope.Contains(run.Alert) {
		return false, nil
	}
	authorized, err := automaticPlaybookAuthorized(ctx, tx, run)
	if err != nil || !authorized {
		return false, err
	}
	high, err := decisionGatewayHighImpact(ctx, tx, tenant, []string{run.Alert.SourceIP, run.Alert.DestinationIP}, policy.Definition.LeaseSeconds, 300)
	if err != nil {
		return false, err
	}
	required := decision.Conditional
	if high {
		required = decision.Full
	}
	return playbookActionDispatchable(ctx, tx, run, step, playbookAction{level: required, approvals: step.Flow.Approvals()}, settings, now)
}

func playbookActionDispatchable(ctx context.Context, tx pgx.Tx, r automaticPlaybookRun, step playbook.Step, prepared playbookAction,
	settings decision.AutomationSettings, now time.Time) (bool, error) {
	level := settings.Effective(r.Definition.Automation.Level)
	if level == decision.Observe || settings.Paused || settings.EmergencyStopped {
		return false, nil
	}
	parent, _ := r.Definition.Parent(step.Flow.ID)
	required := prepared.approvals
	if parent.Kind == "approval" {
		required = max(required, parent.Flow.Approvals())
	}
	if parent.Kind == "approval" || prepared.review || required > 1 || level.Below(prepared.level) ||
		!settings.AllowsAutomatic(prepared.level, minTime(r.material.Alert.ObservedAt, r.material.Alert.ReceivedAt)) {
		return playbookActionApproved(ctx, tx, r, step, required, now)
	}
	return true, nil
}

func authorizePlaybookStep(ctx context.Context, tx pgx.Tx, r *automaticPlaybookRun, step playbook.Step, signer ed25519.PrivateKey,
	settings decision.AutomationSettings, result playbook.Result, next *time.Time) error {
	prepared, err := preparePlaybookAction(ctx, tx, *r, step, result.At)
	if err != nil {
		return playbookActionFailure(r, step, result, next, err)
	}
	observed := minTime(r.material.Alert.ObservedAt, r.material.Alert.ReceivedAt)
	level := settings.Effective(r.Definition.Automation.Level)
	if level == decision.Observe {
		failPlaybookStep(r, step, result.At, "observation_only", step.Flow.OnFailure)
		return nil
	}
	parent, _ := r.Definition.Parent(step.Flow.ID)
	required := prepared.approvals
	if parent.Kind == "approval" {
		required = max(required, parent.Flow.Approvals())
	}
	if parent.Kind == "approval" || prepared.review || required > 1 || level.Below(prepared.level) || !settings.AllowsAutomatic(prepared.level, observed) {
		approved, err := playbookActionApproved(ctx, tx, *r, step, required, result.At)
		if err != nil {
			return err
		}
		if !approved {
			if slices.ContainsFunc(r.Results, func(previous playbook.Result) bool {
				return previous.Outcome == "approved" && previous.Approval != nil && previous.Approval.ActionID == step.Flow.ID
			}) {
				failPlaybookStep(r, step, result.At, "authorization_revoked", step.Flow.OnFailure)
				return nil
			}
			return beginPlaybookApproval(ctx, tx, r, step, step, required, result.At, next)
		}
	}
	// 动作及运行进度同事务。只有明确未登记任务的可恢复错误才进入重试。
	sp, err := tx.Begin(ctx)
	if err != nil {
		return err
	}
	effect, err := createPlaybookEffect(ctx, sp, *r, step, prepared, signer, result.At)
	if err != nil {
		if undone := sp.Rollback(ctx); undone != nil {
			return errors.Join(err, undone)
		}
		return playbookActionFailure(r, step, result, next, err)
	}
	if err := sp.Commit(ctx); err != nil {
		return err
	}
	r.Automation.Effects = append(r.Automation.Effects, effect)
	result.Outcome, result.TaskID, result.Reference, result.LeaseUntil = "action_queued", effect.TaskID, effect.Reference, effect.LeaseUntil
	advancePlaybookStep(r, result, step.Flow.Next)
	return nil
}

func playbookActionFailure(r *automaticPlaybookRun, step playbook.Step, result playbook.Result, next *time.Time, err error) error {
	switch {
	case errors.Is(err, responseapi.ErrUnavailable):
		retryPlaybookStep(r, step, result, "device_unavailable", next)
	case errors.Is(err, watchlist.ErrProtected):
		failPlaybookStep(r, step, result.At, "protected", step.Flow.OnFailure)
	case errors.Is(err, gatewayblock.ErrLimit), errors.Is(err, responseapi.ErrQuota):
		failPlaybookStep(r, step, result.At, "action_quota", step.Flow.OnFailure)
	case errors.Is(err, pgx.ErrNoRows), errors.Is(err, playbook.ErrSource), errors.Is(err, ErrConflict), errors.Is(err, gatewayblock.ErrInput),
		errors.Is(err, gatewayblock.ErrIneligible), errors.Is(err, responseapi.ErrDeviceScope), errors.Is(err, responseapi.ErrHostBinding), errors.Is(err, responseapi.ErrInput):
		failPlaybookStep(r, step, result.At, "authorization_denied", step.Flow.OnFailure)
	default:
		return err
	}
	return nil
}

func preparePlaybookAction(ctx context.Context, tx pgx.Tx, r automaticPlaybookRun, step playbook.Step, now time.Time) (playbookAction, error) {
	var out playbookAction
	out.approvals = step.Flow.Approvals()
	prior := lastPlaybookResult(r.Run, "protection")
	if prior.Outcome != "protection_checked" {
		return out, playbook.ErrSource
	}
	if step.Plugin == nil || !step.Plugin.Isolates() {
		if !step.Flow.Scope.Contains(r.Alert) {
			return out, playbook.ErrSource
		}
		if _, err := playbookProtection(ctx, tx, r.actor.TenantID, r.Run, step, now); err != nil {
			return out, err
		}
	}
	if step.Kind == "gateway" {
		return preparePlaybookGateway(ctx, tx, r, step, out, now)
	}
	return preparePlaybookPlugin(ctx, tx, r, step, out, now)
}

func preparePlaybookPlugin(ctx context.Context, tx pgx.Tx, r automaticPlaybookRun, step playbook.Step, out playbookAction, now time.Time) (playbookAction, error) {
	b := *step.Plugin
	prior := lastPlaybookResult(r.Run, "triage")
	if prior.Outcome != "triage_confirmed" || prior.Reference == "" {
		return out, playbook.ErrSource
	}
	tenant := r.actor.TenantID
	job, err := scanTriage(tx.QueryRow(ctx, `SELECT `+triageJSON+` FROM alert_triage_jobs
		WHERE tenant_id=$1 AND id=$2 AND created_by=$3 AND playbook_run_id=$4 AND expires_at>now() FOR SHARE`,
		tenant, prior.Reference, r.actor.ID, r.ID))
	if err != nil {
		return out, err
	}
	if !job.Request.ManualOnly || job.Evidence.SHA256 != r.material.Evidence.SHA256 {
		return out, playbook.ErrSource
	}
	// 仅在核对过运行绑定后，评估当前编排授权的策略。作业仍作为仅供编排使用的材料持久化。
	job.Request.ManualOnly = false
	current, err := playbookPluginQualified(ctx, tx, tenant, b, playbook.ModelBinding{ID: job.Request.ProviderID, Revision: job.Request.ProviderRevision}, true)
	if err != nil {
		return out, err
	}
	if !current {
		return out, playbook.ErrSource
	}
	policy, err := readDecisionPolicy(tx.QueryRow(ctx, `SELECT `+decisionPolicyColumns+` FROM decision_policies h JOIN decision_policy_revisions v
		ON (v.tenant_id,v.policy_id,v.revision)=(h.tenant_id,h.id,h.revision) WHERE h.tenant_id=$1 AND h.id=$2 FOR SHARE OF h`, tenant, b.Policy.ID))
	if err != nil {
		return out, err
	}
	if !policy.Active || policy.Revision != b.Policy.Revision || policy.Definition.Continuous == nil {
		return out, playbook.ErrSource
	}
	provider, err := decisionProviderCurrent(ctx, tx, tenant, *policy.Definition.Continuous, job)
	if err != nil {
		return out, err
	}
	if !provider || decision.ManualPlanReason(policy, job) != "" {
		return out, playbook.ErrSource
	}
	if err := checkDeviceObserver(ctx, tx, tenant, b.SensorID, b.ConnectorID, r.Alert.SensorID, r.Alert.RegistrationID); err != nil {
		return out, err
	}
	work, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	evaluation, err := decision.Evaluate(work, policy, job, now)
	if err != nil || evaluation.Status != "matched" {
		return out, playbook.ErrSource
	}
	out.intent = responseapi.Intent{ConnectorID: b.ConnectorID, ConfigSHA256: b.ConfigSHA256, TargetIP: evaluation.TargetIP,
		TTLSeconds: b.TTLSeconds, Reason: "已发布编排 " + r.ID}
	out.devicePolicy = policy
	out.level, out.approvals = decision.Full, max(out.approvals, policy.Definition.RequiredApprovals())
	if b.Isolates() {
		target := lastPlaybookResult(r.Run, "protection").Isolation
		if target == nil || !step.Flow.Scope.ContainsHost(r.Alert, target.Addresses, r.material.Evidence.Endpoint != nil) {
			return out, responseapi.ErrHostBinding
		}
		bound, err := preparePlaybookIsolation(ctx, tx, r, b, policy, evaluation, job, now)
		if err != nil {
			return out, err
		}
		out.intent.Asset = &bound
	} else {
		if job.Answer.Recommendation != "block_source" || !responseapi.ValidTarget(evaluation.TargetIP) || evaluation.TargetIP != decisionFact(r.material.Evidence, "source.ip") {
			return out, playbook.ErrSource
		}
		if policy.Definition.Continuous.Automatic != nil {
			if _, code, err := decision.AutomaticIntent(work, policy, job, r.material.Evidence, now); err != nil || code != "policy_authorized" {
				return out, playbook.ErrSource
			}
		}
		if err := decisionDestination(ctx, tx, policy, r.material.Evidence, b.SensorID, b.RegistrationID, now); err != nil {
			return out, err
		}
		if policy.Definition.SmallSourceBlock(evaluation.TargetIP, b.TTLSeconds, false) {
			high, err := decisionGatewayHighImpact(ctx, tx, tenant, []string{evaluation.TargetIP}, b.TTLSeconds, policy.Definition.SmallBlockLimit())
			if err != nil {
				return out, err
			}
			if !high {
				out.level = decision.Conditional
			}
		}
	}
	// 底层策略只允许确认时，编排级别不能替它授权。
	out.review = policy.Definition.Level().Below(out.level)
	if !out.review {
		state, err := deviceQualification(ctx, tx, tenant, b.ConnectorID, b.ConfigSHA256, policyLease(policy.Definition))
		if err != nil {
			return out, err
		}
		out.review = state != DeviceVerified
	}
	if !out.review && policy.Definition.Continuous.Automatic != nil {
		allowed, err := automaticScoreAllowed(ctx, tx, tenant, policy, job)
		if err != nil {
			return out, err
		}
		out.review = !allowed
	}
	return out, nil
}

func preparePlaybookIsolation(ctx context.Context, tx pgx.Tx, r automaticPlaybookRun, b playbook.PluginBinding, policy decision.Record,
	result decision.Result, job triage.Job, now time.Time) (responseapi.AssetRef, error) {
	binding, target, err := resolveIsolation(ctx, tx, r.actor.TenantID, r.material.Evidence)
	if err != nil {
		return target.AssetRef, err
	}
	prior := lastPlaybookResult(r.Run, "protection").Isolation
	if prior == nil || prior.AssetRef != target.AssetRef || prior.HostID != target.HostID || binding.SensorID != b.SensorID ||
		binding.RegistrationID != b.RegistrationID || binding.ConnectorID != b.ConnectorID || binding.ConfigSHA256 != b.ConfigSHA256 {
		return target.AssetRef, responseapi.ErrHostBinding
	}
	if _, err := checkIsolationProtection(ctx, tx, policy, r.material.Evidence, binding, target, now); err != nil {
		return target.AssetRef, err
	}
	seal, err := (decision.Evaluation{SchemaVersion: decision.EvaluationSchema, TenantID: r.actor.TenantID, ID: r.ID, CreatedBy: r.actor.ID,
		ExpiresAt: now.Add(time.Minute), Policy: policy, Result: result, Isolation: &binding}).Seal()
	if err != nil || decision.IsolationEvidence(ctx, seal, policy, job, r.material.Evidence, target, now) != "" {
		return target.AssetRef, playbook.ErrSource
	}
	return target.AssetRef, nil
}

func preparePlaybookGateway(ctx context.Context, tx pgx.Tx, r automaticPlaybookRun, step playbook.Step, out playbookAction, now time.Time) (playbookAction, error) {
	if lastPlaybookResult(r.Run, "triage").Outcome != "triage_confirmed" {
		return out, playbook.ErrSource
	}
	tenant := r.actor.TenantID
	out.gateway, _ = gatewayObservation(r.material.Alert)
	if !out.gateway.Flow.Valid() {
		return out, gatewayblock.ErrIneligible
	}
	var err error
	out.policy, err = gatewayPolicy(ctx, tx, tenant, step.Gateway.ID)
	if err != nil {
		return out, err
	}
	settings, err := gatewaySettings(ctx, tx, tenant)
	if err != nil {
		return out, err
	}
	if out.policy.Revision != step.Gateway.Revision || out.policy.Definition.Trigger != gatewayblock.Review || out.policy.Definition.FollowUp != nil || !out.gateway.qualifies(out.policy, settings, now) {
		return out, gatewayblock.ErrIneligible
	}
	out.gateway.Executor = out.policy.Definition.Executor
	err = tx.QueryRow(ctx, `SELECT revision FROM alert_assessments WHERE tenant_id=$1 AND event_id=$2 AND raw_sha256=$3
		AND record->'spec'->>'verdict'='confirmed' AND expires_at>now() FOR SHARE`, tenant, r.Alert.EventID, r.Alert.RawSHA256).Scan(&out.gateway.AssessmentRevision)
	if err != nil {
		return out, err
	}
	if _, err := gatewayProtection(ctx, tx, tenant, out.gateway, now); err != nil {
		return out, err
	}
	high, err := decisionGatewayHighImpact(ctx, tx, tenant, []string{r.Alert.SourceIP, r.Alert.DestinationIP}, out.policy.Definition.LeaseSeconds, 300)
	out.level = decision.Conditional
	if high {
		out.level = decision.Full
	}
	return out, err
}

func createPlaybookEffect(ctx context.Context, tx pgx.Tx, r automaticPlaybookRun, step playbook.Step, action playbookAction,
	signer ed25519.PrivateKey, now time.Time) (playbook.Effect, error) {
	verify, _ := r.Definition.Step(step.Flow.Next)
	compensation, _ := r.Definition.Step(verify.Flow.Next)
	out := playbook.Effect{StepID: step.Flow.ID, Kind: step.Kind, Method: compensation.Flow.Compensation, State: "pending"}
	key := "pb_effect_" + Hash(r.ID + "/" + step.Flow.ID)[:48]
	if step.Kind == "gateway" {
		tenant := r.actor.TenantID
		if err := lockGatewayBlocks(ctx, tx, tenant); err != nil {
			return out, err
		}
		count, err := pendingGatewayCount(ctx, tx, tenant)
		if err != nil {
			return out, err
		}
		if count >= gatewayPendingLimit {
			return out, gatewayblock.ErrLimit
		}
		action.gateway.PlaybookRunID, action.gateway.KeyHash, action.gateway.Deadline = r.ID, Hash(key), *r.Automation.Deadline
		request, err := insertGatewayRequest(ctx, tx, tenant, action.gateway, action.policy, r.actor.ID)
		out.Reference, out.TaskID = request.ID, request.TaskID
		return out, err
	}
	kind := "response.block"
	target := action.intent.TargetIP
	if step.Plugin.Isolates() {
		kind = responseapi.IsolateKind
		target = lastPlaybookResult(r.Run, "protection").Isolation.HostID
	}
	if config := action.devicePolicy.Definition.Continuous.Automatic; config != nil {
		code, err := decisionActionLimits(ctx, tx, action.devicePolicy, r.Alert.EventID, r.Alert.RawSHA256, *config, kind, target)
		if err != nil {
			return out, err
		}
		if code != "" {
			return out, responseapi.ErrQuota
		}
	}
	raw, err := json.Marshal(action.intent)
	if err != nil {
		return out, err
	}
	out.TaskID, err = createDecisionTaskTx(ctx, tx, r.actor, step.Plugin.SensorID, kind, key, raw, signer, true)
	if err != nil {
		return out, err
	}
	if _, err := tx.Exec(ctx, `UPDATE sensor_tasks SET playbook_run_id=$3,playbook_policy_id=$4 WHERE tenant_id=$1 AND id=$2`,
		r.actor.TenantID, out.TaskID, r.ID, action.devicePolicy.ID); err != nil {
		return out, err
	}
	lease := now.Add(time.Duration(action.intent.TTLSeconds) * time.Second)
	out.Reference, out.LeaseUntil = out.TaskID, &lease
	return out, err
}

func playbookTaskDispatchable(ctx context.Context, tx pgx.Tx, tenant, runID, taskID string, now time.Time) (bool, error) {
	run, err := loadAutomaticPlaybook(ctx, tx, tenant, runID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil || run.Automation.State != "running" || len(run.Automation.Effects) == 0 {
		return false, err
	}
	effect := run.Automation.Effects[len(run.Automation.Effects)-1]
	step, ok := run.Definition.Step(effect.StepID)
	if !ok || step.Kind != "plugin" || effect.TaskID != taskID || effect.State != "pending" {
		return false, nil
	}
	authorized, err := automaticPlaybookAuthorized(ctx, tx, run)
	if err != nil || !authorized {
		return false, err
	}
	settings, err := decisionAutomationSettings(ctx, tx, tenant)
	if err != nil || settings.EmergencyStopped || settings.Paused {
		return false, err
	}
	prepared, err := preparePlaybookAction(ctx, tx, run, step, now)
	if errors.Is(err, watchlist.ErrProtected) || errors.Is(err, playbook.ErrSource) || errors.Is(err, responseapi.ErrHostBinding) ||
		errors.Is(err, responseapi.ErrDeviceScope) || errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return playbookActionDispatchable(ctx, tx, run, step, prepared, settings, now)
}

func runPlaybookVerification(ctx context.Context, tx pgx.Tx, r *automaticPlaybookRun, step playbook.Step, result playbook.Result, next *time.Time) error {
	if len(r.Automation.Effects) == 0 {
		return playbook.ErrSource
	}
	effect := &r.Automation.Effects[len(r.Automation.Effects)-1]
	read, err := verifyPlaybookAction(ctx, tx, r.actor, result, playbook.Result{Kind: effect.Kind, Reference: effect.Reference, TaskID: effect.TaskID})
	if errors.Is(err, playbook.ErrNotReady) {
		*next = result.At.Add(playbookPollInterval)
		return nil
	}
	if err != nil {
		return err
	}
	effect.TaskID, effect.LeaseUntil = read.TaskID, read.LeaseUntil
	switch read.Outcome {
	case "plugin_readback", "gateway_readback", "gateway_flow_paused":
		effect.State = "verified"
		advancePlaybookStep(r, read, step.Flow.Next)
	case "authorization_denied":
		effect.State = "not_applied"
		failPlaybookStep(r, step, result.At, read.Outcome, step.Flow.OnFailure)
	default:
		failPlaybookStep(r, step, result.At, read.Outcome, step.Flow.OnFailure)
	}
	return nil
}

func deliverPlaybookNotice(ctx context.Context, tx pgx.Tx, r *automaticPlaybookRun, step playbook.Step, result playbook.Result, next *time.Time) error {
	tenant, number := r.actor.TenantID, playbookStepNumber(r.Definition, step.Flow.ID)
	event := notify.ResponseEvent{Kind: notify.ResponsePlaybookNotification, ObjectID: r.ID, Step: number, OccurredAt: result.At}
	if err := queueResponseNoticeForChannels(ctx, tx, tenant, event, step.Flow.ChannelIDs); err != nil {
		return err
	}
	var processed bool
	if err := tx.QueryRow(ctx, `SELECT processed FROM response_notification_outbox WHERE tenant_id=$1 AND kind=$2 AND object_id=$3 AND step=$4`,
		tenant, event.Kind, event.ObjectID, event.Step).Scan(&processed); err != nil {
		return err
	}
	if !processed {
		*next = result.At.Add(playbookPollInterval)
		return nil
	}
	upstream := "response:" + event.Kind + ":" + event.ObjectID + ":" + strconv.Itoa(number)
	var total, waiting, accepted, uncertain int
	if err := tx.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE d.state IN ('queued','running','retry')),
		count(*) FILTER(WHERE d.state IN ('accepted','transport_written')),count(*) FILTER(WHERE d.state='uncertain')
		FROM notification_batches b JOIN notification_deliveries d ON d.tenant_id=b.tenant_id AND d.batch_id=b.id
		WHERE b.tenant_id=$1 AND b.upstream_batch_id=$2`, tenant, upstream).Scan(&total, &waiting, &accepted, &uncertain); err != nil {
		return err
	}
	if waiting > 0 {
		*next = result.At.Add(playbookPollInterval)
		return nil
	}
	if uncertain > 0 {
		result.Outcome = "notification_unknown"
		r.Results = append(r.Results, result)
		stopPlaybook(r, "unknown", result.Outcome, "")
		return noticeUnknownPlaybook(ctx, tx, *r, step, result.At)
	}
	if total == 0 || accepted != total {
		failPlaybookStep(r, step, result.At, "notification_failed", step.Flow.OnFailure)
		return nil
	}
	result.Outcome, result.Reference = "notification_accepted", upstream
	advancePlaybookStep(r, result, step.Flow.Next)
	return nil
}
