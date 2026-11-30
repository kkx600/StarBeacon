package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/decision"
	"github.com/kkx600/StarBeacon/internal/gatewayblock"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/playbook"
	"github.com/kkx600/StarBeacon/internal/triage"
)

// 原业务入口处理设备权限。编排步骤键额外限制本次输入与当前人工步骤的绑定。
func playbookStepForKey(ctx context.Context, tx pgx.Tx, u model.Principal, key, kind string) (playbook.Run, playbook.Step, error) {
	var run playbook.Run
	var step playbook.Step
	id, index, reserved, err := playbook.ParseStepKey(key)
	if err != nil {
		return run, step, ErrConflict
	}
	if !reserved {
		return run, step, nil
	}
	run, err = readPlaybookRun(tx.QueryRow(ctx, `SELECT `+playbookRunColumns+playbookRunOwner+` AND r.id=$3 FOR SHARE OF r`, u.TenantID, u.ID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return run, step, ErrConflict
	}
	if err != nil {
		return run, step, err
	}
	step, ok := run.Current()
	if !ok || len(run.Results) != index || step.Kind != kind {
		return run, step, ErrConflict
	}
	return run, step, nil
}

func checkPlaybookTriage(ctx context.Context, tx pgx.Tx, u model.Principal, key string, input triage.Request, evidence triage.Evidence, automaticRun string) error {
	if strings.HasPrefix(key, "pb_auto_") {
		if automaticRun == "" {
			return ErrConflict
		}
		if err := lockDecisionAutomation(ctx, tx, u.TenantID); err != nil {
			return err
		}
		run, err := loadAutomaticPlaybook(ctx, tx, u.TenantID, automaticRun)
		if err != nil {
			return err
		}
		step, ok := run.Current()
		settings, err := decisionAutomationSettings(ctx, tx, u.TenantID)
		if err != nil {
			return err
		}
		if !ok || step.Kind != "triage" || run.actor.ID != u.ID || run.actor.CredentialRevision != u.CredentialRevision ||
			settings.Paused || settings.EmergencyStopped || playbookModelKey(run, step) != key || run.Automation.Deadline == nil || !run.Automation.Deadline.After(time.Now()) ||
			!input.ManualOnly || input.ObservationOnly || input.ProviderID != step.Model.ID || input.ProviderRevision != step.Model.Revision ||
			input.EventID != run.Alert.EventID || input.RawSHA256 != run.Alert.RawSHA256 || evidence.SHA256 != run.material.Evidence.SHA256 {
			return ErrConflict
		}
		allowed, err := automaticPlaybookAuthorized(ctx, tx, run)
		if err != nil || allowed {
			return err
		}
		return playbook.ErrPermission
	}
	run, step, err := playbookStepForKey(ctx, tx, u, key, "triage")
	if err != nil || run.ID == "" {
		return err
	}
	if !input.ManualOnly || input.ObservationOnly || run.Alert.EventID != input.EventID || run.Alert.RawSHA256 != input.RawSHA256 ||
		step.Model.ID != input.ProviderID || step.Model.Revision != input.ProviderRevision {
		return ErrConflict
	}
	return playbookActor(ctx, tx, u)
}

func playbookModelDispatchable(ctx context.Context, tx pgx.Tx, tenant, id, owner, keyHash string, job triage.Job) (bool, error) {
	if err := lockDecisionAutomation(ctx, tx, tenant); err != nil {
		return false, err
	}
	run, err := loadAutomaticPlaybook(ctx, tx, tenant, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	step, ok := run.Current()
	if !ok || step.Kind != "triage" || run.Automation.Deadline == nil || !run.Automation.Deadline.After(time.Now()) || run.actor.ID != owner || Hash(playbookModelKey(run, step)) != keyHash ||
		job.Request.EventID != run.Alert.EventID || job.Evidence.SHA256 != run.material.Evidence.SHA256 {
		return false, nil
	}
	settings, err := decisionAutomationSettings(ctx, tx, tenant)
	if err != nil || settings.Paused || settings.EmergencyStopped {
		return false, err
	}
	return automaticPlaybookAuthorized(ctx, tx, run)
}

func checkPlaybookPlugin(ctx context.Context, tx pgx.Tx, u model.Principal, key string, e decision.Evaluation, input decision.ResponseRequest, now time.Time) error {
	run, step, err := playbookStepForKey(ctx, tx, u, key, "plugin")
	if err != nil || run.ID == "" {
		return err
	}
	b := step.Plugin
	triaged := triageResult(run)
	if !run.ApprovalActive(now) || run.Alert.EventID != e.Result.EventID || run.Alert.RawSHA256 != e.Result.RawSHA256 ||
		triaged.Outcome != "triage_confirmed" || triaged.Reference != e.Result.TriageID || e.Policy.ID != b.Policy.ID || e.Policy.Revision != b.Policy.Revision ||
		input.SensorID != b.SensorID || input.RegistrationID != b.RegistrationID || input.ConnectorID != b.ConnectorID || input.ConfigSHA256 != b.ConfigSHA256 || input.TTLSeconds != b.TTLSeconds {
		return ErrConflict
	}
	if !b.Isolates() {
		if e.Result.CandidateAction != "block_source" || input.Asset != nil {
			return ErrConflict
		}
		return nil
	}
	if len(run.Results) < 2 || e.Result.CandidateAction != "isolate_host" {
		return ErrConflict
	}
	target := run.Results[len(run.Results)-2].Isolation
	if target == nil || e.Isolation == nil || !e.Isolation.Matches(input) || e.Isolation.AssetRef != target.AssetRef || e.Isolation.HostID != target.HostID {
		return ErrConflict
	}
	return nil
}

func checkPlaybookGateway(ctx context.Context, tx pgx.Tx, u model.Principal, key string, e *gatewayEvidence, p gatewayblock.Policy, now time.Time) error {
	run, step, err := playbookStepForKey(ctx, tx, u, key, "gateway")
	if err != nil || run.ID == "" {
		return err
	}
	if !run.ApprovalActive(now) || run.Alert.EventID != e.EventID || run.Alert.RawSHA256 != e.RawSHA256 ||
		run.Alert.SensorID != e.SensorID || run.Alert.RegistrationID != e.RegistrationID ||
		step.Gateway.ID != p.ID || step.Gateway.Revision != p.Revision || p.Definition.FollowUp != nil {
		return ErrConflict
	}
	allowed, err := playbookGatewayAllowed(ctx, tx, u.TenantID)
	if err != nil {
		return err
	}
	if !allowed {
		return gatewayblock.ErrPermission
	}
	e.PlaybookRunID = run.ID
	e.Deadline = run.Results[len(run.Results)-1].At.Add(playbook.ApprovalWindow)
	return nil
}

func playbookGatewayAllowed(ctx context.Context, tx pgx.Tx, tenant string) (bool, error) {
	settings, err := decisionAutomationSettings(ctx, tx, tenant)
	return err == nil && !settings.EmergencyStopped && settings.Effective(decision.Approval) == decision.Approval, err
}

func manualPlaybookGatewayDispatchable(ctx context.Context, tx pgx.Tx, tenant string, request gatewayEvidence,
	policy gatewayblock.Policy, settings decision.AutomationSettings, now time.Time) (bool, error) {
	if settings.Effective(decision.Approval) != decision.Approval {
		return false, nil
	}
	run, err := readPlaybookRun(tx.QueryRow(ctx, `SELECT `+playbookRunColumns+playbookRunOwner+` AND r.id=$3`, tenant, request.ActorID, request.PlaybookRunID))
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	step, ok := run.Current()
	if run.Automation != nil || !ok {
		return false, nil
	}
	approval := run
	if step.Kind == "verify" && len(run.Results) >= 2 {
		index := len(run.Results) - 1
		last := run.Results[index]
		if last.Kind != "gateway" || last.Reference != request.ID || last.Outcome != "requested" {
			return false, nil
		}
		step, approval.Results = run.Definition.Steps[index], run.Results[:index]
	}
	if step.Kind != "gateway" || !approval.ApprovalActive(now) ||
		step.Gateway.ID != policy.ID || step.Gateway.Revision != policy.Revision || run.Alert.EventID != request.EventID ||
		run.Alert.RawSHA256 != request.RawSHA256 || run.Alert.SensorID != request.SensorID || run.Alert.RegistrationID != request.RegistrationID {
		return false, nil
	}
	var allowed bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users u JOIN tenants t ON t.id=u.tenant_id WHERE u.tenant_id=$1 AND u.id=$2
		AND u.active AND t.active AND (u.role='admin' OR u.decision_policy_access))`, tenant, request.ActorID).Scan(&allowed)
	return allowed, err
}
