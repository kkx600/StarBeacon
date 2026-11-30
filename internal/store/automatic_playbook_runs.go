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
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/decision"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/notify"
	"github.com/kkx600/StarBeacon/internal/playbook"
	"github.com/kkx600/StarBeacon/internal/secrets"
	"github.com/kkx600/StarBeacon/internal/triage"
	"github.com/kkx600/StarBeacon/internal/watchlist"
	"github.com/riverqueue/river"
)

const playbookPollInterval = 2 * time.Second

type automaticPlaybookRun struct {
	playbook.Run
	actor    model.Principal
	material playbookMaterial
}

type playbookTriageSubmission struct {
	actor    model.Principal
	input    triage.Request
	evidence triage.Evidence
	runID    string
	key      string
}

func lockPlaybookAutomation(ctx context.Context, tx pgx.Tx, tenant string) error {
	if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout='2s'; SET LOCAL statement_timeout='5s'`); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended($1,0))`, tenant+"/users"); err != nil {
		return err
	}
	return lockDecisionAutomation(ctx, tx, tenant)
}

func loadAutomaticPlaybook(ctx context.Context, tx pgx.Tx, tenant, id string) (automaticPlaybookRun, error) {
	var out automaticPlaybookRun
	r, err := readPlaybookRun(tx.QueryRow(ctx, `SELECT `+playbookRunColumns+` WHERE r.tenant_id=$1 AND r.id=$2
		AND r.automation IS NOT NULL AND r.expires_at>now() FOR UPDATE OF r`, tenant, id))
	if err != nil {
		return out, err
	}
	out.Run = r
	out.actor.TenantID, out.actor.Role = tenant, "admin"
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT owner_id,actor_revision,material FROM playbook_runs WHERE tenant_id=$1 AND id=$2`, tenant, id).
		Scan(&out.actor.ID, &out.actor.CredentialRevision, &raw); err != nil {
		return out, err
	}
	if json.Unmarshal(raw, &out.material) != nil {
		return out, playbook.ErrSource
	}
	a := out.material.Alert
	bound, err := playbook.BindAlert(r.Definition, a)
	seal, sealErr := triage.Seal(out.material.Evidence)
	if err != nil || a.TenantID != tenant || bound != r.Alert || sealErr != nil || seal.SHA256 != out.material.Evidence.SHA256 ||
		seal.EventID != a.EventID || seal.RawSHA256 != a.RawSHA256 || !seal.ObservedAt.Equal(a.ObservedAt) {
		return out, playbook.ErrSource
	}
	return out, nil
}

// 发布者和已发布修订一直与原运行绑定。编辑草稿不会取得发送设备动作的权限。
func automaticPlaybookAuthorized(ctx context.Context, tx pgx.Tx, r automaticPlaybookRun) (bool, error) {
	var id string
	err := tx.QueryRow(ctx, `SELECT h.id FROM playbooks h JOIN playbook_revisions v
		ON (v.tenant_id,v.playbook_id,v.revision)=(h.tenant_id,h.id,h.published_revision)
		JOIN users u ON u.tenant_id=h.tenant_id AND u.id=h.publisher_id AND u.revision=h.publisher_revision AND u.role='admin' AND u.active
		JOIN tenants t ON t.id=h.tenant_id AND t.active
		WHERE h.tenant_id=$1 AND h.id=$2 AND h.published_revision=$3 AND h.publisher_id=$4 AND h.publisher_revision=$5 AND v.sha256=$6 FOR SHARE OF h`,
		r.actor.TenantID, r.PlaybookID, r.Revision.Revision, r.actor.ID, r.actor.CredentialRevision, r.SHA256).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func saveAutomaticPlaybook(ctx context.Context, tx pgx.Tx, r *automaticPlaybookRun, due *time.Time, u model.Principal, audit string) error {
	r.RefreshState()
	if !r.Automation.Valid(r.Definition) || len(r.Results) > playbook.MaxRunResults {
		return playbook.ErrSource
	}
	if !r.Automation.Active() {
		due = nil
	}
	if slices.Contains([]string{"compensating", "cancelled", "failed", "unknown"}, r.Automation.State) {
		if err := cancelPlaybookNotices(ctx, tx, u.TenantID, r.ID); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE playbook_runs SET automation=$3,results=$4,due_at=$5 WHERE tenant_id=$1 AND id=$2 AND automation IS NOT NULL`,
		u.TenantID, r.ID, r.Automation, r.Results, due); err != nil {
		return err
	}
	if audit != "" {
		return insertOperationAudit(ctx, tx, u, audit, r.ID, model.RequestMetadataFrom(ctx).RequestID)
	}
	return nil
}

func cancelPlaybookNotices(ctx context.Context, tx pgx.Tx, tenant, run string) error {
	if _, err := tx.Exec(ctx, `UPDATE response_notification_outbox SET processed=true
		WHERE tenant_id=$1 AND kind=$2 AND object_id=$3 AND NOT processed`, tenant, notify.ResponsePlaybookNotification, run); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE notification_deliveries d SET state='cancelled',version=d.version+1,updated_at=clock_timestamp()
		FROM notification_batches b WHERE d.tenant_id=$1 AND b.tenant_id=d.tenant_id AND b.id=d.batch_id
		AND starts_with(b.upstream_batch_id,$2) AND d.state IN ('queued','retry')`, tenant, "response:"+notify.ResponsePlaybookNotification+":"+run+":")
	return err
}

func (p *Postgres) SweepAutomaticPlaybooks(ctx context.Context, tenant string, queue *river.Client[pgx.Tx], vault *secrets.Vault, signer ed25519.PrivateKey) (int, error) {
	var ids []string
	err := p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id FROM playbook_runs WHERE tenant_id=$1 AND due_at<=now() AND expires_at>now() ORDER BY due_at,id LIMIT 8`, tenant)
		if err != nil {
			return err
		}
		ids, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	if err != nil {
		return 0, err
	}
	var failures error
	for _, id := range ids {
		if ctx.Err() != nil {
			return len(ids), errors.Join(failures, ctx.Err())
		}
		submit, err := p.advanceAutomaticPlaybook(ctx, tenant, id, signer)
		if err == nil && submit != nil && queue != nil && vault != nil {
			_, err = p.createAlertTriage(ctx, submit.actor, submit.input, submit.key, submit.evidence, queue, vault, id, nil, submit.runID)
		}
		if !errors.Is(err, playbook.ErrNotReady) && !errors.Is(err, ErrConflict) {
			failures = errors.Join(failures, err)
		}
	}
	return len(ids), failures
}

func (p *Postgres) advanceAutomaticPlaybook(ctx context.Context, tenant, id string, signer ed25519.PrivateKey) (*playbookTriageSubmission, error) {
	var submission *playbookTriageSubmission
	err := p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		if err := lockPlaybookAutomation(ctx, tx, tenant); err != nil {
			return err
		}
		var due time.Time
		if err := tx.QueryRow(ctx, `SELECT due_at FROM playbook_runs WHERE tenant_id=$1 AND id=$2 AND due_at<=now() FOR UPDATE SKIP LOCKED`, tenant, id).Scan(&due); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		run, err := loadAutomaticPlaybook(ctx, tx, tenant, id)
		if err != nil {
			return err
		}
		before := playbook.Digest(run.Automation)
		results := len(run.Results)
		now := time.Now().UTC().Truncate(time.Microsecond)
		next := now
		submission, err = advancePlaybookRunTx(ctx, tx, &run, signer, now, &next)
		if err != nil {
			return err
		}
		audit := ""
		if before != playbook.Digest(run.Automation) || results != len(run.Results) {
			audit = "playbook.run.advance"
		}
		return saveAutomaticPlaybook(ctx, tx, &run, &next, run.actor, audit)
	})
	return submission, err
}

func advancePlaybookRunTx(ctx context.Context, tx pgx.Tx, r *automaticPlaybookRun, signer ed25519.PrivateKey, now time.Time, next *time.Time) (*playbookTriageSubmission, error) {
	x := r.Automation
	if x.State == "compensating" {
		return nil, compensatePlaybook(ctx, tx, r, signer, now, next)
	}
	settings, err := decisionAutomationSettings(ctx, tx, r.actor.TenantID)
	if err != nil {
		return nil, err
	}
	authorized, err := automaticPlaybookAuthorized(ctx, tx, *r)
	if err != nil {
		return nil, err
	}
	if settings.EmergencyStopped || !authorized || settings.EmergencyStartedAt != nil && !r.CreatedAt.After(*settings.EmergencyStartedAt) {
		stopPlaybook(r, "cancelled", "authorization_revoked", "")
		return nil, nil
	}
	if settings.Paused {
		*next = now.Add(playbookPollInterval)
		return nil, nil
	}
	if !settings.AllowsAutomatic(decision.Observe, minTime(r.material.Alert.ObservedAt, r.material.Alert.ReceivedAt)) || !now.Before(r.CreatedAt.Add(24*time.Hour)) {
		stopPlaybook(r, "cancelled", "execution_window_closed", "")
		return nil, nil
	}
	step, ok := r.Current()
	if !ok {
		return nil, playbook.ErrSource
	}
	if x.Deadline == nil {
		deadline := now.Add(step.Timeout())
		x.Deadline = &deadline
	}
	if !x.Deadline.After(now) {
		failPlaybookStep(r, step, now, "step_timeout", step.Flow.OnTimeout)
		return nil, nil
	}
	if x.State == "awaiting_confirmation" {
		*next = *x.Deadline
		return nil, nil
	}
	x.State = "running"
	return runPlaybookStep(ctx, tx, r, step, signer, settings, now, next)
}

func runPlaybookStep(ctx context.Context, tx pgx.Tx, r *automaticPlaybookRun, step playbook.Step, signer ed25519.PrivateKey,
	settings decision.AutomationSettings, now time.Time, next *time.Time) (*playbookTriageSubmission, error) {
	result := playbook.Result{StepID: step.Flow.ID, Kind: step.Kind, Attempt: r.Automation.Attempt, At: now, Outcome: "step_completed"}
	branch := step.Flow.Next
	var err error
	switch step.Kind {
	case "triage":
		return runPlaybookTriage(ctx, tx, r, step, result, next)
	case "condition":
		result.Outcome = "condition_met"
		if !matchPlaybookCondition(*r, step.Flow.Condition) {
			result.Outcome, branch = "condition_unmet", step.Flow.Otherwise
		}
	case "protection":
		action, _ := r.Definition.ActionAfterProtection(step)
		result.Outcome = "protection_checked"
		if action.Plugin != nil && action.Plugin.Isolates() {
			result, err = playbookIsolationProtection(ctx, tx, r.actor, r.Run, *action.Plugin, result)
			if err == nil && result.Isolation != nil &&
				!action.Flow.Scope.ContainsHost(r.Alert, result.Isolation.Addresses, r.material.Evidence.Endpoint != nil) {
				result.Outcome = "scope_denied"
			}
		} else {
			if !action.Flow.Scope.Contains(r.Alert) {
				failPlaybookStep(r, step, now, "scope_denied", step.Flow.OnFailure)
				return nil, nil
			}
			result.Reference, err = playbookProtection(ctx, tx, r.actor.TenantID, r.Run, action, now)
		}
		if errors.Is(err, watchlist.ErrProtected) {
			err, result.Outcome = nil, "protected"
		}
		if err == nil && result.Outcome != "protection_checked" {
			failPlaybookStep(r, step, now, result.Outcome, step.Flow.OnFailure)
			return nil, nil
		}
	case "approval":
		action, _ := r.Definition.Step(branch)
		required := step.Flow.Approvals()
		if action.IsAction() {
			required = max(required, action.Flow.Approvals())
			if action.Plugin != nil {
				var count int
				err := tx.QueryRow(ctx, `SELECT COALESCE((v.definition->>'approval_count')::int,1)
					FROM decision_policies h JOIN decision_policy_revisions v
					ON (v.tenant_id,v.policy_id,v.revision)=(h.tenant_id,h.id,h.revision)
					WHERE h.tenant_id=$1 AND h.id=$2 AND h.revision=$3 AND h.active`,
					r.actor.TenantID, action.Plugin.Policy.ID, action.Plugin.Policy.Revision).Scan(&count)
				if errors.Is(err, pgx.ErrNoRows) {
					failPlaybookStep(r, step, now, "authorization_revoked", step.Flow.OnFailure)
					return nil, nil
				}
				if err != nil {
					return nil, err
				}
				required = max(required, count)
			}
		}
		return nil, beginPlaybookApproval(ctx, tx, r, step, action, required, now, next)
	case "plugin", "gateway":
		return nil, authorizePlaybookStep(ctx, tx, r, step, signer, settings, result, next)
	case "verify":
		return nil, runPlaybookVerification(ctx, tx, r, step, result, next)
	case "compensate":
		result.Outcome = "compensation_registered"
	case "notify":
		return nil, deliverPlaybookNotice(ctx, tx, r, step, result, next)
	case "record":
		result.Outcome = "evidence_recorded"
	case "end":
		r.Results = append(r.Results, result)
		finishPlaybook(r, "completed", "")
		return nil, nil
	default:
		return nil, playbook.ErrSource
	}
	if err != nil {
		return nil, err
	}
	advancePlaybookStep(r, result, branch)
	return nil, nil
}

func advancePlaybookStep(r *automaticPlaybookRun, result playbook.Result, next string) {
	r.Results = append(r.Results, result)
	movePlaybookTo(r, next, result.At)
}

func movePlaybookTo(r *automaticPlaybookRun, next string, now time.Time) {
	step, _ := r.Definition.Step(next)
	deadline := now.Add(step.Timeout())
	x := r.Automation
	x.StepID, x.State, x.Code, x.Attempt, x.Deadline, x.Approval = next, "running", "", 1, &deadline, nil
}

func finishPlaybook(r *automaticPlaybookRun, state, code string) {
	x := r.Automation
	x.State, x.Code, x.StepID, x.Attempt, x.Deadline, x.Approval = state, code, "", 0, nil, nil
	x.FinalState, x.ResumeAt = "", ""
}

func stopPlaybook(r *automaticPlaybookRun, state, code, branch string) {
	for _, effect := range r.Automation.Effects {
		if effect.State != "undone" && effect.State != "not_applied" {
			finishPlaybook(r, "compensating", code)
			r.Automation.FinalState, r.Automation.ResumeAt = state, branch
			return
		}
	}
	if branch != "" {
		last := r.Results[len(r.Results)-1]
		movePlaybookTo(r, branch, last.At)
		r.Automation.Code = code
		return
	}
	finishPlaybook(r, state, code)
}

func failPlaybookStep(r *automaticPlaybookRun, step playbook.Step, at time.Time, cause, branch string) {
	r.Results = append(r.Results, playbook.Result{StepID: step.Flow.ID, Kind: step.Kind, Attempt: r.Automation.Attempt, At: at, Outcome: cause})
	stopPlaybook(r, "failed", cause, branch)
}

func retryPlaybookStep(r *automaticPlaybookRun, step playbook.Step, result playbook.Result, code string, next *time.Time) {
	x := r.Automation
	backoff := time.Duration(1<<x.Attempt) * time.Second
	if x.Attempt >= step.Flow.MaxAttempts || !x.Deadline.After(result.At.Add(backoff)) {
		failPlaybookStep(r, step, result.At, code, step.Flow.OnFailure)
		return
	}
	result.Outcome = code
	r.Results = append(r.Results, result)
	x.Attempt++
	x.Code = "retry_waiting"
	*next = result.At.Add(backoff)
}

func lastPlaybookResult(r playbook.Run, kind string) playbook.Result {
	for i := len(r.Results) - 1; i >= 0; i-- {
		if r.Results[i].Kind == kind {
			return r.Results[i]
		}
	}
	return playbook.Result{}
}

func matchPlaybookCondition(r automaticPlaybookRun, condition string) bool {
	triaged := lastPlaybookResult(r.Run, "triage")
	switch condition {
	case "confirmed":
		return triaged.Outcome == "triage_confirmed"
	case "high_severity":
		return r.Alert.Severity == "high" || r.Alert.Severity == "critical"
	case "confidence_met":
		return triaged.Verdict != "" && triaged.Outcome != "below_threshold"
	default:
		return false
	}
}

func playbookModelKey(r automaticPlaybookRun, step playbook.Step) string {
	return "pb_auto_" + Hash(r.ID + "/" + step.Flow.ID + "/" + strconv.Itoa(r.Automation.Attempt))[:48]
}

func runPlaybookTriage(ctx context.Context, tx pgx.Tx, r *automaticPlaybookRun, step playbook.Step, result playbook.Result, next *time.Time) (*playbookTriageSubmission, error) {
	key := playbookModelKey(*r, step)
	job, err := scanTriage(tx.QueryRow(ctx, `SELECT `+triageJSON+` FROM alert_triage_jobs WHERE tenant_id=$1 AND created_by=$2 AND idempotency_key_hash=$3 AND expires_at>now()`,
		r.actor.TenantID, r.actor.ID, Hash(key)))
	if errors.Is(err, pgx.ErrNoRows) {
		*next = result.At.Add(playbookPollInterval)
		input := triage.Request{EventID: r.Alert.EventID, RawSHA256: r.Alert.RawSHA256, ProviderID: step.Model.ID,
			ProviderRevision: step.Model.Revision, AllowContext: true, ManualOnly: true}
		return &playbookTriageSubmission{r.actor, input, r.material.Evidence, r.ID, key}, nil
	}
	if err != nil {
		return nil, err
	}
	if job.State == "queued" || job.State == "running" {
		*next = result.At.Add(playbookPollInterval)
		return nil, nil
	}
	result.Reference = job.ID
	if job.State == "uncertain" {
		result.Outcome = "model_result_unknown"
		r.Results = append(r.Results, result)
		stopPlaybook(r, "unknown", result.Outcome, "")
		return nil, noticeUnknownPlaybook(ctx, tx, *r, step, result.At)
	}
	if job.State != "succeeded" || job.Answer == nil || job.CancelRequested || job.Evidence.SHA256 != r.material.Evidence.SHA256 {
		retryPlaybookStep(r, step, result, "triage_failed", next)
		return nil, nil
	}
	result.Verdict, result.Confidence = job.Answer.Verdict, job.Answer.Confidence
	config := r.Definition.Automation
	if len(config.Verdicts) > 0 && !slices.Contains(config.Verdicts, result.Verdict) || result.Confidence < config.MinimumConfidence {
		result.Outcome = "trigger_not_matched"
		r.Results = append(r.Results, result)
		stopPlaybook(r, "skipped", result.Outcome, "")
		return nil, nil
	}
	result.Outcome = "triage_observed"
	branch := step.Flow.TriageNext(result.Verdict)
	if result.Confidence < step.Model.MinimumConfidence {
		result.Outcome, branch = "below_threshold", step.Flow.OnFailure
		if branch == "" {
			failPlaybookStep(r, step, result.At, result.Outcome, "")
			return nil, nil
		}
	} else if result.Verdict == "confirmed" {
		result.Outcome = "triage_confirmed"
	}
	advancePlaybookStep(r, result, branch)
	return nil, nil
}

func (p *Postgres) CancelAutomaticPlaybook(ctx context.Context, u model.Principal, id string) (playbook.Run, error) {
	var out playbook.Run
	if !contract.ValidID(id) {
		return out, playbook.ErrInput
	}
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := playbookActor(ctx, tx, u); err != nil {
			return err
		}
		if err := lockDecisionAutomation(ctx, tx, u.TenantID); err != nil {
			return err
		}
		run, err := loadAutomaticPlaybook(ctx, tx, u.TenantID, id)
		if err != nil {
			return err
		}
		if run.Automation.Active() && run.Automation.FinalState != "cancelled" {
			now := time.Now().UTC().Truncate(time.Microsecond)
			run.Automation.CancelledAt = &now
			stopPlaybook(&run, "cancelled", "operator_cancelled", "")
			if err := saveAutomaticPlaybook(ctx, tx, &run, &now, u, "playbook.run.cancel"); err != nil {
				return err
			}
		}
		out = run.Run
		return nil
	})
	return out, err
}

func playbookStepNumber(d playbook.Definition, id string) int {
	return slices.IndexFunc(d.Steps, func(s playbook.Step) bool { return s.Flow.ID == id }) + 1
}

func noticeUnknownPlaybook(ctx context.Context, tx pgx.Tx, r automaticPlaybookRun, step playbook.Step, at time.Time) error {
	return queueResponseNotice(ctx, tx, r.actor.TenantID, notify.ResponseEvent{Kind: notify.ResponsePlaybookUnknown,
		ObjectID: r.ID, Step: playbookStepNumber(r.Definition, step.Flow.ID), OccurredAt: at})
}
