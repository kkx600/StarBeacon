package store

import (
	"context"
	"crypto/ed25519"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/decision"
	"github.com/kkx600/StarBeacon/internal/model"
	responseapi "github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/triage"
	"github.com/kkx600/StarBeacon/internal/watchlist"
)

func currentIsolation(ctx context.Context, tx pgx.Tx, policy decision.Record, e decision.Evaluation, evidence triage.Evidence, now time.Time) (responseapi.HostTarget, error) {
	binding, target, err := resolveIsolation(ctx, tx, policy.TenantID, evidence)
	if err != nil {
		return target, err
	}
	if e.Isolation == nil || binding != *e.Isolation {
		return target, responseapi.ErrHostBinding
	}
	_, err = checkIsolationProtection(ctx, tx, policy, evidence, binding, target, now)
	return target, err
}

func qualifyIsolationPlan(ctx context.Context, tx pgx.Tx, u model.Principal, policy decision.Record, e decision.Evaluation,
	job triage.Job, evidence triage.Evidence, level decision.Level, run *decision.ContinuousRecord, signer ed25519.PrivateKey) error {
	prior, err := decisionEventHasPlan(ctx, tx, policy, e.ID, e.Result.EventID, e.Result.RawSHA256)
	if err != nil {
		return err
	}
	if prior {
		run.Code = "plan_already_recorded"
		return nil
	}
	if evidence.SHA256 != job.Evidence.SHA256 {
		run.Code = "evidence_changed"
		return nil
	}
	target, err := currentIsolation(ctx, tx, policy, e, evidence, run.CreatedAt)
	switch {
	case errors.Is(err, responseapi.ErrHostBinding):
		run.Code = "isolation_binding_unavailable"
		return nil
	case errors.Is(err, watchlist.ErrProtected):
		run.Code = "target_protected"
		return nil
	case err != nil:
		return err
	}
	if code := decision.IsolationEvidence(ctx, e, policy, job, evidence, target, run.CreatedAt); code != "" {
		run.Code = code
		return nil
	}
	b := e.Isolation
	run.Plan.Isolation = b
	if a := run.Config.Automatic; a != nil {
		if a.SensorID != b.SensorID || a.RegistrationID != b.RegistrationID || a.ConnectorID != b.ConnectorID || a.ConfigSHA256 != b.ConfigSHA256 {
			run.Code = "isolation_binding_unavailable"
			return nil
		}
		if level == decision.Full {
			intent := responseapi.Intent{ConnectorID: b.ConnectorID, ConfigSHA256: b.ConfigSHA256, Asset: &b.AssetRef,
				TTLSeconds: a.TTLSeconds, Reason: "决策策略 " + policy.ID + " 修订自动授权终端隔离"}
			return authorizeContinuousTask(ctx, tx, u, policy, responseapi.IsolateKind, b.HostID, intent, evidence, run, signer)
		}
	}
	markPlanPending(policy, e, job, run)
	return nil
}

func qualifyIsolationConfirmation(ctx context.Context, tx pgx.Tx, policy decision.Record, e decision.Evaluation, job triage.Job, evidence triage.Evidence,
	request decision.ResponseRequest, item *decision.PlanItem, now time.Time) (responseapi.Intent, error) {
	if e.Isolation == nil || !e.Isolation.Matches(request) || request.EvaluationSHA256 != e.SHA256 {
		return responseapi.Intent{}, responseapi.ErrHostBinding
	}
	deadline := e.Result.EvaluatedAt.Add(decision.ConfirmationWindow)
	limits := decision.AutomaticConfig{SensorID: request.SensorID, RegistrationID: request.RegistrationID, ConnectorID: request.ConnectorID,
		CooldownSeconds: max(300, request.TTLSeconds), MaxHourlyActions: 10}
	if item == nil {
		if policy.Definition.Mode != "approval" || policy.Definition.Level() != decision.Approval {
			return responseapi.Intent{}, decision.ErrPermission
		}
	} else {
		plan := item.Run.Plan
		if item.State != "awaiting_confirmation" || plan == nil || plan.Isolation == nil || *plan.Isolation != *e.Isolation ||
			item.Run.EvaluationSHA256 != e.SHA256 || item.Run.PolicyRevision != policy.Revision || item.Run.TriageID != job.ID {
			return responseapi.Intent{}, decision.ErrPlanClosed
		}
		deadline = item.Run.ConfirmationDeadline()
		if a := item.Run.Config.Automatic; a != nil {
			if a.TTLSeconds != request.TTLSeconds || a.SensorID != request.SensorID || a.RegistrationID != request.RegistrationID ||
				a.ConnectorID != request.ConnectorID || a.ConfigSHA256 != request.ConfigSHA256 {
				return responseapi.Intent{}, decision.ErrSource
			}
			limits = *a
		}
	}
	if !deadline.After(now) {
		return responseapi.Intent{}, decision.ErrPlanClosed
	}
	target, err := currentIsolation(ctx, tx, policy, e, evidence, now)
	if err != nil {
		return responseapi.Intent{}, err
	}
	if decision.IsolationEvidence(ctx, e, policy, job, evidence, target, now) != "" {
		return responseapi.Intent{}, decision.ErrSource
	}
	code, err := decisionActionLimits(ctx, tx, policy, e.Result.EventID, e.Result.RawSHA256, limits, responseapi.IsolateKind, target.HostID)
	if err != nil {
		return responseapi.Intent{}, err
	}
	switch code {
	case "":
	case "hourly_quota":
		return responseapi.Intent{}, responseapi.ErrQuota
	default:
		return responseapi.Intent{}, ErrConflict
	}
	deadline = minTime(deadline, minTime(e.ExpiresAt, job.ExpiresAt))
	deadline = minTime(deadline, evidence.ObservedAt.Add(time.Duration(policy.Definition.MaxAgeSeconds)*time.Second))
	if !deadline.After(time.Now()) {
		return responseapi.Intent{}, decision.ErrPlanClosed
	}
	intent := responseapi.Intent{ConnectorID: request.ConnectorID, ConfigSHA256: request.ConfigSHA256, Asset: request.Asset,
		TTLSeconds: request.TTLSeconds, Reason: request.Reason}
	return intent, intent.Validate(responseapi.IsolateKind)
}
