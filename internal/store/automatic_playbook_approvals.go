package store

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/decision"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/notify"
	"github.com/kkx600/StarBeacon/internal/playbook"
)

func playbookApprovalDigest(r automaticPlaybookRun, approval playbook.AutomaticApproval) string {
	return playbook.Digest(struct {
		Run, Revision, Evidence, Step, Action string
		Required                              int
		Approvers                             decision.Approvers
		Deadline                              time.Time
		Protection                            playbook.Result
	}{r.ID, r.SHA256, r.material.Evidence.SHA256, approval.StepID, approval.ActionID,
		approval.Required, approval.ApproverIDs, approval.Deadline.UTC(), lastPlaybookResult(r.Run, "protection")})
}

// beginPlaybookApproval 冻结确认人数、各级审批人与时限。设备策略指定了审批人时以策略为准，编排不能放宽。
func beginPlaybookApproval(ctx context.Context, tx pgx.Tx, r *automaticPlaybookRun, step, action playbook.Step, required int, now time.Time, next *time.Time) error {
	x := r.Automation
	approvers := step.Flow.ApproverIDs
	if parent, ok := r.Definition.Parent(step.Flow.ID); step.IsAction() && ok && parent.Kind == "approval" {
		approvers = parent.Flow.ApproverIDs
	}
	if action.Plugin != nil {
		var policy decision.Definition
		err := tx.QueryRow(ctx, `SELECT v.definition FROM decision_policies h JOIN decision_policy_revisions v
			ON (v.tenant_id,v.policy_id,v.revision)=(h.tenant_id,h.id,h.revision)
			WHERE h.tenant_id=$1 AND h.id=$2 AND h.revision=$3 AND h.active`,
			r.actor.TenantID, action.Plugin.Policy.ID, action.Plugin.Policy.Revision).Scan(&policy)
		if errors.Is(err, pgx.ErrNoRows) {
			failPlaybookStep(r, step, now, "authorization_revoked", step.Flow.OnFailure)
			return nil
		}
		if err != nil {
			return err
		}
		required = max(required, policy.RequiredApprovals())
		if len(policy.ApproverIDs) > 0 {
			approvers = policy.ApproverIDs
		}
	}
	pending := playbook.AutomaticApproval{StepID: step.Flow.ID, Required: required, ApproverIDs: approvers, Deadline: *x.Deadline,
		Decisions: []playbook.ApprovalDecision{}}
	if action.IsAction() {
		pending.ActionID = action.Flow.ID
	}
	pending.SHA256 = playbookApprovalDigest(*r, pending)
	x.State, x.Approval = "awaiting_confirmation", &pending
	*next = pending.Deadline
	return queueResponseNotice(ctx, tx, r.actor.TenantID, notify.ResponseEvent{Kind: notify.ResponsePlaybookPending, ObjectID: r.ID,
		Step: playbookStepNumber(r.Definition, step.Flow.ID), OccurredAt: now})
}

func playbookApprovers(approval playbook.AutomaticApproval) []string {
	out := make([]string, 0, len(approval.Decisions))
	for _, v := range approval.Decisions {
		out = append(out, v.ActorID)
	}
	return out
}

func samePlaybookApprover(approval playbook.AutomaticApproval, actor string) bool {
	return slices.ContainsFunc(approval.Decisions, func(v playbook.ApprovalDecision) bool { return v.ActorID == actor })
}

func playbookActionApproved(ctx context.Context, tx pgx.Tx, r automaticPlaybookRun, step playbook.Step, required int, now time.Time) (bool, error) {
	for i := len(r.Results) - 1; i >= 0; i-- {
		a := r.Results[i].Approval
		if a == nil || a.ActionID != step.Flow.ID || r.Results[i].Outcome != "approved" {
			continue
		}
		if a.Required < required || len(a.Decisions) != a.Required || !a.Deadline.After(now) || a.SHA256 != playbookApprovalDigest(r, *a) {
			return false, nil
		}
		for _, reviewer := range a.Decisions {
			var current bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE tenant_id=$1 AND id=$2 AND revision=$3 AND active
				AND (role='admin' OR decision_policy_access))`, r.actor.TenantID, reviewer.ActorID, reviewer.Revision).Scan(&current); err != nil || !current {
				return false, err
			}
		}
		return true, nil
	}
	return false, nil
}

func (p *Postgres) DecideAutomaticPlaybook(ctx context.Context, u model.Principal, id string, input playbook.ApprovalInput) (playbook.Run, error) {
	var out playbook.Run
	if !contract.ValidID(id) || !input.Valid() {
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
		out = run.Run
		now := time.Now().UTC().Truncate(time.Microsecond)
		x := run.Automation
		for _, result := range run.Results {
			if result.Approval != nil && result.Approval.SHA256 == input.SHA256 && samePlaybookApprover(*result.Approval, u.ID) &&
				(result.Outcome == "approved" && input.Decision == "approve" || result.Outcome == "operator_rejected" && input.Decision == "reject" && result.Note == input.Reason) {
				return nil
			}
		}
		pending := x.Approval
		if x.State != "awaiting_confirmation" || pending == nil || pending.SHA256 != input.SHA256 ||
			pending.SHA256 != playbookApprovalDigest(run, *pending) || !pending.Deadline.After(now) {
			return ErrConflict
		}
		if samePlaybookApprover(*pending, u.ID) {
			if input.Decision == "approve" {
				return nil
			}
			return ErrConflict
		}
		step, ok := run.Current()
		if !ok {
			return playbook.ErrPermission
		}
		if !pending.ApproverIDs.Allows(playbookApprovers(*pending), u.ID) {
			return decision.ErrNotTurn
		}
		authorized, err := automaticPlaybookAuthorized(ctx, tx, run)
		if err != nil {
			return err
		}
		settings, err := decisionAutomationSettings(ctx, tx, u.TenantID)
		if err != nil {
			return err
		}
		if !authorized || settings.EmergencyStopped || settings.Paused {
			return playbook.ErrPermission
		}
		var revision int64
		if err := tx.QueryRow(ctx, `SELECT revision FROM users WHERE tenant_id=$1 AND id=$2`, u.TenantID, u.ID).Scan(&revision); err != nil {
			return err
		}
		pending.Decisions = append(pending.Decisions, playbook.ApprovalDecision{ActorID: u.ID, Revision: revision, At: now})
		due := pending.Deadline
		result := playbook.Result{Kind: step.Kind, StepID: pending.StepID, At: now, Approval: pending}
		audit := "playbook.run.approve"
		if input.Decision == "reject" {
			result.Outcome, result.Note, audit = "operator_rejected", input.Reason, "playbook.run.reject"
			run.Results = append(run.Results, result)
			stopPlaybook(&run, "failed", result.Outcome, step.Flow.OnFailure)
			due = now
		} else if len(pending.Decisions) == pending.Required {
			result.Outcome = "approved"
			if step.IsAction() {
				run.Results = append(run.Results, result)
				x.State, x.Approval = "running", nil
			} else {
				advancePlaybookStep(&run, result, step.Flow.Next)
			}
			due = now
		} else if err := queueResponseNotice(ctx, tx, u.TenantID, notify.ResponseEvent{Kind: notify.ResponsePlaybookPending, ObjectID: run.ID,
			Step: playbookStepNumber(run.Definition, pending.StepID), Level: len(pending.Decisions) + 1, OccurredAt: now}); err != nil {
			return err
		}
		if err := saveAutomaticPlaybook(ctx, tx, &run, &due, u, audit); err != nil {
			return err
		}
		out = run.Run
		return nil
	})
	return out, err
}
