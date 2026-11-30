package store

import (
	"context"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/notify"
	"github.com/kkx600/StarBeacon/internal/playbook"
)

func playbookApprovalDigest(r automaticPlaybookRun, approval playbook.AutomaticApproval) string {
	return playbook.Digest(struct {
		Run, Revision, Evidence, Step, Action string
		Required                              int
		Deadline                              time.Time
		Protection                            playbook.Result
	}{r.ID, r.SHA256, r.material.Evidence.SHA256, approval.StepID, approval.ActionID,
		approval.Required, approval.Deadline.UTC(), lastPlaybookResult(r.Run, "protection")})
}

func beginPlaybookApproval(ctx context.Context, tx pgx.Tx, r *automaticPlaybookRun, step, action playbook.Step, required int, now time.Time, next *time.Time) error {
	x := r.Automation
	pending := playbook.AutomaticApproval{StepID: step.Flow.ID, Required: required, Deadline: *x.Deadline,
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
		reviewers := step.Flow.ApproverIDs
		if step.IsAction() {
			if parent, ok := run.Definition.Parent(step.Flow.ID); ok && parent.Kind == "approval" {
				reviewers = parent.Flow.ApproverIDs
			}
		}
		if len(pending.Decisions) < len(reviewers) && reviewers[len(pending.Decisions)] != u.ID {
			return playbook.ErrPermission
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
		}
		if err := saveAutomaticPlaybook(ctx, tx, &run, &due, u, audit); err != nil {
			return err
		}
		out = run.Run
		return nil
	})
	return out, err
}
