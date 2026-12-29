package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/decision"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/notify"
)

// 审批只使用同一评估、输入与修订。撤权会令已有审批失效，直到发起新的评估。
func decisionApprovalProgress(ctx context.Context, tx pgx.Tx, e decision.Evaluation) (decision.ApprovalProgress, error) {
	out := decision.ApprovalProgress{
		EvaluationSHA256: e.SHA256,
		Required:         e.Policy.Definition.RequiredApprovals(),
		Approvals:        []decision.ResponseApproval{},
	}
	if out.Required == 1 && len(e.Policy.Definition.ApproverIDs) == 0 {
		return out, nil
	}
	rows, err := tx.Query(ctx, `SELECT a.actor_id,a.created_at,a.step,a.input_hash,a.request,
		COALESCE(u.active AND (u.role='admin' OR u.decision_policy_access) AND u.revision=a.actor_revision,false)
		FROM decision_response_approvals a LEFT JOIN users u ON u.tenant_id=a.tenant_id AND u.id=a.actor_id
		WHERE a.tenant_id=$1 AND a.evaluation_id=$2 ORDER BY a.step`, e.TenantID, e.ID)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var approval decision.ResponseApproval
		var step int
		var hash string
		var raw []byte
		var authorized bool
		if err := rows.Scan(&approval.ActorID, &approval.CreatedAt, &step, &hash, &raw, &authorized); err != nil {
			return out, err
		}
		var request decision.ResponseRequest
		if step != len(out.Approvals)+1 || step > out.Required || !contract.ValidID(approval.ActorID) ||
			json.Unmarshal(raw, &request) != nil || request.Validate() != nil || request.EvaluationSHA256 != e.SHA256 ||
			decisionResponseInput(e.ID, request) != hash || out.Request != nil && decisionResponseInput(e.ID, *out.Request) != hash {
			return out, decision.ErrSource
		}
		if out.Request == nil {
			out.Request = &request
		}
		out.Approvals = append(out.Approvals, approval)
		out.Revoked = out.Revoked || !authorized
	}
	return out, rows.Err()
}

func (p *Postgres) DecisionResponseApprovals(ctx context.Context, u model.Principal, id string) (decision.ApprovalProgress, error) {
	var out decision.ApprovalProgress
	if !contract.ValidID(id) {
		return out, decision.ErrInput
	}
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := decisionPolicyUser(ctx, tx, u, true); err != nil {
			return err
		}
		e, err := scopedDecisionEvaluation(ctx, tx, u, id)
		if err != nil {
			return err
		}
		out, err = decisionApprovalProgress(ctx, tx, e)
		return err
	})
	return out, err
}

func insertDecisionApproval(ctx context.Context, tx pgx.Tx, u model.Principal, e decision.Evaluation, request decision.ResponseRequest, progress *decision.ApprovalProgress, now time.Time) error {
	raw, err := json.Marshal(request)
	if err != nil {
		return err
	}
	result, err := tx.Exec(ctx, `INSERT INTO decision_response_approvals(tenant_id,evaluation_id,actor_id,actor_revision,step,input_hash,request,created_at)
		SELECT $1,$2,$3,u.revision,$4,$5,$6,$7 FROM users u WHERE u.tenant_id=$1 AND u.id=$3`,
		u.TenantID, e.ID, u.ID, len(progress.Approvals)+1, decisionResponseInput(e.ID, request), raw, now)
	if err != nil {
		return err
	}
	if result.RowsAffected() != 1 {
		return decision.ErrPermission
	}
	progress.Request = &request
	progress.Approvals = append(progress.Approvals, decision.ResponseApproval{ActorID: u.ID, CreatedAt: now})
	if level := len(progress.Approvals) + 1; level <= progress.Required {
		if err := noticeNextDecisionApproval(ctx, tx, e, level, now); err != nil {
			return err
		}
	}
	return insertOperationAudit(ctx, tx, u, "decision.response.approve", e.ID, model.RequestMetadataFrom(ctx).RequestID)
}

// 上一级确认后通知下一级，截止时间与原方案一致。
func noticeNextDecisionApproval(ctx context.Context, tx pgx.Tx, e decision.Evaluation, level int, now time.Time) error {
	object, deadline := e.ID, e.Result.EvaluatedAt.Add(decision.ConfirmationWindow)
	err := tx.QueryRow(ctx, `SELECT id,confirmation_deadline FROM decision_continuous_runs WHERE tenant_id=$1 AND evaluation_id=$2 AND confirmation_deadline IS NOT NULL`,
		e.TenantID, e.ID).Scan(&object, &deadline)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if !deadline.After(now) {
		return nil
	}
	return queueResponseNotice(ctx, tx, e.TenantID, notify.ResponseEvent{Kind: notify.ResponseDecisionPending, ObjectID: object,
		Level: level, OccurredAt: now, ConfirmUntil: &deadline})
}

func decisionApprovers(progress decision.ApprovalProgress) []string {
	out := make([]string, 0, len(progress.Approvals))
	for _, record := range progress.Approvals {
		out = append(out, record.ActorID)
	}
	return out
}
