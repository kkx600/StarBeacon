package store

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/decision"
	"github.com/kkx600/StarBeacon/internal/model"
)

const approverOptions = `SELECT id,username AS name,0::bigint AS revision FROM users
	WHERE tenant_id=$1 AND active AND (role='admin' OR decision_policy_access)`

// Approver 是可以指定为审批人的账号。处置方案只有策略维护者和具备决策策略权限的账号可以查看，
// 因此 PlanAccess 为 false 的管理员只能审批编排和人工处置申请。
type Approver struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	PlanAccess bool   `json:"plan_access"`
}

func (p *Postgres) Approvers(ctx context.Context, u model.Principal) ([]Approver, error) {
	out := []Approver{}
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := decisionPolicyUser(ctx, tx, u, true); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id,username,decision_policy_access OR id=$2 FROM users
			WHERE tenant_id=$1 AND active AND (role='admin' OR decision_policy_access) ORDER BY username,id LIMIT 500`, u.TenantID, u.ID)
		if err != nil {
			return err
		}
		out, err = pgx.AppendRows(out, rows, pgx.RowToStructByPos[Approver])
		return err
	})
	return out, err
}

// planApproversCurrent 核对决策策略的审批人都能看到处置方案。owner 是策略维护者。
func planApproversCurrent(ctx context.Context, tx pgx.Tx, tenant, owner string, approvers decision.Approvers) error {
	if err := approversCurrent(ctx, tx, tenant, approvers); err != nil {
		return err
	}
	var blind bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE tenant_id=$1 AND id=ANY($2) AND id<>$3 AND NOT decision_policy_access)`, tenant, approvers.IDs(), owner).Scan(&blind)
	if err == nil && blind {
		return decision.ErrApprovers
	}
	return err
}

func approversCurrent(ctx context.Context, tx pgx.Tx, tenant string, approvers decision.Approvers) error {
	ids := approvers.IDs()
	if len(ids) == 0 {
		return nil
	}
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM (`+approverOptions+`) v WHERE v.id=ANY($2)`, tenant, ids).Scan(&count); err != nil {
		return err
	}
	if count != len(ids) {
		return decision.ErrApprovers
	}
	return nil
}
