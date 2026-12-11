package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/governance"
	"github.com/kkx600/StarBeacon/internal/model"
)

type GroupStatisticSource struct {
	TenantID      string    `json:"tenant_id"`
	Name          string    `json:"name"`
	GrantID       string    `json:"-"`
	EffectiveFrom time.Time `json:"-"`
}

type statisticGrants struct {
	from   string
	cutoff time.Time
}

const activeGroupRecipients = ` g JOIN tenants s ON s.id=g.tenant_id AND s.active
 JOIN tenants r ON r.id=g.recipient_id AND r.active
 WHERE g.recipient_id=$1 AND g.revoked_at IS NULL AND g.expires_at>statement_timestamp()`

func riskGrantsAt(end time.Time) statisticGrants {
	return statisticGrants{` FROM group_risk_grants` + activeGroupRecipients + ` AND g.effective_from<=$2`, end}
}

func impactGrantsDuring(end time.Time) statisticGrants {
	// 影响按半开区间累计，恰好在期末生效的授权与本期没有交集。
	return statisticGrants{` FROM group_asset_impact_grants` + activeGroupRecipients + ` AND g.effective_from<$2`, riskDBCutoff(end)}
}

func (p *Postgres) groupStatisticSources(ctx context.Context, actor model.Principal, grants statisticGrants, source string) (rows []GroupStatisticSource, err error) {
	if actor.AssetScope() != "" || !actor.HasAccess(model.ObserveAccess) {
		return nil, governance.ErrDenied
	}
	err = p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, actor, false, governance.ErrDenied); err != nil {
			return err
		}
		found, err := tx.Query(ctx, `SELECT g.tenant_id,s.name,g.grant_id,g.effective_from`+grants.from+` AND ($3::text='' OR g.tenant_id=$3) ORDER BY g.tenant_id`, actor.TenantID, grants.cutoff, source)
		if err != nil {
			return err
		}
		rows, err = pgx.CollectRows(found, pgx.RowToStructByPos[GroupStatisticSource])
		return err
	})
	return
}

func (p *Postgres) groupStatisticGrant(ctx context.Context, actor model.Principal, grants statisticGrants, source string) (GroupStatisticSource, error) {
	rows, err := p.groupStatisticSources(ctx, actor, grants, source)
	if err != nil {
		return GroupStatisticSource{}, err
	}
	if len(rows) != 1 {
		return GroupStatisticSource{}, governance.ErrMissing
	}
	return rows[0], nil
}

// 集团账号先读委托，子公司仅用普通观测权限计算。返回前独立核对委托和集团读者的当前权限。
func (p *Postgres) readGroupStatistic(ctx context.Context, actor model.Principal, grants statisticGrants, source string, read func(pgx.Tx, model.Principal, time.Time) error) error {
	if !contract.ValidID(source) {
		return governance.ErrInput
	}
	grant, err := p.groupStatisticGrant(ctx, actor, grants, source)
	if err != nil {
		return err
	}
	err = p.tenantTx(ctx, source, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var authorized bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1`+grants.from+` AND g.tenant_id=$3 AND g.grant_id=$4)`, actor.TenantID, grants.cutoff, source, grant.GrantID).Scan(&authorized); err != nil {
			return err
		}
		if !authorized {
			return governance.ErrMissing
		}
		reader := model.Principal{TenantID: source, Role: "viewer", Access: &model.AccessProfile{Permissions: []string{model.ObserveAccess}}}
		return read(tx, reader, grant.EffectiveFrom)
	})
	if err != nil {
		return err
	}
	current, err := p.groupStatisticGrant(ctx, actor, grants, source)
	if err != nil {
		return err
	}
	if current.GrantID != grant.GrantID {
		return governance.ErrMissing
	}
	return nil
}
