package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/governance"
	"github.com/kkx600/StarBeacon/internal/model"
)

type GroupAssetGrant struct {
	RecipientID string    `json:"recipient_id"`
	Name        string    `json:"name"`
	Revision    int64     `json:"revision"`
	ExpiresAt   time.Time `json:"expires_at"`
	State       string    `json:"state"`
}

type GroupAssetGrantChange struct {
	RecipientID      string     `json:"recipient_id"`
	ExpectedRevision int64      `json:"expected_revision"`
	Action           string     `json:"action"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
}

const groupAssetGrantColumns = `g.recipient_id,r.name,g.revision,g.expires_at,
 CASE WHEN g.revoked_at IS NOT NULL THEN 'revoked' WHEN g.expires_at<=statement_timestamp() THEN 'expired'
 WHEN NOT r.active THEN 'disabled' ELSE 'active' END`

func (p *Postgres) GroupAssetGrants(ctx context.Context, actor model.Principal) ([]GroupAssetGrant, error) {
	var grants []GroupAssetGrant
	err := p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, actor, true, governance.ErrDenied); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+groupAssetGrantColumns+` FROM group_asset_grants g JOIN tenants r ON r.id=g.recipient_id
		 WHERE g.tenant_id=$1 ORDER BY g.recipient_id`, actor.TenantID)
		if err != nil {
			return err
		}
		grants, err = pgx.CollectRows(rows, pgx.RowToStructByPos[GroupAssetGrant])
		return err
	})
	return grants, err
}

func (p *Postgres) ChangeGroupAssetGrant(ctx context.Context, actor model.Principal, change GroupAssetGrantChange) (grant GroupAssetGrant, err error) {
	if !contract.ValidID(change.RecipientID) || change.RecipientID == actor.TenantID || change.ExpectedRevision < 0 ||
		(change.Action != "grant" && change.Action != "revoke") || (change.Action == "grant") != (change.ExpiresAt != nil) {
		return grant, governance.ErrInput
	}
	err = p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, actor, true, governance.ErrDenied); err != nil {
			return err
		}
		// 同一对子公司与集团串行签发或撤销。首次授权时数据库中还没有可锁的委托行。
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, actor.TenantID+"/group-assets/"+change.RecipientID); err != nil {
			return err
		}
		var active bool
		var now time.Time
		grant.RecipientID = change.RecipientID
		if err := tx.QueryRow(ctx, `SELECT name,active,clock_timestamp() FROM tenants WHERE id=$1`, grant.RecipientID).Scan(&grant.Name, &active, &now); err != nil {
			return err
		}
		var id string
		var revoked *time.Time
		err := tx.QueryRow(ctx, `SELECT grant_id,revision,expires_at,revoked_at FROM group_asset_grants WHERE tenant_id=$1 AND recipient_id=$2 FOR UPDATE`, actor.TenantID, grant.RecipientID).
			Scan(&id, &grant.Revision, &grant.ExpiresAt, &revoked)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		previousID, previousExpiry := id, "无"
		if previousID == "" {
			previousID = "无"
		} else {
			previousExpiry = grant.ExpiresAt.UTC().Format(time.RFC3339Nano)
		}
		switch change.Action {
		case "grant":
			until := change.ExpiresAt.UTC().Truncate(time.Microsecond)
			if !active || !until.After(now) {
				return governance.ErrInput
			}
			grant.State = "active"
			if revoked == nil && grant.ExpiresAt.Equal(until) && change.ExpectedRevision == grant.Revision-1 {
				return nil
			}
			if grant.Revision != change.ExpectedRevision {
				return ErrConflict
			}
			if revoked != nil || !grant.ExpiresAt.After(now) {
				id = RandomID("grant_")
			}
			grant.ExpiresAt = until
			_, err = tx.Exec(ctx, `INSERT INTO group_asset_grants(tenant_id,recipient_id,grant_id,revision,expires_at) VALUES($1,$2,$3,1,$4)
			 ON CONFLICT(tenant_id,recipient_id) DO UPDATE SET grant_id=EXCLUDED.grant_id,revision=group_asset_grants.revision+1,
			 expires_at=EXCLUDED.expires_at,revoked_at=NULL`, actor.TenantID, grant.RecipientID, id, until)
		case "revoke":
			if id == "" {
				return governance.ErrMissing
			}
			grant.State = "revoked"
			if revoked != nil && change.ExpectedRevision == grant.Revision-1 {
				return nil
			}
			if revoked != nil || grant.Revision != change.ExpectedRevision {
				return ErrConflict
			}
			_, err = tx.Exec(ctx, `UPDATE group_asset_grants SET revoked_at=clock_timestamp(),revision=revision+1 WHERE tenant_id=$1 AND recipient_id=$2`, actor.TenantID, grant.RecipientID)
		}
		if err != nil {
			return err
		}
		grant.Revision++
		reason := fmt.Sprintf("范围=登记资产汇总，角色=%s，委托=%s→%s，修订=%d→%d，到期=%s→%s，结果=%s",
			actor.Role, previousID, id, change.ExpectedRevision, grant.Revision, previousExpiry, grant.ExpiresAt.UTC().Format(time.RFC3339Nano), grant.State)
		return insertOperationAuditReason(ctx, tx, actor, "governance.group_assets."+change.Action, grant.RecipientID, model.RequestMetadataFrom(ctx).RequestID, reason)
	})
	return grant, err
}

// 汇总查询只连接授权、租户名称和计数行；没有登记资产的有效授权仍贡献零台。
const liveGroupAssetRows = ` FROM group_asset_grants g JOIN tenants s ON s.id=g.tenant_id AND s.active
 JOIN tenants r ON r.id=g.recipient_id AND r.active LEFT JOIN registered_asset_counts c ON c.tenant_id=g.tenant_id
 WHERE g.recipient_id=$1 AND g.revoked_at IS NULL AND g.expires_at>statement_timestamp()`

func readGroupAssets(ctx context.Context, tx pgx.Tx, query string, args ...any) (*analytics.GroupAssets, error) {
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	items, err := pgx.CollectRows(rows, pgx.RowToStructByPos[analytics.GroupAssetContribution])
	if err != nil {
		return nil, err
	}
	out := &analytics.GroupAssets{Items: items, Definition: analytics.GroupAssetDefinition}
	for _, item := range items {
		out.Total += item.Assets
	}
	return out, nil
}

func (p *Postgres) OverviewGroupAssets(ctx context.Context, actor model.Principal) (out *analytics.GroupAssets, err error) {
	if actor.AssetScope() != "" || !actor.HasAccess(model.ObserveAccess) {
		return nil, nil
	}
	err = p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, actor, false, governance.ErrDenied); err != nil {
			return err
		}
		out, err = readGroupAssets(ctx, tx, `SELECT g.tenant_id,s.name,coalesce(c.assets,0)`+liveGroupAssetRows+` ORDER BY g.tenant_id`, actor.TenantID)
		if err == nil {
			out.ObservedAt = time.Now().UTC()
		}
		return err
	})
	return out, err
}

func freezeGroupAssets(ctx context.Context, tx pgx.Tx, tenant, report string) error {
	_, err := tx.Exec(ctx, `INSERT INTO report_group_assets(tenant_id,report_id,source_id,grant_id,source_name,assets)
	 SELECT g.recipient_id,$2,g.tenant_id,g.grant_id,s.name,coalesce(c.assets,0)`+liveGroupAssetRows, tenant, report)
	return err
}

func reportGroupAssets(ctx context.Context, tx pgx.Tx, tenant, report string) (*analytics.GroupAssets, error) {
	// 重下旧 PDF 只累计当时已冻结且当前仍有效的同一份委托，数据库也执行相同的行级隔离。
	return readGroupAssets(ctx, tx, `SELECT f.source_id,f.source_name,f.assets FROM report_group_assets f
	 JOIN group_asset_grants g ON g.tenant_id=f.source_id AND g.recipient_id=f.tenant_id AND g.grant_id=f.grant_id
	 JOIN tenants s ON s.id=f.source_id AND s.active JOIN tenants r ON r.id=f.tenant_id AND r.active
	 WHERE f.tenant_id=$1 AND f.report_id=$2 AND g.revoked_at IS NULL AND g.expires_at>statement_timestamp() ORDER BY f.source_id`, tenant, report)
}
