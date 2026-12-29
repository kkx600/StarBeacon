package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/governance"
	"github.com/kkx600/StarBeacon/internal/model"
)

type GroupGrant struct {
	RecipientID   string     `json:"recipient_id"`
	Name          string     `json:"name"`
	Revision      int64      `json:"revision"`
	ExpiresAt     time.Time  `json:"expires_at"`
	State         string     `json:"state"`
	EffectiveFrom *time.Time `json:"effective_from,omitempty"`
}

type GroupGrantChange struct {
	RecipientID      string     `json:"recipient_id"`
	ExpectedRevision int64      `json:"expected_revision"`
	Action           string     `json:"action"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
}

// 各项业务范围独立签发，资产接口保留原有响应和委托编号。
type GroupAssetGrant = GroupGrant
type GroupAssetGrantChange = GroupGrantChange

type GroupGrantMetric uint8

const (
	RegisteredAssetGrants GroupGrantMetric = iota
	IncidentRiskGrants
	CriticalAssetImpactGrants
	GroupOperationsGrants
	GroupAlertGrants
)

type grantColumns struct{ table, metric, lock, title, effective, renewal string }

func (m GroupGrantMetric) columns() (grantColumns, error) {
	switch m {
	case RegisteredAssetGrants:
		return grantColumns{table: "group_asset_grants", metric: "group_assets", lock: "group-assets", title: "登记资产汇总", effective: "NULL::timestamptz"}, nil
	case IncidentRiskGrants:
		return grantColumns{table: "group_risk_grants", metric: "group_risk", lock: "group-risk", title: "事件风险汇总", effective: "effective_from",
			renewal: ",effective_from=CASE WHEN group_risk_grants.grant_id=EXCLUDED.grant_id THEN group_risk_grants.effective_from ELSE EXCLUDED.effective_from END"}, nil
	case CriticalAssetImpactGrants:
		return grantColumns{table: "group_asset_impact_grants", metric: "group_asset_impact", lock: "group-asset-impact", title: "关键资产影响汇总", effective: "effective_from",
			renewal: ",effective_from=CASE WHEN group_asset_impact_grants.grant_id=EXCLUDED.grant_id THEN group_asset_impact_grants.effective_from ELSE EXCLUDED.effective_from END"}, nil
	case GroupOperationsGrants:
		return grantColumns{table: "group_operations_grants", metric: "group_operations", lock: "group-operations", title: "运营汇总", effective: "effective_from",
			renewal: ",effective_from=CASE WHEN group_operations_grants.grant_id=EXCLUDED.grant_id THEN group_operations_grants.effective_from ELSE EXCLUDED.effective_from END"}, nil
	case GroupAlertGrants:
		return grantColumns{table: "group_alert_grants", metric: "group_alerts", lock: "group-alerts", title: "告警汇总", effective: "effective_from",
			renewal: ",effective_from=CASE WHEN group_alert_grants.grant_id=EXCLUDED.grant_id THEN group_alert_grants.effective_from ELSE EXCLUDED.effective_from END"}, nil
	default:
		return grantColumns{}, governance.ErrInput
	}
}

const groupGrantColumns = `g.recipient_id,r.name,g.revision,g.expires_at,
 CASE WHEN g.revoked_at IS NOT NULL THEN 'revoked' WHEN g.expires_at<=statement_timestamp() THEN 'expired'
 WHEN NOT r.active THEN 'disabled' ELSE 'active' END`

func (p *Postgres) GroupGrants(ctx context.Context, actor model.Principal, metric GroupGrantMetric) ([]GroupGrant, error) {
	cols, err := metric.columns()
	if err != nil {
		return nil, err
	}
	var grants []GroupGrant
	err = p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, actor, true, governance.ErrDenied); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+groupGrantColumns+`,`+cols.effective+` FROM `+cols.table+` g JOIN tenants r ON r.id=g.recipient_id
		 WHERE g.tenant_id=$1 ORDER BY g.recipient_id`, actor.TenantID)
		if err != nil {
			return err
		}
		grants, err = pgx.CollectRows(rows, pgx.RowToStructByPos[GroupGrant])
		return err
	})
	return grants, err
}

func (p *Postgres) ChangeGroupGrant(ctx context.Context, actor model.Principal, metric GroupGrantMetric, change GroupGrantChange) (grant GroupGrant, err error) {
	cols, err := metric.columns()
	if err != nil {
		return grant, err
	}
	if !contract.ValidID(change.RecipientID) {
		return grant, governance.Invalid("集团租户编号格式无效")
	}
	if change.RecipientID == actor.TenantID {
		return grant, governance.Invalid("不能授权给本租户")
	}
	if change.ExpectedRevision < 0 ||
		(change.Action != "grant" && change.Action != "revoke") || (change.Action == "grant") != (change.ExpiresAt != nil) {
		return grant, governance.ErrInput
	}
	err = p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, actor, true, governance.ErrDenied); err != nil {
			return err
		}
		// 同一对子公司与集团串行签发或撤销。首次授权时数据库中还没有可锁的委托行。
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, actor.TenantID+"/"+cols.lock+"/"+change.RecipientID); err != nil {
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
		err := tx.QueryRow(ctx, `SELECT grant_id,revision,expires_at,revoked_at,`+cols.effective+` FROM `+cols.table+` WHERE tenant_id=$1 AND recipient_id=$2 FOR UPDATE`, actor.TenantID, grant.RecipientID).
			Scan(&id, &grant.Revision, &grant.ExpiresAt, &revoked, &grant.EffectiveFrom)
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
			if !active {
				return governance.Invalid("集团租户已停用")
			}
			if !until.After(now) {
				return governance.Invalid("授权截止时间须晚于当前时间")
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
			err = tx.QueryRow(ctx, `INSERT INTO `+cols.table+`(tenant_id,recipient_id,grant_id,revision,expires_at) VALUES($1,$2,$3,1,$4)
			 ON CONFLICT(tenant_id,recipient_id) DO UPDATE SET grant_id=EXCLUDED.grant_id,revision=`+cols.table+`.revision+1,
			 expires_at=EXCLUDED.expires_at,revoked_at=NULL`+cols.renewal+` RETURNING `+cols.effective, actor.TenantID, grant.RecipientID, id, until).Scan(&grant.EffectiveFrom)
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
			_, err = tx.Exec(ctx, `UPDATE `+cols.table+` SET revoked_at=clock_timestamp(),revision=revision+1 WHERE tenant_id=$1 AND recipient_id=$2`, actor.TenantID, grant.RecipientID)
		}
		if err != nil {
			return err
		}
		grant.Revision++
		reason := fmt.Sprintf("范围=%s，角色=%s，委托=%s→%s，修订=%d→%d，到期=%s→%s，结果=%s",
			cols.title, actor.Role, previousID, id, change.ExpectedRevision, grant.Revision, previousExpiry, grant.ExpiresAt.UTC().Format(time.RFC3339Nano), grant.State)
		if grant.EffectiveFrom != nil {
			reason += "，共享起点=" + grant.EffectiveFrom.UTC().Format(time.RFC3339Nano)
		}
		return insertOperationAuditReason(ctx, tx, actor, "governance."+cols.metric+"."+change.Action, grant.RecipientID, model.RequestMetadataFrom(ctx).RequestID, reason)
	})
	return grant, err
}

func (p *Postgres) GroupAssetGrants(ctx context.Context, actor model.Principal) ([]GroupAssetGrant, error) {
	return p.GroupGrants(ctx, actor, RegisteredAssetGrants)
}

func (p *Postgres) ChangeGroupAssetGrant(ctx context.Context, actor model.Principal, change GroupAssetGrantChange) (GroupAssetGrant, error) {
	return p.ChangeGroupGrant(ctx, actor, RegisteredAssetGrants, change)
}
