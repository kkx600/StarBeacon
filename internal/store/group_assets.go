package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/governance"
	"github.com/kkx600/StarBeacon/internal/model"
)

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
