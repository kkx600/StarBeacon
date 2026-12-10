package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/model"
)

// 对完整报告期只扫描一次告警。每个组先按事发时与当前授权选证，再按资产去重。
func freezeReportImpact(ctx context.Context, tx pgx.Tx, es *Elasticsearch, tenant string, q analytics.RiskQuery, members map[string][]string) (map[string]*analytics.ReportAssetImpact, error) {
	u := model.Principal{TenantID: tenant}
	rows := newImpactRows()
	rows.groups = make(map[string]*impactAssets, len(members))
	err := impactHistory(ctx, tx, u, q.Window)
	if err != nil && !errors.Is(err, ErrCoverageHistory) {
		return nil, err
	}
	rows.incomplete = errors.Is(err, ErrCoverageHistory)
	for group, ids := range members {
		if group == "" {
			continue
		}
		b := newImpactAssets()
		if rows.incomplete && len(ids) > 0 {
			reader := model.Principal{TenantID: tenant, Access: &model.AccessProfile{AssetGroup: group}}
			err := impactHistory(ctx, tx, reader, q.Window)
			if err != nil && !errors.Is(err, ErrCoverageHistory) {
				return nil, err
			}
			b.incomplete = errors.Is(err, ErrCoverageHistory)
		}
		rows.groups[group] = &b
	}
	var versions []*riskAsset
	c, err := loadRiskAssetHistory(ctx, tx, tenant, q, q.Start, func(a *riskAsset) { versions = append(versions, a) })
	if err != nil {
		return nil, err
	}
	if err := rows.collect(ctx, tx, es, u, q, c, versions, func(a *riskAsset) *riskAsset { return a }); err != nil {
		return nil, err
	}
	rows.groups[""] = &rows.impactAssets
	out := make(map[string]*analytics.ReportAssetImpact, len(rows.groups))
	for group, b := range rows.groups {
		confirmed, related := b.distinct()
		out[group] = analytics.FreezeReportAssetImpact(q.Window, analytics.CoverageScope{Tenant: tenant, Group: group}, confirmed, related, b.incomplete)
	}
	return out, nil
}
