package platform

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// SweepReportRevisions 每轮按租户游标查找一份到期报告，失败或重启后仍按库内期限继续。
func (a *API) SweepReportRevisions(ctx context.Context, after string) (string, error) {
	if a.DB == nil || a.ES == nil {
		return after, nil
	}
	tenants, err := a.DB.NotificationTenants(ctx, after)
	if err != nil {
		return after, err
	}
	if len(tenants) == 0 {
		return "", nil
	}
	for _, tenant := range tenants[:min(8, len(tenants))] {
		after = tenant
		check, err := a.DB.ClaimReportRevision(ctx, tenant)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return after, err
		}
		purpose := completedReportEvidence
		if check.CheckImpact {
			purpose = reportEvidence
		}
		evidence, err := a.prepareAnalysisEvidence(ctx, check.Owner, check.Request.Window, purpose)
		if err != nil {
			return after, err
		}
		_, err = a.DB.ReconcileReportRevision(ctx, check, evidence)
		if errors.Is(err, pgx.ErrNoRows) {
			return after, nil
		}
		return after, err
	}
	return after, nil
}
