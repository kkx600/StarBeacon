package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/flowmeter"
	"github.com/kkx600/StarBeacon/internal/model"
)

// 负向证据只采纳当时已取得的完整计量。任一时间槽、资产归属或端点覆盖无法核实时保留下界。
func riskBehaviorCoverage(ctx context.Context, tx pgx.Tx, es *Elasticsearch, u model.Principal, q analytics.RiskQuery, c riskCatalog) (map[string]bool, error) {
	quiet := map[string]bool{}
	if !q.End.Equal(q.End.Truncate(flowmeter.Interval)) || len(c.cutoff) == 0 {
		return quiet, nil
	}
	window := analytics.Window{Start: q.End.Add(-24 * time.Hour), End: q.End}
	inventoryQuery := q.CoverageQuery
	inventoryQuery.Window = window
	var plan CoveragePlan
	if err := coverageInventoryTx(ctx, tx, u, inventoryQuery, &plan); err != nil {
		if errors.Is(err, ErrCoverageHistory) {
			return quiet, nil
		}
		return nil, err
	}
	byDomain := map[string][]*coverageMember{}
	for i := range plan.Members {
		m := &plan.Members[i]
		a := c.cutoff[m.Asset.ID]
		if a != nil && a.EDR == nil && !a.begin.After(window.Start) && m.IdentityComplete {
			byDomain[a.NetworkDomain] = append(byDomain[a.NetworkDomain], m)
		}
	}
	for domain, members := range byDomain {
		filter := coverageAll(coverageTerm("tenant_id", u.TenantID), coverageTerm("network_domain", domain),
			coverageDSL{"range": coverageDSL{"start": coverageDSL{"gte": window.Start, "lte": q.End.Add(-flowmeter.Interval)}}},
			coverageDSL{"range": coverageDSL{"recorded_at": coverageDSL{"lte": q.End}}})
		for i := 0; i < len(members); i += 64 {
			batch := members[i:min(i+64, len(members))]
			quality, err := es.coverageBatch(ctx, u.TenantID, flowMetricsIndex+"*", filter, batch, true, true, window)
			if err != nil {
				return nil, err
			}
			if !quality.complete {
				break
			}
			for _, m := range batch {
				if m.Asset.MeterAt == nil {
					quiet[m.Asset.ID] = true
				}
			}
		}
	}
	return quiet, nil
}
