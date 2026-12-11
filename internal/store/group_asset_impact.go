package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/model"
)

type GroupImpactSource struct {
	TenantID string           `json:"tenant_id"`
	Name     string           `json:"name"`
	Window   analytics.Window `json:"window"`
}

// 每家只交付实际统计期间和三项互斥的资产数。
type GroupImpactCounts struct {
	Window          analytics.Window `json:"window"`
	Confirmed       int              `json:"confirmed,string"`
	Pending         int              `json:"pending,string"`
	WithoutEvidence int              `json:"without_evidence,string"`
}

func sharedImpactWindow(w analytics.Window, effective time.Time) analytics.Window {
	if effective.After(w.Start) {
		w.Start = effective.UTC()
	}
	return w
}

func (p *Postgres) GroupAssetImpactSources(ctx context.Context, actor model.Principal, w analytics.Window) ([]GroupImpactSource, error) {
	rows, err := p.groupStatisticSources(ctx, actor, impactGrantsDuring(w.End), "")
	if err != nil {
		return nil, err
	}
	sources := make([]GroupImpactSource, len(rows))
	for i, row := range rows {
		sources[i] = GroupImpactSource{TenantID: row.TenantID, Name: row.Name, Window: sharedImpactWindow(w, row.EffectiveFrom)}
	}
	return sources, nil
}

func (p *Postgres) GroupAssetImpact(ctx context.Context, es *Elasticsearch, actor model.Principal, source string, w analytics.Window) (GroupImpactCounts, error) {
	var counts GroupImpactCounts
	err := p.readGroupStatistic(ctx, actor, impactGrantsDuring(w.End), source, func(tx pgx.Tx, reader model.Principal, effective time.Time) error {
		period := sharedImpactWindow(w, effective)
		confirmed, related, without, err := criticalAssetImpact(ctx, tx, es, reader, analytics.CoverageQuery{Window: period})
		if err == nil {
			counts = GroupImpactCounts{Window: period, Confirmed: len(confirmed), Pending: len(related), WithoutEvidence: without}
		}
		return err
	})
	if err != nil {
		return GroupImpactCounts{}, err
	}
	return counts, nil
}
