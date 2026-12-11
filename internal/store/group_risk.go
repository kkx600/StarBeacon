package store

import (
	"context"
	"crypto/ed25519"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/model"
)

// 集团只收到两项计数、统计时点和完整性标记。事件和逐项评分留在出数租户。
type GroupRiskCounts struct {
	AsOf              time.Time `json:"as_of"`
	High              int       `json:"high,string"`
	Uncertain         int       `json:"uncertain,string"`
	HistoryIncomplete bool      `json:"history_incomplete"`
	CountsComplete    bool      `json:"counts_complete"`
}

func (p *Postgres) GroupRiskSources(ctx context.Context, actor model.Principal, end time.Time) ([]GroupStatisticSource, error) {
	return p.groupStatisticSources(ctx, actor, riskGrantsAt(end), "")
}

func (p *Postgres) GroupRiskAt(ctx context.Context, es *Elasticsearch, actor model.Principal, source string, end time.Time, key ed25519.PublicKey) (GroupRiskCounts, error) {
	var out GroupRiskCounts
	err := p.readGroupStatistic(ctx, actor, riskGrantsAt(end), source, func(tx pgx.Tx, reader model.Principal, _ time.Time) error {
		q := analytics.RiskQuery{CoverageQuery: analytics.CoverageQuery{Window: analytics.Window{Start: end.Add(-24 * time.Hour), End: end}}}
		risks, err := freezeRiskReaders(ctx, tx, es, source, q, []model.Principal{reader}, key)
		if err != nil {
			return err
		}
		out = GroupRiskCounts{AsOf: end, High: risks[0].High, Uncertain: risks[0].Uncertain, HistoryIncomplete: risks[0].HistoryIncomplete, CountsComplete: risks[0].CountsComplete()}
		return nil
	})
	if err != nil {
		return GroupRiskCounts{}, err
	}
	return out, nil
}
