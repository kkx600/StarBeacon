package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/model"
)

// GroupAlertCounts 是一家子公司在统计期内的告警数量。各级别共用同一个完整性结论。
type GroupAlertCounts struct {
	Window   analytics.Window `json:"window"`
	Total    GroupAlertMetric `json:"total"`
	Critical GroupAlertMetric `json:"critical"`
	High     GroupAlertMetric `json:"high"`
	Medium   GroupAlertMetric `json:"medium"`
	Low      GroupAlertMetric `json:"low"`
}

type GroupAlertMetric struct {
	Status string  `json:"status"`
	Count  *string `json:"count"`
}

func alertGrantsAt(end time.Time) statisticGrants {
	return statisticGrants{` FROM group_alert_grants` + activeGroupRecipients + ` AND g.effective_from<=$2`, end}
}

func (p *Postgres) GroupAlertSources(ctx context.Context, actor model.Principal, end time.Time) ([]GroupStatisticSource, error) {
	return p.groupStatisticSources(ctx, actor, alertGrantsAt(end), "")
}

func (p *Postgres) GroupAlerts(ctx context.Context, es *Elasticsearch, actor model.Principal, source string, w analytics.Window) (GroupAlertCounts, error) {
	unknown := GroupAlertMetric{Status: "unknown"}
	out := GroupAlertCounts{Window: w, Total: unknown, Critical: unknown, High: unknown, Medium: unknown, Low: unknown}
	err := p.readGroupStatistic(ctx, actor, alertGrantsAt(w.End), source, func(_ pgx.Tx, reader model.Principal, effective time.Time) error {
		// 授权生效之前的数据不共享。期间被截短时只能算已观测。
		shared, status := w, "complete"
		if effective.After(shared.Start) {
			shared.Start, status = effective.UTC(), "observed"
		}
		if es == nil || !shared.End.After(shared.Start) {
			return nil
		}
		// 给最终授权复核保留时间。检索暂不可用时返回未知，不影响其他子公司。
		work, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		events, err := es.OverviewEvents(work, reader.TenantID, shared)
		if err != nil {
			return ctx.Err()
		}
		through, err := p.OverviewDataThrough(work, reader.TenantID, shared.End)
		if err != nil {
			return ctx.Err()
		}
		if !through.Complete {
			status = "observed"
		}
		counts := map[string]string{}
		for _, bucket := range events.Severity.Buckets {
			counts[bucket.Key] = bucket.Count
		}
		metric := func(value string) GroupAlertMetric {
			if value == "" {
				value = "0"
			}
			return GroupAlertMetric{Status: status, Count: &value}
		}
		out.Total, out.Critical, out.High, out.Medium, out.Low = metric(events.Total), metric(counts["critical"]), metric(counts["high"]), metric(counts["medium"]), metric(counts["low"])
		return nil
	})
	if err != nil {
		return GroupAlertCounts{}, err
	}
	return out, nil
}
