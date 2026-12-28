package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/model"
)

// 数量采用十进制字符串传输。未知时不返回零，采集质量尚无逐来源送齐回执。
type GroupOperationMetric struct {
	Status string `json:"status"`
	Count  *int   `json:"count,string"`
}

type GroupOperationCounts struct {
	Window     analytics.Window     `json:"window"`
	Overdue    GroupOperationMetric `json:"overdue"`
	Open       GroupOperationMetric `json:"open"`
	Unverified GroupOperationMetric `json:"unverified"`
}

func operationsGrantsAt(end time.Time) statisticGrants {
	return statisticGrants{` FROM group_operations_grants` + activeGroupRecipients + ` AND g.effective_from<=$2`, end}
}

func (p *Postgres) GroupOperationsSources(ctx context.Context, actor model.Principal, end time.Time) ([]GroupStatisticSource, error) {
	return p.groupStatisticSources(ctx, actor, operationsGrantsAt(end), "")
}

func (p *Postgres) GroupOperations(ctx context.Context, es *Elasticsearch, actor model.Principal, source string, w analytics.Window) (GroupOperationCounts, error) {
	unknown := GroupOperationMetric{Status: "unknown"}
	out := GroupOperationCounts{Window: w, Overdue: unknown, Open: unknown, Unverified: unknown}
	err := p.readGroupStatistic(ctx, actor, operationsGrantsAt(w.End), source, func(tx pgx.Tx, reader model.Principal, effective time.Time) error {
		var overdue int
		err := visitOverdueTasks(ctx, tx, reader.TenantID, w.End, func(analytics.OverdueTask) { overdue++ })
		if err == nil {
			out.Overdue = GroupOperationMetric{Status: "complete", Count: &overdue}
		} else if !errors.Is(err, ErrTaskHistoryIncomplete) {
			return err
		}

		// 给最终授权复核保留时间。检索暂不可用时仍可交付已在数据库核实的任务数。
		qualityCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		var readings analytics.CollectionReadings
		if err := p.readCollectionHistory(qualityCtx, tx, es, reader.TenantID, w.End, &readings); err != nil {
			return ctx.Err()
		}
		// 跨期仍未恢复的异常计入期末积压。用于确认零值的窗口内采样从授权生效时起取。
		observation := w
		if effective.After(observation.Start) {
			observation.Start = effective
		}
		seen, open, legacy := readings.Counts(observation)
		if seen {
			out.Open = GroupOperationMetric{Status: "observed", Count: &open}
		}
		if seen || legacy > 0 {
			out.Unverified = GroupOperationMetric{Status: "observed", Count: &legacy}
		}
		return nil
	})
	if err != nil {
		return GroupOperationCounts{}, err
	}
	return out, nil
}
