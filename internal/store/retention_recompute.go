package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/retention"
)

const (
	recomputeBatch = 20_000
	// 事件索引在到期前仍会不断有事件超出组织自己的期限，按此间隔复查。
	recomputeInterval = time.Hour
	// 每轮每个索引最多删除的事件数，避免一次删除长时间占用检索服务。
	recomputeDeletes = 500_000
)

// retentionStreams 是各分类对应的事件数据流，metrics 为流量计量。
var retentionStreams = map[string][]string{"alerts": {"alerts"}, "security_logs": {"logs"}, "network": {"context", "metrics"}}

func startRecompute(ctx context.Context, tx pgx.Tx, tenant, user string, policy retention.Policy) error {
	_, err := tx.Exec(ctx, `INSERT INTO retention_recomputes(tenant_id,category,days,revision,requested_by,applied_at) VALUES($1,$2,$3,$4,$5,$6)
		ON CONFLICT(tenant_id,category) DO UPDATE SET days=excluded.days,revision=excluded.revision,requested_by=excluded.requested_by,applied_at=excluded.applied_at,
		state='running',records=0,events=0,checked_at=NULL,finished_at=NULL`, tenant, policy.Category, policy.Days, policy.Revision, user, policy.UpdatedAt)
	return err
}

// RetentionTenants 是某类事件中要求调整已有数据的组织及期限。
type RetentionTenant struct {
	Tenant    string
	Days      int
	AppliedAt time.Time
}

// AdvanceRetention 执行各组织已发布的留存重算：先分批更新业务记录的到期时间，再处理共享事件索引。
func (p *Postgres) AdvanceRetention(ctx context.Context, es *Elasticsearch, budget time.Duration) error {
	deadline := time.Now().Add(budget)
	rows, err := p.Pool.Query(ctx, `SELECT id FROM tenants ORDER BY id`)
	if err != nil {
		return err
	}
	tenants, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	var failed error
	streams, due := map[string][]RetentionTenant{}, map[string]bool{}
	for _, tenant := range tenants {
		var items []retention.Recompute
		err := p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
			var err error
			items, err = readRecomputes(ctx, tx, tenant)
			return err
		})
		if err != nil {
			return errors.Join(failed, err)
		}
		for _, item := range items {
			for _, stream := range retentionStreams[item.Category] {
				streams[stream] = append(streams[stream], RetentionTenant{tenant, item.Days, item.AppliedAt})
				due[stream] = due[stream] || item.CheckedAt == nil || time.Since(*item.CheckedAt) >= recomputeInterval
			}
			if item.State == "running" {
				failed = errors.Join(failed, p.recomputeRecords(ctx, tenant, item, deadline))
			}
		}
	}
	for stream, targets := range streams {
		if !due[stream] || es == nil {
			continue
		}
		deleted, err := es.EnforceRetention(ctx, stream, targets, time.Now())
		if err != nil {
			failed = errors.Join(failed, fmt.Errorf("调整 %s 事件的留存: %w", stream, err))
			continue
		}
		for _, target := range targets {
			failed = errors.Join(failed, p.recordEventRetention(ctx, target.Tenant, stream, deleted[target.Tenant]))
		}
	}
	return failed
}

func readRecomputes(ctx context.Context, tx pgx.Tx, tenant string) ([]retention.Recompute, error) {
	rows, err := tx.Query(ctx, `SELECT category,days,revision,state,applied_at,records,events,checked_at,finished_at FROM retention_recomputes WHERE tenant_id=$1 ORDER BY category`, tenant)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (v retention.Recompute, err error) {
		err = row.Scan(&v.Category, &v.Days, &v.Revision, &v.State, &v.AppliedAt, &v.Records, &v.Events, &v.CheckedAt, &v.FinishedAt)
		return v, err
	})
}

// recomputeRecords 每批单独提交，中断后从未改动的记录继续。策略再次发布时按新的期限重新开始。
func (p *Postgres) recomputeRecords(ctx context.Context, tenant string, item retention.Recompute, deadline time.Time) error {
	for ctx.Err() == nil && time.Now().Before(deadline) {
		var changed int64
		err := p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout='2s'; SET LOCAL statement_timeout='30s'`); err != nil {
				return err
			}
			var current int64
			if err := tx.QueryRow(ctx, `SELECT revision FROM retention_recomputes WHERE tenant_id=$1 AND category=$2 AND state='running' FOR UPDATE SKIP LOCKED`, tenant, item.Category).Scan(&current); err != nil {
				return err
			}
			if current != item.Revision {
				return pgx.ErrNoRows
			}
			if err := tx.QueryRow(ctx, `SELECT public.recompute_retention($1,$2,$3)`, item.Category, item.Days, recomputeBatch).Scan(&changed); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `UPDATE retention_recomputes SET records=records+$3,
				state=CASE WHEN $3=0 THEN 'completed' ELSE state END,finished_at=CASE WHEN $3=0 THEN clock_timestamp() END WHERE tenant_id=$1 AND category=$2`, tenant, item.Category, changed)
			return err
		})
		if errors.Is(err, pgx.ErrNoRows) || err == nil && changed == 0 {
			return nil
		}
		if err != nil {
			return fmt.Errorf("重算 %s 的到期时间: %w", item.Category, err)
		}
	}
	return ctx.Err()
}

func (p *Postgres) recordEventRetention(ctx context.Context, tenant, stream string, deleted int64) error {
	return p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		for category, streams := range retentionStreams {
			for _, name := range streams {
				if name == stream {
					_, err := tx.Exec(ctx, `UPDATE retention_recomputes SET events=events+$3,checked_at=clock_timestamp() WHERE tenant_id=$1 AND category=$2`, tenant, category, deleted)
					return err
				}
			}
		}
		return nil
	})
}

// retainedIndex 是一个共享索引的时间范围与期限。Days 是写入时约定的期限，Span 是一个分区的天数。
type retainedIndex struct {
	Name       string
	Start      time.Time
	Days, Span int
	Policy     int
	Time       string
}

var (
	metricIndex   = regexp.MustCompile(`^` + regexp.QuoteMeta(flowMetricsIndex) + `r([1-9][0-9]{0,3})-d([0-9]{4}\.[0-9]{2}\.[0-9]{2})$`)
	policyPattern = regexp.MustCompile(`^sb-retention-([1-9][0-9]{0,3})d$`)
)

func parseRetainedIndex(name string) (retainedIndex, bool) {
	if match := metricIndex.FindStringSubmatch(name); match != nil {
		days, _ := strconv.Atoi(match[1])
		start, err := time.Parse("2006.01.02", match[2])
		return retainedIndex{Name: name, Start: start, Days: days, Span: 1, Time: "start"}, err == nil
	}
	event, err := contract.ParseEventIndex(name)
	return retainedIndex{Name: name, Start: event.Start, Days: event.Days, Span: event.Period.SpanDays(), Time: "received_at"}, err == nil
}

func (s *Elasticsearch) retainedIndices(ctx context.Context, stream string) ([]retainedIndex, error) {
	pattern := contract.SearchIndex(stream)
	if stream == "metrics" {
		pattern = flowMetricsIndex + "*"
	}
	res, err := s.API.Indices.GetSettings(s.API.Indices.GetSettings.WithIndex(pattern), s.API.Indices.GetSettings.WithName("index.lifecycle.name"), s.API.Indices.GetSettings.WithFlatSettings(true),
		s.API.Indices.GetSettings.WithAllowNoIndices(true), s.API.Indices.GetSettings.WithContext(ctx))
	var body map[string]struct {
		Settings map[string]string `json:"settings"`
	}
	if err := response(res, err, &body); err != nil {
		return nil, err
	}
	var out []retainedIndex
	for name, value := range body {
		index, ok := parseRetainedIndex(name)
		match := policyPattern.FindStringSubmatch(value.Settings["index.lifecycle.name"])
		if !ok || match == nil {
			continue
		}
		index.Policy, _ = strconv.Atoi(match[1])
		out = append(out, index)
	}
	return out, nil
}

// EnforceRetention 让共享索引满足各组织调整后的期限，返回每个组织删除的事件数。
// 有组织延长时放宽索引的删除时间，其他组织的事件仍在原定时间删除；缩短的组织只删除自己超期的事件。
func (s *Elasticsearch) EnforceRetention(ctx context.Context, stream string, targets []RetentionTenant, now time.Time) (map[string]int64, error) {
	indices, err := s.retainedIndices(ctx, stream)
	if err != nil {
		return nil, err
	}
	deleted := map[string]int64{}
	day := 24 * time.Hour
	for _, index := range indices {
		planned := index.Days + index.Span
		needed, extended := max(planned, index.Policy), []string{}
		for _, target := range targets {
			if target.Days > index.Days && index.Start.Before(target.AppliedAt) {
				needed, extended = max(needed, target.Days+index.Span), append(extended, target.Tenant)
			}
		}
		if needed > index.Policy {
			if err := s.extendIndex(ctx, index.Name, needed); err != nil {
				return deleted, err
			}
		}
		for _, target := range targets {
			cutoff := now.Add(-time.Duration(target.Days) * day)
			if cutoff.After(target.AppliedAt) {
				cutoff = target.AppliedAt
			}
			if target.Days == index.Days || !cutoff.After(index.Start) {
				continue
			}
			count, err := s.deleteEvents(ctx, index.Name, map[string]any{"filter": []any{
				map[string]any{"term": map[string]string{"tenant_id": target.Tenant}},
				map[string]any{"range": map[string]any{index.Time: map[string]string{"lt": cutoff.UTC().Format(time.RFC3339Nano)}}}}})
			if err != nil {
				return deleted, err
			}
			deleted[target.Tenant] += count
		}
		if needed > planned && now.After(index.Start.Add(time.Duration(planned)*day)) {
			if _, err := s.deleteEvents(ctx, index.Name, map[string]any{"must_not": []any{map[string]any{"terms": map[string]any{"tenant_id": extended}}}}); err != nil {
				return deleted, err
			}
		}
	}
	return deleted, nil
}

func (s *Elasticsearch) extendIndex(ctx context.Context, index string, days int) error {
	if err := s.ensureRetentionPolicy(ctx, days); err != nil {
		return err
	}
	res, err := s.API.Indices.PutSettings(strings.NewReader(fmt.Sprintf(`{"index.lifecycle.name":%q}`, retentionPolicyName(days))), s.API.Indices.PutSettings.WithIndex(index), s.API.Indices.PutSettings.WithContext(ctx))
	return response(res, err, nil)
}

func (s *Elasticsearch) deleteEvents(ctx context.Context, index string, condition map[string]any) (int64, error) {
	query, err := json.Marshal(map[string]any{"query": map[string]any{"bool": condition}})
	if err != nil {
		return 0, err
	}
	// 先计数，多数索引没有需要删除的事件。
	count, err := s.countEvents(ctx, index, query)
	if err != nil || count == 0 {
		return 0, err
	}
	call, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	res, err := s.API.DeleteByQuery([]string{index}, bytes.NewReader(query), s.API.DeleteByQuery.WithConflicts("proceed"), s.API.DeleteByQuery.WithMaxDocs(recomputeDeletes),
		s.API.DeleteByQuery.WithRefresh(true), s.API.DeleteByQuery.WithContext(call))
	var result struct {
		Deleted  int64             `json:"deleted"`
		Failures []json.RawMessage `json:"failures"`
	}
	if err := response(res, err, &result); err != nil {
		return 0, err
	}
	if len(result.Failures) > 0 {
		return result.Deleted, fmt.Errorf("有 %d 条超期事件没有删除", len(result.Failures))
	}
	return result.Deleted, nil
}

func (s *Elasticsearch) countEvents(ctx context.Context, index string, query []byte) (int64, error) {
	res, err := s.API.Count(s.API.Count.WithIndex(index), s.API.Count.WithBody(bytes.NewReader(query)), s.API.Count.WithAllowNoIndices(true), s.API.Count.WithContext(ctx))
	var result struct {
		Count int64 `json:"count"`
	}
	err = response(res, err, &result)
	return result.Count, err
}

// ExpiringEvents 统计按新期限会立即删除的事件数，用于发布前的影响预览。
func (s *Elasticsearch) ExpiringEvents(ctx context.Context, tenant, category string, days int) (int64, error) {
	var total int64
	for _, stream := range retentionStreams[category] {
		pattern, field := contract.SearchIndex(stream), "received_at"
		if stream == "metrics" {
			pattern, field = flowMetricsIndex+"*", "start"
		}
		query, err := json.Marshal(map[string]any{"query": map[string]any{"bool": map[string]any{"filter": []any{map[string]any{"term": map[string]string{"tenant_id": tenant}},
			map[string]any{"range": map[string]any{field: map[string]string{"lt": time.Now().AddDate(0, 0, -days).UTC().Format(time.RFC3339Nano)}}}}}}})
		if err != nil {
			return 0, err
		}
		count, err := s.countEvents(ctx, pattern, query)
		if err != nil {
			return 0, err
		}
		total += count
	}
	return total, nil
}
