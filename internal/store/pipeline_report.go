package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
)

var ErrPipelineQuery = errors.New("请选择最近七天内的有效时间范围和探针")

type PipelineQuery struct {
	Start    time.Time `json:"start"`
	End      time.Time `json:"end"`
	SensorID string    `json:"sensor_id,omitempty"`
}

func (q PipelineQuery) Validate(now time.Time) error {
	if !q.End.After(q.Start) || q.End.After(now.Add(time.Minute)) || q.Start.Before(now.AddDate(0, 0, -7).Add(-time.Minute)) ||
		q.End.Sub(q.Start) > 7*24*time.Hour || q.SensorID != "" && !contract.ValidID(q.SensorID) {
		return ErrPipelineQuery
	}
	return nil
}

type PipelineReport struct {
	Start      time.Time        `json:"start"`
	End        time.Time        `json:"end"`
	ObservedAt time.Time        `json:"observed_at"`
	Stages     []PipelineStage  `json:"stages"`
	Recent     []PipelineSample `json:"recent_samples"`
}

type PipelineSample struct {
	EventID   string    `json:"event_id"`
	SensorID  string    `json:"sensor_id"`
	SampledAt time.Time `json:"sampled_at"`
}

type PipelineStage struct {
	Name            string   `json:"name"`
	Mode            string   `json:"mode"`
	DeadlineSeconds int      `json:"deadline_seconds"`
	Eligible        int64    `json:"eligible"`
	Completed       int64    `json:"completed"`
	Within          int64    `json:"within"`
	Failed          int64    `json:"failed"`
	Pending         int64    `json:"pending"`
	Unknown         int64    `json:"unknown"`
	Suppressed      int64    `json:"suppressed"`
	TimedOut        int64    `json:"timed_out"`
	OldestPending   *float64 `json:"oldest_pending_seconds"`
	OldestFailure   *float64 `json:"oldest_failure_seconds"`
	P50             *float64 `json:"p50"`
	P95             *float64 `json:"p95"`
	P99             *float64 `json:"p99"`
}

// 展示样本登记、写入、授权检索及渠道受理的持久时间。探针的事件时间只保存为来源时间。
const pipelineReportSQL = `
WITH chosen AS MATERIALIZED (
 SELECT event_id,batch_id,sampled_at,written_at,searchable_at,first_failure_at,rejected,evidence,source_observed_at
 FROM alert_pipeline_samples WHERE tenant_id=$1 AND sampled_at>=$2 AND sampled_at<$3 AND expires_at>now()
 AND ($4='' OR sensor_id=$4)
), stages(name, mode, deadline, sort_key) AS (
 VALUES ('searchable','capture',10,1),('refresh','capture',10,2),('provider_accepted','capture',30,3),('replay_execution','replay',120,4),
 ('session_first_to_observed','capture',10,5),('transaction_first_to_observed','capture',10,6),('evidence_to_observed','capture',6,7)
), samples(name, began, duration, state, failure_at) AS (
 SELECT 'searchable',p.sampled_at,EXTRACT(EPOCH FROM p.searchable_at-p.sampled_at)::double precision,
 CASE WHEN p.searchable_at>=p.sampled_at THEN 'completed' WHEN p.searchable_at IS NOT NULL THEN 'unknown'
      WHEN p.rejected THEN 'failed' WHEN p.sampled_at+interval '5 minutes'<=now() THEN 'unknown' ELSE 'pending' END,
 p.first_failure_at FROM chosen p
 UNION ALL
 SELECT 'refresh',p.written_at,EXTRACT(EPOCH FROM p.searchable_at-p.written_at)::double precision,
 CASE WHEN p.searchable_at IS NOT NULL THEN 'completed'
      WHEN p.written_at+interval '5 minutes'<=now() THEN 'unknown' ELSE 'pending' END,NULL::timestamptz
 FROM chosen p WHERE p.written_at IS NOT NULL
 UNION ALL
 SELECT 'provider_accepted',p.sampled_at,
 CASE WHEN d.state='accepted' THEN EXTRACT(EPOCH FROM d.updated_at-p.sampled_at)::double precision END,
 CASE WHEN d.state='accepted' AND d.updated_at>=p.sampled_at THEN 'completed'
      WHEN d.state='failed' THEN 'failed' WHEN d.state='suppressed' THEN 'suppressed'
      WHEN d.state IN('running','retry','queued') AND d.expires_at>now() THEN 'pending' ELSE 'unknown' END,
 CASE WHEN d.state='failed' THEN d.updated_at END
 FROM chosen p JOIN notification_batches b ON b.tenant_id=$1 AND b.upstream_batch_id=p.batch_id
  AND b.message->'alerts' @> jsonb_build_array(jsonb_build_object('id',p.event_id))
 JOIN notification_deliveries d ON d.tenant_id=$1 AND d.batch_id=b.id
 UNION ALL
 SELECT 'replay_execution',t.created_at,v.seconds,
 CASE WHEN t.state='succeeded' AND v.seconds IS NOT NULL THEN 'completed'
      WHEN t.state IN ('failed','expired') THEN 'failed'
      WHEN t.state IN ('queued','delivered','running') AND t.expires_at>now() THEN 'pending' ELSE 'unknown' END,
 CASE WHEN t.state IN ('failed','expired') THEN t.updated_at END
 FROM sensor_tasks t
 CROSS JOIN LATERAL (SELECT CASE WHEN t.receipt->'result'->>'duration_ms' ~ '^[0-9]{1,8}$' THEN
     (t.receipt->'result'->>'duration_ms')::double precision/1000 END AS seconds) v
 WHERE t.tenant_id=$1 AND t.kind='rules.replay' AND t.created_at>=$2 AND t.created_at<$3 AND t.retain_until>now()
 AND ($4='' OR t.sensor_id=$4)
 UNION ALL
 SELECT s.stage,CASE WHEN p.evidence IS NOT NULL THEN p.sampled_at END,
 EXTRACT(EPOCH FROM p.source_observed_at-(p.evidence->s.mark->>'captured_at')::timestamptz)::double precision,
 CASE WHEN p.evidence IS NULL THEN 'unknown' ELSE 'completed' END,NULL::timestamptz
 FROM chosen p CROSS JOIN (VALUES ('session_first_to_observed','first','session'),
  ('transaction_first_to_observed','first','transaction'),('evidence_to_observed','ready','')) AS s(stage,mark,scope)
 WHERE s.scope='' OR p.evidence IS NULL OR p.evidence->>'scope'=s.scope
)
SELECT stage.name,stage.mode,stage.deadline,
 count(sample.name) FILTER(WHERE sample.state<>'suppressed'),count(*) FILTER(WHERE sample.state='completed'),
 count(*) FILTER(WHERE sample.state='completed' AND sample.duration<=stage.deadline),
 count(*) FILTER(WHERE sample.state='failed'),count(*) FILTER(WHERE sample.state='pending'),
 count(*) FILTER(WHERE sample.state='unknown'),count(*) FILTER(WHERE sample.state='suppressed'),
 count(*) FILTER(WHERE (sample.state='completed' AND sample.duration>stage.deadline)
  OR (sample.state IN ('pending','unknown','failed') AND sample.began+make_interval(secs=>stage.deadline)<=now())),
 EXTRACT(EPOCH FROM now()-min(sample.began) FILTER(WHERE sample.state='pending' AND sample.began<=now()))::double precision,
 EXTRACT(EPOCH FROM now()-min(sample.failure_at) FILTER(WHERE sample.failure_at<=now()))::double precision,
 percentile_cont(.50) WITHIN GROUP(ORDER BY sample.duration) FILTER(WHERE sample.state='completed'),
 percentile_cont(.95) WITHIN GROUP(ORDER BY sample.duration) FILTER(WHERE sample.state='completed'),
 percentile_cont(.99) WITHIN GROUP(ORDER BY sample.duration) FILTER(WHERE sample.state='completed')
FROM stages stage LEFT JOIN samples sample ON sample.name=stage.name
GROUP BY stage.name,stage.mode,stage.deadline,stage.sort_key ORDER BY stage.sort_key`

func (p *Postgres) PipelineLatency(ctx context.Context, actor model.Principal, input PipelineQuery) (PipelineReport, error) {
	result := PipelineReport{Start: input.Start, End: input.End, Stages: []PipelineStage{}, Recent: []PipelineSample{}}
	if err := input.Validate(time.Now()); err != nil {
		return result, err
	}
	err := p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, actor, true, model.ErrUnauthenticated); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT now()`).Scan(&result.ObservedAt); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, pipelineReportSQL, actor.TenantID, input.Start, input.End, input.SensorID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var section PipelineStage
			if err := rows.Scan(&section.Name, &section.Mode, &section.DeadlineSeconds, &section.Eligible, &section.Completed,
				&section.Within, &section.Failed, &section.Pending, &section.Unknown, &section.Suppressed, &section.TimedOut,
				&section.OldestPending, &section.OldestFailure, &section.P50, &section.P95, &section.P99); err != nil {
				return err
			}
			result.Stages = append(result.Stages, section)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		recent, err := tx.Query(ctx, `SELECT event_id,sensor_id,sampled_at FROM alert_pipeline_samples
		 WHERE tenant_id=$1 AND sampled_at>=$2 AND sampled_at<$3 AND expires_at>now() AND ($4='' OR sensor_id=$4)
		 ORDER BY sampled_at DESC,event_id DESC LIMIT 30`, actor.TenantID, input.Start, input.End, input.SensorID)
		if err != nil {
			return err
		}
		defer recent.Close()
		for recent.Next() {
			var sample PipelineSample
			if err := recent.Scan(&sample.EventID, &sample.SensorID, &sample.SampledAt); err != nil {
				return err
			}
			result.Recent = append(result.Recent, sample)
		}
		return recent.Err()
	})
	return result, err
}
