package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/incident"
	"github.com/kkx600/StarBeacon/internal/model"
)

// 告警按事件时间归入窗口，研判耗时从可核对的平台接收时间开始。
// 案件和任务分别使用各自的创建时间，不能拿一个工作流的总量当作另一个工作流的分母。
const triageMetricsSQL = `
WITH cohort AS (
 SELECT w.event_id,w.raw_sha256,w.received_at,w.verdict,min(h.created_at) AS reviewed_at
 FROM alert_workflow_projection w LEFT JOIN alert_assessment_changes h ON h.tenant_id=$1 AND h.event_id=w.event_id
 AND h.record->>'raw_sha256'=w.raw_sha256 AND h.record->>'basis'='human' AND h.expires_at>now()
 AND (h.record->'spec'->>'status'<>'open' OR h.record->'spec'->>'verdict'<>'unreviewed')
 WHERE w.tenant_id=$1 AND w.alert_at >= $2 AND w.alert_at < $3 AND w.expires_at>now()
 GROUP BY w.event_id,w.raw_sha256,w.received_at,w.verdict
), facts AS (
 SELECT a.*,EXTRACT(EPOCH FROM (a.reviewed_at-a.received_at))::double precision AS seconds,
  i.id AS incident_id,i.state AS incident_state
 FROM cohort a LEFT JOIN incident_alert_links l ON l.tenant_id=$1 AND l.event_id=a.event_id AND l.raw_sha256=a.raw_sha256
 LEFT JOIN incidents i ON i.tenant_id=$1 AND i.id=l.incident_id AND (i.state<>'closed' OR i.expires_at>now())
)
SELECT count(*) FILTER(WHERE reviewed_at IS NOT NULL),
 count(*) FILTER(WHERE reviewed_at IS NOT NULL AND verdict='confirmed'),
 count(*) FILTER(WHERE reviewed_at IS NOT NULL AND verdict='confirmed' AND incident_id IS NOT NULL),
 count(*) FILTER(WHERE reviewed_at IS NOT NULL AND verdict='confirmed' AND incident_state='closed'),
 count(*) FILTER(WHERE seconds>=0),
 count(*) FILTER(WHERE seconds BETWEEN 0 AND $4),
 count(*) FILTER(WHERE seconds>$4),
 count(*) FILTER(WHERE reviewed_at IS NULL AND received_at<=now() AND now()<=received_at+make_interval(secs=>$4)),
 count(*) FILTER(WHERE reviewed_at IS NULL AND received_at+make_interval(secs=>$4)<now()),
 percentile_cont(0.50) WITHIN GROUP(ORDER BY seconds) FILTER(WHERE seconds>=0),
 percentile_cont(0.95) WITHIN GROUP(ORDER BY seconds) FILTER(WHERE seconds>=0),
 percentile_cont(0.99) WITHIN GROUP(ORDER BY seconds) FILTER(WHERE seconds>=0)
FROM facts`

const closureMetricsSQL = `
WITH cohort AS (
 SELECT i.id,i.created_at,i.state FROM incidents i
 WHERE i.tenant_id=$1 AND i.created_at >= $2 AND i.created_at < $3 AND (i.state<>'closed' OR i.expires_at>now())
), facts AS (
 SELECT i.state,i.created_at,EXTRACT(EPOCH FROM (closed.started_at-i.created_at))::double precision AS seconds
 FROM cohort i LEFT JOIN LATERAL (
  SELECT min(h.created_at) AS started_at FROM incident_changes h
  WHERE h.tenant_id=$1 AND h.incident_id=i.id AND h.record->'spec'->>'status'='closed' AND h.expires_at>now()
  AND h.revision>COALESCE((SELECT max(o.revision) FROM incident_changes o
   WHERE o.tenant_id=$1 AND o.incident_id=i.id AND o.record->'spec'->>'status'<>'closed'),0)
  AND EXISTS(SELECT 1 FROM incident_changes first WHERE first.tenant_id=$1 AND first.incident_id=i.id AND first.revision=1)
 ) closed ON i.state='closed'
)
SELECT count(*) FILTER(WHERE seconds>=0),
 count(*) FILTER(WHERE seconds BETWEEN 0 AND $4),count(*) FILTER(WHERE seconds>$4),
 count(*) FILTER(WHERE state<>'closed' AND now()<=created_at+make_interval(secs=>$4)),
 count(*) FILTER(WHERE state<>'closed' AND now()>created_at+make_interval(secs=>$4)),
 count(*) FILTER(WHERE state='closed' AND (seconds IS NULL OR seconds<0)),
 percentile_cont(0.50) WITHIN GROUP(ORDER BY seconds) FILTER(WHERE seconds>=0),
 percentile_cont(0.95) WITHIN GROUP(ORDER BY seconds) FILTER(WHERE seconds>=0),
 percentile_cont(0.99) WITHIN GROUP(ORDER BY seconds) FILTER(WHERE seconds>=0)
FROM facts`

const deviceMetricsSQL = `
WITH facts AS (
 SELECT CASE WHEN state IN('succeeded','failed') AND (receipt IS NULL OR
    receipt->>'command_sha256' IS DISTINCT FROM command_sha256 OR receipt->>'state' IS DISTINCT FROM state)
  THEN 'unknown' ELSE state END AS outcome,
  EXTRACT(EPOCH FROM (updated_at-created_at))::double precision AS seconds,
  expires_at, CASE WHEN receipt->>'state'=state AND receipt->>'command_sha256'=command_sha256
   AND state='succeeded' THEN EXTRACT(EPOCH FROM ((receipt->>'finished_at')::timestamptz-(receipt->>'started_at')::timestamptz))::double precision END AS execution
 FROM sensor_tasks
 WHERE tenant_id=$1 AND created_at >= $2 AND created_at < $3 AND retain_until>now() AND octet_length(signature)>0
 AND kind IN('gateway.block_flow','gateway.revoke_flow','response.block','response.isolate','response.revoke','response.release')
), outcomes AS (
 SELECT CASE WHEN outcome IN('queued','delivered','running') AND expires_at<=now() THEN 'expired' ELSE outcome END AS outcome,seconds,execution
 FROM facts
)
SELECT count(*),count(*) FILTER(WHERE outcome='succeeded'),count(*) FILTER(WHERE outcome='failed'),
 count(*) FILTER(WHERE outcome IN('unknown','expired')),count(*) FILTER(WHERE outcome IN('queued','delivered','running')),
 count(*) FILTER(WHERE outcome='cancelled'),count(*) FILTER(WHERE outcome='succeeded' AND seconds>=0),
 percentile_cont(0.50) WITHIN GROUP(ORDER BY seconds) FILTER(WHERE outcome='succeeded' AND seconds>=0),
 percentile_cont(0.95) WITHIN GROUP(ORDER BY seconds) FILTER(WHERE outcome='succeeded' AND seconds>=0),
 percentile_cont(0.99) WITHIN GROUP(ORDER BY seconds) FILTER(WHERE outcome='succeeded' AND seconds>=0),
 count(*) FILTER(WHERE outcome='succeeded' AND execution>=0),
 percentile_cont(0.50) WITHIN GROUP(ORDER BY execution) FILTER(WHERE outcome='succeeded' AND execution>=0),
 percentile_cont(0.95) WITHIN GROUP(ORDER BY execution) FILTER(WHERE outcome='succeeded' AND execution>=0),
 percentile_cont(0.99) WITHIN GROUP(ORDER BY execution) FILTER(WHERE outcome='succeeded' AND execution>=0)
FROM outcomes`

const approvalMetricsSQL = `
WITH attempts AS (
 SELECT a.evaluation_id,a.created_at AS started_at,e.expires_at,r.created_at AS authorized_at
 FROM decision_response_approvals a JOIN decision_evaluations e ON e.tenant_id=$1 AND e.id=a.evaluation_id
 LEFT JOIN decision_responses r ON r.tenant_id=$1 AND r.evaluation_id=e.id AND r.expires_at>now()
 WHERE a.tenant_id=$1 AND a.step=1 AND a.created_at >= $2 AND a.created_at < $3
), facts AS (
 SELECT EXTRACT(EPOCH FROM (authorized_at-started_at))::double precision AS seconds,expires_at,authorized_at
 FROM attempts
)
SELECT count(*),count(*) FILTER(WHERE authorized_at IS NULL AND expires_at>now()),
 count(*) FILTER(WHERE (authorized_at IS NULL AND expires_at<=now()) OR seconds<0),
 count(*) FILTER(WHERE seconds>=0),
 percentile_cont(0.50) WITHIN GROUP(ORDER BY seconds) FILTER(WHERE seconds>=0),
 percentile_cont(0.95) WITHIN GROUP(ORDER BY seconds) FILTER(WHERE seconds>=0),
 percentile_cont(0.99) WITHIN GROUP(ORDER BY seconds) FILTER(WHERE seconds>=0)
FROM facts`

func (p *Postgres) ResponseMetrics(ctx context.Context, user model.Principal, query incident.MetricsQuery, ingested int64) (incident.Metrics, error) {
	result := incident.Metrics{MetricsQuery: query, Funnel: incident.Funnel{Ingested: ingested}}
	if !incidentPrincipal(user) || query.Validate() != nil || ingested < 0 {
		return result, incident.ErrInput
	}
	err := p.tenantTx(ctx, user.TenantID, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		if err := incidentActor(ctx, tx, user); err != nil {
			return err
		}
		settings, err := readIncidentSettings(ctx, tx, user.TenantID)
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, "SELECT now()").Scan(&result.ObservedAt); err != nil {
			return err
		}
		result.SettingsRevision = settings.Revision
		funnel, triage, closure, device := &result.Funnel, &result.Triage, &result.Closure, &result.Device
		triage.Target, closure.Target = settings.Targets.TriageSeconds, settings.Targets.CloseSeconds
		if err := tx.QueryRow(ctx, triageMetricsSQL, user.TenantID, query.Start, query.End, float64(triage.Target)).
			Scan(&funnel.Reviewed, &funnel.Confirmed, &funnel.Escalated, &funnel.Closed,
				&triage.Samples, &triage.Within, &triage.Breached, &triage.Pending, &triage.Overdue, &triage.P50, &triage.P95, &triage.P99); err != nil {
			return err
		}
		triage.Unknown = ingested - triage.Samples - triage.Pending - triage.Overdue
		if funnel.Reviewed > ingested || triage.Unknown < 0 {
			return errors.New("告警留存窗口正在变化，响应效能未生成")
		}
		if err := tx.QueryRow(ctx, closureMetricsSQL, user.TenantID, query.Start, query.End, float64(closure.Target)).
			Scan(&closure.Samples, &closure.Within, &closure.Breached, &closure.Pending, &closure.Overdue,
				&closure.Unknown, &closure.P50, &closure.P95, &closure.P99); err != nil {
			return err
		}
		approval := &result.Approval
		if err := tx.QueryRow(ctx, approvalMetricsSQL, user.TenantID, query.Start, query.End).
			Scan(&approval.Started, &approval.Waiting, &approval.Unknown, &approval.Samples,
				&approval.P50, &approval.P95, &approval.P99); err != nil {
			return err
		}
		return tx.QueryRow(ctx, deviceMetricsSQL, user.TenantID, query.Start, query.End).
			Scan(&device.Authorized, &device.Verified, &device.Failed, &device.Unknown, &device.Pending, &device.Cancelled,
				&device.Samples, &device.P50, &device.P95, &device.P99,
				&device.Execution.Samples, &device.Execution.P50, &device.Execution.P95, &device.Execution.P99)
	})
	return result, err
}
