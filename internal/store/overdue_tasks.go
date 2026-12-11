package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/incident"
	"github.com/kkx600/StarBeacon/internal/model"
)

var ErrTaskHistoryIncomplete = errors.New("选定期末的调查任务修订不完整")

// 每项任务先取期末前的最后一次修订，再按当时的状态和截止时间筛选。
// 活跃调查保有全部任务历史。已结案调查沿用事件调查页的留存边界。
const overdueTaskVersions = `WITH versions AS (
	SELECT t.id,t.incident_id,r.revision,r.record->'spec' AS spec,r.record->>'assignee_name' AS assignee,
	 (r.revision=t.revision OR EXISTS(SELECT 1 FROM incident_task_changes n
	  WHERE n.tenant_id=$1 AND n.incident_id=t.incident_id AND n.task_id=t.id AND n.revision=r.revision+1 AND n.created_at>=$2)) AS known
	FROM incident_tasks t JOIN incidents i ON i.tenant_id=t.tenant_id AND i.id=t.incident_id
	LEFT JOIN LATERAL (
	 SELECT c.revision,c.record FROM incident_task_changes c
	 WHERE c.tenant_id=$1 AND c.incident_id=t.incident_id AND c.task_id=t.id AND c.created_at<$2
	   AND (i.state<>'closed' OR c.expires_at>now())
	 UNION ALL SELECT t.revision,t.record WHERE (t.record->>'recorded_at')::timestamptz<$2
	 ORDER BY revision DESC LIMIT 1
	) r ON true
	WHERE t.tenant_id=$1 AND t.created_at<$2 AND (i.state<>'closed' OR (i.expires_at>now() AND t.expires_at>now()))
)
SELECT id,incident_id,coalesce(revision,0),coalesce(known,false),coalesce(spec->>'title',''),
 coalesce(spec->>'status',''),coalesce(assignee,''),coalesce(spec->>'due_at','')
FROM versions WHERE known IS NOT TRUE OR (spec->>'status' IN ('open','in_progress') AND spec->>'due_at' IS NOT NULL)`

func (p *Postgres) OverdueTasks(ctx context.Context, u model.Principal, q analytics.OverdueTasksQuery) (analytics.OverdueTasksPage, error) {
	var page analytics.OverdueTasksPage
	if !incidentPrincipal(u) || !u.HasAccess(model.IncidentAccess) || u.AssetScope() != "" {
		return page, model.ErrUnauthenticated
	}
	if !q.Normalize(time.Now()) {
		return page, incident.ErrTaskInput
	}
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := incidentActor(ctx, tx, u); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return model.ErrUnauthenticated
			}
			return err
		}
		tasks := []analytics.OverdueTask{}
		if err := visitOverdueTasks(ctx, tx, u.TenantID, q.End, func(t analytics.OverdueTask) { tasks = append(tasks, t) }); err != nil {
			return err
		}
		page = analytics.OverdueTasksAt(q, u.TenantID, tasks)
		if q.Snapshot != "" && q.Snapshot != page.Snapshot {
			return ErrConflict
		}
		return nil
	})
	return page, err
}

// 调查明细和受托计数沿用同一条期末修订时间线。受托读取方只累计数量。
func visitOverdueTasks(ctx context.Context, tx pgx.Tx, tenant string, end time.Time, visit func(analytics.OverdueTask)) error {
	rows, err := tx.Query(ctx, overdueTaskVersions, tenant, riskDBCutoff(end))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var t analytics.OverdueTask
		var known bool
		var due string
		if err := rows.Scan(&t.ID, &t.IncidentID, &t.Revision, &known, &t.Title, &t.Status, &t.AssigneeName, &due); err != nil {
			return err
		}
		if !known || t.Revision < 1 || !incident.Text(t.Title, 120, false) || t.Title == "" {
			return ErrTaskHistoryIncomplete
		}
		// 截止时间在任务原文中可精确到纳秒，不在 PostgreSQL 中舍入到微秒。
		t.DueAt, err = time.Parse(time.RFC3339Nano, due)
		if err != nil {
			return ErrTaskHistoryIncomplete
		}
		if t.DueAt.Before(end) {
			t.DueAt = t.DueAt.UTC()
			visit(t)
		}
	}
	return rows.Err()
}
