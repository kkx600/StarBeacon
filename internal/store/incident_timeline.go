package store

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/incident"
	"github.com/kkx600/StarBeacon/internal/model"
)

type timelineCursor struct {
	Scope string    `json:"scope"`
	At    time.Time `json:"at"`
	Kind  string    `json:"kind"`
	ID    string    `json:"id"`
}

// 时间线只读已持久化的来源身份、修订、时间与状态。模型材料、命令和原始载荷保留在各自的权限边界内。
const incidentTimelineSQL = `
WITH parent AS (
 SELECT record,state FROM incidents WHERE tenant_id=$1 AND id=$2
), links AS (
 SELECT event_id,raw_sha256 FROM incident_alert_links WHERE tenant_id=$1 AND incident_id=$2
), evaluations AS (
 SELECT e.id,e.created_at,e.created_by,e.status,l.event_id,l.raw_sha256
 FROM links l JOIN decision_evaluations e ON e.tenant_id=$1 AND e.record->'result'->>'event_id'=l.event_id
 AND e.record->'result'->>'raw_sha256'=l.raw_sha256 WHERE e.expires_at>now()
), runs AS (
 SELECT p.id,p.owner_id,p.created_at,p.automation,l.event_id,l.raw_sha256
 FROM links l JOIN playbook_runs p ON p.tenant_id=$1 AND p.alert->>'event_id'=l.event_id AND p.alert->>'raw_sha256'=l.raw_sha256
 WHERE p.expires_at>now()
 UNION
 SELECT p.id,p.owner_id,pe.recorded_at,p.automation,l.event_id,l.raw_sha256
 FROM links l JOIN playbook_run_events pe ON pe.tenant_id=$1 AND pe.event_id=l.event_id AND pe.raw_sha256=l.raw_sha256
 JOIN playbook_runs p ON p.tenant_id=$1 AND p.id=pe.run_id WHERE p.expires_at>now()
), gateways AS (
 SELECT g.* FROM links l JOIN gateway_block_requests g ON g.tenant_id=$1 AND g.event_id=l.event_id AND g.raw_sha256=l.raw_sha256
 WHERE g.expires_at>now()
), responses AS (
 SELECT t.*,e.event_id,e.raw_sha256 FROM evaluations e
 JOIN decision_responses d ON d.tenant_id=$1 AND d.evaluation_id=e.id AND d.expires_at>now()
 JOIN sensor_tasks t ON t.tenant_id=$1 AND t.id=d.task_id
 UNION
 SELECT t.*,g.event_id,g.raw_sha256 FROM gateways g JOIN sensor_tasks t ON t.tenant_id=$1 AND t.id=g.task_id
 UNION
 SELECT t.*,p.event_id,p.raw_sha256 FROM runs p JOIN sensor_tasks t ON t.tenant_id=$1 AND t.playbook_run_id=p.id
), entries AS (
 SELECT c.created_at at, CASE WHEN c.operation='auto_create' THEN 'automatic_case' ELSE 'case_revision' END kind,
  c.revision::text id,c.created_by actor,c.record->'spec'->>'status' state,'' event_id,'' digest,c.record->>'note' detail
 FROM incident_changes c,parent p WHERE c.tenant_id=$1 AND c.incident_id=$2 AND (p.state<>'closed' OR c.expires_at>now())
 UNION ALL
 SELECT (v->>'event_time')::timestamptz,'alert',v->>'event_id',v->>'sensor_id','',v->>'event_id',v->>'raw_sha256',''
 FROM parent p CROSS JOIN LATERAL jsonb_array_elements(p.record->'alerts') v
 UNION ALL
 SELECT c.created_at,'task',c.task_id||'/'||c.revision,c.created_by,c.record->'spec'->>'status','','',c.record->'spec'->>'title'
 FROM incident_task_changes c,parent p WHERE c.tenant_id=$1 AND c.incident_id=$2 AND (p.state<>'closed' OR c.expires_at>now())
 UNION ALL
 SELECT c.created_at,'note',c.note_id||'/'||c.revision,c.created_by,COALESCE(c.record->'spec'->>'state',c.operation),'','',''
 FROM incident_note_changes c,parent p WHERE c.tenant_id=$1 AND c.incident_id=$2 AND (p.state<>'closed' OR c.expires_at>now())
 UNION ALL
 SELECT c.created_at,CASE WHEN c.record->>'basis'='assignment' THEN 'assignment' ELSE 'assessment' END,
  l.event_id||'/'||c.revision,c.created_by,c.record->'spec'->>'verdict',l.event_id,l.raw_sha256,''
 FROM links l JOIN alert_assessment_changes c ON c.tenant_id=$1 AND c.event_id=l.event_id AND c.record->>'raw_sha256'=l.raw_sha256
 WHERE c.expires_at>now()
 UNION ALL
 SELECT j.created_at,'model_triage',j.id,j.created_by,'queued',l.event_id,l.raw_sha256,''
 FROM links l JOIN alert_triage_jobs j ON j.tenant_id=$1 AND j.event_id=l.event_id AND j.raw_sha256=l.raw_sha256 WHERE j.expires_at>now()
 UNION ALL
 SELECT j.finished_at,'model_result',j.id,j.created_by,j.state,l.event_id,l.raw_sha256,''
 FROM links l JOIN alert_triage_jobs j ON j.tenant_id=$1 AND j.event_id=l.event_id AND j.raw_sha256=l.raw_sha256
 WHERE j.expires_at>now() AND j.finished_at IS NOT NULL
 UNION ALL
 SELECT created_at,'strategy',id,created_by,status,event_id,raw_sha256,'' FROM evaluations
 UNION ALL
 SELECT created_at,'playbook',id||'/'||event_id,owner_id,CASE WHEN automation IS NULL THEN '' ELSE 'queued' END,event_id,raw_sha256,''
 FROM runs
 UNION ALL
 SELECT created_at,'gateway_request',id,actor_id,'pending',event_id,raw_sha256,'' FROM gateways
 UNION ALL
 SELECT created_at,'response_authorized',id||'/'||event_id,created_by,'authorized',event_id,raw_sha256,kind
 FROM responses WHERE kind IN ('gateway.block_flow','gateway.revoke_flow','response.block','response.isolate','response.revoke','response.release')
 AND octet_length(signature)>0 AND retain_until>now()
 UNION ALL
 SELECT updated_at,'response_receipt',id||'/'||event_id,sensor_id,state,event_id,raw_sha256,kind
 FROM responses WHERE kind IN ('gateway.block_flow','gateway.revoke_flow','response.block','response.isolate','response.revoke','response.release')
 AND octet_length(signature)>0 AND retain_until>now() AND state IN('succeeded','failed','unknown','expired','cancelled')
 UNION ALL
 SELECT created_at,'postmortem',revision::text,actor_id,state,'','',''
 FROM incident_postmortems WHERE tenant_id=$1 AND incident_id=$2
)
SELECT at,kind,id,COALESCE(actor,''),COALESCE(state,''),event_id,digest,COALESCE(detail,'')
FROM entries WHERE ($3::timestamptz IS NULL OR (at,kind,id)<($3,$4,$5))
ORDER BY at DESC,kind DESC,id DESC LIMIT $6`

func (p *Postgres) IncidentTimeline(ctx context.Context, user model.Principal, id, before string, limit int) (incident.TimelinePage, error) {
	page := incident.TimelinePage{Items: []incident.TimelineEntry{}}
	if !incidentPrincipal(user) || !contract.ValidID(id) || !contract.ValidListLimit(limit) || len(before) > 1024 {
		return page, incident.ErrInput
	}
	scope := Hash(user.TenantID + "/" + id)
	var cursor timelineCursor
	var at *time.Time
	if before != "" {
		raw, err := base64.RawURLEncoding.DecodeString(before)
		if err != nil || json.Unmarshal(raw, &cursor) != nil || cursor.Scope != scope ||
			cursor.At.IsZero() || cursor.At.Year() > 9999 || !incident.Text(cursor.Kind, 40, false) ||
			!incident.Text(cursor.ID, 200, false) || cursor.Kind == "" || cursor.ID == "" {
			return page, incident.ErrInput
		}
		at = &cursor.At
	}
	err := p.TenantTx(ctx, user.TenantID, func(tx pgx.Tx) error {
		if err := incidentActor(ctx, tx, user); err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT true FROM incidents WHERE tenant_id=$1 AND id=$2 AND (state<>'closed' OR expires_at>now()) FOR SHARE`,
			user.TenantID, id).Scan(&exists); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, incidentTimelineSQL, user.TenantID, id, at, cursor.Kind, cursor.ID, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var row incident.TimelineEntry
			if err := rows.Scan(&row.At, &row.Kind, &row.ID, &row.Actor, &row.State, &row.EventID, &row.Digest, &row.Detail); err != nil {
				return err
			}
			page.Items = append(page.Items, row)
		}
		if len(page.Items) > limit {
			page.Items = page.Items[:limit]
			last := page.Items[limit-1]
			raw, _ := json.Marshal(timelineCursor{Scope: scope, At: last.At, Kind: last.Kind, ID: last.ID})
			page.Next = base64.RawURLEncoding.EncodeToString(raw)
		}
		return rows.Err()
	})
	return page, err
}
