package store

import (
	"context"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/assessment"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
)

var ErrWorkflowWindow = errors.New("研判投影超过单次检索容量，请缩小时间范围")
var ErrWorkflowChanged = errors.New("研判状态已变化，请刷新检索")

const maxWorkflowTerms = 65536

func validWorkflowSearch(q model.SearchRequest) bool {
	return slices.Contains([]string{"", "open", "investigating", "closed", "expired"}, q.AssessmentStatus) &&
		slices.Contains([]string{"", "unreviewed", "suspicious", "false_positive", "confirmed"}, q.AssessmentVerdict) &&
		(q.AssessmentStatus != "expired" || q.AssessmentVerdict == "")
}

func matchesWorkflow(q model.SearchRequest, status, verdict string) bool {
	return (q.AssessmentStatus == "" || q.AssessmentStatus == status) &&
		(q.AssessmentVerdict == "" || q.AssessmentVerdict == verdict)
}

// 默认状态适用未建立研判记录的告警。数据库先给出完整的包含或排除集合，再交给 ES 分页。
func (p *Postgres) SelectAlertWorkflow(ctx context.Context, user model.Principal, q model.SearchRequest) (*model.AlertWorkflowSelection, error) {
	if !q.FiltersWorkflow() || ValidateSearch(&q) != nil || !incidentPrincipal(user) {
		return nil, assessment.ErrInput
	}
	s := &model.AlertWorkflowSelection{EventIDs: []string{}, Digests: map[string]string{}, Exclude: matchesWorkflow(q, "open", "unreviewed")}
	err := p.TenantTx(ctx, user.TenantID, func(tx pgx.Tx) error {
		if err := incidentActor(ctx, tx, user); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT event_id,raw_sha256 FROM alert_workflow_projection
			WHERE tenant_id=$1 AND (alert_at IS NULL OR (alert_at >= $2 AND alert_at < $3))
			AND ((($4='' OR $4=CASE WHEN expires_at<=now() THEN 'expired' ELSE status END)
				AND ($5='' OR (expires_at>now() AND $5=verdict))) IS DISTINCT FROM $6)
			ORDER BY event_id LIMIT $7`, user.TenantID, q.Start, q.End, q.AssessmentStatus, q.AssessmentVerdict, s.Exclude, maxWorkflowTerms+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, digest string
			if err := rows.Scan(&id, &digest); err != nil {
				return err
			}
			if !contract.ValidID(id) || !assessment.ValidDigest(digest) {
				return ErrAlertIdentity
			}
			s.EventIDs = append(s.EventIDs, id)
			s.Digests[id] = digest
		}
		if len(s.EventIDs) > maxWorkflowTerms {
			return ErrWorkflowWindow
		}
		return rows.Err()
	})
	return s, err
}

func verifyWorkflowHit(q model.SearchRequest, alert model.Alert) error {
	if !q.FiltersWorkflow() {
		return nil
	}
	s := q.WorkflowSelection
	if s == nil {
		return ErrWorkflowChanged
	}
	digest, found := s.Digests[alert.EventID]
	if found == s.Exclude || (found && digest != alert.RawSHA256) {
		return ErrWorkflowChanged
	}
	return nil
}

// 只补齐当前页的展示字段。并发变更时要求重试，绝不在分页后删行或改总数。
func (p *Postgres) AnnotateAlertWorkflow(ctx context.Context, user model.Principal, q model.SearchRequest, items []model.Alert) error {
	if !incidentPrincipal(user) || len(items) > 100 {
		return assessment.ErrInput
	}
	ids := make([]string, len(items))
	for i, item := range items {
		if item.TenantID != user.TenantID || !contract.ValidID(item.EventID) || !assessment.ValidDigest(item.RawSHA256) {
			return ErrAlertIdentity
		}
		ids[i] = item.EventID
	}
	return p.TenantTx(ctx, user.TenantID, func(tx pgx.Tx) error {
		if err := incidentActor(ctx, tx, user); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT COALESCE(w.raw_sha256,''),COALESCE(l.raw_sha256,''),
			 CASE WHEN w.expires_at<=now() THEN 'expired' ELSE COALESCE(w.status,'open') END,
			 CASE WHEN w.expires_at<=now() THEN '' ELSE COALESCE(w.verdict,'unreviewed') END,
			 CASE WHEN w.expires_at<=now() THEN '' ELSE COALESCE(w.owner_id,'') END,
			 CASE WHEN w.expires_at<=now() THEN '' ELSE COALESCE(u.username,'') END,
			 COALESCE(w.revision,0),
			 CASE WHEN i.state<>'closed' OR i.expires_at>now() THEN l.incident_id ELSE '' END
			FROM unnest($2::text[]) WITH ORDINALITY AS e(id,position)
			LEFT JOIN alert_workflow_projection w ON w.tenant_id=$1 AND w.event_id=e.id
			LEFT JOIN users u ON u.tenant_id=$1 AND u.id=w.owner_id
			LEFT JOIN incident_alert_links l ON l.tenant_id=$1 AND l.event_id=e.id
			LEFT JOIN incidents i ON i.tenant_id=$1 AND i.id=l.incident_id
			ORDER BY e.position`, user.TenantID, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		i := 0
		for rows.Next() {
			var digest, linkDigest string
			var w model.AlertWorkflow
			if err := rows.Scan(&digest, &linkDigest, &w.Status, &w.Verdict, &w.OwnerID, &w.OwnerName, &w.Revision, &w.IncidentID); err != nil {
				return err
			}
			if (digest != "" && digest != items[i].RawSHA256) || (linkDigest != "" && linkDigest != items[i].RawSHA256) {
				return ErrAlertIdentity
			}
			if !matchesWorkflow(q, w.Status, w.Verdict) {
				return ErrWorkflowChanged
			}
			items[i].Workflow = &w
			i++
		}
		return rows.Err()
	})
}
