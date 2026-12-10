package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/assistant"
	"github.com/kkx600/StarBeacon/internal/model"
)

// 一次领取绑定已发布版本和同系列最后生成的快照。到期后其他实例可接手。
type ReportRevisionCheck struct {
	Owner                       model.Principal
	ReportID, FamilyID          string
	Revision                    int64
	Request                     assistant.Request
	LeaseUntil                  time.Time
	Generation                  int64
	CheckImpact, AwaitingAlerts bool
	ImpactSnapshot              string
}

// 发布操作已经持有租户的用户锁。同一系列只有最新发布的版本继续接受补录。
func trackPublishedReport(ctx context.Context, tx pgx.Tx, tenant, id string, revision int64) error {
	var family string
	if err := tx.QueryRow(ctx, `SELECT COALESCE(source_family_id,id) FROM analysis_jobs WHERE tenant_id=$1 AND id=$2`, tenant, id).Scan(&family); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE report_publications r SET tracked_family_id=NULL,next_alert_check_at=NULL,check_lease_until=NULL
	 FROM analysis_jobs j WHERE r.tenant_id=$1 AND r.tracked_family_id=$2 AND j.tenant_id=r.tenant_id AND j.id=r.report_id AND j.revision<$3`, tenant, family, revision)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE report_publications r SET tracked_family_id=$3 WHERE r.tenant_id=$1 AND r.report_id=$2
	 AND NOT EXISTS(SELECT 1 FROM report_publications head WHERE head.tenant_id=$1 AND head.tracked_family_id=$3)`, tenant, id, family)
	return err
}

func (p *Postgres) ClaimReportRevision(ctx context.Context, tenant string) (check ReportRevisionCheck, err error) {
	check.Owner = model.Principal{TenantID: tenant, Role: "admin"}
	err = p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		var raw []byte
		err := tx.QueryRow(ctx, `WITH due AS (
		  SELECT r.report_id,r.tracked_family_id,j.revision,j.request,j.created_by,u.revision AS owner_revision,
		         COALESCE(g.generation,0) AS generation, COALESCE(g.generation,0)>r.checked_impact_generation AS check_impact
		   FROM report_publications r JOIN analysis_jobs j ON j.tenant_id=r.tenant_id AND j.id=r.report_id
		   JOIN users u ON u.tenant_id=j.tenant_id AND u.id=j.created_by JOIN tenants t ON t.id=j.tenant_id
		   LEFT JOIN report_impact_generations g ON g.tenant_id=r.tenant_id
		   WHERE r.tenant_id=$1 AND r.tracked_family_id IS NOT NULL AND r.state='published' AND j.expires_at>now()
		   AND (r.check_lease_until IS NULL OR r.check_lease_until<=now())
		   AND (r.next_alert_check_at<=now() OR COALESCE(g.generation,0)>r.checked_impact_generation)
		   AND u.active AND u.role='admin' AND t.active
		   ORDER BY r.checked_impact_generation, r.next_alert_check_at NULLS FIRST,r.report_id LIMIT 1 FOR UPDATE OF r SKIP LOCKED)
		 UPDATE report_publications r SET check_lease_until=clock_timestamp()+interval '5 minutes'
		 FROM due WHERE r.tenant_id=$1 AND r.report_id=due.report_id
		 RETURNING r.report_id,due.tracked_family_id,due.revision,due.request,due.created_by,due.owner_revision,
		 due.generation,due.check_impact,r.check_lease_until`, tenant).
			Scan(&check.ReportID, &check.FamilyID, &check.Revision, &raw, &check.Owner.ID, &check.Owner.CredentialRevision, &check.Generation, &check.CheckImpact, &check.LeaseUntil)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &check.Request); err != nil {
			return err
		}
		// 未发布的上一份自动草稿也参与比较。期间重复巡检或随后发布较早草稿不会复制相同结果。
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM jsonb_array_elements(
		 CASE WHEN jsonb_typeof(j.evidence->'segments')='array' THEN j.evidence->'segments' ELSE '[]'::jsonb END) s
		 WHERE (s->'alert_progress'->>'state') IS DISTINCT FROM 'complete'), COALESCE(r.summary->'asset_impact'->>'snapshot','')
		 FROM analysis_jobs j LEFT JOIN report_risk_snapshots r ON r.tenant_id=j.tenant_id AND r.report_id=j.id AND r.audience='admin' AND r.group_id=''
		 WHERE j.tenant_id=$1 AND (j.id=$2 OR j.source_family_id=$3) AND j.revision>=$4 AND j.expires_at>now()
		 ORDER BY j.revision DESC LIMIT 1`, tenant, check.ReportID, check.FamilyID, check.Revision).Scan(&check.AwaitingAlerts, &check.ImpactSnapshot)
	})
	return check, err
}

func statisticsRequest(input assistant.Request) assistant.Request {
	input.ProviderID, input.ProviderRevision, input.AllowContext = "", 0, false
	return input
}

func (check ReportRevisionCheck) reason(e assistant.Evidence) (string, bool, error) {
	alerts := check.AwaitingAlerts && e.AlertsComplete()
	impact, retry := false, false
	if check.CheckImpact {
		known := false
		for _, projection := range e.ReportRisks {
			if projection.Audience != "admin" || projection.Risk.Scope.Group != "" || projection.Impact == nil {
				continue
			}
			fact := projection.Impact
			known = true
			if fact.Incomplete {
				retry = true
				break
			}
			impact = (check.ImpactSnapshot != "" || fact.Confirmed > 0) && !fact.MatchesSnapshot(e.Window, projection.Risk.Scope, check.ImpactSnapshot)
			break
		}
		if !known {
			return "", false, assistant.ErrInput
		}
	}
	switch {
	case alerts && impact:
		return "alerts_assets", retry, nil
	case alerts:
		return "alerts", retry, nil
	case impact:
		return "assets", retry, nil
	default:
		return "", retry, nil
	}
}

// ReconcileReportRevision 对相同输入只确认巡检进度，有变化时与新草稿、来源、审计同事务提交。
func (p *Postgres) ReconcileReportRevision(ctx context.Context, check ReportRevisionCheck, evidence assistant.Evidence) (assistant.Job, error) {
	reason, retryImpact, err := check.reason(evidence)
	if err != nil {
		return assistant.Job{}, err
	}
	if reason == "" {
		err = p.TenantTx(ctx, check.Owner.TenantID, func(tx pgx.Tx) error {
			return settleReportRevision(ctx, tx, check, check.AwaitingAlerts && !evidence.AlertsComplete(), retryImpact)
		})
		return assistant.Job{}, err
	}
	frozen, err := assistant.Freeze(check.Request.Window, evidence.Segments)
	if err != nil || frozen.SHA256 != evidence.SHA256 || !evidence.Window.Start.Equal(frozen.Window.Start) || !evidence.Window.End.Equal(frozen.Window.End) {
		return assistant.Job{}, assistant.ErrInput
	}
	return p.createAnalysis(ctx, check.Owner, statisticsRequest(check.Request), RandomID("revision_"), evidence, "", nil, nil, check.ReportID, nil, &reportCorrection{check, reason, retryImpact})
}

type reportCorrection struct {
	ReportRevisionCheck
	reason      string
	retryImpact bool
}

func settleReportRevision(ctx context.Context, tx pgx.Tx, check ReportRevisionCheck, awaiting, retryImpact bool) error {
	res, err := tx.Exec(ctx, `UPDATE report_publications SET checked_impact_generation=CASE WHEN $7 THEN checked_impact_generation ELSE $5 END,
 check_lease_until=CASE WHEN $7 THEN clock_timestamp()+interval '5 minutes' END,
	 next_alert_check_at=CASE WHEN $6 THEN clock_timestamp()+interval '5 minutes' END
	 WHERE tenant_id=$1 AND report_id=$2 AND tracked_family_id=$3 AND check_lease_until=$4 AND check_lease_until>now()`,
		check.Owner.TenantID, check.ReportID, check.FamilyID, check.LeaseUntil, check.Generation, awaiting, retryImpact)
	if err == nil && res.RowsAffected() != 1 {
		return pgx.ErrNoRows
	}
	return err
}

func consumeReportRevisionCheck(ctx context.Context, tx pgx.Tx, check ReportRevisionCheck, input assistant.Request, awaiting, retryImpact bool) error {
	if err := configurationActor(ctx, tx, check.Owner, true, pgx.ErrNoRows); err != nil {
		return err
	}
	if err := settleReportRevision(ctx, tx, check, awaiting, retryImpact); err != nil {
		return err
	}
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT request FROM analysis_jobs WHERE tenant_id=$1 AND id=$2 AND created_by=$3 AND revision=$4 AND expires_at>now()`, check.Owner.TenantID, check.ReportID, check.Owner.ID, check.Revision).Scan(&raw)
	if err != nil {
		return err
	}
	var original assistant.Request
	if err := json.Unmarshal(raw, &original); err != nil {
		return err
	}
	if AnalysisInputHash(statisticsRequest(original)) != AnalysisInputHash(input) {
		return ErrConflict
	}
	return nil
}
