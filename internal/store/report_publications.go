package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/assistant"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/notify"
	"github.com/kkx600/StarBeacon/internal/secrets"
)

type ReportPublication struct {
	State       string     `json:"state"`
	Revision    int64      `json:"revision"`
	UpdatedAt   time.Time  `json:"updated_at"`
	PublishedAt *time.Time `json:"published_at,omitempty"`
}

type ReportPublicationChange struct {
	Action           string `json:"action"`
	ExpectedRevision int64  `json:"expected_revision"`
}

var reportPublicationActions = map[string]struct{ before, after string }{
	"submit":  {"draft", "pending"},
	"approve": {"pending", "approved"},
	"return":  {"pending", "draft"},
	"publish": {"approved", "published"},
}

func (p *Postgres) AnalysisJobForReport(ctx context.Context, user model.Principal, id string) (assistant.Job, error) {
	return p.readPublishedReport(ctx, user, id, false)
}

func (p *Postgres) ReportForDownload(ctx context.Context, user model.Principal, id string) (assistant.Job, error) {
	return p.readPublishedReport(ctx, user, id, true)
}

func (p *Postgres) readPublishedReport(ctx context.Context, user model.Principal, id string, download bool) (job assistant.Job, err error) {
	if !contract.ValidID(id) || !user.HasAccess(model.ReportReadAccess) {
		return job, pgx.ErrNoRows
	}
	err = p.TenantTx(ctx, user.TenantID, func(tx pgx.Tx) error {
		if err := recoverAnalysis(ctx, tx, user.TenantID); err != nil {
			return err
		}
		job, err = scanAnalysis(tx.QueryRow(ctx, `SELECT `+analysisJSON+` FROM analysis_jobs
		 WHERE tenant_id=$1 AND id=$2 AND expires_at>now() AND ((NOT $5::boolean AND created_by=$3)
		 OR (kind<>'chat' AND EXISTS(SELECT 1 FROM report_publications r WHERE r.tenant_id=$1 AND r.report_id=$2
		  AND ($4 AND r.state IN ('pending','approved','published') OR $5 AND r.state='published'))))`,
			user.TenantID, id, user.ID, user.Role == "admin", user.Role != "admin" && user.HasAccess(model.ReportReadAccess)))
		if err != nil {
			return err
		}
		if err = configurationActor(ctx, tx, user, false, pgx.ErrNoRows); err != nil {
			return err
		}
		if user.AssetScope() != "" {
			// 旧统计和模型总结按租户生成。资产组正文只引用该组可见的冻结信息。
			job.GroupReport = true
			job.Evidence = assistant.Evidence{Window: job.Request.Window, Segments: []analytics.Snapshot{}}
			job.Answer = nil
		}
		if download && user.AssetScope() == "" {
			summary, err := reportGroupAssets(ctx, tx, user.TenantID, id)
			if err != nil {
				return err
			}
			if len(summary.Items) > 0 {
				summary.ObservedAt = job.CreatedAt
				job.ReportGroupAssets = summary
			}
		}
		if download && user.HasAccess(model.ObserveAccess) {
			frozen, err := loadReportRisk(ctx, tx, user, id)
			if err != nil {
				return err
			}
			job.RiskUnavailable = frozen == nil
			if frozen != nil {
				job.ReportRisk, job.ReportImpact = &frozen.RiskSnapshot, frozen.Impact
				job.ReportSources = frozen.SourceProgress
			}
		}
		return err
	})
	return job, err
}

func (p *Postgres) ChangeReportPublication(ctx context.Context, user model.Principal, id string, change ReportPublicationChange, vault *secrets.Vault, requestID, downloadURL string) (out ReportPublication, err error) {
	transition, known := reportPublicationActions[change.Action]
	if !known || change.ExpectedRevision < 0 || !contract.ValidID(id) {
		return out, assistant.ErrInput
	}
	err = p.TenantTx(ctx, user.TenantID, func(tx pgx.Tx) error {
		if err := sensorManager(ctx, tx, user); err != nil {
			return err
		}
		var createdBy, jobState string
		var revision int64
		var raw []byte
		var incomplete bool
		if err := tx.QueryRow(ctx, `SELECT created_by,state,revision,request,EXISTS (
		 SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(evidence->'segments')='array' THEN evidence->'segments' ELSE '[]'::jsonb END) s WHERE (s->'alert_progress'->>'state') IS DISTINCT FROM 'complete')
		 FROM analysis_jobs WHERE tenant_id=$1 AND id=$2 AND expires_at>now() AND kind<>'chat' FOR UPDATE`, user.TenantID, id).
			Scan(&createdBy, &jobState, &revision, &raw, &incomplete); err != nil {
			return err
		}
		if jobState == "queued" || jobState == "running" {
			return ErrConflict
		}
		out.State = "draft"
		var lastActor string
		err := tx.QueryRow(ctx, `SELECT state,revision,updated_at,published_at,updated_by FROM report_publications WHERE tenant_id=$1 AND report_id=$2`,
			user.TenantID, id).Scan(&out.State, &out.Revision, &out.UpdatedAt, &out.PublishedAt, &lastActor)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if out.State == transition.after && out.Revision-1 == change.ExpectedRevision && lastActor == user.ID {
			return nil
		}
		if (out.State == "draft" || change.Action == "submit") && createdBy != user.ID {
			return pgx.ErrNoRows
		}
		if out.State != transition.before || out.Revision != change.ExpectedRevision {
			return ErrConflict
		}
		err = tx.QueryRow(ctx, `INSERT INTO report_publications(tenant_id,report_id,state,revision,updated_by,published_at,next_alert_check_at)
		 VALUES($1,$2,$3,$4,$5,CASE WHEN $3='published' THEN now() END,CASE WHEN $3='published' AND $6 THEN now() END)
		 ON CONFLICT(tenant_id,report_id) DO UPDATE SET state=EXCLUDED.state,revision=EXCLUDED.revision,
		 updated_by=EXCLUDED.updated_by,updated_at=now(),published_at=EXCLUDED.published_at,next_alert_check_at=EXCLUDED.next_alert_check_at
		 RETURNING state,revision,updated_at,published_at`, user.TenantID, id, transition.after, out.Revision+1, user.ID, incomplete).
			Scan(&out.State, &out.Revision, &out.UpdatedAt, &out.PublishedAt)
		if err != nil {
			return err
		}
		if out.PublishedAt != nil {
			if err := trackPublishedReport(ctx, tx, user.TenantID, id, revision); err != nil {
				return err
			}
			var spec assistant.Request
			if err := json.Unmarshal(raw, &spec); err != nil {
				return err
			}
			publication := notify.ReportSummary{ID: id, Title: assistant.ReportTitle(spec), Revision: revision, PublishedAt: *out.PublishedAt, DownloadURL: downloadURL}
			if err := enqueueMessageTx(ctx, tx, notify.Message{TenantID: user.TenantID, BatchID: id, Report: &publication}, vault, ""); err != nil {
				return err
			}
		}
		return insertOperationAudit(ctx, tx, user, "reports."+change.Action, id, requestID)
	})
	return out, err
}
