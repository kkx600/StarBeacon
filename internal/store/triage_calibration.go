package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/decision"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/notify"
	"github.com/kkx600/StarBeacon/internal/triage"
)

const maxCalibrationSamples = 2000

// ModelCalibration 是一个模型修订的实际准确率。Suspended 表示因准确率下降，自动处置已改为人工确认。
type ModelCalibration struct {
	ProviderID       string                   `json:"provider_id"`
	ProviderName     string                   `json:"provider_name"`
	ProviderRevision int64                    `json:"provider_revision"`
	Current          bool                     `json:"current"`
	Report           triage.CalibrationReport `json:"report"`
	ComputedAt       time.Time                `json:"computed_at"`
	SuspendedAt      *time.Time               `json:"suspended_at"`
	ResumedAt        *time.Time               `json:"resumed_at"`
}

func calibrateAnswer(ctx context.Context, tx pgx.Tx, tenant, provider string, revision int64, answer *triage.Answer) ([]byte, error) {
	if answer == nil || answer.Verdict != "confirmed" {
		return nil, nil
	}
	var report triage.CalibrationReport
	var computed time.Time
	err := tx.QueryRow(ctx, `SELECT report,computed_at FROM triage_calibrations WHERE tenant_id=$1 AND provider_id=$2 AND provider_revision=$3`, tenant, provider, revision).Scan(&report, &computed)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	value := report.Apply(answer.Confidence, computed)
	if value == nil {
		return nil, nil
	}
	return json.Marshal(value)
}

// automaticScoreAllowed 判断能否依据置信度自动执行。准确率下降时一律等待人工确认；样本不足时由策略决定。
func automaticScoreAllowed(ctx context.Context, tx pgx.Tx, tenant string, policy decision.Record, job triage.Job) (bool, error) {
	var suspended bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM triage_calibrations WHERE tenant_id=$1 AND provider_id=$2 AND provider_revision=$3 AND suspended_at IS NOT NULL)`,
		tenant, job.Request.ProviderID, job.Request.ProviderRevision).Scan(&suspended)
	if err != nil || suspended {
		return false, err
	}
	automatic := policy.Definition.Continuous.Automatic
	return job.Calibration != nil || automatic != nil && automatic.AcceptUncalibratedScore, nil
}

// RefreshTriageCalibrations 按最近 180 天的人工结论重新计算各模型修订的准确率。
// 样本为模型判为真实攻击、随后有人给出“真实攻击”或“误报”结论的告警，同一告警只取最近一次研判。
func (p *Postgres) RefreshTriageCalibrations(ctx context.Context, tenant string) error {
	return p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, tenant+"/triage-calibration"); err != nil {
			return err
		}
		type key struct {
			provider string
			revision int64
		}
		rows, err := tx.Query(ctx, `SELECT v.provider_id,v.provider_revision,v.score,v.correct,v.assessed_at FROM (
			SELECT s.*,row_number() OVER(PARTITION BY s.provider_id,s.provider_revision ORDER BY s.assessed_at DESC) AS place FROM (
			 SELECT DISTINCT ON(j.provider_id,j.provider_revision,j.event_id) j.provider_id,j.provider_revision,(j.answer->>'confidence')::float8 AS score,
			  a.record->'spec'->>'verdict'='confirmed' AS correct,
			  COALESCE((SELECT max(c.created_at) FROM alert_assessment_changes c WHERE c.tenant_id=a.tenant_id AND c.event_id=a.event_id),j.created_at) AS assessed_at
			 FROM alert_triage_jobs j JOIN alert_assessments a ON a.tenant_id=j.tenant_id AND a.event_id=j.event_id AND a.raw_sha256=j.raw_sha256
			 WHERE j.tenant_id=$1 AND j.state='succeeded' AND j.answer->>'verdict'='confirmed' AND j.created_at>now()-interval '180 days'
			  AND a.record->'spec'->>'verdict' IN('confirmed','false_positive')
			 ORDER BY j.provider_id,j.provider_revision,j.event_id,j.created_at DESC) s) v WHERE v.place<=$2`, tenant, maxCalibrationSamples)
		if err != nil {
			return err
		}
		samples := map[key][]triage.Sample{}
		var id key
		var sample triage.Sample
		if _, err := pgx.ForEachRow(rows, []any{&id.provider, &id.revision, &sample.Score, &sample.Correct, &sample.Assessed}, func() error {
			samples[id] = append(samples[id], sample)
			return nil
		}); err != nil {
			return err
		}
		// 样本全部到期的修订也要更新，避免继续使用旧的换算关系。
		rows, err = tx.Query(ctx, `SELECT provider_id,provider_revision FROM triage_calibrations WHERE tenant_id=$1 AND (report->>'samples')::int>0`, tenant)
		if err != nil {
			return err
		}
		if _, err := pgx.ForEachRow(rows, []any{&id.provider, &id.revision}, func() error {
			samples[id] = append(samples[id], []triage.Sample{}...)
			return nil
		}); err != nil {
			return err
		}
		for id, items := range samples {
			if err := saveCalibration(ctx, tx, tenant, id.provider, id.revision, items); err != nil {
				return err
			}
		}
		return nil
	})
}

func saveCalibration(ctx context.Context, tx pgx.Tx, tenant, provider string, revision int64, samples []triage.Sample) error {
	var suspended, resumed *time.Time
	err := tx.QueryRow(ctx, `SELECT suspended_at,resumed_at FROM triage_calibrations WHERE tenant_id=$1 AND provider_id=$2 AND provider_revision=$3 FOR UPDATE`, tenant, provider, revision).Scan(&suspended, &resumed)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	report := triage.Calibrate(samples)
	if _, err := tx.Exec(ctx, `INSERT INTO triage_calibrations(tenant_id,provider_id,provider_revision,report,computed_at) VALUES($1,$2,$3,$4,clock_timestamp())
		ON CONFLICT(tenant_id,provider_id,provider_revision) DO UPDATE SET report=excluded.report,computed_at=excluded.computed_at`, tenant, provider, revision, report); err != nil {
		return err
	}
	if suspended != nil || !report.Degraded {
		return nil
	}
	// 管理员恢复之后，只有新的结论仍然明显变差才再次停用。
	if resumed != nil {
		var later []triage.Sample
		for _, sample := range samples {
			if sample.Assessed.After(*resumed) {
				later = append(later, sample)
			}
		}
		if len(later) < triage.RecentSamples {
			return nil
		}
	}
	suspension := RandomID("calibration_")
	var at time.Time
	if err := tx.QueryRow(ctx, `UPDATE triage_calibrations SET suspension_id=$4,suspended_at=clock_timestamp() WHERE tenant_id=$1 AND provider_id=$2 AND provider_revision=$3 RETURNING suspended_at`,
		tenant, provider, revision, suspension).Scan(&at); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO operation_audits(tenant_id,user_id,action,object_id,request_id,source_ip,user_agent,reason,expires_at)
		VALUES($1,'system','decision.calibration.suspend',$2,$3,'','',$4,now()+make_interval(days=>COALESCE((SELECT days FROM retention_policies WHERE tenant_id=$1 AND category='operations'),180)))`,
		tenant, provider, suspension, "最近的研判准确率明显低于预期"); err != nil {
		return err
	}
	return queueResponseNotice(ctx, tx, tenant, notify.ResponseEvent{Kind: notify.ResponseCalibrationDegraded, ObjectID: suspension, OccurredAt: at})
}

// TriageCalibrations 列出有人工结论的模型修订，当前修订在前。
func (p *Postgres) TriageCalibrations(ctx context.Context, user model.Principal) (out []ModelCalibration, err error) {
	err = p.TenantTx(ctx, user.TenantID, func(tx pgx.Tx) error {
		if err := decisionPolicyUser(ctx, tx, user, false); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT c.provider_id,COALESCE(NULLIF(m.public->>'name',''),c.provider_id),c.provider_revision,COALESCE(m.revision=c.provider_revision AND m.removed_at IS NULL,false),c.report,c.computed_at,c.suspended_at,c.resumed_at
			FROM triage_calibrations c LEFT JOIN model_providers m ON m.tenant_id=c.tenant_id AND m.id=c.provider_id
			WHERE c.tenant_id=$1 ORDER BY 4 DESC,c.computed_at DESC,c.provider_id,c.provider_revision DESC LIMIT 50`, user.TenantID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[ModelCalibration])
		return err
	})
	return out, err
}

// ResumeTriageCalibration 由管理员确认后恢复该模型修订的自动处置。
func (p *Postgres) ResumeTriageCalibration(ctx context.Context, user model.Principal, provider string, revision int64, request string) error {
	return p.TenantTx(ctx, user.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, user, true, decision.ErrPermission); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE triage_calibrations SET suspension_id=NULL,suspended_at=NULL,resumed_at=clock_timestamp(),resumed_by=$4
			WHERE tenant_id=$1 AND provider_id=$2 AND provider_revision=$3 AND suspended_at IS NOT NULL`, user.TenantID, provider, revision, user.ID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrConflict
		}
		return insertOperationAudit(ctx, tx, user, "decision.calibration.resume", provider, request)
	})
}
