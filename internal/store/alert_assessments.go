package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/assessment"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
)

func validAssessmentIdentity(user model.Principal, id, digest string) bool {
	return user.CanInvestigateIncidents() && contract.ValidID(user.TenantID) && contract.ValidID(user.ID) && contract.ValidID(id) && assessment.ValidDigest(digest)
}

func (p *Postgres) AlertAssessment(ctx context.Context, user model.Principal, id, digest string) (assessment.Record, error) {
	result := assessment.Record{EventID: id, SHA256: digest, Spec: assessment.Default(), Basis: "unreviewed"}
	if !validAssessmentIdentity(user, id, digest) {
		return result, assessment.ErrInput
	}
	err := p.TenantTx(ctx, user.TenantID, func(tx pgx.Tx) error {
		if err := incidentActor(ctx, tx, user); err != nil {
			return err
		}
		var raw []byte
		var expired bool
		err := tx.QueryRow(ctx, `SELECT record,expires_at<=now() FROM alert_assessments WHERE tenant_id=$1 AND event_id=$2`, user.TenantID, id).Scan(&raw, &expired)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if expired {
			return ErrAssessmentExpired
		}
		if err := json.Unmarshal(raw, &result); err != nil {
			return err
		}
		if result.SHA256 != digest || result.EventID != id {
			return ErrConflict
		}
		return nil
	})
	return result, err
}

// 原始告警由 ES 校验。PG 只保存研判操作，不保存载荷，也不参与检索结果的二次筛选。
func (p *Postgres) SaveAlertAssessment(ctx context.Context, user model.Principal, id, digest, key string, change assessment.Change, requestID string) (assessment.Record, error) {
	return p.saveAlertAssessment(ctx, user, id, digest, key, change, nil, requestID)
}

func (p *Postgres) SaveVerifiedAlertAssessment(ctx context.Context, user model.Principal, source model.Alert, key string, change assessment.Change, requestID string) (assessment.Record, error) {
	return p.saveAlertAssessment(ctx, user, source.EventID, source.RawSHA256, key, change, &source, requestID)
}

func (p *Postgres) saveAlertAssessment(ctx context.Context, user model.Principal, id, digest, key string, change assessment.Change, source *model.Alert, requestID string) (assessment.Record, error) {
	var result assessment.Record
	if !validAssessmentIdentity(user, id, digest) || !contract.ValidID(key) || change.Validate() != nil || (source != nil && source.TenantID != user.TenantID) {
		return result, assessment.ErrInput
	}
	input, _ := json.Marshal(struct {
		Digest string            `json:"raw_sha256"`
		Change assessment.Change `json:"change"`
	}{digest, change})
	inputHash := Hash(string(input))
	err := p.TenantTx(ctx, user.TenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, user.TenantID+"/assessments"); err != nil {
			return err
		}
		if source != nil && change.Spec.Verdict == "confirmed" {
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, user.TenantID+"/incidents"); err != nil {
				return err
			}
		}
		if err := incidentActor(ctx, tx, user); err != nil {
			return err
		}
		var priorHash string
		var raw []byte
		var expired bool
		err := tx.QueryRow(ctx, `SELECT input_hash,record,expires_at<=now() FROM alert_assessment_changes WHERE tenant_id=$1 AND event_id=$2 AND created_by=$3 AND idempotency_key_hash=$4`, user.TenantID, id, user.ID, Hash(key)).Scan(&priorHash, &raw, &expired)
		if err == nil {
			if expired {
				return ErrAssessmentExpired
			}
			if priorHash != inputHash {
				return ErrConflict
			}
			return json.Unmarshal(raw, &result)
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		current, err := currentAssessment(ctx, tx, user.TenantID, id, digest)
		if err != nil {
			return err
		}
		if current.Revision != change.ExpectedRevision {
			return ErrConflict
		}
		var changes int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM alert_assessment_changes WHERE tenant_id=$1 AND created_at>=date_trunc('day',now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'`, user.TenantID).Scan(&changes); err != nil {
			return err
		}
		if changes >= 10000 || current.Revision >= 1000 {
			return ErrAssessmentQuota
		}
		var now, expires time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp(),now()+make_interval(days=>COALESCE((SELECT days FROM retention_policies WHERE tenant_id=$1 AND category='alerts'),180))`, user.TenantID).Scan(&now, &expires); err != nil {
			return err
		}
		result = assessment.Record{EventID: id, SHA256: digest, Revision: current.Revision + 1, Spec: change.Spec, OwnerID: current.OwnerID, OwnerName: current.OwnerName, AnalystID: user.ID, Analyst: user.Username, Basis: "human", UpdatedAt: &now, ExpiresAt: &expires}
		if change.Claim {
			result.OwnerID, result.OwnerName = user.ID, user.Username
		}
		if source != nil && change.Spec.Verdict == "confirmed" {
			if err := escalateConfirmedAlert(ctx, tx, user, *source, &result, requestID); err != nil {
				return err
			}
		}
		impactInputsChanged := current.Basis != result.Basis || current.Spec.Verdict != result.Spec.Verdict || current.Spec.Outcome != result.Spec.Outcome || !slices.Equal(current.Spec.Evidence, result.Spec.Evidence)
		if impactInputsChanged && (affectsReportImpact(current) || affectsReportImpact(result)) {
			if _, err := tx.Exec(ctx, `INSERT INTO report_impact_generations(tenant_id,generation) VALUES($1,1)
			 ON CONFLICT(tenant_id) DO UPDATE SET generation=report_impact_generations.generation+1`, user.TenantID); err != nil {
				return err
			}
		}
		return persistAssessment(ctx, tx, user, result, source, Hash(key), inputHash, "alerts.assessment.save", requestID)
	})
	return result, err
}

func affectsReportImpact(r assessment.Record) bool {
	return r.Basis == "human" && (r.Spec.Verdict == "false_positive" || r.Spec.Outcome == "prevented" ||
		r.Spec.Outcome == "attempt" || r.Spec.Verdict == "confirmed" && r.Spec.Outcome == "success")
}

func currentAssessment(ctx context.Context, tx pgx.Tx, tenant, id, digest string) (assessment.Record, error) {
	current := assessment.Record{EventID: id, SHA256: digest, Spec: assessment.Default(), Basis: "unreviewed"}
	var raw []byte
	var expired bool
	err := tx.QueryRow(ctx, `SELECT record,expires_at<=now() FROM alert_assessments WHERE tenant_id=$1 AND event_id=$2 FOR UPDATE`, tenant, id).Scan(&raw, &expired)
	if errors.Is(err, pgx.ErrNoRows) {
		return current, nil
	}
	if err != nil {
		return current, err
	}
	if expired {
		return current, ErrAssessmentExpired
	}
	if err := json.Unmarshal(raw, &current); err != nil {
		return current, err
	}
	if current.EventID != id || current.SHA256 != digest {
		return current, ErrConflict
	}
	return current, nil
}

func persistAssessment(ctx context.Context, tx pgx.Tx, user model.Principal, record assessment.Record, source *model.Alert, keyHash, inputHash, action, requestID string) error {
	var alertAt, receivedAt *time.Time
	if source != nil {
		alertAt = &source.Timestamp
		if !source.ReceivedAt.IsZero() {
			receivedAt = &source.ReceivedAt
		}
	}
	raw, _ := json.Marshal(record)
	if _, err := tx.Exec(ctx, `INSERT INTO alert_assessments(tenant_id,event_id,raw_sha256,revision,record,expires_at,alert_at,received_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(tenant_id,event_id) DO UPDATE SET revision=EXCLUDED.revision,record=EXCLUDED.record,
		expires_at=EXCLUDED.expires_at,alert_at=COALESCE(alert_assessments.alert_at,EXCLUDED.alert_at),
		received_at=COALESCE(alert_assessments.received_at,EXCLUDED.received_at)`, user.TenantID, record.EventID, record.SHA256, record.Revision, raw, record.ExpiresAt, alertAt, receivedAt); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO alert_assessment_changes(tenant_id,event_id,revision,created_by,idempotency_key_hash,input_hash,record,expires_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, user.TenantID, record.EventID, record.Revision, user.ID, keyHash, inputHash, raw, record.ExpiresAt); err != nil {
		return err
	}
	return insertOperationAudit(ctx, tx, user, action, record.EventID, requestID)
}

var ErrAssessmentQuota = errors.New("告警研判变更额度不足")
var ErrAssessmentExpired = errors.New("研判记录已到保留期限")

func (p *Postgres) AlertAssessmentHistory(ctx context.Context, user model.Principal, id, digest, before string, limit int) (assessment.HistoryPage, error) {
	page := assessment.HistoryPage{Items: []assessment.Record{}}
	boundary := int64(1 << 53)
	if before != "" {
		value, err := strconv.ParseInt(before, 10, 64)
		if err != nil || value < 1 || value >= 1<<53 || strconv.FormatInt(value, 10) != before {
			return page, assessment.ErrInput
		}
		boundary = value
	}
	if !contract.ValidListLimit(limit) || !validAssessmentIdentity(user, id, digest) {
		return page, assessment.ErrInput
	}
	err := p.TenantTx(ctx, user.TenantID, func(tx pgx.Tx) error {
		if err := incidentActor(ctx, tx, user); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT record FROM alert_assessment_changes WHERE tenant_id=$1 AND event_id=$2 AND record->>'raw_sha256'=$3 AND revision<$4 AND expires_at>now() ORDER BY revision DESC LIMIT $5`, user.TenantID, id, digest, boundary, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var raw []byte
			var record assessment.Record
			if err := rows.Scan(&raw); err != nil {
				return err
			}
			if err := json.Unmarshal(raw, &record); err != nil {
				return err
			}
			page.Items = append(page.Items, record)
		}
		if len(page.Items) > limit {
			page.Items = page.Items[:limit]
			page.Next = strconv.FormatInt(page.Items[limit-1].Revision, 10)
		}
		return rows.Err()
	})
	return page, err
}
