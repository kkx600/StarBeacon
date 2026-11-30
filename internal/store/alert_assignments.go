package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/assessment"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
)

var ErrAssessmentClosed = errors.New("批量分派仅适用于待处理和调查中的告警")

func (p *Postgres) AlertAssignmentReceipt(ctx context.Context, user model.Principal, key string, input assessment.BatchAssignment) ([]assessment.Record, error) {
	var result []assessment.Record
	if !incidentPrincipal(user) || !contract.ValidID(key) || input.Validate() != nil {
		return nil, assessment.ErrInput
	}
	err := p.TenantTx(ctx, user.TenantID, func(tx pgx.Tx) error {
		if err := incidentActor(ctx, tx, user); err != nil {
			return err
		}
		var err error
		result, err = assignmentReceipt(ctx, tx, user, key, input)
		return err
	})
	return result, err
}

func assignmentReceipt(ctx context.Context, tx pgx.Tx, user model.Principal, key string, input assessment.BatchAssignment) ([]assessment.Record, error) {
	encoded, _ := json.Marshal(input)
	inputHash := Hash(string(encoded))
	rows, err := tx.Query(ctx, `SELECT event_id,input_hash,record,expires_at<=now()
		FROM alert_assessment_changes WHERE tenant_id=$1 AND created_by=$2 AND idempotency_key_hash=$3 LIMIT 51`,
		user.TenantID, user.ID, Hash("assignment/"+key))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]assessment.Record, 0, len(input.Items))
	records := make(map[string]assessment.Record, len(input.Items))
	for rows.Next() {
		var id, previousHash string
		var raw []byte
		var expired bool
		var record assessment.Record
		if err := rows.Scan(&id, &previousHash, &raw, &expired); err != nil {
			return nil, err
		}
		if expired {
			return nil, ErrAssessmentExpired
		}
		if previousHash != inputHash || json.Unmarshal(raw, &record) != nil || record.EventID != id || record.Basis != "assignment" {
			return nil, ErrConflict
		}
		records[id] = record
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, pgx.ErrNoRows
	}
	if len(records) != len(input.Items) {
		return nil, ErrConflict
	}
	for _, item := range input.Items {
		record, found := records[item.EventID]
		if !found || record.SHA256 != item.SHA256 {
			return nil, ErrConflict
		}
		result = append(result, record)
	}
	return result, nil
}

func (p *Postgres) AssignAlerts(ctx context.Context, user model.Principal, key string, input assessment.BatchAssignment, sources []model.Alert, requestID string) ([]assessment.Record, error) {
	if !incidentPrincipal(user) || !contract.ValidID(key) || input.Validate() != nil || len(input.Items) != len(sources) {
		return nil, assessment.ErrInput
	}
	for i, item := range input.Items {
		source := sources[i]
		if source.TenantID != user.TenantID || source.EventID != item.EventID || source.RawSHA256 != item.SHA256 || source.Timestamp.IsZero() {
			return nil, ErrAlertIdentity
		}
	}
	encoded, _ := json.Marshal(input)
	inputHash, keyHash := Hash(string(encoded)), Hash("assignment/"+key)
	result := make([]assessment.Record, 0, len(input.Items))
	err := p.TenantTx(ctx, user.TenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, user.TenantID+"/assessments"); err != nil {
			return err
		}
		if err := incidentActor(ctx, tx, user); err != nil {
			return err
		}
		prior, err := assignmentReceipt(ctx, tx, user, key, input)
		if !errors.Is(err, pgx.ErrNoRows) {
			result = prior
			return err
		}
		if err := lockIncidentUser(ctx, tx, user.TenantID, input.OwnerID, "", 0); errors.Is(err, pgx.ErrNoRows) {
			return ErrIncidentOwner
		} else if err != nil {
			return err
		}
		var name string
		if err := tx.QueryRow(ctx, `SELECT username FROM users WHERE tenant_id=$1 AND id=$2`, user.TenantID, input.OwnerID).Scan(&name); err != nil {
			return err
		}
		var changes int
		var now, expires time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp(),now()+make_interval(days=>COALESCE(
			(SELECT days FROM retention_policies WHERE tenant_id=$1 AND category='alerts'),180)),
			(SELECT count(*) FROM alert_assessment_changes WHERE tenant_id=$1 AND created_at>=date_trunc('day',now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')`,
			user.TenantID).Scan(&now, &expires, &changes); err != nil {
			return err
		}
		if changes+len(input.Items) > 10000 {
			return ErrAssessmentQuota
		}
		for i, item := range input.Items {
			record, err := currentAssessment(ctx, tx, user.TenantID, item.EventID, item.SHA256)
			if err != nil {
				return err
			}
			if record.Revision != *item.ExpectedRevision {
				return ErrConflict
			}
			if record.Spec.Status == "closed" {
				return ErrAssessmentClosed
			}
			if record.Revision >= 1000 {
				return ErrAssessmentQuota
			}
			record.OwnerID, record.OwnerName = input.OwnerID, name
			record.Revision++
			record.Basis, record.UpdatedAt, record.ExpiresAt = "assignment", &now, &expires
			if err := persistAssessment(ctx, tx, user, record, &sources[i], keyHash, inputHash, "alerts.assessment.assign", requestID); err != nil {
				return err
			}
			result = append(result, record)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}
