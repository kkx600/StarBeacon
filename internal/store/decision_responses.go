package store

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/decision"
	"github.com/kkx600/StarBeacon/internal/model"
	responseapi "github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/triage"
)

const decisionResponseColumns = `v.tenant_id,v.id,v.created_by,v.evaluation_id,v.task_id,v.created_at,v.expires_at,v.input_hash,v.record`
const decisionResponseScope = `v.tenant_id=$1 AND v.evaluation_id=$2 AND (v.created_by=$3 OR $4 OR EXISTS(
	SELECT 1 FROM decision_evaluations e WHERE e.tenant_id=v.tenant_id AND e.id=v.evaluation_id AND e.created_by=$3))`

func decisionResponseInput(id string, request decision.ResponseRequest) string {
	return decision.Digest(struct {
		EvaluationID string                   `json:"evaluation_id"`
		Request      decision.ResponseRequest `json:"request"`
	}{id, request})
}

func readDecisionResponse(row interface{ Scan(...any) error }) (decision.ResponseRecord, error) {
	var record decision.ResponseRecord
	var tenant, id, owner, evaluation, task, input string
	var created, expiry time.Time
	var raw []byte
	if err := row.Scan(&tenant, &id, &owner, &evaluation, &task, &created, &expiry, &input, &raw); err != nil {
		return record, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if len(raw) > 16384 || decoder.Decode(&record) != nil {
		return record, decision.ErrSource
	}
	sealed, err := record.Seal()
	if err != nil || sealed.SHA256 != record.SHA256 || record.TenantID != tenant || record.ID != id || record.CreatedBy != owner || record.EvaluationID != evaluation || record.TaskID != task || !record.CreatedAt.Equal(created) || !record.ExpiresAt.Equal(expiry) || input != decisionResponseInput(evaluation, record.Request) {
		return record, decision.ErrSource
	}
	return record, nil
}

// 原键确认只返回同一账号的原授权；策略停用、材料回收或设备离线不会补发任务。
func (p *Postgres) ExistingDecisionResponse(ctx context.Context, u model.Principal, id, key string, request decision.ResponseRequest) (decision.ResponseRecord, error) {
	var record decision.ResponseRecord
	if !contract.ValidID(id) || !contract.ValidID(key) || len(key) < 8 || request.Validate() != nil {
		return record, decision.ErrInput
	}
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := decisionPolicyUser(ctx, tx, u, true); err != nil {
			return err
		}
		return existingDecisionResponse(ctx, tx, u, id, key, request, &record)
	})
	return record, err
}

func existingDecisionResponse(ctx context.Context, tx pgx.Tx, u model.Principal, id, key string, request decision.ResponseRequest, record *decision.ResponseRecord) error {
	var prior string
	if err := tx.QueryRow(ctx, `SELECT input_hash FROM decision_responses WHERE tenant_id=$1 AND created_by=$2 AND key_hash=$3`, u.TenantID, u.ID, Hash(key)).Scan(&prior); err != nil {
		return err
	}
	if prior != decisionResponseInput(id, request) {
		return ErrConflict
	}
	var err error
	*record, err = readDecisionResponse(tx.QueryRow(ctx, `SELECT `+decisionResponseColumns+` FROM decision_responses v WHERE v.tenant_id=$1 AND v.created_by=$2 AND v.key_hash=$3 AND v.expires_at>now()`, u.TenantID, u.ID, Hash(key)))
	return err
}

func (p *Postgres) DecisionResponse(ctx context.Context, u model.Principal, id string) (*decision.ResponseRecord, error) {
	if !contract.ValidID(id) {
		return nil, decision.ErrInput
	}
	var record decision.ResponseRecord
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := decisionPolicyUser(ctx, tx, u, false); err != nil {
			return err
		}
		var err error
		record, err = readDecisionResponse(tx.QueryRow(ctx, `SELECT `+decisionResponseColumns+` FROM decision_responses v WHERE `+decisionResponseScope+` AND v.expires_at>now()`, u.TenantID, id, u.ID, u.DecisionPolicyAccess))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &record, err
}

// 授权档案、签名任务和两份审计同事务提交；任一失败均不留下可投递的任务。
func (p *Postgres) CreateDecisionResponse(ctx context.Context, u model.Principal, id, key string, request decision.ResponseRequest, evidence triage.Evidence, signer ed25519.PrivateKey) (decision.ResponseRecord, error) {
	record, _, err := p.submitDecisionResponse(ctx, u, id, key, request, evidence, signer, false, nil)
	return record, err
}

func decisionResponseActor(ctx context.Context, tx pgx.Tx, u model.Principal) error {
	if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout='2s'; SET LOCAL statement_timeout='5s'`); err != nil {
		return err
	}
	err := decisionPolicyUser(ctx, tx, u, true)
	if errors.Is(err, decision.ErrPermission) {
		return responseapi.ErrPermission
	}
	return err
}

func (p *Postgres) SubmitDecisionResponse(ctx context.Context, u model.Principal, id, key string, request decision.ResponseRequest, evidence triage.Evidence, signer ed25519.PrivateKey, alerts ...*model.Alert) (decision.ResponseRecord, *decision.ApprovalProgress, error) {
	var alert *model.Alert
	if len(alerts) > 0 {
		alert = alerts[0]
	}
	return p.submitDecisionResponse(ctx, u, id, key, request, evidence, signer, true, alert)
}

func (p *Postgres) submitDecisionResponse(ctx context.Context, u model.Principal, id, key string, request decision.ResponseRequest, evidence triage.Evidence, signer ed25519.PrivateKey, registerApproval bool, alert *model.Alert) (decision.ResponseRecord, *decision.ApprovalProgress, error) {
	var record decision.ResponseRecord
	var pending *decision.ApprovalProgress
	if !contract.ValidID(id) || !contract.ValidID(key) || len(key) < 8 || request.Validate() != nil {
		return record, nil, decision.ErrInput
	}
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := decisionResponseActor(ctx, tx, u); err != nil {
			return err
		}
		if err := lockDecisionAutomation(ctx, tx, u.TenantID); err != nil {
			return err
		}
		err := existingDecisionResponse(ctx, tx, u, id, key, request, &record)
		if err == nil {
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err := requireDeviceActionsOpen(ctx, tx, u.TenantID); err != nil {
			return err
		}
		// 仅检查账号可见的授权。已回收来源的原授权仍受一次性约束。
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM decision_responses v WHERE `+decisionResponseScope+`)`, u.TenantID, id, u.ID, u.DecisionPolicyAccess).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return ErrConflict
		}
		// 评估档案不可更新；读取并校验原摘要，不申请行锁所需的 UPDATE 权限。
		evaluation, err := scopedDecisionEvaluation(ctx, tx, u, id)
		if err != nil {
			return err
		}
		policy, err := readDecisionPolicy(tx.QueryRow(ctx, `SELECT `+decisionPolicyColumns+` FROM decision_policies h JOIN decision_policy_revisions v ON v.tenant_id=h.tenant_id AND v.policy_id=h.id AND v.revision=h.revision WHERE h.tenant_id=$1 AND h.id=$2 FOR SHARE OF h`, u.TenantID, evaluation.Policy.ID))
		if err != nil {
			return err
		}
		job, err := scanTriage(tx.QueryRow(ctx, `SELECT `+triageJSON+` FROM alert_triage_jobs WHERE tenant_id=$1 AND id=$2 AND (created_by=$3 OR $4) AND expires_at>now() FOR SHARE`, u.TenantID, evaluation.Result.TriageID, u.ID, u.DecisionPolicyAccess))
		if err != nil {
			return err
		}
		now := time.Now().UTC().Truncate(time.Microsecond)
		if err := checkPlaybookPlugin(ctx, tx, u, key, evaluation, request, now); err != nil {
			return err
		}
		var intent responseapi.Intent
		if decision.UsesResponseChannel(evaluation.Result.CandidateAction) {
			err = qualifyManualChannel(ctx, tx, u, evaluation, policy, job, evidence, request, now)
		} else if request.Channel != "" {
			err = decision.ErrInput
		} else {
			intent, err = qualifyDecisionConfirmation(ctx, tx, u, evaluation, policy, job, evidence, request, now)
		}
		if err != nil {
			return err
		}
		if policy.Definition.RequiredApprovals() > 1 || len(policy.Definition.ApproverIDs) > 0 {
			progress, err := decisionApprovalProgress(ctx, tx, evaluation)
			if err != nil {
				return err
			}
			if progress.Revoked || progress.Request != nil && decisionResponseInput(id, *progress.Request) != decisionResponseInput(id, request) {
				return decision.ErrApprovals
			}
			if decided := decisionApprovers(progress); slices.Contains(decided, u.ID) {
				if !registerApproval {
					return decision.ErrApprovals
				}
				pending = &progress
				return nil
			} else if !policy.Definition.ApproverIDs.Allows(decided, u.ID) {
				return decision.ErrNotTurn
			}
			if len(progress.Approvals)+1 < progress.Required && !registerApproval {
				return decision.ErrApprovals
			}
			if err := insertDecisionApproval(ctx, tx, u, evaluation, request, &progress, now); err != nil {
				return err
			}
			if len(progress.Approvals) < progress.Required {
				pending = &progress
				return nil
			}
		}
		var taskID string
		var channel *decision.ResponseChannelRecord
		if request.Channel != "" {
			channel, err = enqueueDecisionChannel(ctx, tx, u, policy, evaluation, alert, false, now)
		} else {
			taskID, err = issueDecisionTask(ctx, tx, u, request, intent, signer, key)
		}
		if err != nil {
			return err
		}
		record = decision.ResponseRecord{SchemaVersion: decision.ResponseSchema, TenantID: u.TenantID, ID: RandomID("decision_response_"), CreatedBy: u.ID, CreatedAt: now, EvaluationID: id, EvaluationSHA256: evaluation.SHA256, PolicyID: policy.ID, PolicyRevision: policy.Revision, DefinitionSHA256: policy.DefinitionSHA256, TriageID: job.ID, EvidenceSHA256: evaluation.Result.EvidenceSHA256, TargetIP: intent.TargetIP, Request: request, TaskID: taskID}
		record.Isolation = evaluation.Isolation
		record.Channel = channel
		if err := tx.QueryRow(ctx, `SELECT $2::timestamptz+make_interval(days=>COALESCE((SELECT days FROM retention_policies WHERE tenant_id=$1 AND category='operations'),180))`, u.TenantID, now).Scan(&record.ExpiresAt); err != nil {
			return err
		}
		record.ExpiresAt = record.ExpiresAt.UTC()
		record, err = record.Seal()
		if err != nil {
			return err
		}
		raw, err := json.Marshal(record)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO decision_responses(tenant_id,id,created_by,evaluation_id,task_id,created_at,expires_at,key_hash,input_hash,record) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, u.TenantID, record.ID, u.ID, id, taskID, now, record.ExpiresAt, Hash(key), decisionResponseInput(id, request), raw); err != nil {
			return err
		}
		return insertOperationAudit(ctx, tx, u, "decision.response.confirm", record.ID, model.RequestMetadataFrom(ctx).RequestID)
	})
	return record, pending, err
}

func issueDecisionTask(ctx context.Context, tx pgx.Tx, u model.Principal, request decision.ResponseRequest, intent responseapi.Intent, signer ed25519.PrivateKey, key string) (string, error) {
	raw, err := json.Marshal(intent)
	if err != nil {
		return "", err
	}
	kind := "response.block"
	if intent.Asset != nil {
		kind = responseapi.IsolateKind
	}
	return createDecisionTaskTx(ctx, tx, u, request.SensorID, kind, "decision_response_"+Hash(key)[:40], raw, signer, true)
}

func qualifyDecisionConfirmation(ctx context.Context, tx pgx.Tx, u model.Principal, evaluation decision.Evaluation, policy decision.Record,
	job triage.Job, evidence triage.Evidence, request decision.ResponseRequest, now time.Time) (responseapi.Intent, error) {
	settings, err := decisionAutomationSettings(ctx, tx, u.TenantID)
	if err != nil {
		return responseapi.Intent{}, err
	}
	if settings.Effective(policy.Definition.Level()) == decision.Observe {
		return responseapi.Intent{}, decision.ErrPermission
	}
	item, err := decisionPlanForConfirmation(ctx, tx, u, evaluation.ID, now)
	if err != nil {
		return responseapi.Intent{}, err
	}
	if !policy.Active || policy.Revision != evaluation.Policy.Revision || policy.DefinitionSHA256 != evaluation.Policy.DefinitionSHA256 {
		return responseapi.Intent{}, decision.ErrSource
	}
	recorded, err := decisionEventHasPlan(ctx, tx, policy, evaluation.ID, evaluation.Result.EventID, evaluation.Result.RawSHA256)
	if err != nil {
		return responseapi.Intent{}, err
	}
	if recorded {
		return responseapi.Intent{}, decision.ErrPlanClosed
	}
	bound, err := decisionProviderCurrent(ctx, tx, u.TenantID, *policy.Definition.Continuous, job)
	if err != nil {
		return responseapi.Intent{}, err
	}
	if !bound {
		return responseapi.Intent{}, decision.ErrSource
	}
	if err := checkDeviceObserver(ctx, tx, u.TenantID, request.SensorID, request.ConnectorID,
		decisionFact(evidence, "sensor.id"), decisionFact(evidence, "sensor.registration")); err != nil {
		return responseapi.Intent{}, err
	}
	if evaluation.Result.CandidateAction == decision.IsolateHost {
		return qualifyIsolationConfirmation(ctx, tx, policy, evaluation, job, evidence, request, item, now)
	}
	var intent responseapi.Intent
	deadline := evaluation.Result.EvaluatedAt.Add(decision.ConfirmationWindow)
	limits := decision.AutomaticConfig{SensorID: request.SensorID, RegistrationID: request.RegistrationID, ConnectorID: request.ConnectorID,
		CooldownSeconds: max(300, request.TTLSeconds), MaxHourlyActions: 10}
	if item == nil {
		intent, err = decision.ResponseIntent(ctx, evaluation, policy, job, evidence, request, now)
	} else {
		deadline = item.Run.ConfirmationDeadline()
		intent, err = decision.ConfirmPlanIntent(ctx, evaluation, policy, job, evidence, request, item.Run, now)
		if item.Run.Config.Automatic != nil {
			limits = *item.Run.Config.Automatic
		}
	}
	if err != nil {
		return responseapi.Intent{}, err
	}
	code, err := decisionActionLimits(ctx, tx, policy, evaluation.Result.EventID, evaluation.Result.RawSHA256, limits, "response.block", intent.TargetIP)
	if err != nil {
		return responseapi.Intent{}, err
	}
	switch code {
	case "":
	case "hourly_quota":
		return responseapi.Intent{}, responseapi.ErrQuota
	default:
		return responseapi.Intent{}, ErrConflict
	}
	if err := decisionDestination(ctx, tx, policy, evidence, request.SensorID, request.RegistrationID, now); err != nil {
		return responseapi.Intent{}, err
	}
	observedSensor, observedRegistration := decisionFact(evidence, "sensor.id"), decisionFact(evidence, "sensor.registration")
	if observedSensor != request.SensorID || observedRegistration != request.RegistrationID {
		if _, err := CheckWatchlistResponseTx(ctx, tx, u.TenantID, observedSensor, observedRegistration, intent.TargetIP, now); err != nil {
			return responseapi.Intent{}, err
		}
		if err := decisionDestination(ctx, tx, policy, evidence, observedSensor, observedRegistration, now); err != nil {
			return responseapi.Intent{}, err
		}
	}
	deadline = minTime(deadline, minTime(evaluation.ExpiresAt, job.ExpiresAt))
	deadline = minTime(deadline, evidence.ObservedAt.Add(time.Duration(policy.Definition.MaxAgeSeconds)*time.Second))
	if !deadline.After(time.Now()) {
		return responseapi.Intent{}, decision.ErrPlanClosed
	}
	return intent, nil
}
