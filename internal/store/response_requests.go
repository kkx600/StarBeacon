package store

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/decision"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/notify"
	"github.com/kkx600/StarBeacon/internal/playbook"
	responseapi "github.com/kkx600/StarBeacon/internal/response"
)

// 审批在提交后一小时内有效，超过后需要重新提交。
const responseRequestWindow = time.Hour

var (
	ErrRequestClosed = errors.New("处置申请已经结束或超过审批时限")
	ErrOwnRequest    = errors.New("不能审批自己提交的处置申请")
	ErrRequester     = errors.New("申请人或已审批人的权限发生变化，请撤回后重新提交")
)

// ResponseRequest 是一条等待审批的人工封禁或隔离。
type ResponseRequest struct {
	ID           string                      `json:"id"`
	SensorID     string                      `json:"sensor_id"`
	SensorName   string                      `json:"sensor_name"`
	Kind         string                      `json:"kind"`
	Intent       responseapi.Intent          `json:"intent"`
	ApproverIDs  decision.Approvers          `json:"approver_ids"`
	Approvals    []playbook.ApprovalDecision `json:"approvals"`
	CreatedBy    string                      `json:"created_by"`
	CreatedAt    time.Time                   `json:"created_at"`
	ConfirmUntil time.Time                   `json:"confirm_until"`
	State        string                      `json:"state"`
	Note         string                      `json:"note"`
	TaskID       string                      `json:"task_id"`
	ClosedAt     *time.Time                  `json:"closed_at"`

	createdRevision int64
}

const responseRequestColumns = `r.id,r.sensor_id,COALESCE((SELECT s.name FROM sensors s WHERE s.tenant_id=r.tenant_id AND s.id=r.sensor_id),''),r.kind,r.intent,r.approver_ids,r.approvals,r.created_by,r.created_revision,
	r.created_at,r.confirm_until,CASE WHEN r.state='pending' AND r.confirm_until<=clock_timestamp() THEN 'expired' ELSE r.state END,r.note,r.task_id,r.closed_at`

func readResponseRequest(row pgx.CollectableRow) (ResponseRequest, error) {
	var v ResponseRequest
	err := row.Scan(&v.ID, &v.SensorID, &v.SensorName, &v.Kind, &v.Intent, &v.ApproverIDs, &v.Approvals, &v.CreatedBy, &v.createdRevision,
		&v.CreatedAt, &v.ConfirmUntil, &v.State, &v.Note, &v.TaskID, &v.ClosedAt)
	return v, err
}

func (v ResponseRequest) approvers() []string {
	out := make([]string, 0, len(v.Approvals))
	for _, approval := range v.Approvals {
		out = append(out, approval.ActorID)
	}
	return out
}

// submitResponseRequest 在需要审批时登记申请并返回编号。返回空编号表示不需要审批，由调用方直接签发。
func submitResponseRequest(ctx context.Context, tx pgx.Tx, u model.Principal, sensor, key string, v responseapi.Request, signer ed25519.PrivateKey) (string, error) {
	if err := responseTaskActor(ctx, tx, u); err != nil {
		return "", err
	}
	if err := lockDecisionAutomation(ctx, tx, u.TenantID); err != nil {
		return "", err
	}
	raw, err := json.Marshal(v.Intent)
	if err != nil {
		return "", err
	}
	input := control.Digest(append([]byte(sensor+"\x00"+v.Kind+"\x00"), raw...))
	var id, prior string
	err = tx.QueryRow(ctx, `SELECT id,input_hash FROM response_requests WHERE tenant_id=$1 AND created_by=$2 AND key_hash=$3`, u.TenantID, u.ID, Hash(key)).Scan(&id, &prior)
	if err == nil {
		if prior != input {
			return "", ErrConflict
		}
		return id, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	// 开启审批之前已经签发的请求，重复提交时仍返回原任务。
	var issued bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sensor_tasks WHERE tenant_id=$1 AND idempotency_key=$2)`, u.TenantID, key).Scan(&issued); err != nil || issued {
		return "", err
	}
	settings, err := decisionAutomationSettings(ctx, tx, u.TenantID)
	if err != nil || len(settings.ManualApprovers) == 0 {
		return "", err
	}
	if !settings.ManualApprovers.Staffed([]string{u.ID}) {
		return "", decision.ErrApprovers
	}
	// 先按正式签发核对一遍再撤销，设备离线、目标受保护等问题在提交时就告诉申请人。
	trial, err := tx.Begin(ctx)
	if err != nil {
		return "", err
	}
	_, err = createTaskTx(ctx, trial, u, sensor, v.Kind, RandomID("request_"), raw, signer, true)
	if undone := trial.Rollback(ctx); err != nil || undone != nil {
		return "", errors.Join(err, undone)
	}
	id = RandomID("request_")
	now := time.Now().UTC().Truncate(time.Microsecond)
	deadline := now.Add(responseRequestWindow)
	if _, err := tx.Exec(ctx, `INSERT INTO response_requests(tenant_id,id,sensor_id,kind,intent,key_hash,input_hash,approver_ids,created_by,created_revision,created_at,confirm_until,expires_at)
		SELECT $1,$2,$3,$4,$5,$6,$7,$8,u.id,u.revision,$10,$11,$10::timestamptz+make_interval(days=>COALESCE((SELECT days FROM retention_policies WHERE tenant_id=$1 AND category='operations'),180))
		FROM users u WHERE u.tenant_id=$1 AND u.id=$9`,
		u.TenantID, id, sensor, v.Kind, raw, Hash(key), input, settings.ManualApprovers, u.ID, now, deadline); err != nil {
		return "", err
	}
	if err := queueResponseNotice(ctx, tx, u.TenantID, notify.ResponseEvent{Kind: notify.ResponseRequestPending, ObjectID: id, OccurredAt: now, ConfirmUntil: &deadline}); err != nil {
		return "", err
	}
	return id, insertOperationAudit(ctx, tx, u, "response.request.submit", id, model.RequestMetadataFrom(ctx).RequestID)
}

// ResponseRequests 列出最近的处置申请，等待审批的在前。
func (p *Postgres) ResponseRequests(ctx context.Context, u model.Principal) ([]ResponseRequest, error) {
	out := []ResponseRequest{}
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := decisionPolicyUser(ctx, tx, u, true); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+responseRequestColumns+` FROM response_requests r WHERE r.tenant_id=$1 AND r.expires_at>now()
			ORDER BY r.state='pending' AND r.confirm_until>now() DESC,r.created_at DESC,r.id DESC LIMIT 100`, u.TenantID)
		if err != nil {
			return err
		}
		out, err = pgx.AppendRows(out, rows, readResponseRequest)
		return err
	})
	return out, err
}

type ResponseRequestDecision struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

var requestAudits = map[string]string{"approve": "response.request.approve", "reject": "response.request.reject", "withdraw": "response.request.withdraw"}

func (d ResponseRequestDecision) Valid() bool {
	return requestAudits[d.Decision] != "" && responseapi.ValidReason(d.Reason, d.Decision == "reject")
}

// DecideResponseRequest 审批、驳回或撤回申请。最后一级通过时以申请人的身份签发任务，签发前重新核对设备、目标和额度。
func (p *Postgres) DecideResponseRequest(ctx context.Context, u model.Principal, id string, input ResponseRequestDecision, signer ed25519.PrivateKey) (ResponseRequest, error) {
	var out ResponseRequest
	if !contract.ValidID(id) || !input.Valid() {
		return out, responseapi.ErrInput
	}
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout='2s'; SET LOCAL statement_timeout='5s'`); err != nil {
			return err
		}
		if err := decisionPolicyUser(ctx, tx, u, true); err != nil {
			return err
		}
		if err := lockDecisionAutomation(ctx, tx, u.TenantID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+responseRequestColumns+` FROM response_requests r WHERE r.tenant_id=$1 AND r.id=$2 AND r.expires_at>now() FOR UPDATE OF r`, u.TenantID, id)
		if err != nil {
			return err
		}
		if out, err = pgx.CollectExactlyOneRow(rows, readResponseRequest); err != nil {
			return err
		}
		decided := out.approvers()
		if input.Decision == "approve" && slices.Contains(decided, u.ID) {
			return nil
		}
		if out.State != "pending" {
			return ErrRequestClosed
		}
		now := time.Now().UTC().Truncate(time.Microsecond)
		state, task, note := "pending", "", ""
		switch own := u.ID == out.CreatedBy; {
		case input.Decision == "withdraw":
			if !own {
				return responseapi.ErrPermission
			}
			state, note = "withdrawn", input.Reason
		case own:
			return ErrOwnRequest
		case !out.ApproverIDs.Allows(decided, u.ID):
			return decision.ErrNotTurn
		case input.Decision == "reject":
			state, note = "rejected", input.Reason
		default:
			approval := playbook.ApprovalDecision{ActorID: u.ID, At: now}
			if err := tx.QueryRow(ctx, `SELECT revision FROM users WHERE tenant_id=$1 AND id=$2`, u.TenantID, u.ID).Scan(&approval.Revision); err != nil {
				return err
			}
			out.Approvals = append(out.Approvals, approval)
			if len(out.Approvals) == len(out.ApproverIDs) {
				if task, err = issueResponseRequest(ctx, tx, u.TenantID, out, signer); err != nil {
					return err
				}
				state = "issued"
			}
		}
		rows, err = tx.Query(ctx, `UPDATE response_requests r SET approvals=$3,state=$4,note=$5,task_id=$6,closed_at=CASE WHEN $4='pending' THEN NULL ELSE $7::timestamptz END
			WHERE r.tenant_id=$1 AND r.id=$2 RETURNING `+responseRequestColumns, u.TenantID, id, out.Approvals, state, note, task, now)
		if err != nil {
			return err
		}
		if out, err = pgx.CollectExactlyOneRow(rows, readResponseRequest); err != nil {
			return err
		}
		if state == "pending" {
			if err := queueResponseNotice(ctx, tx, u.TenantID, notify.ResponseEvent{Kind: notify.ResponseRequestPending, ObjectID: id,
				Level: len(out.Approvals) + 1, OccurredAt: now, ConfirmUntil: &out.ConfirmUntil}); err != nil {
				return err
			}
		}
		return insertOperationAudit(ctx, tx, u, requestAudits[input.Decision], id, model.RequestMetadataFrom(ctx).RequestID)
	})
	return out, err
}

func issueResponseRequest(ctx context.Context, tx pgx.Tx, tenant string, v ResponseRequest, signer ed25519.PrivateKey) (string, error) {
	for _, approval := range v.Approvals {
		var current bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE tenant_id=$1 AND id=$2 AND revision=$3 AND active AND (role='admin' OR decision_policy_access))`,
			tenant, approval.ActorID, approval.Revision).Scan(&current); err != nil {
			return "", err
		}
		if !current {
			return "", ErrRequester
		}
	}
	raw, err := json.Marshal(v.Intent)
	if err != nil {
		return "", err
	}
	requester := model.Principal{TenantID: tenant, ID: v.CreatedBy, Role: "admin", CredentialRevision: v.createdRevision}
	task, err := createTaskTx(ctx, tx, requester, v.SensorID, v.Kind, v.ID, raw, signer, true)
	if errors.Is(err, responseapi.ErrPermission) {
		return "", ErrRequester
	}
	return task, err
}
