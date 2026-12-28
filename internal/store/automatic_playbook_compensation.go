package store

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/gatewayblock"
	"github.com/kkx600/StarBeacon/internal/playbook"
	responseapi "github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/transport"
)

func compensatePlaybook(ctx context.Context, tx pgx.Tx, r *automaticPlaybookRun, signer ed25519.PrivateKey, now time.Time, next *time.Time) error {
	x := r.Automation
	for i := len(x.Effects) - 1; i >= 0; i-- {
		effect := &x.Effects[i]
		switch effect.State {
		case "undone", "not_applied", "unknown":
			continue
		}
		if err := compensatePlaybookEffect(ctx, tx, *r, effect, signer, now, next); err != nil {
			return err
		}
		if effect.State == "unknown" {
			step, _ := r.Definition.Step(effect.StepID)
			return noticeUnknownPlaybook(ctx, tx, *r, step, now)
		}
		return nil
	}
	if slices.ContainsFunc(x.Effects, func(e playbook.Effect) bool { return e.State == "unknown" }) {
		finishPlaybook(r, "unknown", "compensation_unknown")
	} else if x.ResumeAt != "" {
		resume, code := x.ResumeAt, x.Code
		finishPlaybook(r, "running", code)
		movePlaybookTo(r, resume, now)
		x.Code = code
	} else {
		finishPlaybook(r, x.FinalState, x.Code)
	}
	return nil
}

func compensatePlaybookEffect(ctx context.Context, tx pgx.Tx, r automaticPlaybookRun, effect *playbook.Effect,
	signer ed25519.PrivateKey, now time.Time, next *time.Time) error {
	tenant := r.actor.TenantID
	if effect.Kind == "gateway" && effect.TaskID == "" {
		var err error
		effect.TaskID, err = cancelUnsentPlaybookGateway(ctx, tx, r, effect.Reference)
		if errors.Is(err, pgx.ErrNoRows) {
			effect.State = "unknown"
			return nil
		}
		if err != nil {
			return err
		}
		if effect.TaskID == "" {
			effect.State = "not_applied"
			return nil
		}
	}
	if effect.UndoUntil == nil {
		until := now.Add(2 * time.Minute)
		if effect.LeaseUntil != nil && effect.LeaseUntil.After(now) {
			until = effect.LeaseUntil.Add(2 * time.Minute)
		}
		effect.UndoUntil = &until
	}
	if effect.UndoTaskID != "" {
		return reconcilePlaybookUndo(ctx, tx, tenant, effect, now, next)
	}
	if !effect.UndoUntil.After(now) || len(signer) != ed25519.PrivateKeySize {
		effect.State = "unknown"
		return nil
	}
	id := transport.SensorIdentity{TenantID: tenant}
	var originalKind, state string
	var delivered int
	var commandExpiry time.Time
	err := tx.QueryRow(ctx, `SELECT sensor_id,registration_id,kind,state,delivery_count,expires_at FROM sensor_tasks
		WHERE tenant_id=$1 AND id=$2 AND created_by=$3 AND retain_until>now() FOR UPDATE`, tenant, effect.TaskID, r.actor.ID).
		Scan(&id.SensorID, &id.RegistrationID, &originalKind, &state, &delivered, &commandExpiry)
	if errors.Is(err, pgx.ErrNoRows) {
		effect.State = "unknown"
		return nil
	}
	if err != nil {
		return err
	}
	if delivered == 0 {
		_, err := tx.Exec(ctx, `UPDATE sensor_tasks SET state='cancelled',updated_at=clock_timestamp()
			WHERE tenant_id=$1 AND id=$2 AND state='queued' AND delivery_count=0`, tenant, effect.TaskID)
		effect.State = "not_applied"
		return err
	}
	if pendingPlaybookReceipt(state) {
		if commandExpiry.After(now) {
			*next = now.Add(playbookPollInterval)
			return nil
		}
		// 已投递的命令无回执时，仅允许核对同一租约，禁止再次签发原动作。
		if _, err := tx.Exec(ctx, `UPDATE sensor_tasks SET state='unknown',updated_at=clock_timestamp()
			WHERE tenant_id=$1 AND id=$2 AND playbook_run_id=$3 AND state IN ('delivered','running')`, tenant, effect.TaskID, r.ID); err != nil {
			return err
		}
	}
	if !(responseapi.CreatesLease(originalKind) || originalKind == gatewayblock.CommandKind) {
		effect.State = "unknown"
		return nil
	}
	command, err := originalEmergencyCommand(ctx, tx, id, emergencyLease{OriginalTaskID: effect.TaskID, Kind: originalKind}, signer.Public().(ed25519.PublicKey))
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, responseapi.ErrInput) {
		effect.State = "unknown"
		return nil
	}
	if err != nil {
		return err
	}
	lease, err := playbookLeaseExpiry(command)
	if err != nil {
		effect.State = "unknown"
		return nil
	}
	effect.LeaseUntil = &lease
	if effect.Method == "expiry" && now.Before(lease) {
		until := lease.Add(2 * time.Minute)
		effect.UndoUntil = &until
		*next = lease
		return nil
	}
	if command.Kind != gatewayblock.CommandKind {
		// 设备已经由其他采集器接管时，由当前执行采集器解除。
		if id, err = executorIdentity(ctx, tx, id, command.Payload); err != nil {
			return err
		}
	}
	health, ready, err := emergencySensorReady(ctx, tx, id, signer.Public().(ed25519.PublicKey))
	if err != nil {
		return err
	}
	if !ready {
		*next = now.Add(playbookPollInterval)
		return nil
	}
	effect.UndoTaskID, err = queuePlaybookUndo(ctx, tx, r, id, health.TaskCapabilities, command, effect.Method, lease, now, signer)
	*next = now.Add(playbookPollInterval)
	if errors.Is(err, responseapi.ErrUnavailable) {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, responseapi.ErrInput) || errors.Is(err, responseapi.ErrDeviceScope) ||
		errors.Is(err, responseapi.ErrHostBinding) || errors.Is(err, gatewayblock.ErrInput) {
		effect.State = "unknown"
		return nil
	}
	return err
}

func cancelUnsentPlaybookGateway(ctx context.Context, tx pgx.Tx, r automaticPlaybookRun, request string) (string, error) {
	var task string
	var state string
	err := tx.QueryRow(ctx, `SELECT COALESCE(task_id,''),state FROM gateway_block_requests WHERE tenant_id=$1 AND id=$2 AND playbook_run_id=$3 FOR UPDATE`,
		r.actor.TenantID, request, r.ID).Scan(&task, &state)
	if err != nil || task != "" || state != "pending" {
		return task, err
	}
	_, err = tx.Exec(ctx, `UPDATE gateway_block_requests SET state='denied',code='playbook_cancelled'
		WHERE tenant_id=$1 AND id=$2 AND playbook_run_id=$3 AND state='pending'`, r.actor.TenantID, request, r.ID)
	return "", err
}

func playbookLeaseExpiry(c control.Command) (time.Time, error) {
	if c.Kind == gatewayblock.CommandKind {
		action, err := gatewayblock.ReadAction(c.Payload, c.IssuedAt, c.ExpiresAt)
		return action.LeaseUntil, err
	}
	action, err := responseapi.ReadAction(c.Payload)
	return action.ExpiresAt, err
}

func queuePlaybookUndo(ctx context.Context, tx pgx.Tx, r automaticPlaybookRun, sensor transport.SensorIdentity, capabilities []string,
	original control.Command, method string, lease, now time.Time, signer ed25519.PrivateKey) (string, error) {
	c := control.Command{ID: RandomID("task_"), TenantID: sensor.TenantID, SensorID: sensor.SensorID, RegistrationID: sensor.RegistrationID, IssuedAt: now}
	var err error
	if original.Kind == gatewayblock.CommandKind {
		if !slices.Contains(capabilities, gatewayblock.RevokeKind) {
			return "", responseapi.ErrUnavailable
		}
		action, err := gatewayblock.ReadAction(original.Payload, original.IssuedAt, original.ExpiresAt)
		if err != nil {
			return "", err
		}
		c.Kind, c.ExpiresAt = gatewayblock.RevokeKind, now.Add(gatewayblock.DispatchWindow)
		c.Payload, err = json.Marshal(gatewayblock.Revocation{OriginalTaskID: original.ID, ConfigSHA256: action.ConfigSHA256,
			Flow: action.Flow, LeaseUntil: lease, VerifyExpired: !now.Before(lease)})
		if err != nil {
			return "", err
		}
	} else {
		action, err := responseapi.ReadAction(original.Payload)
		if err != nil {
			return "", err
		}
		c.Kind = action.ReadKind()
		if method == "release" && now.Before(lease) {
			c.Kind = "response.revoke"
			if original.Kind == responseapi.IsolateKind {
				c.Kind = responseapi.ReleaseKind
			}
		}
		intent := responseapi.Intent{ConnectorID: action.ConnectorID, ConfigSHA256: action.ConfigSHA256,
			OriginalTaskID: original.ID, Reason: "编排补偿核对 " + r.ID}
		payload, err := json.Marshal(intent)
		if err != nil {
			return "", err
		}
		c.Payload, c.ExpiresAt, err = qualifyResponseTask(ctx, tx, r.actor, c.SensorID, c.RegistrationID, original.SensorID, c.Kind, c.ID, now, payload, signer, true)
		if err != nil {
			return "", err
		}
	}
	raw, signature, err := control.Encode(c, signer)
	if err != nil {
		return "", err
	}
	key := "pb_undo_" + Hash(r.ID + "/" + original.ID)[:48]
	if _, err := tx.Exec(ctx, `INSERT INTO sensor_tasks(tenant_id,id,sensor_id,registration_id,kind,idempotency_key,
		request_sha256,command,signature,command_sha256,created_by,expires_at,retain_until)
		SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,expires_at FROM playbook_runs WHERE tenant_id=$1 AND id=$13`,
		c.TenantID, c.ID, c.SensorID, c.RegistrationID, c.Kind, key, control.Digest(c.Payload), raw, signature, control.Digest(raw),
		r.actor.ID, c.ExpiresAt, r.ID); err != nil {
		return "", err
	}
	return c.ID, insertOperationAudit(ctx, tx, r.actor, "playbook.run.undo", c.ID, r.ID)
}

func reconcilePlaybookUndo(ctx context.Context, tx pgx.Tx, tenant string, effect *playbook.Effect, now time.Time, next *time.Time) error {
	var state, observed string
	err := tx.QueryRow(ctx, `SELECT state,COALESCE(receipt->'result'->'observation'->>'state',receipt->'result'->>'state','')
		FROM sensor_tasks WHERE tenant_id=$1 AND id=$2 AND retain_until>now()`, tenant, effect.UndoTaskID).Scan(&state, &observed)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if state == "succeeded" && (observed == "revoked" || observed == "expired") {
		effect.State = "undone"
	} else if err == nil && pendingPlaybookReceipt(state) && effect.UndoUntil.After(now) {
		*next = now.Add(playbookPollInterval)
	} else {
		effect.State = "unknown"
	}
	return nil
}
