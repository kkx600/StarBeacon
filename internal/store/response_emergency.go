package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/gatewayblock"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/notify"
	responseapi "github.com/kkx600/StarBeacon/internal/response"
)

const emergencyColumns = `id,revoke_active,started_at,resumed_at`

func scanEmergency(row pgx.Row) (responseapi.Emergency, error) {
	var out responseapi.Emergency
	err := row.Scan(&out.ID, &out.RevokeActive, &out.StartedAt, &out.ResumedAt)
	return out, err
}

func (p *Postgres) StopDeviceActions(ctx context.Context, u model.Principal, key string, revoke bool) (responseapi.Emergency, error) {
	var out responseapi.Emergency
	if !contract.ValidID(key) || len(key) < 8 {
		return out, responseapi.ErrInput
	}
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := responseTaskActor(ctx, tx, u); err != nil {
			return err
		}
		if err := lockDecisionAutomation(ctx, tx, u.TenantID); err != nil {
			return err
		}
		prior, err := scanEmergency(tx.QueryRow(ctx, `SELECT `+emergencyColumns+` FROM response_emergencies
			WHERE tenant_id=$1 AND started_by=$2 AND key_hash=$3`, u.TenantID, u.ID, Hash(key)))
		if err == nil {
			if prior.RevokeActive != revoke {
				return ErrConflict
			}
			out = prior
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err := requireDeviceActionsOpen(ctx, tx, u.TenantID); err != nil {
			return err
		}

		now := time.Now().UTC().Truncate(time.Microsecond)
		out, err = scanEmergency(tx.QueryRow(ctx, `INSERT INTO response_emergencies
			(tenant_id,id,started_by,key_hash,revoke_active,started_at,expires_at)
			VALUES($1,$2,$3,$4,$5,$6,$6::timestamptz+make_interval(days=>COALESCE(
				(SELECT days FROM retention_policies WHERE tenant_id=$1 AND category='operations'),180)))
			RETURNING `+emergencyColumns, u.TenantID, RandomID("emergency_"), u.ID, Hash(key), revoke, now))
		if err != nil {
			return err
		}
		// 尚未投递的签名任务不会在恢复后补发。已交付的任务按原截止时间核对。
		if _, err := tx.Exec(ctx, `UPDATE sensor_tasks SET state='cancelled',updated_at=clock_timestamp()
			WHERE tenant_id=$1 AND kind IN ('response.block','response.isolate') AND state='queued' AND delivery_count=0`, u.TenantID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE gateway_block_requests SET state='denied',code='emergency_stopped'
			WHERE tenant_id=$1 AND state='pending' AND deadline>$2`, u.TenantID, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE playbook_runs SET due_at=LEAST(due_at,$2) WHERE tenant_id=$1 AND due_at IS NOT NULL`, u.TenantID, now); err != nil {
			return err
		}
		if revoke {
			if err := snapshotEmergencyLeases(ctx, tx, u.TenantID, out.ID, now); err != nil {
				return err
			}
		}
		if err := queueResponseNotice(ctx, tx, u.TenantID, notify.ResponseEvent{Kind: notify.ResponseEmergencyStarted,
			ObjectID: out.ID, OccurredAt: out.StartedAt}); err != nil {
			return err
		}
		return insertOperationAudit(ctx, tx, u, "response.emergency.stop", out.ID, model.RequestMetadataFrom(ctx).RequestID)
	})
	return out, err
}

func snapshotEmergencyLeases(ctx context.Context, tx pgx.Tx, tenant, emergency string, now time.Time) error {
	_, err := tx.Exec(ctx, `WITH blocks AS (
		SELECT t.id,COALESCE(s.id,t.sensor_id) AS sensor_id,COALESCE(s.registration_id,t.registration_id) AS registration_id,t.kind,
			(convert_from(t.command,'UTF8')::jsonb->'payload'->>'expires_at')::timestamptz AS lease_until
		FROM sensor_tasks t LEFT JOIN response_devices d ON d.tenant_id=t.tenant_id AND d.id=convert_from(t.command,'UTF8')::jsonb->'payload'->>'connector_id' AND d.removed_at IS NULL
		LEFT JOIN sensors s ON s.tenant_id=d.tenant_id AND s.id=d.active_sensor WHERE t.tenant_id=$1 AND t.kind IN ('response.block','response.isolate') AND t.expires_at>$3::timestamptz-interval '1 hour'
		AND t.state IN ('delivered','running','succeeded','unknown') AND t.delivery_count>0
		AND NOT EXISTS(SELECT 1 FROM sensor_tasks r WHERE r.tenant_id=t.tenant_id AND r.kind IN ('response.read','response.revoke','response.isolation.read','response.release') AND r.state='succeeded'
			AND r.receipt->'result'->'observation'->>'lease_id'=t.id
			AND r.receipt->'result'->'observation'->>'state' IN ('expired','revoked'))
		UNION ALL
		SELECT t.id,t.sensor_id,t.registration_id,t.kind,g.lease_until FROM gateway_block_requests g
		JOIN sensor_tasks t ON (t.tenant_id,t.id,t.sensor_id,t.registration_id)=(g.tenant_id,g.task_id,g.sensor_id,g.registration_id)
		WHERE g.tenant_id=$1 AND g.lease_until>$3 AND t.kind=$4 AND t.state IN ('delivered','running','succeeded','unknown')
	)
	INSERT INTO response_emergency_revocations (tenant_id,emergency_id,original_task_id,sensor_id,registration_id,source_kind,lease_until)
	SELECT $1,$2,b.id,b.sensor_id,b.registration_id,b.kind,b.lease_until FROM blocks b
	WHERE b.lease_until>$3 AND NOT EXISTS(SELECT 1 FROM response_emergency_revocations q
		WHERE q.tenant_id=$1 AND q.original_task_id=b.id AND q.state IN ('revoked','expired'))`, tenant, emergency, now, gatewayblock.CommandKind)
	return err
}

func (p *Postgres) ResumeDeviceActions(ctx context.Context, u model.Principal, id string) (responseapi.Emergency, error) {
	var out responseapi.Emergency
	if !contract.ValidID(id) {
		return out, responseapi.ErrInput
	}
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := responseTaskActor(ctx, tx, u); err != nil {
			return err
		}
		if err := lockDecisionAutomation(ctx, tx, u.TenantID); err != nil {
			return err
		}
		prior, err := scanEmergency(tx.QueryRow(ctx, `SELECT `+emergencyColumns+` FROM response_emergencies
			WHERE tenant_id=$1 AND id=$2`, u.TenantID, id))
		if err != nil {
			return err
		}
		if prior.ResumedAt != nil {
			out = prior
			return nil
		}
		out, err = scanEmergency(tx.QueryRow(ctx, `UPDATE response_emergencies
			SET resumed_at=clock_timestamp(),resumed_by=$3,expires_at=clock_timestamp()+make_interval(days=>COALESCE(
				(SELECT days FROM retention_policies WHERE tenant_id=$1 AND category='operations'),180))
			WHERE tenant_id=$1 AND id=$2 AND resumed_at IS NULL RETURNING `+emergencyColumns, u.TenantID, id, u.ID))
		if err != nil {
			return err
		}
		if err := queueResponseNotice(ctx, tx, u.TenantID, notify.ResponseEvent{Kind: notify.ResponseEmergencyResumed,
			ObjectID: id, OccurredAt: *out.ResumedAt}); err != nil {
			return err
		}
		return insertOperationAudit(ctx, tx, u, "response.emergency.resume", id, model.RequestMetadataFrom(ctx).RequestID)
	})
	return out, err
}

func (p *Postgres) ResponseEmergency(ctx context.Context, u model.Principal, id, cursor string, limit int) (responseapi.EmergencyPage, error) {
	out := responseapi.EmergencyPage{Items: []responseapi.EmergencyRevocation{}}
	if id != "" && !contract.ValidID(id) || cursor != "" && (id == "" || !contract.ValidID(cursor)) || limit < 1 || limit > 100 {
		return out, responseapi.ErrInput
	}
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := responseTaskActor(ctx, tx, u); err != nil {
			return err
		}
		run, err := scanEmergency(tx.QueryRow(ctx, `SELECT `+emergencyColumns+` FROM response_emergencies
			WHERE tenant_id=$1 AND ($2='' OR id=$2) AND (resumed_at IS NULL OR expires_at>now())
			ORDER BY started_at DESC,id DESC LIMIT 1`, u.TenantID, id))
		if errors.Is(err, pgx.ErrNoRows) && id == "" {
			return nil
		}
		if err != nil {
			return err
		}
		out.Emergency = &run
		rows, err := tx.Query(ctx, `SELECT original_task_id,sensor_id,source_kind,lease_until,COALESCE(task_id,''),
			CASE WHEN state IN ('queued','issued') AND lease_until<=now() THEN 'unknown' ELSE state END,
			CASE WHEN state IN ('queued','issued') AND lease_until<=now() THEN 'receipt_missing' ELSE code END,verified_at
			FROM response_emergency_revocations WHERE tenant_id=$1 AND emergency_id=$2 AND original_task_id>$3
			ORDER BY original_task_id LIMIT $4`, u.TenantID, run.ID, cursor, limit+1)
		if err != nil {
			return err
		}
		out.Items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (responseapi.EmergencyRevocation, error) {
			var v responseapi.EmergencyRevocation
			err := row.Scan(&v.OriginalTaskID, &v.SensorID, &v.SourceKind, &v.LeaseUntil, &v.TaskID, &v.State, &v.Code, &v.VerifiedAt)
			return v, err
		})
		return err
	})
	if len(out.Items) > limit {
		out.NextCursor = out.Items[limit-1].OriginalTaskID
		out.Items = out.Items[:limit]
	}
	return out, err
}
