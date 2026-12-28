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
	"github.com/kkx600/StarBeacon/internal/gatewayblock"
	"github.com/kkx600/StarBeacon/internal/model"
	responseapi "github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/transport"
)

type emergencyLease struct {
	EmergencyID, OriginalTaskID, Kind, ActorID, NoticeTaskID string
	LeaseUntil                                               time.Time
}

// 只调度原注册代次上仍在期限内的设备租约。设备串行任务完成后，控制流再请求下一条。
func (p *Postgres) QueueEmergencyRevocation(ctx context.Context, sensor transport.SensorIdentity, signer ed25519.PrivateKey) error {
	if len(signer) != ed25519.PrivateKeySize || !contract.ValidID(sensor.TenantID) ||
		!contract.ValidID(sensor.SensorID) || !contract.ValidID(sensor.RegistrationID) {
		return responseapi.ErrInput
	}
	return p.TenantTx(ctx, sensor.TenantID, func(tx pgx.Tx) error {
		tenant := sensor.TenantID
		var pending bool
		err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM response_emergency_revocations
			WHERE tenant_id=$1 AND sensor_id=$2 AND registration_id=$3 AND state='queued' AND lease_until>clock_timestamp())`,
			tenant, sensor.SensorID, sensor.RegistrationID).Scan(&pending)
		if err != nil || !pending {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended($1,0))`, tenant+"/users"); err != nil {
			return err
		}
		if err := lockDecisionAutomation(ctx, tx, tenant); err != nil {
			return err
		}
		health, ready, err := emergencySensorReady(ctx, tx, sensor, signer.Public().(ed25519.PublicKey))
		if err != nil || !ready {
			return err
		}
		var lease emergencyLease
		err = tx.QueryRow(ctx, `SELECT q.emergency_id,q.original_task_id,q.source_kind,q.lease_until,e.started_by
			FROM response_emergency_revocations q JOIN response_emergencies e ON (e.tenant_id,e.id)=(q.tenant_id,q.emergency_id)
			WHERE q.tenant_id=$1 AND q.sensor_id=$2 AND q.registration_id=$3 AND q.state='queued' AND q.lease_until>clock_timestamp()
			ORDER BY q.lease_until,q.emergency_id,q.original_task_id LIMIT 1 FOR UPDATE OF q`,
			tenant, sensor.SensorID, sensor.RegistrationID).
			Scan(&lease.EmergencyID, &lease.OriginalTaskID, &lease.Kind, &lease.LeaseUntil, &lease.ActorID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		return queueEmergencyLease(ctx, tx, sensor, lease, health, signer)
	})
}

func emergencySensorReady(ctx context.Context, tx pgx.Tx, id transport.SensorIdentity, public ed25519.PublicKey) (model.HostHealth, bool, error) {
	var h model.HostHealth
	var raw []byte
	var seen *time.Time
	err := tx.QueryRow(ctx, `SELECT health,last_seen FROM sensors WHERE tenant_id=$1 AND id=$2 AND registration_id=$3 AND active FOR UPDATE`,
		id.TenantID, id.SensorID, id.RegistrationID).Scan(&raw, &seen)
	if errors.Is(err, pgx.ErrNoRows) {
		return h, false, nil
	}
	if err != nil {
		return h, false, err
	}
	now := time.Now()
	if json.Unmarshal(raw, &h) != nil || seen == nil || now.Sub(*seen) > 35*time.Second || seen.After(now.Add(2*time.Second)) ||
		now.Sub(h.ObservedAt) > 35*time.Second || h.ObservedAt.After(now.Add(2*time.Second)) || h.CommandSignerSHA256 != control.Digest(public) {
		return h, false, nil
	}
	if _, err := tx.Exec(ctx, `UPDATE sensor_tasks SET state='expired',updated_at=clock_timestamp()
		WHERE tenant_id=$1 AND sensor_id=$2 AND state='queued' AND delivery_count=0 AND expires_at<=now()`, id.TenantID, id.SensorID); err != nil {
		return h, false, err
	}
	var busy bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sensor_tasks WHERE tenant_id=$1 AND sensor_id=$2
		AND (state IN ('queued','delivered','running') OR (state='unknown' AND kind='rules.apply')))`, id.TenantID, id.SensorID).Scan(&busy)
	return h, !busy, err
}

func originalEmergencyCommand(ctx context.Context, tx pgx.Tx, sensor transport.SensorIdentity, lease emergencyLease, public ed25519.PublicKey) (control.Command, error) {
	var raw, signature []byte
	var sha string
	task := SensorTask{ID: lease.OriginalTaskID, SensorID: sensor.SensorID, Kind: lease.Kind}
	registration := ""
	// 设备由其他采集器接管后，原任务仍属于原采集器，能否处理由任务签发时核对。
	err := tx.QueryRow(ctx, `SELECT command,signature,command_sha256,expires_at,sensor_id,registration_id FROM sensor_tasks
		WHERE tenant_id=$1 AND id=$2 AND kind=$3 AND delivery_count>0 AND state IN ('succeeded','unknown') AND retain_until>now()
		AND (sensor_id=$4 AND registration_id=$5 OR kind LIKE 'response.%')`,
		sensor.TenantID, task.ID, task.Kind, sensor.SensorID, sensor.RegistrationID).
		Scan(&raw, &signature, &sha, &task.ExpiresAt, &task.SensorID, &registration)
	var c control.Command
	if err != nil {
		return c, err
	}
	if !ed25519.Verify(public, control.SignedBytes(raw), signature) || json.Unmarshal(raw, &c) != nil ||
		control.Validate(c) != nil || !storedTaskBinding(c, raw, task, sensor.TenantID, registration, sha) {
		return c, responseapi.ErrInput
	}
	return c, nil
}

func queueEmergencyLease(ctx context.Context, tx pgx.Tx, sensor transport.SensorIdentity, lease emergencyLease, health model.HostHealth, signer ed25519.PrivateKey) error {
	actor := model.Principal{TenantID: sensor.TenantID, ID: lease.ActorID, Role: "admin"}
	mark := func(state, code, taskID string) error {
		if _, err := tx.Exec(ctx, `UPDATE response_emergency_revocations SET state=$4,code=$5,task_id=NULLIF($6,'')
			WHERE tenant_id=$1 AND emergency_id=$2 AND original_task_id=$3`,
			sensor.TenantID, lease.EmergencyID, lease.OriginalTaskID, state, code, taskID); err != nil {
			return err
		}
		if err := insertOperationAudit(ctx, tx, actor, "response.emergency.revoke."+state, lease.OriginalTaskID, lease.EmergencyID); err != nil {
			return err
		}
		return queueDeviceNotice(ctx, tx, sensor.TenantID, lease.OriginalTaskID, state, time.Now().UTC())
	}
	if err := responseTaskActor(ctx, tx, actor); err != nil {
		if errors.Is(err, responseapi.ErrPermission) || errors.Is(err, pgx.ErrNoRows) {
			return mark("failed", "authorization_revoked", "")
		}
		return err
	}
	original, err := originalEmergencyCommand(ctx, tx, sensor, lease, signer.Public().(ed25519.PublicKey))
	if errors.Is(err, responseapi.ErrInput) || errors.Is(err, pgx.ErrNoRows) {
		return mark("unknown", "original_task_unverified", "")
	}
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if !lease.LeaseUntil.After(now) {
		return mark("unknown", "receipt_missing", "")
	}
	c := control.Command{ID: RandomID("task_"), TenantID: sensor.TenantID, SensorID: sensor.SensorID, RegistrationID: sensor.RegistrationID, IssuedAt: now}
	switch lease.Kind {
	case "response.block", responseapi.IsolateKind:
		action, err := responseapi.ReadAction(original.Payload)
		if err != nil || action.ExpiresAt.Sub(lease.LeaseUntil).Abs() >= time.Microsecond {
			return mark("unknown", "original_task_unverified", "")
		}
		intent := responseapi.Intent{ConnectorID: action.ConnectorID, ConfigSHA256: action.ConfigSHA256, OriginalTaskID: original.ID, Reason: "应急停止撤销 " + lease.EmergencyID}
		payload, err := json.Marshal(intent)
		if err != nil {
			return err
		}
		c.Kind = "response.revoke"
		if lease.Kind == responseapi.IsolateKind {
			c.Kind = responseapi.ReleaseKind
		}
		c.Payload, c.ExpiresAt, err = qualifyResponseTask(ctx, tx, actor, sensor.SensorID, sensor.RegistrationID, original.SensorID, c.Kind, c.ID, now, payload, signer, true)
		if errors.Is(err, responseapi.ErrUnavailable) {
			return nil
		}
		if errors.Is(err, responseapi.ErrInput) || errors.Is(err, pgx.ErrNoRows) {
			return mark("unknown", "device_changed", "")
		}
		if err != nil {
			return err
		}
	case gatewayblock.CommandKind:
		action, err := gatewayblock.ReadAction(original.Payload, original.IssuedAt, original.ExpiresAt)
		if err != nil || !action.LeaseUntil.Truncate(time.Microsecond).Equal(lease.LeaseUntil) {
			return mark("unknown", "original_task_unverified", "")
		}
		if health.GatewayBlock == nil || health.GatewayBlock.ConfigSHA256 != action.ConfigSHA256 || !slices.Contains(health.TaskCapabilities, gatewayblock.RevokeKind) {
			return nil
		}
		c.Kind, c.ExpiresAt = gatewayblock.RevokeKind, now.Add(gatewayblock.DispatchWindow)
		c.Payload, err = json.Marshal(gatewayblock.Revocation{OriginalTaskID: original.ID, ConfigSHA256: action.ConfigSHA256, Flow: action.Flow, LeaseUntil: action.LeaseUntil})
		if err != nil {
			return err
		}
	default:
		return mark("failed", "unsupported_action", "")
	}
	raw, signature, err := control.Encode(c, signer)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO sensor_tasks(tenant_id,id,sensor_id,registration_id,kind,idempotency_key,
		 request_sha256,command,signature,command_sha256,created_by,expires_at,retain_until)
		SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,expires_at FROM response_emergencies WHERE tenant_id=$1 AND id=$13`,
		c.TenantID, c.ID, c.SensorID, c.RegistrationID, c.Kind, "revoke_"+Hash(lease.EmergencyID + "/" + original.ID)[:40], control.Digest(c.Payload),
		raw, signature, control.Digest(raw), actor.ID, c.ExpiresAt, lease.EmergencyID); err != nil {
		return err
	}
	return mark("issued", "", c.ID)
}

func recordEmergencyRevocation(ctx context.Context, tx pgx.Tx, tenant, actor, task, state, code string, verifiedAt *time.Time) error {
	var emergency, original string
	err := tx.QueryRow(ctx, `UPDATE response_emergency_revocations SET state=$3,code=$4,verified_at=$5
		WHERE tenant_id=$1 AND task_id=$2 AND (state='issued' OR (state='unknown' AND code='receipt_missing'))
		RETURNING emergency_id,original_task_id`, tenant, task, state, code, verifiedAt).Scan(&emergency, &original)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return insertOperationAudit(ctx, tx, model.Principal{ID: actor, TenantID: tenant}, "response.emergency.revoke."+state, original, emergency)
}

func (p *Postgres) ExpireEmergencyRevocations(ctx context.Context, tenant string) error {
	return p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `WITH expired AS (
			SELECT emergency_id,original_task_id FROM response_emergency_revocations
			WHERE tenant_id=$1 AND state IN ('queued','issued') AND lease_until<=now()
			ORDER BY lease_until,emergency_id,original_task_id LIMIT 32 FOR UPDATE SKIP LOCKED
		), marked AS (
			UPDATE response_emergency_revocations q SET state='unknown',code='receipt_missing' FROM expired
			WHERE q.tenant_id=$1 AND q.emergency_id=expired.emergency_id AND q.original_task_id=expired.original_task_id
			RETURNING q.emergency_id,q.original_task_id,COALESCE(q.task_id,q.original_task_id) AS notice_task_id
		)
		SELECT m.emergency_id,m.original_task_id,e.started_by,m.notice_task_id FROM marked m JOIN response_emergencies e
		ON e.tenant_id=$1 AND e.id=m.emergency_id`, tenant)
		if err != nil {
			return err
		}
		leases, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (emergencyLease, error) {
			var v emergencyLease
			err := row.Scan(&v.EmergencyID, &v.OriginalTaskID, &v.ActorID, &v.NoticeTaskID)
			return v, err
		})
		if err != nil {
			return err
		}
		for _, lease := range leases {
			if err := insertOperationAudit(ctx, tx, model.Principal{ID: lease.ActorID, TenantID: tenant},
				"response.emergency.revoke.unknown", lease.OriginalTaskID, lease.EmergencyID); err != nil {
				return err
			}
			if err := queueDeviceNotice(ctx, tx, tenant, lease.NoticeTaskID, "unknown", time.Now().UTC()); err != nil {
				return err
			}
		}
		return nil
	})
}
