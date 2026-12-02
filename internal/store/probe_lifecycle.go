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
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/probepki"
)

type ProbeLifecycleInput struct {
	Kind   string `json:"kind"`
	Target string `json:"target_tenant_id"`
}

func (v ProbeLifecycleInput) Valid(tenant string) bool {
	return v.Kind == "retire" && v.Target == "" || v.Kind == "migrate" && contract.ValidID(v.Target) && v.Target != tenant
}

type ProbeLifecycle struct {
	ID           string                    `json:"id"`
	SensorID     string                    `json:"sensor_id"`
	Registration string                    `json:"registration_id"`
	Kind         string                    `json:"kind"`
	Target       string                    `json:"target_tenant_id,omitempty"`
	TaskID       string                    `json:"task_id,omitempty"`
	TaskState    string                    `json:"task_state,omitempty"`
	CreatedAt    time.Time                 `json:"created_at"`
	FinishedAt   *time.Time                `json:"finished_at"`
	GrantUntil   *time.Time                `json:"grant_until,omitempty"`
	Drain        *control.ProbeDrainStatus `json:"drain,omitempty"`
	Grant        string                    `json:"migration_grant,omitempty"`
	CertsPending int64                     `json:"certificates_pending"`
	SettingsSHA  string                    `json:"-"`
	Settings     *control.CaptureSettings  `json:"-"`
}

var ErrProbeDrainPending = errors.New("探针仍在排空、回读缺失或还有待撤销的动作")
var ErrProbeTarget = errors.New("目标租户无法接收迁移")

func requireProbeTarget(ctx context.Context, tx pgx.Tx, tenant string) error {
	if tenant == "" {
		return nil
	}
	var exists bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tenants WHERE id=$1 AND active)`, tenant).Scan(&exists)
	if err == nil && !exists {
		return ErrProbeTarget
	}
	return err
}

func probeLifecycleRecord(ctx context.Context, tx pgx.Tx, tenant, sensor, registration string) (*ProbeLifecycle, error) {
	var out ProbeLifecycle
	err := tx.QueryRow(ctx, `SELECT p.id,p.sensor_id,p.registration_id,p.kind,p.target_tenant_id,COALESCE(p.task_id,''),COALESCE(t.state,''),
	 p.created_at,p.finished_at,p.grant_until,p.settings_sha256,p.capture_settings,
	 (SELECT count(*) FROM probe_certificates c WHERE c.tenant_id=$1 AND c.sensor_id=p.sensor_id AND c.registration_id=p.registration_id
	  AND c.revoked_at IS NOT NULL AND c.not_after>now() AND c.ca_revocation<>'confirmed')
	 FROM probe_lifecycles p LEFT JOIN sensor_tasks t ON t.tenant_id=p.tenant_id AND t.id=p.task_id
	 WHERE p.tenant_id=$1 AND p.sensor_id=$2 AND p.registration_id=$3`, tenant, sensor, registration).Scan(
		&out.ID, &out.SensorID, &out.Registration, &out.Kind, &out.Target, &out.TaskID, &out.TaskState,
		&out.CreatedAt, &out.FinishedAt, &out.GrantUntil, &out.SettingsSHA, &out.Settings, &out.CertsPending)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &out, err
}

type lifecycleProbe struct {
	Registration string
	State        string
	Health       model.HostHealth
	Active       bool
	Managed      bool
	LastSeen     *time.Time
}

func readLifecycleProbe(ctx context.Context, tx pgx.Tx, tenant, sensor string, lock bool) (lifecycleProbe, error) {
	var probe lifecycleProbe
	var raw []byte
	query := `SELECT registration_id,lifecycle_state,health,active,certificate_managed,last_seen FROM sensors WHERE tenant_id=$1 AND id=$2`
	if lock {
		query += ` FOR UPDATE`
	}
	err := tx.QueryRow(ctx, query, tenant, sensor).Scan(&probe.Registration, &probe.State, &raw, &probe.Active, &probe.Managed, &probe.LastSeen)
	if err == nil {
		err = json.Unmarshal(raw, &probe.Health)
	}
	return probe, err
}

func (p *Postgres) ProbeLifecycle(ctx context.Context, u model.Principal, sensor string) (*ProbeLifecycle, error) {
	var out *ProbeLifecycle
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := sensorManager(ctx, tx, u); err != nil {
			return err
		}
		probe, err := readLifecycleProbe(ctx, tx, u.TenantID, sensor, false)
		if err != nil {
			return err
		}
		out, err = probeLifecycleRecord(ctx, tx, u.TenantID, sensor, probe.Registration)
		if out != nil {
			out.Drain = probe.Health.ProbeDrain
		}
		return err
	})
	return out, err
}

func (p *Postgres) BeginProbeLifecycle(ctx context.Context, u model.Principal, sensor string, in ProbeLifecycleInput, signer ed25519.PrivateKey) (*ProbeLifecycle, error) {
	if !contract.ValidID(sensor) || !in.Valid(u.TenantID) || len(signer) != ed25519.PrivateKeySize {
		return nil, probepki.ErrInput
	}
	var out *ProbeLifecycle
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := sensorManager(ctx, tx, u); err != nil {
			return err
		}
		probe, err := readLifecycleProbe(ctx, tx, u.TenantID, sensor, true)
		if err != nil {
			return err
		}
		if err := requireProbeTarget(ctx, tx, in.Target); err != nil {
			return err
		}
		out, err = probeLifecycleRecord(ctx, tx, u.TenantID, sensor, probe.Registration)
		if err != nil {
			return err
		}
		operation, settingsSHA := RandomID("transfer_"), ""
		if out != nil {
			if out.Kind != in.Kind || out.Target != in.Target {
				return ErrConflict
			}
			out.Drain = probe.Health.ProbeDrain
			if out.FinishedAt != nil || !slices.Contains([]string{"", "failed", "unknown", "expired", "cancelled"}, out.TaskState) {
				return nil
			}
			operation, settingsSHA = out.ID, out.SettingsSHA
		}
		now := time.Now().UTC()
		if !probe.Active || !probe.Managed || probe.LastSeen == nil || now.Sub(*probe.LastSeen) > 35*time.Second ||
			!slices.Contains(probe.Health.TaskCapabilities, control.ProbeDrainKind) || probe.Health.CommandSignerSHA256 != control.Digest(signer.Public().(ed25519.PublicKey)) {
			return ErrProbeDrainPending
		}
		if drain := probe.Health.ProbeDrain; drain == nil {
			var capture struct {
				Settings *control.CaptureSettings `json:"applied_settings"`
				Status   string                   `json:"status"`
				Revision *uint64                  `json:"revision"`
				Applied  uint64                   `json:"applied_revision"`
			}
			if json.Unmarshal(probe.Health.Capture, &capture) != nil || capture.Settings == nil || capture.Settings.Validate() != nil ||
				capture.Revision == nil || *capture.Revision != capture.Applied || capture.Status != "running" && capture.Status != "stopped" {
				return ErrProbeDrainPending
			}
			settingsSHA = control.CaptureSettingsDigest(*capture.Settings)
		} else if drain.OperationID != operation || drain.SettingsSHA != settingsSHA {
			return ErrConflict
		}
		payload, _ := json.Marshal(control.ProbeDrain{OperationID: operation, SettingsSHA: settingsSHA})
		key := RandomID("drain_")
		taskID, err := createTaskTx(ctx, tx, u, sensor, control.ProbeDrainKind, key, payload, signer, true)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO probe_lifecycles(tenant_id,sensor_id,registration_id,id,kind,target_tenant_id,task_id,settings_sha256)
		 VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(tenant_id,sensor_id,registration_id) DO UPDATE
		 SET task_id=EXCLUDED.task_id,settings_sha256=EXCLUDED.settings_sha256`, u.TenantID, sensor, probe.Registration, operation, in.Kind, in.Target, taskID, settingsSHA); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE sensors SET lifecycle_state='draining' WHERE tenant_id=$1 AND id=$2 AND registration_id=$3`, u.TenantID, sensor, probe.Registration); err != nil {
			return err
		}
		if err = insertOperationAudit(ctx, tx, u, "sensor.lifecycle.begin", operation, model.RequestMetadataFrom(ctx).RequestID); err != nil {
			return err
		}
		out, err = probeLifecycleRecord(ctx, tx, u.TenantID, sensor, probe.Registration)
		return err
	})
	return out, err
}

func (p *Postgres) FinishProbeLifecycle(ctx context.Context, u model.Principal, sensor, operation string, signer ed25519.PrivateKey) (*ProbeLifecycle, error) {
	if !contract.ValidID(sensor) || !contract.ValidID(operation) || len(signer) != ed25519.PrivateKeySize {
		return nil, probepki.ErrInput
	}
	var out *ProbeLifecycle
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := sensorManager(ctx, tx, u); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, u.TenantID+"/probe-certificates/"+sensor); err != nil {
			return err
		}
		probe, err := readLifecycleProbe(ctx, tx, u.TenantID, sensor, true)
		if err != nil {
			return err
		}
		out, err = probeLifecycleRecord(ctx, tx, u.TenantID, sensor, probe.Registration)
		if err != nil {
			return err
		}
		if out == nil || out.ID != operation {
			return pgx.ErrNoRows
		}
		if out.FinishedAt != nil {
			return nil
		}
		input := control.ProbeDrain{OperationID: out.ID, SettingsSHA: out.SettingsSHA}
		if out.TaskState != "succeeded" || probe.State != "draining" || probe.Health.ProbeDrain == nil ||
			!probe.Health.ProbeDrain.Ready(input, time.Now().UTC()) {
			return ErrProbeDrainPending
		}
		var proof control.ProbeDrainProof
		var raw []byte
		if err = tx.QueryRow(ctx, `SELECT receipt->'result' FROM sensor_tasks WHERE tenant_id=$1 AND id=$2 AND sensor_id=$3 AND registration_id=$4 AND kind=$5 AND state='succeeded'`,
			u.TenantID, out.TaskID, sensor, probe.Registration, control.ProbeDrainKind).Scan(&raw); err != nil {
			return err
		}
		if json.Unmarshal(raw, &proof) != nil || proof.Validate(input) != nil {
			return control.ErrProbeDrain
		}
		if err = probeResponseReleased(ctx, tx, u.TenantID, sensor, probe.Registration); err != nil {
			return err
		}
		if err = requireProbeTarget(ctx, tx, out.Target); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE sensors SET active=false,lifecycle_state='retired' WHERE tenant_id=$1 AND id=$2 AND registration_id=$3`, u.TenantID, sensor, probe.Registration); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE probe_enrollments SET revoked=true WHERE tenant_id=$1 AND sensor_id=$2 AND registration_id=$3 AND NOT revoked`, u.TenantID, sensor, probe.Registration); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE probe_certificates SET revoked_at=now(),ca_revocation='pending' WHERE tenant_id=$1 AND sensor_id=$2 AND registration_id=$3 AND state='issued' AND not_after>now() AND revoked_at IS NULL`, u.TenantID, sensor, probe.Registration); err != nil {
			return err
		}
		var settings *control.CaptureSettings
		if out.Kind == "migrate" {
			settings = &proof.Settings
		}
		if _, err = tx.Exec(ctx, `UPDATE probe_lifecycles SET finished_at=now(),capture_settings=$4,grant_until=CASE WHEN kind='migrate' THEN now()+interval '24 hours' END WHERE tenant_id=$1 AND sensor_id=$2 AND registration_id=$3`, u.TenantID, sensor, probe.Registration, settings); err != nil {
			return err
		}
		if err = insertOperationAudit(ctx, tx, u, "sensor.lifecycle.finish", operation, model.RequestMetadataFrom(ctx).RequestID); err != nil {
			return err
		}
		out, err = probeLifecycleRecord(ctx, tx, u.TenantID, sensor, probe.Registration)
		return err
	})
	if err == nil && out != nil && out.Settings != nil && out.GrantUntil != nil && out.GrantUntil.After(time.Now()) {
		out.Grant, err = probepki.SignTransfer(probepki.Transfer{ID: out.ID, TenantID: out.Target, Settings: *out.Settings, Until: *out.GrantUntil}, signer)
	}
	return out, err
}

func (p *Postgres) PendingProbeLifecycleCertificates(ctx context.Context, u model.Principal, sensor, registration string) ([]probepki.Certificate, error) {
	var items []probepki.Certificate
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := sensorManager(ctx, tx, u); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id,serial,ca_revocation FROM probe_certificates WHERE tenant_id=$1 AND sensor_id=$2
		 AND registration_id=$3 AND not_after>now() AND revoked_at IS NOT NULL AND ca_revocation='pending' ORDER BY id LIMIT 8`,
			u.TenantID, sensor, registration)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var cert probepki.Certificate
			if err := rows.Scan(&cert.ID, &cert.Serial, &cert.CARevocation); err != nil {
				return err
			}
			items = append(items, cert)
		}
		return rows.Err()
	})
	return items, err
}

func probeResponseReleased(ctx context.Context, tx pgx.Tx, tenant, sensor, registration string) error {
	var blocked bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sensor_tasks t
	 WHERE t.tenant_id=$1 AND t.sensor_id=$2 AND t.registration_id=$3 AND
	  ((t.state IN('queued','delivered','running')) OR (
	  t.kind IN('response.block','response.isolate','gateway.block_flow') AND t.delivery_count>0 AND t.state IN('succeeded','unknown')
	  AND NOT EXISTS(SELECT 1 FROM sensor_tasks r WHERE r.tenant_id=$1 AND r.sensor_id=$2 AND r.registration_id=$3
	    AND r.state='succeeded' AND (
	     (r.kind IN('response.revoke','response.read','response.release','response.isolation.read')
	      AND r.receipt->'result'->'observation'->>'lease_id'=t.id AND r.receipt->'result'->'observation'->>'state' IN('revoked','expired')) OR
	     (r.kind='gateway.revoke_flow' AND r.receipt->'result'->>'original_task_id'=t.id AND r.receipt->'result'->>'state' IN('revoked','expired'))))
	  AND NOT EXISTS(SELECT 1 FROM response_emergency_revocations q WHERE q.tenant_id=$1 AND q.original_task_id=t.id AND q.state IN('revoked','expired')))))`,
		tenant, sensor, registration).Scan(&blocked)
	if err == nil && blocked {
		return ErrProbeDrainPending
	}
	return err
}
