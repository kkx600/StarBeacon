package store

import (
	"context"
	"errors"
	"math"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/sensormanagement"
)

func sensorHealthSettings(ctx context.Context, tx pgx.Tx, tenant string) (sensormanagement.HealthSettings, error) {
	var out sensormanagement.HealthSettings
	var drop int
	err := tx.QueryRow(ctx, `SELECT revision,cpu,memory,disk,drop_hundredths,heartbeat FROM sensor_health_thresholds WHERE tenant_id=$1`, tenant).
		Scan(&out.Revision, &out.CPU, &out.Memory, &out.Disk, &drop, &out.Heartbeat)
	if errors.Is(err, pgx.ErrNoRows) {
		return sensormanagement.HealthSettings{HealthThresholds: sensormanagement.DefaultHealthThresholds()}, nil
	}
	out.Drop = float64(drop) / 100
	return out, err
}

func (p *Postgres) SensorHealthSettings(ctx context.Context, u model.Principal) (sensormanagement.HealthSettings, error) {
	var out sensormanagement.HealthSettings
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, u, true, sensormanagement.ErrHealthPermission); err != nil {
			return err
		}
		var err error
		out, err = sensorHealthSettings(ctx, tx, u.TenantID)
		return err
	})
	return out, err
}

func (p *Postgres) SaveSensorHealthSettings(ctx context.Context, u model.Principal, change sensormanagement.HealthChange) (sensormanagement.HealthSettings, error) {
	var out sensormanagement.HealthSettings
	if !change.Valid() {
		return out, sensormanagement.ErrInput
	}
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, u, true, sensormanagement.ErrHealthPermission); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, u.TenantID+"/sensor-health-thresholds"); err != nil {
			return err
		}
		current, err := sensorHealthSettings(ctx, tx, u.TenantID)
		if err != nil {
			return err
		}
		if current.Revision != *change.ExpectedRevision {
			if current.Revision == *change.ExpectedRevision+1 && current.HealthThresholds == change.HealthThresholds {
				out = current
				return nil
			}
			return ErrConflict
		}
		out = sensormanagement.HealthSettings{HealthThresholds: change.HealthThresholds, Revision: current.Revision + 1}
		if _, err := tx.Exec(ctx, `INSERT INTO sensor_health_thresholds(tenant_id,revision,cpu,memory,disk,drop_hundredths,heartbeat)
			VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(tenant_id) DO UPDATE
			SET revision=EXCLUDED.revision,cpu=EXCLUDED.cpu,memory=EXCLUDED.memory,disk=EXCLUDED.disk,
			drop_hundredths=EXCLUDED.drop_hundredths,heartbeat=EXCLUDED.heartbeat`,
			u.TenantID, out.Revision, out.CPU, out.Memory, out.Disk, int(math.Round(out.Drop*100)), out.Heartbeat); err != nil {
			return err
		}
		return insertOperationAudit(ctx, tx, u, "sensor.health_thresholds.save", u.TenantID, model.RequestMetadataFrom(ctx).RequestID)
	})
	return out, err
}
