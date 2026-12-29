package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/decision"
	"github.com/kkx600/StarBeacon/internal/model"
	responseapi "github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/triage"
)

// 设备用于自动处置的资格。
const (
	DeviceVerified   = "verified"
	DeviceUnverified = "unverified"
	DeviceFailing    = "failing"
)

// deviceQualification 依据最近 180 天的任务回执判断设备能否自动执行。
// 当前配置下须有一次封禁或隔离生效、并在之后回读到已经解除；最近三次都失败或结果未知时不再自动执行，直到有一次成功。
func deviceQualification(ctx context.Context, tx pgx.Tx, tenant, connector, config, kind string) (string, error) {
	var verified, failing bool
	err := tx.QueryRow(ctx, `WITH actions AS MATERIALIZED (
			SELECT t.state,t.updated_at,t.receipt->'result'->'observation'->>'lease_id' AS lease,t.receipt->'result'->'observation'->>'owner_sha256' AS owner
			FROM sensor_tasks t WHERE t.tenant_id=$1 AND t.kind=$4 AND t.delivery_count>0 AND t.state IN ('succeeded','failed','unknown')
			AND t.created_at>now()-interval '180 days'
			AND convert_from(t.command,'UTF8')::jsonb->'payload'->>'connector_id'=$2 AND convert_from(t.command,'UTF8')::jsonb->'payload'->>'config_sha256'=$3)
		SELECT EXISTS(SELECT 1 FROM actions a JOIN sensor_tasks r ON r.tenant_id=$1 AND r.state='succeeded'
			AND r.kind IN ('response.read','response.revoke','response.isolation.read','response.release')
			AND r.receipt->'result'->'observation'->>'state' IN ('expired','revoked')
			AND r.receipt->'result'->'observation'->>'lease_id'=a.lease AND r.receipt->'result'->'observation'->>'owner_sha256'=a.owner
			WHERE a.state='succeeded'),
		COALESCE((SELECT count(*)=3 AND bool_and(v.state<>'succeeded') FROM (SELECT state FROM actions ORDER BY updated_at DESC LIMIT 3) v),false)`,
		tenant, connector, config, kind).Scan(&verified, &failing)
	switch {
	case err != nil:
		return "", err
	case failing:
		return DeviceFailing, nil
	case !verified:
		return DeviceUnverified, nil
	}
	return DeviceVerified, nil
}

// automaticDeviceAllowed 判断策略绑定的设备能否自动执行。连接阻断和通知不经过联动设备。
func automaticDeviceAllowed(ctx context.Context, tx pgx.Tx, tenant string, policy decision.Record) (bool, error) {
	a := policy.Definition.Continuous.Automatic
	if a == nil || a.ConnectorID == "" {
		return true, nil
	}
	state, err := deviceQualification(ctx, tx, tenant, a.ConnectorID, a.ConfigSHA256, policyLease(policy.Definition))
	return state == DeviceVerified, err
}

func policyLease(d decision.Definition) string {
	if d.CandidateAction == decision.IsolateHost {
		return responseapi.IsolateKind
	}
	return "response.block"
}

// automaticBlockers 列出场景目前不能自动执行的原因，与签发时的判断一致。
func automaticBlockers(ctx context.Context, tx pgx.Tx, tenant string, d decision.Definition, now time.Time) ([]string, error) {
	out := []string{}
	c := d.Continuous
	if c == nil || c.Automatic == nil {
		return out, nil
	}
	var revision int64
	var enabled bool
	err := tx.QueryRow(ctx, `SELECT revision,COALESCE((public->>'enabled')::boolean,false) FROM model_providers WHERE tenant_id=$1 AND id=$2`, tenant, c.ProviderID).Scan(&revision, &enabled)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if !enabled || revision != c.ProviderRevision {
		out = append(out, "model_changed")
	}
	var report triage.CalibrationReport
	var suspended bool
	err = tx.QueryRow(ctx, `SELECT report,suspended_at IS NOT NULL FROM triage_calibrations WHERE tenant_id=$1 AND provider_id=$2 AND provider_revision=$3`,
		tenant, c.ProviderID, c.ProviderRevision).Scan(&report, &suspended)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if suspended {
		out = append(out, "score_degraded")
	} else if !report.Qualified && !c.Automatic.AcceptUncalibratedScore {
		out = append(out, "score_samples")
	}
	a := *c.Automatic
	var online bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sensors WHERE tenant_id=$1 AND id=$2 AND active AND registration_id=$3 AND last_seen>now()-interval '35 seconds')`,
		tenant, a.SensorID, a.RegistrationID).Scan(&online); err != nil {
		return nil, err
	}
	if !online {
		out = append(out, "sensor_offline")
	}
	if a.ConnectorID == "" {
		return out, nil
	}
	ready, err := deviceReady(ctx, tx, tenant, a, now)
	if err != nil {
		return nil, err
	}
	if !ready {
		out = append(out, "device_unavailable")
	}
	state, err := deviceQualification(ctx, tx, tenant, a.ConnectorID, a.ConfigSHA256, policyLease(d))
	if err != nil {
		return nil, err
	}
	if state != DeviceVerified {
		out = append(out, "device_"+state)
	}
	return out, nil
}

func deviceReady(ctx context.Context, tx pgx.Tx, tenant string, a decision.AutomaticConfig, now time.Time) (bool, error) {
	sensor, err := responseExecutor(ctx, tx, tenant, a.SensorID, json.RawMessage(`{"connector_id":"`+a.ConnectorID+`"}`))
	if err != nil {
		return false, err
	}
	var health model.HostHealth
	err = tx.QueryRow(ctx, `SELECT health FROM sensors WHERE tenant_id=$1 AND id=$2 AND active`, tenant, sensor).Scan(&health)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return slices.ContainsFunc(health.ResponseConnectors, func(h responseapi.Health) bool {
		return h.ConnectorID == a.ConnectorID && h.ConfigSHA256 == a.ConfigSHA256 && h.Ready(now)
	}), err
}
