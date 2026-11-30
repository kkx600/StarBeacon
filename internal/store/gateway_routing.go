package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/gatewayblock"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/transport"
)

const gatewayExecutorCondition = `COALESCE(executor->>'sensor_id',sensor_id)=$2 AND COALESCE(executor->>'registration_id',registration_id)=$3`

func (r gatewayEvidence) executionSensor(tenant string) transport.SensorIdentity {
	sensor, registration := r.ExecutionRegistration()
	return transport.SensorIdentity{TenantID: tenant, SensorID: sensor, RegistrationID: registration}
}

func gatewayHeartbeatFresh(now time.Time, seen *time.Time) bool {
	return seen != nil && now.Sub(*seen) <= 35*time.Second && !seen.After(now.Add(2*time.Second))
}

func managedGatewayMatches(target gatewayblock.ExecutorBinding, h model.HostHealth) bool {
	// 专用网关心跳表明阻断已启用。撤销能力另从已登记的任务能力核对。
	return h.GatewayBlock != nil && h.GatewayBlock.Observation && h.GatewayBlock.ConfigSHA256 == target.ConfigSHA256 &&
		slices.Contains(h.TaskCapabilities, gatewayblock.RevokeKind)
}

func checkManagedGateway(ctx context.Context, tx pgx.Tx, tenant string, target gatewayblock.ExecutorBinding, now time.Time) error {
	var raw []byte
	var seen *time.Time
	err := tx.QueryRow(ctx, `SELECT health,last_seen FROM sensors WHERE tenant_id=$1 AND id=$2 AND registration_id=$3 AND active FOR SHARE`,
		tenant, target.SensorID, target.RegistrationID).Scan(&raw, &seen)
	if errors.Is(err, pgx.ErrNoRows) {
		return gatewayblock.ErrIneligible
	}
	if err != nil {
		return err
	}
	var h model.HostHealth
	if !gatewayHeartbeatFresh(now, seen) || json.Unmarshal(raw, &h) != nil || !gatewayHeartbeatFresh(now, &h.ObservedAt) ||
		!gatewayblock.ValidDigest(h.CommandSignerSHA256) || !managedGatewayMatches(target, h) {
		return gatewayblock.ErrIneligible
	}
	return nil
}

// 观测端和执行端分离时，签名前重读原观测注册，并在事务内防止停用或换代。
func checkGatewayRoute(ctx context.Context, tx pgx.Tx, tenant string, r gatewayEvidence, d gatewayblock.Definition,
	health model.HostHealth, now time.Time) (string, error) {
	if r.Executor == nil && d.Executor == nil {
		return "", nil
	}
	if r.Executor == nil || d.Executor == nil || *r.Executor != *d.Executor {
		return "policy_changed", nil
	}
	if !managedGatewayMatches(*r.Executor, health) {
		return "executor_changed", nil
	}
	var seen *time.Time
	err := tx.QueryRow(ctx, `SELECT last_seen FROM sensors WHERE tenant_id=$1 AND id=$2 AND registration_id=$3 AND active FOR SHARE`,
		tenant, r.SensorID, r.RegistrationID).Scan(&seen)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !gatewayHeartbeatFresh(now, seen) {
		return "mirror_observer_inactive", nil
	}
	return "", err
}
