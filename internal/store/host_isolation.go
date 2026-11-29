package store

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/decision"
	"github.com/kkx600/StarBeacon/internal/inventory"
	responseapi "github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/triage"
	"github.com/kkx600/StarBeacon/internal/watchlist"
)

func lockInventoryAddresses(ctx context.Context, tx pgx.Tx, tenant string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended($1,0))`, tenant+"/inventory/address-space")
	return err
}

func isolationAsset(ctx context.Context, tx pgx.Tx, tenant string, ref responseapi.AssetRef) (inventory.EDRBinding, responseapi.HostTarget, error) {
	var binding inventory.EDRBinding
	var target responseapi.HostTarget
	if err := lockInventoryAddresses(ctx, tx, tenant); err != nil {
		return binding, target, err
	}
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT data FROM inventory_objects WHERE tenant_id=$1 AND kind='assets' AND id=$2 AND revision=$3 AND active`,
		tenant, ref.AssetID, ref.AssetRevision).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return binding, target, responseapi.ErrHostBinding
	}
	if err != nil {
		return binding, target, err
	}
	var asset inventory.Asset
	if json.Unmarshal(raw, &asset) != nil || !asset.Active || asset.EDR == nil || !asset.EDR.Valid() {
		return binding, target, responseapi.ErrHostBinding
	}
	binding, target = *asset.EDR, asset.HostTarget(ref)
	if !target.Valid() {
		return binding, target, responseapi.ErrHostBinding
	}
	if binding.Protected || asset.Criticality == "critical" {
		return binding, target, watchlist.ErrProtected
	}
	var excluded bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM inventory_objects WHERE tenant_id=$1 AND kind='networks' AND active
		AND data->>'purpose'='excluded' AND EXISTS(SELECT 1 FROM unnest($2::text[]) AS v(ip) WHERE v.ip::inet <<= (data->>'prefix')::cidr))`,
		tenant, target.Addresses).Scan(&excluded)
	if err == nil && excluded {
		err = watchlist.ErrProtected
	}
	return binding, target, err
}

func isolationEvidenceAddresses(evidence triage.Evidence) (string, string) {
	source := decisionFact(evidence, "source.ip")
	if !responseapi.ValidTarget(source) {
		source = ""
	}
	destination := decisionFact(evidence, "destination.ip")
	if !responseapi.ValidTarget(destination) {
		destination = ""
	}
	return source, destination
}

// 终端来源匹配设备和注册代次。网络告警只接受两端地址解析出的唯一当前资产。
func resolveIsolation(ctx context.Context, tx pgx.Tx, tenant string, evidence triage.Evidence) (decision.IsolationBinding, responseapi.HostTarget, error) {
	var binding decision.IsolationBinding
	var target responseapi.HostTarget
	if err := lockInventoryAddresses(ctx, tx, tenant); err != nil {
		return binding, target, err
	}
	const base = `SELECT id,revision,updated_at FROM inventory_objects WHERE tenant_id=$1 AND kind='assets' AND active AND `
	var rows pgx.Rows
	var err error
	if e := evidence.Endpoint; e != nil {
		rows, err = tx.Query(ctx, base+`data ? 'edr' AND data->'edr'->>'device_id'=$2 AND data->'edr'->>'host_id'=$3 ORDER BY id LIMIT 2`, tenant, e.DeviceID, e.HostID)
	} else {
		source, destination := isolationEvidenceAddresses(evidence)
		// 设备告警的地址不代表观测网络流，缺少稳定终端标识时不能走地址回退。
		if decisionFact(evidence, "network.transport") == "" || source == "" && destination == "" {
			return binding, target, responseapi.ErrHostBinding
		}
		rows, err = tx.Query(ctx, base+`(data @> jsonb_build_object('interfaces',jsonb_build_array(jsonb_build_object('ips',jsonb_build_array($2::text))))
			OR data @> jsonb_build_object('interfaces',jsonb_build_array(jsonb_build_object('ips',jsonb_build_array($3::text))))) ORDER BY id LIMIT 2`, tenant, source, destination)
	}
	if err != nil {
		return binding, target, err
	}
	type candidate struct {
		ref     responseapi.AssetRef
		updated time.Time
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (candidate, error) {
		var value candidate
		err := row.Scan(&value.ref.AssetID, &value.ref.AssetRevision, &value.updated)
		return value, err
	})
	if err != nil {
		return binding, target, err
	}
	if len(items) != 1 || items[0].updated.After(evidence.ObservedAt) {
		return binding, target, responseapi.ErrHostBinding
	}
	edr, target, err := isolationAsset(ctx, tx, tenant, items[0].ref)
	if err != nil {
		return binding, target, err
	}
	if evidence.Endpoint != nil && (edr.SensorID != decisionFact(evidence, "sensor.id") || edr.RegistrationID != decisionFact(evidence, "sensor.registration")) {
		return binding, target, responseapi.ErrHostBinding
	}
	return decision.IsolationBinding{AssetRef: target.AssetRef, EDRBinding: edr}, target, nil
}

func checkIsolationProtection(ctx context.Context, tx pgx.Tx, policy decision.Record, evidence triage.Evidence, binding decision.IsolationBinding, target responseapi.HostTarget, now time.Time) (watchlist.ResponseCheck, error) {
	addresses := append([]string{}, target.Addresses...)
	source, destination := isolationEvidenceAddresses(evidence)
	for _, ip := range []string{source, destination} {
		if ip != "" {
			addresses = append(addresses, ip)
		}
	}
	for _, prefix := range policy.Definition.ProtectedPrefixes {
		for _, address := range addresses {
			if netip.MustParsePrefix(prefix).Contains(netip.MustParseAddr(address)) {
				return watchlist.ResponseCheck{}, watchlist.ErrProtected
			}
		}
	}
	sensor, registration := decisionFact(evidence, "sensor.id"), decisionFact(evidence, "sensor.registration")
	targets := responseWatchlistTargets(sensor, registration, addresses)
	if sensor != binding.SensorID || registration != binding.RegistrationID {
		targets = append(targets, responseWatchlistTargets(binding.SensorID, binding.RegistrationID, addresses)...)
	}
	return checkResponseTargets(ctx, tx, policy.TenantID, targets, now)
}

// 按同租户资产和设备终端核对活动租约。回读失败不能清除仍在期限内的原租约。
func requireFreeHostLease(ctx context.Context, tx pgx.Tx, tenant string, action responseapi.Action) error {
	var exists bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sensor_tasks t
		WHERE t.tenant_id=$1 AND t.kind='response.isolate' AND t.expires_at>now()-interval '1 hour'
		AND t.state IN ('queued','delivered','running','succeeded','unknown')
		AND (convert_from(t.command,'UTF8')::jsonb->'payload'->'host'->>'asset_id'=$4
		 OR (convert_from(t.command,'UTF8')::jsonb->'payload'->>'device_id'=$2
		 AND convert_from(t.command,'UTF8')::jsonb->'payload'->'host'->>'host_id'=$3))
		AND (convert_from(t.command,'UTF8')::jsonb->'payload'->>'expires_at')::timestamptz>now()
		AND NOT EXISTS (SELECT 1 FROM sensor_tasks r WHERE r.tenant_id=t.tenant_id AND r.sensor_id=t.sensor_id
		 AND r.registration_id=t.registration_id AND r.kind IN ('response.isolation.read','response.release') AND r.state='succeeded'
		 AND r.receipt->'result'->'observation'->>'lease_id'=t.id AND r.receipt->'result'->'observation'->>'state' IN ('revoked','expired')))`,
		tenant, action.DeviceID, action.Host.HostID, action.Host.AssetID).Scan(&exists)
	if err == nil && exists {
		return ErrConflict
	}
	return err
}
