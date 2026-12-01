package store

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/discovery"
	"github.com/kkx600/StarBeacon/internal/inventory"
	"github.com/kkx600/StarBeacon/internal/model"
	responseapi "github.com/kkx600/StarBeacon/internal/response"
)

var ErrAssetPreserved = errors.New("资产仍关联未关闭案件或活动隔离租约")

type assetClaim struct {
	query discovery.Query
	scope discovery.Scope
}

func (p *Postgres) ClaimAsset(ctx context.Context, u model.Principal, query discovery.Query, scope discovery.Scope, evidence inventory.ClaimEvidence, name, requestID string) (inventory.Record, error) {
	address, _ := netip.ParseAddr(evidence.IP)
	prefix, _ := netip.ParsePrefix(query.Prefix)
	if !evidence.Valid() || scope.Validate(query) != nil || evidence.NetworkID != scope.NetworkID || evidence.NetworkRevision != scope.NetworkRevision ||
		evidence.SensorID != scope.SensorID || evidence.RegistrationID != scope.RegistrationID || !prefix.Contains(address) {
		return inventory.Record{}, discovery.ErrInput
	}
	data, err := json.Marshal(inventory.Asset{Name: name, NetworkDomain: scope.NetworkDomain, Active: true, Lifecycle: inventory.InUse,
		Criticality: "normal", Interfaces: []inventory.Interface{{Name: "观测接口", IPs: []string{evidence.IP}}}, Claim: &evidence})
	if err != nil {
		return inventory.Record{}, err
	}
	return p.saveInventory(ctx, u, "assets", RandomID("obj_"), 0, data, requestID, "claim", &assetClaim{query: query, scope: scope})
}

func (p *Postgres) ChangeAssetLifecycle(ctx context.Context, u model.Principal, id string, expected int64, action, requestID string) (inventory.Record, error) {
	current, err := p.InventoryObject(ctx, u.TenantID, "assets", id)
	if err != nil {
		return inventory.Record{}, err
	}
	if expected <= 0 || expected != current.Revision {
		return inventory.Record{}, ErrConflict
	}
	var asset inventory.Asset
	if err = json.Unmarshal(current.Data, &asset); err != nil {
		return inventory.Record{}, err
	}
	asset.Lifecycle, err = asset.Transition(action)
	if err != nil {
		return inventory.Record{}, err
	}
	asset.Active = asset.Lifecycle != inventory.Retired
	data, err := json.Marshal(asset)
	if err != nil {
		return inventory.Record{}, err
	}
	return p.saveInventory(ctx, u, "assets", id, expected, data, requestID, action, nil)
}

func prepareInventorySave(ctx context.Context, tx pgx.Tx, tenant, kind, id string, saved *inventory.Normalized, previous []byte, claim *assetClaim) error {
	switch kind {
	case "assets":
		var next, prior inventory.Asset
		if err := json.Unmarshal(saved.Data, &next); err != nil {
			return err
		}
		if len(previous) > 0 {
			if err := json.Unmarshal(previous, &prior); err != nil {
				return err
			}
			if next.Claim != nil && (prior.Claim == nil || *next.Claim != *prior.Claim) {
				return ErrConflict
			}
			next.Claim = prior.Claim
			if next.Lifecycle == "" && prior.Active == next.Active {
				next.Lifecycle = prior.Lifecycle
			}
			if prior.Phase() == inventory.Retired && next.Phase() == inventory.Maintenance {
				return inventory.ErrLifecycle
			}
			if prior.Active && !next.Active {
				if err := requireAssetReleased(ctx, tx, tenant, id, prior); err != nil {
					return err
				}
			}
		} else if next.Claim != nil {
			if claim == nil {
				return ErrConflict
			}
			if err := checkAssetClaim(ctx, tx, tenant, next, *claim); err != nil {
				return err
			}
		}
		if err := inventoryBelongsTo(ctx, tx, tenant, next.OrganizationID, next.BusinessID, next.Active); err != nil {
			return err
		}
		data, err := json.Marshal(next)
		saved.Data = data
		return err
	case "groups":
		var group inventory.Group
		if err := json.Unmarshal(saved.Data, &group); err != nil {
			return err
		}
		if group.Rule != nil {
			if err := inventoryBelongsTo(ctx, tx, tenant, group.Rule.OrganizationID, group.Rule.BusinessID, group.Active); err != nil {
				return err
			}
		}
		if !saved.Active || group.Rule != nil {
			return inventoryUnlinked(ctx, tx, `SELECT EXISTS(SELECT 1 FROM inventory_objects WHERE tenant_id=$1 AND group_id=$2 AND active)`, tenant, id)
		}
	case "businesses":
		var entity, prior inventory.Entity
		if err := json.Unmarshal(saved.Data, &entity); err != nil {
			return err
		}
		if len(previous) > 0 {
			if err := json.Unmarshal(previous, &prior); err != nil {
				return err
			}
		}
		if err := inventoryBelongsTo(ctx, tx, tenant, entity.OrganizationID, "", entity.Active); err != nil {
			return err
		}
		if !entity.Active || prior.OrganizationID != "" && prior.OrganizationID != entity.OrganizationID {
			return inventoryUnlinked(ctx, tx, `SELECT EXISTS(SELECT 1 FROM inventory_objects WHERE tenant_id=$1 AND active AND
				((kind='assets' AND data->>'business_id'=$2) OR (kind='groups' AND data->'rule'->>'business_id'=$2)))`, tenant, id)
		}
	case "organizations":
		if !saved.Active {
			return inventoryUnlinked(ctx, tx, `SELECT EXISTS(SELECT 1 FROM inventory_objects WHERE tenant_id=$1 AND active AND
				((kind IN ('assets','businesses') AND data->>'organization_id'=$2) OR (kind='groups' AND data->'rule'->>'organization_id'=$2)))`, tenant, id)
		}
	}
	return nil
}

func inventoryBelongsTo(ctx context.Context, tx pgx.Tx, tenant, organization, business string, requireActive bool) error {
	if organization != "" {
		var active bool
		if err := tx.QueryRow(ctx, `SELECT active FROM inventory_objects WHERE tenant_id=$1 AND kind='organizations' AND id=$2 FOR SHARE`, tenant, organization).Scan(&active); err != nil {
			return err
		}
		if requireActive && !active {
			return ErrConflict
		}
	}
	if business != "" {
		var active bool
		var owner string
		if err := tx.QueryRow(ctx, `SELECT active,data->>'organization_id' FROM inventory_objects WHERE tenant_id=$1 AND kind='businesses' AND id=$2 FOR SHARE`, tenant, business).Scan(&active, &owner); err != nil {
			return err
		}
		if requireActive && !active || organization != "" && owner != organization {
			return ErrConflict
		}
	}
	return nil
}

func inventoryUnlinked(ctx context.Context, tx pgx.Tx, query string, args ...any) error {
	var linked bool
	if err := tx.QueryRow(ctx, query, args...).Scan(&linked); err != nil {
		return err
	}
	if linked {
		return ErrConflict
	}
	return nil
}

func requireAssetReleased(ctx context.Context, tx pgx.Tx, tenant, id string, asset inventory.Asset) error {
	var retained bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM incidents WHERE tenant_id=$1 AND state<>'closed' AND record->'spec'->'asset_ids' ? $2)`, tenant, id).Scan(&retained); err != nil {
		return err
	}
	if retained {
		return ErrAssetPreserved
	}
	action := responseapi.Action{Host: &responseapi.HostTarget{AssetRef: responseapi.AssetRef{AssetID: id}}}
	if asset.EDR != nil {
		action.DeviceID = asset.EDR.DeviceID
		action.Host.HostID = asset.EDR.HostID
	}
	err := requireFreeHostLease(ctx, tx, tenant, action)
	if errors.Is(err, ErrConflict) {
		return ErrAssetPreserved
	}
	return err
}

func checkAssetClaim(ctx context.Context, tx pgx.Tx, tenant string, asset inventory.Asset, claim assetClaim) error {
	current, err := readDiscoveryScope(ctx, tx, tenant, claim.query)
	if err != nil {
		return err
	}
	if current != claim.scope {
		return ErrConflict
	}
	var active bool
	if err := tx.QueryRow(ctx, `SELECT active FROM sensors WHERE tenant_id=$1 AND id=$2 AND registration_id=$3 FOR SHARE`, tenant, current.SensorID, current.RegistrationID).Scan(&active); err != nil {
		return err
	}
	if !active {
		return ErrConflict
	}
	if err := inventoryUnlinked(ctx, tx, `SELECT EXISTS(SELECT 1 FROM ingest_sources WHERE tenant_id=$1 AND sensor_id=$2 AND registration_id=$3
		AND kind='eve' AND verified_at IS NOT NULL AND network_domain<>$4)`, tenant, current.SensorID, current.RegistrationID, current.NetworkDomain); err != nil {
		return err
	}
	return inventoryUnlinked(ctx, tx, `SELECT EXISTS(SELECT 1 FROM inventory_objects a,
		LATERAL jsonb_array_elements(a.data->'interfaces') i
		WHERE a.tenant_id=$1 AND a.kind='assets' AND a.active AND a.data->>'network_domain'=$2 AND i->'ips' ? $3)`,
		tenant, current.NetworkDomain, asset.Claim.IP)
}
