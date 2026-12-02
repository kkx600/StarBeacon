package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/governance"
)

type AssetObservationScope struct {
	Sensor, Registration string
	Since                time.Time
	Addresses            []string
}

func (p *Postgres) AssetObservationScope(ctx context.Context, tenant, group string) ([]AssetObservationScope, error) {
	if !contract.ValidID(group) {
		return nil, governance.ErrInput
	}
	var result []AssetObservationScope
	err := p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `WITH permitted AS (
		 SELECT asset.data->>'network_domain' AS domain,ip.address FROM inventory_objects asset
		 JOIN inventory_objects g ON g.tenant_id=asset.tenant_id AND g.kind='groups' AND g.id=asset.group_id
		 CROSS JOIN LATERAL jsonb_array_elements(asset.data->'interfaces') iface
		 CROSS JOIN LATERAL jsonb_array_elements_text(iface->'ips') ip(address)
		 WHERE asset.tenant_id=$1 AND asset.kind='assets' AND asset.active AND g.id=$2 AND g.active AND NOT(g.data ? 'rule')
		 )
		 SELECT s.sensor_id,s.registration_id,s.verified_at,array_agg(DISTINCT p.address ORDER BY p.address)
		 FROM permitted p JOIN ingest_sources s ON s.tenant_id=$1 AND s.network_domain=p.domain
		 JOIN sensors probe ON probe.tenant_id=s.tenant_id AND probe.id=s.sensor_id AND probe.registration_id=s.registration_id
		 WHERE s.kind='eve' AND s.source_key='default' AND s.state='active' AND s.verified_at IS NOT NULL AND probe.active
		 GROUP BY s.sensor_id,s.registration_id,s.verified_at ORDER BY s.sensor_id,s.registration_id LIMIT 513`, tenant, group)
		if err != nil {
			return err
		}
		result, err = pgx.CollectRows(rows, pgx.RowToStructByPos[AssetObservationScope])
		if err == nil && len(result) > 512 {
			return governance.ErrInput
		}
		return err
	})
	return result, err
}

func assetObservationFilter(scope []AssetObservationScope) map[string]any {
	var choices []any
	for _, source := range scope {
		endpoints := []any{map[string]any{"terms": map[string][]string{"source.ip": source.Addresses}},
			map[string]any{"terms": map[string][]string{"destination.ip": source.Addresses}}}
		choices = append(choices, map[string]any{"bool": map[string]any{"filter": []any{
			map[string]any{"term": map[string]string{"sensor_id": source.Sensor}},
			map[string]any{"term": map[string]string{"sensor_registration_id": source.Registration}},
			map[string]any{"range": map[string]any{"received_at": map[string]time.Time{"gte": source.Since}}},
			map[string]any{"bool": map[string]any{"should": endpoints, "minimum_should_match": 1}},
		}}})
	}
	if len(choices) == 0 {
		return map[string]any{"match_none": map[string]any{}}
	}
	return map[string]any{"bool": map[string]any{"filter": map[string]any{"term": map[string]string{"event.dataset": "suricata.eve"}},
		"should": choices, "minimum_should_match": 1}}
}
