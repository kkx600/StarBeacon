package store

import (
	"context"
	"maps"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/discovery"
	"github.com/kkx600/StarBeacon/internal/model"
)

// 期间内停用、转组、调整重要性的资产均按事发时修订归属；受限账号还须持有当前静态组权限。
func impactHistory(ctx context.Context, tx pgx.Tx, u model.Principal, w analytics.Window) error {
	var missing bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM inventory_objects o WHERE o.tenant_id=$1 AND o.kind='assets'
	 AND greatest(o.created_at,$2)<least(o.updated_at,$3)
	 AND ($4='' OR (o.active AND o.group_id=$4 AND EXISTS(SELECT 1 FROM inventory_objects g WHERE g.tenant_id=$1 AND g.kind='groups' AND g.id=$4 AND g.active AND NOT(g.data ? 'rule'))))
	 AND NOT coalesce((SELECT range_agg(tstzrange(h.valid_from,`+inventoryRevisionEnd+`,'[)')) @>
	    tstzrange(greatest(o.created_at,$2),least(o.updated_at,$3),'[)') `+inventoryHistoryNeighbors+`
	    WHERE h.tenant_id=$1 AND h.kind='assets' AND h.id=o.id AND h.valid_from<$3 AND `+inventoryRevisionEnd+`>$2 AND h.expires_at>now()),false))`, u.TenantID, riskDBCutoff(w.Start), riskDBCutoff(w.End), u.AssetScope()).Scan(&missing)
	if err != nil {
		return err
	}
	if missing {
		return ErrCoverageHistory
	}
	return nil
}

func impactSourceFilter(assets []*riskAsset, c riskCatalog) []coverageDSL {
	domains := map[string]map[string]bool{}
	type binding struct{ sensor, registration, plugin string }
	devices := map[binding]bool{}
	for _, a := range assets {
		if domains[a.NetworkDomain] == nil {
			domains[a.NetworkDomain] = map[string]bool{}
		}
		for _, iface := range a.Interfaces {
			for _, ip := range iface.IPs {
				if discovery.EligibleAddress(ip) {
					domains[a.NetworkDomain][ip] = true
				}
			}
		}
		if e := a.EDR; e != nil && e.Valid() {
			devices[binding{e.SensorID, e.RegistrationID, e.ConnectorID}] = true
		}
	}
	var filters []coverageDSL
	for domain, addresses := range domains {
		if len(addresses) == 0 || len(c.sources[domain]) == 0 {
			continue
		}
		var sources []coverageDSL
		for _, s := range c.sources[domain] {
			sources = append(sources, coverageAll(coverageTerm("sensor_id", s.Sensor), coverageTerm("sensor_registration_id", s.Registration),
				coverageDSL{"range": coverageDSL{"@timestamp": coverageDSL{"gte": s.Since, "lt": s.Until}}}))
		}
		// 旧写入可能未投影地址。只在已登记的镜像来源内回读这些原文。
		ips := slices.Sorted(maps.Keys(addresses))
		choices := []coverageDSL{{"bool": coverageDSL{"must_not": []coverageDSL{{"exists": coverageDSL{"field": "source.ip"}}, {"exists": coverageDSL{"field": "destination.ip"}}}}}}
		for chunk := range slices.Chunk(ips, 8192) {
			choices = append(choices, coverageDSL{"terms": coverageDSL{"source.ip": chunk}}, coverageDSL{"terms": coverageDSL{"destination.ip": chunk}})
		}
		filters = append(filters, coverageAll(coverageTerm("event.dataset", "suricata.eve"), coverageAny(sources), coverageAny(choices)))
	}
	for b := range devices {
		filters = append(filters, coverageAll(coverageTerm("sensor_id", b.sensor), coverageTerm("sensor_registration_id", b.registration), coverageTerm("source_generation_id", b.plugin)))
	}
	return filters
}

func eligibleImpact(a *riskAsset) *riskAsset {
	if a.Criticality == "critical" {
		return a
	}
	return nil
}

func (p *Postgres) AssetImpact(ctx context.Context, es *Elasticsearch, u model.Principal, q analytics.ImpactQuery) (analytics.ImpactPage, error) {
	var page analytics.ImpactPage
	if !u.HasAccess(model.ObserveAccess) {
		return page, model.ErrUnauthenticated
	}
	err := p.tenantTx(ctx, u.TenantID, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, u, false, model.ErrUnauthenticated); err != nil {
			return err
		}
		confirmed, related, without, err := criticalAssetImpact(ctx, tx, es, u, q.CoverageQuery)
		if err != nil {
			return err
		}
		scope := analytics.CoverageScope{Tenant: u.TenantID, Group: u.AssetScope(), Organization: q.OrganizationID, Domain: q.NetworkDomain}
		page = analytics.ImpactResults(q, scope, confirmed, related, without)
		if q.Snapshot != "" && q.Snapshot != page.Snapshot {
			return ErrConflict
		}
		return nil
	})
	return page, err
}

// 子公司首页和集团计数依据同一期间的资产登记和独立证据，各按资产编号去重。
func criticalAssetImpact(ctx context.Context, tx pgx.Tx, es *Elasticsearch, reader model.Principal, q analytics.CoverageQuery) (confirmed, related []analytics.ImpactRow, without int, err error) {
	if err := impactHistory(ctx, tx, reader, q.Window); err != nil {
		return nil, nil, 0, err
	}
	rq := analytics.RiskQuery{CoverageQuery: q}
	var versions []*riskAsset
	cohort := map[string]bool{}
	c, err := loadRiskAssetHistory(ctx, tx, reader.TenantID, rq, q.Start, func(a *riskAsset) {
		if a.inScope(reader.AssetScope(), rq) && eligibleImpact(a) != nil {
			versions = append(versions, a)
			cohort[a.id] = true
		}
	})
	if err != nil {
		return nil, nil, 0, err
	}
	rows := newImpactRows()
	if err := rows.collect(ctx, tx, es, reader, rq, c, versions, eligibleImpact); err != nil {
		return nil, nil, 0, err
	}
	confirmed, related = rows.distinct()
	return confirmed, related, len(cohort) - len(confirmed) - len(related), nil
}

func (rows *impactRows) collect(ctx context.Context, tx pgx.Tx, es *Elasticsearch, u model.Principal, q analytics.RiskQuery, c riskCatalog, versions []*riskAsset, selectAsset func(*riskAsset) *riskAsset) error {
	filters := impactSourceFilter(versions, c)
	if len(filters) == 0 {
		return nil
	}
	if es == nil {
		return analytics.ErrIncomplete
	}
	// 事发时间决定归属日期，生成时可见的研判和交付记录决定本次能核实哪些影响。
	var knownAt time.Time
	if err := tx.QueryRow(ctx, `SELECT transaction_timestamp()`).Scan(&knownAt); err != nil {
		return err
	}
	facts := map[string]*riskFact{}
	flush := func() error {
		if len(facts) == 0 {
			return nil
		}
		if err := loadRiskReviews(ctx, tx, u.TenantID, knownAt, facts, slices.Collect(maps.Keys(facts))); err != nil {
			return err
		}
		for _, f := range facts {
			rows.observe(f, c)
		}
		clear(facts)
		return nil
	}
	before := func(field string) coverageDSL {
		return coverageDSL{"range": coverageDSL{field: coverageDSL{"lt": knownAt}}}
	}
	query := model.SearchRequest{Start: q.Start, End: q.End}
	_, err := es.scanEventPIT(ctx, u.TenantID, "alerts", query, []string{"alert"}, []any{coverageAny(filters), before("received_at"), before("observed_at")}, 0, func(ctx context.Context) error { return ctx.Err() }, func(indexed model.Alert) error {
		d, ok := riskOriginal(indexed, impactAlertRef(indexed), u.TenantID, knownAt)
		if !ok {
			// 只有能归属于当前范围的损坏记录才改变该读者的结果。
			projected := c.associateAt(indexed, u.AssetScope(), q, selectAsset)
			if rows.groups != nil {
				rows.incomplete = true
				for _, a := range projected.assets {
					if group := rows.assetGroup(a); group != nil {
						group.incomplete = true
					}
				}
				return nil
			}
			if u.AssetScope() == "" && q.NetworkDomain == "" && q.OrganizationID == "" || len(projected.assets) > 0 {
				return analytics.ErrIncomplete
			}
			return nil
		}
		a := c.associateAt(d, u.AssetScope(), q, selectAsset)
		if len(a.assets) > 0 {
			facts[d.EventID] = &riskFact{doc: d, association: a}
			if len(facts) >= 32 {
				return flush()
			}
		}
		return nil
	}, true)
	if err != nil {
		return err
	}
	if err := flush(); err != nil {
		return err
	}
	if err := rows.relatedReviews(ctx, tx, es, u, q, knownAt); err != nil {
		return err
	}
	for _, f := range rows.reviewed {
		rows.confirm(f)
	}
	return nil
}
