package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/discovery"
	"github.com/kkx600/StarBeacon/internal/model"
)

// 每个修订仅在能核实的有效期内使用。窗口结束边界上的变更归入下一窗口。
const coverageVersions = `SELECT id,data,tstzrange(greatest(updated_at,$2),$3,'[)') AS period
 FROM inventory_objects WHERE tenant_id=$1 AND kind='assets' AND active AND updated_at<$3
 UNION ALL SELECT h.id,h.data,tstzrange(greatest(h.valid_from,$2),least(` + inventoryRevisionEnd + `,$3),'[)')` + inventoryHistoryNeighbors + `
 WHERE h.tenant_id=$1 AND h.kind='assets' AND h.active AND h.valid_from<$3 AND ` + inventoryRevisionEnd + `>$2 AND h.expires_at>now()`

var ErrCoverageHistory = errors.New("登记历史不足，无法核实窗口结束时的在用资产总数，请选择较近的时间窗")

type coverageSpan struct{ Start, End time.Time }
type addressSpan struct {
	coverageSpan
	Address string
}
type coverageMember struct {
	Asset            analytics.CoverageAsset
	Periods          []coverageSpan
	Addresses        []addressSpan
	IdentityComplete bool
}
type coverageSource struct {
	Sensor, Registration string
	Since, Until         time.Time
}
type CoveragePlan struct {
	Members []coverageMember
	Sources map[string][]coverageSource
}

// 在同一数据库快照读取分母、历史地址与镜像来源。冲突对照包含同域其他组的地址，响应只含授权资产。
func (p *Postgres) CoverageInventory(ctx context.Context, u model.Principal, q analytics.CoverageQuery) (CoveragePlan, error) {
	var plan CoveragePlan
	err := p.tenantTx(ctx, u.TenantID, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		return coverageInventoryTx(ctx, tx, u, q, &plan)
	})
	return plan, err
}

func coverageInventoryTx(ctx context.Context, tx pgx.Tx, u model.Principal, q analytics.CoverageQuery, plan *CoveragePlan) error {
	plan.Sources = map[string][]coverageSource{}
	// 较短的历史留存可能使整个分母未知。已失去当前授权的资产不会影响受限账号的结果。
	var missing bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM inventory_objects o
	 WHERE o.tenant_id=$1 AND o.kind='assets' AND o.created_at<$2 AND o.updated_at>=$2
	 AND ($3='' OR (o.active AND o.group_id=$3 AND EXISTS(SELECT 1 FROM inventory_objects g
	  WHERE g.tenant_id=$1 AND g.kind='groups' AND g.id=$3 AND g.active AND NOT(g.data ? 'rule'))))
	 AND NOT EXISTS(SELECT 1 `+inventoryHistoryNeighbors+` WHERE h.tenant_id=$1 AND h.kind='assets'
	  AND h.id=o.id AND h.valid_from<$2 AND `+inventoryRevisionEnd+`>=$2 AND h.expires_at>now()))`, u.TenantID, q.End, u.AssetScope()).Scan(&missing); err != nil {
		return err
	}
	if missing {
		return ErrCoverageHistory
	}
	rows, err := tx.Query(ctx, `WITH versions AS MATERIALIZED (`+coverageVersions+`),
	cohort AS (SELECT v.id,v.data->>'name' AS name,coalesce(v.data->>'organization_id','') AS org,v.data->>'network_domain' AS domain
	 FROM versions v WHERE upper(v.period)=$3 AND coalesce(nullif(v.data->>'lifecycle',''),'in_use')='in_use'
	 AND ($4='' OR (v.data->>'group_id'=$4 AND EXISTS(SELECT 1 FROM inventory_objects c JOIN inventory_objects g
	   ON g.tenant_id=c.tenant_id AND g.kind='groups' AND g.id=c.group_id AND g.active AND NOT(g.data ? 'rule')
	   WHERE c.tenant_id=$1 AND c.kind='assets' AND c.id=v.id AND c.active AND c.group_id=$4)))
	 AND ($5='' OR v.data->>'organization_id'=$5) AND ($6='' OR v.data->>'network_domain'=$6)),
	memberships AS (SELECT c.*,v.period FROM cohort c JOIN versions v ON v.id=c.id AND v.data->>'network_domain'=c.domain
	 WHERE coalesce(nullif(v.data->>'lifecycle',''),'in_use')='in_use' AND ($4='' OR v.data->>'group_id'=$4) AND ($5='' OR v.data->>'organization_id'=$5)),
	addresses AS MATERIALIZED (SELECT DISTINCT v.id,v.data->>'network_domain' AS domain,v.period,ip.value AS ip
	 FROM versions v CROSS JOIN LATERAL jsonb_array_elements(v.data->'interfaces') i
	 CROSS JOIN LATERAL jsonb_array_elements_text(i->'ips') ip(value)
	 WHERE v.data->>'network_domain' IN (SELECT domain FROM cohort)),
	ownership AS (SELECT a.id,a.period,a.ip,tstzmultirange(a.period)-coalesce(range_agg(b.period) FILTER(WHERE b.id IS NOT NULL),'{}'::tstzmultirange) AS unique_times
	 FROM addresses a JOIN cohort c ON c.id=a.id AND c.domain=a.domain
	 LEFT JOIN addresses b ON b.domain=a.domain AND b.ip=a.ip AND b.id<>a.id AND b.period && a.period
	 GROUP BY a.id,a.period,a.ip)
	SELECT m.id,m.name,m.org,m.domain,lower(m.period),upper(m.period),o.ip,lower(t.span),upper(t.span),
	  coalesce(o.unique_times @> m.period,false)
	FROM memberships m LEFT JOIN ownership o ON m.id=o.id AND m.period=o.period
	LEFT JOIN LATERAL unnest(o.unique_times) t(span) ON true
	ORDER BY m.id,lower(m.period),o.ip,lower(t.span)`, u.TenantID, q.Start, q.End, u.AssetScope(), q.OrganizationID, q.NetworkDomain)
	if err != nil {
		return err
	}
	defer rows.Close()
	domains := map[string]bool{}
	for rows.Next() {
		var a analytics.CoverageAsset
		var period coverageSpan
		var ip *string
		var start, end *time.Time
		var unique bool
		if err := rows.Scan(&a.ID, &a.Name, &a.OrganizationID, &a.Domain, &period.Start, &period.End, &ip, &start, &end, &unique); err != nil {
			return err
		}
		n := len(plan.Members)
		if n == 0 || plan.Members[n-1].Asset.ID != a.ID {
			plan.Members = append(plan.Members, coverageMember{Asset: a, IdentityComplete: period.Start.Equal(q.Start)})
			domains[a.Domain] = true
		}
		m := &plan.Members[len(plan.Members)-1]
		if n := len(m.Periods); n == 0 || !m.Periods[n-1].Start.Equal(period.Start) {
			if n > 0 && !m.Periods[n-1].End.Equal(period.Start) {
				m.IdentityComplete = false
			}
			m.Periods = append(m.Periods, period)
		}
		usable := ip != nil && discovery.EligibleAddress(*ip)
		m.IdentityComplete = m.IdentityComplete && unique && usable
		if usable && start != nil && end != nil {
			m.Addresses = append(m.Addresses, addressSpan{coverageSpan{*start, *end}, *ip})
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(domains) == 0 {
		return nil
	}
	names := make([]string, 0, len(domains))
	for domain := range domains {
		names = append(names, domain)
	}
	return loadCoverageSources(ctx, tx, u.TenantID, names, q.Window, plan.Sources)
}

func loadCoverageSources(ctx context.Context, tx pgx.Tx, tenant string, names []string, window analytics.Window, byDomain map[string][]coverageSource) error {
	// 登记的来源绑定不可变。停用或重新注册后的历史流，仍能依据当时的启用与暂停回执核实。
	sources, err := tx.Query(ctx, `WITH sources AS (
	 SELECT id,network_domain,sensor_id,registration_id,state,verified_at FROM ingest_sources
	 WHERE tenant_id=$1 AND kind='eve' AND source_key='default' AND network_domain=ANY($2) AND verified_at IS NOT NULL),
	 changes AS (SELECT a.object_id,a.action,a.created_at,
	   lead(a.action) OVER timeline AS next_action,lead(a.created_at) OVER timeline AS next_at
	   FROM operation_audits a JOIN sources s ON s.id=a.object_id WHERE a.tenant_id=$1
	   AND a.action IN ('data_source.activate','data_source.pause') AND a.expires_at>now()
	   WINDOW timeline AS (PARTITION BY a.object_id ORDER BY a.created_at,a.id)),
	 intervals AS (
	   SELECT object_id AS id,created_at AS since,next_at AS until FROM changes
	   WHERE action='data_source.activate' AND next_action='data_source.pause'
	   UNION ALL SELECT s.id,s.verified_at,CASE WHEN s.state='active' THEN $3::timestamptz
	     WHEN s.state='paused' THEN (SELECT min(c.created_at) FROM changes c WHERE c.object_id=s.id AND c.action='data_source.pause' AND c.created_at>=s.verified_at) END FROM sources s),
	 periods AS (SELECT id,range_agg(tstzrange(since,least(until,$3),'[)')) AS spans
	   FROM intervals WHERE since<$3 AND until>$4 AND until>since GROUP BY id)
	 SELECT s.network_domain,s.sensor_id,s.registration_id,lower(t.span),upper(t.span)
	 FROM sources s JOIN periods p USING(id) CROSS JOIN LATERAL unnest(p.spans) t(span)
	 ORDER BY s.network_domain,s.sensor_id,s.registration_id,lower(t.span)`, tenant, names, window.End, window.Start)
	if err != nil {
		return err
	}
	defer sources.Close()
	for sources.Next() {
		var domain string
		var source coverageSource
		if err := sources.Scan(&domain, &source.Sensor, &source.Registration, &source.Since, &source.Until); err != nil {
			return err
		}
		byDomain[domain] = append(byDomain[domain], source)
	}
	return sources.Err()
}
