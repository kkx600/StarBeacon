package store

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/assessment"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/intelligence"
	"github.com/kkx600/StarBeacon/internal/model"
)

const intelVersionColumns = `v.source_id,v.upstream_id,v.version,v.kind,v.value,v.direction,v.state,v.valid_from,v.valid_until`

// 两个分支分别使用原值和重新解释的标签索引。版本何时参与匹配仍由成员修订决定。
const intelResolvedVersions = `(SELECT tenant_id,source_id,upstream_id,version,kind,value,direction,state,valid_from,valid_until,network
 FROM intelligence_versions WHERE tenant_id=$1 AND reparsed_suffix IS NULL
 UNION ALL
 SELECT tenant_id,source_id,upstream_id,version,'domain_suffix'::text AS kind,reparsed_suffix AS value,direction,
  'active'::text AS state,valid_from,valid_until,network FROM intelligence_versions WHERE tenant_id=$1 AND reparsed_suffix IS NOT NULL)`
const intelActiveMembership = `m.tenant_id=v.tenant_id AND m.source_id=v.source_id AND m.upstream_id=v.upstream_id AND m.version=v.version AND m.retired IS NULL`
const intelCurrentState = `CASE WHEN s.state='withdrawn' OR v.state='withdrawn' THEN 'withdrawn'
 WHEN v.state='unsupported' THEN 'unsupported' WHEN m.admitted IS NULL THEN 'withdrawn'
 WHEN s.state='paused' THEN 'paused' WHEN v.valid_until<=now() THEN 'expired'
 WHEN v.valid_from>now() THEN 'pending' ELSE 'active' END`

func readIntelIndicator(row intelScanner, extra ...any) (out intelligence.Indicator, err error) {
	args := []any{&out.SourceID, &out.UpstreamID, &out.Version.Version, &out.Kind, &out.Value, &out.Direction, &out.State, &out.ValidFrom, &out.ValidUntil}
	err = row.Scan(append(args, extra...)...)
	return out, err
}

func (p *Postgres) IntelIndicators(ctx context.Context, user model.Principal, q intelligence.Query) (intelligence.Page[intelligence.Indicator], error) {
	return intelPage(ctx, p, user, q, `FROM (
	 SELECT DISTINCT ON(source_id,upstream_id) * FROM `+intelResolvedVersions+` resolved
	 WHERE tenant_id=$1 AND ($2='' OR source_id=$2) ORDER BY source_id,upstream_id,version DESC
	) v JOIN intelligence_sources s ON s.tenant_id=$1 AND s.id=v.source_id
	 LEFT JOIN intelligence_memberships m ON `+intelActiveMembership, intelVersionColumns+","+intelCurrentState,
		"v.source_id,v.upstream_id", func(row intelScanner) (intelligence.Indicator, error) {
			var current string
			out, err := readIntelIndicator(row, &current)
			out.CurrentState = current
			return out, err
		})
}

func (p *Postgres) IntelHits(ctx context.Context, user model.Principal, q intelligence.Query) (intelligence.Page[intelligence.Hit], error) {
	scope := `FROM intelligence_hits h JOIN ` + intelResolvedVersions + ` v ON v.tenant_id=$1 AND v.source_id=h.source_id AND v.upstream_id=h.upstream_id AND v.version=h.version
	 JOIN intelligence_sources s ON s.tenant_id=$1 AND s.id=h.source_id
	 LEFT JOIN intelligence_memberships m ON ` + intelActiveMembership + `
	 LEFT JOIN incident_alert_links l ON l.tenant_id=$1 AND l.event_id=h.event_id AND l.raw_sha256=h.raw_sha256
	 WHERE h.tenant_id=$1 AND h.expires_at>now() AND ($2='' OR h.source_id=$2) AND `
	origin := `h.origin_id=''`
	if q.JobID != "" {
		origin = `h.origin_id=$3`
	}
	return intelPage(ctx, p, user, q, scope+origin, `h.record,COALESCE(l.incident_id,''),`+intelCurrentState,
		"h.observed_at DESC,h.id", func(row intelScanner) (out intelligence.Hit, err error) {
			var raw []byte
			var incident, current string
			if err := row.Scan(&raw, &incident, &current); err != nil {
				return out, err
			}
			err = json.Unmarshal(raw, &out)
			out.CaseID, out.CurrentState = incident, current
			return out, err
		})
}

func (p *Postgres) IntelGap(ctx context.Context, user model.Principal) (out *time.Time, err error) {
	if user.Role != "admin" {
		return nil, model.ErrUnauthenticated
	}
	err = p.TenantTx(ctx, user.TenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT max(latest_at) FROM intelligence_gaps WHERE tenant_id=$1 AND expires_at>now()`, user.TenantID).Scan(&out)
	})
	return out, err
}

// RecordIntelHits 在索引成功后登记观察证据，按租户锁把有效版本和命中固定在同一事务。
func (p *Postgres) RecordIntelHits(ctx context.Context, tenant, dataset string, docs []model.Alert) error {
	if len(docs) == 0 {
		return nil
	}
	if !contract.ValidID(tenant) || len(docs) > contract.MaxBatchRecords || dataset != "alerts" && dataset != "context" {
		return intelligence.ErrInput
	}
	return p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout='3s'; SET LOCAL statement_timeout='8s'`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended($1,0))`, tenant+"/intelligence"); err != nil {
			return err
		}
		var active bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM intelligence_sources WHERE tenant_id=$1 AND state='active')`, tenant).Scan(&active); err != nil || !active {
			return err
		}
		observations := make([][]intelligence.Observed, len(docs))
		for i, doc := range docs {
			if doc.TenantID != tenant || !contract.ValidID(doc.EventID) || !assessment.ValidDigest(doc.RawSHA256) || (doc.Event.Kind == "alert") != (dataset == "alerts") {
				return intelligence.ErrInput
			}
			observations[i] = intelligence.Observations(doc)
		}
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		matcher, err := loadIntelCandidates(ctx, tx, tenant, docs, observations, nil, now)
		if err != nil {
			return err
		}
		hits := []intelligence.HitCandidate{}
		incomplete := false
		for i, doc := range docs {
			found, limited := matcher.Match(doc, dataset, observations[i], &now)
			incomplete = incomplete || limited
			if len(hits)+len(found) > 2048 {
				hits = append(hits, found[:2048-len(hits)]...)
				incomplete = true
				break
			}
			hits = append(hits, found...)
		}
		if err := insertIntelHits(ctx, tx, tenant, "", hits); err != nil {
			return err
		}
		if incomplete {
			_, err = tx.Exec(ctx, `INSERT INTO intelligence_gaps(tenant_id,day,latest_at,expires_at)
			 VALUES($1,($2::timestamptz AT TIME ZONE 'UTC')::date,$2,$2::timestamptz+interval '180 days')
			 ON CONFLICT(tenant_id,day) DO UPDATE SET latest_at=GREATEST(intelligence_gaps.latest_at,EXCLUDED.latest_at)`, tenant, now)
		}
		return err
	})
}

// 按一批实际观测取候选。每个观测先核对版本、有效期和方向，再多取一条以识别命中超限。
func loadIntelCandidates(ctx context.Context, tx pgx.Tx, tenant string, docs []model.Alert, observed [][]intelligence.Observed, snapshot map[string]int64, now time.Time) (intelligence.Matcher, error) {
	kinds, values, directions := []string{}, []string{}, []string{}
	var parents []string
	var observedAt, receivedAt []time.Time
	for i, entries := range observed {
		for _, o := range entries {
			kinds = append(kinds, o.Kind)
			values = append(values, o.Value)
			directions = append(directions, o.Direction)
			var suffixes string
			if o.Kind == "domain" {
				// 规范域名只含 ASCII 标签和点，空格可以分隔长短不同的父域列表。
				suffixes = strings.Join(intelligence.DomainParents(o.Value), " ")
			}
			parents = append(parents, suffixes)
			observedAt = append(observedAt, docs[i].ObservedAt)
			receivedAt = append(receivedAt, docs[i].ReceivedAt)
		}
	}
	if len(kinds) == 0 {
		return intelligence.Matcher{}, nil
	}
	var scope any = now
	qualification := `m.retired IS NULL AND s.state='active' AND GREATEST(m.admitted_at,s.active_since)<=o.received_at
		AND v.valid_from<=$7::timestamptz AND (v.valid_until IS NULL OR $7::timestamptz<v.valid_until)`
	if snapshot != nil {
		encoded, err := json.Marshal(snapshot)
		if err != nil {
			return intelligence.Matcher{}, err
		}
		scope = encoded
		qualification = `m.admitted<=($7::jsonb->>m.source_id)::bigint AND (m.retired IS NULL OR m.retired>($7::jsonb->>m.source_id)::bigint)`
	}
	rows, err := tx.Query(ctx, `WITH observations AS (
		SELECT DISTINCT * FROM unnest($2::text[],$3::text[],$4::text[],$5::timestamptz[],$6::timestamptz[],$9::text[]) a(kind,value,direction,observed_at,received_at,parents)
	) SELECT DISTINCT ON (v.source_id,v.upstream_id,v.version) `+intelVersionColumns+`,v.admitted_at
	FROM observations o CROSS JOIN LATERAL (
		SELECT `+intelVersionColumns+`,GREATEST(m.admitted_at,s.active_since) AS admitted_at
		FROM `+intelResolvedVersions+` v JOIN intelligence_memberships m ON m.tenant_id=$1 AND m.source_id=v.source_id
			AND m.upstream_id=v.upstream_id AND m.version=v.version
		JOIN intelligence_sources s ON s.tenant_id=$1 AND s.id=v.source_id
		WHERE v.tenant_id=$1 AND v.state='active' AND (
			(v.kind<>'cidr' AND v.kind=o.kind AND v.value=o.value) OR
			(v.kind='domain_suffix' AND o.kind='domain' AND v.value=ANY(string_to_array(o.parents,' '))) OR
			(v.kind='cidr' AND v.network >>= CASE WHEN o.kind='ip' THEN o.value::inet END))
		AND (v.direction='' OR v.direction=o.direction)
		AND v.valid_from<=o.observed_at AND (v.valid_until IS NULL OR o.observed_at<v.valid_until) AND `+qualification+`
		ORDER BY (v.kind='cidr'),v.source_id,v.upstream_id,v.version LIMIT $8
	) v ORDER BY v.source_id,v.upstream_id,v.version`, tenant, kinds, values, directions, observedAt, receivedAt, scope, intelligence.MaxEventHits+1, parents)
	if err != nil {
		return intelligence.Matcher{}, err
	}
	defer rows.Close()
	var found []intelligence.Indicator
	for rows.Next() {
		var admitted time.Time
		item, err := readIntelIndicator(rows, &admitted)
		if err != nil {
			return intelligence.Matcher{}, err
		}
		item.AdmittedAt = admitted
		found = append(found, item)
	}
	return intelligence.NewMatcher(found), rows.Err()
}

func insertIntelHits(ctx context.Context, tx pgx.Tx, tenant, origin string, hits []intelligence.HitCandidate) error {
	if len(hits) == 0 {
		return nil
	}
	assets, err := intelAssetEvidence(ctx, tx, tenant, hits)
	if err != nil {
		return err
	}
	var batch pgx.Batch
	for _, candidate := range hits {
		hit := candidate.Hit
		if proven := assets[hit.EventID]; len(proven) != 0 {
			hit.Assets = proven
		}
		body, _ := json.Marshal(hit)
		category := hit.Dataset
		if category == "context" {
			category = "network"
		}
		batch.Queue(`INSERT INTO intelligence_hits(tenant_id,origin_id,id,source_id,upstream_id,version,event_id,raw_sha256,observed_at,record,expires_at)
		 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,COALESCE((SELECT expires_at FROM intelligence_history_jobs WHERE tenant_id=$1 AND id=$2),
		 now()+make_interval(days=>COALESCE((SELECT days FROM retention_policies WHERE tenant_id=$1 AND category=$11),180)))) ON CONFLICT DO NOTHING`,
			tenant, origin, hit.ID, hit.SourceID, hit.UpstreamID, hit.Version, hit.EventID, hit.RawSHA256, hit.ObservedAt, body, category)
	}
	return tx.SendBatch(ctx, &batch).Close()
}

func intelAssetEvidence(ctx context.Context, tx pgx.Tx, tenant string, hits []intelligence.HitCandidate) (map[string][]intelligence.AssetRef, error) {
	ids, srcs, dsts := []string{}, []string{}, []string{}
	times := []time.Time{}
	seen := map[string]bool{}
	for _, hit := range hits {
		if seen[hit.EventID] {
			continue
		}
		seen[hit.EventID] = true
		ids, srcs, dsts, times = append(ids, hit.EventID), append(srcs, hit.SourceIP), append(dsts, hit.DestinationIP), append(times, hit.ObservedAt)
	}
	// 只保留观测时刻同租户唯一的已登记精确地址，不能用今天的资产资料推断历史归属。
	rows, err := tx.Query(ctx, `WITH events AS (
	 SELECT * FROM unnest($2::text[],$3::text[],$4::text[],$5::timestamptz[]) AS o(event_id,src,dst,at)
	), targets AS (
	 SELECT event_id,at,src AS ip,'source.ip' AS field FROM events WHERE src<>'' UNION ALL
	 SELECT event_id,at,dst,'destination.ip' FROM events WHERE dst<>''
	), qualified AS (
	 SELECT t.event_id,t.ip,t.field,h.id,h.revision FROM targets t JOIN inventory_history h ON h.tenant_id=$1 AND h.kind='assets' AND h.active AND h.valid_from<=t.at
	 WHERE EXISTS(SELECT 1 FROM jsonb_array_elements(COALESCE(NULLIF(h.data->'interfaces','null'),'[]')) i
	  WHERE i->'ips' ? t.ip)
	 AND NOT EXISTS(SELECT 1 FROM inventory_history after WHERE after.tenant_id=$1 AND after.kind='assets' AND after.id=h.id
	  AND after.valid_from<=t.at AND (after.valid_from,after.revision)>(h.valid_from,h.revision))
	) SELECT event_id,min(id),min(revision),ip,field FROM qualified GROUP BY event_id,ip,field HAVING count(*)=1 ORDER BY event_id,field`, tenant, ids, srcs, dsts, times)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := map[string][]intelligence.AssetRef{}
	for rows.Next() {
		var event string
		var ref intelligence.AssetRef
		if err := rows.Scan(&event, &ref.ID, &ref.Revision, &ref.Address, &ref.Field); err != nil {
			return nil, err
		}
		result[event] = append(result[event], ref)
	}
	return result, rows.Err()
}
