package store

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/assessment"
	"github.com/kkx600/StarBeacon/internal/incident"
	"github.com/kkx600/StarBeacon/internal/model"
)

// PostgreSQL 的时间精度为微秒。对“小于截止时点”向上取到可表示的边界，保留最后一个有效微秒。
func riskDBCutoff(end time.Time) time.Time {
	at := end.Truncate(time.Microsecond)
	if at.Before(end) {
		return at.Add(time.Microsecond)
	}
	return at
}

type riskCase struct {
	historyGap bool
	id         string
	revision   int64
	assets     []string
	alerts     []incident.AlertEvidence
}

func riskCases(ctx context.Context, tx pgx.Tx, tenant string, end time.Time) ([]riskCase, bool, error) {
	rows, err := tx.Query(ctx, `SELECT i.id,r.revision,r.record->'spec'->>'status',r.record->'spec'->'asset_ids',r.record->'alerts',
	 (r.revision=i.revision OR EXISTS(SELECT 1 FROM incident_changes n WHERE n.tenant_id=$1 AND n.incident_id=i.id
	  AND n.revision=r.revision+1 AND n.created_at>=$2)) AS continuous
	 FROM incidents i LEFT JOIN LATERAL (
	   SELECT c.revision,c.record FROM incident_changes c WHERE c.tenant_id=$1 AND c.incident_id=i.id
	    AND c.created_at<$2 AND (i.state<>'closed' OR c.expires_at>now())
	   UNION ALL SELECT i.revision,i.record WHERE (i.record->>'recorded_at')::timestamptz<$2
	   ORDER BY revision DESC LIMIT 1
	 ) r ON true WHERE i.tenant_id=$1 AND i.created_at<$2 AND (i.state<>'closed' OR i.expires_at>now()) ORDER BY i.id`, tenant, end)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var out []riskCase
	incomplete := false
	for rows.Next() {
		var c riskCase
		var rev *int64
		var state *string
		var assets, alerts []byte
		var contiguous *bool
		if err := rows.Scan(&c.id, &rev, &state, &assets, &alerts, &contiguous); err != nil {
			return nil, false, err
		}
		if rev == nil || state == nil {
			incomplete = true
			continue
		}
		c.historyGap = contiguous == nil || !*contiguous
		if c.historyGap {
			incomplete = true
		}
		if *state == "closed" && !c.historyGap {
			continue
		}
		if *state != "closed" && *state != "open" && *state != "investigating" {
			return nil, false, analytics.ErrIncomplete
		}
		if len(assets) > 0 && json.Unmarshal(assets, &c.assets) != nil || json.Unmarshal(alerts, &c.alerts) != nil || len(c.alerts) > incident.MaxAlerts {
			return nil, false, analytics.ErrIncomplete
		}
		c.revision = *rev
		out = append(out, c)
	}
	return out, incomplete, rows.Err()
}

func loadRiskReviews(ctx context.Context, tx pgx.Tx, tenant string, end time.Time, facts map[string]*riskFact, ids []string) error {
	rows, err := tx.Query(ctx, `SELECT DISTINCT ON(event_id) event_id,record FROM alert_assessment_changes
	 WHERE tenant_id=$1 AND event_id=ANY($2) AND created_at<$3 AND expires_at>now() AND record->>'basis'='human'
	 ORDER BY event_id,revision DESC`, tenant, ids, end)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var raw []byte
		var r assessment.Record
		if err := rows.Scan(&id, &raw); err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			return err
		}
		if f := facts[id]; f != nil && r.EventID == id && r.SHA256 == f.doc.RawSHA256 && r.Spec.Validate() == nil {
			f.review = r
		}
	}
	return rows.Err()
}

func riskRows(ctx context.Context, tx pgx.Tx, es *Elasticsearch, u model.Principal, q analytics.RiskQuery, scope analytics.CoverageScope,
	cases []riskCase, docs map[string]model.Alert, catalog riskCatalog, filtered bool, coverage map[string]bool, key ed25519.PublicKey) ([]analytics.RiskRow, bool, error) {
	facts := map[string]*riskFact{}
	var ids []string
	for id, doc := range docs {
		a := catalog.associate(doc, u.AssetScope(), q)
		if filtered && len(a.assets) == 0 {
			continue
		}
		facts[id] = &riskFact{doc: doc, association: a}
		ids = append(ids, id)
	}
	if len(ids) > 0 {
		if err := loadRiskReviews(ctx, tx, u.TenantID, riskDBCutoff(q.End), facts, ids); err != nil {
			return nil, false, err
		}
		if err := loadRiskResponses(ctx, tx, u.TenantID, q.End, facts, ids, filtered, key); err != nil {
			return nil, false, err
		}
		if err := loadRiskApprovals(ctx, tx, u.TenantID, q.End, facts, ids, filtered); err != nil {
			return nil, false, err
		}
		if err := riskIntelligence(ctx, tx, es, u, q.End, facts, filtered); err != nil {
			return nil, false, err
		}
	}
	var rows []analytics.RiskRow
	visibleGap := false
	for _, c := range cases {
		assets := map[string]*riskAsset{}
		var visible []*riskFact
		var missingRaw, missingAsset bool
		for _, id := range c.assets {
			if a := catalog.cutoff[id]; a != nil {
				assets[id] = a
			} else if !filtered {
				missingAsset = true
			}
		}
		for _, r := range c.alerts {
			f := facts[r.EventID]
			if f == nil {
				if !filtered {
					missingRaw = true
				}
				continue
			}
			visible = append(visible, f)
			if len(f.association.assets) == 0 && len(c.assets) == 0 {
				missingAsset = true
			}
			for id, a := range f.association.assets {
				assets[id] = a
			}
		}
		if c.historyGap {
			// 告警关联只追加。仍可核实的组内旧告警可以证明关联，可变的整案资产列表则不能。
			visibleGap = visibleGap || len(visible) > 0
			continue
		}
		if filtered && len(assets) == 0 {
			continue
		}
		allObserved := len(assets) > 0 && !missingRaw && !missingAsset
		for id := range assets {
			allObserved = allObserved && coverage[id]
		}
		revision := int64(0)
		if !filtered && u.HasAccess(model.IncidentAccess) {
			revision = c.revision
		}
		rows = append(rows, analytics.ScoreIncident(c.id, revision, riskFactors(visible, assets, missingRaw, missingAsset, allObserved, q.End), scope, q.Criticality, q.End))
	}
	return rows, visibleGap, nil
}

type riskReader struct {
	user     model.Principal
	scope    analytics.CoverageScope
	filtered bool
	catalog  riskCatalog
	coverage map[string]bool
	rows     []analytics.RiskRow
	gap      bool
}

// 同一批原始告警只回读一次。各读者使用自己的资产、情报来源和调查权限独立评分。
func freezeRiskReaders(ctx context.Context, tx pgx.Tx, es *Elasticsearch, tenant string, q analytics.RiskQuery, readers []model.Principal, key ed25519.PublicKey) ([]analytics.RiskSnapshot, error) {
	cases, incomplete, err := riskCases(ctx, tx, tenant, riskDBCutoff(q.End))
	if err != nil {
		return nil, err
	}
	if len(cases) > 0 && es == nil {
		return nil, analytics.ErrIncomplete
	}
	from := q.End.Add(-24 * time.Hour)
	for _, c := range cases {
		for _, r := range c.alerts {
			if r.EventTime.Before(from) {
				from = r.EventTime
			}
		}
	}
	states := make([]riskReader, len(readers))
	var catalog riskCatalog
	var groups map[string]map[string]*riskAsset
	if len(cases) > 0 {
		catalog, err = loadRiskAssets(ctx, tx, tenant, q, from)
		if err != nil {
			return nil, err
		}
		groups = catalog.groupMembers()
	}
	coverage := map[string]map[string]bool{}
	for i, u := range readers {
		v := &states[i]
		v.user = u
		v.scope = analytics.CoverageScope{Tenant: tenant, Group: u.AssetScope(), Organization: q.OrganizationID, Domain: q.NetworkDomain}
		v.filtered = v.scope.Group != "" || v.scope.Organization != "" || v.scope.Domain != "" || q.Criticality != ""
		v.gap = incomplete && !v.filtered
		if len(cases) == 0 {
			continue
		}
		v.catalog = catalog
		group := v.scope.Group
		if group != "" {
			v.catalog.cutoff = groups[group]
		}
		if _, ok := coverage[group]; !ok {
			coverage[group], err = riskBehaviorCoverage(ctx, tx, es, u, q, v.catalog)
			if err != nil {
				return nil, err
			}
		}
		v.coverage = coverage[group]
	}
	for batch := range slices.Chunk(cases, 32) {
		var refs []incident.AlertEvidence
		for _, c := range batch {
			refs = append(refs, c.alerts...)
		}
		docs, err := es.riskAlerts(ctx, tenant, refs, q.End)
		if err != nil {
			return nil, err
		}
		for i := range states {
			v := &states[i]
			if v.filtered && len(v.catalog.cutoff) == 0 {
				continue
			}
			rows, gap, err := riskRows(ctx, tx, es, v.user, q, v.scope, batch, docs, v.catalog, v.filtered, v.coverage, key)
			if err != nil {
				return nil, err
			}
			v.rows = append(v.rows, rows...)
			v.gap = v.gap || gap
		}
	}
	var progress *analytics.AlertProgress
	if slices.ContainsFunc(states, func(v riskReader) bool { return !v.filtered }) {
		progress, err = riskAlertProgress(ctx, tx, es, tenant, q.End)
		if err != nil {
			return nil, err
		}
	}
	out := make([]analytics.RiskSnapshot, len(states))
	for i, v := range states {
		var visible *analytics.AlertProgress
		if !v.filtered {
			visible = progress
		}
		out[i] = analytics.FreezeIncidentRisk(q, v.scope, v.rows, v.gap, visible)
	}
	return out, nil
}

func (p *Postgres) IncidentRisk(ctx context.Context, es *Elasticsearch, u model.Principal, q analytics.RiskQuery, key ed25519.PublicKey) (analytics.RiskPage, error) {
	var page analytics.RiskPage
	if !u.HasAccess(model.ObserveAccess) {
		return page, model.ErrUnauthenticated
	}
	err := p.tenantTx(ctx, u.TenantID, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, u, false, model.ErrUnauthenticated); err != nil {
			return err
		}
		risk, err := freezeRiskReaders(ctx, tx, es, u.TenantID, q, []model.Principal{u}, key)
		if err != nil {
			return err
		}
		page = risk[0].Page(q)
		if q.Snapshot != "" && page.Snapshot != q.Snapshot {
			return ErrConflict
		}
		return nil
	})
	return page, err
}
