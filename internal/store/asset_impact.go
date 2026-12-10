package store

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/assessment"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/discovery"
	"github.com/kkx600/StarBeacon/internal/incident"
	"github.com/kkx600/StarBeacon/internal/model"
)

type impactEvidence struct {
	fact  *riskFact
	basis string
}

// 业务可用性原文必须指向登记服务和本资产的实际监测地址。单条探测失败仍须经独立人工研判关联。
func impactBasis(f *riskFact, asset *riskAsset, c riskCatalog) string {
	if f.endpointResult() {
		return "host"
	}
	if !f.association.endpoint || asset.BusinessID == "" {
		return ""
	}
	r, err := contract.ReadDeviceAlertRecord([]byte(f.doc.Event.Original))
	if err != nil {
		return ""
	}
	var e struct {
		At      time.Time                             `json:"@timestamp"`
		Service struct{ ID string }                   `json:"service"`
		Monitor struct{ ID, Status, IP, Type string } `json:"monitor"`
	}
	if json.Unmarshal(r.Alert.Raw, &e) != nil || !e.At.Equal(f.doc.Timestamp) || e.Service.ID != asset.BusinessID ||
		e.Monitor.ID == "" || e.Monitor.Status != "down" || (e.Monitor.Type != "http" && e.Monitor.Type != "tcp") || !discovery.EligibleAddress(e.Monitor.IP) {
		return ""
	}
	// 监测地址取实际目标。探测机自己的地址和同业务系统的其他节点都不能代替它。
	owned := false
	for _, owner := range c.addresses[e.Monitor.IP] {
		if owner.NetworkDomain != asset.NetworkDomain || f.doc.Timestamp.Before(owner.begin) || !f.doc.Timestamp.Before(owner.end) {
			continue
		}
		if owner.id != asset.id {
			return ""
		}
		owned = true
	}
	if owned {
		return "service"
	}
	return ""
}

func impactAlertRef(d model.Alert) incident.AlertEvidence {
	return incident.AlertEvidence{AlertRef: incident.AlertRef{EventID: d.EventID, SHA256: d.RawSHA256}, EventTime: d.Timestamp, ObservedAt: d.ObservedAt, SensorID: d.SensorID}
}

type impactAssets struct {
	pending, confirmed map[string]analytics.ImpactRow
	incomplete         bool
}

func newImpactAssets() impactAssets {
	return impactAssets{pending: map[string]analytics.ImpactRow{}, confirmed: map[string]analytics.ImpactRow{}}
}

func (b *impactAssets) distinct() (confirmed, related []analytics.ImpactRow) {
	for id := range b.confirmed {
		delete(b.pending, id)
	}
	return slices.Collect(maps.Values(b.confirmed)), slices.Collect(maps.Values(b.pending))
}

type impactRows struct {
	impactAssets
	groups   map[string]*impactAssets
	proofs   map[string][]impactEvidence
	reviewed map[string]*riskFact
}

func newImpactRows() *impactRows {
	return &impactRows{impactAssets: newImpactAssets(), proofs: map[string][]impactEvidence{}, reviewed: map[string]*riskFact{}}
}

// 组内回执同时核对事发时的归属和生成时的授权。资产转组前后的事实分别判断。
func (rows *impactRows) assetGroup(a *riskAsset) *impactAssets {
	if a.GroupID != "" && a.GroupID == a.currentGroup {
		return rows.groups[a.GroupID]
	}
	return nil
}

func keepImpact(rows map[string]analytics.ImpactRow, a *riskAsset, at time.Time, basis string, refs ...string) {
	previous, exists := rows[a.id]
	if exists && (previous.At.After(at) || previous.At.Equal(at) && slices.Compare(previous.References, refs) <= 0) {
		return
	}
	rows[a.id] = analytics.ImpactRow{ID: a.id, Name: a.Name, Organization: a.OrganizationID, Domain: a.NetworkDomain, At: at, Basis: basis, References: refs}
}

func (rows *impactRows) observe(f *riskFact, c riskCatalog) {
	r := f.review
	if r.Basis == "human" && (r.Spec.Verdict == "false_positive" || r.Spec.Outcome == "prevented" || r.Spec.Outcome == "attempt") {
		return
	}
	for _, a := range f.association.assets {
		keepImpact(rows.pending, a, f.doc.Timestamp, "alert", a.ref(), f.ref())
		if group := rows.assetGroup(a); group != nil {
			keepImpact(group.pending, a, f.doc.Timestamp, "alert", a.ref(), f.ref())
		}
		if basis := impactBasis(f, a, c); basis != "" {
			proof := impactEvidence{fact: f, basis: basis}
			for _, k := range []string{f.doc.EventID, f.doc.RawSHA256, f.ref()} {
				rows.proofs[k] = append(rows.proofs[k], proof)
			}
		}
	}
	f.doc.Event.Original = "" // 留下跨批核对所需的身份，释放原始载荷。
	if r.Basis == "human" && r.Spec.Verdict == "confirmed" && r.Spec.Outcome == "success" {
		rows.reviewed[f.doc.EventID] = f
	}
}

func (rows *impactRows) confirm(f *riskFact) {
	if f.review.Spec.Outcome != "success" {
		return
	}
	for _, ref := range f.review.Spec.Evidence {
		candidates := rows.proofs[ref]
		if len(candidates) != 1 {
			continue
		}
		w := candidates[0]
		if !reviewedEndpoint(f, w.fact) {
			continue
		}
		for id, a := range w.fact.association.assets {
			if trigger := f.association.assets[id]; trigger != nil {
				refs := []string{a.ref(), f.ref(), w.fact.ref(), "assessment/" + f.doc.EventID + "/" + strconv.FormatInt(f.review.Revision, 10)}
				keepImpact(rows.confirmed, a, w.fact.doc.Timestamp, w.basis, refs...)
				if group := rows.assetGroup(a); group != nil && rows.assetGroup(trigger) == group {
					keepImpact(group.confirmed, a, w.fact.doc.Timestamp, w.basis, refs...)
				}
			}
		}
	}
}

// 主结论取独立证据的发生时点。被引用的主机结果在本期时，也要核对从上期延续的研判。
func (rows *impactRows) relatedReviews(ctx context.Context, tx pgx.Tx, es *Elasticsearch, u model.Principal, q analytics.RiskQuery, knownAt time.Time) error {
	keys := slices.Collect(maps.Keys(rows.proofs))
	checked := map[string]bool{}
	for batchKeys := range slices.Chunk(keys, 1024) {
		db, err := tx.Query(ctx, `SELECT DISTINCT c.event_id,c.record FROM alert_assessment_changes c
		 WHERE c.tenant_id=$1 AND c.created_at<$2 AND c.expires_at>now() AND c.record->>'basis'='human'
		 AND c.record->'spec'->>'outcome'='success' AND (c.record->'spec'->'evidence') ?| $3::text[]
		 AND NOT EXISTS(SELECT 1 FROM alert_assessment_changes n WHERE n.tenant_id=$1 AND n.event_id=c.event_id
		 AND n.revision>c.revision AND n.created_at<$2 AND n.record->>'basis'='human')`, u.TenantID, knownAt, batchKeys)
		if err != nil {
			return err
		}
		reviews, err := pgx.CollectRows(db, func(row pgx.CollectableRow) (assessment.Record, error) {
			var id string
			var r assessment.Record
			err := row.Scan(&id, &r)
			if err == nil && (r.EventID != id || !assessment.ValidDigest(r.SHA256) || r.Spec.Validate() != nil) {
				return r, analytics.ErrIncomplete
			}
			return r, err
		})
		if err != nil {
			return err
		}
		var refs []incident.AlertEvidence
		prior := map[string]assessment.Record{}
		from := q.Start
		lookup := q
		for _, r := range reviews {
			if checked[r.EventID] || rows.reviewed[r.EventID] != nil {
				continue
			}
			checked[r.EventID] = true
			d, err := es.ReadAlertWorkflowSource(ctx, u.TenantID, r.EventID, r.SHA256)
			if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, ErrAlertIdentity) {
				continue
			}
			if err != nil {
				return err
			}
			if !d.Timestamp.Before(knownAt) || !d.ReceivedAt.Before(knownAt) {
				continue
			}
			if d.Timestamp.Before(from) {
				from = d.Timestamp
			}
			if !d.Timestamp.Before(lookup.End) {
				lookup.End = d.Timestamp.Add(time.Microsecond)
			}
			refs = append(refs, impactAlertRef(d))
			prior[r.EventID] = r
		}
		if len(refs) == 0 {
			continue
		}
		c, err := loadRiskAssets(ctx, tx, u.TenantID, lookup, from)
		if err != nil {
			return err
		}
		for batch := range slices.Chunk(refs, 16) {
			docs, err := es.riskAlerts(ctx, u.TenantID, batch, knownAt)
			if err != nil {
				return err
			}
			for id, d := range docs {
				a := c.associateAt(d, u.AssetScope(), lookup, func(v *riskAsset) *riskAsset { return v })
				rows.confirm(&riskFact{doc: d, association: a, review: prior[id]})
			}
		}
	}
	return nil
}
