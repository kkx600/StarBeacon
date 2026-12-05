package store

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/intelligence"
	"github.com/kkx600/StarBeacon/internal/model"
)

type riskOrigin struct{ object, author, digest, format, ref, observation string }
type riskIntel struct {
	origins   []riskOrigin
	complete  bool
	revisions []string
}

// 还原截至窗口末已启用的来源和已完成的同步修订。后来的撤回、暂停和重解析均不代替历史状态。
func riskIntelSnapshot(ctx context.Context, tx pgx.Tx, u model.Principal, end time.Time) (map[string]int64, []string, bool, error) {
	rows, err := tx.Query(ctx, `SELECT s.id,CASE WHEN s.updated_at<$2 THEN s.state ELSE a.state END,sy.revision,sy.state,sy.code
	 FROM intelligence_sources s LEFT JOIN LATERAL (
	  SELECT CASE action WHEN 'intelligence.source.create' THEN 'active' WHEN 'intelligence.source.active' THEN 'active'
	  WHEN 'intelligence.source.paused' THEN 'paused' ELSE 'withdrawn' END state
	  FROM operation_audits WHERE tenant_id=$1 AND object_id=s.id AND action IN
	  ('intelligence.source.create','intelligence.source.active','intelligence.source.paused','intelligence.source.withdrawn')
	  AND created_at<$2 AND expires_at>now() ORDER BY created_at DESC,id DESC LIMIT 1) a ON true
	 LEFT JOIN LATERAL (SELECT revision,state,code FROM intelligence_syncs WHERE tenant_id=$1 AND source_id=s.id
	  AND created_at<$2 AND expires_at>now() ORDER BY created_at DESC,revision DESC,id DESC LIMIT 1) sy ON true
	 WHERE s.tenant_id=$1 AND ($3 OR s.spec->>'sharing'='tenant') AND (s.updated_at<$2 OR a.state IS NOT NULL
	  OR sy.revision IS NOT NULL OR s.active_since<$2) ORDER BY s.id`, u.TenantID, end, u.Role == "admin")
	if err != nil {
		return nil, nil, false, err
	}
	defer rows.Close()
	snapshot := map[string]int64{}
	var refs []string
	complete := true
	for rows.Next() {
		var id string
		var state, syncState, code *string
		var revision *int64
		if err := rows.Scan(&id, &state, &revision, &syncState, &code); err != nil {
			return nil, nil, false, err
		}
		if state == nil {
			complete = false
			continue
		}
		if *state != "active" {
			continue
		}
		if revision == nil || syncState == nil || *syncState != "succeeded" || code == nil || *code != "" {
			complete = false
			continue
		}
		snapshot[id] = *revision
		refs = append(refs, "feed/"+id+"/"+strconv.FormatInt(*revision, 10))
	}
	return snapshot, refs, complete && len(snapshot) > 0, rows.Err()
}

func riskIntelligence(ctx context.Context, tx pgx.Tx, es *Elasticsearch, u model.Principal, end time.Time, facts map[string]*riskFact, filtered bool) error {
	if len(facts) == 0 {
		return nil
	}
	snapshot, revisions, complete, err := riskIntelSnapshot(ctx, tx, u, riskDBCutoff(end))
	if err != nil || len(snapshot) == 0 {
		return err
	}
	docs := make([]model.Alert, 0, len(facts))
	var inputs [][]intelligence.Observed
	for _, f := range facts {
		values := intelligence.Observations(f.doc)
		if filtered {
			values = slices.DeleteFunc(values, func(v intelligence.Observed) bool {
				return v.Kind != "ip" || !f.association.addresses[v.Value]
			})
		}
		f.intel.complete = complete && len(values) > 0
		f.intel.revisions = revisions
		docs = append(docs, f.doc)
		inputs = append(inputs, values)
	}
	// 冻结模式按已取得的修订选候选，再核对观测和统计时点的有效期。
	matcher, err := loadIntelCandidates(ctx, tx, u.TenantID, docs, inputs, snapshot, end)
	if err != nil {
		return err
	}
	type archiveKey struct{ source, id string }
	archives := map[archiveKey]map[[2]string]intelligence.OriginEvidence{}
	type versionKey struct{ source, upstream, version string }
	versions := map[versionKey]riskOrigin{}
	for i, doc := range docs {
		f := facts[doc.EventID]
		hits, overflow := matcher.Match(doc, "alerts", inputs[i], nil)
		if overflow {
			f.intel.complete = false
		}
		for _, h := range hits {
			k := versionKey{h.SourceID, h.UpstreamID, h.Version}
			origin, cached := versions[k]
			if !cached {
				var ref, format string
				var valid bool
				err := tx.QueryRow(ctx, `SELECT s.spec->>'format',v.evidence_ref,v.valid_from<=$5 AND (v.valid_until IS NULL OR v.valid_until>$5)
				 FROM intelligence_versions v JOIN intelligence_sources s ON s.tenant_id=v.tenant_id AND s.id=v.source_id
				 WHERE v.tenant_id=$1 AND v.source_id=$2 AND v.upstream_id=$3 AND v.version=$4`, u.TenantID, k.source, k.upstream, k.version, end).Scan(&format, &ref, &valid)
				if err != nil {
					return err
				}
				if valid {
					origin.format = format
					id, ok := strings.CutPrefix(ref, intelEvidenceIndex+"/")
					if ok {
						key := archiveKey{k.source, id}
						objects, read := archives[key]
						if !read {
							archive, err := es.readIntelArchive(ctx, u.TenantID, k.source, id)
							if err == nil {
								objects, _ = intelligence.ArchiveOrigins(format, archive.Pages)
							}
							archives[key] = objects
						}
						if item, ok := objects[[2]string{k.upstream, k.version}]; ok {
							origin = riskOrigin{strings.TrimPrefix(k.upstream, "indicator--"), item.Organization, item.Digest, format, "indicator/" + h.SourceID + "/" + h.UpstreamID + "/" + h.Version, ""}
						}
					}
				}
				versions[k] = origin
			}
			if origin.format == "" {
				continue
			}
			if origin.digest == "" {
				f.intel.complete = false
				continue
			}
			origin.observation = h.Field + "/" + h.Value
			f.intel.origins = append(f.intel.origins, origin)
		}
	}
	return nil
}
