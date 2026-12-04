package store

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/intelligence"
)

// 只有旧版未支持的 STIX 后缀可以在相同上游版本上增加解释。原始版本的字段和指纹仍供核对。
func verifyIntelVersions(ctx context.Context, tx pgx.Tx, tenant string, source intelSource, batch []byte, es *Elasticsearch, pages [][]byte) (bool, error) {
	rows, err := tx.Query(ctx, `SELECT f.upstream_id,f.version,f.fingerprint,v.fingerprint,v.evidence_ref,
		(v.state='unsupported' AND v.kind='' AND v.reparsed_fingerprint IS NULL AND f.kind='domain_suffix')
		FROM jsonb_to_recordset($3::jsonb) f(upstream_id text,version text,kind text,fingerprint text)
		JOIN intelligence_versions v ON v.tenant_id=$1 AND v.source_id=$2 AND v.upstream_id=f.upstream_id AND v.version=f.version
		WHERE COALESCE(v.reparsed_fingerprint,v.fingerprint)<>f.fingerprint`, tenant, source.ID, batch)
	if err != nil {
		return false, err
	}
	type previous struct {
		key                [2]string
		incoming, original string
	}
	archives := make(map[string][]previous)
	var count int
	for rows.Next() {
		var entry previous
		var ref string
		var allowed bool
		if err := rows.Scan(&entry.key[0], &entry.key[1], &entry.incoming, &entry.original, &ref, &allowed); err != nil {
			rows.Close()
			return false, err
		}
		id, ok := strings.CutPrefix(ref, intelEvidenceIndex+"/")
		if source.Format != intelligence.STIX || !allowed || !ok || id == "" {
			rows.Close()
			return false, ErrConflict
		}
		archives[id] = append(archives[id], entry)
		count++
	}
	rows.Close()
	if err := rows.Err(); err != nil || count == 0 {
		return false, err
	}
	if es == nil {
		return false, intelligence.ErrUpstream
	}
	incoming, err := intelligence.ArchivedSTIXObjects(pages)
	if err != nil {
		return false, ErrConflict
	}
	for id, entries := range archives {
		archive, err := es.readIntelArchive(ctx, tenant, source.ID, id)
		if err != nil {
			return false, err
		}
		old, err := intelligence.ArchivedSTIXObjects(archive.Pages)
		if err != nil {
			return false, ErrConflict
		}
		for _, entry := range entries {
			now, ok := incoming[entry.key]
			prior, archived := old[entry.key]
			if !ok || !archived || now.Digest != prior.Digest || now.Rule.Kind != "domain_suffix" || intelligence.Hash(now.Rule) != entry.incoming {
				return false, ErrConflict
			}
			legacy := prior.Rule
			legacy.Kind, legacy.Value, legacy.State = "", "", "unsupported"
			if intelligence.Hash(legacy) != entry.original {
				return false, ErrConflict
			}
		}
	}
	tag, err := tx.Exec(ctx, `UPDATE intelligence_versions v SET reparsed_suffix=f.value,reparsed_fingerprint=f.fingerprint
		FROM jsonb_to_recordset($3::jsonb) f(upstream_id text,version text,kind text,value text,fingerprint text)
		WHERE v.tenant_id=$1 AND v.source_id=$2 AND v.upstream_id=f.upstream_id AND v.version=f.version
		 AND v.state='unsupported' AND v.kind='' AND v.reparsed_fingerprint IS NULL AND f.kind='domain_suffix'`, tenant, source.ID, batch)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() != int64(count) {
		return false, ErrConflict
	}
	return true, nil
}
