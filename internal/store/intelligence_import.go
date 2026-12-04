package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/intelligence"
	"github.com/kkx600/StarBeacon/internal/model"
)

const intelEvidenceIndex = "sb-intelligence-evidence-v1"

func (p *Postgres) ApplyIntelFeed(ctx context.Context, user model.Principal, id, key string, input intelligence.Import, feed intelligence.Feed, es *Elasticsearch) (out intelligence.Sync, err error) {
	versions, latest, err := intelBatchVersions(feed)
	if err != nil {
		return out, err
	}
	ctx, cancel := context.WithTimeout(ctx, 9*time.Second)
	defer cancel()
	tenant := user.TenantID
	digest := intelligence.Hash(feed.Pages)
	evidence := intelligence.ID("feedraw_", tenant, id, digest)
	err = p.intelWrite(ctx, user, func(tx pgx.Tx) error {
		source, receipt, err := checkIntelSync(ctx, tx, user, id, key, input)
		if err != nil || receipt != nil {
			if receipt != nil {
				out = *receipt
			}
			return err
		}
		if feed.More && (source.Format != intelligence.STIX || input.Mode != "incremental" || len(input.Document) != 0 || feed.Cursor == "") {
			return intelligence.ErrInput
		}
		next := source.Revision + 1
		changed, retired, err := applyIntelVersions(ctx, tx, tenant, source, next, input.Mode == "full", evidence, versions, latest, es, feed.Pages)
		if err != nil {
			return err
		}
		cursor := source.cursor
		if len(input.Document) == 0 && source.Format == intelligence.STIX && feed.Cursor != "" {
			cursor = feed.Cursor
		}
		if _, err := tx.Exec(ctx, `UPDATE intelligence_sources SET revision=$3,cursor=$4,updated_at=now() WHERE tenant_id=$1 AND id=$2`, tenant, id, next, cursor); err != nil {
			return err
		}
		preview := feed.Preview()
		archive := changed || retired > 0 || input.Mode == "full"
		archiveDigest := ""
		if archive {
			archiveDigest = digest
		}
		code := ""
		if feed.More {
			code = "more_available"
		}
		out, err = writeIntelReceipt(ctx, tx, user, id, key, input, intelligence.Sync{Revision: next, State: "succeeded", Code: code, EvidenceSHA256: archiveDigest,
			Supported: preview.Supported, Skipped: preview.Skipped, Withdrawn: retired})
		if err != nil || !archive {
			return err
		}
		// 原始文档通过独立确认后才提交可见版本；数据库失败后重试沿用相同制品标识。
		if es == nil {
			return intelligence.ErrUpstream
		}
		return es.archiveIntel(ctx, tenant, id, evidence, feed.Pages)
	})
	return out, err
}

func (p *Postgres) FailIntelSync(ctx context.Context, user model.Principal, id, key string, input intelligence.Import, code string) (out intelligence.Sync, err error) {
	err = p.intelWrite(ctx, user, func(tx pgx.Tx) error {
		source, receipt, err := checkIntelSync(ctx, tx, user, id, key, input)
		if err != nil || receipt != nil {
			if receipt != nil {
				out = *receipt
			}
			return err
		}
		out, err = writeIntelReceipt(ctx, tx, user, id, key, input, intelligence.Sync{Revision: source.Revision, State: "failed", Code: code})
		return err
	})
	return out, err
}

func writeIntelReceipt(ctx context.Context, tx pgx.Tx, user model.Principal, source, key string, input intelligence.Import, record intelligence.Sync) (intelligence.Sync, error) {
	result, err := readIntelSync(tx.QueryRow(ctx, `INSERT INTO intelligence_syncs(tenant_id,id,source_id,revision,request_hash,mode,state,code,evidence_sha256,supported,skipped,withdrawn)
	 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING `+intelSyncColumns,
		user.TenantID, syncID(user, source, key), source, record.Revision, input.Fingerprint(), input.Mode, record.State, record.Code,
		record.EvidenceSHA256, record.Supported, record.Skipped, record.Withdrawn))
	if err != nil {
		return result, err
	}
	return result, intelAudit(ctx, tx, user, "sync."+record.State, source)
}

func intelBatchVersions(feed intelligence.Feed) ([]intelligence.Version, map[string]intelligence.Version, error) {
	if len(feed.Versions)+feed.Skipped > intelligence.MaxItems || len(feed.Pages) == 0 {
		return nil, nil, intelligence.ErrLimit
	}
	var size int
	for _, page := range feed.Pages {
		size += len(page)
	}
	if size == 0 || size > intelligence.MaxBytes {
		return nil, nil, intelligence.ErrLimit
	}
	items := make([]intelligence.Version, 0, len(feed.Versions))
	exact := map[[2]string]string{}
	latest := map[string]intelligence.Version{}
	for _, v := range feed.Versions {
		identity := [2]string{v.UpstreamID, v.Version}
		fingerprint := intelligence.Hash(v)
		if prior, ok := exact[identity]; ok {
			if prior != fingerprint {
				return nil, nil, ErrConflict
			}
			continue
		}
		exact[identity] = fingerprint
		items = append(items, v)
		if old := latest[v.UpstreamID]; v.Version > old.Version {
			latest[v.UpstreamID] = v
		}
	}
	return items, latest, nil
}

func applyIntelVersions(ctx context.Context, tx pgx.Tx, tenant string, source intelSource, next int64, full bool, evidence string, versions []intelligence.Version, latest map[string]intelligence.Version, es *Elasticsearch, pages [][]byte) (bool, int, error) {
	ids := make([]string, 0, len(latest))
	for id := range latest {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	prior, err := latestIntelVersions(ctx, tx, tenant, source.ID, ids)
	if err != nil {
		return false, 0, err
	}
	for _, v := range versions {
		old := prior[v.UpstreamID]
		if source.Format == intelligence.STIX && (old.State == intelligence.Withdrawn && v.State != intelligence.Withdrawn && v.Version > old.Version ||
			v.State == intelligence.Withdrawn && (latest[v.UpstreamID].State != intelligence.Withdrawn && latest[v.UpstreamID].Version > v.Version || old.State != intelligence.Withdrawn && old.Version > v.Version)) {
			return false, 0, ErrConflict
		}
	}
	changed, err := insertIntelVersions(ctx, tx, tenant, source, evidence, versions, es, pages)
	if err != nil {
		return false, 0, err
	}
	var retired int
	if full {
		result, err := tx.Exec(ctx, `UPDATE intelligence_memberships SET retired=$3 WHERE tenant_id=$1 AND source_id=$2 AND retired IS NULL AND NOT(upstream_id=ANY($4::text[]))`, tenant, source.ID, next, ids)
		if err != nil {
			return false, 0, err
		}
		retired += int(result.RowsAffected())
	}
	eligible := make([]intelligence.Version, 0, len(ids))
	for _, id := range ids {
		incoming, old := latest[id], prior[id]
		if incoming.Version < old.Version {
			if full {
				return false, 0, ErrConflict
			}
			continue
		}
		eligible = append(eligible, incoming)
	}
	removed, err := moveIntelMemberships(ctx, tx, tenant, source.ID, next, eligible)
	if err != nil {
		return false, 0, err
	}
	var total, active int
	if err := tx.QueryRow(ctx, `SELECT COALESCE(sum(stored_versions),0)::bigint,COALESCE(sum(current_members),0)::bigint
	 FROM intelligence_sources WHERE tenant_id=$1`, tenant).Scan(&total, &active); err != nil {
		return false, 0, err
	}
	if total > intelligence.MaxVersions || active > intelligence.MaxCurrent {
		return false, 0, intelligence.ErrLimit
	}
	return changed, retired + removed, nil
}

func latestIntelVersions(ctx context.Context, tx pgx.Tx, tenant, source string, ids []string) (map[string]intelligence.Version, error) {
	rows, err := tx.Query(ctx, `SELECT DISTINCT ON(upstream_id) upstream_id,version,state FROM intelligence_versions
	 WHERE tenant_id=$1 AND source_id=$2 AND upstream_id=ANY($3::text[]) ORDER BY upstream_id,version DESC`, tenant, source, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := map[string]intelligence.Version{}
	for rows.Next() {
		var v intelligence.Version
		if err := rows.Scan(&v.UpstreamID, &v.Version, &v.State); err != nil {
			return nil, err
		}
		result[v.UpstreamID] = v
	}
	return result, rows.Err()
}

func insertIntelVersions(ctx context.Context, tx pgx.Tx, tenant string, source intelSource, evidence string, versions []intelligence.Version, es *Elasticsearch, pages [][]byte) (bool, error) {
	if len(versions) == 0 {
		return false, nil
	}
	type versionRow struct {
		intelligence.Version
		Fingerprint string `json:"fingerprint"`
	}
	batch := make([]versionRow, len(versions))
	for i, v := range versions {
		batch[i] = versionRow{Version: v, Fingerprint: intelligence.Hash(v)}
	}
	data, err := json.Marshal(batch)
	if err != nil {
		return false, err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO intelligence_versions(tenant_id,source_id,upstream_id,version,kind,value,direction,state,valid_from,valid_until,evidence_ref,fingerprint,network)
		SELECT $1,$2,v.upstream_id,v.version,v.kind,v.value,COALESCE(v.direction,''),v.state,v.valid_from,v.valid_until,$3,v.fingerprint,
			CASE WHEN v.kind='cidr' THEN v.value::inet END
		FROM jsonb_to_recordset($4::jsonb) v(upstream_id text,version text,kind text,value text,direction text,state text,
			valid_from timestamptz,valid_until timestamptz,fingerprint text) ON CONFLICT DO NOTHING`, tenant, source.ID, intelEvidenceIndex+"/"+evidence, data)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() == int64(len(versions)) {
		return true, nil
	}
	reparsed, err := verifyIntelVersions(ctx, tx, tenant, source, data, es, pages)
	return tag.RowsAffected() > 0 || reparsed, err
}

func moveIntelMemberships(ctx context.Context, tx pgx.Tx, tenant, source string, next int64, eligible []intelligence.Version) (int, error) {
	if len(eligible) == 0 {
		return 0, nil
	}
	ids, versions, states := []string{}, []string{}, []string{}
	for _, v := range eligible {
		ids, versions, states = append(ids, v.UpstreamID), append(versions, v.Version), append(states, v.State)
	}
	var excluded int
	err := tx.QueryRow(ctx, `WITH changes AS (
	 SELECT * FROM unnest($4::text[],$5::text[],$6::text[]) a(upstream_id,version,state)
	), moved AS (
	 UPDATE intelligence_memberships m SET retired=$3 FROM changes a
	 WHERE m.tenant_id=$1 AND m.source_id=$2 AND m.upstream_id=a.upstream_id AND m.retired IS NULL AND m.version<>a.version
	 RETURNING a.state
	) SELECT count(*) FROM moved WHERE state<>'active'`, tenant, source, next, ids, versions, states).Scan(&excluded)
	if err != nil {
		return 0, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO intelligence_memberships(tenant_id,source_id,upstream_id,version,admitted)
	 SELECT $1,$2,a.upstream_id,a.version,$3 FROM unnest($4::text[],$5::text[],$6::text[]) a(upstream_id,version,state)
	 WHERE a.state='active' ON CONFLICT(tenant_id,source_id,upstream_id) WHERE retired IS NULL DO NOTHING`,
		tenant, source, next, ids, versions, states)
	return excluded, err
}

type intelArchive struct {
	Tenant string   `json:"tenant_id"`
	Source string   `json:"source_id"`
	Digest string   `json:"sha256"`
	Pages  [][]byte `json:"pages"`
}

func (s *Elasticsearch) archiveIntel(ctx context.Context, tenant, source, id string, pages [][]byte) error {
	if err := s.ensureIntelEvidence(ctx); err != nil {
		return err
	}
	value := intelArchive{tenant, source, intelligence.Hash(pages), pages}
	body, _ := json.Marshal(value)
	res, err := s.API.Create(intelEvidenceIndex, id, bytes.NewReader(body), s.API.Create.WithContext(ctx))
	if err != nil {
		return intelligence.ErrUpstream
	}
	if res.StatusCode == http.StatusCreated {
		return response(res, nil, nil)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusConflict {
		return intelligence.ErrUpstream
	}
	stored, err := s.readIntelArchive(ctx, tenant, source, id)
	if err != nil {
		return err
	}
	if stored.Digest != value.Digest {
		return errors.New("情报接入制品摘要冲突")
	}
	return nil
}

func (s *Elasticsearch) readIntelArchive(ctx context.Context, tenant, source, id string) (intelArchive, error) {
	var doc struct {
		Source intelArchive `json:"_source"`
	}
	res, err := s.API.Get(intelEvidenceIndex, id, s.API.Get.WithContext(ctx))
	if err := response(res, err, &doc); err != nil {
		return intelArchive{}, intelligence.ErrUpstream
	}
	stored := doc.Source
	if stored.Tenant != tenant || stored.Source != source || intelligence.Hash(stored.Pages) != stored.Digest ||
		intelligence.ID("feedraw_", tenant, source, stored.Digest) != id {
		return intelArchive{}, errors.New("情报接入制品摘要冲突")
	}
	return stored, nil
}

func (s *Elasticsearch) ensureIntelEvidence(ctx context.Context) error {
	if s.IndexKnown(intelEvidenceIndex) {
		return nil
	}
	_, err, _ := s.indexFlight.Do("index/"+intelEvidenceIndex, func() (any, error) {
		if s.IndexKnown(intelEvidenceIndex) {
			return nil, nil
		}
		body, _ := json.Marshal(map[string]any{"settings": map[string]int{"number_of_shards": 1, "number_of_replicas": s.Layout.Replicas},
			"mappings": json.RawMessage(`{"dynamic":"strict","properties":{"tenant_id":{"type":"keyword"},"source_id":{"type":"keyword"},"sha256":{"type":"keyword"},"pages":{"type":"binary","doc_values":false}}}`)})
		res, err := s.API.Indices.Create(intelEvidenceIndex, s.API.Indices.Create.WithBody(bytes.NewReader(body)), s.API.Indices.Create.WithContext(ctx))
		if err != nil {
			return nil, intelligence.ErrUpstream
		}
		defer res.Body.Close()
		if res.IsError() {
			var failure struct {
				Error struct {
					Type string `json:"type"`
				} `json:"error"`
			}
			if json.NewDecoder(res.Body).Decode(&failure) != nil || failure.Error.Type != "resource_already_exists_exception" {
				return nil, intelligence.ErrUpstream
			}
		}
		s.mu.Lock()
		s.indices[intelEvidenceIndex] = true
		s.mu.Unlock()
		return nil, nil
	})
	return err
}
