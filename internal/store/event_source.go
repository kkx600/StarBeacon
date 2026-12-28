package store

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/assessment"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
)

// ReadEventSource 按编号读取一条事件及其原始记录，stream 为 alerts 或 context。摘要须与列表给出的一致。
func (s *Elasticsearch) ReadEventSource(parent context.Context, tenant, stream, id, digest string) (model.Alert, error) {
	var empty model.Alert
	if !contract.ValidID(tenant) || !contract.ValidID(id) || !assessment.ValidDigest(digest) || stream != "alerts" && stream != "context" {
		return empty, assessment.ErrInput
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	body, err := json.Marshal(map[string]any{
		"size": 2, "timeout": "3s",
		"query": map[string]any{"bool": map[string]any{"filter": []any{
			map[string]any{"term": map[string]string{"tenant_id": tenant}}, map[string]any{"term": map[string]string{"event_id": id}}}}},
	})
	if err != nil {
		return empty, err
	}
	var result struct {
		Hits struct {
			Items []struct {
				Source model.Alert `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	res, err := s.API.Search(s.API.Search.WithIndex(contract.SearchIndex(stream)), s.API.Search.WithBody(bytes.NewReader(body)), s.API.Search.WithAllowPartialSearchResults(false), s.API.Search.WithAllowNoIndices(true), s.API.Search.WithContext(ctx))
	if err := response(res, err, &result); err != nil {
		return empty, err
	}
	if len(result.Hits.Items) == 0 {
		return empty, pgx.ErrNoRows
	}
	event := result.Hits.Items[0].Source
	if len(result.Hits.Items) != 1 || event.TenantID != tenant || event.EventID != id || event.RawSHA256 != digest {
		return empty, ErrAlertIdentity
	}
	return event, nil
}

// PacketArchivesAround 返回探针在指定时段内的归档编号，按捕获时间从近到远，最多三份。
func (p *Postgres) PacketArchivesAround(ctx context.Context, u model.Principal, sensor string, from, at time.Time) (ids []string, err error) {
	err = p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := packetAnalysisActor(ctx, tx, u); err != nil {
			return err
		}
		// 归档在捕获结束后上传。通常几分钟内完成，积压时可能延后，因此先查较短的范围。
		for _, delay := range []time.Duration{2 * time.Hour, 24 * time.Hour} {
			rows, err := tx.Query(ctx, `SELECT id FROM (SELECT id,(manifest#>>'{capture,started_at}')::timestamptz AS started,(manifest#>>'{capture,ended_at}')::timestamptz AS ended
				FROM packet_archives WHERE tenant_id=$1 AND sensor_id=$2 AND state='ready' AND expires_at>now() AND created_at>=$3 AND created_at<$4 OFFSET 0) a
				WHERE started<=$5 AND ended>=$3 ORDER BY started DESC LIMIT 3`, u.TenantID, sensor, from, at.Add(delay), at.Add(time.Second))
			if err != nil {
				return err
			}
			if ids, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil || len(ids) > 0 {
				return err
			}
		}
		return nil
	})
	return ids, err
}

// TLSKeyState 返回当前会话密钥的版本标识与条数。
func (p *Postgres) TLSKeyState(ctx context.Context, tenant string) (version string, count int, err error) {
	err = p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		version, count, err = tlsKeyVersion(ctx, tx, tenant)
		return err
	})
	return version, count, err
}
