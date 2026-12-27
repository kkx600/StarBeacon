package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
)

// RulePackageDigest 只读取修订的正文摘要，供调用方判断已解析的规则是否可以复用。
func (p *Postgres) RulePackageDigest(ctx context.Context, tenant, id string, revision int64) (digest string, err error) {
	err = p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT sha256 FROM rule_packages WHERE tenant_id=$1 AND id=$2 AND revision=$3`, tenant, id, revision).Scan(&digest)
	})
	return digest, err
}

// RuleHit 是规则在统计时段内的告警数和最近一次命中时间。
type RuleHit struct {
	Count int64
	Last  time.Time
}

const maxHitRules = 10_000

// RuleHits 按规则编号统计 since 之后的告警。
func (s *Elasticsearch) RuleHits(ctx context.Context, tenant string, since time.Time) (map[string]RuleHit, error) {
	if !contract.ValidID(tenant) {
		return nil, errors.New("租户标识不合法")
	}
	body, err := json.Marshal(map[string]any{"size": 0, "track_total_hits": false, "timeout": "5s",
		"query": map[string]any{"bool": map[string]any{"filter": []any{
			map[string]any{"term": map[string]string{"tenant_id": tenant}},
			map[string]any{"term": map[string]string{"event.kind": "alert"}},
			map[string]any{"range": map[string]any{"@timestamp": map[string]any{"gte": since}}},
		}}},
		"aggs": map[string]any{"rules": map[string]any{"terms": map[string]any{"field": "rule.id", "size": maxHitRules},
			"aggs": map[string]any{"last": map[string]any{"max": map[string]string{"field": "@timestamp"}}}}},
	})
	if err != nil {
		return nil, err
	}
	res, err := s.API.Search(s.API.Search.WithIndex(contract.SearchIndex("alerts")), s.API.Search.WithBody(bytes.NewReader(body)), s.API.Search.WithAllowNoIndices(true),
		s.API.Search.WithIgnoreUnavailable(true), s.API.Search.WithAllowPartialSearchResults(false), s.API.Search.WithContext(ctx))
	var decoded struct {
		TimedOut     bool `json:"timed_out"`
		Aggregations struct {
			Rules struct {
				Buckets []struct {
					Key   string `json:"key"`
					Count int64  `json:"doc_count"`
					Last  struct {
						Value float64 `json:"value"`
					} `json:"last"`
				} `json:"buckets"`
			} `json:"rules"`
		} `json:"aggregations"`
	}
	if err = response(res, err, &decoded); err != nil {
		return nil, err
	}
	if decoded.TimedOut {
		return nil, errors.New("规则命中统计未完成")
	}
	out := make(map[string]RuleHit, len(decoded.Aggregations.Rules.Buckets))
	for _, bucket := range decoded.Aggregations.Rules.Buckets {
		out[bucket.Key] = RuleHit{Count: bucket.Count, Last: time.UnixMilli(int64(bucket.Last.Value)).UTC()}
	}
	return out, nil
}
