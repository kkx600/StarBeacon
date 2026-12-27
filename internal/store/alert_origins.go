package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/contract"
)

// AddressCount 是一个地址参与的告警数。
type AddressCount struct {
	Address string
	Count   int64
}

// AlertEndpoints 按告警数从高到低列出来源与目标地址。Complete 为假表示地址过多，排名靠后的没有列出。
type AlertEndpoints struct {
	Total    int64
	Sources  []AddressCount
	Targets  []AddressCount
	Complete bool
}

const maxAlertEndpoints = 1000

// AlertEndpoints 统计时间范围内的告警来源与目标。scope 非空时只统计授权资产组的告警。
func (s *Elasticsearch) AlertEndpoints(ctx context.Context, tenant string, w analytics.Window, scope []AssetObservationScope, scoped bool) (AlertEndpoints, error) {
	var out AlertEndpoints
	if !contract.ValidID(tenant) {
		return out, errors.New("租户标识不合法")
	}
	if err := w.Validate(); err != nil {
		return out, err
	}
	filters := []any{map[string]any{"term": map[string]string{"tenant_id": tenant}}, map[string]any{"term": map[string]string{"event.kind": "alert"}},
		map[string]any{"range": map[string]any{"@timestamp": map[string]any{"gte": w.Start, "lt": w.End}}}}
	if scoped {
		filters = append(filters, assetObservationFilter(scope))
	}
	terms := func(field string) any {
		return map[string]any{"terms": map[string]any{"field": field, "size": maxAlertEndpoints}}
	}
	body, err := json.Marshal(map[string]any{"size": 0, "track_total_hits": true, "timeout": "5s", "query": map[string]any{"bool": map[string]any{"filter": filters}},
		"aggs": map[string]any{"sources": terms("source.ip"), "targets": terms("destination.ip")}})
	if err != nil {
		return out, err
	}
	res, err := s.API.Search(s.API.Search.WithIndex(contract.SearchIndex("alerts")), s.API.Search.WithBody(bytes.NewReader(body)), s.API.Search.WithAllowNoIndices(true),
		s.API.Search.WithIgnoreUnavailable(true), s.API.Search.WithAllowPartialSearchResults(false), s.API.Search.WithContext(ctx))
	type aggregation struct {
		Other   int64 `json:"sum_other_doc_count"`
		Buckets []struct {
			Key   string `json:"key"`
			Count int64  `json:"doc_count"`
		} `json:"buckets"`
	}
	var decoded struct {
		TimedOut bool `json:"timed_out"`
		Hits     struct {
			Total struct {
				Value int64 `json:"value"`
			} `json:"total"`
		} `json:"hits"`
		Aggregations struct{ Sources, Targets aggregation } `json:"aggregations"`
	}
	if err = response(res, err, &decoded); err != nil {
		return out, err
	}
	if decoded.TimedOut {
		return out, analytics.ErrIncomplete
	}
	list := func(value aggregation) []AddressCount {
		rows := make([]AddressCount, 0, len(value.Buckets))
		for _, bucket := range value.Buckets {
			rows = append(rows, AddressCount{bucket.Key, bucket.Count})
		}
		return rows
	}
	out.Total, out.Sources, out.Targets = decoded.Hits.Total.Value, list(decoded.Aggregations.Sources), list(decoded.Aggregations.Targets)
	out.Complete = decoded.Aggregations.Sources.Other == 0 && decoded.Aggregations.Targets.Other == 0
	return out, nil
}
