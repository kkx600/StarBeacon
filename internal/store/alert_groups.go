package store

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
)

var ErrAlertGroupCursor = errors.New("告警聚合续点无效，请重新检索")

const alertGroupWindow = 5 * time.Minute

type alertGroupKey struct {
	Window *int64  `json:"window"`
	Sensor string  `json:"sensor"`
	Rule   *string `json:"rule"`
}

type alertGroupCursor struct {
	Scope string        `json:"scope"`
	Key   alertGroupKey `json:"key"`
}

func (k alertGroupKey) valid(q model.SearchRequest) bool {
	if k.Window == nil || !contract.ValidID(k.Sensor) || (k.Rule != nil && (len(*k.Rule) == 0 || len(*k.Rule) > 128)) {
		return false
	}
	at := time.UnixMilli(*k.Window)
	return at.Equal(at.Truncate(alertGroupWindow)) && !at.Before(q.Start.Truncate(alertGroupWindow)) && at.Before(q.End)
}

func (s *Elasticsearch) AlertGroups(ctx context.Context, tenant string, q model.SearchRequest, before string) (model.AlertGroupPage, error) {
	page := model.AlertGroupPage{Items: []model.AlertGroup{}}
	if !contract.ValidID(tenant) || ValidateSearch(&q) != nil || q.Page != 1 || len(before) > 1024 {
		return page, ErrAlertGroupCursor
	}
	query, err := eventQuery(tenant, q, []string{"alert"}, nil)
	if err != nil {
		return page, err
	}
	encodedQuery, _ := json.Marshal(query)
	scope := Hash(string(encodedQuery))
	composite := map[string]any{"size": q.PageSize, "sources": []any{
		map[string]any{"window": map[string]any{"date_histogram": map[string]any{"field": "@timestamp", "fixed_interval": "5m", "order": "desc"}}},
		map[string]any{"sensor": map[string]any{"terms": map[string]any{"field": "sensor_id"}}},
		map[string]any{"rule": map[string]any{"terms": map[string]any{"field": "rule.id", "missing_bucket": true}}},
	}}
	var cursor alertGroupCursor
	if before != "" {
		payload, err := base64.RawURLEncoding.DecodeString(before)
		if err != nil || json.Unmarshal(payload, &cursor) != nil || cursor.Scope != scope || !cursor.Key.valid(q) {
			return page, ErrAlertGroupCursor
		}
		composite["after"] = cursor.Key
	}
	body, _ := json.Marshal(map[string]any{
		"size": 0, "track_total_hits": true, "timeout": "5s", "query": map[string]any{"bool": query},
		"aggs": map[string]any{"groups": map[string]any{"composite": composite}},
	})
	var result struct {
		TimedOut *bool          `json:"timed_out"`
		Shards   snapshotShards `json:"_shards"`
		Hits     struct {
			Total struct {
				Count    *int64 `json:"value"`
				Relation string `json:"relation"`
			} `json:"total"`
		} `json:"hits"`
		Aggregations struct {
			Groups struct {
				After   alertGroupKey `json:"after_key"`
				Buckets []struct {
					Key   alertGroupKey `json:"key"`
					Count int64         `json:"doc_count"`
				} `json:"buckets"`
			} `json:"groups"`
		} `json:"aggregations"`
	}
	res, err := s.API.Search(s.API.Search.WithIndex(contract.SearchIndex("alerts")), s.API.Search.WithBody(bytes.NewReader(body)), s.API.Search.WithAllowPartialSearchResults(false), s.API.Search.WithAllowNoIndices(true), s.API.Search.WithContext(ctx))
	if err = response(res, err, &result); err != nil {
		return page, err
	}
	buckets := result.Aggregations.Groups.Buckets
	invalid := errors.New("告警聚合结果不完整")
	if result.TimedOut == nil || *result.TimedOut || !result.Shards.complete() || result.Hits.Total.Count == nil || *result.Hits.Total.Count < 0 || result.Hits.Total.Relation != "eq" {
		return page, invalid
	}
	page.Total = *result.Hits.Total.Count
	if buckets == nil && page.Total != 0 || len(buckets) > q.PageSize {
		return page, invalid
	}
	var count int64
	for _, bucket := range buckets {
		if !bucket.Key.valid(q) || bucket.Count < 1 || bucket.Count > page.Total-count {
			return model.AlertGroupPage{}, invalid
		}
		group := model.AlertGroup{Window: time.UnixMilli(*bucket.Key.Window).UTC(), SensorID: bucket.Key.Sensor, Count: bucket.Count}
		if bucket.Key.Rule != nil {
			group.RuleID = *bucket.Key.Rule
		}
		count += bucket.Count
		page.Items = append(page.Items, group)
	}
	if len(buckets) == q.PageSize && count < page.Total {
		after := result.Aggregations.Groups.After
		if !after.valid(q) {
			return model.AlertGroupPage{}, invalid
		}
		payload, _ := json.Marshal(alertGroupCursor{Scope: scope, Key: after})
		page.Next = base64.RawURLEncoding.EncodeToString(payload)
		if page.Next == before {
			return model.AlertGroupPage{}, invalid
		}
	}
	return page, nil
}
