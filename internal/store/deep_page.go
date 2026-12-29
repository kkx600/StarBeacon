package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
)

const (
	// resultWindow 是检索服务一次查询可以跳过的最大条数（index.max_result_window 的默认值）。
	resultWindow = 10_000
	// maxOffset 只防止页码溢出，不限制实际可以浏览的记录数。
	maxOffset = 1_000_000_000
	// pageSlices 是每次定位划分的时间段数。
	pageSlices = 2_000
)

// pageCut 是目标页的取数起点：早于 end 的记录中跳过 skip 条，或从 after 之后继续。
type pageCut struct {
	end       time.Time
	skip      int64
	after     []json.RawMessage
	total     int64
	protocols []protocolBucket
}

type protocolBucket struct {
	Key   string `json:"key"`
	Count int64  `json:"doc_count"`
}

// locatePage 定位前 1 万条之后的页。列表按时间从新到旧排列，先按时间段计数，找到目标页所在的一段，
// 再逐级细分到这一段内需要跳过的条数不超过一次查询的上限。翻到任意页的开销相同，不需要保存游标。
func (s *Elasticsearch) locatePage(ctx context.Context, tenant, stream string, q model.SearchRequest, kinds []string, extra []any, runtime, aggregations map[string]any) (pageCut, error) {
	size := int64(q.PageSize)
	cut := pageCut{end: q.End, skip: int64(q.Page-1) * size}
	start, end := q.Start, q.End
	for level := 0; ; level++ {
		interval := max(1, (end.Sub(start).Milliseconds()+pageSlices-1)/pageSlices)
		part := q
		part.Start, part.End = start, end
		query, err := eventQuery(tenant, part, kinds, extra)
		if err != nil {
			return cut, err
		}
		aggs := map[string]any{"slices": map[string]any{"date_histogram": map[string]any{"field": "@timestamp", "fixed_interval": fmt.Sprintf("%dms", interval), "min_doc_count": 1, "order": map[string]string{"_key": "desc"}}}}
		if level == 0 {
			maps.Copy(aggs, aggregations)
		}
		body := map[string]any{"size": 0, "track_total_hits": level == 0, "timeout": searchTimeout, "query": map[string]any{"bool": query}, "aggs": aggs}
		if runtime != nil {
			body["runtime_mappings"] = runtime
		}
		var page struct {
			partialSearch
			Hits struct {
				Total struct {
					Value int64 `json:"value"`
				} `json:"total"`
			} `json:"hits"`
			Aggregations struct {
				Slices struct {
					Buckets []struct {
						Key   int64 `json:"key"`
						Count int64 `json:"doc_count"`
					} `json:"buckets"`
				} `json:"slices"`
				Protocols struct {
					Buckets []protocolBucket `json:"buckets"`
				} `json:"protocols"`
			} `json:"aggregations"`
		}
		if err := s.searchPart(ctx, stream, body, &page, &page.partialSearch); err != nil {
			return cut, err
		}
		if level == 0 {
			cut.total, cut.protocols = page.Hits.Total.Value, page.Aggregations.Protocols.Buckets
			if cut.skip >= cut.total {
				return cut, nil
			}
		}
		found := false
		for _, slice := range page.Aggregations.Slices.Buckets {
			if cut.skip >= slice.Count {
				cut.skip -= slice.Count
				continue
			}
			found = true
			from := time.UnixMilli(slice.Key).UTC()
			if until := from.Add(time.Duration(interval) * time.Millisecond); until.Before(end) {
				end = until
			}
			if from.After(start) {
				start = from
			}
			cut.end = end
			break
		}
		if !found {
			// 两次查询之间有记录到期清理，目标页已经不存在。
			cut.total = min(cut.total, int64(q.Page-1)*size)
			return cut, nil
		}
		if cut.skip+size <= resultWindow {
			return cut, nil
		}
		if interval == 1 {
			return cut, s.skipWithin(ctx, tenant, stream, q, kinds, extra, runtime, &cut)
		}
	}
}

// skipWithin 处理同一毫秒内超过 1 万条的情况，例如时间只精确到秒的来源。只取排序值，逐批跳过。
func (s *Elasticsearch) skipWithin(ctx context.Context, tenant, stream string, q model.SearchRequest, kinds []string, extra []any, runtime map[string]any, cut *pageCut) error {
	q.End = cut.end
	query, err := eventQuery(tenant, q, kinds, extra)
	if err != nil {
		return err
	}
	for remaining := cut.skip; remaining > 0; {
		size := min(remaining, resultWindow)
		body := map[string]any{"size": size, "track_total_hits": false, "timeout": searchTimeout, "_source": false, "query": map[string]any{"bool": query}, "sort": eventOrder}
		if runtime != nil {
			body["runtime_mappings"] = runtime
		}
		if cut.after != nil {
			body["search_after"] = cut.after
		}
		var page struct {
			partialSearch
			Hits struct {
				Hits []struct {
					Sort []json.RawMessage `json:"sort"`
				} `json:"hits"`
			} `json:"hits"`
		}
		if err := s.searchPart(ctx, stream, body, &page, &page.partialSearch); err != nil {
			return err
		}
		count := len(page.Hits.Hits)
		if int64(count) != size || len(page.Hits.Hits[count-1].Sort) != 2 {
			return fmt.Errorf("事件检索在翻页过程中发生变化，请重试")
		}
		cut.after = page.Hits.Hits[count-1].Sort
		remaining -= size
	}
	return nil
}

var eventOrder = []any{map[string]string{"@timestamp": "desc"}, map[string]string{"event_id": "asc"}}

// 列表检索的时限。数据很多且还没有缓存时，首次检索要从磁盘读取，需要十秒左右。
const (
	searchBudget  = 20 * time.Second
	searchTimeout = "18s"
)

// ErrSearchSlow 表示检索服务正常，但范围内的数据没有在时限内读完。
var ErrSearchSlow = errors.New("检索没有在时限内完成，请缩小时间范围或增加条件后重试")

func slowSearch(err error, state *partialSearch) error {
	if errors.Is(err, context.DeadlineExceeded) || err == nil && state.TimedOut != nil && *state.TimedOut {
		return ErrSearchSlow
	}
	return err
}

// partialSearch 用于确认检索覆盖了全部分片。
type partialSearch struct {
	TimedOut *bool `json:"timed_out"`
	Shards   struct {
		Total      *int `json:"total"`
		Successful *int `json:"successful"`
		Failed     *int `json:"failed"`
	} `json:"_shards"`
}

func (p partialSearch) complete() bool {
	return p.TimedOut != nil && !*p.TimedOut && p.Shards.Total != nil && *p.Shards.Total >= 0 && p.Shards.Successful != nil && *p.Shards.Successful == *p.Shards.Total &&
		p.Shards.Failed != nil && *p.Shards.Failed == 0
}

func (s *Elasticsearch) searchPart(ctx context.Context, stream string, body map[string]any, out any, state *partialSearch) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	res, err := s.API.Search(s.API.Search.WithIndex(contract.SearchIndex(stream)), s.API.Search.WithBody(bytes.NewReader(raw)), s.API.Search.WithAllowPartialSearchResults(false), s.API.Search.WithAllowNoIndices(true), s.API.Search.WithContext(ctx))
	if err = slowSearch(response(res, err, out), state); err != nil {
		return err
	}
	if !state.complete() {
		return fmt.Errorf("事件检索结果不完整，不能确认命中数量")
	}
	return nil
}
