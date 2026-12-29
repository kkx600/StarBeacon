package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/elastic/go-elasticsearch/v9/esapi"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/intelligence"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/searchsnapshot"
)

const (
	snapshotPageSize = 2000
	// snapshotBytes 限制回测等在内存中处理的事件总量。
	snapshotBytes = 8 << 20
)
const intelligenceSnapshotPageSize = 16

type snapshotShards struct {
	Total      *int `json:"total"`
	Successful *int `json:"successful"`
	Skipped    *int `json:"skipped"`
	Failed     *int `json:"failed"`
}

func (s snapshotShards) complete() bool {
	return s.Total != nil && *s.Total >= 0 && s.Successful != nil && *s.Successful == *s.Total && s.Skipped != nil && *s.Skipped >= 0 && *s.Skipped <= *s.Total && s.Failed != nil && *s.Failed == 0
}

type snapshotPage struct {
	PITID    string         `json:"pit_id"`
	TimedOut *bool          `json:"timed_out"`
	Shards   snapshotShards `json:"_shards"`
	Hits     struct {
		Total struct {
			Value    *int64 `json:"value"`
			Relation string `json:"relation"`
		} `json:"total"`
		Hits []struct {
			ID     string            `json:"_id"`
			Index  string            `json:"_index"`
			Source model.Alert       `json:"_source"`
			Sort   []json.RawMessage `json:"sort"`
		} `json:"hits"`
	} `json:"hits"`
}

var snapshotFields = []string{"schema_version", "event_id", "tenant_id", "sensor_id", "sensor_registration_id", "source_generation_id", "source_offset", "sequence", "raw_sha256", "@timestamp", "observed_at", "received_at", "event.kind", "source.ip", "source.port", "source.mac", "destination.ip", "destination.port", "destination.mac", "network.transport", "network.protocol", "rule.id", "rule.revision", "rule.name", "http.method", "http.hostname", "http.path", "suricata.flow_id", "severity", "evidence_status"}

// ExportEvents 在同一 PIT 内读取全部命中；任何失败均不返回部分文件。
// authorize 在各批次前后回读当前会话，撤权后不继续读取或交付内容。
func (s *Elasticsearch) ExportEvents(ctx context.Context, tenant, dataset string, q model.TrafficSearchRequest, authorize func(context.Context) error) ([]byte, int, error) {
	csv := searchsnapshot.NewCSV()
	count, err := s.scanSnapshot(ctx, tenant, dataset, q, searchsnapshot.MaxRows, authorize, csv.Append)
	if err != nil {
		return nil, 0, err
	}
	return csv.Bytes(), count, nil
}

// SnapshotEvents 与导出共用同一套 PIT、分片、身份、去重与授权核对，不包含原始载荷。
// 达到上限、取消或释放失败均不交付部分事实集合。
func (s *Elasticsearch) SnapshotEvents(ctx context.Context, tenant, dataset string, q model.TrafficSearchRequest, maximum int, authorize func(context.Context) error) ([]model.Alert, error) {
	items := []model.Alert{}
	encodedBytes := 0
	_, err := s.scanSnapshot(ctx, tenant, dataset, q, maximum, authorize, func(item model.Alert) error {
		encoded, err := json.Marshal(item)
		if err != nil {
			return err
		}
		if len(encoded) > snapshotBytes-encodedBytes {
			return searchsnapshot.ErrLimit
		}
		encodedBytes += len(encoded)
		items = append(items, item)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return items, nil
}

func (s *Elasticsearch) scanSnapshot(ctx context.Context, tenant, dataset string, q model.TrafficSearchRequest, maximum int, authorize func(context.Context) error, visit func(model.Alert) error) (count int, err error) {
	return s.scanSnapshotProjection(ctx, tenant, dataset, q, maximum, authorize, visit, false)
}

// ScanIntelligenceEvents 只在内部匹配器读取原文，沿用导出的租户、来源、时间与快照完整性核对。
func (s *Elasticsearch) ScanIntelligenceEvents(ctx context.Context, tenant string, input intelligence.HistoryInput, authorize func(context.Context) error, visit func([]model.Alert) error) (int, error) {
	q := model.TrafficSearchRequest{SearchRequest: model.SearchRequest{Start: input.Start, End: input.End}, SensorID: input.SensorID}
	page := make([]model.Alert, 0, intelligenceSnapshotPageSize)
	count, err := s.scanSnapshotProjection(ctx, tenant, input.Dataset, q, intelligence.MaxHistoryEvents, authorize, func(item model.Alert) error {
		if err := verifyIntelligenceOriginal(item); err != nil {
			return err
		}
		page = append(page, item)
		if len(page) == intelligenceSnapshotPageSize {
			if err := visit(page); err != nil {
				return err
			}
			page = page[:0]
		}
		return nil
	}, true)
	if err != nil {
		return 0, err
	}
	if len(page) > 0 {
		if err := visit(page); err != nil {
			return 0, err
		}
	}
	return count, nil
}

func verifyIntelligenceOriginal(item model.Alert) error {
	if item.Event.Original == "" {
		return nil
	}
	if item.Event.Kind == "alert" && strings.HasPrefix(item.Event.Dataset, "设备告警 · ") {
		// 设备证据的摘要来自封装内的原文。校验副本保留匹配器所需的原始事件。
		return freezeDeviceEndpoint(&item)
	}
	if len(item.Event.Original) > contract.MaxPayloadBytes || intelligence.RawHash([]byte(item.Event.Original)) != item.RawSHA256 {
		return errors.New("情报回溯事件原文摘要不符")
	}
	return nil
}

func (s *Elasticsearch) scanSnapshotProjection(ctx context.Context, tenant, dataset string, q model.TrafficSearchRequest, maximum int, authorize func(context.Context) error, visit func(model.Alert) error, withOriginal bool) (count int, err error) {
	if !contract.ValidID(tenant) || authorize == nil || visit == nil || maximum < 1 || maximum > searchsnapshot.MaxRows {
		return 0, errors.New("导出身份或授权核验未配置")
	}
	kinds, extra := []string{"alert"}, []any(nil)
	switch dataset {
	case "alerts":
		if q.EventKind != "" || q.SensorID != "" || q.RegistrationID != "" || q.GenerationID != "" || q.FlowID != "" {
			return 0, errors.New("告警导出不能混用协议来源条件")
		}
		err = ValidateSearch(&q.SearchRequest)
	case "context":
		err = ValidateTrafficSearch(&q)
		kinds, extra = trafficScope(q)
	default:
		return 0, errors.New("导出数据集无效")
	}
	if err != nil {
		return 0, err
	}
	return s.scanEventPIT(ctx, tenant, dataset, q.SearchRequest, kinds, extra, maximum, authorize, visit, withOriginal)
}

// maximum 为零时逐页统计全部匹配事件；导出和回溯入口仍各自校验原有上限。
func (s *Elasticsearch) scanEventPIT(ctx context.Context, tenant, dataset string, q model.SearchRequest, kinds []string, extra []any, maximum int, authorize func(context.Context) error, visit func(model.Alert) error, withOriginal bool) (count int, err error) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	if err = authorize(ctx); err != nil {
		return 0, err
	}
	query, err := eventQuery(tenant, q, kinds, extra)
	if err != nil {
		return 0, err
	}
	filter, _ := json.Marshal(map[string]any{"index_filter": map[string]any{"bool": query}})
	pit, shards, err := s.openEventPIT(ctx, dataset, filter)
	if err != nil {
		return 0, err
	}
	defer func() {
		if closeErr := s.closeEventPIT(ctx, pit); closeErr != nil {
			err = errors.Join(err, closeErr)
			count = 0
		}
	}()
	if !shards.complete() {
		return 0, errors.New("检索快照分片不完整")
	}
	activeShards := *shards.Total - *shards.Skipped
	fields, pageSize := snapshotFields, snapshotPageSize
	if withOriginal {
		fields, pageSize = append(slices.Clone(fields), "event.dataset", "event.original"), intelligenceSnapshotPageSize
	}
	seen := make(map[string]bool)
	var after json.Number
	total := int64(-1)
	for {
		if err = authorize(ctx); err != nil {
			return 0, err
		}
		body := map[string]any{"size": pageSize, "track_total_hits": true, "timeout": "5s", "query": map[string]any{"bool": query}, "pit": map[string]string{"id": pit, "keep_alive": "1m"}, "sort": []any{map[string]string{"_shard_doc": "asc"}}, "_source": fields}
		if after != "" {
			body["search_after"] = []json.Number{after}
		}
		encoded, _ := json.Marshal(body)
		var page snapshotPage
		res, err := s.API.Search(s.API.Search.WithBody(bytes.NewReader(encoded)), s.API.Search.WithAllowPartialSearchResults(false), s.API.Search.WithContext(ctx))
		if err = snapshotResponse(res, err, &page); err != nil {
			return 0, err
		}
		// 每次搜索都可能替换 PIT 身份，后续读取和最终关闭均使用最新身份。
		if validPIT(page.PITID) {
			pit = page.PITID
		} else {
			return 0, errors.New("检索快照续期身份无效")
		}
		if page.TimedOut == nil || *page.TimedOut || !page.Shards.complete() || *page.Shards.Total != activeShards || page.Hits.Total.Value == nil || *page.Hits.Total.Value < 0 || page.Hits.Total.Relation != "eq" || page.Hits.Hits == nil {
			return 0, errors.New("快照结果不完整，导出未生成")
		}
		if total == -1 {
			total = *page.Hits.Total.Value
		}
		if maximum > 0 && total > int64(maximum) {
			return 0, searchsnapshot.ErrLimit
		}
		if total != *page.Hits.Total.Value || int64(len(page.Hits.Hits)) != min(int64(pageSize), total-int64(count)) {
			return 0, errors.New("快照计数或分页完整性不一致")
		}
		for _, hit := range page.Hits.Hits {
			allowed := false
			for _, kind := range kinds {
				allowed = allowed || kind == hit.Source.Event.Kind
			}
			if !contract.IndexServes(hit.Index, dataset) || !contract.ValidID(hit.Source.EventID) || !contract.DocumentServes(hit.ID, hit.Source.EventID) || hit.Source.TenantID != tenant || !allowed || hit.Source.Timestamp.Before(q.Start) || !hit.Source.Timestamp.Before(q.End) || seen[hit.Source.EventID] || !withOriginal && hit.Source.Event.Original != "" || len(hit.Sort) != 1 {
				return 0, errors.New("导出记录与身份、时间或来源约束不一致")
			}
			number := string(hit.Sort[0])
			ordinal, sortErr := strconv.ParseInt(number, 10, 64)
			if sortErr != nil || ordinal < 0 || strconv.FormatInt(ordinal, 10) != number {
				return 0, errors.New("快照排序游标无效")
			}
			if after != "" {
				previous, _ := after.Int64()
				if ordinal <= previous {
					return 0, errors.New("快照排序未向前推进")
				}
			}
			seen[hit.Source.EventID], after = true, json.Number(number)
			if err = verifyWorkflowHit(q, hit.Source); err != nil {
				return 0, err
			}
			if err = visit(hit.Source); err != nil {
				return 0, err
			}
			count++
		}
		if err = authorize(ctx); err != nil {
			return 0, err
		}
		if int64(count) == total {
			return count, nil
		}
	}
}

func (s *Elasticsearch) openEventPIT(ctx context.Context, dataset string, filter []byte) (string, snapshotShards, error) {
	var opened struct {
		ID     string         `json:"id"`
		Shards snapshotShards `json:"_shards"`
	}
	res, err := s.API.OpenPointInTime([]string{contract.SearchIndex(dataset)}, time.Minute, s.API.OpenPointInTime.WithAllowPartialSearchResults(false), s.API.OpenPointInTime.WithIgnoreUnavailable(false), s.API.OpenPointInTime.WithExpandWildcards("open", "closed"), s.API.OpenPointInTime.WithMaxConcurrentShardRequests(2), s.API.OpenPointInTime.WithBody(bytes.NewReader(filter)), s.API.OpenPointInTime.WithContext(ctx))
	if err := snapshotResponse(res, err, &opened); err != nil {
		return "", snapshotShards{}, err
	}
	if !validPIT(opened.ID) {
		return "", snapshotShards{}, errors.New("检索快照身份缺失或超限")
	}
	return opened.ID, opened.Shards, nil
}

func (s *Elasticsearch) closeEventPIT(ctx context.Context, pit string) error {
	// 客户端取消也必须释放快照；使用独立、严格有界的清理期限。
	cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	body, _ := json.Marshal(map[string]string{"id": pit})
	var closed struct {
		Succeeded *bool `json:"succeeded"`
		Freed     *int  `json:"num_freed"`
	}
	res, closeErr := s.API.ClosePointInTime(bytes.NewReader(body), s.API.ClosePointInTime.WithContext(cleanup))
	closeErr = snapshotResponse(res, closeErr, &closed)
	if closeErr == nil && (closed.Succeeded == nil || !*closed.Succeeded || closed.Freed == nil || *closed.Freed < 0) {
		closeErr = errors.New("检索快照释放未确认")
	}
	return closeErr
}

func validPIT(id string) bool {
	return len(id) > 0 && len(id) <= 65536 && strings.IndexFunc(id, func(r rune) bool { return r < 33 || r > 126 }) == -1
}

func snapshotResponse(res *esapi.Response, err error, target any) error {
	if err != nil {
		if res != nil && res.Body != nil {
			res.Body.Close()
		}
		return err
	}
	defer res.Body.Close()
	if res.IsError() {
		return fmt.Errorf("检索快照请求失败：%d", res.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 16*1024*1024+1))
	if err != nil || len(raw) > 16*1024*1024 {
		return errors.New("检索快照响应读取失败或超过预算")
	}
	return json.Unmarshal(raw, target)
}
