package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/elastic/elastic-transport-go/v8/elastictransport"
	"github.com/elastic/go-elasticsearch/v9/esapi"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/normalize"
	"github.com/kkx600/StarBeacon/internal/searchfilter"
	"github.com/kkx600/StarBeacon/internal/traffic"
	"golang.org/x/sync/singleflight"
)

type Elasticsearch struct {
	API     *esapi.API
	client  *elastictransport.Client
	mu      sync.Mutex
	indices map[string]bool
	// timed 记录已核对的索引是否使用时间开头的文档标识，与 indices 同步维护。
	timed       map[string]bool
	policies    map[int]bool
	templates   map[string]bool
	indexFlight singleflight.Group
	// Layout 只决定新建共享索引的主分片与副本；保留期和时间分区由路由冻结的索引名称决定。
	Layout contract.IndexLayout
}

// maxPolicyDays 覆盖最长 3650 天的保留期与最长一个月的分区跨度。
const maxPolicyDays = 3650 + 31

type IndexItemError struct{ Status int }

func (e *IndexItemError) Error() string { return fmt.Sprintf("ES 分项写入失败: %d", e.Status) }

type IndexCreateError struct {
	Status          int
	CapacityLimited bool
}

func (e *IndexCreateError) Error() string {
	if e.CapacityLimited {
		return "ES 分片容量不足，索引尚未创建；请核对过期索引回收或集群容量"
	}
	return fmt.Sprintf("创建索引失败: %d", e.Status)
}

func OpenES(address, key string) (*Elasticsearch, error) {
	// 多个节点用逗号分隔，请求轮流发送，某个节点连不上时改用其他节点。
	var nodes []*url.URL
	for _, item := range strings.Split(address, ",") {
		u, e := url.Parse(strings.TrimSpace(item))
		if e != nil || u.Host == "" {
			return nil, fmt.Errorf("ES 地址不合法")
		}
		nodes = append(nodes, u)
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.MaxIdleConnsPerHost = 64
	t.ResponseHeaderTimeout = 15 * time.Second
	c, e := elastictransport.New(elastictransport.Config{URLs: nodes, APIKey: key, Transport: t, MaxRetries: 2, RetryOnStatus: []int{429, 502, 503, 504}})
	if e != nil {
		return nil, e
	}
	return &Elasticsearch{API: esapi.New(c), client: c, indices: map[string]bool{}, timed: map[string]bool{}, policies: map[int]bool{}, templates: map[string]bool{}}, nil
}
func (s *Elasticsearch) Ping(ctx context.Context) error {
	res, e := s.API.Info(s.API.Info.WithContext(ctx))
	if e != nil {
		return e
	}
	defer res.Body.Close()
	if res.IsError() {
		return fmt.Errorf("ES 健康检查失败: %d", res.StatusCode)
	}
	return nil
}
func response(res *esapi.Response, err error, target any) error {
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.IsError() {
		return fmt.Errorf("ES 请求失败: %d", res.StatusCode)
	}
	if target == nil {
		_, e := io.Copy(io.Discard, res.Body)
		return e
	}
	return json.NewDecoder(io.LimitReader(res.Body, 16*1024*1024)).Decode(target)
}

// EnsurePolicy 确认共享事件与日志模板；生命周期策略随索引按「保留天数+分区跨度」建立。
func (s *Elasticsearch) EnsurePolicy(ctx context.Context) error {
	for _, template := range []sharedTemplate{sharedEventTemplate, sharedLogTemplate, contextLogsDBTemplate, logsLogsDBTemplate} {
		if err := s.ensureSharedTemplate(ctx, template); err != nil {
			return err
		}
	}
	return nil
}
func retentionPolicyName(days int) string {
	return fmt.Sprintf("sb-retention-%dd", days)
}
func (s *Elasticsearch) ensureRetentionPolicy(ctx context.Context, days int) error {
	if days < 1 || days > maxPolicyDays {
		return fmt.Errorf("索引生命周期期限超出支持范围")
	}
	s.mu.Lock()
	known := s.policies[days]
	s.mu.Unlock()
	if known {
		return nil
	}
	_, err, _ := s.indexFlight.Do("policy/"+retentionPolicyName(days), func() (any, error) {
		s.mu.Lock()
		known := s.policies[days]
		s.mu.Unlock()
		if known {
			return nil, nil
		}
		exists, err := s.retentionPolicyExists(ctx, days)
		if err != nil {
			return nil, err
		}
		if !exists {
			body := fmt.Sprintf(`{"policy":{"phases":{"delete":{"min_age":"%dd","actions":{"delete":{}}}}}}`, days)
			res, err := s.API.ILM.PutLifecycle(strings.NewReader(body), retentionPolicyName(days), s.API.ILM.PutLifecycle.WithContext(ctx))
			if err = response(res, err, nil); err != nil {
				return nil, err
			}
			if ready, err := s.retentionPolicyExists(ctx, days); err != nil || !ready {
				if err != nil {
					return nil, err
				}
				return nil, fmt.Errorf("索引生命周期创建结果未确认")
			}
		}
		s.mu.Lock()
		s.policies[days] = true
		s.mu.Unlock()
		return nil, nil
	})
	return err
}
func (s *Elasticsearch) IndexKnown(index string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.indices[index]
}

// timedIndexAlias 标记使用时间开头文档标识的索引。升级时已经存在的索引没有这个别名，继续使用原来的标识，避免重投的批次写入两份。
const timedIndexAlias = "sb-time-ordered-id"

// documentID 返回事件在指定索引中的文档标识。
func (s *Elasticsearch) documentID(index, eventID string, at time.Time) string {
	s.mu.Lock()
	timed := s.timed[index]
	s.mu.Unlock()
	if timed {
		return contract.DocumentID(eventID, at)
	}
	return eventID
}

const mapping = `{"dynamic":"strict","properties":{
"schema_version":{"type":"keyword"},"event_id":{"type":"keyword"},"tenant_id":{"type":"keyword"},"sensor_id":{"type":"keyword"},"sensor_registration_id":{"type":"keyword"},"source_generation_id":{"type":"keyword"},"source_offset":{"type":"keyword"},"sequence":{"type":"keyword"},"raw_sha256":{"type":"keyword"},"@timestamp":{"type":"date_nanos"},"observed_at":{"type":"date_nanos"},"received_at":{"type":"date_nanos"},
"event":{"properties":{"kind":{"type":"keyword"},"dataset":{"type":"keyword"},"original":{"type":"text","index":false}}},
"source":{"properties":{"ip":{"type":"ip"},"port":{"type":"integer"},"mac":{"type":"keyword"}}},"destination":{"properties":{"ip":{"type":"ip"},"port":{"type":"integer"},"mac":{"type":"keyword"}}},
"network":{"properties":{"transport":{"type":"keyword"},"protocol":{"type":"keyword"}}},"rule":{"properties":{"id":{"type":"keyword"},"revision":{"type":"keyword"},"name":{"type":"text","fields":{"keyword":{"type":"keyword","ignore_above":512}}}}},
"http":{"properties":{"method":{"type":"keyword"},"hostname":{"type":"keyword"},"path":{"type":"wildcard"}}},"suricata":{"properties":{"flow_id":{"type":"keyword"},"action":{"type":"keyword"}}},"severity":{"type":"keyword"},"evidence_status":{"type":"keyword"},
"application":` + applicationMapping + `}}`

const applicationMapping = `{"properties":{"schema_version":{"type":"keyword"},"deployment_id":{"type":"keyword"},"state_sha256":{"type":"keyword"},"raw_sha256":{"type":"keyword"},"product_id":{"type":"keyword"},"product_name":{"type":"keyword","ignore_above":512},"category_id":{"type":"keyword"},"result":{"properties":{"schema_version":{"type":"keyword"},"origin":{"type":"keyword"},"protocol":{"type":"keyword"},"status":{"type":"keyword"},"reason":{"type":"keyword"},"evaluated_at":{"type":"date_nanos"},"observation_sha256":{"type":"keyword"},"rules_sha256":{"type":"keyword"},"rule_count":{"type":"short"},"matched_rule_count":{"type":"short"},"matches":{"type":"object","enabled":false},"limited":{"type":"boolean"}}}}}`

// EnsureIndex 建立共享事件索引。保留期与时间分区取自路由冻结的名称；同名既有索引须具有相同映射与生命周期。
func (s *Elasticsearch) EnsureIndex(ctx context.Context, index, partition string) error {
	target, err := contract.ParseEventIndex(index)
	if err != nil || !target.Covers(partition) {
		return fmt.Errorf("索引身份与日期分区不一致")
	}
	if s.IndexKnown(index) {
		return nil
	}
	// 共享索引从分区起点计时，并额外等待一个分区跨度，使分区内每条记录至少保留设定天数。
	policyDays, shards := target.Days+target.Period.SpanDays(), s.Layout.For(target.Stream).Shards
	template := templateForIndex(target)
	_, err, _ = s.indexFlight.Do("index/"+index, func() (any, error) {
		if s.IndexKnown(index) {
			return nil, nil
		}
		if err := s.ensureSharedTemplate(ctx, template); err != nil {
			return nil, err
		}
		if err := s.ensureRetentionPolicy(ctx, policyDays); err != nil {
			return nil, err
		}
		settings := map[string]any{"number_of_shards": shards, "number_of_replicas": s.Layout.Replicas,
			"index.lifecycle.name": retentionPolicyName(policyDays), "index.lifecycle.origination_date": target.Start.UnixMilli()}
		for name, value := range template.settings() {
			settings[name] = value
		}
		if target.Stream != "alerts" {
			// 每次刷新都会产生一个新段，段越多写入越慢。协议记录和日志最多晚 5 秒可以检索，告警仍为 1 秒。
			settings["index.refresh_interval"] = "5s"
		}
		body, e := json.Marshal(struct {
			Settings map[string]any  `json:"settings"`
			Mappings json.RawMessage `json:"mappings"`
			Aliases  map[string]any  `json:"aliases"`
		}{settings, json.RawMessage(template.mapping), map[string]any{timedIndexAlias: struct{}{}}})
		if e != nil {
			return nil, e
		}
		res, e := s.API.Indices.Create(index, s.API.Indices.Create.WithBody(bytes.NewReader(body)), s.API.Indices.Create.WithContext(ctx))
		if e != nil {
			return nil, e
		}
		defer res.Body.Close()
		if res.IsError() {
			var failure struct {
				Error struct {
					Type   string `json:"type"`
					Reason string `json:"reason"`
				} `json:"error"`
			}
			_ = json.NewDecoder(io.LimitReader(res.Body, 65536)).Decode(&failure)
			if failure.Error.Type != "resource_already_exists_exception" {
				// 不向日志透传依赖返回的原文；分片上限保持集群配置，由运维核对容量。
				limited := failure.Error.Type == "validation_exception" && strings.Contains(failure.Error.Reason, "maximum") && strings.Contains(failure.Error.Reason, "shards")
				return nil, &IndexCreateError{Status: res.StatusCode, CapacityLimited: limited}
			}
		}
		timed := !res.IsError()
		if res.IsError() || target.LogsDB {
			if timed, err = s.verifyIndex(ctx, index, template, target.Start, policyDays); err != nil {
				return nil, err
			}
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if len(s.indices) > 1024 {
			s.indices, s.timed = map[string]bool{}, map[string]bool{}
		}
		s.indices[index], s.timed[index] = true, timed
		return nil, nil
	})
	return err
}
func (s *Elasticsearch) Bulk(ctx context.Context, index string, items []model.Alert) []error {
	ids := make([]string, len(items))
	docs := make([]json.RawMessage, len(items))
	for i, item := range items {
		ids[i] = s.documentID(index, item.EventID, item.Timestamp)
		raw, err := json.Marshal(item)
		if err != nil {
			out := make([]error, len(items))
			for i := range out {
				out[i] = err
			}
			return out
		}
		docs[i] = raw
	}
	fields := []string{"tenant_id", "event_id", "raw_sha256", "source_generation_id", "source_offset"}
	return s.bulkDocuments(ctx, index, ids, docs, fields, func(i int, stored json.RawMessage) error {
		var actual model.Alert
		if err := json.Unmarshal(stored, &actual); err != nil {
			return err
		}
		want := items[i]
		if actual.TenantID != want.TenantID || actual.EventID != want.EventID || actual.RawSHA256 != want.RawSHA256 || actual.SourceGenerationID != want.SourceGenerationID || actual.SourceOffset != want.SourceOffset {
			return fmt.Errorf("不可变事件发生冲突")
		}
		return nil
	})
}

// bulkDocuments 只新增文档。标识已存在时读取 fields 指定的字段（为空则读取全文），由 same 判断是否同一内容的重投。
func (s *Elasticsearch) bulkDocuments(ctx context.Context, index string, ids []string, docs []json.RawMessage, fields []string, same func(int, json.RawMessage) error) []error {
	out := make([]error, len(ids))
	if len(ids) == 0 {
		return out
	}
	var b bytes.Buffer
	for i, id := range ids {
		meta, _ := json.Marshal(map[string]any{"create": map[string]string{"_id": id}})
		b.Write(meta)
		b.WriteByte('\n')
		b.Write(docs[i])
		b.WriteByte('\n')
	}
	var result struct {
		Items []map[string]struct {
			Status int    `json:"status"`
			ID     string `json:"_id"`
		} `json:"items"`
	}
	res, e := s.API.Bulk(&b, s.API.Bulk.WithIndex(index), s.API.Bulk.WithFilterPath("items.create.status", "items.create._id"), s.API.Bulk.WithContext(ctx))
	if res != nil && res.StatusCode == 404 {
		s.forgetIndex(index)
	}
	if e = response(res, e, &result); e == nil && len(result.Items) != len(ids) {
		e = fmt.Errorf("ES 分项结果数量不匹配")
	}
	if e != nil {
		for i := range out {
			out[i] = e
		}
		return out
	}
	var existing []int
	for i, v := range result.Items {
		item := v["create"]
		switch {
		case item.ID != ids[i]:
			out[i] = fmt.Errorf("ES 分项身份不匹配")
		case item.Status == 201:
		case item.Status == 409:
			existing = append(existing, i)
		default:
			if item.Status == 404 {
				s.forgetIndex(index)
			}
			out[i] = &IndexItemError{Status: item.Status}
		}
	}
	// 每次至多核对 100 条，避免整批全文超过响应读取上限。
	for part := range slices.Chunk(existing, 100) {
		stored, e := s.storedDocuments(ctx, index, ids, part, fields)
		for _, i := range part {
			if out[i] = e; e == nil {
				out[i] = same(i, stored[ids[i]])
			}
		}
	}
	return out
}

func (s *Elasticsearch) forgetIndex(index string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.indices, index)
	delete(s.timed, index)
}

func (s *Elasticsearch) storedDocuments(ctx context.Context, index string, ids []string, positions []int, fields []string) (map[string]json.RawMessage, error) {
	wanted := make([]string, len(positions))
	for i, position := range positions {
		wanted[i] = ids[position]
	}
	body, e := json.Marshal(map[string]any{"ids": wanted})
	if e != nil {
		return nil, e
	}
	var result struct {
		Docs []struct {
			ID     string          `json:"_id"`
			Found  bool            `json:"found"`
			Source json.RawMessage `json:"_source"`
		} `json:"docs"`
	}
	res, e := s.API.Mget(bytes.NewReader(body), s.API.Mget.WithIndex(index), s.API.Mget.WithSourceIncludes(fields...), s.API.Mget.WithContext(ctx))
	if e = response(res, e, &result); e != nil {
		return nil, e
	}
	stored := make(map[string]json.RawMessage, len(result.Docs))
	for _, document := range result.Docs {
		if !document.Found {
			return nil, fmt.Errorf("已存在的文档无法读取")
		}
		stored[document.ID] = document.Source
	}
	return stored, nil
}
func ValidateSearch(q *model.SearchRequest) error {
	if q.Start.IsZero() || q.End.IsZero() || q.Start.Year() < 1 || q.End.Year() > 9999 || !q.End.After(q.Start) || q.End.Sub(q.Start) > 31*24*time.Hour {
		return fmt.Errorf("检索时间范围必须在 31 天内")
	}
	if q.Page == 0 {
		q.Page = 1
	}
	if q.PageSize == 0 {
		q.PageSize = 20
	}
	if q.Page < 1 || q.PageSize < 1 || q.PageSize > 100 || q.Page > maxOffset/q.PageSize {
		return fmt.Errorf("分页超出支持范围")
	}
	for _, ip := range []*string{&q.SourceIP, &q.DestinationIP} {
		if *ip != "" {
			address, e := netip.ParseAddr(*ip)
			if e != nil || address.Zone() != "" {
				return fmt.Errorf("检索 IP 地址不合法")
			}
			*ip = address.Unmap().String()
		}
	}
	for _, text := range []string{q.Keyword, q.Path, q.Protocol, q.Method} {
		if !utf8.ValidString(text) || strings.IndexFunc(text, unicode.IsControl) != -1 {
			return fmt.Errorf("检索条件不能包含无效编码或控制字符")
		}
	}
	if len(q.Keyword) > 256 || len(q.Path) > 1024 || len(q.Protocol) > 32 || len(q.Method) > 16 {
		return fmt.Errorf("检索条件长度超限")
	}
	if q.Severity != "" && q.Severity != "critical" && q.Severity != "high" && q.Severity != "medium" && q.Severity != "low" && q.Severity != "unknown" {
		return fmt.Errorf("严重级别不合法")
	}
	if !validWorkflowSearch(*q) {
		return fmt.Errorf("研判状态或结论不合法")
	}
	if _, e := searchfilter.Compile(q.Filter); e != nil {
		return e
	}
	return nil
}
func (s *Elasticsearch) Search(ctx context.Context, tenant string, q model.SearchRequest) (model.SearchResult, error) {
	return s.searchEvents(ctx, tenant, q, "alerts", []string{"alert"}, nil, nil, nil)
}

func (s *Elasticsearch) SearchScoped(ctx context.Context, tenant string, q model.SearchRequest, scope []AssetObservationScope) (model.SearchResult, error) {
	return s.searchEvents(ctx, tenant, q, "alerts", []string{"alert"}, []any{assetObservationFilter(scope)}, nil, nil)
}

var trafficKinds = slices.Concat([]string{"flow"}, normalize.ProtocolEvents, []string{"anomaly", "fileinfo"})

func ValidateTrafficSearch(q *model.TrafficSearchRequest) error {
	if err := ValidateSearch(&q.SearchRequest); err != nil {
		return err
	}
	if _, err := searchfilter.CompileForDataset(q.Filter, "context"); err != nil {
		return err
	}
	if q.Keyword != "" || q.Severity != "" || q.FiltersWorkflow() || q.IncludeWorkflow {
		return fmt.Errorf("流量检索不支持告警名称或告警级别条件")
	}
	if q.EventKind != "" && q.EventKind != traffic.PacketSessionKind && !slices.Contains(trafficKinds, q.EventKind) {
		return fmt.Errorf("流量记录类型不受支持")
	}
	for _, id := range []string{q.SensorID, q.RegistrationID, q.GenerationID} {
		if id != "" && !contract.ValidID(id) {
			return fmt.Errorf("流量来源标识无效")
		}
	}
	if (q.RegistrationID != "" && q.SensorID == "") || (q.GenerationID != "" && (q.SensorID == "" || q.RegistrationID == "")) {
		return fmt.Errorf("来源代次检索需要同时指定探针和注册代次")
	}
	if q.FlowID != "" {
		flow, err := strconv.ParseUint(q.FlowID, 10, 64)
		if err != nil || strconv.FormatUint(flow, 10) != q.FlowID {
			return fmt.Errorf("流标识必须为规范的 64 位无符号十进制整数")
		}
	}
	return validatePacketSessionSearch(q)
}

func (s *Elasticsearch) SearchTraffic(ctx context.Context, tenant string, q model.TrafficSearchRequest) (model.SearchResult, error) {
	return s.searchTraffic(ctx, tenant, q, nil)
}

func (s *Elasticsearch) SearchTrafficScoped(ctx context.Context, tenant string, q model.TrafficSearchRequest, scope []AssetObservationScope) (model.SearchResult, error) {
	return s.searchTraffic(ctx, tenant, q, assetObservationFilter(scope))
}

func (s *Elasticsearch) searchTraffic(ctx context.Context, tenant string, q model.TrafficSearchRequest, scope map[string]any) (model.SearchResult, error) {
	if err := ValidateTrafficSearch(&q); err != nil {
		return model.SearchResult{}, err
	}
	kinds, filters := trafficScope(q)
	if scope != nil {
		filters = append(filters, scope)
	}
	var runtime map[string]any
	if q.EventKind == traffic.PacketSessionKind {
		filters = packetSessionSearchFilters(q, filters)
		if q.Retention != "" {
			runtime = packetSessionRetentionMapping()
		}
	}
	var aggregations map[string]any
	if q.WithProtocols {
		// 早期记录把未识别写成 failed，与缺少字段合并计数。
		aggregations = map[string]any{"protocols": map[string]any{"terms": map[string]any{"field": "network.protocol", "size": 100, "missing": "failed"}}}
	}
	return s.searchEvents(ctx, tenant, q.SearchRequest, "context", kinds, filters, runtime, aggregations)
}

func trafficScope(q model.TrafficSearchRequest) ([]string, []any) {
	kinds := trafficKinds
	if q.EventKind != "" {
		kinds = []string{q.EventKind}
	}
	filters := []any{}
	if q.EventKind == traffic.PacketSessionKind {
		filters = append(filters, map[string]any{"term": map[string]string{"event.dataset": traffic.PacketSessionDataset}})
	}
	for _, pair := range []struct{ field, value string }{{"sensor_id", q.SensorID}, {"sensor_registration_id", q.RegistrationID}, {"source_generation_id", q.GenerationID}, {"suricata.flow_id", q.FlowID}} {
		if pair.value != "" {
			filters = append(filters, map[string]any{"term": map[string]string{pair.field: pair.value}})
		}
	}
	return kinds, filters
}

func (s *Elasticsearch) searchEvents(ctx context.Context, tenant string, q model.SearchRequest, stream string, kinds []string, extra []any, runtime, aggregations map[string]any) (model.SearchResult, error) {
	result := model.SearchResult{Items: []model.Alert{}, Page: q.Page, PageSize: q.PageSize}
	if !contract.ValidID(tenant) {
		return result, fmt.Errorf("租户标识不合法")
	}
	if e := ValidateSearch(&q); e != nil {
		return result, e
	}
	result.Page = q.Page
	result.PageSize = q.PageSize
	ctx, cancel := context.WithTimeout(ctx, searchBudget)
	defer cancel()
	cut, deep, part := pageCut{skip: int64(q.Page-1) * int64(q.PageSize)}, false, q
	if deep = cut.skip+int64(q.PageSize) > resultWindow; deep {
		var err error
		if cut, err = s.locatePage(ctx, tenant, stream, q, kinds, extra, runtime, aggregations); err != nil {
			return result, err
		}
		if cut.skip >= cut.total {
			result.Total, result.Protocols = cut.total, protocolCounts(cut.protocols)
			return result, nil
		}
		part.End, aggregations = cut.end, nil
	}
	boolQuery, e := eventQuery(tenant, part, kinds, extra)
	if e != nil {
		return result, e
	}
	request := map[string]any{"size": q.PageSize, "track_total_hits": true, "timeout": searchTimeout, "query": map[string]any{"bool": boolQuery}, "sort": eventOrder}
	if cut.after != nil {
		request["search_after"] = cut.after
	} else {
		request["from"] = cut.skip
	}
	if runtime != nil {
		request["runtime_mappings"] = runtime
	}
	if aggregations != nil {
		request["aggs"] = aggregations
	}
	body, _ := json.Marshal(request)
	result, e = s.readEventPage(ctx, tenant, part, stream, kinds, body, cut.skip)
	if e == nil && deep {
		result.Total, result.Protocols = cut.total, protocolCounts(cut.protocols)
	}
	return result, e
}

func protocolCounts(buckets []protocolBucket) []model.ProtocolCount {
	var out []model.ProtocolCount
	unrecognized := int64(0)
	for _, bucket := range buckets {
		if bucket.Key == "failed" || bucket.Key == "unknown" {
			unrecognized += bucket.Count
			continue
		}
		out = append(out, model.ProtocolCount{Protocol: bucket.Key, Count: bucket.Count})
	}
	if unrecognized > 0 {
		out = append(out, model.ProtocolCount{Count: unrecognized})
	}
	return out
}

// protocolAliases 把页面显示和习惯叫法换成检测引擎的协议标识。
var protocolAliases = map[string]string{
	"https": "tls", "ssl": "tls", "http/2": "http2", "http/3": "quic", "doh": "doh2", "postgresql": "pgsql", "vnc": "rfb", "kerberos": "krb5", "dce/rpc": "dcerpc", "ethernet/ip": "enip",
}

// eachWord 要求以空白分隔的每个词都命中，词的先后不限。词很多时按一整段匹配。
func eachWord(text string, clause func(string) any) []any {
	words := strings.Fields(text)
	if len(words) > 16 {
		words = []string{text}
	}
	clauses := make([]any, len(words))
	for i, word := range words {
		clauses[i] = clause(word)
	}
	return clauses
}

// ruleNameContains 按原文包含匹配。分词会把 WEB_SERVER 当成一个词，也不能用 inject 找到 Injection。
// 告警名称的取值不多，只需扫描词典。过长的名称没有原文索引，用分词结果补充。
func ruleNameContains(word string) any {
	return map[string]any{"bool": map[string]any{"minimum_should_match": 1, "should": []any{
		map[string]any{"wildcard": map[string]any{"rule.name.keyword": map[string]any{"value": searchfilter.Containing(word), "case_insensitive": true}}},
		map[string]any{"match_phrase": map[string]string{"rule.name": word}},
	}}}
}

// 列表与快照导出使用同一过滤条件，防止导出扩大查询范围。
func eventQuery(tenant string, q model.SearchRequest, kinds []string, extra []any) (map[string]any, error) {
	filter := []any{map[string]any{"term": map[string]string{"tenant_id": tenant}}, map[string]any{"range": map[string]any{"@timestamp": map[string]any{"gte": q.Start, "lt": q.End}}}}
	for _, pair := range []struct{ field, value string }{{"source.ip", q.SourceIP}, {"destination.ip", q.DestinationIP}, {"http.method", strings.ToUpper(q.Method)}, {"severity", q.Severity}} {
		if pair.value != "" {
			filter = append(filter, map[string]any{"term": map[string]string{pair.field: pair.value}})
		}
	}
	if q.Protocol != "" {
		protocol := strings.ToLower(q.Protocol)
		if alias := protocolAliases[protocol]; alias != "" {
			// 与页面显示一致：HTTPS 指 443、8443 端口上的 TLS。
			if protocol == "https" {
				filter = append(filter, map[string]any{"terms": map[string][]int{"destination.port": {443, 8443}}})
			}
			protocol = alias
		}
		filter = append(filter, map[string]any{"bool": map[string]any{"minimum_should_match": 1, "should": []any{map[string]any{"term": map[string]string{"network.protocol": protocol}}, map[string]any{"term": map[string]string{"network.transport": protocol}}}}})
	}
	if q.Path != "" {
		filter = append(filter, map[string]any{"prefix": map[string]string{"http.path": q.Path}})
	}
	boolQuery := map[string]any{"filter": filter}
	if q.Filter != "" {
		advanced, e := searchfilter.Compile(q.Filter)
		if e != nil {
			return nil, e
		}
		if advanced != nil {
			filter = append(filter, advanced)
			boolQuery["filter"] = filter
		}
	}
	if q.Keyword != "" {
		filter = append(filter, eachWord(q.Keyword, ruleNameContains)...)
	}
	if len(kinds) == 1 {
		filter = append(filter, map[string]any{"term": map[string]string{"event.kind": kinds[0]}})
	} else {
		filter = append(filter, map[string]any{"terms": map[string][]string{"event.kind": kinds}})
	}
	filter = append(filter, extra...)
	if q.FiltersWorkflow() {
		selection := q.WorkflowSelection
		if selection == nil {
			return nil, errors.New("研判状态投影未准备")
		}
		if len(selection.EventIDs) > 0 {
			clause := map[string]any{"terms": map[string][]string{"event_id": selection.EventIDs}}
			if selection.Exclude {
				boolQuery["must_not"] = []any{clause}
			} else {
				filter = append(filter, clause)
			}
		} else if !selection.Exclude {
			filter = append(filter, map[string]any{"match_none": map[string]any{}})
		}
	}
	boolQuery["filter"] = filter
	return boolQuery, nil
}

func (s *Elasticsearch) readEventPage(ctx context.Context, tenant string, q model.SearchRequest, stream string, kinds []string, body []byte, skip int64) (model.SearchResult, error) {
	result := model.SearchResult{Items: []model.Alert{}, Page: q.Page, PageSize: q.PageSize}
	var decoded struct {
		partialSearch
		Hits struct {
			Total struct {
				Value    *int64 `json:"value"`
				Relation string `json:"relation"`
			} `json:"total"`
			Hits []struct {
				ID     string      `json:"_id"`
				Index  string      `json:"_index"`
				Source model.Alert `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
		Aggregations struct {
			Protocols struct {
				Buckets []protocolBucket `json:"buckets"`
			} `json:"protocols"`
		} `json:"aggregations"`
	}
	// 共享索引由查询中的 tenant_id 过滤隔离，命中记录再逐条核对租户与数据流。
	res, e := s.API.Search(s.API.Search.WithIndex(contract.SearchIndex(stream)), s.API.Search.WithBody(bytes.NewReader(body)), s.API.Search.WithAllowPartialSearchResults(false), s.API.Search.WithAllowNoIndices(true), s.API.Search.WithContext(ctx))
	if e = response(res, e, &decoded); e != nil {
		return result, slowSearch(e, &decoded.partialSearch)
	}
	if e = slowSearch(nil, &decoded.partialSearch); e != nil {
		return result, e
	}
	// HTTP 成功不代表检索完整；无匹配索引与不可用索引须分别处理。
	if !decoded.complete() || decoded.Hits.Total.Value == nil || *decoded.Hits.Total.Value < 0 || decoded.Hits.Total.Relation != "eq" || decoded.Hits.Hits == nil {
		return result, fmt.Errorf("事件检索结果不完整，不能确认命中数量")
	}
	total := *decoded.Hits.Total.Value
	expected := min(int64(q.PageSize), max(total-skip, 0))
	if int64(len(decoded.Hits.Hits)) != expected {
		return result, fmt.Errorf("事件检索分页结果与精确计数不一致")
	}
	seen := make(map[string]bool, len(decoded.Hits.Hits))
	for _, h := range decoded.Hits.Hits {
		allowed := false
		for _, kind := range kinds {
			allowed = allowed || kind == h.Source.Event.Kind
		}
		if !contract.IndexServes(h.Index, stream) || !contract.ValidID(h.Source.EventID) || !contract.DocumentServes(h.ID, h.Source.EventID) || h.Source.TenantID != tenant || !allowed || h.Source.Timestamp.Before(q.Start) || !h.Source.Timestamp.Before(q.End) || seen[h.Source.EventID] {
			return model.SearchResult{Items: []model.Alert{}, Page: q.Page, PageSize: q.PageSize}, fmt.Errorf("事件检索记录不符合来源、时间或唯一性约束")
		}
		seen[h.Source.EventID] = true
		if err := verifyWorkflowHit(q, h.Source); err != nil {
			return model.SearchResult{}, err
		}
		result.Items = append(result.Items, h.Source)
	}
	result.Total = total
	result.Protocols = protocolCounts(decoded.Aggregations.Protocols.Buckets)
	return result, nil
}
