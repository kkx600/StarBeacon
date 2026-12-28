package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
)

// localNetworks 是不经过公网路由的地址段，两端都在其中的告警不出现在攻击地图上。
// 检索引擎把 IPv4 存为 ::ffff:0:0/96，IPv6 段不能写成覆盖它的 ::/8。
var localNetworks = []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"}

// ExternalAlerts 是涉及公网地址的告警。Items 按时间从近到远，进出数量覆盖整个时间范围。
type ExternalAlerts struct {
	Items    []model.Alert
	Inbound  int64
	Outbound int64
}

// ExternalAlerts 查询涉及公网地址的告警。scope 非空时只返回授权资产组的告警。
func (s *Elasticsearch) ExternalAlerts(ctx context.Context, tenant string, w analytics.Window, scope []AssetObservationScope, scoped bool, limit int) (ExternalAlerts, error) {
	var out ExternalAlerts
	if !contract.ValidID(tenant) || limit < 1 || limit > 200 {
		return out, errors.New("告警查询参数不合法")
	}
	if err := w.Validate(); err != nil {
		return out, err
	}
	filters := []any{map[string]any{"term": map[string]string{"tenant_id": tenant}}, map[string]any{"term": map[string]string{"event.kind": "alert"}},
		map[string]any{"range": map[string]any{"@timestamp": map[string]any{"gte": w.Start, "lt": w.End}}}}
	if scoped {
		filters = append(filters, assetObservationFilter(scope))
	}
	source, destination := map[string]any{"terms": map[string]any{"source.ip": localNetworks}}, map[string]any{"terms": map[string]any{"destination.ip": localNetworks}}
	local := map[string]any{"bool": map[string]any{"filter": []any{source, destination}}}
	crossing := func(inside, outside any) any {
		return map[string]any{"filter": map[string]any{"bool": map[string]any{"filter": []any{inside}, "must_not": []any{outside}}}}
	}
	body, err := json.Marshal(map[string]any{"size": limit, "timeout": "5s", "track_total_hits": false, "sort": []any{map[string]string{"@timestamp": "desc"}, map[string]string{"event_id": "desc"}},
		"_source": []string{"event_id", "raw_sha256", "@timestamp", "sensor_id", "severity", "source", "destination", "network", "rule"},
		"query":   map[string]any{"bool": map[string]any{"filter": filters, "must_not": []any{local}}},
		"aggs":    map[string]any{"inbound": crossing(destination, source), "outbound": crossing(source, destination)}})
	if err != nil {
		return out, err
	}
	res, err := s.API.Search(s.API.Search.WithIndex(contract.SearchIndex("alerts")), s.API.Search.WithBody(bytes.NewReader(body)), s.API.Search.WithAllowNoIndices(true),
		s.API.Search.WithIgnoreUnavailable(true), s.API.Search.WithAllowPartialSearchResults(false), s.API.Search.WithContext(ctx))
	type count struct {
		Value int64 `json:"doc_count"`
	}
	var decoded struct {
		Aggregations struct{ Inbound, Outbound count } `json:"aggregations"`
		TimedOut     bool                              `json:"timed_out"`
		Hits         struct {
			Items []struct {
				Source model.Alert `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err = response(res, err, &decoded); err != nil {
		return out, err
	}
	if decoded.TimedOut {
		return out, analytics.ErrIncomplete
	}
	out.Inbound, out.Outbound = decoded.Aggregations.Inbound.Value, decoded.Aggregations.Outbound.Value
	for _, item := range decoded.Hits.Items {
		out.Items = append(out.Items, item.Source)
	}
	return out, nil
}
