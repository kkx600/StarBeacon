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
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/discovery"
	"github.com/kkx600/StarBeacon/internal/flowmeter"
)

const flowMetricsIndex = contract.SharedIndexPrefix + "app-metrics-5s-"

type meteredAsset struct {
	ID, Name string
	// ObservedID 只有同一个登记身份独占该地址整个五秒窗口时才填写。
	ObservedID string
}

type metricRow struct {
	flowmeter.Label
	AssetID   string `json:"asset_id,omitempty"`
	AssetName string `json:"asset_name,omitempty"`
	AToB      uint64 `json:"a_to_b"`
	BToA      uint64 `json:"b_to_a"`
	Bytes     uint64 `json:"bytes"`
	Packets   uint64 `json:"packets"`
	Active    uint64 `json:"active"`
	New       uint64 `json:"new"`
}

type metricDocument struct {
	Tenant           string      `json:"tenant_id"`
	Sensor           string      `json:"sensor_id"`
	Domain           string      `json:"network_domain"`
	Assignment       int64       `json:"assignment_revision"`
	Start            time.Time   `json:"start"`
	Revision         int64       `json:"revision"`
	Bytes            uint64      `json:"bytes"`
	AToB             uint64      `json:"a_to_b"`
	BToA             uint64      `json:"b_to_a"`
	Packets          uint64      `json:"packets"`
	Active           uint64      `json:"active"`
	New              uint64      `json:"new"`
	Limited          bool        `json:"limited"`
	Drops            *uint64     `json:"drops"`
	Rows             []metricRow `json:"rows"`
	ObservedAssets   []string    `json:"observed_assets,omitempty"`
	RecordedAt       time.Time   `json:"recorded_at"`
	CoverageComplete bool        `json:"coverage_complete"`
}

func (p *Postgres) meteredAssets(ctx context.Context, window flowmeter.Envelope) (map[string]meteredAsset, error) {
	addresses := make([]string, 0, len(window.Window.Rows)*2)
	for _, row := range window.Window.Rows {
		if row.A.IsValid() {
			addresses = append(addresses, row.A.String(), row.B.String())
		}
	}
	if len(addresses) == 0 {
		return nil, nil
	}
	slices.Sort(addresses)
	addresses = slices.Compact(addresses)
	result := make(map[string]meteredAsset)
	err := p.TenantTx(ctx, window.Tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `WITH versions AS (`+coverageVersions+`), owners AS (
		 SELECT DISTINCT v.id,v.data->>'name' AS name,p.ip,v.period
		 FROM versions v CROSS JOIN LATERAL jsonb_array_elements(v.data->'interfaces') i
		 CROSS JOIN LATERAL jsonb_array_elements_text(i->'ips') p(ip)
		 WHERE v.data->>'network_domain'=$4 AND p.ip=ANY($5::text[]))
		 SELECT ip,CASE WHEN count(*) FILTER(WHERE lower(period)=$2)=1 THEN min(id) FILTER(WHERE lower(period)=$2) ELSE '' END,
		 CASE WHEN count(*) FILTER(WHERE lower(period)=$2)=1 THEN min(name) FILTER(WHERE lower(period)=$2) ELSE '' END,
		 CASE WHEN min(id)=max(id) AND range_agg(period) @> tstzrange($2,$3,'[)') THEN min(id) ELSE '' END
		 FROM owners GROUP BY ip`, window.Tenant, window.Window.Start, window.Window.End(), window.Domain, addresses)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var asset meteredAsset
			var address string
			if err := rows.Scan(&address, &asset.ID, &asset.Name, &asset.ObservedID); err != nil {
				return err
			}
			result[address] = asset
		}
		return rows.Err()
	})
	return result, err
}

func chooseMeteredAsset(assets map[string]meteredAsset, a, b netip.Addr) meteredAsset {
	left, right := assets[a.String()], assets[b.String()]
	if left.ID == "" || right.ID != "" && right.ID < left.ID {
		return right
	}
	return left
}

func (s *Elasticsearch) UpsertFlowMetrics(ctx context.Context, db *Postgres, input flowmeter.Envelope) error {
	totals, ok := input.Window.Totals()
	if !ok || !contract.ValidID(input.Tenant) || !contract.ValidID(input.Sensor) || !contract.ValidID(input.Registration) ||
		!validMeteringName(input.Domain) || input.Assignment < 1 || input.Retention < 1 || input.Retention > 3650 {
		return flowmeter.ErrWindow
	}
	window := input.Window
	assets, err := db.meteredAssets(ctx, input)
	if err != nil {
		return err
	}
	document := metricDocument{Tenant: input.Tenant, Sensor: input.Sensor, Domain: input.Domain, Assignment: input.Assignment,
		Start: window.Start.UTC(), Revision: window.Revision, Bytes: totals.AToB + totals.BToA, AToB: totals.AToB, BToA: totals.BToA,
		Packets: totals.Packets, Active: totals.Active, New: totals.New, Limited: window.Limited, Drops: window.Drops, Rows: make([]metricRow, 0, len(window.Rows))}
	document.RecordedAt = time.Now().UTC()
	document.CoverageComplete = !window.Limited && window.Drops != nil && *window.Drops == 0
	observed := make(map[string]bool)
	for _, row := range window.Rows {
		for _, ip := range []netip.Addr{row.A, row.B} {
			if owner, exists := assets[ip.String()]; exists && discovery.EligibleAddress(ip.String()) {
				if owner.ObservedID == "" {
					document.CoverageComplete = false
				} else {
					observed[owner.ObservedID] = true
				}
			}
		}
		asset := chooseMeteredAsset(assets, row.A, row.B)
		document.Rows = append(document.Rows, metricRow{Label: row.Label, AssetID: asset.ID, AssetName: asset.Name,
			AToB: row.AToB, BToA: row.BToA, Bytes: row.AToB + row.BToA, Packets: row.Packets, Active: row.Active, New: row.New})
	}
	for id := range observed {
		document.ObservedAssets = append(document.ObservedAssets, id)
	}
	slices.Sort(document.ObservedAssets)
	start := document.Start.Truncate(24 * time.Hour)
	index := fmt.Sprintf("%sr%d-d%s", flowMetricsIndex, input.Retention, start.Format("2006.01.02"))
	if err := s.ensureFlowMetricsIndex(ctx, index, start, input.Retention+1); err != nil {
		return err
	}
	// 固定索引、文档和原计量总数。分类修订整体替换，重传及乱序不会重新累加。
	body, err := json.Marshal(map[string]any{"upsert": document, "script": map[string]any{
		"lang": "painless", "params": map[string]any{"next": document}, "source": `
		def n=params.next;
		if (ctx._source.revision >= n.revision || ctx._source.tenant_id != n.tenant_id ||
		    ctx._source.network_domain != n.network_domain || ctx._source.assignment_revision != n.assignment_revision ||
		    ctx._source.a_to_b != n.a_to_b || ctx._source.b_to_a != n.b_to_a || ctx._source.packets != n.packets ||
		    ctx._source.active != n.active || ctx._source.new != n.new || ctx._source.drops != n.drops) {
		  ctx.op='noop';
		} else {
		  ctx._source=n;
		}`}})
	if err != nil {
		return err
	}
	res, err := s.API.Update(index, window.Key(input.Registration), bytes.NewReader(body), s.API.Update.WithRetryOnConflict(4), s.API.Update.WithContext(ctx))
	return response(res, err, nil)
}

const flowMetricMapping = `{"dynamic":"strict","properties":{
	"tenant_id":{"type":"keyword"},"sensor_id":{"type":"keyword"},"network_domain":{"type":"keyword"},
	"observed_assets":{"type":"keyword"},"coverage_complete":{"type":"boolean"},"recorded_at":{"type":"date_nanos"},
	"assignment_revision":{"type":"long"},"start":{"type":"date"},"revision":{"type":"long"},
	"bytes":{"type":"long"},"a_to_b":{"type":"long"},"b_to_a":{"type":"long"},
	"packets":{"type":"long"},"active":{"type":"long"},"new":{"type":"long"},"limited":{"type":"boolean"},"drops":{"type":"long"},
	"rows":{"type":"nested","dynamic":"strict","properties":{"product":{"type":"keyword"},"product_name":{"type":"keyword"},"category":{"type":"keyword"},
	"status":{"type":"keyword"},"asset_id":{"type":"keyword"},"asset_name":{"type":"keyword"},
	"bytes":{"type":"long"},"a_to_b":{"type":"long"},"b_to_a":{"type":"long"},"packets":{"type":"long"},
	"active":{"type":"long"},"new":{"type":"long"}}}}}`

func (s *Elasticsearch) ensureFlowMetricsIndex(ctx context.Context, index string, day time.Time, days int) error {
	if s.IndexKnown(index) {
		return nil
	}
	_, err, _ := s.indexFlight.Do("index/"+index, func() (any, error) {
		if s.IndexKnown(index) {
			return nil, nil
		}
		if err := s.ensureRetentionPolicy(ctx, days); err != nil {
			return nil, err
		}
		body := fmt.Sprintf(`{"settings":{"number_of_shards":1,"number_of_replicas":%d,
		 "index.lifecycle.name":%q,"index.lifecycle.origination_date":%d},"mappings":%s}`,
			s.Layout.Replicas, retentionPolicyName(days), day.UnixMilli(), flowMetricMapping)
		res, err := s.API.Indices.Create(index, s.API.Indices.Create.WithBody(strings.NewReader(body)), s.API.Indices.Create.WithContext(ctx))
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		if res.IsError() {
			var failure struct {
				Error struct{ Type string } `json:"error"`
			}
			_ = json.NewDecoder(io.LimitReader(res.Body, 65536)).Decode(&failure)
			if res.StatusCode != http.StatusBadRequest || failure.Error.Type != "resource_already_exists_exception" {
				return nil, &IndexCreateError{Status: res.StatusCode}
			}
			// 旧日分区使用严格映射。只补字段映射，已有字节归属不能还原另一端资产。
			mapped, err := s.API.Indices.PutMapping([]string{index}, strings.NewReader(`{"properties":{"observed_assets":{"type":"keyword"},"coverage_complete":{"type":"boolean"},"recorded_at":{"type":"date_nanos"}}}`), s.API.Indices.PutMapping.WithContext(ctx))
			if err := response(mapped, err, nil); err != nil {
				return nil, err
			}
		}
		s.mu.Lock()
		if len(s.indices) > 1024 {
			s.indices = map[string]bool{}
		}
		s.indices[index] = true
		s.mu.Unlock()
		return nil, nil
	})
	return err
}

var ErrMetricRange = errors.New("应用流量时间范围或计量域无效")

type FlowMetricsQuery struct {
	Start, End time.Time
	Domain     string
}

type MetricTotal struct {
	Bytes   uint64 `json:"ip_bytes,string"`
	Packets uint64 `json:"packets,string"`
	New     uint64 `json:"new_sessions,string"`
}

type MetricPoint struct {
	Start   time.Time `json:"start"`
	Windows int64     `json:"windows"`
	MetricTotal
}

type MetricRank struct {
	ID    string `json:"id"`
	Name  string `json:"name,omitempty"`
	Bytes uint64 `json:"ip_bytes,string"`
}

type FlowMetricsPage struct {
	StepSeconds int64      `json:"step_seconds"`
	Windows     int64      `json:"windows"`
	Limited     int64      `json:"limited_windows"`
	DropUnknown int64      `json:"unknown_drop_windows"`
	Drops       uint64     `json:"drops,string"`
	Latest      *time.Time `json:"latest,omitempty"`
	Active      uint64     `json:"active_sessions,string"`
	MetricTotal
	Series     []MetricPoint `json:"series"`
	Products   []MetricRank  `json:"products"`
	Categories []MetricRank  `json:"categories"`
	Statuses   []MetricRank  `json:"statuses"`
	Assets     []MetricRank  `json:"assets"`
	Domains    []string      `json:"network_domains"`
}

func (q FlowMetricsQuery) Valid(now time.Time) bool {
	return !q.Start.IsZero() && !q.End.IsZero() && q.End.After(q.Start) &&
		q.End.Sub(q.Start) <= 180*24*time.Hour && q.End.Before(now.Add(time.Minute)) &&
		(q.Domain == "" || validMeteringName(q.Domain))
}

type metricValue struct{ Value float64 }
type metricBucket struct {
	DocCount int64       `json:"doc_count"`
	Bytes    metricValue `json:"bytes"`
	Packets  metricValue `json:"packets"`
	New      metricValue `json:"new"`
	Active   metricValue `json:"active"`
}

func (b metricBucket) total() MetricTotal {
	return MetricTotal{Bytes: uint64(b.Bytes.Value), Packets: uint64(b.Packets.Value), New: uint64(b.New.Value)}
}

type metricTerms struct {
	Buckets []struct {
		Key   string
		Bytes metricValue
		Named struct {
			Buckets []struct{ Key string }
		}
	}
}

func (r metricTerms) ranks() []MetricRank {
	items := make([]MetricRank, 0, len(r.Buckets))
	for _, bucket := range r.Buckets {
		item := MetricRank{ID: bucket.Key, Bytes: uint64(bucket.Bytes.Value)}
		if len(bucket.Named.Buckets) > 0 {
			item.Name = bucket.Named.Buckets[0].Key
		}
		items = append(items, item)
	}
	return items
}

func (s *Elasticsearch) FlowMetrics(ctx context.Context, tenant string, input FlowMetricsQuery) (page FlowMetricsPage, err error) {
	if !contract.ValidID(tenant) || !input.Valid(time.Now().UTC()) {
		return page, ErrMetricRange
	}
	step := 86400 * time.Second
	for _, candidate := range []time.Duration{5 * time.Second, time.Minute, 5 * time.Minute, time.Hour} {
		if input.End.Sub(input.Start) <= 288*candidate {
			step = candidate
			break
		}
	}
	page.StepSeconds = int64(step.Seconds())
	filters := []any{map[string]any{"term": map[string]string{"tenant_id": tenant}},
		map[string]any{"range": map[string]any{"start": map[string]time.Time{"gte": input.Start, "lt": input.End}}}}
	if input.Domain != "" {
		filters = append(filters, map[string]any{"term": map[string]string{"network_domain": input.Domain}})
	}
	sum := func(field string) map[string]any { return map[string]any{"sum": map[string]string{"field": field}} }
	rank := func(field string, size int, nameField string) map[string]any {
		aggs := map[string]any{"bytes": sum("rows.bytes")}
		if nameField != "" {
			aggs["named"] = map[string]any{"terms": map[string]any{"field": nameField, "size": 1}}
		}
		return map[string]any{"terms": map[string]any{"field": field, "size": size, "order": map[string]string{"bytes": "desc"}}, "aggs": aggs}
	}
	totals := map[string]any{"bytes": sum("bytes"), "packets": sum("packets"), "new": sum("new")}
	series := map[string]any{"date_histogram": map[string]any{"field": "start", "fixed_interval": fmt.Sprintf("%ds", page.StepSeconds), "min_doc_count": 1}, "aggs": totals}
	latest := map[string]any{"terms": map[string]any{"field": "start", "size": 1, "order": map[string]string{"_key": "desc"}},
		"aggs": map[string]any{"active": sum("active")}}
	aggs := map[string]any{"bytes": totals["bytes"], "packets": totals["packets"], "new": totals["new"], "drops": sum("drops"), "series": series, "latest": latest,
		"domains": map[string]any{"terms": map[string]any{"field": "network_domain", "size": 500, "order": map[string]string{"_key": "asc"}}},
		"limited": map[string]any{"filter": map[string]any{"term": map[string]bool{"limited": true}}},
		"missing": map[string]any{"missing": map[string]string{"field": "drops"}},
		"breakdown": map[string]any{"nested": map[string]string{"path": "rows"}, "aggs": map[string]any{
			"products": rank("rows.product", 50, "rows.product_name"), "categories": rank("rows.category", 50, ""),
			"statuses": rank("rows.status", 4, ""), "assets": rank("rows.asset_id", 50, "rows.asset_name")}}}
	body, err := json.Marshal(map[string]any{"size": 0, "track_total_hits": true, "query": map[string]any{"bool": map[string]any{"filter": filters}}, "aggs": aggs})
	if err != nil {
		return page, err
	}
	var output struct {
		Hits         struct{ Total struct{ Value int64 } }
		Aggregations struct {
			metricBucket
			Drops  metricValue
			Series struct {
				Buckets []struct {
					Key int64
					metricBucket
				}
			}
			Breakdown        struct{ Products, Categories, Statuses, Assets metricTerms }
			Limited, Missing metricBucket
			Domains          metricTerms
			Latest           struct {
				Buckets []struct {
					Key    int64
					Active metricValue
				}
			}
		}
	}
	res, err := s.API.Search(s.API.Search.WithIndex(flowMetricsIndex+"*"), s.API.Search.WithBody(bytes.NewReader(body)), s.API.Search.WithAllowNoIndices(true), s.API.Search.WithAllowPartialSearchResults(false), s.API.Search.WithContext(ctx))
	if err = response(res, err, &output); err != nil {
		return page, err
	}
	r := output.Aggregations
	page.Windows, page.Limited, page.DropUnknown, page.Drops = output.Hits.Total.Value, r.Limited.DocCount, r.Missing.DocCount, uint64(r.Drops.Value)
	page.MetricTotal = r.metricBucket.total()
	if len(r.Latest.Buckets) == 1 {
		latest := time.UnixMilli(r.Latest.Buckets[0].Key).UTC()
		page.Latest, page.Active = &latest, uint64(r.Latest.Buckets[0].Active.Value)
	}
	page.Series = make([]MetricPoint, 0, len(r.Series.Buckets))
	for _, item := range r.Series.Buckets {
		page.Series = append(page.Series, MetricPoint{Start: time.UnixMilli(item.Key).UTC(), Windows: item.DocCount, MetricTotal: item.metricBucket.total()})
	}
	page.Products, page.Categories, page.Statuses, page.Assets = r.Breakdown.Products.ranks(), r.Breakdown.Categories.ranks(), r.Breakdown.Statuses.ranks(), r.Breakdown.Assets.ranks()
	page.Domains = make([]string, 0, len(r.Domains.Buckets))
	for _, item := range r.Domains.Buckets {
		page.Domains = append(page.Domains, item.Key)
	}
	return page, nil
}
