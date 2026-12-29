package store

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/assessment"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/flowmeter"
	"golang.org/x/sync/errgroup"
)

type coverageDSL = map[string]any

func coverageTerm(field string, value any) coverageDSL {
	return coverageDSL{"term": coverageDSL{field: value}}
}
func coverageAll(filters ...coverageDSL) coverageDSL {
	return coverageDSL{"bool": coverageDSL{"filter": filters}}
}
func coverageAny(filters []coverageDSL) coverageDSL {
	if len(filters) == 0 {
		return coverageDSL{"match_none": coverageDSL{}}
	}
	return coverageDSL{"bool": coverageDSL{"should": filters, "minimum_should_match": 1}}
}
func mirrorAssetFilter(m *coverageMember) coverageDSL {
	periods := map[coverageSpan][]string{}
	for _, a := range m.Addresses {
		periods[a.coverageSpan] = append(periods[a.coverageSpan], a.Address)
	}
	var choices []coverageDSL
	for span, ips := range periods {
		choices = append(choices, coverageAll(coverageDSL{"range": coverageDSL{"@timestamp": coverageDSL{"gte": span.Start, "lt": span.End}}},
			coverageAny([]coverageDSL{{"terms": coverageDSL{"source.ip": ips}}, {"terms": coverageDSL{"destination.ip": ips}}})))
	}
	return coverageAny(choices)
}

func meterAssetFilter(m *coverageMember) coverageDSL {
	var periods []coverageDSL
	for _, span := range m.Periods {
		if span.End.Sub(span.Start) >= flowmeter.Interval {
			periods = append(periods, coverageDSL{"range": coverageDSL{"start": coverageDSL{"gte": span.Start, "lte": span.End.Add(-flowmeter.Interval)}}})
		}
	}
	attribution := []coverageDSL{coverageTerm("observed_assets", m.Asset.ID)}
	// 旧分区只记录字节归属的一端，仅把这一端作为正向证据；不能用它确认其他资产未出现。
	if m.IdentityComplete {
		legacy := coverageAll(coverageDSL{"bool": coverageDSL{"must_not": coverageDSL{"exists": coverageDSL{"field": "coverage_complete"}}}},
			coverageDSL{"nested": coverageDSL{"path": "rows", "query": coverageTerm("rows.asset_id", m.Asset.ID)}})
		attribution = append(attribution, legacy)
	}
	return coverageAll(coverageAny(attribution), coverageAny(periods))
}

// 每个无损、未截断的五秒槽只记一位。重传或探针重启出现的同槽窗口不能填补别处的缺口。
func coverageSlots(q analytics.Window) coverageDSL {
	return coverageDSL{"scripted_metric": coverageDSL{
		"params":      coverageDSL{"begin": q.Start.UnixMilli(), "words": int(q.End.Sub(q.Start)/flowmeter.Interval)/64 + 1},
		"init_script": "state.bits = new long[params.words]; state.latest = 0L;",
		"map_script": `
			if (!doc.containsKey('coverage_complete') || doc['coverage_complete'].size() == 0) { return; }
			long stamp = doc['start'].value.toInstant().toEpochMilli();
			if (stamp + 5000L > (long)state.latest) { state.latest = stamp + 5000L; }
			if (doc['coverage_complete'].value) {
				int slot = (int)((stamp - (long)params.begin) / 5000L);
				state.bits[slot / 64] |= 1L << (slot % 64);
			}`,
		"combine_script": "return (long)state.latest == 0L ? null : state;",
		"reduce_script": `
			long[] bits = new long[params.words];
			long latest = 0;
			for (def shard : states) {
				if (shard == null) { continue; }
				if ((long)shard.latest > latest) { latest = (long)shard.latest; }
				for (int i = 0; i < bits.length; i++) { bits[i] |= (long)shard.bits[i]; }
			}
			long slots = 0;
			for (long word : bits) { slots += Long.bitCount(word); }
			return ['slots': slots, 'latest': latest];`,
	}}
}

type coverageHit struct {
	ID     string `json:"_id"`
	Source struct {
		Timestamp  time.Time `json:"@timestamp"`
		Start      time.Time `json:"start"`
		Tenant     string    `json:"tenant_id"`
		Domain     string    `json:"network_domain"`
		EventID    string    `json:"event_id"`
		Generation string    `json:"source_generation_id"`
		Digest     string    `json:"raw_sha256"`
	} `json:"_source"`
}
type coverageBuckets struct {
	TimedOut     *bool          `json:"timed_out"`
	Shards       snapshotShards `json:"_shards"`
	Aggregations struct {
		Assets struct {
			Buckets map[string]struct {
				Count  *int64 `json:"doc_count"`
				Latest struct {
					Hits struct{ Hits []coverageHit }
				}
			}
		}
		Quality struct {
			Value *struct{ Slots, Latest int64 }
		}
	}
}
type meterQuality struct {
	latest   *time.Time
	complete bool
}

func (s *Elasticsearch) coverageBatch(ctx context.Context, tenant, index string, filter coverageDSL, members []*coverageMember,
	meter bool, quality bool, window analytics.Window) (meterQuality, error) {
	field := "@timestamp"
	sourceFields := []string{"@timestamp", "tenant_id", "event_id", "source_generation_id", "raw_sha256"}
	if meter {
		field = "start"
		sourceFields = []string{"start", "tenant_id", "network_domain"}
	}
	buckets := coverageDSL{}
	for _, m := range members {
		if meter {
			buckets[m.Asset.ID] = meterAssetFilter(m)
		} else {
			buckets[m.Asset.ID] = mirrorAssetFilter(m)
		}
	}
	// logsdb 中原文摘要仅保存在 _source。按原生日期排序，读回真实时间与证据身份，避免排序值的数值精度损失。
	latest := coverageDSL{"size": 1, "_source": sourceFields, "sort": []coverageDSL{{field: "desc"}}}
	aggs := coverageDSL{"assets": coverageDSL{"filters": coverageDSL{"filters": buckets},
		"aggs": coverageDSL{"latest": coverageDSL{"top_hits": latest}}}}
	if quality {
		aggs["quality"] = coverageSlots(window)
	}
	body, err := json.Marshal(coverageDSL{"size": 0, "track_total_hits": false, "timeout": "7s", "query": filter, "aggs": aggs})
	if err != nil {
		return meterQuality{}, err
	}
	opt := s.API.Search
	res, err := opt(opt.WithIndex(index), opt.WithBody(bytes.NewReader(body)), opt.WithAllowPartialSearchResults(false),
		opt.WithIgnoreUnavailable(false), opt.WithAllowNoIndices(true), opt.WithExpandWildcards("open", "closed"),
		opt.WithMaxConcurrentShardRequests(2), opt.WithPreFilterShardSize(1), opt.WithContext(ctx))
	var result coverageBuckets
	if err = response(res, err, &result); err != nil {
		return meterQuality{}, err
	}
	if result.TimedOut == nil || *result.TimedOut || !result.Shards.complete() {
		return meterQuality{}, analytics.ErrIncomplete
	}
	if *result.Shards.Total == 0 {
		return meterQuality{}, nil
	}
	if len(result.Aggregations.Assets.Buckets) != len(members) {
		return meterQuality{}, analytics.ErrIncomplete
	}
	for _, m := range members {
		item, ok := result.Aggregations.Assets.Buckets[m.Asset.ID]
		if !ok || item.Count == nil || *item.Count < 0 {
			return meterQuality{}, analytics.ErrIncomplete
		}
		hits := item.Latest.Hits.Hits
		if *item.Count == 0 && len(hits) == 0 {
			continue
		}
		if *item.Count == 0 || len(hits) != 1 || hits[0].Source.Tenant != tenant {
			return meterQuality{}, analytics.ErrIncomplete
		}
		fact := hits[0].Source
		at := fact.Timestamp.UTC()
		if meter {
			if fact.Domain != m.Asset.Domain {
				return meterQuality{}, analytics.ErrIncomplete
			}
			at = fact.Start.UTC()
		} else if !contract.DocumentServes(hits[0].ID, fact.EventID) || !contract.ValidID(fact.EventID) || !contract.ValidID(fact.Generation) || !assessment.ValidDigest(fact.Digest) {
			return meterQuality{}, analytics.ErrIncomplete
		}
		if at.Before(window.Start) || !at.Before(window.End) {
			return meterQuality{}, analytics.ErrIncomplete
		}
		if meter {
			at = at.Add(flowmeter.Interval)
			if at.After(window.End) {
				return meterQuality{}, analytics.ErrIncomplete
			}
			m.Asset.MeterAt = &at
		} else {
			m.Asset.MirrorAt = &at
		}
	}
	var out meterQuality
	if quality {
		v := result.Aggregations.Quality.Value
		if v == nil || v.Slots < 0 || v.Slots > int64(window.End.Sub(window.Start)/flowmeter.Interval) {
			return out, analytics.ErrIncomplete
		}
		if v.Latest != 0 {
			at := time.UnixMilli(v.Latest).UTC()
			if !at.After(window.Start) || at.After(window.End) {
				return out, analytics.ErrIncomplete
			}
			out.latest = &at
			out.complete = window.Start.Equal(window.Start.Truncate(flowmeter.Interval)) && window.End.Equal(window.End.Truncate(flowmeter.Interval)) && v.Slots == int64(window.End.Sub(window.Start)/flowmeter.Interval)
		}
	}
	return out, nil
}
func (s *Elasticsearch) coverageDomain(ctx context.Context, tenant, domain string, source []coverageSource, members []*coverageMember, w analytics.Window) error {
	var mirrors []coverageDSL
	for _, v := range source {
		mirrors = append(mirrors, coverageAll(coverageTerm("sensor_id", v.Sensor), coverageTerm("sensor_registration_id", v.Registration),
			coverageDSL{"range": coverageDSL{"received_at": coverageDSL{"gte": v.Since}}}, coverageDSL{"range": coverageDSL{"@timestamp": coverageDSL{"gte": v.Since, "lt": v.Until}}}))
	}
	mirror := coverageAll(coverageTerm("tenant_id", tenant), coverageTerm("event.kind", "flow"),
		coverageDSL{"terms": coverageDSL{"event.dataset": []string{"suricata.eve", "suricata.flow"}}},
		coverageDSL{"range": coverageDSL{"@timestamp": coverageDSL{"gte": w.Start, "lt": w.End}}}, coverageAny(mirrors))
	primary := coverageAll(coverageTerm("tenant_id", tenant), coverageTerm("network_domain", domain),
		coverageDSL{"range": coverageDSL{"start": coverageDSL{"gte": w.Start, "lte": w.End.Add(-flowmeter.Interval)}}})
	var quality meterQuality
	for i := 0; i < len(members); i += 64 {
		batch := members[i:min(i+64, len(members))]
		if len(mirrors) > 0 {
			if _, err := s.coverageBatch(ctx, tenant, contract.SearchIndex("context"), mirror, batch, false, false, w); err != nil {
				return err
			}
		}
		q, err := s.coverageBatch(ctx, tenant, flowMetricsIndex+"*", primary, batch, true, i == 0, w)
		if err != nil {
			return err
		}
		if i == 0 {
			quality = q
		}
	}
	for _, m := range members {
		a := &m.Asset
		a.Watermark = quality.latest
		if a.MeterAt != nil && (a.Watermark == nil || a.Watermark.Before(*a.MeterAt)) {
			a.Watermark = a.MeterAt
		}
		if a.MirrorAt != nil && (a.Watermark == nil || a.Watermark.Before(*a.MirrorAt)) {
			a.Watermark = a.MirrorAt
		}
		switch {
		case a.MeterAt != nil || a.MirrorAt != nil:
			a.State = "observed"
		case m.IdentityComplete && quality.complete:
			a.State = "unseen"
		default:
			a.State = "unknown"
		}
	}
	return nil
}
func (s *Elasticsearch) CoverageObservations(ctx context.Context, tenant string, plan CoveragePlan, w analytics.Window) error {
	byDomain := map[string][]*coverageMember{}
	for i := range plan.Members {
		m := &plan.Members[i]
		byDomain[m.Asset.Domain] = append(byDomain[m.Asset.Domain], m)
	}
	group, work := errgroup.WithContext(ctx)
	group.SetLimit(2)
	for domain, members := range byDomain {
		group.Go(func() error { return s.coverageDomain(work, tenant, domain, plan.Sources[domain], members, w) })
	}
	return group.Wait()
}
