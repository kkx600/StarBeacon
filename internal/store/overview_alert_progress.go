package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/contract"
)

// 首页的分布、主数字和清单核对读取同一个 ES 快照，避免索引刷新跨过两次查询。
func (p *Postgres) OverviewAlertEvents(ctx context.Context, es *Elasticsearch, tenant string, w analytics.Window) (analytics.Events, *analytics.AlertProgress, error) {
	sources, err := p.expectedAlertSources(ctx, tenant, w)
	if err != nil {
		return analytics.Events{}, nil, err
	}
	expected, hasDeclaration := declaredAlertIDs(w, sources)
	var events analytics.Events
	found := map[string]time.Time{}
	if hasDeclaration {
		events, err = es.readDeclaredAlerts(ctx, tenant, w, sources, expected, found)
		if err != nil {
			// 只核对清单失败时保留已经读出的真实主数字。还没读到数字时尝试普通索引聚合。
			observed := events
			if observed.Total == "" {
				var readErr error
				observed, readErr = es.OverviewEvents(ctx, tenant, w)
				if readErr != nil {
					return analytics.Events{}, nil, errors.Join(err, readErr)
				}
			}
			return observed, pendingAlertSources(sources), nil
		}
	} else {
		events, err = es.OverviewEvents(ctx, tenant, w)
	}
	if err != nil {
		return analytics.Events{}, nil, err
	}
	progress := summarizeAlertProgress(w, events.Total, sources, found)
	// 已核实的整段只记一次。后续窗口仍核对自己的索引视图，旧回执只用于显示最后一次确认进度。
	var receipts []string
	for _, source := range sources {
		for _, d := range source.periods {
			if !d.verified && !d.Start.Before(w.Start) && !d.End.After(w.End) && d.searchable(found) {
				receipts = append(receipts, d.receipt)
			}
		}
	}
	if len(receipts) > 0 {
		err = p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE alert_source_periods SET verified_at=clock_timestamp() WHERE tenant_id=$1 AND receipt_id=ANY($2) AND verified_at IS NULL AND NOT conflicted`, tenant, receipts)
			return err
		})
		if err != nil {
			return events, nil, err
		}
	}
	return events, progress, nil
}

func declaredAlertIDs(w analytics.Window, sources []*expectedAlertSource) (map[string]*expectedAlertSource, bool) {
	expected := map[string]*expectedAlertSource{}
	hasDeclaration := false
	for _, source := range sources {
		for _, period := range source.periods {
			if !period.End.After(w.Start) {
				continue
			}
			hasDeclaration = true
			if !period.conflict {
				for _, id := range period.ids {
					expected[id] = source
				}
			}
		}
	}
	return expected, hasDeclaration
}

func pendingAlertSources(sources []*expectedAlertSource) *analytics.AlertProgress {
	progress := &analytics.AlertProgress{State: "pending", Expected: len(sources)}
	for _, source := range sources {
		row := source.SourceProgress
		for _, d := range source.periods {
			row.DeclaredThrough = laterProgress(row.DeclaredThrough, d.End)
		}
		progress.Pending = append(progress.Pending, row)
	}
	return progress
}

// 风险队列按期末前 24 小时核对来源。登记和案件共用数据库快照，清单按当前可检索的原文核对。
func riskAlertProgress(ctx context.Context, tx pgx.Tx, es *Elasticsearch, tenant string, end time.Time) (*analytics.AlertProgress, error) {
	w := analytics.Window{Start: end.Add(-24 * time.Hour), End: end}
	sources, err := expectedAlertSourcesTx(ctx, tx, tenant, w)
	if err != nil {
		return nil, err
	}
	if len(sources) == 0 {
		return &analytics.AlertProgress{State: "unknown"}, nil
	}
	expected, hasDeclaration := declaredAlertIDs(w, sources)
	if !hasDeclaration || es == nil {
		return pendingAlertSources(sources), nil
	}
	found := map[string]time.Time{}
	events, err := es.readDeclaredAlerts(ctx, tenant, w, sources, expected, found)
	if err != nil {
		// 已经取得的案件评分仍可展示。下一次核对从新的索引快照读取。
		return pendingAlertSources(sources), ctx.Err()
	}
	return summarizeAlertProgress(w, events.Total, sources, found), nil
}

func (s *Elasticsearch) readDeclaredAlerts(ctx context.Context, tenant string, w analytics.Window, sources []*expectedAlertSource, expected map[string]*expectedAlertSource, found map[string]time.Time) (events analytics.Events, err error) {
	filter, _ := json.Marshal(coverageDSL{"index_filter": coverageTerm("tenant_id", tenant)})
	pit, shards, err := s.openEventPIT(ctx, "alerts", filter)
	if err != nil {
		return events, err
	}
	defer func() { err = errors.Join(err, s.closeEventPIT(ctx, pit)) }()
	if !shards.complete() {
		return events, analytics.ErrIncomplete
	}
	active := *shards.Total - *shards.Skipped
	search := func(body coverageDSL) (json.RawMessage, snapshotPage, error) {
		body["pit"] = map[string]string{"id": pit, "keep_alive": "1m"}
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, snapshotPage{}, err
		}
		res, err := s.API.Search(s.API.Search.WithBody(bytes.NewReader(raw)), s.API.Search.WithAllowPartialSearchResults(false), s.API.Search.WithContext(ctx))
		var result json.RawMessage
		if err := snapshotResponse(res, err, &result); err != nil {
			return nil, snapshotPage{}, err
		}
		var page snapshotPage
		if err := json.Unmarshal(result, &page); err != nil {
			return nil, page, err
		}
		if !validPIT(page.PITID) {
			return nil, page, analytics.ErrIncomplete
		}
		pit = page.PITID
		if page.TimedOut == nil || *page.TimedOut || !page.Shards.complete() || *page.Shards.Total != active || page.Hits.Total.Relation != "eq" || page.Hits.Total.Value == nil {
			return nil, page, analytics.ErrIncomplete
		}
		return result, page, nil
	}
	raw, err := analytics.Query(tenant, w)
	if err != nil {
		return events, err
	}
	var body coverageDSL
	if err = json.Unmarshal(raw, &body); err != nil {
		return events, err
	}
	result, _, err := search(body)
	if err != nil {
		return events, err
	}
	events, err = analytics.Decode(result, w)
	if err != nil {
		return events, err
	}
	// 每个清单标识按真实检索结果核对，单批只读取身份和事件时间。重复分区命中也不能抵消缺失告警。
	for batch := range slices.Chunk(slices.Sorted(maps.Keys(expected)), 500) {
		_, page, err := search(coverageDSL{"size": len(batch) + 1, "track_total_hits": true, "timeout": "5s",
			"query":   coverageAll(coverageTerm("tenant_id", tenant), coverageDSL{"terms": coverageDSL{"event_id": batch}}),
			"_source": []string{"tenant_id", "event_id", "sensor_id", "sensor_registration_id", "source_generation_id", "@timestamp", "event.kind"}})
		if err != nil {
			return events, err
		}
		if int64(len(page.Hits.Hits)) != *page.Hits.Total.Value {
			continue
		}
		for _, hit := range page.Hits.Hits {
			a := hit.Source
			source := expected[a.EventID]
			if source == nil || !slices.Contains(batch, a.EventID) || !contract.DocumentServes(hit.ID, a.EventID) || !contract.IndexServes(hit.Index, "alerts") || a.TenantID != tenant || a.Event.Kind != "alert" || a.SensorID != source.sensor || a.RegistrationID != source.registration || a.SourceGenerationID != source.plugin {
				continue
			}
			if _, ok := found[a.EventID]; ok {
				found[a.EventID] = time.Time{}
			} else {
				found[a.EventID] = a.Timestamp
			}
		}
	}
	matched := 0
	for _, at := range found {
		if !at.Before(w.Start) && at.Before(w.End) {
			matched++
		}
	}
	if events.Total != strconv.Itoa(matched) {
		if err := identifyUnlistedAlerts(tenant, w, sources, expected, search); err != nil {
			return events, err
		}
	}
	return events, nil
}

// 只在索引内另有告警时回读清单以外的设备原文，定位具体来源。传统镜像来源本身就处于待确认状态。
func identifyUnlistedAlerts(tenant string, w analytics.Window, sources []*expectedAlertSource, expected map[string]*expectedAlertSource, search func(coverageDSL) (json.RawMessage, snapshotPage, error)) error {
	type binding struct{ sensor, reg, plugin, device string }
	known := map[binding]*expectedAlertSource{}
	var include []coverageDSL
	for _, s := range sources {
		if len(s.periods) == 0 || s.device == "" {
			continue
		}
		known[binding{s.sensor, s.registration, s.plugin, s.device}] = s
		include = append(include, coverageAll(coverageTerm("sensor_id", s.sensor), coverageTerm("sensor_registration_id", s.registration), coverageTerm("source_generation_id", s.plugin)))
	}
	if len(include) == 0 {
		return nil
	}
	var exclude []coverageDSL
	for ids := range slices.Chunk(slices.Sorted(maps.Keys(expected)), 8192) {
		exclude = append(exclude, coverageDSL{"terms": coverageDSL{"event_id": ids}})
	}
	filter := []coverageDSL{coverageTerm("tenant_id", tenant), coverageTerm("event.kind", "alert"), coverageAny(include), {"range": coverageDSL{"@timestamp": coverageDSL{"gte": w.Start, "lt": w.End}}}}
	predicate := coverageDSL{"filter": filter}
	if len(exclude) > 0 {
		predicate["must_not"] = exclude
	}
	body := coverageDSL{"size": 64, "track_total_hits": true, "timeout": "5s", "sort": []string{"_shard_doc"}, "query": coverageDSL{"bool": predicate},
		"_source": []string{"event_id", "sensor_id", "sensor_registration_id", "source_generation_id", "@timestamp", "event.original"}}
	for offset := int64(0); ; {
		_, page, err := search(body)
		if err != nil {
			return err
		}
		for _, hit := range page.Hits.Hits {
			a := hit.Source
			r, err := contract.ReadDeviceAlertRecord([]byte(a.Event.Original))
			if err != nil || !contract.DocumentServes(hit.ID, contract.DeviceAlertID(tenant, a.RegistrationID, r.PluginID, r.DeviceID, r.Alert.ID)) {
				continue
			}
			s := known[binding{a.SensorID, a.RegistrationID, r.PluginID, r.DeviceID}]
			if s == nil {
				continue
			}
			for i, d := range s.periods {
				if !a.Timestamp.Before(d.Start) && a.Timestamp.Before(d.End) {
					s.periods[i].conflict = true
				}
			}
		}
		offset += int64(len(page.Hits.Hits))
		if offset == *page.Hits.Total.Value {
			return nil
		}
		if len(page.Hits.Hits) == 0 || offset > *page.Hits.Total.Value {
			return analytics.ErrIncomplete
		}
		last := page.Hits.Hits[len(page.Hits.Hits)-1]
		if len(last.Sort) != 1 {
			return analytics.ErrIncomplete
		}
		body["search_after"] = last.Sort
	}
}

func laterProgress(previous *time.Time, t time.Time) *time.Time {
	if previous == nil || t.After(*previous) {
		return &t
	}
	return previous
}

func (d sourceDeclaration) searchable(found map[string]time.Time) bool {
	if d.conflict {
		return false
	}
	for _, id := range d.ids {
		if at, ok := found[id]; !ok || at.Before(d.Start) || !at.Before(d.End) {
			return false
		}
	}
	return true
}

func spansCover(spans []analytics.Window, w analytics.Window) (time.Time, bool) {
	cursor := w.Start
	for _, span := range spans {
		if span.Start.After(cursor) {
			break
		}
		if span.End.After(cursor) {
			cursor = span.End
		}
		if !cursor.Before(w.End) {
			return w.End, true
		}
	}
	return cursor, false
}

func summarizeAlertProgress(w analytics.Window, total string, sources []*expectedAlertSource, found map[string]time.Time) *analytics.AlertProgress {
	out := &analytics.AlertProgress{State: "unknown", Expected: len(sources)}
	if len(sources) == 0 {
		return out
	}
	counted := map[string]bool{}
	var active []analytics.Window
	for _, s := range sources {
		progress := s.SourceProgress
		var proven []analytics.Window
		for _, d := range s.periods {
			progress.DeclaredThrough = laterProgress(progress.DeclaredThrough, d.End)
			if !d.End.After(w.Start) || !d.searchable(found) {
				continue
			}
			for _, id := range d.ids {
				at := found[id]
				if slices.ContainsFunc(s.spans, func(span analytics.Window) bool { return !at.Before(span.Start) && at.Before(span.End) }) {
					counted[id] = true
				}
			}
			proven = append(proven, d.Window)
		}
		complete := true
		for _, span := range s.spans {
			active = append(active, span)
			cursor, covered := spansCover(proven, span)
			if cursor.After(span.Start) {
				progress.ConfirmedThrough = laterProgress(progress.ConfirmedThrough, cursor)
			}
			if !covered {
				complete = false
				break
			}
		}
		if complete {
			out.Confirmed++
		} else {
			out.Pending = append(out.Pending, progress)
		}
	}
	out.State = "pending"
	if out.Confirmed == out.Expected {
		slices.SortFunc(active, func(a, b analytics.Window) int { return a.Start.Compare(b.Start) })
		if _, ok := spansCover(active, w); !ok {
			out.State = "unmonitored"
		} else if total != strconv.Itoa(len(counted)) {
			out.State = "unlisted"
		} else {
			out.State = "complete"
		}
	}
	return out
}
