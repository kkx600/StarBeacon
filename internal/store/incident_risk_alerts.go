package store

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/incident"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/normalize"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// 计分字段从已核对摘要的原文重新映射；索引中的富化字段不能替代原始证据。
func riskOriginal(doc model.Alert, ref incident.AlertEvidence, tenant string, cutoff time.Time) (model.Alert, bool) {
	if doc.EventID != ref.EventID || doc.TenantID != tenant || doc.RawSHA256 != ref.SHA256 ||
		doc.SensorID != ref.SensorID || !contract.ValidID(doc.RegistrationID) || doc.Event.Kind != "alert" || doc.Event.Original == "" ||
		!doc.Timestamp.Equal(ref.EventTime) || !doc.ObservedAt.Equal(ref.ObservedAt) || doc.ReceivedAt.IsZero() ||
		!doc.ReceivedAt.Before(cutoff) || !doc.ObservedAt.Before(cutoff) || !doc.Timestamp.Before(cutoff) {
		return model.Alert{}, false
	}
	digest, err := hex.DecodeString(ref.SHA256)
	if err != nil {
		return model.Alert{}, false
	}
	r := sensorv1.EventRecord{Payload: []byte(doc.Event.Original), EventId: doc.EventID, RawSha256: digest, ObservedAt: timestamppb.New(doc.ObservedAt), SourceGenerationId: doc.SourceGenerationID}
	if strings.HasPrefix(doc.Event.Dataset, "设备告警 · ") {
		r.PayloadSchema = contract.DeviceAlertSchema
		if freezeDeviceEndpoint(&doc) != nil {
			return model.Alert{}, false
		}
	} else if doc.Event.Dataset != "suricata.eve" || verifyIntelligenceOriginal(doc) != nil {
		return model.Alert{}, false
	}
	out, err := normalize.Normalize(tenant, doc.SensorID, doc.RegistrationID, &r, doc.ReceivedAt)
	if err != nil || out.Event.Kind != "alert" || !out.Timestamp.Equal(ref.EventTime) {
		return model.Alert{}, false
	}
	out.DeviceEndpoint = doc.DeviceEndpoint
	return out, true
}

func (s *Elasticsearch) riskAlerts(ctx context.Context, tenant string, refs []incident.AlertEvidence, cutoff time.Time) (map[string]model.Alert, error) {
	out := map[string]model.Alert{}
	for len(refs) > 0 {
		n := min(16, len(refs))
		batch := refs[:n]
		refs = refs[n:]
		ids := make([]string, len(batch))
		for i, r := range batch {
			ids[i] = r.EventID
		}
		body, _ := json.Marshal(coverageDSL{"size": 0, "timeout": "5s", "query": coverageAll(coverageTerm("tenant_id", tenant), coverageDSL{"terms": coverageDSL{"event_id": ids}}, coverageDSL{"range": coverageDSL{"received_at": coverageDSL{"lt": cutoff}}}),
			"aggs": coverageDSL{"records": coverageDSL{"terms": coverageDSL{"field": "event_id", "size": n}, "aggs": coverageDSL{"sample": coverageDSL{"top_hits": coverageDSL{"size": 1, "_source": []string{"tenant_id", "event_id", "event", "raw_sha256", "sensor_id", "sensor_registration_id", "source_generation_id", "@timestamp", "observed_at", "received_at"}}}}}}})
		var result struct {
			TimedOut     *bool          `json:"timed_out"`
			Shards       snapshotShards `json:"_shards"`
			Aggregations struct {
				Records struct {
					Other   *int `json:"sum_other_doc_count"`
					Error   *int `json:"doc_count_error_upper_bound"`
					Buckets []struct {
						Key    string       `json:"key"`
						Count  int          `json:"doc_count"`
						Sample snapshotPage `json:"sample"`
					} `json:"buckets"`
				} `json:"records"`
			} `json:"aggregations"`
		}
		res, err := s.API.Search(s.API.Search.WithIndex(contract.SearchIndex("alerts")), s.API.Search.WithBody(bytes.NewReader(body)), s.API.Search.WithAllowPartialSearchResults(false), s.API.Search.WithAllowNoIndices(true), s.API.Search.WithContext(ctx))
		if err := response(res, err, &result); err != nil {
			return nil, err
		}
		records := result.Aggregations.Records
		if result.TimedOut == nil || *result.TimedOut || !result.Shards.complete() || records.Buckets == nil || records.Other == nil || *records.Other != 0 || records.Error == nil || *records.Error != 0 {
			return nil, analytics.ErrIncomplete
		}
		for _, b := range records.Buckets {
			if b.Count != 1 || len(b.Sample.Hits.Hits) != 1 {
				continue
			}
			h := b.Sample.Hits.Hits[0]
			if !contract.DocumentServes(h.ID, b.Key) || !contract.IndexServes(h.Index, "alerts") {
				continue
			}
			for _, r := range batch {
				if r.EventID != b.Key {
					continue
				}
				if doc, ok := riskOriginal(h.Source, r, tenant, cutoff); ok {
					out[r.EventID] = doc
				}
			}
		}
	}
	return out, nil
}
