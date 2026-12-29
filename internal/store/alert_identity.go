package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/assessment"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
)

var ErrAlertIdentity = errors.New("告警身份不唯一或与原始记录不一致")

// 精确查询只回读身份字段，拒绝跨分区歧义和不完整分片结果，不复制原始载荷到操作库。
func (s *Elasticsearch) VerifyAlertIdentity(parent context.Context, tenant, id, digest string) error {
	_, err := s.readAlertIdentity(parent, tenant, id, digest, false)
	return err
}

// ReadAlertEvidence 只返回研判白名单和经过核对的终端身份。
func (s *Elasticsearch) ReadAlertEvidence(parent context.Context, tenant, id, digest string) (model.Alert, error) {
	alert, err := s.readAlertIdentity(parent, tenant, id, digest, true, "event.dataset", "received_at")
	if err != nil || !strings.HasPrefix(alert.Event.Dataset, "设备告警 · ") {
		return alert, err
	}
	device, err := s.readAlertIdentity(parent, tenant, id, digest, false, "sensor_id", "sensor_registration_id", "source_generation_id", "event.dataset", "event.original")
	if err != nil {
		return model.Alert{}, err
	}
	if device.SensorID != alert.SensorID || device.RegistrationID != alert.RegistrationID || device.Event.Dataset != alert.Event.Dataset {
		return model.Alert{}, ErrAlertIdentity
	}
	alert.DeviceEndpoint = device.DeviceEndpoint
	return alert, nil
}

func (s *Elasticsearch) ReadGatewayAlert(parent context.Context, tenant, id, digest string) (model.Alert, error) {
	return s.readAlertIdentity(parent, tenant, id, digest, true, "received_at", "event.dataset")
}

// 批量分派只核对来源与时间，设备告警不需要访问原始记录。
func (s *Elasticsearch) ReadAlertWorkflowSource(parent context.Context, tenant, id, digest string) (model.Alert, error) {
	return s.readAlertIdentity(parent, tenant, id, digest, true, "received_at")
}

func (s *Elasticsearch) readAlertIdentity(parent context.Context, tenant, id, digest string, evidence bool, extraFields ...string) (model.Alert, error) {
	var empty model.Alert
	if !contract.ValidID(tenant) || !contract.ValidID(id) || !assessment.ValidDigest(digest) {
		return empty, assessment.ErrInput
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	fields := []string{"tenant_id", "event_id", "raw_sha256", "event.kind"}
	if evidence {
		fields = append(fields, "@timestamp", "observed_at", "sensor_id", "sensor_registration_id", "source", "destination", "network", "rule", "http", "suricata", "severity", "evidence_status")
	}
	fields = append(fields, extraFields...)
	body, _ := json.Marshal(map[string]any{
		"size": 2, "track_total_hits": true, "timeout": "3s", "_source": fields,
		"query": map[string]any{"bool": map[string]any{"filter": []any{map[string]any{"term": map[string]string{"tenant_id": tenant}}, map[string]any{"term": map[string]string{"event_id": id}}}}},
	})
	var result struct {
		TimedOut *bool `json:"timed_out"`
		Shards   struct {
			Failed     *int `json:"failed"`
			Total      *int `json:"total"`
			Successful *int `json:"successful"`
		} `json:"_shards"`
		Hits struct {
			Total struct {
				Value    int64  `json:"value"`
				Relation string `json:"relation"`
			} `json:"total"`
			Items []struct {
				ID     string      `json:"_id"`
				Index  string      `json:"_index"`
				Source model.Alert `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	res, err := s.API.Search(s.API.Search.WithIndex(contract.SearchIndex("alerts")), s.API.Search.WithBody(bytes.NewReader(body)), s.API.Search.WithAllowPartialSearchResults(false), s.API.Search.WithAllowNoIndices(true), s.API.Search.WithContext(ctx))
	if err := response(res, err, &result); err != nil {
		return empty, err
	}
	if result.TimedOut == nil || *result.TimedOut || result.Shards.Failed == nil || *result.Shards.Failed != 0 || result.Shards.Total == nil || *result.Shards.Total < 0 || result.Shards.Successful == nil || *result.Shards.Successful != *result.Shards.Total || result.Hits.Total.Relation != "eq" || result.Hits.Total.Value != int64(len(result.Hits.Items)) {
		return empty, ErrAlertIdentity
	}
	if result.Hits.Total.Value == 0 {
		return empty, pgx.ErrNoRows
	}
	if len(result.Hits.Items) != 1 {
		return empty, ErrAlertIdentity
	}
	hit := result.Hits.Items[0]
	if !contract.IndexServes(hit.Index, "alerts") || !contract.DocumentServes(hit.ID, id) || hit.Source.EventID != id || hit.Source.TenantID != tenant || hit.Source.RawSHA256 != digest || hit.Source.Event.Kind != "alert" {
		return empty, ErrAlertIdentity
	}
	if slices.Contains(extraFields, "event.original") {
		if err := freezeDeviceEndpoint(&hit.Source); err != nil {
			return empty, err
		}
	} else if hit.Source.Event.Original != "" {
		return empty, ErrAlertIdentity
	}
	// 分区由平台路由分配，历史重放和延迟上报的事件时间可能早于索引日期。
	// 来源完整性由跨分区唯一事件与原始摘要确认，研判仍要求实际事件及观测时间。
	if evidence && (hit.Source.Timestamp.IsZero() || hit.Source.ObservedAt.IsZero()) {
		return empty, ErrAlertIdentity
	}
	return hit.Source, nil
}

func freezeDeviceEndpoint(alert *model.Alert) error {
	record, err := contract.ReadDeviceAlertRecord([]byte(alert.Event.Original))
	alert.Event.Original = ""
	if err != nil || record.PluginID != alert.SourceGenerationID || "设备告警 · "+record.PluginName != alert.Event.Dataset ||
		contract.DeviceAlertID(alert.TenantID, alert.RegistrationID, record.PluginID, record.DeviceID, record.Alert.ID) != alert.EventID {
		return ErrAlertIdentity
	}
	raw := sha256.Sum256(record.Alert.Raw)
	if hex.EncodeToString(raw[:]) != alert.RawSHA256 {
		return ErrAlertIdentity
	}
	if record.Alert.HostID != "" {
		alert.DeviceEndpoint = &contract.DeviceEndpoint{PluginID: record.PluginID, DeviceID: record.DeviceID, HostID: record.Alert.HostID}
	}
	return nil
}
