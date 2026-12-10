package contract

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"

	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/strictjson"
)

const AlertPeriodSchema = "response.alert-period.v1"

// 来源声明半开事件时间段内的全部告警。空清单是明确的零告警声明。
type AlertPeriod struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
	IDs   []string  `json:"ids"`
}

func (p *AlertPeriod) UnmarshalJSON(raw []byte) error {
	type period AlertPeriod
	var next period
	if strictjson.TopFields(string(raw), []string{"start", "end", "ids"}, MaxPayloadBytes) != nil || json.Unmarshal(raw, &next) != nil || !AlertPeriod(next).Valid() {
		return ErrDeviceAlert
	}
	*p = AlertPeriod(next)
	return nil
}

func (p AlertPeriod) Valid() bool {
	if p.Start.Before(earliestDeviceAlertTime) || p.End.After(latestDeviceAlertTime) || !p.End.After(p.Start) || p.End.Sub(p.Start) > 32*24*time.Hour || p.Start.Nanosecond()%1000 != 0 || p.End.Nanosecond()%1000 != 0 || p.IDs == nil || len(p.IDs) > MaxDeviceAlertPage {
		return false
	}
	seen := make(map[string]bool, len(p.IDs))
	for _, id := range p.IDs {
		if !DeviceAlertText(id, 192) || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

type DeviceAlertPeriod struct {
	PluginID string      `json:"plugin_id"`
	DeviceID string      `json:"device_id"`
	Period   AlertPeriod `json:"period"`
}

func (v DeviceAlertPeriod) ID(tenant, registration string) string {
	var b bytes.Buffer
	for _, s := range []string{AlertPeriodSchema, tenant, registration, v.PluginID, v.DeviceID, v.Period.Start.UTC().Format(time.RFC3339Nano), v.Period.End.UTC().Format(time.RFC3339Nano)} {
		text(&b, s)
	}
	ids := slices.Clone(v.Period.IDs)
	slices.Sort(ids)
	for _, id := range ids {
		text(&b, id)
	}
	hash := sha256.Sum256(b.Bytes())
	return hex.EncodeToString(hash[:])
}

func ReadAlertPeriod(raw []byte) (DeviceAlertPeriod, error) {
	var v DeviceAlertPeriod
	if strictjson.TopFields(string(raw), []string{"plugin_id", "device_id", "period"}, MaxPayloadBytes) != nil || json.Unmarshal(raw, &v) != nil || !ValidID(v.PluginID) || !ValidID(v.DeviceID) || !v.Period.Valid() {
		return v, ErrDeviceAlert
	}
	return v, nil
}

func validateAlertPeriod(tenant, registration, stream string, r *sensorv1.EventRecord) error {
	v, err := ReadAlertPeriod(r.Payload)
	if err != nil || stream != "alerts" || r.EventType != "alert_period" || r.SourceId != "" || r.SourceSequence != 0 || r.SourceOffset != 0 || r.RecordOrdinal != 0 || r.EngineRunId != "" || len(r.ApplicationJson) != 0 || len(r.ApplicationSha256) != 0 || r.SourceGenerationId != v.PluginID || r.EventId != v.ID(tenant, registration) || !v.Period.End.Equal(r.EventTime.AsTime()) || v.Period.End.After(r.ObservedAt.AsTime()) || !bytes.Equal(r.RawSha256, r.PayloadSha256) {
		return ErrDeviceAlert
	}
	return nil
}
