// Package datasource 约束已认证探针上报的数据来源、配额与质量口径。
package datasource

import (
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/contract"
)

const (
	EVE    = "eve"
	Syslog = "syslog"
	Device = "device"
	Draft  = "draft"
	Active = "active"
	Paused = "paused"
)

var (
	ErrInput = errors.New("请核对来源类型、探针注册、观测域、责任人和配额")
	ErrProof = errors.New("当前探针没有匹配此来源的新鲜运行证据")
)

type Key struct {
	Kind      string `json:"kind"`
	SourceKey string `json:"source_key"`
}

func (k Key) Valid() bool {
	switch k.Kind {
	case EVE:
		return k.SourceKey == ""
	case Syslog:
		return contract.ValidID(k.SourceKey)
	case Device:
		plugin, device, ok := strings.Cut(k.SourceKey, "/")
		return ok && contract.ValidID(plugin) && contract.ValidID(device)
	}
	return false
}

func RecordKey(r *sensorv1.EventRecord) Key {
	if r.SourceId != "" {
		return Key{Kind: Syslog, SourceKey: r.SourceId}
	}
	if r.PayloadSchema == contract.DeviceAlertSchema || r.PayloadSchema == contract.AlertPeriodSchema {
		var identity struct {
			PluginID string `json:"plugin_id"`
			DeviceID string `json:"device_id"`
		}
		if json.Unmarshal(r.Payload, &identity) != nil {
			return Key{}
		}
		return Key{Kind: Device, SourceKey: identity.PluginID + "/" + identity.DeviceID}
	}
	return Key{Kind: EVE}
}

type Quota struct {
	EventsPerSecond int64 `json:"events_per_second"`
	BytesPerSecond  int64 `json:"bytes_per_second"`
}

func (q Quota) Valid() bool {
	return q.EventsPerSecond >= 1 && q.EventsPerSecond <= 1000000 && q.BytesPerSecond >= 256 && q.BytesPerSecond <= 1<<30
}

type Spec struct {
	Key
	Quota
	Name           string `json:"name"`
	SensorID       string `json:"sensor_id"`
	RegistrationID string `json:"registration_id"`
	NetworkDomain  string `json:"network_domain"`
	OwnerID        string `json:"owner_id"`
}

func (s Spec) Valid() bool {
	return s.Key.Valid() && s.Quota.Valid() && contract.ValidID(s.SensorID) && contract.ValidID(s.RegistrationID) && contract.ValidID(s.OwnerID) &&
		validText(s.Name) && validText(s.NetworkDomain) && (s.Kind != Syslog || contract.ValidID(s.NetworkDomain))
}

func validText(s string) bool {
	return utf8.ValidString(s) && strings.TrimSpace(s) == s && s != "" && utf8.RuneCountInString(s) <= 128 && strings.IndexFunc(s, unicode.IsControl) < 0
}

type Source struct {
	Spec
	ID         string     `json:"id"`
	Revision   int64      `json:"revision"`
	State      string     `json:"state"`
	VerifiedAt *time.Time `json:"verified_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
}

type Change struct {
	ExpectedRevision int64  `json:"expected_revision"`
	Action           string `json:"action"`
	OwnerID          string `json:"owner_id,omitempty"`
	Quota            *Quota `json:"quota,omitempty"`
}

func (c Change) Valid() bool {
	if c.ExpectedRevision < 1 || c.ExpectedRevision > 9007199254740991 {
		return false
	}
	switch c.Action {
	case "verify", "activate", "pause":
		return c.OwnerID == "" && c.Quota == nil
	case "transfer":
		return contract.ValidID(c.OwnerID) && c.Quota == nil
	case "quota":
		return c.OwnerID == "" && c.Quota != nil && c.Quota.Valid()
	}
	return false
}

type Bucket struct {
	Events float64
	Bytes  float64
	At     time.Time
}

// 最大批次作为最小突发容量，低 EPS 时仍能在额度恢复后交付已有 WAL 批次。
func (b Bucket) Take(q Quota, now time.Time, events, bytes int64) (Bucket, bool) {
	eventCap, byteCap := float64(max(q.EventsPerSecond, contract.MaxBatchRecords)), float64(max(q.BytesPerSecond, contract.MaxBatchBytes))
	if b.At.IsZero() {
		b = Bucket{Events: eventCap, Bytes: byteCap, At: now}
	}
	if now.Before(b.At) {
		now = b.At
	}
	elapsed := now.Sub(b.At).Seconds()
	next := Bucket{Events: min(eventCap, b.Events+elapsed*float64(q.EventsPerSecond)) - float64(events),
		Bytes: min(byteCap, b.Bytes+elapsed*float64(q.BytesPerSecond)) - float64(bytes), At: now}
	return next, next.Events >= 0 && next.Bytes >= 0
}

type Delay struct {
	Key
	Reason string
}

func (d *Delay) Error() string {
	return "此数据来源暂不可接收，请保留本地记录后重试"
}
