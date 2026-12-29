package sensormanagement

import (
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strconv"
	"time"

	"github.com/kkx600/StarBeacon/internal/detectionquality"
)

var ErrHealthPermission = errors.New("当前账号无权管理探针健康阈值")

type HealthThresholds struct {
	CPU       int     `json:"cpu"`
	Memory    int     `json:"memory"`
	Disk      int     `json:"disk"`
	Drop      float64 `json:"drop"`
	Heartbeat int     `json:"heartbeat"`
}

func DefaultHealthThresholds() HealthThresholds {
	return HealthThresholds{CPU: 80, Memory: 85, Disk: 85, Drop: 0.1, Heartbeat: 180}
}

func (t HealthThresholds) Valid() bool {
	return t.CPU >= 1 && t.CPU <= 100 && t.Memory >= 1 && t.Memory <= 100 &&
		t.Disk >= 1 && t.Disk <= 100 && t.Heartbeat >= 30 && t.Heartbeat <= 3600 &&
		t.Drop >= 0.01 && t.Drop <= 100 && t.Drop == math.Round(t.Drop*100)/100
}

type HealthSettings struct {
	HealthThresholds
	Revision int64 `json:"revision"`
}

type HealthChange struct {
	HealthThresholds
	ExpectedRevision *int64 `json:"expected_revision"`
}

func (c HealthChange) Valid() bool {
	return c.ExpectedRevision != nil && *c.ExpectedRevision >= 0 && *c.ExpectedRevision < MaxRevision && c.HealthThresholds.Valid()
}

type HealthSummary struct {
	State       string   `json:"state"`
	DropPercent *float64 `json:"drop_percent"`
}

func freshHealthTime(t, now time.Time, maxAge time.Duration) bool {
	return !t.IsZero() && !t.After(now.Add(5*time.Second)) && now.Sub(t) <= maxAge
}

// blockingErrors 是会造成流量、告警或原包缺失的采集器故障，优先于资源占用显示。
var blockingErrors = []string{"packet_capture_unavailable", "eve_source_unavailable", "wal_unavailable", "upload_alerts_unavailable", "upload_context_unavailable", "protocol_records_skipped"}

func hostPercent(v *float64) bool { return v != nil && *v >= 0 && *v <= 100 }

// HealthFor 仅按新鲜观测判定健康，连接状态仍由探针目录统一计算。
func HealthFor(status string, lastSeen *time.Time, raw json.RawMessage, thresholds HealthThresholds, now time.Time) HealthSummary {
	out := HealthSummary{State: "no_data"}
	maxAge := time.Duration(thresholds.Heartbeat) * time.Second
	if status != "online" || lastSeen == nil || !freshHealthTime(*lastSeen, now, maxAge) {
		return out
	}
	var host struct {
		ObservedAt time.Time `json:"observed_at"`
		CPU        *float64  `json:"cpu_percent"`
		Memory     *float64  `json:"memory_percent"`
		Disk       *float64  `json:"disk_percent"`
		Errors     []string  `json:"errors"`
		Capture    struct {
			Managed bool                     `json:"managed"`
			Status  string                   `json:"status"`
			Quality *detectionquality.Report `json:"quality"`
		} `json:"capture"`
	}
	if json.Unmarshal(raw, &host) != nil || !freshHealthTime(host.ObservedAt, now, maxAge) {
		return out
	}
	if host.Capture.Managed {
		out.DropPercent = captureDropPercent(host.Capture.Quality, now)
	}
	cpu, memory, disk := hostPercent(host.CPU), hostPercent(host.Memory), hostPercent(host.Disk)
	switch {
	case host.Capture.Status == "failed" || host.Capture.Status == "degraded" || slices.ContainsFunc(host.Errors, func(code string) bool { return slices.Contains(blockingErrors, code) }):
		out.State = "capture_blocked"
	case disk && *host.Disk >= float64(thresholds.Disk):
		out.State = "disk_high"
	case cpu && *host.CPU >= float64(thresholds.CPU):
		out.State = "cpu_high"
	case memory && *host.Memory >= float64(thresholds.Memory):
		out.State = "memory_high"
	case out.DropPercent != nil && *out.DropPercent >= thresholds.Drop:
		out.State = "drop_high"
	case !cpu || !memory || !disk || host.Capture.Managed && out.DropPercent == nil:
		out.State = "partial"
	default:
		out.State = "normal"
	}
	return out
}

func captureDropPercent(report *detectionquality.Report, now time.Time) *float64 {
	if report == nil || report.State != "observed" || report.Validate() != nil ||
		!freshHealthTime(*report.SampledAt, now, detectionquality.MaxSampleGap) ||
		!freshHealthTime(*report.ReceivedAt, now, detectionquality.MaxSampleGap) {
		return nil
	}
	var packets, drops uint64
	haveDrops := false
	for _, c := range report.Counters {
		if c.Delta == nil {
			continue
		}
		switch c.Key {
		case "capture.kernel_packets":
			packets, _ = strconv.ParseUint(*c.Delta, 10, 64)
		case "capture.kernel_drops":
			drops, _ = strconv.ParseUint(*c.Delta, 10, 64)
			haveDrops = true
		}
	}
	// 托管 AF_PACKET 直接读取 PACKET_STATISTICS，tp_packets 包含 tp_drops。
	if !haveDrops || packets == 0 || drops > packets {
		return nil
	}
	percent := 100 * float64(drops) / float64(packets)
	return &percent
}
