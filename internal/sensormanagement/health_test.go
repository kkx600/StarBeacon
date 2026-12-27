package sensormanagement

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/detectionquality"
)

func TestHealthThresholdsValidation(t *testing.T) {
	revision := int64(0)
	c := HealthChange{HealthThresholds: DefaultHealthThresholds(), ExpectedRevision: &revision}
	if !c.Valid() {
		t.Fatal("默认探针健康阈值未通过校验")
	}
	for _, change := range []func(*HealthChange){
		func(c *HealthChange) { c.ExpectedRevision = nil },
		func(c *HealthChange) { v := int64(-1); c.ExpectedRevision = &v },
		func(c *HealthChange) { v := int64(MaxRevision); c.ExpectedRevision = &v },
		func(c *HealthChange) { c.CPU = 0 },
		func(c *HealthChange) { c.CPU = 101 },
		func(c *HealthChange) { c.Memory = 0 },
		func(c *HealthChange) { c.Memory = 101 },
		func(c *HealthChange) { c.Disk = 0 },
		func(c *HealthChange) { c.Disk = 101 },
		func(c *HealthChange) { c.Heartbeat = 29 },
		func(c *HealthChange) { c.Heartbeat = 3601 },
		func(c *HealthChange) { c.Drop = 0 },
		func(c *HealthChange) { c.Drop = 100.01 },
		func(c *HealthChange) { c.Drop = 0.013 },
		func(c *HealthChange) { c.Drop = math.NaN() },
	} {
		bad := c
		change(&bad)
		if bad.Valid() {
			t.Fatalf("接受无效阈值：%+v", bad)
		}
	}
	for _, thresholds := range []HealthThresholds{{CPU: 1, Memory: 1, Disk: 1, Heartbeat: 30, Drop: 0.01}, {CPU: 100, Memory: 100, Disk: 100, Heartbeat: 3600, Drop: 100}, {CPU: 60, Memory: 70, Disk: 80, Heartbeat: 41, Drop: 33.33}} {
		if !thresholds.Valid() {
			t.Fatalf("拒绝有效阈值：%+v", thresholds)
		}
	}
}

func TestHealthSummaryFreshnessAndPriority(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	recent, late, future := now.Add(-30*time.Second), now.Add(-31*time.Second), now.Add(6*time.Second)
	thresholds := DefaultHealthThresholds()
	thresholds.Heartbeat = 30
	for _, row := range []struct {
		name, status  string
		seen          *time.Time
		observed      time.Time
		values, state string
	}{
		{"正常含零值", "online", &recent, recent, "0,20,84", "normal"},
		{"磁盘优先", "online", &recent, recent, "80,85,85", "disk_high"},
		{"CPU 优先", "online", &recent, recent, "80,85,null", "cpu_high"},
		{"内存达到阈值", "online", &recent, now, "79,97,80", "memory_high"},
		{"缺失指标", "online", &recent, now, "null,20,84", "partial"},
		{"越界指标", "online", &recent, now, "0,-2,101", "partial"},
		{"心跳缺失", "online", nil, now, "0,20,84", "no_data"},
		{"心跳超时", "online", &late, now, "0,20,84", "no_data"},
		{"心跳未来", "online", &future, now, "0,20,84", "no_data"},
		{"观测超时", "online", &recent, late, "80,85,85", "no_data"},
		{"观测未来", "online", &recent, future, "80,85,85", "no_data"},
		{"观测缺失", "online", &recent, time.Time{}, "80,85,85", "no_data"},
		{"离线", "offline", &recent, now, "80,85,85", "no_data"},
		{"停用", "disabled", &recent, now, "80,85,85", "no_data"},
	} {
		t.Run(row.name, func(t *testing.T) {
			v := strings.Split(row.values, ",")
			raw := json.RawMessage(fmt.Sprintf(`{"observed_at":%q,"cpu_percent":%s,"memory_percent":%s,"disk_percent":%s}`, row.observed.Format(time.RFC3339), v[0], v[1], v[2]))
			got := HealthFor(row.status, row.seen, raw, thresholds, now)
			if got.State != row.state || got.DropPercent != nil {
				t.Fatalf("健康状态不符：%+v", got)
			}
		})
	}
	for detail, state := range map[string]string{
		`"errors":["packet_upload_unavailable","packet_capture_unavailable"]`: "capture_blocked",
		`"capture":{"status":"failed"}`:                                       "capture_blocked",
		`"errors":["packet_upload_unavailable"]`:                              "disk_high",
	} {
		raw := json.RawMessage(fmt.Sprintf(`{"observed_at":%q,"cpu_percent":10,"memory_percent":10,"disk_percent":90,%s}`, now.Format(time.RFC3339), detail))
		if got := HealthFor("online", &now, raw, thresholds, now); got.State != state {
			t.Fatalf("采集故障 %s 应为 %s，实得 %+v", detail, state, got)
		}
	}
	if got := HealthFor("online", &now, json.RawMessage(`{"observed_at":4}`), thresholds, now); got.State != "no_data" {
		t.Fatalf("无效观测不能形成健康结论：%+v", got)
	}
}

func TestCaptureDropRequiresCurrentPairedNativeDeltas(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	for _, row := range []struct {
		name, prior, current string
		stale                bool
		state                string
		drop                 *float64
	}{
		{"有效区间", `{"kernel_packets":8000,"kernel_drops":100}`, `{"kernel_packets":9000,"kernel_drops":101}`, false, "drop_high", new(0.1)},
		{"明确为零", `{"kernel_packets":8000,"kernel_drops":100}`, `{"kernel_packets":9000,"kernel_drops":100}`, false, "normal", new(0.0)},
		{"无捕获", `{"kernel_packets":8000,"kernel_drops":100}`, `{"kernel_packets":8000,"kernel_drops":100}`, false, "partial", nil},
		{"缺少丢包增量", `{"kernel_packets":8000}`, `{"kernel_packets":9000,"kernel_drops":100}`, false, "partial", nil},
		{"计数组合无效", `{"kernel_packets":8000,"kernel_drops":100}`, `{"kernel_packets":8001,"kernel_drops":102}`, false, "partial", nil},
		{"计数复位", `{"kernel_packets":8000,"kernel_drops":100}`, `{"kernel_packets":7,"kernel_drops":3}`, false, "partial", nil},
		{"陈旧区间", `{"kernel_packets":8000,"kernel_drops":100}`, `{"kernel_packets":9000,"kernel_drops":101}`, true, "partial", nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			end := now
			if row.stale {
				end = now.Add(-detectionquality.MaxSampleGap - time.Second)
			}
			start := end.Add(-5 * time.Second)
			var tracker detectionquality.Tracker
			tracker.Start("engine_fixture", strings.Repeat("a", 64), start)
			track := func(at time.Time, counters string) {
				data := fmt.Sprintf(`{"event_type":"stats","timestamp":%q,"stats":{"capture":%s}}`, at.Format(time.RFC3339), counters)
				tracker.Observe([]byte(data), at)
			}
			track(start, row.prior)
			track(end, row.current)
			report := tracker.Snapshot(end, true)
			raw, err := json.Marshal(map[string]any{
				"observed_at": now, "cpu_percent": 8, "memory_percent": 9, "disk_percent": 10,
				"capture": map[string]any{"managed": true, "quality": report},
			})
			if err != nil {
				t.Fatal(err)
			}
			got := HealthFor("online", &now, raw, DefaultHealthThresholds(), now)
			if got.State != row.state || (got.DropPercent == nil) != (row.drop == nil) ||
				row.drop != nil && *got.DropPercent != *row.drop {
				t.Fatalf("健康状态或丢包结果不符：%+v", got)
			}
		})
	}
}
