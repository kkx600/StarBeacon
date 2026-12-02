package detectionquality

import (
	"strings"
	"testing"
	"time"
)

func number(value uint64) *uint64 { return &value }

func TestPathObservationsKeepDriverRecorderAndDeliveryBoundaries(t *testing.T) {
	start := time.Date(2026, 10, 17, 9, 0, 0, 0, time.UTC)
	end := start.Add(5 * time.Second)
	first := PathSample{At: start, Interfaces: []InterfaceSample{{
		Name: "eth0", Index: 3, MAC: "02:00:00:00:00:01", MTU: 9000, Packets: number(1000), Bytes: number(100_000),
		Dropped: number(100), Missed: number(5), Recorder: &RecorderSample{RunID: "capture_run", At: start.Add(-time.Second), Packets: number(900), Truncated: number(8), Drops: number(10)},
	}}, Delivery: &DeliverySample{AlertsWritten: 500, AlertsAccepted: 490}}
	second := PathSample{At: end, Interfaces: []InterfaceSample{{
		Name: "eth0", Index: 3, MAC: "02:00:00:00:00:01", MTU: 9000, Packets: number(1020), Bytes: number(105_000),
		Dropped: number(2), Missed: number(6), Errors: number(9), Recorder: &RecorderSample{RunID: "capture_run", At: end.Add(-time.Second), Packets: number(908), Truncated: number(10), Drops: number(14)},
	}}, Delivery: &DeliverySample{AlertsWritten: 501, AlertsAccepted: 495}}
	got := ComparePaths(first, second)
	if got == nil || !got.valid(end, end) {
		t.Fatal("驱动、记录器及交付区间应分别保留", got)
	}
	row := got.Interfaces[0]
	if *row.Packets != "20" || *row.Bytes != "5000" || row.Dropped != nil || row.Errors != nil || *row.Missed != "1" ||
		*row.Recorder.Packets != "8" || *row.Recorder.Truncated != "2" || *row.Recorder.Drops != "4" || *got.Delivery.AlertsAccepted != "5" {
		t.Fatal("不同计数来源、复位、缺测或历史积压回执被混算", got)
	}
	second.Interfaces[0].Recorder.RunID = "restarted"
	second.Interfaces[0].Index = 4
	row = ComparePaths(first, second).Interfaces[0]
	if row.Packets != nil || row.Recorder != nil {
		t.Fatal("接口或记录器重启后必须重新建立基线")
	}
	if ComparePaths(first, PathSample{At: end.Add(MaxSampleGap), Interfaces: second.Interfaces}) != nil || got.valid(end.Add(3*time.Second), end) {
		t.Fatal("断档或不属于读取时段的观测应拒绝")
	}
}

func TestNativeTruncationAndDecodingCountersStayInTheirOwnLayers(t *testing.T) {
	start := time.Date(2026, 10, 17, 9, 0, 0, 0, time.UTC)
	var tracker Tracker
	tracker.Start("engine_paths", strings.Repeat("a", 64), start)
	tracker.Observe(sample(start.Add(time.Second), allValues(0)), start.Add(time.Second))
	values := allValues(0)
	decoder := values["decoder"].(map[string]any)
	decoder["invalid"] = 3
	decoder["event"].(map[string]any)["afpacket"].(map[string]any)["trunc_pkt"] = 2
	end := start.Add(6 * time.Second)
	tracker.Observe(sample(end, values), end)
	report := tracker.Snapshot(end, true)
	if err := report.Validate(); err != nil || len(report.Capture.Reasons) != 1 || report.Capture.Reasons[0] != "decoder.event.afpacket.trunc_pkt" || len(report.Inspection.Reasons) != 1 || report.Inspection.Reasons[0] != "decoder.invalid" {
		t.Fatal("捕获长度限制和解码错误必须分别归因", report, err)
	}
	legacy := report
	legacy.Counters = legacy.Counters[:legacyCounterCount]
	legacy.Capture, legacy.Inspection = facet(legacy, "capture"), facet(legacy, "inspection")
	if err := legacy.Validate(); err != nil {
		t.Fatal("历史质量报告应继续可读", err)
	}
}
