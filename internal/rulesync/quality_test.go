package rulesync

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/detectionquality"
)

func TestRuleQualitySustainedIntervals(t *testing.T) {
	now := time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)
	policy := QualityPolicy{DropBPS: 300, IncreaseBPS: 200, MinPackets: 1000, DurationSeconds: 10, ObservationSeconds: 30}
	sample := func(tr *detectionquality.Tracker, at time.Time, packets, drops int) *detectionquality.Report {
		raw := fmt.Sprintf(`{"event_type":"stats","timestamp":%q,"stats":{"capture":{"kernel_packets":%d,"kernel_drops":%d}}}`, at.Format("2006-01-02T15:04:05.000000-0700"), packets, drops)
		if !tr.Observe([]byte(raw), at) {
			t.Fatal("原生统计夹具无效")
		}
		r := tr.Snapshot(at, true)
		if err := r.Validate(); err != nil {
			t.Fatal(err)
		}
		return &r
	}
	for _, tc := range []struct {
		name string
		dr   []int
		size int
		want string
	}{
		{"持续时间与最小样本同时达到", []int{15, 15}, 500, QualityLoss},
		{"单个尖峰不能穿过恢复点", []int{15, 0, 15, 0, 0, 0}, 500, QualityWarning},
		{"两个高丢包区间样本不足", []int{3, 3, 3, 3, 3, 3}, 100, QualityInsufficient},
		{"低于批准门槛", []int{10, 10, 10, 10, 10, 10}, 500, QualityPassed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var tr detectionquality.Tracker
			tr.Start("engine_fixture", strings.Repeat("a", 64), now.Add(-time.Minute))
			sample(&tr, now.Add(-5*time.Second), 0, 0)
			base := sample(&tr, now, 1000, 10)
			q := StartQuality(policy, base, now)
			if q == nil || StartQuality(policy, base, now.Add(time.Minute)) != nil {
				t.Fatal("基线有效期错误")
			}
			packets, drops := 1000, 10
			for i, step := range tc.dr {
				at := now.Add(time.Duration(i+1) * 5 * time.Second)
				packets += tc.size
				drops += step
				s := sample(&tr, at, packets, drops)
				q.Observe(s, now, at, false)
				q.Observe(s, now, at, false)
				if i == 0 && (q.Packets != uint64(tc.size) || q.Decision != "") {
					t.Fatal("重复心跳提前触发", q)
				}
			}
			if q.Decision != tc.want {
				t.Fatal("决定错误", q)
			}
		})
	}
	var tr detectionquality.Tracker
	tr.Start("engine_fixture", strings.Repeat("a", 64), now.Add(-time.Minute))
	sample(&tr, now.Add(-10*time.Second), 0, 0)
	base := sample(&tr, now, 1000, 10)
	q := StartQuality(policy, base, now)
	if a, b := q.thresholds(1000, 30); !a || !b {
		t.Fatal("精确边界未包含")
	}
	q.Policy.IncreaseBPS++
	if a, b := q.thresholds(1000, 30); !a || b {
		t.Fatal("低于增幅门槛")
	}
	q.Policy.DropBPS++
	q.Policy.IncreaseBPS--
	if a, b := q.thresholds(1000, 30); a || !b {
		t.Fatal("低于绝对门槛")
	}
	policy.MinPackets++
	if StartQuality(policy, base, now) != nil {
		t.Fatal("使用了过小基线")
	}
	policy.MinPackets--
	at := now.Add(5 * time.Second)
	first := sample(&tr, at, 1500, 25)
	sample(&tr, at.Add(5*time.Second), 2000, 25)
	last := sample(&tr, at.Add(10*time.Second), 2500, 40)
	for _, tc := range []struct {
		name    string
		change  func(*detectionquality.Report)
		warning bool
		want    string
	}{
		{"心跳间曾恢复", func(*detectionquality.Report) {}, false, ""},
		{"启动代次变化", func(r *detectionquality.Report) { r.EngineRunID = "engine_next" }, false, QualityInsufficient},
		{"配置变化", func(r *detectionquality.Report) { r.ConfigSHA256 = strings.Repeat("b", 64) }, false, QualityInsufficient},
		{"采样断点", func(r *detectionquality.Report) { r.State = "sample_gap" }, false, QualityInsufficient},
		{"其他异常只暂停", func(*detectionquality.Report) {}, true, QualityWarning},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := StartQuality(policy, base, now)
			q.Observe(first, now, at, false)
			r := *last
			tc.change(&r)
			q.Observe(&r, now, *last.SampledAt, tc.warning)
			if q.Decision != tc.want || tc.want == "" && q.SustainedPackets != 500 {
				t.Fatal(q)
			}
		})
	}
	q = StartQuality(policy, base, now)
	q.Observe(first, now.Add(time.Second), at, false)
	if q.Packets != 0 || q.SustainedAt != nil {
		t.Fatal("跨过装载时刻的区间参与统计")
	}
}
