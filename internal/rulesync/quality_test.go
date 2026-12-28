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
				q.Observe(s, now, at, nil)
				q.Observe(s, now, at, nil)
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
		name   string
		change func(*detectionquality.Report)
		other  []string
		want   string
	}{
		{"心跳间曾恢复", func(*detectionquality.Report) {}, nil, ""},
		{"启动代次变化", func(r *detectionquality.Report) { r.EngineRunID = "engine_next" }, nil, QualityInsufficient},
		{"配置变化", func(r *detectionquality.Report) { r.ConfigSHA256 = strings.Repeat("b", 64) }, nil, QualityInsufficient},
		{"采样断点", func(r *detectionquality.Report) { r.State = "sample_gap" }, nil, QualityInsufficient},
		{"其他异常只暂停", func(*detectionquality.Report) {}, []string{TriggerResources}, QualityWarning},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := StartQuality(policy, base, now)
			q.Observe(first, now, at, nil)
			r := *last
			tc.change(&r)
			q.Observe(&r, now, *last.SampledAt, tc.other)
			if q.Decision != tc.want || tc.want == "" && q.SustainedPackets != 500 {
				t.Fatal(q)
			}
		})
	}
	q = StartQuality(policy, base, now)
	q.Observe(first, now.Add(time.Second), at, nil)
	if q.Packets != 0 || q.SustainedAt != nil {
		t.Fatal("跨过装载时刻的区间参与统计")
	}
}

func TestRuleQualityApprovedAnomaliesTriggerRollback(t *testing.T) {
	now := time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)
	policy := QualityPolicy{DropBPS: 300, IncreaseBPS: 200, MinPackets: 1000, DurationSeconds: 10, ObservationSeconds: 30,
		Triggers: []string{TriggerEngine, TriggerResources, TriggerInspection, TriggerAlerts}, AlertRatio: 5, MinAlerts: 60}
	for _, broken := range []func(*QualityPolicy){
		func(p *QualityPolicy) { p.Triggers = []string{"unknown"} }, func(p *QualityPolicy) { p.Triggers = []string{TriggerEngine, TriggerEngine} },
		func(p *QualityPolicy) { p.Triggers = nil }, func(p *QualityPolicy) { p.AlertRatio = 1 }, func(p *QualityPolicy) { p.MinAlerts = 0 },
	} {
		p := policy
		if broken(&p); p.Valid() {
			t.Fatal("接受了无效的回退条件", p)
		}
	}
	if !QualityBaselineClear(policy, []string{"capture"}) || QualityBaselineClear(policy, []string{TriggerInspection}) {
		t.Fatal("发布前已有的异常没有排除")
	}
	busy, quiet := []string{TriggerResources}, []string(nil)
	for _, tc := range []struct {
		name      string
		triggers  []string
		anomalies [][]string
		alerts    []int
		want      string
	}{
		{"资源持续超限", policy.Triggers, [][]string{busy, busy}, []int{1, 1}, QualityResources},
		{"检测内存不足", policy.Triggers, [][]string{{TriggerInspection}, {TriggerInspection}}, []int{1, 1}, QualityInspection},
		{"短暂超限后恢复", policy.Triggers, [][]string{busy, quiet, busy, quiet, quiet, quiet}, []int{1, 1, 1, 1, 1, 1}, QualityPassed},
		{"观察结束时仍在超限", policy.Triggers, [][]string{quiet, quiet, quiet, quiet, quiet, busy}, []int{1, 1, 1, 1, 1, 1}, QualityWarning},
		{"告警持续激增", policy.Triggers, [][]string{quiet, quiet}, []int{40, 40}, QualityAlerts},
		{"倍数达到但数量很少", policy.Triggers, [][]string{quiet, quiet, quiet, quiet, quiet, quiet}, []int{4, 4, 4, 4, 4, 4}, QualityPassed},
		{"没有批准的异常只停止", []string{TriggerEngine}, [][]string{busy}, []int{1}, QualityWarning},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := policy
			if p.Triggers = tc.triggers; !p.allows(TriggerAlerts) {
				p.AlertRatio, p.MinAlerts = 0, 0
			}
			var tr detectionquality.Tracker
			tr.Start("engine_fixture", strings.Repeat("a", 64), now.Add(-time.Minute))
			packets, alerts := 0, 0
			step := func(at time.Time, count int) *detectionquality.Report {
				packets, alerts = packets+1000, alerts+count
				raw := fmt.Sprintf(`{"event_type":"stats","timestamp":%q,"stats":{"capture":{"kernel_packets":%d,"kernel_drops":0},"detect":{"alert":%d}}}`, at.Format("2006-01-02T15:04:05.000000-0700"), packets, alerts)
				if !tr.Observe([]byte(raw), at) {
					t.Fatal("原生统计夹具无效")
				}
				r := tr.Snapshot(at, true)
				return &r
			}
			step(now.Add(-5*time.Second), 0)
			q := StartQuality(p, step(now, 1), now)
			if q == nil || p.allows(TriggerAlerts) && q.BaselineAlerts != 12 {
				t.Fatal("没有记录发布前的告警量", q)
			}
			for i, anomalies := range tc.anomalies {
				at := now.Add(time.Duration(i+1) * 5 * time.Second)
				r := step(at, tc.alerts[i])
				q.Observe(r, now, at, anomalies)
				q.Observe(r, now, at, anomalies)
			}
			if q.Decision != tc.want {
				t.Fatal("结论不符", q.Decision, q.Signals)
			}
		})
	}
	for _, triggers := range [][]string{{TriggerEngine}, nil} {
		q := &QualityObservation{Policy: QualityPolicy{Triggers: triggers}, EngineRunID: "engine_before", ConfigSHA256: "same"}
		q.Observe(&detectionquality.Report{EngineRunID: "engine_after", ConfigSHA256: "same", State: "observed"}, now, now, nil)
		if want := map[bool]string{true: QualityEngine, false: QualityInsufficient}[len(triggers) > 0]; q.Decision != want {
			t.Fatal("引擎重启的结论不符", q.Decision, want)
		}
		q = &QualityObservation{Policy: QualityPolicy{Triggers: triggers}}
		q.Engine(now)
		q.Engine(now.Add(time.Minute))
		if want := map[bool]string{true: QualityEngine, false: QualityWarning}[len(triggers) > 0]; q.Decision != want || !q.DecidedAt.Equal(now) {
			t.Fatal("引擎异常的结论不符", q.Decision, want)
		}
	}
}
