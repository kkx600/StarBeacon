package rulesync

import (
	"math/big"
	"slices"
	"strconv"
	"time"

	"github.com/kkx600/StarBeacon/internal/detectionquality"
)

// 两个比例均用万分之一表示。增幅是相对基线增加的百分点，不是倍数。
type QualityPolicy struct {
	DropBPS            int64  `json:"drop_bps"`
	IncreaseBPS        int64  `json:"increase_bps"`
	DurationSeconds    int    `json:"duration_seconds"`
	MinPackets         uint64 `json:"min_packets"`
	ObservationSeconds int    `json:"observation_seconds"`
	// Triggers 是持续丢包之外同样允许自动回退的异常。没有列出的异常只停止发布，保留新规则。
	Triggers []string `json:"triggers,omitempty"`
	// 告警量达到基线的 AlertRatio 倍，并且每分钟不少于 MinAlerts 条，才算激增。
	AlertRatio int64 `json:"alert_ratio,omitempty"`
	MinAlerts  int64 `json:"min_alerts,omitempty"`
}

const (
	// TriggerEngine 是检测引擎在观察期间退出、重启或装载状态异常。
	TriggerEngine = "engine"
	// TriggerResources 是内存或处理器持续超过告警线。
	TriggerResources = "resources"
	// TriggerInspection 是检测引擎因内存上限或队列已满而少检流量或丢失告警。
	TriggerInspection = "inspection"
	TriggerAlerts     = "alerts"
)

var triggerDecisions = map[string]string{TriggerEngine: QualityEngine, TriggerResources: QualityResources, TriggerInspection: QualityInspection, TriggerAlerts: QualityAlerts}

func (p QualityPolicy) allows(trigger string) bool { return slices.Contains(p.Triggers, trigger) }

func (p QualityPolicy) validTriggers() bool {
	for i, trigger := range p.Triggers {
		if triggerDecisions[trigger] == "" || slices.Contains(p.Triggers[:i], trigger) {
			return false
		}
	}
	if !p.allows(TriggerAlerts) {
		return p.AlertRatio == 0 && p.MinAlerts == 0
	}
	return p.AlertRatio >= 2 && p.AlertRatio <= 1000 && p.MinAlerts >= 1 && p.MinAlerts <= 1_000_000
}

func (p QualityPolicy) Valid() bool {
	return p.DropBPS > 0 && p.DropBPS <= 10000 && p.IncreaseBPS > 0 && p.IncreaseBPS <= 10000 &&
		p.ObservationSeconds >= 30 && p.ObservationSeconds <= 3600 && p.DurationSeconds > 0 && p.DurationSeconds <= p.ObservationSeconds &&
		p.MinPackets > 0 && p.MinPackets <= uint64(MaxRevision) && p.validTriggers()
}

type QualitySample struct {
	At           time.Time `json:"at"`
	Packets      uint64    `json:"packets,string"`
	Drops        uint64    `json:"drops,string"`
	PacketResets string    `json:"packet_resets"`
	DropResets   string    `json:"drop_resets"`
}

type QualityObservation struct {
	Policy           QualityPolicy  `json:"policy"`
	EngineRunID      string         `json:"engine_run_id"`
	ConfigSHA256     string         `json:"config_sha256"`
	MemoryLimit      int            `json:"memory_limit"`
	CPULimit         int            `json:"cpu_limit"`
	Baseline         QualitySample  `json:"baseline"`
	Last             *QualitySample `json:"last,omitempty"`
	StartedAt        *time.Time     `json:"started_at,omitempty"`
	SustainedAt      *time.Time     `json:"sustained_at,omitempty"`
	Packets          uint64         `json:"packets,string"`
	Drops            uint64         `json:"drops,string"`
	SustainedPackets uint64         `json:"sustained_packets,string"`
	Warning          bool           `json:"warning"`
	Decision         string         `json:"decision,omitempty"`
	RollbackTaskID   string         `json:"rollback_task_id,omitempty"`
	// BaselineAlerts 是发布前每分钟的告警数。
	BaselineAlerts float64 `json:"baseline_alerts,omitempty"`
	// Signals 记录仍在持续的异常及其开始时间。
	Signals   map[string]time.Time `json:"signals,omitempty"`
	DecidedAt *time.Time           `json:"decided_at,omitempty"`
}

const (
	QualityInsufficient = "quality_insufficient"
	QualityWarning      = "quality_warning"
	QualityLoss         = "quality_sustained_loss"
	QualityPassed       = "quality_passed"
	QualityEngine       = "quality_engine_restarted"
	QualityResources    = "quality_resources"
	QualityInspection   = "quality_inspection"
	QualityAlerts       = "quality_alert_surge"
)

// RollbackDecisions 是会恢复原规则的结论，其余结论保留新规则并通知管理员。
var RollbackDecisions = []string{QualityLoss, QualityEngine, QualityResources, QualityInspection, QualityAlerts}

func fresh(t, now time.Time) bool {
	return !t.After(now.Add(5*time.Second)) && now.Sub(t) <= detectionquality.MaxSampleGap
}

// 上游已由 qualityevent.Observation 校验原生计数的顺序和十进制格式。
func qualitySample(r *detectionquality.Report, now time.Time) (total, delta QualitySample, ok bool) {
	if r == nil || r.State != "observed" || r.SampledAt == nil || r.IntervalStartedAt == nil || r.ReceivedAt == nil ||
		!fresh(*r.SampledAt, now) || !fresh(*r.ReceivedAt, now) || len(r.Counters) < 2 {
		return
	}
	p, d := r.Counters[0], r.Counters[1]
	if p.Total == nil || p.Delta == nil || d.Total == nil || d.Delta == nil || p.ObservedResets == nil || d.ObservedResets == nil {
		return
	}
	total.At, total.PacketResets, total.DropResets = *r.SampledAt, *p.ObservedResets, *d.ObservedResets
	total.Packets, _ = strconv.ParseUint(*p.Total, 10, 64)
	total.Drops, _ = strconv.ParseUint(*d.Total, 10, 64)
	delta = total
	delta.Packets, _ = strconv.ParseUint(*p.Delta, 10, 64)
	delta.Drops, _ = strconv.ParseUint(*d.Delta, 10, 64)
	return total, delta, delta.Drops <= delta.Packets && total.Drops <= total.Packets
}

func StartQuality(p QualityPolicy, r *detectionquality.Report, now time.Time) *QualityObservation {
	_, base, ok := qualitySample(r, now)
	if !p.Valid() || !ok || base.Packets < p.MinPackets {
		return nil
	}
	q := &QualityObservation{Policy: p, EngineRunID: r.EngineRunID, ConfigSHA256: r.ConfigSHA256, Baseline: base}
	if p.allows(TriggerAlerts) {
		rate, ok := alertRate(r)
		if !ok {
			return nil
		}
		q.BaselineAlerts = rate
	}
	return q
}

// alertRate 返回最近一次原生区间内每分钟的告警数。
func alertRate(r *detectionquality.Report) (float64, bool) {
	at := slices.IndexFunc(r.Counters, func(c detectionquality.Counter) bool { return c.Key == "detect.alert" })
	if at < 0 || r.Counters[at].Delta == nil {
		return 0, false
	}
	count, err := strconv.ParseUint(*r.Counters[at].Delta, 10, 64)
	minutes := r.SampledAt.Sub(*r.IntervalStartedAt).Minutes()
	return float64(count) / minutes, err == nil && minutes > 0
}

// Engine 记录引擎退出、重启或装载异常。没有批准这种回退时只停止发布。
func (q *QualityObservation) Engine(now time.Time) {
	if q.Decision != "" {
		return
	}
	if q.decide(QualityWarning, now); q.Policy.allows(TriggerEngine) {
		q.Decision = QualityEngine
	}
}

func (q *QualityObservation) decide(decision string, at time.Time) {
	q.Decision, q.DecidedAt = decision, &at
}

// signal 记录一种异常。连续时间达到批准的条件后决定回退，中途恢复则重新计时。
func (q *QualityObservation) signal(trigger string, active bool, start, end time.Time) {
	if !active {
		delete(q.Signals, trigger)
		return
	}
	since, ok := q.Signals[trigger]
	if !ok {
		if q.Signals == nil {
			q.Signals = map[string]time.Time{}
		}
		since, q.Signals[trigger] = start, start
	}
	if q.Decision == "" && end.Sub(since) >= time.Duration(q.Policy.DurationSeconds)*time.Second {
		q.decide(triggerDecisions[trigger], end)
	}
}

// QualityBaselineClear 核对批准的异常在发布前并不存在，否则发布后的同类异常不能归因于新规则。
func QualityBaselineClear(p QualityPolicy, anomalies []string) bool {
	return !slices.ContainsFunc(anomalies, p.allows)
}

func rate(drops, packets uint64) *big.Rat {
	return new(big.Rat).SetFrac(new(big.Int).SetUint64(drops), new(big.Int).SetUint64(packets))
}

func (q *QualityObservation) thresholds(packets, drops uint64) (bool, bool) {
	if packets == 0 || drops > packets || q.Baseline.Packets == 0 {
		return false, false
	}
	current := rate(drops, packets)
	absolute := current.Cmp(big.NewRat(q.Policy.DropBPS, 10000)) >= 0
	rise := current.Sub(current, rate(q.Baseline.Drops, q.Baseline.Packets)).Cmp(big.NewRat(q.Policy.IncreaseBPS, 10000)) >= 0
	return absolute, rise
}

// 每次心跳取同一进程的累计差值。心跳比原生统计慢时，分别核对最近原生区间和
// 它之前的增量。跨装载时点的区间只作锚点，不能把发布前丢包计入持续时间。
// anomalies 是同一次心跳中的其他异常，以触发条件命名。
func (q *QualityObservation) Observe(r *detectionquality.Report, applied, now time.Time, anomalies []string) {
	if q.Decision != "" {
		return
	}
	if r != nil && r.EngineRunID != "" && r.EngineRunID != q.EngineRunID && r.ConfigSHA256 == q.ConfigSHA256 && q.Policy.allows(TriggerEngine) {
		q.Engine(now)
		return
	}
	total, delta, ok := qualitySample(r, now)
	if !ok || r.EngineRunID != q.EngineRunID || r.ConfigSHA256 != q.ConfigSHA256 || total.PacketResets != q.Baseline.PacketResets || total.DropResets != q.Baseline.DropResets {
		q.Decision = QualityInsufficient
		return
	}
	if !total.At.After(applied) {
		if q.Last != nil {
			q.Decision = QualityInsufficient
		}
		return
	}
	if slices.ContainsFunc(anomalies, func(name string) bool { return !q.Policy.allows(name) }) {
		q.decide(QualityWarning, now)
		return
	}
	start := *r.IntervalStartedAt
	if q.Last == nil {
		if total.At.Sub(applied) > detectionquality.MaxSampleGap {
			q.Decision = QualityInsufficient
			return
		}
		if start.Before(applied) {
			q.Last = &total
			return
		}
	} else {
		prev := q.Last
		if total == *prev {
			return
		}
		if !total.At.After(prev.At) || total.At.Sub(prev.At) > detectionquality.MaxSampleGap || start.Before(prev.At) ||
			total.Packets-delta.Packets < prev.Packets || total.Drops-delta.Drops < prev.Drops {
			q.Decision = QualityInsufficient
			return
		}
		p, d := total.Packets-delta.Packets-prev.Packets, total.Drops-delta.Drops-prev.Drops
		if d > p || start.Equal(prev.At) && p != 0 {
			q.Decision = QualityInsufficient
			return
		}
		if start.After(prev.At) {
			q.add(prev.At, start, p, d)
		}
	}
	q.Last = &total
	if q.StartedAt == nil || !total.At.After(q.StartedAt.Add(time.Duration(q.Policy.ObservationSeconds)*time.Second)) {
		for _, trigger := range []string{TriggerResources, TriggerInspection} {
			q.signal(trigger, slices.Contains(anomalies, trigger), start, total.At)
		}
		if q.Policy.allows(TriggerAlerts) {
			rate, ok := alertRate(r)
			q.signal(TriggerAlerts, ok && rate >= float64(q.Policy.MinAlerts) && rate >= float64(q.Policy.AlertRatio)*q.BaselineAlerts, start, total.At)
		}
	}
	q.add(start, total.At, delta.Packets, delta.Drops)
}

func (q *QualityObservation) add(start, end time.Time, packets, drops uint64) {
	if q.Decision != "" {
		return
	}
	if q.StartedAt == nil {
		q.StartedAt = &start
	}
	until := q.StartedAt.Add(time.Duration(q.Policy.ObservationSeconds) * time.Second)
	absolute, rise := q.thresholds(packets, drops)
	q.Warning = q.Warning || rise
	if end.After(until) {
		// 不将跨过批准观察窗口的增量按比例切开或作为触发证据。
		q.complete()
		return
	}
	q.Packets += packets
	q.Drops += drops
	if absolute && rise {
		if q.SustainedAt == nil {
			q.SustainedAt = &start
		}
		q.SustainedPackets += packets
		if end.Sub(*q.SustainedAt) >= time.Duration(q.Policy.DurationSeconds)*time.Second && q.SustainedPackets >= q.Policy.MinPackets {
			q.decide(QualityLoss, end)
			return
		}
	} else {
		q.SustainedAt = nil
		q.SustainedPackets = 0
	}
	if !end.Before(until) {
		q.complete()
	}
}

func (q *QualityObservation) complete() {
	switch {
	case q.Packets < q.Policy.MinPackets:
		q.Decision = QualityInsufficient
	case q.Warning || len(q.Signals) > 0:
		q.Decision = QualityWarning
	default:
		q.Decision = QualityPassed
	}
}
