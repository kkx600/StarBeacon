package rulesync

import (
	"math/big"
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
}

func (p QualityPolicy) Valid() bool {
	return p.DropBPS > 0 && p.DropBPS <= 10000 && p.IncreaseBPS > 0 && p.IncreaseBPS <= 10000 &&
		p.ObservationSeconds >= 30 && p.ObservationSeconds <= 3600 && p.DurationSeconds > 0 && p.DurationSeconds <= p.ObservationSeconds &&
		p.MinPackets > 0 && p.MinPackets <= uint64(MaxRevision)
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
}

const (
	QualityInsufficient = "quality_insufficient"
	QualityWarning      = "quality_warning"
	QualityLoss         = "quality_sustained_loss"
	QualityPassed       = "quality_passed"
)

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
	return &QualityObservation{Policy: p, EngineRunID: r.EngineRunID, ConfigSHA256: r.ConfigSHA256, Baseline: base}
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
func (q *QualityObservation) Observe(r *detectionquality.Report, applied, now time.Time, warning bool) {
	if q.Decision != "" {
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
	if warning {
		q.Decision = QualityWarning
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
			q.Decision = QualityLoss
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
	case q.Warning:
		q.Decision = QualityWarning
	default:
		q.Decision = QualityPassed
	}
}
