package detectionquality

import (
	"strconv"
	"strings"
	"time"
)

const PathSampleSkew = 2 * time.Second

// PathSample 只在原生统计持久读取后取样。各来源保留自己的累计计数，互不充当丢包分母。
type PathSample struct {
	At         time.Time
	Interfaces []InterfaceSample
	Delivery   *DeliverySample
}

type InterfaceSample struct {
	Name, MAC                               string
	Index, MTU                              int
	Packets, Bytes, Dropped, Missed, Errors *uint64
	Recorder                                *RecorderSample
}

type RecorderSample struct {
	RunID                     string
	At                        time.Time
	Packets, Truncated, Drops *uint64
}

type DeliverySample struct{ AlertsWritten, AlertsAccepted, ContextWritten, ContextAccepted uint64 }

type PathInterval struct {
	StartedAt  time.Time           `json:"started_at"`
	EndedAt    time.Time           `json:"ended_at"`
	Interfaces []InterfaceInterval `json:"interfaces"`
	Delivery   *DeliveryInterval   `json:"delivery,omitempty"`
}

type InterfaceInterval struct {
	Name     string            `json:"name"`
	MTU      int               `json:"mtu"`
	Packets  *string           `json:"rx_packets,omitempty"`
	Bytes    *string           `json:"rx_bytes,omitempty"`
	Dropped  *string           `json:"rx_dropped,omitempty"`
	Missed   *string           `json:"rx_missed_errors,omitempty"`
	Errors   *string           `json:"rx_errors,omitempty"`
	Recorder *RecorderInterval `json:"recorder,omitempty"`
}

type RecorderInterval struct {
	StartedAt time.Time `json:"started_at"`
	EndedAt   time.Time `json:"ended_at"`
	Packets   *string   `json:"durable_packets,omitempty"`
	Truncated *string   `json:"durable_truncated,omitempty"`
	Drops     *string   `json:"socket_drops,omitempty"`
}

type DeliveryInterval struct {
	AlertsWritten   *string `json:"alerts_written,omitempty"`
	AlertsAccepted  *string `json:"alerts_accepted,omitempty"`
	ContextWritten  *string `json:"context_written,omitempty"`
	ContextAccepted *string `json:"context_accepted,omitempty"`
}

func counterDelta(previous, current *uint64) *string {
	if previous == nil || current == nil || *current < *previous {
		return nil
	}
	delta := strconv.FormatUint(*current-*previous, 10)
	return &delta
}

func within(a, b time.Time, skew time.Duration) bool {
	return !a.Before(b.Add(-skew)) && !a.After(b.Add(skew))
}

func ComparePaths(previous, current PathSample) *PathInterval {
	if previous.At.IsZero() || !current.At.After(previous.At) || current.At.Sub(previous.At) > MaxSampleGap || len(current.Interfaces) == 0 {
		return nil
	}
	result := &PathInterval{StartedAt: previous.At, EndedAt: current.At, Interfaces: make([]InterfaceInterval, 0, len(current.Interfaces))}
	old := make(map[string]InterfaceSample, len(previous.Interfaces))
	for _, nic := range previous.Interfaces {
		old[nic.Name] = nic
	}
	for _, nic := range current.Interfaces {
		row := InterfaceInterval{Name: nic.Name, MTU: nic.MTU}
		if prior, ok := old[nic.Name]; ok && nic.Index > 0 && nic.Index == prior.Index && nic.MAC == prior.MAC && nic.MTU == prior.MTU {
			row.Packets = counterDelta(prior.Packets, nic.Packets)
			row.Bytes = counterDelta(prior.Bytes, nic.Bytes)
			row.Dropped = counterDelta(prior.Dropped, nic.Dropped)
			row.Missed = counterDelta(prior.Missed, nic.Missed)
			row.Errors = counterDelta(prior.Errors, nic.Errors)
			before, after := prior.Recorder, nic.Recorder
			if before != nil && after != nil && before.RunID != "" && before.RunID == after.RunID && after.At.After(before.At) &&
				within(before.At, previous.At, PathSampleSkew) && within(after.At, current.At, PathSampleSkew) {
				row.Recorder = &RecorderInterval{StartedAt: before.At, EndedAt: after.At,
					Packets: counterDelta(before.Packets, after.Packets), Truncated: counterDelta(before.Truncated, after.Truncated), Drops: counterDelta(before.Drops, after.Drops)}
			}
		}
		result.Interfaces = append(result.Interfaces, row)
	}
	if before, after := previous.Delivery, current.Delivery; before != nil && after != nil {
		result.Delivery = &DeliveryInterval{
			AlertsWritten: counterDelta(&before.AlertsWritten, &after.AlertsWritten), AlertsAccepted: counterDelta(&before.AlertsAccepted, &after.AlertsAccepted),
			ContextWritten: counterDelta(&before.ContextWritten, &after.ContextWritten), ContextAccepted: counterDelta(&before.ContextAccepted, &after.ContextAccepted),
		}
	}
	return result
}

func decimalCounters(values ...*string) bool {
	for _, n := range values {
		if n == nil {
			continue
		}
		v, err := strconv.ParseUint(*n, 10, 64)
		if err != nil || strconv.FormatUint(v, 10) != *n {
			return false
		}
	}
	return true
}

func (p PathInterval) valid(received, evaluated time.Time) bool {
	if !p.EndedAt.After(p.StartedAt) || p.EndedAt.Sub(p.StartedAt) > MaxSampleGap || !within(p.EndedAt, received, PathSampleSkew) ||
		p.EndedAt.After(evaluated.Add(PathSampleSkew)) || len(p.Interfaces) < 1 || len(p.Interfaces) > 16 {
		return false
	}
	seen := map[string]bool{}
	for _, row := range p.Interfaces {
		if len(row.Name) < 1 || len(row.Name) > 15 || strings.ContainsAny(row.Name, "/\\\x00\r\n ") || seen[row.Name] ||
			row.MTU < 1 || row.MTU > 1<<20 || !decimalCounters(row.Packets, row.Bytes, row.Dropped, row.Missed, row.Errors) {
			return false
		}
		seen[row.Name] = true
		if r := row.Recorder; r != nil && (!r.EndedAt.After(r.StartedAt) || !within(r.StartedAt, p.StartedAt, PathSampleSkew) ||
			!within(r.EndedAt, p.EndedAt, PathSampleSkew) || !decimalCounters(r.Packets, r.Truncated, r.Drops) ||
			r.Packets != nil && r.Truncated != nil && decimalGreater(*r.Truncated, *r.Packets)) {
			return false
		}
	}
	d := p.Delivery
	return d == nil || decimalCounters(d.AlertsWritten, d.AlertsAccepted, d.ContextWritten, d.ContextAccepted)
}
