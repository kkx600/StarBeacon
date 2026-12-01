package datasource

import (
	"encoding/json"
	"math"
	"net/netip"
	"time"

	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/normalize"
	"github.com/kkx600/StarBeacon/internal/syslogdata"
)

type Sample struct {
	Epoch      string
	Sequence   uint64
	ObservedAt time.Time
	SourceTime *time.Time
	Inferred   bool
	Primary    bool
	Secondary  bool
	Domain     string
	Binding    string
	Bytes      int64
}

func Observe(kind string, batch *sensorv1.EventBatch, r *sensorv1.EventRecord) (Sample, error) {
	s := Sample{Epoch: batch.ProducerEpoch, Sequence: r.Sequence, ObservedAt: r.ObservedAt.AsTime(), Bytes: int64(len(r.Payload) + len(r.ApplicationJson))}
	switch kind {
	case Syslog:
		v, raw, err := syslogdata.DecodeRecord(r.Payload)
		if err != nil {
			return s, err
		}
		parsed := syslogdata.Parse(v, raw)
		s.Epoch, s.Sequence = v.SourceEpoch, r.SourceSequence
		s.Domain, s.Binding = v.Binding.NetworkDomain, v.Binding.ConfigSHA256
		s.SourceTime, s.Inferred = parsed.SourceTime, v.Binding.Format == "rfc3164"
		s.Primary, s.Secondary = parsed.Hostname != "", parsed.Application != ""
	case Device:
		v, err := contract.ReadDeviceAlertRecord(r.Payload)
		if err != nil {
			return s, err
		}
		s.SourceTime = &v.Alert.Time
		s.Primary, s.Secondary = validIP(v.Alert.SourceIP), validIP(v.Alert.DestinationIP)
	case EVE:
		var v struct {
			Timestamp string `json:"timestamp"`
			Source    string `json:"src_ip"`
			Dest      string `json:"dest_ip"`
		}
		if json.Unmarshal(r.Payload, &v) == nil {
			if at, err := normalize.ParseTimestamp(v.Timestamp); err == nil && at.Year() >= 2000 && at.Year() <= 2261 {
				s.SourceTime = &at
			}
			s.Primary, s.Secondary = validIP(v.Source), validIP(v.Dest)
		}
	default:
		return s, ErrInput
	}
	return s, nil
}

func validIP(value string) bool {
	ip, err := netip.ParseAddr(value)
	return err == nil && ip.Zone() == ""
}

type Quality struct {
	Records          int64 `json:"records"`
	Bytes            int64 `json:"bytes"`
	MissingTime      int64 `json:"missing_time"`
	MissingPrimary   int64 `json:"missing_primary"`
	MissingSecondary int64 `json:"missing_secondary"`
	Late             int64 `json:"late"`
	OutOfOrder       int64 `json:"out_of_order"`
	Repeated         int64 `json:"repeated"`
	SequenceGaps     int64 `json:"sequence_gaps,string"`
	InferredTime     int64 `json:"inferred_time"`
	Skewed           int64 `json:"skewed"`
	MaxOffsetMillis  int64 `json:"max_offset_ms"`
}

type Position struct {
	High uint64
	Mask uint64
}

// 记录最近 64 个序列号。跳号是观测到的前向间隔，乱序到达可随后补齐。
func (p *Position) Count(q *Quality, kind string, s Sample, received time.Time) {
	if s.Sequence <= p.High && p.High != 0 {
		delta := p.High - s.Sequence
		if delta < 64 && p.Mask&(uint64(1)<<delta) != 0 {
			q.Repeated++
			return
		}
		p.Mask |= uint64(1) << delta
		q.OutOfOrder++
	} else {
		step := s.Sequence - p.High
		if kind == Syslog && p.High > 0 && step > 1 {
			q.SequenceGaps += int64(min(step-1, uint64(math.MaxInt64-q.SequenceGaps)))
		}
		p.High, p.Mask = s.Sequence, p.Mask<<step|1
	}
	q.Records++
	q.Bytes += s.Bytes
	if s.SourceTime == nil {
		q.MissingTime++
	} else {
		offset := s.SourceTime.Sub(s.ObservedAt).Abs()
		q.MaxOffsetMillis = max(q.MaxOffsetMillis, offset.Milliseconds())
		if offset > 5*time.Minute {
			q.Skewed++
		}
		if s.Inferred {
			q.InferredTime++
		}
	}
	if !s.Primary {
		q.MissingPrimary++
	}
	if !s.Secondary {
		q.MissingSecondary++
	}
	if received.Sub(s.ObservedAt) > 30*time.Second {
		q.Late++
	}
}

func (q Quality) Clock() string {
	switch {
	case q.Records <= q.MissingTime:
		return "unknown"
	case q.Skewed > 0:
		return "skewed"
	case q.InferredTime > 0 || q.MissingTime > 0:
		return "estimated"
	default:
		return "consistent"
	}
}
