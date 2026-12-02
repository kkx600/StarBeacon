package packetanalysis

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const MaxCompareArchiveBytes = 128 << 20
const maxCompareFrames = 500_000

type MirrorSide struct {
	Packets    uint64   `json:"packets"`
	Bytes      uint64   `json:"bytes"`
	WireBytes  uint64   `json:"wire_bytes"`
	Truncated  uint64   `json:"truncated"`
	AverageBPS *float64 `json:"average_bps,omitempty"`
}

type MirrorComparison struct {
	Start         time.Time              `json:"start"`
	End           time.Time              `json:"end"`
	Reference     MirrorSide             `json:"reference"`
	Observed      MirrorSide             `json:"observed"`
	Matched       uint64                 `json:"matched"`
	ReferenceOnly uint64                 `json:"reference_only"`
	ObservedOnly  uint64                 `json:"observed_only"`
	Upstream      *MirrorUpstreamQuality `json:"upstream,omitempty"`
}

// MirrorPortCounters 保存外部镜像端口在同一窗口的独立计数差值和测试带宽。
type MirrorPortCounters struct {
	Source       string    `json:"source"`
	Start        time.Time `json:"start"`
	End          time.Time `json:"end"`
	InputFrames  uint64    `json:"input_frames,string"`
	OutputFrames uint64    `json:"output_frames,string"`
	OutputOctets uint64    `json:"output_octets,string"`
	TargetBPS    uint64    `json:"target_bps,string"`
}

type MirrorUpstreamQuality struct {
	MirrorPortCounters
	InputOnly  uint64   `json:"input_only,string"`
	OutputOnly uint64   `json:"output_only,string"`
	AverageBPS *float64 `json:"average_bps,omitempty"`
}

// AttachUpstream 只接收与归档对比使用同一观测窗口的端口证据。
func (r *MirrorComparison) AttachUpstream(c MirrorPortCounters) error {
	if !c.Start.Equal(r.Start) || !c.End.Equal(r.End) || !c.End.After(c.Start) || c.TargetBPS == 0 ||
		(c.OutputFrames == 0) != (c.OutputOctets == 0) || !utf8.ValidString(c.Source) || c.Source == "" ||
		len(c.Source) > 192 || strings.TrimSpace(c.Source) != c.Source || strings.IndexFunc(c.Source, unicode.IsControl) >= 0 {
		return ErrJobInput
	}
	q := &MirrorUpstreamQuality{MirrorPortCounters: c, AverageBPS: mirrorAverageBPS(c.OutputOctets, c.End.Sub(c.Start))}
	if c.InputFrames >= c.OutputFrames {
		q.InputOnly = c.InputFrames - c.OutputFrames
	} else {
		q.OutputOnly = c.OutputFrames - c.InputFrames
	}
	r.Upstream = q
	return nil
}

func mirrorAverageBPS(octets uint64, duration time.Duration) *float64 {
	if duration < time.Millisecond {
		return nil
	}
	bps := float64(octets) * 8 / duration.Seconds()
	return &bps
}

type mirrorFrame struct {
	sha  [sha256.Size]byte
	link uint16
}

// CompareMirrorArchives 比对窗口内同链路类型和同字节报文的出现次数。
// 比对保留各自的截断、额外包和候选缺失，链路归因由独立的网卡和上游证据核对。
func CompareMirrorArchives(ctx context.Context, reference, observed *os.File, begin, end time.Time) (result MirrorComparison, err error) {
	result.Start, result.End = begin, end
	if !end.After(begin) {
		return result, ErrJobInput
	}
	counts := make(map[mirrorFrame]uint32)
	result.Reference, err = scanMirror(ctx, reference, begin, end, func(key mirrorFrame) {
		counts[key]++
	})
	if err != nil {
		return MirrorComparison{}, err
	}
	result.Observed, err = scanMirror(ctx, observed, begin, end, func(key mirrorFrame) {
		if counts[key] > 0 {
			counts[key]--
			result.Matched++
		}
	})
	if err != nil {
		return MirrorComparison{}, err
	}
	result.ReferenceOnly = result.Reference.Packets - result.Reference.Truncated - result.Matched
	result.ObservedOnly = result.Observed.Packets - result.Observed.Truncated - result.Matched
	result.Reference.AverageBPS = mirrorAverageBPS(result.Reference.WireBytes, end.Sub(begin))
	result.Observed.AverageBPS = mirrorAverageBPS(result.Observed.WireBytes, end.Sub(begin))
	return result, nil
}

func scanMirror(ctx context.Context, file *os.File, begin, end time.Time, match func(mirrorFrame)) (MirrorSide, error) {
	var result MirrorSide
	read, err := OpenCapture(ctx, file, true)
	if err != nil {
		return result, err
	}
	for count := 0; ; count++ {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		frame, raw, err := read.next()
		if errors.Is(err, io.EOF) {
			return result, nil
		}
		if err != nil {
			return result, err
		}
		if count >= maxCompareFrames {
			return result, ErrJobLimit
		}
		if frame.CapturedAt == nil {
			return result, ErrCapture
		}
		if frame.CapturedAt.Before(begin) || !frame.CapturedAt.Before(end) {
			continue
		}
		result.Packets++
		result.Bytes += uint64(frame.Captured)
		result.WireBytes += uint64(frame.OriginalBytes)
		if frame.Captured < frame.OriginalBytes {
			result.Truncated++
			continue
		}
		match(mirrorFrame{sha256.Sum256(raw), frame.LinkType})
	}
}
