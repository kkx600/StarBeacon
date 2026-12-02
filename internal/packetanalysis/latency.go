package packetanalysis

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/packetarchive"
)

var ErrLatencyEvidence = errors.New("原包无法证明所标注告警的首包或证据时间")

type LatencyAnnotation struct {
	ArchiveID  string `json:"archive_id"`
	FirstFrame uint32 `json:"first_frame"`
	ReadyFrame uint32 `json:"ready_frame"`
	Scope      string `json:"scope"`
}

func (a LatencyAnnotation) Valid() bool {
	return contract.ValidID(a.ArchiveID) && a.FirstFrame > 0 && a.ReadyFrame >= a.FirstFrame &&
		a.ReadyFrame <= MaxInputPackets && (a.Scope == "session" || a.Scope == "transaction")
}

type CaptureFlow struct {
	Source      netip.AddrPort `json:"source"`
	Destination netip.AddrPort `json:"destination"`
	Transport   string         `json:"transport"`
	VLANs       []uint16       `json:"vlans"`
}

func (f CaptureFlow) Valid() bool {
	if !f.Source.IsValid() || !f.Destination.IsValid() || f.Source.Port() == 0 || f.Destination.Port() == 0 ||
		f.Source == f.Destination || f.Source.Addr().Zone() != "" || f.Destination.Addr().Zone() != "" ||
		f.Transport != "tcp" && f.Transport != "udp" || len(f.VLANs) > 8 {
		return false
	}
	for _, tag := range f.VLANs {
		if tag > 4095 {
			return false
		}
	}
	return true
}

type LatencyMarkedFrame struct {
	Number     uint32    `json:"number"`
	Original   string    `json:"original_ordinal"`
	SHA256     string    `json:"sha256"`
	CapturedAt time.Time `json:"captured_at"`
}

type LatencyEvidence struct {
	LatencyAnnotation
	ArchiveSHA256 string             `json:"archive_sha256"`
	First         LatencyMarkedFrame `json:"first"`
	Ready         LatencyMarkedFrame `json:"ready"`
}

func ResolveLatencyEvidence(ctx context.Context, file *os.File, options LatencyAnnotation, hash string, flow CaptureFlow, observed time.Time) (out LatencyEvidence, err error) {
	if !options.Valid() || !flow.Valid() || observed.IsZero() {
		return out, ErrLatencyEvidence
	}
	reader, err := OpenCapture(ctx, file, true)
	if err != nil {
		return out, err
	}
	frame := func(number uint32) (LatencyMarkedFrame, error) {
		f, raw, err := reader.readOrdinal(ctx, number)
		if err != nil {
			return LatencyMarkedFrame{}, err
		}
		if f.LinkType != 1 || f.Captured != f.OriginalBytes || f.CapturedAt == nil ||
			f.CapturedAt.After(observed) || f.CapturedAt.Before(observed.Add(-10*time.Minute)) ||
			!packetarchive.MatchesCapturedFlow(raw, f.vlanOffload, flow.Source, flow.Destination, flow.Transport, flow.VLANs) {
			return LatencyMarkedFrame{}, ErrLatencyEvidence
		}
		return LatencyMarkedFrame{Number: number, Original: f.Original, SHA256: f.SHA256, CapturedAt: *f.CapturedAt}, nil
	}
	first, err := frame(options.FirstFrame)
	if err != nil {
		return out, err
	}
	ready := first
	if options.ReadyFrame != options.FirstFrame {
		ready, err = frame(options.ReadyFrame)
	}
	if err != nil {
		return out, err
	}
	if ready.CapturedAt.Before(first.CapturedAt) {
		return out, ErrLatencyEvidence
	}
	return LatencyEvidence{LatencyAnnotation: options, ArchiveSHA256: hash, First: first, Ready: ready}, nil
}
