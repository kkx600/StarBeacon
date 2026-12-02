package packetanalysis

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/kkx600/StarBeacon/internal/testpcap"
)

func TestLatencyEvidenceBindsOriginalFramesAndProbeClock(t *testing.T) {
	source, err := testpcap.HTTP(false)
	if err != nil {
		t.Fatal(err)
	}
	input, err := pcapgo.NewReader(bytes.NewReader(source))
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.Create(filepath.Join(t.TempDir(), "archive.pcapng"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	capture, err := pcapgo.NewNgWriter(file, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	for i := uint64(0); i < 7; i++ {
		raw, info, err := input.ReadPacketData()
		if err != nil {
			t.Fatal(err)
		}
		original := 101 + i
		info.Timestamp = at.Add(time.Duration(i) * time.Millisecond)
		if i == 6 {
			raw = raw[:len(raw)-1]
			info.CaptureLength = len(raw)
		}
		if err := capture.WritePacketWithOptions(info, raw, pcapgo.NgPacketOptions{PacketID: &original}); err != nil {
			t.Fatal(err)
		}
	}
	if err := capture.Flush(); err != nil {
		t.Fatal(err)
	}
	flow := CaptureFlow{Source: netip.MustParseAddrPort("192.0.2.10:40000"), Destination: netip.MustParseAddrPort("198.51.100.20:80"), Transport: "tcp"}
	options := LatencyAnnotation{ArchiveID: "archive_fixture", FirstFrame: 1, ReadyFrame: 6, Scope: "session"}
	observed := at.Add(9 * time.Millisecond)
	evidence, err := ResolveLatencyEvidence(t.Context(), file, options, "fixture", flow, observed)
	if err != nil || evidence.First.Original != "101" || evidence.Ready.Original != "106" ||
		evidence.First.SHA256 == "" || evidence.Ready.CapturedAt.Sub(evidence.First.CapturedAt) != 5*time.Millisecond {
		t.Fatalf("原包帧时间与定位不匹配：%+v / %v", evidence, err)
	}
	if _, err := ResolveLatencyEvidence(t.Context(), file, options, "fixture", flow, at); !errors.Is(err, ErrLatencyEvidence) {
		t.Fatal("告警观察时间之后的帧被作为证据", err)
	}
	tagged := flow
	tagged.VLANs = []uint16{17}
	if _, err := ResolveLatencyEvidence(t.Context(), file, options, "fixture", tagged, observed); !errors.Is(err, ErrLatencyEvidence) {
		t.Fatal("其他 VLAN 的同五元组通过证据核对", err)
	}
	options.ReadyFrame = 7
	if _, err := ResolveLatencyEvidence(t.Context(), file, options, "fixture", flow, observed); !errors.Is(err, ErrLatencyEvidence) {
		t.Fatal("截断帧被作为完整证据", err)
	}
}
