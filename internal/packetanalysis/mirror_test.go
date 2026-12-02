package packetanalysis

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

func TestMirrorCoverageSeparatesMultiplicityTruncationAndUnmatchedBytes(t *testing.T) {
	at := time.Unix(1796086500, 0).UTC()
	write := func(name string, data []byte, truncated int) *os.File {
		f, err := os.Create(filepath.Join(t.TempDir(), name))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		capture, err := pcapgo.NewNgWriter(f, layers.LinkTypeEthernet)
		if err != nil {
			t.Fatal(err)
		}
		for i, b := range data {
			packetID := uint64(i + 1)
			length := 1
			if i == truncated {
				length = 2
			}
			ci := gopacket.CaptureInfo{Timestamp: at.Add(time.Duration(i) * time.Second), CaptureLength: 1, Length: length}
			if err := capture.WritePacketWithOptions(ci, []byte{b}, pcapgo.NgPacketOptions{PacketID: &packetID}); err != nil {
				t.Fatal(err)
			}
		}
		if err := capture.Flush(); err != nil {
			t.Fatal(err)
		}
		return f
	}
	reference := write("reference.pcapng", []byte{1, 1, 2, 3, 7}, 3)
	observed := write("observed.pcapng", []byte{1, 2, 4, 1, 7}, 3)
	result, err := CompareMirrorArchives(t.Context(), reference, observed, at, at.Add(4*time.Second))
	if err != nil || result.Matched != 2 || result.ReferenceOnly != 1 || result.ObservedOnly != 1 ||
		result.Reference.Truncated != 1 || result.Observed.Truncated != 1 || result.Reference.Packets != 4 || result.Observed.Packets != 4 ||
		result.Reference.WireBytes != 5 || result.Reference.AverageBPS == nil || *result.Reference.AverageBPS != 10 {
		t.Fatalf("镜像对比未区分每侧独立计数：%+v %v", result, err)
	}
	if _, err := CompareMirrorArchives(t.Context(), reference, observed, at, at); !errors.Is(err, ErrJobInput) {
		t.Fatal("空观测窗口未被拒绝", err)
	}
}

func TestMirrorQualityKeepsIndependentCounterWindowAndRate(t *testing.T) {
	start := time.Date(2026, 12, 2, 8, 0, 0, 0, time.UTC)
	end := start.Add(2 * time.Second)
	comparison := MirrorComparison{Start: start, End: end}
	upstream := MirrorPortCounters{Source: "镜像端口 6", Start: start, End: end,
		InputFrames: 120, OutputFrames: 100, OutputOctets: 250_000_000, TargetBPS: 1_100_000_000}
	if err := comparison.AttachUpstream(upstream); err != nil || comparison.Upstream == nil ||
		comparison.Upstream.InputOnly != 20 || comparison.Upstream.OutputOnly != 0 ||
		comparison.Upstream.AverageBPS == nil || *comparison.Upstream.AverageBPS != 1_000_000_000 {
		t.Fatal("上游差值与实际窗口速率未分开保留", comparison.Upstream, err)
	}
	upstream.End = end.Add(time.Second)
	if err := comparison.AttachUpstream(upstream); !errors.Is(err, ErrJobInput) {
		t.Fatal("不同步的端口计数未拒绝", err)
	}
	upstream.End, upstream.InputFrames = end, 90
	if err := comparison.AttachUpstream(upstream); err != nil || comparison.Upstream.InputOnly != 0 || comparison.Upstream.OutputOnly != 10 {
		t.Fatal("镜像出口重复没有独立计数", comparison.Upstream, err)
	}
}
