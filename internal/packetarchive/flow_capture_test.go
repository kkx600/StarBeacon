package packetarchive

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/pcapgo"
)

func TestFlowCaptureReadsOneConversationFromPackedArchive(t *testing.T) {
	s, row, expected := indexedFixture(t)
	stored, _, err := s.OpenStored(row.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer stored.Close()
	index, err := row.Index.Decode(*row.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	input := SessionInput{Manifest: *row.Manifest, ObjectVersion: "indexed_version", Range: RangeFile(stored), Index: &index}
	// 端点先后与索引顺序相反时也要能找到。
	capture := FlowCapture{A: netip.MustParseAddrPort("198.51.100.20:80"), B: netip.MustParseAddrPort("192.0.2.10:40000"), Transport: "tcp", At: expected[0].Info.Timestamp}
	found, err := capture.Read(t.Context(), input)
	if err != nil || !found || capture.Limited || len(capture.packets) != len(expected) {
		t.Fatal("没有取出完整会话", found, len(capture.packets), err)
	}
	var output bytes.Buffer
	if err := capture.Write(&output); err != nil {
		t.Fatal(err)
	}
	reader, err := pcapgo.NewNgReader(&output, pcapgo.DefaultNgReaderOptions)
	if err != nil {
		t.Fatal(err)
	}
	for i, frame := range expected {
		raw, info, err := reader.ReadPacketData()
		if err != nil || !bytes.Equal(raw, frame.Raw) || !info.Timestamp.Equal(frame.Info.Timestamp) {
			t.Fatal("会话报文与原包不一致", i, err)
		}
	}
	missing := FlowCapture{A: netip.MustParseAddrPort("198.51.100.20:81"), B: netip.MustParseAddrPort("192.0.2.10:40000"), Transport: "tcp"}
	if found, err := missing.Read(t.Context(), input); err != nil || found || !missing.Empty() || missing.Write(&output) == nil {
		t.Fatal("不存在的会话没有正确返回", found, err)
	}
}

func TestFlowCaptureKeepsContentNearTheRequestedTime(t *testing.T) {
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	capture := FlowCapture{At: start.Add(time.Hour)}
	raw := make([]byte, 1<<20)
	add := func(offset time.Duration) error {
		id := uint64(offset/time.Second) + 1
		return capture.keep(retrievedPacket{raw, gopacket.CaptureInfo{Timestamp: start.Add(offset)}, pcapgo.NgPacketOptions{PacketID: &id}})
	}
	for i := range 40 {
		if err := add(time.Duration(i) * time.Minute); err != nil {
			t.Fatal("到达所需时刻之前不应停止", i, err)
		}
	}
	if !capture.Limited || capture.bytes > maxFlowCaptureBytes || capture.packets[0].info.Timestamp.Before(start.Add(30*time.Minute)) {
		t.Fatal("没有舍弃较早的内容", capture.bytes)
	}
	var stopped error
	for i := 61; i < 80 && stopped == nil; i++ {
		stopped = add(time.Duration(i) * time.Minute)
	}
	if stopped != errFlowCaptureFull {
		t.Fatal("内容取够后没有停止", stopped)
	}
}
