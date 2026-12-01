package packetanalysis

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

type fixtureParser struct{ packets []Packet }

func (p fixtureParser) Parse(_ context.Context, _, _ string, emit func(Packet) error) (int, error) {
	for i, packet := range p.packets {
		if err := emit(packet); err != nil {
			return i, err
		}
	}
	return len(p.packets), nil
}

func TestAnalysisResultMixedLinkTypesRetainsOriginalPacketReference(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	input, err := os.Create(filepath.Join(dir, "mixed.pcapng"))
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	w, err := pcapgo.NewNgWriter(input, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	itf := pcapgo.DefaultNgInterface
	itf.Name, itf.LinkType = "raw-link", layers.LinkTypeRaw
	port, err := w.AddInterface(itf)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Unix(1700000000, 123456789).UTC()
	raw := []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2}
	ethernet := append([]byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0}, raw...)
	if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: start, CaptureLength: len(ethernet), Length: len(ethernet)}, ethernet); err != nil {
		t.Fatal(err)
	}
	stamp := start.Add(time.Second)
	rawSize := uint32(len(raw))
	info := gopacket.CaptureInfo{Timestamp: stamp, CaptureLength: len(raw), Length: len(raw), InterfaceIndex: port}
	opts := pcapgo.NgPacketOptions{Flags: &pcapgo.NgEpbFlags{Direction: pcapgo.NgEpbFlagDirectionInbound}}
	if err := w.WritePacketWithOptions(info, raw, opts); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	packet := Packet{Ordinal: 2, EngineCapturedAt: &stamp, CapturedLength: rawSize, OriginalLength: rawSize,
		Layers: []ProtocolNode{{Name: "ip", isProtocol: true}, {Name: "dns", isProtocol: true}}}
	out, err := BuildResult(ctx, dir, input, Source{ID: "fixture", Kind: "sample", Format: "pcapng"}, Input{Filter: "ip"}, fixtureParser{packets: []Packet{packet}})
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	if out.Hits != 1 || out.Artifact.Bytes < 1 || len(out.Artifact.SHA256) != 64 {
		t.Fatalf("制品清单异常：%+v", out.Artifact)
	}
	if _, err := out.Rows.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	var row ResultPacket
	if err := json.NewDecoder(out.Rows).Decode(&row); err != nil {
		t.Fatal(err)
	}
	if row.Original != "2" || row.Interface != port || row.InterfaceName != "raw-link" || row.LinkType != uint16(layers.LinkTypeRaw) ||
		row.Direction != "inbound" || row.RXAt != nil || row.TXAt != nil ||
		row.CapturedAt == nil || !row.CapturedAt.Equal(stamp) || row.Ticks == "" || row.SHA256 != digest(raw) || row.DataOffset == row.RecordOffset {
		t.Fatalf("原包证据映射错误：%+v", row)
	}
	z, err := zip.NewReader(out.ZIP, out.Artifact.Bytes)
	if err != nil || len(z.File) != 4 {
		t.Fatalf("ZIP 制品内容异常：%+v %v", z, err)
	}
	match, err := z.Open("matches.pcapng")
	if err != nil {
		t.Fatal(err)
	}
	defer match.Close()
	selected, err := pcapgo.NewNgReader(match, pcapgo.NgReaderOptions{WantMixedLinkType: true})
	if err != nil {
		t.Fatal(err)
	}
	payload, ci, err := selected.ReadPacketData()
	if err != nil || ci.InterfaceIndex != port || !ci.Timestamp.Equal(stamp) || !bytes.Equal(payload, raw) {
		t.Fatalf("匹配包未保留接口、纳秒时间与原始字节：%+v %v", ci, err)
	}
	if _, _, err := selected.ReadPacketData(); err != io.EOF {
		t.Fatalf("导出额外包含未命中包：%v", err)
	}
}
