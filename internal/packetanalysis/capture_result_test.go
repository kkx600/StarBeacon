package packetanalysis

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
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

type interruptedParser struct {
	fixtureParser
	err error
}

func (p interruptedParser) Parse(ctx context.Context, input, filter string, emit func(Packet) error) (int, error) {
	count, err := p.fixtureParser.Parse(ctx, input, filter, emit)
	if err == nil {
		err = p.err
	}
	return count, err
}

func pcapFixture(t *testing.T, packets, size int) (*os.File, []Packet) {
	t.Helper()
	input, err := os.Create(filepath.Join(t.TempDir(), "input.pcap"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = input.Close() })
	w := pcapgo.NewWriterNanos(input)
	if err := w.WriteFileHeader(65535, layers.LinkTypeRaw); err != nil {
		t.Fatal(err)
	}
	var out []Packet
	for i := range packets {
		stamp := time.Unix(1700000000+int64(i), 0).UTC()
		raw := bytes.Repeat([]byte{byte(i + 1)}, size)
		if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: stamp, CaptureLength: size, Length: size}, raw); err != nil {
			t.Fatal(err)
		}
		out = append(out, Packet{Ordinal: uint32(i + 1), EngineCapturedAt: &stamp, CapturedLength: uint32(size), OriginalLength: uint32(size)})
	}
	return input, out
}

func TestAnalysisKeepsCompletedPacketsWhenBudgetEnds(t *testing.T) {
	source := Source{ID: "fixture", Kind: "sample", Format: "pcap"}
	for reason, stop := range map[string]error{"output": ErrOutputLimit, "time": ErrTimeLimit} {
		input, packets := pcapFixture(t, 3, 40)
		out, err := BuildResult(t.Context(), t.TempDir(), input, source, Input{}, interruptedParser{fixtureParser{packets[:2]}, stop})
		if err != nil {
			t.Fatal("预算用完后丢弃了已完成的报文", reason, err)
		}
		if out.Hits != 2 || out.Limit == nil || *out.Limit != (Limit{Reason: reason, Through: 2}) {
			t.Fatal("没有记录停止原因和位置", out.Hits, out.Limit)
		}
		z, err := zip.NewReader(out.ZIP, out.Artifact.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		manifest, err := z.Open("manifest.json")
		if err != nil {
			t.Fatal(err)
		}
		var value struct {
			Limit *Limit `json:"limit"`
		}
		if err := json.NewDecoder(manifest).Decode(&value); err != nil || value.Limit == nil || value.Limit.Through != 2 {
			t.Fatal("制品清单没有说明结果不完整", err, value.Limit)
		}
		out.Close()
		if out, err := BuildResult(t.Context(), t.TempDir(), input, source, Input{}, interruptedParser{fixtureParser{}, stop}); !errors.Is(err, stop) {
			t.Fatal("没有任何报文时仍返回了结果", out, err)
		}
	}
	input, packets := pcapFixture(t, 1, 40)
	if _, err := BuildResult(t.Context(), t.TempDir(), input, source, Input{}, interruptedParser{fixtureParser{packets}, context.Canceled}); !errors.Is(err, context.Canceled) {
		t.Fatal("取消的任务被当作部分结果", err)
	}
}

func TestAnalysisKeepsSummariesAfterProtocolTreeBudget(t *testing.T) {
	input, packets := pcapFixture(t, 3, 40)
	for i, size := range []int{1 << 10, MaxTreeBytes, 1 << 10} {
		packets[i].Layers = []ProtocolNode{{Name: "ip", isProtocol: true, Display: strings.Repeat("x", size)}}
	}
	out, err := BuildResult(t.Context(), t.TempDir(), input, Source{ID: "fixture", Kind: "sample", Format: "pcap"}, Input{}, fixtureParser{packets})
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	if out.Hits != 3 || out.Limit != nil {
		t.Fatal("协议树用完预算后停止了处理", out.Hits, out.Limit)
	}
	if _, err := out.Rows.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(out.Rows)
	for i := range 3 {
		var row ResultPacket
		if err := decoder.Decode(&row); err != nil {
			t.Fatal(err)
		}
		if row.LayersOmitted != (i > 0) || (len(row.Layers) > 0) != (i == 0) || len(row.Protocols) != 1 || row.SHA256 == "" {
			t.Fatal("摘要不完整或没有标记协议树已省略", i, row.LayersOmitted, row.Protocols)
		}
	}
}

func TestCaptureSubsetDropsPacketThatDoesNotFit(t *testing.T) {
	input, packets := pcapFixture(t, 2, 40<<10)
	reader, err := OpenCapture(t.Context(), input, false)
	if err != nil {
		t.Fatal(err)
	}
	output, err := os.Create(filepath.Join(t.TempDir(), "subset.pcap"))
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	var mapping bytes.Buffer
	selected, err := newCaptureSubset(input, output, &mapping, "pcap")
	if err != nil {
		t.Fatal(err)
	}
	const record = 16 + 40<<10
	// 第二个报文只放得下前 32 KiB，已写入的部分必须撤回。
	selected.output.left = 2*record - 1<<10
	for i, packet := range packets {
		frame, _, err := reader.Match(t.Context(), packet)
		if err != nil {
			t.Fatal(err)
		}
		if err := selected.add(t.Context(), frame); errors.Is(err, ErrOutputLimit) != (i == 1) {
			t.Fatal("导出预算判断不正确", i, err)
		}
	}
	info, err := output.Stat()
	if err != nil || info.Size() != 24+record || selected.exported != 1 || bytes.Count(mapping.Bytes(), []byte{'\n'}) != 1 {
		t.Fatal("导出文件留下了不完整的报文", info.Size(), selected.exported, err)
	}
}
