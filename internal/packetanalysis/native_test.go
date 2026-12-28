//go:build packetnative

package packetanalysis

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

// 本文件启动真实的 TShark，需要 PACKET_ANALYSIS_ROOTFS 指向由解析器镜像导出的根文件系统。

func nativeRunner(t testing.TB) *Runner {
	t.Helper()
	runner, err := NewRunner(os.Getenv("PACKET_ANALYSIS_ROOTFS"))
	if err == nil {
		err = runner.Verify(t.Context())
	}
	if err != nil {
		t.Fatal(err)
	}
	return runner
}

func nativeFrames(t *testing.T) [][]byte {
	t.Helper()
	build := func(parts ...gopacket.SerializableLayer) []byte {
		buffer := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, parts...); err != nil {
			t.Fatal(err)
		}
		return append([]byte(nil), buffer.Bytes()...)
	}
	ethernet := func(kind layers.EthernetType) *layers.Ethernet {
		return &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: kind}
	}
	ip4 := func(source, target string, protocol layers.IPProtocol) *layers.IPv4 {
		return &layers.IPv4{Version: 4, TTL: 64, Protocol: protocol, SrcIP: net.ParseIP(source).To4(), DstIP: net.ParseIP(target).To4()}
	}
	ip6 := func(protocol layers.IPProtocol) *layers.IPv6 {
		return &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: protocol, SrcIP: net.ParseIP("2001:db8::1"), DstIP: net.ParseIP("2001:db8::2")}
	}
	tcp := func(network gopacket.NetworkLayer, source, target layers.TCPPort, seq, ack uint32, syn bool) *layers.TCP {
		segment := &layers.TCP{SrcPort: source, DstPort: target, Seq: seq, Ack: ack, SYN: syn, ACK: ack != 0, PSH: !syn, Window: 64240}
		_ = segment.SetNetworkLayerForChecksum(network)
		return segment
	}
	udp := func(network gopacket.NetworkLayer, source, target layers.UDPPort) *layers.UDP {
		datagram := &layers.UDP{SrcPort: source, DstPort: target}
		_ = datagram.SetNetworkLayerForChecksum(network)
		return datagram
	}
	query := &layers.DNS{ID: 7, RD: true, QDCount: 1, Questions: []layers.DNSQuestion{{Name: []byte("example.test"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	client, server := ip4("192.0.2.1", "192.0.2.2", layers.IPProtocolTCP), ip4("192.0.2.2", "192.0.2.1", layers.IPProtocolTCP)
	resolver := ip4("192.0.2.1", "192.0.2.53", layers.IPProtocolUDP)
	request := "GET /index.html HTTP/1.1\r\nHost: example.test\r\n\r\n"
	head, tail := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 13\r\n\r\n<b>", "content</b>"
	frames := [][]byte{
		build(ethernet(layers.EthernetTypeIPv4), resolver, udp(resolver, 5353, 53), query),
		build(ethernet(layers.EthernetTypeIPv4), client, tcp(client, 40000, 80, 100, 0, true)),
		build(ethernet(layers.EthernetTypeIPv4), server, tcp(server, 80, 40000, 500, 101, true)),
		build(ethernet(layers.EthernetTypeIPv4), client, tcp(client, 40000, 80, 101, 501, false), gopacket.Payload(request)),
		build(ethernet(layers.EthernetTypeIPv4), server, tcp(server, 80, 40000, 501, 101+uint32(len(request)), false), gopacket.Payload(head)),
		build(ethernet(layers.EthernetTypeIPv4), server, tcp(server, 80, 40000, 501+uint32(len(head)), 101+uint32(len(request)), false), gopacket.Payload(tail[:10])),
	}
	// 分片的 UDP 报文，第二片触发重组并引用第一片。
	datagram := build(udp(resolver, 5000, 6000), gopacket.Payload(make([]byte, 40)))
	first, second := *resolver, *resolver
	first.Id, first.Flags = 9, layers.IPv4MoreFragments
	second.Id, second.FragOffset = 9, 3
	frames = append(frames,
		build(ethernet(layers.EthernetTypeIPv4), &first, gopacket.Payload(datagram[:24])),
		build(ethernet(layers.EthernetTypeIPv4), &second, gopacket.Payload(datagram[24:])))
	six := ip6(layers.IPProtocolTCP)
	outer, inner := ip4("198.51.100.1", "198.51.100.2", layers.IPProtocolGRE), ip4("10.0.0.1", "10.0.0.2", layers.IPProtocolUDP)
	quoted := build(resolver, udp(resolver, 5353, 53), gopacket.Payload("quoted"))
	sctp := ip4("192.0.2.1", "192.0.2.2", layers.IPProtocolSCTP)
	return append(frames,
		build(ethernet(layers.EthernetTypeIPv6), six, tcp(six, 41000, 443, 1, 0, true)),
		build(ethernet(layers.EthernetTypeIPv4), outer, &layers.GRE{Protocol: layers.EthernetTypeIPv4}, inner, udp(inner, 1234, 53), query),
		build(ethernet(layers.EthernetTypeDot1Q), &layers.Dot1Q{VLANIdentifier: 12, Type: layers.EthernetTypeIPv4}, client, tcp(client, 42000, 22, 1, 0, true)),
		build(ethernet(layers.EthernetTypeIPv4), ip4("192.0.2.53", "192.0.2.1", layers.IPProtocolICMPv4), &layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(3, 3)}, gopacket.Payload(quoted)),
		build(ethernet(layers.EthernetTypeIPv4), sctp, &layers.SCTP{SrcPort: 2000, DstPort: 3000, VerificationTag: 1}),
		build(ethernet(layers.EthernetTypeARP), &layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4, Operation: 1,
			SourceHwAddress: []byte{2, 0, 0, 0, 0, 1}, SourceProtAddress: []byte{192, 0, 2, 1}, DstHwAddress: make([]byte, 6), DstProtAddress: []byte{192, 0, 2, 2}}))
}

func nativeRows(t *testing.T, runner *Runner, input *os.File, request Input, trees int64) []ResultPacket {
	t.Helper()
	out, err := buildResult(t.Context(), t.TempDir(), input, Source{ID: "native", Kind: "sample", Format: "pcap"}, request, runner, trees, MaxCaptureBytes)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	if out.Limit != nil {
		t.Fatal("小样本不应触及上限", out.Limit)
	}
	if _, err := out.Rows.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	rows := make([]ResultPacket, 0, out.Hits)
	for decoder := json.NewDecoder(out.Rows); decoder.More(); {
		var row ResultPacket
		if err := decoder.Decode(&row); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row)
	}
	if len(rows) != out.Hits {
		t.Fatal("逐包结果数量不符", len(rows), out.Hits)
	}
	return rows
}

func nativeCapture(t *testing.T, frames [][]byte) *os.File {
	t.Helper()
	input, err := os.Create(filepath.Join(t.TempDir(), "input.pcap"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = input.Close() })
	writer := pcapgo.NewWriterNanos(input)
	if err := writer.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	for i, raw := range frames {
		if err := writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(1700000000+int64(i), 123456789), CaptureLength: len(raw), Length: len(raw)}, raw); err != nil {
			t.Fatal(err)
		}
	}
	return input
}

func TestNativeBrowseListsDissectsAndFollows(t *testing.T) {
	runner := nativeRunner(t)
	if !runner.CanBrowse() {
		t.Fatal("解析环境没有逐包查看程序")
	}
	frames := nativeFrames(t)
	session, err := runner.Browse(t.Context(), nativeCapture(t, frames).Name(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	page, err := session.Page(t.Context(), "", 0, 100)
	if err != nil || page.Total != len(frames) || page.Matched != len(frames) || len(page.Items) != len(frames) || page.StartedAt == nil || page.StartedAt.UnixNano() != 1700000000123456789 {
		t.Fatal("包列表不完整", page.Total, len(page.Items), page.StartedAt, err)
	}
	if row := page.Items[3]; row.Number != 4 || row.Protocol != "HTTP" || row.Source != "192.0.2.1" || row.Destination != "192.0.2.2" || row.Info != "GET /index.html HTTP/1.1" {
		t.Fatal("包摘要不正确", row)
	}
	page, err = session.Page(t.Context(), "dns || http", 1, 1)
	if err != nil || page.Matched < 3 || len(page.Items) != 1 || page.Items[0].Number != 4 {
		t.Fatal("过滤后的分页不正确", page, err)
	}
	var fault *FilterError
	if _, err := session.Page(t.Context(), "dns.unknown", 0, 1); !errors.As(err, &fault) {
		t.Fatal("没有返回过滤表达式的错误说明", err)
	}
	frame, err := session.Frame(t.Context(), 4)
	if err != nil || !bytes.Equal(frame.Sources[0].Bytes, frames[3]) {
		t.Fatal("原始帧字节不一致", err)
	}
	var host *BrowseField
	var find func([]BrowseField)
	find = func(fields []BrowseField) {
		for i := range fields {
			if fields[i].Name == "http.host" {
				host = &fields[i]
			}
			find(fields[i].Children)
		}
	}
	find(frame.Fields)
	if host == nil || host.Filter != `http.host == "example.test"` || !strings.Contains(string(frames[3][host.Offset:host.Offset+host.Length]), "example.test") {
		t.Fatal("字段位置或过滤表达式不正确", host)
	}
	stream := frame.Streams[slices.IndexFunc(frame.Streams, func(s BrowseStream) bool { return s.Protocol == "TCP" })]
	follow, err := session.Follow(t.Context(), stream)
	if err != nil || len(follow.Segments) < 2 || follow.Client.Address != "192.0.2.1" || follow.Server.Port != "80" || !strings.HasPrefix(string(follow.Segments[0].Bytes), "GET /index.html") || !follow.Segments[1].Server {
		t.Fatal("数据流内容或方向不正确", follow, err)
	}
}

func TestNativeSummaryMatchesProtocolTree(t *testing.T) {
	runner := nativeRunner(t)
	frames := nativeFrames(t)
	input := nativeCapture(t, frames)
	for name, request := range map[string]Input{"全部": {}, "过滤": {Filter: "udp || http"}, "依赖": {Filter: "http.response", IncludeDependencies: true}} {
		full, summary := nativeRows(t, runner, input, request, MaxTreeBytes), nativeRows(t, runner, input, request, 1)
		if len(full) == 0 || len(full) != len(summary) || name == "全部" && len(full) != len(frames) {
			t.Fatal("摘要与协议树的报文数不同", name, len(full), len(summary))
		}
		for i := range full {
			want, got := full[i], summary[i]
			if want.Layers == nil || got.Layers != nil || !got.LayersOmitted {
				t.Error("没有按预算切换输出", name, want.Ordinal)
			}
			for _, evidence := range want.ProtocolEvidence {
				if !slices.Contains(want.Protocols, evidence.Name) {
					t.Error("协议观测出现解析器内部名称", name, want.Ordinal, evidence.Name)
				}
			}
			want.Layers, want.ProtocolEvidence, got.ProtocolEvidence, got.LayersOmitted = nil, nil, nil, false
			if !reflect.DeepEqual(want, got) {
				t.Errorf("%s：第 %d 号报文不同\n协议树 %+v\n摘要   %+v", name, want.Ordinal, want, got)
			}
		}
	}
}

func BenchmarkNativeAnalysis(b *testing.B) {
	runner := nativeRunner(b)
	input, err := os.Open(os.Getenv("SB_PACKET_ANALYSIS_SAMPLE"))
	if err != nil {
		b.Fatal(err)
	}
	defer input.Close()
	packets := 0
	for b.Loop() {
		out, err := BuildResult(b.Context(), b.TempDir(), input, Source{ID: "native", Kind: "sample", Format: "pcap"}, Input{}, runner)
		if err != nil {
			b.Fatal(err)
		}
		packets += out.Hits
		size, err := out.Rows.Seek(0, io.SeekEnd)
		if err != nil {
			b.Fatal(err)
		}
		b.Log("报文", out.Hits, "上限", out.Limit, "逐包结果字节", size)
		out.Close()
	}
	b.ReportMetric(float64(packets)/b.Elapsed().Seconds(), "packets/s")
}
