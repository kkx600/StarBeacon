package replay

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"golang.org/x/net/bpf"
)

func udpFrame(t *testing.T, source, destination string, port uint16) []byte {
	t.Helper()
	src, dst := netip.MustParseAddr(source), netip.MustParseAddr(destination)
	eth := &layers.Ethernet{SrcMAC: []byte{2, 0, 0, 0, 0, 1}, DstMAC: []byte{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: src.AsSlice(), DstIP: dst.AsSlice()}
	udp := &layers.UDP{SrcPort: 40000, DstPort: layers.UDPPort(port)}
	_ = udp.SetNetworkLayerForChecksum(ip)
	buffer := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, udp, gopacket.Payload("data")); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func TestExtractFiltersArchiveIntoReplayablePCAP(t *testing.T) {
	var archive bytes.Buffer
	writer, err := pcapgo.NewNgWriter(&archive, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 28, 1, 2, 3, 456789000, time.UTC)
	for i, port := range []uint16{53, 80, 53} {
		raw := udpFrame(t, "192.0.2.1", "198.51.100.2", port)
		if err := writer.WritePacket(gopacket.CaptureInfo{Timestamp: at.Add(time.Duration(i) * time.Second), CaptureLength: len(raw), Length: len(raw)}, raw); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}
	// 等价于 udp dst port 53：读取目的端口，匹配时保留整帧。
	filter, err := bpf.Assemble([]bpf.Instruction{bpf.LoadAbsolute{Off: 36, Size: 2}, bpf.JumpIf{Cond: bpf.JumpEqual, Val: 53, SkipFalse: 1}, bpf.RetConstant{Val: 262144}, bpf.RetConstant{Val: 0}})
	if err != nil {
		t.Fatal(err)
	}
	extract := func(filter []bpf.RawInstruction) (string, Extracted, error) {
		file, err := os.Create(filepath.Join(t.TempDir(), "sample.pcap"))
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		got, err := Extract(context.Background(), bytes.NewReader(archive.Bytes()), filter, file)
		return file.Name(), got, err
	}
	path, got, err := extract(filter)
	if err != nil || got.Packets != 2 || got.Limited {
		t.Fatal("过滤结果不正确", got, err)
	}
	metadata, networks, err := InspectNetworks(context.Background(), path)
	if err != nil || metadata.Packets != 2 || !metadata.First.Equal(at) || len(networks) != 2 || networks[0].String() != "192.0.2.1/32" {
		t.Fatal("取出的样本不能重放", metadata, networks, err)
	}
	if info, _ := os.Stat(path); info.Size() != got.Bytes {
		t.Fatal("样本长度与实际不符", info.Size(), got.Bytes)
	}
	if _, got, err := extract(nil); err != nil || got.Packets != 3 {
		t.Fatal("没有条件时应取出全部数据包", got, err)
	}
	reject, _ := bpf.Assemble([]bpf.Instruction{bpf.RetConstant{Val: 0}})
	if _, _, err := extract(reject); !errors.Is(err, ErrNoMatchingPackets) {
		t.Fatal("空结果没有明确说明", err)
	}
}

func TestSampleNetworksStayBounded(t *testing.T) {
	hosts := map[netip.Addr]bool{}
	for i := range 2000 {
		hosts[netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1})] = true
	}
	hosts[netip.MustParseAddr("2001:db8::1")] = true
	got := collapseNetworks(hosts)
	if len(got) == 0 || len(got) > maxSampleNetworks {
		t.Fatal("网段数量没有上限", len(got))
	}
	for addr := range hosts {
		covered := false
		for _, prefix := range got {
			covered = covered || prefix.Contains(addr)
		}
		if !covered {
			t.Fatal("合并后遗漏地址", addr)
		}
	}
}
