package packetarchive

import (
	"bytes"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// TestRetentionPositionsIgnoreArrivalOrder 用随机乱序、重传和重叠验证：裁剪起点与每个报文的位置只取决于序号。
func TestRetentionPositionsIgnoreArrivalOrder(t *testing.T) {
	hello := tlsRecord(22, append([]byte{2, 0, 0, 6}, make([]byte, 3000)...))
	stream := slices.Concat(hello, tlsRecord(20, []byte{1}), bytes.Repeat(tlsRecord(23, make([]byte, 1200)), 40))
	start := int64(len(hello) + 6)
	random := rand.New(rand.NewPCG(7, 11))
	const initial = 0xffffe000 // 传输途中序号回绕
	for round := range 200 {
		type segment struct {
			at  int
			raw []byte
		}
		var segments []segment
		for at := 0; at < len(stream); {
			size := min(1+random.IntN(1460), len(stream)-at)
			segments = append(segments, segment{at, stream[at : at+size]})
			at += size
		}
		// 相邻报文随机换位，并插入重传。
		for i := 1; i < len(segments); i++ {
			if j := i - 1 - random.IntN(3); j >= 0 && random.IntN(4) == 0 {
				segments[i], segments[j] = segments[j], segments[i]
			}
		}
		segments = append(segments, segments[random.IntN(len(segments))])
		budget := maxHeldBytes
		var classified, positioned directionPrefix
		for _, p := range []*directionPrefix{&classified, &positioned} {
			p.observeTCP(tcpSegment{seq: initial, syn: true}, nil, nil, nil)
		}
		for _, s := range segments {
			seq := tcpSegment{seq: uint32(initial + 1 + s.at)}
			classified.observeTCP(seq, s.raw, &budget, nil)
			if got := positioned.observeTCP(seq, s.raw, nil, nil); got != int64(s.at) {
				t.Fatal("报文位置随到达顺序改变", round, got, s.at)
			}
		}
		if classified.gap || classified.unknown || classified.application != start || budget != maxHeldBytes || len(classified.held) != 0 {
			t.Fatalf("乱序后裁剪起点错误 第 %d 轮 %d %+v", round, budget, classified.streamPrefix)
		}
	}
}

func TestRetentionMissingHandshakeKeepsDirectionWhole(t *testing.T) {
	hello := tlsRecord(22, append([]byte{1, 0, 0, 6}, make([]byte, 400)...))
	budget := maxHeldBytes
	var p directionPrefix
	p.observeTCP(tcpSegment{syn: true}, nil, &budget, nil)
	p.observeTCP(tcpSegment{seq: 1}, hello[:100], &budget, nil)
	for i := range maxHeldSegments + 2 {
		p.observeTCP(tcpSegment{seq: uint32(1000 + i*100)}, make([]byte, 100), &budget, nil)
	}
	if !p.gap || p.settled() || p.held != nil || budget != maxHeldBytes {
		t.Fatal("握手缺失时应完整保留并释放暂存", p.gap, p.application, len(p.held), budget)
	}
	// 后续内容能确认是加密记录时，从确认的位置开始裁剪。
	from := p.bytes
	p.observeTCP(tcpSegment{seq: p.next}, bytes.Repeat(tlsRecord(23, make([]byte, 64)), tlsChain), &budget, nil)
	if p.kind != "tls" || !p.synced || p.application != from {
		t.Fatal("握手缺失后没有重新定位加密记录", p.kind, p.application, from)
	}
}

// 连接在切片开始前建立，或先以明文协商再转入 TLS。
func TestRetentionFindsEncryptedRecordsWithoutHandshake(t *testing.T) {
	random := rand.New(rand.NewPCG(3, 5))
	body := func(size int) []byte {
		out := make([]byte, size)
		for i := range out {
			out[i] = byte(random.Uint32())
		}
		return out
	}
	var records []byte
	for range 12 {
		records = append(records, tlsRecord(23, body(16000))...)
	}
	for name, lead := range map[string][]byte{"切片中途": body(700), "先明文后加密": []byte("220 mail ready\r\n250 STARTTLS\r\n220 go ahead\r\n"), "记录边界": nil} {
		stream := slices.Concat(lead, records)
		budget := maxHeldBytes
		var p directionPrefix
		for at := 0; at < len(stream); at += 1460 {
			// 中间丢失一个报文后重新寻找，已确认的位置不变。
			if at == 1460*3 {
				continue
			}
			p.observeTCP(tcpSegment{seq: uint32(0xffff0000 + at)}, stream[at:min(at+1460, len(stream))], &budget, nil)
		}
		if p.kind != "tls" || !p.synced || p.application < int64(len(lead)) || (p.application-int64(len(lead)))%16005 != 0 {
			t.Fatal("没有准确找到加密记录边界", name, p.kind, p.application)
		}
	}
	// 随机内容和含有个别相似字节的明文不得误判。
	for range 40 {
		content := body(200_000)
		for i := 0; i+5 < len(content); i += 997 {
			copy(content[i:], []byte{23, 3, 3, 1, 0})
		}
		budget := maxHeldBytes
		var p directionPrefix
		for at := 0; at < len(content); at += 1460 {
			p.observeTCP(tcpSegment{seq: uint32(at)}, content[at:min(at+1460, len(content))], &budget, nil)
		}
		if p.synced || p.kind == "tls" {
			t.Fatal("非 TLS 内容被误判为加密记录", p.application)
		}
	}
}

func FuzzRetentionFlowMatchesReferenceDecoder(f *testing.F) {
	for _, vlan := range []bool{false, true} {
		for _, v6 := range []bool{false, true} {
			for _, udp := range []bool{false, true} {
				f.Add(referenceFrame(f, vlan, v6, udp))
			}
		}
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		got := retentionFlow(raw, nil)
		packet := gopacket.NewPacket(raw, layers.LayerTypeEthernet, gopacket.DecodeOptions{NoCopy: true, Lazy: true})
		if !got.key.A.IsValid() || got.uncertain {
			return
		}
		network := packet.NetworkLayer()
		transport := packet.TransportLayer()
		if network == nil || transport == nil {
			if packet.ErrorLayer() != nil {
				return // 参考解码器遇到无效 IP 选项会停止，定位会话不依赖选项。
			}
			t.Fatal("参考解码器没有识别出会话", got.key)
		}
		var payload []byte
		switch value := transport.(type) {
		case *layers.TCP:
			payload = value.Payload
			if !got.isTCP || got.tcp != (tcpSegment{value.Seq, value.SYN, value.ACK}) {
				t.Fatal("TCP 字段不一致", got.tcp, value.Seq, value.SYN, value.ACK)
			}
		case *layers.UDP:
			payload = value.Payload
		}
		source, destination := network.NetworkFlow().Endpoints()
		if !bytes.Equal(got.payload, payload) || !bytes.Equal(got.ipPayload, network.LayerPayload()) || !bytes.Equal(got.ipHeader, network.LayerContents()) {
			t.Fatal("载荷范围不一致", len(got.payload), len(payload))
		}
		want := [2]string{source.String(), destination.String()}
		have := [2]string{got.key.A.Addr().String(), got.key.B.Addr().String()}
		if got.direction == 1 {
			have[0], have[1] = have[1], have[0]
		}
		if have != want {
			t.Fatal("地址或方向不一致", have, want)
		}
	})
}

func referenceFrame(t testing.TB, vlan, v6, udp bool) []byte {
	t.Helper()
	ethernet := &layers.Ethernet{SrcMAC: make([]byte, 6), DstMAC: make([]byte, 6), EthernetType: layers.EthernetTypeIPv4}
	var network gopacket.NetworkLayer
	protocol := layers.IPProtocolTCP
	if udp {
		protocol = layers.IPProtocolUDP
	}
	kind := layers.EthernetTypeIPv4
	stack := []gopacket.SerializableLayer{ethernet}
	var ip gopacket.SerializableLayer
	if v6 {
		kind = layers.EthernetTypeIPv6
		value := &layers.IPv6{Version: 6, NextHeader: protocol, HopLimit: 64, SrcIP: bytes.Repeat([]byte{0x20}, 16), DstIP: bytes.Repeat([]byte{0x21}, 16)}
		network, ip = value, value
	} else {
		value := &layers.IPv4{Version: 4, TTL: 64, Protocol: protocol, SrcIP: []byte{192, 0, 2, 1}, DstIP: []byte{198, 51, 100, 2}}
		network, ip = value, value
	}
	ethernet.EthernetType = kind
	if vlan {
		ethernet.EthernetType = layers.EthernetTypeQinQ
		stack = append(stack, &layers.Dot1Q{VLANIdentifier: 7, Type: layers.EthernetTypeDot1Q}, &layers.Dot1Q{VLANIdentifier: 9, Type: kind})
	}
	stack = append(stack, ip)
	if udp {
		value := &layers.UDP{SrcPort: 5000, DstPort: 6000}
		if err := value.SetNetworkLayerForChecksum(network); err != nil {
			t.Fatal(err)
		}
		stack = append(stack, value)
	} else {
		value := &layers.TCP{SrcPort: 5000, DstPort: 443, Seq: 77, SYN: true, Options: []layers.TCPOption{{OptionType: layers.TCPOptionKindMSS, OptionLength: 4, OptionData: []byte{5, 180}}}}
		if err := value.SetNetworkLayerForChecksum(network); err != nil {
			t.Fatal(err)
		}
		stack = append(stack, value)
	}
	stack = append(stack, gopacket.Payload("retention reference payload"))
	buffer := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, stack...); err != nil {
		t.Fatal(err)
	}
	return bytes.Clone(buffer.Bytes())
}

func TestRetentionDecoderHandlesTagsAndPartialRecords(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		plain, tagged := retentionFlow(referenceFrame(t, false, v6, false), nil), retentionFlow(referenceFrame(t, true, v6, false), nil)
		if plain.key.VLAN != "" || tagged.key.VLAN != "7,9" || plain.key.A != tagged.key.A || plain.uncertain || tagged.uncertain || plain.tcp.seq != 77 || !plain.tcp.syn {
			t.Fatal("VLAN 或传输层字段解析错误", plain, tagged)
		}
	}
	// 443 端口上不完整的 TLS 记录仍是完整报文。
	if frame := retentionFlow(referenceFrame(t, false, false, false), nil); string(frame.payload) != "retention reference payload" {
		t.Fatal("跨报文的应用数据被当作截断", frame.uncertain)
	}
	raw := referenceFrame(t, false, false, true)
	if cut := retentionFlow(raw[:len(raw)-5], nil); !cut.uncertain || !cut.key.valid() {
		t.Fatal("捕获截断没有标明", cut)
	}
	fragment := bytes.Clone(raw)
	fragment[20] = 0x20
	if part := retentionFlow(fragment, nil); part.key.A.IsValid() || !part.uncertain {
		t.Fatal("分片被归入会话", part)
	}
}
