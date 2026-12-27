package packetarchive

import (
	"encoding/binary"
	"hash/maphash"
	"net/netip"
	"strconv"
	"strings"

	"github.com/gopacket/gopacket/layers"
)

type flowKey struct {
	A         netip.AddrPort `json:"endpoint_a"`
	B         netip.AddrPort `json:"endpoint_b"`
	Transport string         `json:"transport"`
	VLAN      string         `json:"vlan,omitempty"`
}

func orderedFlow(a, b netip.AddrPort, transport, vlan string) (flowKey, int) {
	if a.Compare(b) > 0 {
		return flowKey{A: b, B: a, Transport: transport, VLAN: vlan}, 1
	}
	return flowKey{A: a, B: b, Transport: transport, VLAN: vlan}, 0
}

func (key flowKey) valid() bool {
	return key.A.IsValid() && key.B.IsValid() && !key.A.Addr().Is4In6() && !key.B.Addr().Is4In6() &&
		key.A.Addr().Zone() == "" && key.B.Addr().Zone() == "" && key.A.Compare(key.B) <= 0 &&
		(key.Transport == "tcp" || key.Transport == "udp") && validVLANScope(key.VLAN)
}

func validVLANScope(raw string) bool {
	if raw == "" {
		return true
	}
	tags := strings.Split(raw, ",")
	if len(tags) > 8 {
		return false
	}
	for _, tag := range tags {
		v, err := strconv.ParseUint(tag, 10, 12)
		if err != nil || strconv.FormatUint(v, 10) != tag {
			return false
		}
	}
	return true
}

func vlanScope(values []uint16) string {
	if len(values) == 0 {
		return ""
	}
	raw := make([]byte, 0, len(values)*5)
	for _, value := range values {
		if len(raw) != 0 {
			raw = append(raw, ',')
		}
		raw = strconv.AppendUint(raw, uint64(value), 10)
	}
	return string(raw)
}

// tcpSegment 只保留定位载荷所需的字段。
type tcpSegment struct {
	seq      uint32
	syn, ack bool
}

type retentionFrame struct {
	key       flowKey
	direction int
	isTCP     bool
	tcp       tcpSegment
	payload   []byte
	ipHeader  []byte
	ipPayload []byte
	uncertain bool
}

const maxVLANTags = 8

// retentionFlow 直接读取以太网、VLAN、IP 和传输层头部，返回的切片引用原报文。
// 不解析应用层：跨报文的 TLS 或 DNS 内容在单个报文内不完整是正常现象，不能当作截断。
func retentionFlow(raw []byte, offload *uint16) (out retentionFrame) {
	unknown := retentionFrame{uncertain: true}
	if len(raw) < 14 {
		return unknown
	}
	var tags [maxVLANTags]uint16
	count := 0
	if offload != nil {
		tags[0], count = *offload, 1
	}
	kind, body := layers.EthernetType(binary.BigEndian.Uint16(raw[12:])), raw[14:]
	for kind == layers.EthernetTypeDot1Q || kind == layers.EthernetTypeQinQ {
		if len(body) < 4 || count == maxVLANTags {
			return unknown
		}
		tags[count] = binary.BigEndian.Uint16(body) & 0x0fff
		count++
		kind, body = layers.EthernetType(binary.BigEndian.Uint16(body[2:])), body[4:]
	}
	var source, destination netip.Addr
	var transport layers.IPProtocol
	switch kind {
	case layers.EthernetTypeARP:
		return retentionFrame{uncertain: len(body) < 28}
	case layers.EthernetTypeIPv4:
		if len(body) < 20 || body[0]>>4 != 4 {
			return unknown
		}
		header, total := int(body[0]&15)*4, int(binary.BigEndian.Uint16(body[2:]))
		if total == 0 {
			// 网卡分段卸载时长度为 0，以实际捕获长度为准。
			total = len(body)
		}
		// 分片没有完整的传输层头部，不能归入会话。
		if header < 20 || header > total || header > len(body) || binary.BigEndian.Uint16(body[6:])&0x3fff != 0 {
			return unknown
		}
		out.uncertain = total > len(body)
		body = body[:min(total, len(body))]
		source, destination = netip.AddrFrom4([4]byte(body[12:16])), netip.AddrFrom4([4]byte(body[16:20]))
		transport = layers.IPProtocol(body[9])
		out.ipHeader, out.ipPayload = body[:header], body[header:]
	case layers.EthernetTypeIPv6:
		if len(body) < 40 || body[0]>>4 != 6 {
			return unknown
		}
		total := int(binary.BigEndian.Uint16(body[4:]))
		if total == 0 {
			return unknown
		}
		out.uncertain = total > len(body)-40
		body = body[:min(40+total, len(body))]
		source, destination = netip.AddrFrom16([16]byte(body[8:24])).Unmap(), netip.AddrFrom16([16]byte(body[24:40])).Unmap()
		transport = layers.IPProtocol(body[6])
		out.ipHeader, out.ipPayload = body[:40], body[40:]
	default:
		return unknown
	}
	segment, protocol := out.ipPayload, ""
	switch transport {
	case layers.IPProtocolTCP:
		if len(segment) < 20 || segment[12]>>4 < 5 {
			return unknown
		}
		protocol, out.isTCP = "tcp", true
		out.tcp = tcpSegment{seq: binary.BigEndian.Uint32(segment[4:]), syn: segment[13]&2 != 0, ack: segment[13]&16 != 0}
		if start := int(segment[12]>>4) * 4; start <= len(segment) {
			out.payload = segment[start:]
		} else {
			out.uncertain = true
		}
	case layers.IPProtocolUDP:
		if len(segment) < 8 {
			return unknown
		}
		protocol = "udp"
		length := int(binary.BigEndian.Uint16(segment[4:]))
		switch {
		case length == 0:
			out.payload = segment[8:]
		case length < 8:
			return unknown
		default:
			out.uncertain = out.uncertain || length > len(segment)
			out.payload = segment[8:min(length, len(segment))]
		}
	default:
		return unknown
	}
	out.key, out.direction = orderedFlow(netip.AddrPortFrom(source, binary.BigEndian.Uint16(segment)), netip.AddrPortFrom(destination, binary.BigEndian.Uint16(segment[2:])), protocol, vlanScope(tags[:count]))
	return out
}

// MatchesCapturedFlow 核对同一二层作用域的双向五元组。跨观测点的地址与截断帧不参与关联。
func MatchesCapturedFlow(raw []byte, offload *uint16, a, b netip.AddrPort, transport string, vlans []uint16) bool {
	want, _ := orderedFlow(a, b, transport, vlanScope(vlans))
	observed := retentionFlow(raw, offload)
	return want.valid() && !observed.uncertain && observed.key == want
}

type mirrorDigest [2]uint64

// mirrorHasher 用两个随机种子计算报文指纹。种子每次封段重新生成，外部无法预先构造相同指纹的不同报文。
type mirrorHasher [2]maphash.Hash

// sum 忽略镜像路径会改变的 TTL 和校验和，其余 IP 头与载荷逐字节参与计算。
func (h *mirrorHasher) sum(f retentionFrame) (digest mirrorDigest) {
	parts := [...][]byte{f.ipHeader[:7], f.ipHeader[8:], nil, f.ipPayload}
	if f.ipHeader[0]>>4 == 4 {
		parts = [...][]byte{f.ipHeader[:8], f.ipHeader[9:10], f.ipHeader[12:], f.ipPayload}
	}
	for i := range h {
		h[i].Reset()
		for _, part := range parts {
			_, _ = h[i].Write(part)
		}
		digest[i] = h[i].Sum64()
	}
	return digest
}
