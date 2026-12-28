package replay

import (
	"context"
	"net"
	"slices"
	"strconv"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

const (
	conversationTracked = 20000
	conversationListed  = 60
	conversationPayload = 2048
)

// Conversation 是样本中的一个传输层会话。先出现的一方视为客户端，看到握手时以 SYN 为准。
type Conversation struct {
	Protocol string
	Client   string
	Server   string
	Packets  int64
	Bytes    int64
	Request  []byte
	Response []byte
}

// Conversations 按流量汇总会话，每个方向保留开头的载荷。不重组乱序报文，不解密。
func Conversations(ctx context.Context, path string) (Metadata, []Conversation, int, error) {
	flows := map[string]*Conversation{}
	total := 0
	metadata, err := inspect(ctx, path, func(_ int64, data []byte, link layers.LinkType) {
		packet := gopacket.NewPacket(data, link, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
		network := packet.NetworkLayer()
		if network == nil {
			return
		}
		var protocol, from, to string
		var payload []byte
		opening := false
		source, destination := network.NetworkFlow().Src().String(), network.NetworkFlow().Dst().String()
		switch transport := packet.TransportLayer().(type) {
		case *layers.TCP:
			protocol, payload, opening = "tcp", transport.Payload, transport.SYN && !transport.ACK
			from, to = net.JoinHostPort(source, strconv.Itoa(int(transport.SrcPort))), net.JoinHostPort(destination, strconv.Itoa(int(transport.DstPort)))
		case *layers.UDP:
			protocol, payload = "udp", transport.Payload
			from, to = net.JoinHostPort(source, strconv.Itoa(int(transport.SrcPort))), net.JoinHostPort(destination, strconv.Itoa(int(transport.DstPort)))
		default:
			protocol, from, to = "其他", source, destination
		}
		flow, forward := flows[protocol+"|"+from+"|"+to], true
		if flow == nil {
			if flow = flows[protocol+"|"+to+"|"+from]; flow != nil {
				forward = false
			}
		}
		if flow == nil {
			total++
			if len(flows) >= conversationTracked {
				return
			}
			flow = &Conversation{Protocol: protocol, Client: from, Server: to}
			flows[protocol+"|"+from+"|"+to] = flow
		}
		if opening && !forward && flow.Client == to {
			flow.Client, flow.Server, flow.Request, flow.Response = from, to, flow.Response, flow.Request
		}
		flow.Packets++
		flow.Bytes += int64(len(data))
		target := &flow.Response
		if flow.Client == from {
			target = &flow.Request
		}
		if room := conversationPayload - len(*target); room > 0 && len(payload) > 0 {
			*target = append(*target, payload[:min(room, len(payload))]...)
		}
	})
	if err != nil {
		return metadata, nil, 0, err
	}
	out := make([]Conversation, 0, len(flows))
	for _, flow := range flows {
		out = append(out, *flow)
	}
	slices.SortFunc(out, func(a, b Conversation) int {
		if a.Bytes != b.Bytes {
			return int(min(1, max(-1, b.Bytes-a.Bytes)))
		}
		if a.Client+a.Server < b.Client+b.Server {
			return -1
		}
		return 1
	})
	return metadata, out[:min(len(out), conversationListed)], total, nil
}
