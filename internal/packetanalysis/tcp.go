package packetanalysis

import (
	"encoding/hex"
	"net"
	"regexp"
	"strconv"
	"strings"

	"github.com/gopacket/gopacket/layers"

	"github.com/kkx600/StarBeacon/internal/packetarchive"
)

var fullTCPSelector = regexp.MustCompile(`^tcp\.stream[ \t]*==[ \t]*([0-9]{1,8})$`)

type tcpSessionProof struct {
	proof     *packetarchive.ObservedTCPProof
	stream    string
	endpoints [2]string
	point     string
}

func newTCPProof(filter string, includeDependencies bool) *tcpSessionProof {
	if !includeDependencies {
		return nil
	}
	if capture := fullTCPSelector.FindStringSubmatch(filter); len(capture) == 2 {
		stream, _ := strconv.ParseUint(capture[1], 10, 32)
		return &tcpSessionProof{proof: packetarchive.NewObservedTCPProof(), stream: strconv.FormatUint(stream, 10)}
	}
	return nil
}

func (p *tcpSessionProof) observe(frame Frame, stack []ProtocolNode, flows []ProtocolFlow) error {
	if p == nil {
		return nil
	}
	point := capturePoint(frame)
	if p.point != "" && p.point != point {
		p.proof.Exclude("multiple_observation_points")
		return nil
	}
	if frame.CapturedAt == nil || frame.Captured != frame.OriginalBytes {
		p.proof.Exclude("capture_time_or_length_unconfirmed")
		return nil
	}
	tcp, ok := observedTCP(stack, p.stream)
	source, destination, scope := observedTCPContext(frame, flows, stack)
	if !ok || source == "" || destination == "" || scope == "" {
		p.proof.Exclude("transport_or_encapsulation_unconfirmed")
		return nil
	}
	if p.point == "" {
		p.point = point
		p.endpoints = [2]string{scope + "\x00" + source, scope + "\x00" + destination}
	}
	origin, target := scope+"\x00"+source, scope+"\x00"+destination
	direction := -1
	switch {
	case origin == p.endpoints[0] && target == p.endpoints[1]:
		direction = 0
	case origin == p.endpoints[1] && target == p.endpoints[0]:
		direction = 1
	default:
		p.proof.Exclude("multiple_stream_identities")
		return nil
	}
	return p.proof.Observe(tcp, direction, *frame.CapturedAt)
}

func capturePoint(f Frame) string {
	return strconv.Itoa(f.Section) + "/" + strconv.Itoa(f.Interface) + "/" + strconv.Itoa(int(f.LinkType))
}

func observedTCPContext(frame Frame, flows []ProtocolFlow, stack []ProtocolNode) (source, destination, scope string) {
	var key strings.Builder
	key.WriteString(capturePoint(frame))
	for i, flow := range flows {
		switch {
		case flow.Layer == "quoted":
			return "", "", ""
		case i == len(flows)-1 && flow.Transport == "tcp":
			source = net.JoinHostPort(flow.Source, strconv.Itoa(int(flow.SourcePort)))
			destination = net.JoinHostPort(flow.Target, strconv.Itoa(int(flow.TargetPort)))
			if source == destination {
				return "", "", ""
			}
			key.WriteString("/" + flow.Tunnel)
		default:
			a, b := flow.Source, flow.Target
			key.WriteString("/" + flow.Tunnel + "/" + flow.Transport + "/" + min(a, b) + "/" + max(a, b))
		}
	}
	for _, node := range stack {
		var field ProtocolNode
		switch node.Name {
		case "gre":
			field = nestedField(node.Subfields, "gre.key")
		case "vxlan", "geneve":
			field = nestedField(node.Subfields, node.Name+".vni")
			if field.Display == "" {
				return "", "", ""
			}
		case "vlan":
			field = nestedField(node.Subfields, "vlan.id")
		case "gtp", "gtpv2", "l2tp":
			// 此处需要双向封装映射证据。逐包分析仍可展示其解析层次。
			return "", "", ""
		}
		if field.Display != "" {
			key.WriteString("/" + node.Name + "=" + field.Display)
		}
	}
	return source, destination, key.String()
}

func observedTCP(stack []ProtocolNode, stream string) (*layers.TCP, bool) {
	var node ProtocolNode
	for _, layer := range stack {
		if layer.Name == "_ws.malformed" || hasConflictingReassembly(layer) {
			return nil, false
		}
		if layer.Name == "tcp" && fieldDisplay(layer, "tcp.stream") == stream {
			if node.Name != "" {
				return nil, false
			}
			node = layer
		}
	}
	if node.Name == "" {
		return nil, false
	}
	seq, e1 := strconv.ParseUint(fieldDisplay(node, "tcp.seq_raw"), 10, 32)
	ack, e2 := strconv.ParseUint(fieldDisplay(node, "tcp.ack_raw"), 10, 32)
	flags, e3 := strconv.ParseUint(fieldDisplay(node, "tcp.flags"), 0, 16)
	length, e4 := strconv.ParseUint(fieldDisplay(node, "tcp.len"), 10, 32)
	payload := nestedField(node.Subfields, "tcp.payload").tcpPayload
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || uint64(len(payload)) != length {
		return nil, false
	}
	tcp := &layers.TCP{
		Seq: uint32(seq), Ack: uint32(ack), SYN: flags&2 != 0, ACK: flags&16 != 0, FIN: flags&1 != 0, RST: flags&4 != 0,
	}
	tcp.Payload = payload
	cookie := nestedField(node.Subfields, "tcp.options.tfo.cookie")
	if value, err := hex.DecodeString(cookie.wireValue); err == nil && len(value) >= 4 && len(value) <= 16 {
		tcp.Options = []layers.TCPOption{{OptionType: 34, OptionData: value}}
	}
	return tcp, true
}

func nestedField(nodes []ProtocolNode, name string) ProtocolNode {
	for _, node := range nodes {
		if node.Name == name {
			return node
		}
		if hit := nestedField(node.Subfields, name); hit.Name != "" {
			return hit
		}
	}
	return ProtocolNode{}
}

func hasConflictingReassembly(node ProtocolNode) bool {
	switch node.Name {
	case "ip.fragment.overlap.conflict", "ipv6.fragment.overlap.conflict", "tcp.segment.overlap.conflict",
		"ip.fragment.multipletails", "ipv6.fragment.multipletails", "ip.fragment.error", "ipv6.fragment.error":
		return node.Display != "0" && node.Display != "False"
	}
	for _, f := range node.Subfields {
		if hasConflictingReassembly(f) {
			return true
		}
	}
	return false
}
