package packetanalysis

import (
	"net/netip"
	"slices"
	"strconv"
	"time"
)

type DirectionWindow struct {
	Section   int       `json:"section_id"`
	Interface int       `json:"interface_id"`
	Direction string    `json:"direction"`
	First     time.Time `json:"first_seen_at"`
	Last      time.Time `json:"last_seen_at"`
	Packets   int       `json:"packets"`
}

type observationPoint struct {
	section, port int
	direction     string
}

func observeDirection(windows map[observationPoint]DirectionWindow, f Frame) {
	if f.CapturedAt == nil || f.Direction == "unknown" {
		return
	}
	key := observationPoint{f.Section, f.Interface, f.Direction}
	w := windows[key]
	if w.Packets == 0 {
		w = DirectionWindow{Section: f.Section, Interface: f.Interface, Direction: f.Direction, First: *f.CapturedAt, Last: *f.CapturedAt}
	}
	if f.CapturedAt.Before(w.First) {
		w.First = *f.CapturedAt
	}
	if f.CapturedAt.After(w.Last) {
		w.Last = *f.CapturedAt
	}
	w.Packets++
	windows[key] = w
}

type ProtocolFlow struct {
	Layer      string `json:"layer"`
	Source     string `json:"source_ip"`
	Target     string `json:"destination_ip"`
	Transport  string `json:"transport,omitempty"`
	SourcePort uint16 `json:"source_port,omitempty"`
	TargetPort uint16 `json:"destination_port,omitempty"`
	Tunnel     string `json:"tunnel,omitempty"`
}

func networkFlows(layers []ProtocolNode) []ProtocolFlow {
	var flows []ProtocolFlow
	current, tunnel := -1, ""
	for _, node := range layers {
		if !node.isProtocol {
			continue
		}
		switch node.Name {
		case "icmp", "icmpv6", "gre", "vxlan", "geneve", "gtp", "gtpv2", "l2tp", "ipip":
			tunnel = node.Name
		case "ip", "ipv6":
			ip1, e1 := netip.ParseAddr(fieldDisplay(node, node.Name+".src"))
			ip2, e2 := netip.ParseAddr(fieldDisplay(node, node.Name+".dst"))
			if e1 != nil || e2 != nil {
				current = -1
				continue
			}
			layer := "observed"
			if tunnel == "icmp" || tunnel == "icmpv6" {
				layer = "quoted"
			} else if len(flows) > 0 {
				layer = "inner"
				if flows[0].Layer == "observed" {
					flows[0].Layer = "outer"
				}
			}
			flows = append(flows, ProtocolFlow{Layer: layer, Source: ip1.String(), Target: ip2.String(), Tunnel: tunnel})
			current, tunnel = len(flows)-1, ""
		case "tcp", "udp", "sctp":
			if current < 0 || flows[current].Transport != "" {
				continue
			}
			source, e1 := strconv.ParseUint(fieldDisplay(node, node.Name+".srcport"), 10, 16)
			target, e2 := strconv.ParseUint(fieldDisplay(node, node.Name+".dstport"), 10, 16)
			if e1 == nil && e2 == nil {
				flows[current].Transport, flows[current].SourcePort, flows[current].TargetPort = node.Name, uint16(source), uint16(target)
			}
		}
	}
	return flows
}

func fieldDisplay(node ProtocolNode, name string) string {
	for _, f := range node.Subfields {
		if f.Name == name {
			return f.Display
		}
	}
	return ""
}

type Comparison struct {
	FrameIdentity string `json:"frame_identity"`
	FlowMatch     string `json:"flow_match"`
	TemporalOrder string `json:"temporal_order"`
	ClockErrorNS  *int64 `json:"clock_error_ns"`
}

// CompareObservations 只用来源可核对的证据描述匹配，跨时钟域不推导延迟。
func CompareObservations(a, b ResultPacket, sameSource bool) Comparison {
	out := Comparison{FrameIdentity: "different_bytes", FlowMatch: "unconfirmed", TemporalOrder: "indeterminate"}
	if a.SHA256 != "" && a.SHA256 == b.SHA256 {
		out.FrameIdentity = "same_captured_bytes"
	}
	for _, left := range a.Flows {
		if left.Layer == "quoted" || left.Transport == "" {
			continue
		}
		if slices.ContainsFunc(b.Flows, func(right ProtocolFlow) bool { return right == left }) {
			out.FlowMatch = "observed_tuple_equal"
			break
		}
	}
	if sameSource && a.Section == b.Section && a.Interface == b.Interface && a.CapturedAt != nil && b.CapturedAt != nil {
		switch a.CapturedAt.Compare(*b.CapturedAt) {
		case -1:
			out.TemporalOrder = "first_before_second"
		case 1:
			out.TemporalOrder = "second_before_first"
		}
	}
	return out
}
