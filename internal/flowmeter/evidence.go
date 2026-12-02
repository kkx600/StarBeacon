package flowmeter

import (
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/kkx600/StarBeacon/internal/application"
	"github.com/kkx600/StarBeacon/internal/normalize"
)

type Evidence struct {
	Interface string
	Flow      Flow
	At        time.Time
	Label     Label
}

func ReadEvidence(raw, attribution []byte) (Evidence, bool) {
	var a application.Attribution
	if len(attribution) == 0 || json.Unmarshal(attribution, &a) != nil || a.Result.Protocol == "dns" {
		return Evidence{}, false
	}
	var label Label
	switch a.Result.Status {
	case "candidate":
		label = Label{Product: a.ProductID, ProductName: a.ProductName, Category: a.CategoryID, Status: "candidate"}
	case "conflict":
		label = Label{Status: "mixed"}
	default:
		return Evidence{}, false
	}
	var event struct {
		Interface string     `json:"in_iface"`
		Source    netip.Addr `json:"src_ip"`
		Dest      netip.Addr `json:"dest_ip"`
		SPort     uint16     `json:"src_port"`
		DPort     uint16     `json:"dest_port"`
		Protocol  string     `json:"proto"`
		VLAN      []uint16   `json:"vlan"`
		Timestamp string     `json:"timestamp"`
	}
	if !label.valid() || json.Unmarshal(raw, &event) != nil || !event.Source.IsValid() || !event.Dest.IsValid() ||
		event.SPort == 0 || event.DPort == 0 || len(event.VLAN) > 8 || event.Interface != "" && !ValidInterface(event.Interface) {
		return Evidence{}, false
	}
	protocol := uint8(6)
	if strings.EqualFold(event.Protocol, "UDP") {
		protocol = 17
	} else if !strings.EqualFold(event.Protocol, "TCP") {
		return Evidence{}, false
	}
	timestamp, err := normalize.ParseTimestamp(event.Timestamp)
	if err != nil {
		return Evidence{}, false
	}
	tags := make([]string, 0, len(event.VLAN))
	for _, id := range event.VLAN {
		if id > 4095 {
			return Evidence{}, false
		}
		tags = append(tags, strconv.FormatUint(uint64(id), 10))
	}
	flow, _ := OrderedFlow(netip.AddrPortFrom(event.Source.Unmap(), event.SPort), netip.AddrPortFrom(event.Dest.Unmap(), event.DPort), protocol, strings.Join(tags, ","))
	return Evidence{Interface: event.Interface, Flow: flow, At: timestamp, Label: label}, true
}
