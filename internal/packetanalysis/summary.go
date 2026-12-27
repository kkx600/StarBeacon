package packetanalysis

import (
	"bufio"
	"context"
	"io"
	"strings"
)

// Summarizer 是可选能力：协议树预算用完后，用摘要字段快速处理其余报文。
type Summarizer interface {
	Summarize(ctx context.Context, input, filter string, after uint32, emit func(Packet) error) (int, error)
}

const maxSummaryLine = 4 << 20

// ReadSummary 逐行读取摘要字段。字段数或必要数值不符时按解析结果损坏处理。
func ReadSummary(source io.Reader, emit func(Packet) error) (int, error) {
	if source == nil || emit == nil {
		return 0, ErrPDMLFormat
	}
	scanner := bufio.NewScanner(source)
	scanner.Buffer(make([]byte, 64<<10), maxSummaryLine)
	count, last := 0, uint32(0)
	for scanner.Scan() {
		if count == MaxPacketRows {
			return count, ErrOutputLimit
		}
		packet, err := parseSummary(scanner.Text())
		if err != nil || packet.Ordinal <= last {
			return count, ErrPDMLFormat
		}
		if err := emit(packet); err != nil {
			return count, err
		}
		count++
		last = packet.Ordinal
	}
	if scanner.Err() != nil {
		return count, ErrPDMLFormat
	}
	return count, nil
}

func parseSummary(line string) (Packet, error) {
	columns := strings.Split(line, "\t")
	if len(columns) != len(summaryFields) {
		return Packet{}, ErrPDMLFormat
	}
	packet := Packet{summary: true}
	var err error
	if packet.Ordinal, err = unsignedField(columns[0]); err != nil || packet.Ordinal == 0 {
		return Packet{}, ErrPDMLFormat
	}
	if columns[1] != "" {
		captured, err := captureTime(columns[1])
		if err != nil {
			return Packet{}, err
		}
		packet.EngineCapturedAt = &captured
	}
	if packet.OriginalLength, err = unsignedField(columns[2]); err != nil {
		return Packet{}, ErrPDMLFormat
	}
	if packet.CapturedLength, err = unsignedField(columns[3]); err != nil || packet.CapturedLength > packet.OriginalLength {
		return Packet{}, ErrPDMLFormat
	}
	values := make(map[string][]string, len(summaryFields))
	for i, field := range summaryFields[5:] {
		if columns[i+5] != "" {
			values[field] = strings.Split(columns[i+5], summaryListSeparator)
		}
	}
	// 同一协议多次出现时，字段按层次顺序给出，逐层取用即可还原外层和内层。
	take := func(node *ProtocolNode, field string) {
		if list := values[field]; len(list) > 0 {
			node.Subfields = append(node.Subfields, ProtocolNode{Name: field, Display: list[0]})
			values[field] = list[1:]
		}
	}
	packet.Layers = []ProtocolNode{{Name: "frame", isProtocol: true, Subfields: []ProtocolNode{{Name: "frame.protocols", Display: columns[4]}}}}
	for _, name := range protocolSequence(packet.Layers) {
		node := ProtocolNode{Name: name, isProtocol: true}
		switch name {
		case "ip", "ipv6":
			take(&node, name+".src")
			take(&node, name+".dst")
		case "tcp", "udp", "sctp":
			take(&node, name+".srcport")
			take(&node, name+".dstport")
		}
		packet.Layers = append(packet.Layers, node)
	}
	references := ProtocolNode{Name: "references"}
	for _, field := range []string{"ip.fragment", "ipv6.fragment", "tcp.segment"} {
		for _, value := range values[field] {
			references.Subfields = append(references.Subfields, ProtocolNode{Name: field, Display: value})
		}
	}
	if len(references.Subfields) > 0 {
		packet.Layers = append(packet.Layers, references)
	}
	return packet, nil
}
