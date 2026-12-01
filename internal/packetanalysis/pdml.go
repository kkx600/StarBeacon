// Package packetanalysis 处理隔离解析器生成的离线数据包结果。
package packetanalysis

import (
	"bytes"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"
)

const (
	MaxPDMLBytes   = 100 << 20
	MaxPacketRows  = 1_000_000
	maxPacketNodes = 4096
	maxNodeDepth   = 32
	maxAttribute   = 8192
)

var (
	ErrPDMLFormat  = errors.New("数据包解析结果格式无效")
	ErrOutputLimit = errors.New("数据包解析结果超过输出预算")
)

// EngineRange 保留解析器报告的范围。原帧、重组和派生数据需要独立证据映射。
type EngineRange struct {
	Offset string `json:"offset"`
	Length string `json:"length"`
	Status string `json:"status"`
	Source string `json:"data_source_kind,omitempty"`
}

type ProtocolNode struct {
	Name           string         `json:"name"`
	Display        string         `json:"display,omitempty"`
	DisplayLimited bool           `json:"display_limited,omitempty"`
	Range          *EngineRange   `json:"range,omitempty"`
	Subfields      []ProtocolNode `json:"subfields,omitempty"`
	isProtocol     bool
	epoch          string
	wireValue      string
	tcpPayload     []byte
}

type Packet struct {
	Ordinal          uint32         `json:"ordinal"`
	EngineCapturedAt *time.Time     `json:"engine_captured_at,omitempty"`
	CapturedLength   uint32         `json:"captured_length"`
	OriginalLength   uint32         `json:"original_length"`
	Layers           []ProtocolNode `json:"layers"`
}

// ReadPDML 按捕获输入序号逐包交付，保留协议及字段出现顺序。部分输出通过错误标明。
func ReadPDML(source io.Reader, maxBytes int64, emit func(Packet) error) (int, error) {
	if source == nil || emit == nil || maxBytes < 1 || maxBytes > MaxPDMLBytes {
		return 0, ErrOutputLimit
	}
	bounded := &io.LimitedReader{R: source, N: maxBytes + 1}
	decoder := xml.NewDecoder(bounded)
	count, err := readPackets(decoder, emit)
	if bounded.N == 0 {
		return count, ErrOutputLimit
	}
	return count, err
}

func readPackets(decoder *xml.Decoder, emit func(Packet) error) (int, error) {
	var opened, closed bool
	var count int
	var last uint32
	for {
		token, err := decoder.Token()
		if err != nil {
			if errors.Is(err, io.EOF) && closed {
				return count, nil
			}
			return count, ErrPDMLFormat
		}
		switch t := token.(type) {
		case xml.ProcInst:
			if opened || (t.Target != "xml" && t.Target != "xml-stylesheet") {
				return count, ErrPDMLFormat
			}
		case xml.StartElement:
			if !opened && t.Name == (xml.Name{Local: "pdml"}) {
				opened = true
				continue
			}
			if !opened || closed || t.Name != (xml.Name{Local: "packet"}) {
				return count, ErrPDMLFormat
			}
			if count == MaxPacketRows {
				return count, ErrOutputLimit
			}
			remaining := maxPacketNodes
			layers, err := readNodes(decoder, t.Name, 0, &remaining)
			if err != nil {
				return count, err
			}
			packet, err := packetMetadata(layers)
			if err != nil || packet.Ordinal <= last {
				return count, ErrPDMLFormat
			}
			if err := emit(packet); err != nil {
				return count, err
			}
			count++
			last = packet.Ordinal
		case xml.EndElement:
			if !opened || closed || t.Name != (xml.Name{Local: "pdml"}) {
				return count, ErrPDMLFormat
			}
			closed = true
		case xml.CharData:
			if len(bytes.TrimSpace(t)) != 0 {
				return count, ErrPDMLFormat
			}
		case xml.Comment:
		default:
			return count, ErrPDMLFormat
		}
	}
}

func readNodes(decoder *xml.Decoder, parent xml.Name, depth int, remaining *int) ([]ProtocolNode, error) {
	var nodes []ProtocolNode
	for {
		token, err := decoder.Token()
		if err != nil {
			return nil, ErrPDMLFormat
		}
		switch t := token.(type) {
		case xml.StartElement:
			if t.Name.Space != "" || (t.Name.Local != "proto" && t.Name.Local != "field") {
				return nil, ErrPDMLFormat
			}
			if *remaining == 0 || depth >= maxNodeDepth {
				return nil, ErrOutputLimit
			}
			*remaining -= 1
			node, err := readNode(t)
			if err != nil {
				return nil, err
			}
			node.Subfields, err = readNodes(decoder, t.Name, depth+1, remaining)
			if err != nil {
				return nil, err
			}
			nodes = append(nodes, node)
		case xml.EndElement:
			if t.Name != parent {
				return nil, ErrPDMLFormat
			}
			return nodes, nil
		case xml.CharData:
			if len(bytes.TrimSpace(t)) != 0 {
				return nil, ErrPDMLFormat
			}
		default:
			return nil, ErrPDMLFormat
		}
	}
}

func readNode(element xml.StartElement) (ProtocolNode, error) {
	node := ProtocolNode{isProtocol: element.Name.Local == "proto"}
	var offset, length, displayName, value string
	for _, attr := range element.Attr {
		if attr.Name.Space != "" {
			return ProtocolNode{}, ErrPDMLFormat
		}
		switch attr.Name.Local {
		case "name":
			if len(attr.Value) > 256 {
				return ProtocolNode{}, ErrOutputLimit
			}
			node.Name = attr.Value
		case "show":
			node.Display = attr.Value
		case "showname":
			displayName = attr.Value
		case "pos":
			offset = attr.Value
		case "size":
			length = attr.Value
		case "value":
			value = attr.Value
		}
	}
	if node.Name == "timestamp" && len(value) <= 32 {
		node.epoch = value
	}
	if len(value) <= 32 {
		node.wireValue = value
	}
	if node.Name == "tcp.payload" && len(value) <= 2<<20 {
		if payload, err := hex.DecodeString(value); err == nil {
			node.tcpPayload = payload
		}
	}
	if node.Display == "" {
		node.Display = displayName
	}
	if len(node.Display) > maxAttribute {
		node.Display = strings.ToValidUTF8(node.Display[:maxAttribute], "")
		node.DisplayLimited = true
	}
	start, startErr := strconv.ParseUint(offset, 10, 32)
	size, sizeErr := strconv.ParseUint(length, 10, 32)
	if startErr == nil && sizeErr == nil && size > 0 {
		node.Range = &EngineRange{Offset: strconv.FormatUint(start, 10), Length: strconv.FormatUint(size, 10), Status: "engine_hint"}
	}
	return node, nil
}

func packetMetadata(layers []ProtocolNode) (Packet, error) {
	packet := Packet{Layers: layers}
	var seen uint8
	for _, layer := range layers {
		if layer.Name != "geninfo" || !layer.isProtocol {
			continue
		}
		if seen != 0 {
			return Packet{}, ErrPDMLFormat
		}
		for _, field := range layer.Subfields {
			var flag uint8
			var err error
			switch field.Name {
			case "num":
				flag = 1
				packet.Ordinal, err = unsignedField(field.Display)
			case "len":
				flag = 2
				packet.OriginalLength, err = unsignedField(field.Display)
			case "caplen":
				flag = 4
				packet.CapturedLength, err = unsignedField(field.Display)
			case "timestamp":
				flag = 8
				var captured time.Time
				captured, err = captureTime(field.epoch)
				packet.EngineCapturedAt = &captured
			default:
				continue
			}
			if err != nil || seen&flag != 0 {
				return Packet{}, ErrPDMLFormat
			}
			seen |= flag
		}
	}
	if seen&7 != 7 || packet.Ordinal == 0 || packet.CapturedLength > packet.OriginalLength {
		return Packet{}, ErrPDMLFormat
	}
	return packet, nil
}

func unsignedField(value string) (uint32, error) {
	n, err := strconv.ParseUint(value, 10, 32)
	return uint32(n), err
}

func captureTime(value string) (time.Time, error) {
	integer, fraction, hasFraction := strings.Cut(value, ".")
	seconds, err := strconv.ParseInt(integer, 10, 64)
	if err != nil || seconds < -62135596800 || seconds > 253402300799 || (hasFraction && (len(fraction) == 0 || len(fraction) > 9)) {
		return time.Time{}, ErrPDMLFormat
	}
	nanos, err := strconv.ParseUint(fraction+strings.Repeat("0", 9-len(fraction)), 10, 32)
	if err != nil {
		return time.Time{}, ErrPDMLFormat
	}
	subsecond := int64(nanos)
	if strings.HasPrefix(integer, "-") {
		subsecond = -subsecond
	}
	captured := time.Unix(seconds, subsecond).UTC()
	if captured.Year() < 1 || captured.Year() > 9999 {
		return time.Time{}, ErrPDMLFormat
	}
	return captured, nil
}
