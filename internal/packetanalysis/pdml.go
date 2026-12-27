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
	// 解析输出流式读取，不落盘也不整体驻留。总量约束耗时，单包上限约束内存。
	MaxPDMLBytes       = 4 << 30
	MaxPacketPDMLBytes = 100 << 20

	MaxPacketRows  = 1_000_000
	maxPacketNodes = 4096
	maxNodeDepth   = 32
	maxAttribute   = 8192
	// 单个 IP 报文的 TCP 载荷不超过 64 KiB，按十六进制需要两倍长度。
	maxRawAttribute = 128 << 10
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
	FieldsLimited    bool           `json:"fields_limited,omitempty"`
}

// outputBudget 限制输出总量和单包内存，并在解码前截短属性。重组数据的十六进制可达数十 MiB，展示只需要开头部分。
type outputBudget struct {
	source         io.Reader
	total, packet  int64
	exceeded       bool
	quoted, entity bool
	length         int
}

func (b *outputBudget) Read(p []byte) (int, error) {
	for {
		if b.total <= 0 || b.packet <= 0 {
			b.exceeded = true
			return 0, ErrOutputLimit
		}
		n, err := b.source.Read(p[:min(int64(len(p)), b.total)])
		b.total -= int64(n)
		kept := b.trim(p[:n])
		b.packet -= int64(kept)
		if kept > 0 || err != nil || len(p) == 0 {
			return kept, err
		}
	}
}

// trim 原地去掉属性超出长度的部分，不从转义序列中间截断。
func (b *outputBudget) trim(data []byte) (kept int) {
	for _, c := range data {
		switch {
		case c == '"':
			b.quoted, b.entity, b.length = !b.quoted, false, 0
		case b.quoted:
			if b.length++; b.length > maxRawAttribute+1 && !b.entity {
				continue
			}
			b.entity = c == '&' || b.entity && c != ';'
		}
		data[kept] = c
		kept++
	}
	return kept
}

// nodeBudget 限制单包字段数。超出的字段略过并标记，不影响其余报文。
type nodeBudget struct {
	left    int
	limited bool
}

// ReadPDML 按捕获输入序号逐包交付，保留协议及字段出现顺序。部分输出通过错误标明。
func ReadPDML(source io.Reader, maxBytes int64, emit func(Packet) error) (int, error) {
	if source == nil || emit == nil || maxBytes < 1 || maxBytes > MaxPDMLBytes {
		return 0, ErrOutputLimit
	}
	bounded := &outputBudget{source: source, total: maxBytes + 1, packet: MaxPacketPDMLBytes}
	count, err := readPackets(xml.NewDecoder(bounded), bounded, emit)
	if bounded.exceeded {
		return count, ErrOutputLimit
	}
	return count, err
}

func readPackets(decoder *xml.Decoder, budget *outputBudget, emit func(Packet) error) (int, error) {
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
			fields := nodeBudget{left: maxPacketNodes}
			layers, err := readNodes(decoder, t.Name, 0, &fields)
			if err != nil {
				return count, err
			}
			packet, err := packetMetadata(layers)
			if err != nil || packet.Ordinal <= last {
				return count, ErrPDMLFormat
			}
			packet.FieldsLimited = fields.limited
			budget.packet = MaxPacketPDMLBytes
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

func readNodes(decoder *xml.Decoder, parent xml.Name, depth int, budget *nodeBudget) ([]ProtocolNode, error) {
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
			if budget.left == 0 || depth >= maxNodeDepth {
				budget.limited = true
				if decoder.Skip() != nil {
					return nil, ErrPDMLFormat
				}
				continue
			}
			budget.left--
			node, err := readNode(t)
			if err != nil {
				return nil, err
			}
			node.Subfields, err = readNodes(decoder, t.Name, depth+1, budget)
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
	if node.Name == "tcp.payload" && len(value) <= maxRawAttribute {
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
