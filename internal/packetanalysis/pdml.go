// Package packetanalysis 处理隔离解析器生成的离线数据包结果。
package packetanalysis

import (
	"encoding/hex"
	"errors"
	"io"
	"slices"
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
	// summary 表示 Layers 只含协议名和端点，没有完整协议树。
	summary bool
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
	reader := newPDMLReader(source, maxBytes)
	count, err := readPackets(reader, emit)
	if reader.exceeded {
		return count, ErrOutputLimit
	}
	return count, err
}

func readPackets(reader *pdmlReader, emit func(Packet) error) (int, error) {
	var opened, closed bool
	var count int
	var last uint32
	for {
		token, err := reader.next()
		if err != nil {
			return count, err
		}
		switch token {
		case pdmlEnd:
			if closed {
				return count, nil
			}
			return count, ErrPDMLFormat
		case pdmlInstruction:
			if opened || reader.element != "xml" && reader.element != "xml-stylesheet" {
				return count, ErrPDMLFormat
			}
		case pdmlComment:
		case pdmlOpen:
			if !opened && reader.element == "pdml" {
				opened = true
				continue
			}
			if !opened || closed || reader.element != "packet" {
				return count, ErrPDMLFormat
			}
			if count == MaxPacketRows {
				return count, ErrOutputLimit
			}
			fields := nodeBudget{left: maxPacketNodes}
			layers, err := readNodes(reader, "packet", 0, &fields)
			if err != nil {
				return count, err
			}
			packet, err := packetMetadata(layers)
			if err != nil || packet.Ordinal <= last {
				return count, ErrPDMLFormat
			}
			packet.FieldsLimited = fields.limited
			reader.packet = MaxPacketPDMLBytes
			if err := emit(packet); err != nil {
				return count, err
			}
			count++
			last = packet.Ordinal
		case pdmlClose:
			if !opened || closed || reader.element != "pdml" {
				return count, ErrPDMLFormat
			}
			closed = true
		}
	}
}

func readNodes(reader *pdmlReader, parent string, depth int, budget *nodeBudget) ([]ProtocolNode, error) {
	var nodes []ProtocolNode
	for {
		token, err := reader.next()
		if err != nil {
			return nil, err
		}
		switch token {
		case pdmlOpen:
			element := reader.element
			if element != "proto" && element != "field" {
				return nil, ErrPDMLFormat
			}
			if budget.left == 0 || depth >= maxNodeDepth {
				budget.limited = true
				if err := reader.skip(); err != nil {
					return nil, err
				}
				continue
			}
			budget.left--
			node, err := reader.node()
			if err != nil {
				return nil, err
			}
			node.Subfields, err = readNodes(reader, element, depth+1, budget)
			if err != nil {
				return nil, err
			}
			nodes = append(nodes, node)
		case pdmlClose:
			if reader.element != parent {
				return nil, ErrPDMLFormat
			}
			return nodes, nil
		default:
			return nil, ErrPDMLFormat
		}
	}
}

func (r *pdmlReader) node() (ProtocolNode, error) {
	node := ProtocolNode{isProtocol: r.element == "proto"}
	name, show, value := r.attributes[attributeName], r.attributes[attributeShow], r.attributes[attributeValue]
	if len(name) > 256 {
		return ProtocolNode{}, ErrOutputLimit
	}
	node.Name = r.intern(name)
	if len(value) <= 32 {
		node.wireValue = string(value)
		if node.Name == "timestamp" {
			node.epoch = node.wireValue
		}
	}
	if node.Name == "tcp.payload" && len(value) <= maxRawAttribute {
		payload := make([]byte, hex.DecodedLen(len(value)))
		if _, err := hex.Decode(payload, value); err == nil {
			node.tcpPayload = payload
		}
	}
	if len(show) == 0 {
		show = r.attributes[attributeShowName]
	}
	if len(show) > maxAttribute {
		node.Display = strings.ToValidUTF8(string(show[:maxAttribute]), "")
		node.DisplayLimited = true
	} else {
		node.Display = string(show)
	}
	start, startErr := strconv.ParseUint(string(r.attributes[attributePosition]), 10, 32)
	size, sizeErr := strconv.ParseUint(string(r.attributes[attributeSize]), 10, 32)
	if startErr == nil && sizeErr == nil && size > 0 {
		node.Range = &EngineRange{Offset: strconv.FormatUint(start, 10), Length: strconv.FormatUint(size, 10), Status: "engine_hint"}
	}
	return node, nil
}

func packetMetadata(layers []ProtocolNode) (Packet, error) {
	packet := Packet{Layers: unwrapFields(layers)}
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

// unwrapFields 去掉 TShark 为顶层字段套上的占位协议。其中的原始数据字段与完整协议树中的 data 层等价。
func unwrapFields(layers []ProtocolNode) []ProtocolNode {
	for i := len(layers) - 1; i >= 0; i-- {
		if layers[i].Name != "fake-field-wrapper" {
			continue
		}
		fields := layers[i].Subfields
		for j := range fields {
			fields[j].isProtocol = fields[j].isProtocol || fields[j].Name == "data"
		}
		layers = slices.Replace(layers, i, i+1, fields...)
	}
	return layers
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
