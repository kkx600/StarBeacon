package packetanalysis

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"strconv"
)

type headerField struct {
	name          string
	offset, width int
}

// 独立核对外层首部的位置和字节。解析器提示仍保留重组与派生数据自己的位置。
func confirmPacketRanges(layers []ProtocolNode, raw []byte, linkType uint16) {
	start := 0
	switch linkType {
	case 1:
		if len(raw) < 14 {
			return
		}
		confirmHeader(layers, raw, "eth", 0, 14, []headerField{{"eth.dst", 0, 6}, {"eth.src", 6, 6}, {"eth.type", 12, 2}})
		start = 14
		typeID := binary.BigEndian.Uint16(raw[12:14])
		for (typeID == 0x8100 || typeID == 0x88a8) && start+4 <= len(raw) {
			typeID = binary.BigEndian.Uint16(raw[start+2 : start+4])
			start += 4
		}
		if typeID != 0x0800 && typeID != 0x86dd {
			return
		}
	case 101, 228, 229:
		// 没有二层头部的原始 IP 捕获。
	default:
		return
	}
	if start >= len(raw) {
		return
	}
	prefix := raw[start:]
	var upper byte
	switch version := prefix[0] >> 4; {
	case version == 4 && len(prefix) >= 20:
		length := int(prefix[0]&15) * 4
		if length < 20 || length > len(prefix) {
			return
		}
		confirmHeader(layers, raw, "ip", start, length, []headerField{{"ip.src", 12, 4}, {"ip.dst", 16, 4}})
		if binary.BigEndian.Uint16(prefix[6:8])&0x3fff != 0 {
			return
		}
		start, upper = start+length, prefix[9]
	case version == 6 && len(prefix) >= 40:
		confirmHeader(layers, raw, "ipv6", start, 40, []headerField{{"ipv6.src", 8, 16}, {"ipv6.dst", 24, 16}})
		start, upper = start+40, prefix[6]
	default:
		return
	}
	name, size := "", 0
	switch {
	case upper == 6 && len(raw)-start >= 20:
		name, size = "tcp", int(raw[start+12]>>4)*4
		if size < 20 || size > len(raw)-start {
			return
		}
	case upper == 17 && len(raw)-start >= 8:
		name, size = "udp", 8
	default:
		return
	}
	confirmHeader(layers, raw, name, start, size, []headerField{{name + ".srcport", 0, 2}, {name + ".dstport", 2, 2}})
}

func confirmHeader(layers []ProtocolNode, raw []byte, name string, start, length int, fields []headerField) {
	for i := range layers {
		layer := &layers[i]
		if !layer.isProtocol || layer.Name != name || !engineRangeMatches(layer.Range, start, length) {
			continue
		}
		verified := 0
		for _, expected := range fields {
			begin, end := start+expected.offset, start+expected.offset+expected.width
			for j := range layer.Subfields {
				field := &layer.Subfields[j]
				if field.Name != expected.name || !engineRangeMatches(field.Range, begin, expected.width) {
					continue
				}
				value, err := hex.DecodeString(field.wireValue)
				if err == nil && bytes.Equal(value, raw[begin:end]) {
					field.Range.Status, field.Range.Source = "original_frame", "original_frame"
					verified++
					break
				}
			}
		}
		if verified == len(fields) {
			layer.Range.Status, layer.Range.Source = "original_frame", "original_frame"
		}
		return
	}
}

func engineRangeMatches(r *EngineRange, offset, length int) bool {
	return r != nil && r.Offset == strconv.Itoa(offset) && r.Length == strconv.Itoa(length)
}
