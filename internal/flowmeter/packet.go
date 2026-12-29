package flowmeter

import (
	"encoding/binary"
	"net/netip"
	"strconv"
)

type Flow struct {
	A, B     netip.AddrPort
	Protocol uint8
	VLAN     string
}

func OrderedFlow(a, b netip.AddrPort, protocol uint8, vlan string) (Flow, bool) {
	if a.Compare(b) > 0 {
		return Flow{b, a, protocol, vlan}, true
	}
	return Flow{a, b, protocol, vlan}, false
}

// vlanNames 预先生成标签文本，避免逐包分配内存。
var vlanNames = func() (names [4096]string) {
	for i := range names {
		names[i] = strconv.Itoa(i)
	}
	return names
}()

func vlanName(id uint16) string {
	if int(id) < len(vlanNames) {
		return vlanNames[id]
	}
	return strconv.Itoa(int(id))
}

type frame struct {
	flow         Flow
	backward     bool
	bytes        uint64
	sequence     uint32
	syn, closing bool
}

func measure(raw []byte, wire int, stripped *uint16) (out frame, ok bool) {
	if len(raw) < 14 || wire < len(raw) {
		return out, false
	}
	var vlan string
	if stripped != nil {
		vlan = vlanName(*stripped)
	}
	offset := 14
	protocol := binary.BigEndian.Uint16(raw[12:14])
	for tags := 0; protocol == 0x8100 || protocol == 0x88a8; tags++ {
		if tags >= 8 || len(raw) < offset+4 {
			return out, false
		}
		if vlan != "" {
			vlan += ","
		}
		vlan += vlanName(binary.BigEndian.Uint16(raw[offset:offset+2]) & 0xfff)
		protocol = binary.BigEndian.Uint16(raw[offset+2 : offset+4])
		offset += 4
	}
	data := raw[offset:]
	var source, destination netip.Addr
	var next uint8
	var header, declared int
	switch protocol {
	case 0x0800:
		if len(data) < 20 || data[0]>>4 != 4 {
			return out, false
		}
		source, destination = netip.AddrFrom4([4]byte(data[12:16])), netip.AddrFrom4([4]byte(data[16:20]))
		header, declared = int(data[0]&15)*4, int(binary.BigEndian.Uint16(data[2:4]))
		if header < 20 {
			return out, false
		}
		if binary.BigEndian.Uint16(data[6:8])&0x1fff == 0 {
			next = data[9]
		}
	case 0x86dd:
		if len(data) < 40 || data[0]>>4 != 6 {
			return out, false
		}
		source, destination = netip.AddrFrom16([16]byte(data[8:24])).Unmap(), netip.AddrFrom16([16]byte(data[24:40])).Unmap()
		header, declared = 40, 40+int(binary.BigEndian.Uint16(data[4:6]))
		next = data[6]
		for n := 0; n < 8 && (next == 0 || next == 43 || next == 44 || next == 60); n++ {
			if len(data) < header+8 || declared < header+8 || next == 44 && binary.BigEndian.Uint16(data[header+2:header+4])&0xfff8 != 0 {
				next = 0
				break
			}
			length := 8
			if next != 44 {
				length = (int(data[header+1]) + 1) * 8
			}
			next, header = data[header], header+length
		}
	default:
		return out, false
	}
	if declared < header || declared > wire-offset {
		return out, false
	}
	var srcPort, dstPort uint16
	available := min(len(data), declared)
	if (next == 6 || next == 17) && available >= header+4 {
		srcPort, dstPort = binary.BigEndian.Uint16(data[header:header+2]), binary.BigEndian.Uint16(data[header+2:header+4])
		if next == 6 && available >= header+14 {
			flags := data[header+13]
			out.syn, out.closing = flags&0x12 == 0x02, flags&0x05 != 0
			out.sequence = binary.BigEndian.Uint32(data[header+4 : header+8])
		}
	} else {
		next = 0
	}
	out.flow, out.backward = OrderedFlow(netip.AddrPortFrom(source, srcPort), netip.AddrPortFrom(destination, dstPort), next, vlan)
	out.bytes = uint64(declared)
	return out, true
}
