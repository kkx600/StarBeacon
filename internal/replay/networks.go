package replay

import (
	"context"
	"encoding/binary"
	"net/netip"
	"slices"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

const (
	maxSampleNetworks = 256
	maxSampleHosts    = 1 << 16
)

// InspectNetworks 在核对样本的同时收集出现过的地址，供引擎把样本两端都视为内部网络。
// 地址过多时合并为更大的网段，结果不超过 256 个。
func InspectNetworks(ctx context.Context, path string) (Metadata, []netip.Prefix, error) {
	hosts := map[netip.Addr]bool{}
	metadata, err := inspect(ctx, path, func(_ int64, data []byte, link layers.LinkType) {
		if len(hosts) >= maxSampleHosts {
			return
		}
		source, destination, ok := frameAddresses(data, link)
		if !ok {
			return
		}
		for _, addr := range []netip.Addr{source, destination} {
			if addr = addr.Unmap(); addr.IsValid() && !addr.IsUnspecified() && !addr.IsMulticast() && addr != netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
				hosts[addr] = true
			}
		}
	})
	return metadata, collapseNetworks(hosts), err
}

func collapseNetworks(hosts map[netip.Addr]bool) []netip.Prefix {
	for _, bits := range [][2]int{{32, 128}, {24, 64}, {16, 48}, {8, 32}, {0, 0}} {
		networks := map[netip.Prefix]bool{}
		for addr := range hosts {
			size := bits[0]
			if addr.Is6() {
				size = bits[1]
			}
			if prefix, err := addr.Prefix(size); err == nil {
				networks[prefix] = true
			}
		}
		if len(networks) <= maxSampleNetworks {
			out := make([]netip.Prefix, 0, len(networks))
			for prefix := range networks {
				out = append(out, prefix)
			}
			slices.SortFunc(out, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
			return out
		}
	}
	return nil
}

// frameAddresses 读取以太帧的 IP 地址，允许 VLAN 标签；其他链路类型交给解析库。
func frameAddresses(data []byte, link layers.LinkType) (source, destination netip.Addr, ok bool) {
	if link != layers.LinkTypeEthernet {
		network := gopacket.NewPacket(data, link, gopacket.DecodeOptions{Lazy: true, NoCopy: true}).NetworkLayer()
		if network == nil {
			return source, destination, false
		}
		source, _ = netip.AddrFromSlice(network.NetworkFlow().Src().Raw())
		destination, _ = netip.AddrFromSlice(network.NetworkFlow().Dst().Raw())
		return source, destination, source.IsValid() && destination.IsValid()
	}
	at := 12
	for range 3 {
		if len(data) < at+2 {
			return source, destination, false
		}
		switch binary.BigEndian.Uint16(data[at:]) {
		case 0x8100, 0x88a8, 0x9100:
			at += 4
			continue
		case 0x0800:
			if len(data) < at+22 {
				return source, destination, false
			}
			return netip.AddrFrom4([4]byte(data[at+14 : at+18])), netip.AddrFrom4([4]byte(data[at+18 : at+22])), true
		case 0x86dd:
			if len(data) < at+42 {
				return source, destination, false
			}
			return netip.AddrFrom16([16]byte(data[at+10 : at+26])), netip.AddrFrom16([16]byte(data[at+26 : at+42])), true
		}
		return source, destination, false
	}
	return source, destination, false
}
