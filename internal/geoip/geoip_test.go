package geoip

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

const shipped = "../../deploy/production/geoip/ip2region_v4.xdb"

func TestShippedDatabaseCoversKnownAddresses(t *testing.T) {
	d, err := Open(shipped)
	if err != nil {
		t.Fatal(err)
	}
	for address, want := range map[string]Location{"114.114.114.114": {Code: "CN", Country: "中国", Province: "江苏省"}, "8.8.8.8": {Code: "US"}, "::ffff:223.5.5.5": {Code: "CN", Province: "浙江省"}} {
		got, ok := d.Lookup(netip.MustParseAddr(address))
		if !ok || got.Code != want.Code || want.Country != "" && got.Country != want.Country || want.Province != "" && got.Province != want.Province {
			t.Errorf("%s 查询结果 %+v", address, got)
		}
	}
	for _, address := range []string{"192.168.1.1", "10.0.0.1", "127.0.0.1", "169.254.1.1", "224.0.0.1", "100.64.0.1", "198.51.100.8", "2408:8000::1"} {
		if got, ok := d.Lookup(netip.MustParseAddr(address)); ok {
			t.Errorf("%s 不应有归属地 %+v", address, got)
		}
	}
	// 每个 /16 的首尾地址都能定位到地址段，索引边界不会漏查。
	missing := 0
	for high := range 1 << 16 {
		for _, low := range []uint16{0, 0x7fff, 0xffff} {
			var raw [4]byte
			binary.BigEndian.PutUint16(raw[:], uint16(high))
			binary.BigEndian.PutUint16(raw[2:], low)
			if addr := netip.AddrFrom4(raw); Public(addr) {
				if _, ok := d.Lookup(addr); !ok {
					missing++
				}
			}
		}
	}
	if missing > 200 {
		t.Fatal("大量公网地址没有归属地", missing)
	}
}

func TestDamagedDatabaseIsRejected(t *testing.T) {
	raw, err := os.ReadFile(shipped)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func([]byte) []byte{
		"截断":     func(b []byte) []byte { return b[:4096] },
		"版本":     func(b []byte) []byte { b[0] = 9; return b },
		"IPv6 库": func(b []byte) []byte { b[16] = 6; return b },
		"索引越界":   func(b []byte) []byte { binary.LittleEndian.PutUint32(b[headerSize+8*300+4:], 1<<31); return b },
	} {
		path := filepath.Join(t.TempDir(), "damaged.xdb")
		if err := os.WriteFile(path, change(append([]byte{}, raw...)), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(path); err == nil {
			t.Error(name + "的归属地库被接受")
		}
	}
	if _, ok := (*Database)(nil).Lookup(netip.MustParseAddr("8.8.8.8")); ok {
		t.Fatal("未配置归属地库时返回了结果")
	}
}

func BenchmarkLookup(b *testing.B) {
	d, err := Open(shipped)
	if err != nil {
		b.Fatal(err)
	}
	addr := netip.MustParseAddr("114.114.114.114")
	for b.Loop() {
		d.Lookup(addr)
	}
}
