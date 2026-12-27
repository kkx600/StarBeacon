// Package geoip 在本机查询 IPv4 归属地，数据来自 ip2region 的 xdb 文件，不访问任何外部服务。
package geoip

import (
	"cmp"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"sort"
	"strings"
)

const (
	headerSize  = 256
	vectorSize  = 256 * 256 * 8
	segmentSize = 14 // 起始地址、结束地址、长度、位置
	maxFileSize = 256 << 20
)

var ErrDatabase = errors.New("归属地库格式无效")

// Location 是一个地址段的归属地，未知的字段为空。Code 是 ISO 3166-1 两位国家代码。
type Location struct {
	Code     string `json:"code,omitempty"`
	Country  string `json:"country,omitempty"`
	Province string `json:"province,omitempty"`
	City     string `json:"city,omitempty"`
	ISP      string `json:"isp,omitempty"`
}

// Database 把全部内容放在内存中，可并发查询。
type Database struct{ data []byte }

// Open 读取并核对索引，之后的查询不会越界。
func Open(path string) (*Database, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() < headerSize+vectorSize+segmentSize || info.Size() > maxFileSize {
		return nil, ErrDatabase
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	d := &Database{data}
	return d, d.check()
}

func (d *Database) check() error {
	le := binary.LittleEndian
	version, policy := le.Uint16(d.data), le.Uint16(d.data[2:])
	// 第 3 版在文件头记录地址类型，更早的版本只有 IPv4。
	if version < 2 || version > 3 || policy != 1 || version == 3 && le.Uint16(d.data[16:]) != 4 {
		return ErrDatabase
	}
	size := uint64(len(d.data))
	for at := headerSize; at < headerSize+vectorSize; at += 8 {
		first, last := uint64(le.Uint32(d.data[at:])), uint64(le.Uint32(d.data[at+4:]))
		if first == 0 && last == 0 {
			continue
		}
		if first < headerSize+vectorSize || last < first || (last-first)%segmentSize != 0 || last > size {
			return ErrDatabase
		}
	}
	return nil
}

// Lookup 返回地址所在段的归属地。私有地址、IPv6 和没有登记的地址返回 false。
func (d *Database) Lookup(addr netip.Addr) (Location, bool) {
	addr = addr.Unmap()
	if d == nil || !addr.Is4() || !Public(addr) {
		return Location{}, false
	}
	raw := addr.As4()
	ip, le := binary.BigEndian.Uint32(raw[:]), binary.LittleEndian
	at := headerSize + (int(raw[0])*256+int(raw[1]))*8
	first, last := int(le.Uint32(d.data[at:])), int(le.Uint32(d.data[at+4:]))
	if first == 0 {
		return Location{}, false
	}
	// 末位指向最后一段的起点，跨越两个前缀的地址段在两个索引中都会出现。
	count := (last-first)/segmentSize + 1
	i := sort.Search(count, func(i int) bool {
		offset := first + i*segmentSize
		return offset+segmentSize > len(d.data) || le.Uint32(d.data[offset+4:]) >= ip
	})
	offset := first + i*segmentSize
	if i == count || offset+segmentSize > len(d.data) || le.Uint32(d.data[offset:]) > ip {
		return Location{}, false
	}
	length, start := int(le.Uint16(d.data[offset+8:])), int(le.Uint32(d.data[offset+10:]))
	if start < 0 || start+length > len(d.data) {
		return Location{}, false
	}
	return parse(string(d.data[start : start+length]))
}

// parse 解析“国家|省份|城市|运营商|代码”，0 表示未知。
func parse(region string) (Location, bool) {
	fields := strings.Split(region, "|")
	if len(fields) < 5 {
		return Location{}, false
	}
	for i, value := range fields {
		if value = strings.TrimSpace(value); value == "0" || value == "Reserved" {
			value = ""
		}
		fields[i] = value
	}
	out := Location{Country: fields[0], Province: fields[1], City: fields[2], ISP: fields[3], Code: strings.ToUpper(fields[4])}
	return out, cmp.Or(out.Country, out.Province, out.City, out.ISP) != ""
}

var reserved = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:db8::/32")}

// Public 判断地址是否可能出现在互联网上。
func Public(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	for _, prefix := range reserved {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}
