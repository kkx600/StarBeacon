package packetarchive

import (
	"bytes"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const maxFTPLine = 512
const maxFTPLinks = 32
const ftpDataWindow = 30 * time.Second

type ftpDataLink struct {
	destination netip.AddrPort
	initiator   netip.Addr
	vlan        string
	at          time.Time
}

type ftpProbe struct {
	lines     [2][]byte
	serverDir int
	greeted   bool
	rejected  bool
	pending   string
	active    netip.AddrPort
	links     []ftpDataLink
}

func (p *ftpProbe) consume(key flowKey, dir int, at time.Time, raw []byte) {
	for len(raw) > 0 && !p.rejected {
		end := bytes.IndexByte(raw, '\n')
		if end < 0 {
			end = len(raw)
		} else {
			end++
		}
		line := p.lines[dir]
		if len(line)+end > maxFTPLine {
			p.rejected = true
			return
		}
		line = append(line, raw[:end]...)
		raw = raw[end:]
		p.lines[dir] = line
		if line[len(line)-1] != '\n' {
			return
		}
		p.line(key, dir, at, strings.TrimSuffix(strings.TrimSuffix(string(line), "\n"), "\r"))
		p.lines[dir] = line[:0]
	}
}

func (p *ftpProbe) line(key flowKey, dir int, at time.Time, line string) {
	server, client := key.A.Addr(), key.B.Addr()
	if p.serverDir == 1 {
		server, client = client, server
	}
	if dir != p.serverDir {
		command, value, _ := strings.Cut(line, " ")
		command = strings.ToUpper(command)
		if command == "AUTH" || command == "PROT" {
			p.rejected = true
			return
		}
		if !p.greeted {
			return
		}
		switch command {
		case "PASV", "EPSV":
			p.pending = command
		case "PORT", "EPRT":
			p.pending = ""
			p.active = ftpEndpoint(value, command == "EPRT")
			if p.active.IsValid() && p.active.Addr() == client {
				p.pending = command
			}
		}
		return
	}
	if len(line) < 4 || line[3] != ' ' {
		return
	}
	code := line[:3]
	if !p.greeted {
		p.greeted = code == "220"
		return
	}
	link := ftpDataLink{vlan: key.VLAN, at: at}
	switch {
	case p.pending == "PASV" && code == "227":
		value, ok := ftpArgument(line)
		if ok {
			link.destination = ftpEndpoint(value, false)
		}
		link.initiator = client
	case p.pending == "EPSV" && code == "229":
		value, ok := ftpArgument(line)
		if ok {
			link.destination = netip.AddrPortFrom(server, ftpExtendedPort(value))
		}
		link.initiator = client
	case (p.pending == "PORT" || p.pending == "EPRT") && code == "200":
		link.destination, link.initiator = p.active, server
	default:
		if code[0] == '4' || code[0] == '5' {
			p.pending = ""
		}
		return
	}
	p.pending = ""
	if !link.destination.IsValid() || link.destination.Port() == 0 ||
		link.initiator == client && link.destination.Addr() != server {
		return
	}
	if len(p.links) == maxFTPLinks {
		p.rejected = true
		return
	}
	p.links = append(p.links, link)
}

func ftpArgument(line string) (string, bool) {
	_, rest, found := strings.Cut(line, "(")
	if !found {
		return "", false
	}
	value, _, found := strings.Cut(rest, ")")
	return value, found
}

func ftpExtendedFields(value string) []string {
	if len(value) < 5 || value[0] < 33 || value[0] > 126 {
		return nil
	}
	fields := strings.Split(value, value[:1])
	if len(fields) != 5 || fields[0] != "" || fields[4] != "" {
		return nil
	}
	return fields
}

func ftpExtendedPort(value string) uint16 {
	fields := ftpExtendedFields(value)
	if fields == nil || fields[1] != "" || fields[2] != "" {
		return 0
	}
	port, err := strconv.ParseUint(fields[3], 10, 16)
	if err != nil {
		return 0
	}
	return uint16(port)
}

func ftpEndpoint(value string, extended bool) netip.AddrPort {
	if extended {
		fields := ftpExtendedFields(value)
		if fields == nil {
			return netip.AddrPort{}
		}
		addr, err := netip.ParseAddr(fields[2])
		port, portErr := strconv.ParseUint(fields[3], 10, 16)
		if err != nil || portErr != nil || port == 0 || addr.Zone() != "" ||
			!(fields[1] == "1" && addr.Is4() || fields[1] == "2" && addr.Is6() && !addr.Is4In6()) {
			return netip.AddrPort{}
		}
		return netip.AddrPortFrom(addr, uint16(port))
	}
	parts := strings.Split(value, ",")
	if len(parts) != 6 {
		return netip.AddrPort{}
	}
	var values [6]byte
	for i, s := range parts {
		value, err := strconv.ParseUint(s, 10, 8)
		if err != nil {
			return netip.AddrPort{}
		}
		values[i] = byte(value)
	}
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte(values[:4])), uint16(values[4])<<8|uint16(values[5]))
}

// FTP 数据通道只在同 VLAN、同一对地址、同方向和有界时段内唯一匹配时可裁剪。
func bindFTPData(flows []retentionFlowState) {
	type dataTarget struct {
		destination netip.AddrPort
		initiator   netip.Addr
		vlan        string
	}
	candidates := make(map[dataTarget][]int)
	for i := range flows {
		f := &flows[i]
		if f.Transport != "tcp" || !f.synSeen || f.plain.ftp != nil {
			continue
		}
		src, dst := f.A, f.B
		if f.synDir == 1 {
			src, dst = dst, src
		}
		key := dataTarget{dst, src.Addr(), f.VLAN}
		candidates[key] = append(candidates[key], i)
	}
	matches := make([]int, len(flows))
	for i := range flows {
		f := &flows[i]
		p := f.plain.ftp
		if p == nil || p.rejected || !f.synSeen || f.directions[0].gap || f.directions[1].gap {
			continue
		}
		for _, link := range p.links {
			eligible := candidates[dataTarget{link.destination, link.initiator, link.vlan}]
			match := -1
			for _, index := range eligible {
				start := flows[index].synAt
				if start.Before(link.at) || start.Sub(link.at) > ftpDataWindow {
					continue
				}
				if match >= 0 {
					match = -1
					break
				}
				match = index
			}
			if match >= 0 {
				matches[match]++
			}
		}
	}
	for i, count := range matches {
		flows[i].ftpData = count == 1
	}
}
