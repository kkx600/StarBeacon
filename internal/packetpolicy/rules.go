package packetpolicy

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// 规则对匹配会话的处理方式。
const (
	KeepAll      = "all"
	KeepPrefix   = "prefix"
	KeepMetadata = "metadata"
	// KeepNone 在抓包时就不写入磁盘。这些会话命中告警也没有原包，因此只能按网段和端口匹配。
	KeepNone = "none"

	maxRules = 32
	// 一份策略内所有规则合计的网段数和端口数上限。
	maxRuleItems = 128
)

// RuleProtocols 是封段时能够识别的会话协议。
var RuleProtocols = []string{"tcp", "udp", "http", "tls", "quic", "ssh", "smb", "ftp-data", "nfs"}

// Rule 单独规定一部分会话保留多少，优先于留存策略。各条件须同时满足，留空表示不限。
// 告警命中的会话以及保护、观察网段不受规则影响。
type Rule struct {
	// Networks 和 Ports 匹配会话的任意一端。
	Networks  []netip.Prefix `json:"networks,omitempty"`
	Ports     []string       `json:"ports,omitempty"`
	Protocols []string       `json:"protocols,omitempty"`
	Keep      string         `json:"keep"`
	// Bytes 是每个方向保留的报文字节数，只用于 KeepPrefix。
	Bytes int `json:"bytes,omitempty"`
}

func portRange(value string) (low, high uint16, ok bool) {
	first, last, span := strings.Cut(value, "-")
	if !span {
		last = first
	}
	a, err := strconv.ParseUint(first, 10, 16)
	b, other := strconv.ParseUint(last, 10, 16)
	ok = err == nil && other == nil && a >= 1 && a <= b && (!span && strconv.FormatUint(a, 10) == value || span && a < b && strconv.FormatUint(a, 10)+"-"+strconv.FormatUint(b, 10) == value)
	return uint16(a), uint16(b), ok
}

func validPrefixes(list []netip.Prefix, limit int) bool {
	seen := make(map[netip.Prefix]bool, len(list))
	for _, prefix := range list {
		if !prefix.IsValid() || prefix.Addr().Is4In6() || prefix.Masked() != prefix || seen[prefix] {
			return false
		}
		seen[prefix] = true
	}
	return len(list) <= limit
}

func (r Rule) valid() bool {
	if !validPrefixes(r.Networks, maxRuleItems) || len(r.Ports) > maxRuleItems || len(r.Protocols) > len(RuleProtocols) ||
		len(r.Networks)+len(r.Ports)+len(r.Protocols) == 0 {
		return false
	}
	for i, port := range r.Ports {
		if _, _, ok := portRange(port); !ok || slices.Contains(r.Ports[:i], port) {
			return false
		}
	}
	for i, protocol := range r.Protocols {
		if !slices.Contains(RuleProtocols, protocol) || slices.Contains(r.Protocols[:i], protocol) {
			return false
		}
	}
	switch r.Keep {
	case KeepPrefix:
		return r.Bytes >= 1<<10 && r.Bytes <= 64<<20
	case KeepNone:
		return r.Bytes == 0 && len(r.Protocols) == 0
	case KeepAll, KeepMetadata:
		return r.Bytes == 0
	}
	return false
}

func validRules(rules []Rule) bool {
	networks, ports := 0, 0
	for _, rule := range rules {
		if !rule.valid() {
			return false
		}
		networks += len(rule.Networks)
		ports += len(rule.Ports)
	}
	return len(rules) <= maxRules && networks <= maxRuleItems && ports <= maxRuleItems
}

func (r Rule) equal(other Rule) bool {
	return r.Keep == other.Keep && r.Bytes == other.Bytes && slices.Equal(r.Networks, other.Networks) && slices.Equal(r.Ports, other.Ports) && slices.Equal(r.Protocols, other.Protocols)
}

// endpoints 只核对网段和端口。
func (r Rule) endpoints(a, b netip.AddrPort) bool {
	return (len(r.Networks) == 0 || slices.ContainsFunc(r.Networks, func(p netip.Prefix) bool { return p.Contains(a.Addr()) || p.Contains(b.Addr()) })) &&
		(len(r.Ports) == 0 || slices.ContainsFunc(r.Ports, func(value string) bool {
			low, high, _ := portRange(value)
			return a.Port() >= low && a.Port() <= high || b.Port() >= low && b.Port() <= high
		}))
}

// Match 按顺序返回第一条匹配的规则。transport 为 tcp 或 udp，protocol 是识别出的协议。
func (p Policy) Match(a, b netip.AddrPort, transport, protocol string) *Rule {
	for i := range p.Rules {
		rule := &p.Rules[i]
		if rule.endpoints(a, b) && (len(rule.Protocols) == 0 || slices.Contains(rule.Protocols, protocol) || slices.Contains(rule.Protocols, transport)) {
			return rule
		}
	}
	return nil
}

// Skips 判断抓包时能否直接丢弃。此时还不知道协议，前面的规则只要可能匹配就先写入，封段时再决定。
func (p Policy) Skips(a, b netip.AddrPort) bool {
	for i := range p.Rules {
		if p.Rules[i].endpoints(a, b) {
			return p.Rules[i].Keep == KeepNone && !p.Listed(a.Addr(), b.Addr())
		}
	}
	return false
}

// SkipsAny 表示存在抓包时丢弃的规则。
func (p Policy) SkipsAny() bool {
	return slices.ContainsFunc(p.Rules, func(r Rule) bool { return r.Keep == KeepNone })
}

// Listed 判断会话的任意一端是否在保护或观察网段内。
func (p Policy) Listed(a, b netip.Addr) bool {
	for _, list := range [][]netip.Prefix{p.Protect, p.Observe} {
		for _, prefix := range list {
			if prefix.Contains(a) || prefix.Contains(b) {
				return true
			}
		}
	}
	return false
}
