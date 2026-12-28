// Package rulematch 解析一条 Suricata 规则，并在告警携带的内容中找出每个条件对应的位置，用于说明规则为什么命中。
// 只用于展示：引擎对缓冲区做过规范化，找不到位置不代表条件没有成立。
package rulematch

import (
	"bytes"
	"encoding/hex"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/kkx600/StarBeacon/internal/rulegen"
)

const (
	KindContent = "content"
	KindPattern = "pcre"
	KindAddress = "address"
	KindPort    = "port"
	KindFlags   = "flags"

	PlacePayload = "payload"
	PlacePacket  = "packet"

	maxRanges       = 20
	maxPatternInput = 64 << 10
)

type Range struct {
	Offset int `json:"offset"`
	Length int `json:"length"`
}

// Condition 是规则的一个条件及其位置。Text 为条件原文，不可打印字节写成 |xx|。
type Condition struct {
	Kind    string `json:"kind"`
	Text    string `json:"text"`
	Buffer  string `json:"buffer,omitempty"`
	Negated bool   `json:"negated,omitempty"`
	// Matched 是地址条件命中的具体网段。
	Matched string  `json:"matched,omitempty"`
	Place   string  `json:"place"`
	Ranges  []Range `json:"ranges"`

	nocase bool
	limits map[string]int
}

// Limit 是不对应具体字节的限定，例如连接方向和计数阈值。
type Limit struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type Rule struct {
	Limits     []Limit
	Confidence string
	UpdatedAt  string

	both                                          bool
	source, sourcePort, destination, destinedPort string
	conditions                                    []Condition
}

var ruleHead = regexp.MustCompile(`^\S+\s+\S+\s+(\[[^\]]*\]|\S+)\s+(\[[^\]]*\]|\S+)\s+(->|<>|=>)\s+(\[[^\]]*\]|\S+)\s+(\[[^\]]*\]|\S+)$`)

// 旧式关键词写在内容之后，说明前一个内容所在的缓冲区。
var legacyBuffers = map[string]string{
	"http_uri": "http.uri", "http_raw_uri": "http.uri.raw", "http_method": "http.method", "http_header": "http.header", "http_raw_header": "http.header.raw",
	"http_cookie": "http.cookie", "http_user_agent": "http.user_agent", "http_host": "http.host", "http_client_body": "http.request_body",
	"http_server_body": "http.response_body", "http_stat_code": "http.stat_code", "http_stat_msg": "http.stat_msg", "file_data": "file.data",
}

var (
	bufferKeyword = regexp.MustCompile(`^[a-z0-9_-]+\.[a-z0-9_.-]+$`)
	quotedValue   = regexp.MustCompile(`(?s)^(!?)\s*"(.*)"$`)
	limitKeywords = []string{"flow", "threshold", "detection_filter", "dsize", "flowbits", "xbits", "app-layer-event", "itype"}
	placeKeywords = []string{"depth", "offset", "distance", "within"}
)

func Parse(text string) (Rule, bool) {
	open := strings.IndexByte(text, '(')
	head := ruleHead.FindStringSubmatch(strings.TrimSpace(text[:max(0, open)]))
	options, err := rulegen.OrderedRuleOptions(text)
	if head == nil || err != nil {
		return Rule{}, false
	}
	out := Rule{Limits: []Limit{}, source: head[1], sourcePort: head[2], both: head[3] == "<>", destination: head[4], destinedPort: head[5]}
	buffer, last := "", -1
	for _, option := range options {
		name, value := option.Key, option.Value
		switch {
		case name == "content" || name == "uricontent" || name == "pcre":
			quoted := quotedValue.FindStringSubmatch(value)
			if quoted == nil {
				continue
			}
			condition := Condition{Kind: KindContent, Text: quoted[2], Buffer: buffer, Negated: quoted[1] == "!", limits: map[string]int{}}
			if name == "pcre" {
				condition.Kind = KindPattern
			} else if name == "uricontent" {
				condition.Buffer = "http.uri"
			}
			last = len(out.conditions)
			out.conditions = append(out.conditions, condition)
		case legacyBuffers[name] != "":
			if last >= 0 && buffer == "" {
				out.conditions[last].Buffer = legacyBuffers[name]
			}
		case name == "pkt_data":
			buffer = ""
		case value == "" && bufferKeyword.MatchString(name):
			buffer = name
		case name == "nocase":
			if last >= 0 {
				out.conditions[last].nocase = true
			}
		case slices.Contains(placeKeywords, name):
			if number, err := strconv.Atoi(value); last >= 0 && err == nil {
				out.conditions[last].limits[name] = number
			}
		case name == "flags":
			out.conditions = append(out.conditions, Condition{Kind: KindFlags, Text: value})
		case slices.Contains(limitKeywords, name):
			out.Limits = append(out.Limits, Limit{name, value})
		case name == "metadata":
			for item := range strings.SplitSeq(value, ",") {
				key, content, _ := strings.Cut(strings.TrimSpace(item), " ")
				switch key {
				case "confidence":
					out.Confidence = strings.TrimSpace(content)
				case "updated_at":
					out.UpdatedAt = strings.ReplaceAll(strings.TrimSpace(content), "_", "-")
				}
			}
		}
	}
	return out, true
}

// Evidence 是可供定位的内容。应用载荷优先，没有时在数据包中查找。
type Evidence struct {
	Payload, Packet     []byte
	Source, Destination string
}

// Locate 返回每个条件的位置，顺序固定：地址、端口，然后按规则中的先后排列其余条件。
func (r Rule) Locate(evidence Evidence) []Condition {
	out := []Condition{}
	layout := frame(evidence.Packet)
	flow := map[string]string{"source": evidence.Source, "destination": evidence.Destination}
	other := map[string]string{"source": "destination", "destination": "source"}
	for _, side := range []struct{ name, list string }{{"source", r.source}, {"destination", r.destination}} {
		if !specific(side.list) {
			continue
		}
		// 双向规则的两侧都可能与告警的来源对应。
		actual := side.name
		if r.both && network(side.list, flow[actual]) == "" {
			actual = other[actual]
		}
		item := Condition{Kind: KindAddress, Text: side.list, Buffer: actual, Place: PlacePacket, Matched: network(side.list, flow[actual]), Ranges: []Range{}}
		if item.Matched != "" {
			item.Text = item.Matched
			if at, ok := layout[actual]; ok {
				item.Ranges = []Range{at}
			}
		}
		out = append(out, item)
	}
	for _, side := range []struct{ name, port string }{{"source", r.sourcePort}, {"destination", r.destinedPort}} {
		if specific(side.port) {
			out = append(out, Condition{Kind: KindPort, Text: side.port, Buffer: side.name, Place: PlacePacket, Ranges: layout.at(side.name + "_port")})
		}
	}
	data, place := evidence.Payload, PlacePayload
	if len(data) == 0 {
		data, place = evidence.Packet, PlacePacket
	}
	var parts map[string]Range
	if place == PlacePayload {
		parts = httpParts(data)
	}
	previous := 0
	for _, condition := range r.conditions {
		condition.Place, condition.Ranges = place, []Range{}
		switch {
		case condition.Kind == KindFlags:
			condition.Place, condition.Ranges = PlacePacket, layout.at("flags")
			out = append(out, condition)
			continue
		case condition.Negated || len(data) == 0:
		case condition.Kind == KindPattern:
			condition.Ranges = condition.pattern(data, parts)
		default:
			condition.Ranges = condition.content(data, parts, previous)
		}
		if len(condition.Ranges) > 0 {
			previous = condition.Ranges[0].Offset + condition.Ranges[0].Length
		}
		out = append(out, condition)
	}
	return out
}

// Hits 是在应用内容中找到位置的条件数量，用于比较哪一段内容与规则最吻合。
func Hits(conditions []Condition) (count int) {
	for _, item := range conditions {
		if item.Place == PlacePayload && len(item.Ranges) > 0 {
			count++
		}
	}
	return count
}

func specific(value string) bool { return value != "any" && !strings.Contains(value, "$") }

// network 返回地址列表中包含该地址的条目，变量和排除项不参与。
func network(list, address string) string {
	target, err := netip.ParseAddr(address)
	if err != nil {
		return ""
	}
	target = target.Unmap()
	for item := range strings.SplitSeq(strings.NewReplacer("[", "", "]", "", " ", "", "\t", "").Replace(list), ",") {
		if prefix, err := netip.ParsePrefix(item); err == nil && prefix.Contains(target) {
			return item
		}
		if single, err := netip.ParseAddr(item); err == nil && single.Unmap() == target {
			return item
		}
	}
	return ""
}

type positions map[string]Range

func (p positions) at(name string) []Range {
	if found, ok := p[name]; ok {
		return []Range{found}
	}
	return []Range{}
}

// frame 返回数据包中地址、端口和 TCP 标志的位置。
func frame(data []byte) positions {
	out := positions{}
	if len(data) == 0 {
		return out
	}
	offset := 0
	for _, layer := range gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.DecodeOptions{NoCopy: true}).Layers() {
		switch layer.(type) {
		case *layers.IPv4:
			out["source"], out["destination"] = Range{offset + 12, 4}, Range{offset + 16, 4}
		case *layers.IPv6:
			out["source"], out["destination"] = Range{offset + 8, 16}, Range{offset + 24, 16}
		case *layers.TCP, *layers.UDP:
			out["source_port"], out["destination_port"] = Range{offset, 2}, Range{offset + 2, 2}
			if _, tcp := layer.(*layers.TCP); tcp {
				out["flags"] = Range{offset + 13, 1}
			}
		}
		offset += len(layer.LayerContents())
	}
	return out
}

// wildcard 表示该位置可以是任意字节。
const wildcard = -1

// contentBytes 把 content 写法转为字节。
func contentBytes(text string) []int {
	var out []int
	push := func(value string) {
		for _, b := range []byte(value) {
			out = append(out, int(b))
		}
	}
	for index, section := range splitHex(text) {
		if index%2 == 1 {
			digits := strings.Map(func(r rune) rune {
				if r < utf8.RuneSelf && strings.ContainsRune("0123456789abcdefABCDEF", r) {
					return r
				}
				return -1
			}, section)
			raw, _ := hex.DecodeString(digits[:len(digits)/2*2])
			push(string(raw))
			continue
		}
		plain := make([]byte, 0, len(section))
		for i := 0; i < len(section); i++ {
			if section[i] == '\\' && i+1 < len(section) {
				i++
			}
			plain = append(plain, section[i])
		}
		push(string(plain))
	}
	return out
}

// splitHex 以未转义的竖线切分，奇数段为十六进制。
func splitHex(text string) []string {
	var out []string
	start := 0
	for i := 0; i < len(text); i++ {
		if text[i] == '\\' && len(out)%2 == 0 {
			i++
		} else if text[i] == '|' {
			out = append(out, text[start:i])
			start = i + 1
		}
	}
	return append(out, text[start:])
}

func lower(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + 'a' - 'A'
	}
	return b
}

// occurrences 在 [from,to) 内查找，最多返回 limit 处。
func occurrences(data []byte, pattern []int, nocase bool, from, to, limit int) []int {
	from, to = max(0, from), min(to, len(data))
	var out []int
	if len(pattern) == 0 || from >= to {
		return out
	}
	plain := !nocase && !slices.Contains(pattern, wildcard)
	first := byte(max(0, pattern[0]))
	for at := from; at+len(pattern) <= to && len(out) < limit; at++ {
		if plain {
			next := bytes.IndexByte(data[at:to], first)
			if next < 0 {
				break
			}
			if at += next; at+len(pattern) > to {
				break
			}
		}
		matched := true
		for i, want := range pattern {
			b := data[at+i]
			if want != wildcard && byte(want) != b && (!nocase || lower(byte(want)) != lower(b)) {
				matched = false
				break
			}
		}
		if matched {
			out = append(out, at)
		}
	}
	return out
}

func ranges(offsets []int, length int) []Range {
	out := make([]Range, 0, len(offsets))
	for _, offset := range offsets {
		out = append(out, Range{offset, length})
	}
	return out
}

func (c Condition) content(data []byte, parts map[string]Range, previous int) []Range {
	pattern := contentBytes(c.Text)
	if len(pattern) == 0 {
		return []Range{}
	}
	if c.Buffer == "" {
		// 没有指定缓冲区的内容按规则给出的位置限定查找，限定对不上时再在全部载荷里找。
		distance, near := c.limits["distance"]
		span, bounded := c.limits["within"]
		from := previous + distance
		if !near && !bounded {
			from = c.limits["offset"]
			span, bounded = c.limits["depth"]
		}
		to := len(data)
		if bounded {
			to = from + span
		}
		if exact := occurrences(data, pattern, c.nocase, from, to, 1); len(exact) > 0 {
			return ranges(exact, len(pattern))
		}
		return ranges(occurrences(data, pattern, c.nocase, 0, len(data), maxRanges), len(pattern))
	}
	from, to := section(parts, c.Buffer, len(data))
	nocase := c.nocase
	switch {
	case c.Buffer == "http.header_names":
		// 该缓冲区只有头部名称，原文里名称后面跟的是冒号。
		nocase = true
		if size := len(pattern); size > 2 && pattern[size-2] == '\r' && pattern[size-1] == '\n' {
			pattern = append(pattern[:size-2], ':')
		}
	case c.Buffer == "http.host":
		nocase = true
	case strings.HasPrefix(c.Buffer, "dns."):
		for i, b := range pattern {
			if b == '.' {
				pattern[i] = wildcard
			}
		}
	}
	found := occurrences(data, pattern, nocase, from, to, maxRanges)
	// dotprefix 会在缓冲区前补一个点，域名正好相等时原文没有这个点。
	if len(found) == 0 && strings.HasPrefix(c.Text, ".") {
		pattern = pattern[1:]
		found = occurrences(data, pattern, nocase, from, to, maxRanges)
	}
	return ranges(found, len(pattern))
}

func section(parts map[string]Range, name string, size int) (from, to int) {
	if part, ok := parts[name]; ok {
		return part.Offset, part.Offset + part.Length
	}
	return 0, size
}

var expression = regexp.MustCompile(`(?s)^/(.*)/([A-Za-z]*)$`)

func (c Condition) pattern(data []byte, parts map[string]Range) []Range {
	out := []Range{}
	match := expression.FindStringSubmatch(c.Text)
	if match == nil {
		return out
	}
	flags := ""
	for _, flag := range "ims" {
		if strings.ContainsRune(match[2], flag) {
			flags += string(flag)
		}
	}
	if flags != "" {
		flags = "(?" + flags + ")"
	}
	// 前后查找和反向引用等写法不支持，此时只展示条件原文。
	compiled, err := regexp.Compile(flags + match[1])
	if err != nil {
		return out
	}
	from, to := section(parts, c.Buffer, len(data))
	window := data[from:min(to, from+maxPatternInput)]
	// 每个字节对应一个字符，表达式中的 \xff 才能与原始字节相符。
	text := make([]rune, len(window))
	for i, b := range window {
		text[i] = rune(b)
	}
	wide := string(text)
	at, seen := 0, 0
	for _, found := range compiled.FindAllStringIndex(wide, maxRanges) {
		seen += utf8.RuneCountInString(wide[at:found[0]])
		length := utf8.RuneCountInString(wide[found[0]:found[1]])
		if length > 0 {
			out = append(out, Range{from + seen, length})
		}
		at, seen = found[1], seen+length
	}
	return out
}

var (
	httpLine    = regexp.MustCompile(`^(?:([A-Z]{3,12}) (\S+) HTTP/1\.[01]|HTTP/1\.[01] (\d{3}) ?([^\r\n]*))\r\n`)
	httpBuffers = map[string]string{
		"host": "http.host", "user-agent": "http.user_agent", "cookie": "http.cookie", "set-cookie": "http.cookie", "referer": "http.referer",
		"accept": "http.accept", "content-type": "http.content_type", "content-length": "http.content_len", "connection": "http.connection",
		"server": "http.server", "location": "http.location",
	}
)

// httpParts 返回 HTTP/1 报文各部分的字节范围。内容不是从报文开头导出时返回空。
func httpParts(data []byte) map[string]Range {
	head := data[:min(len(data), 64<<10)]
	line := httpLine.FindSubmatchIndex(head)
	if line == nil {
		return nil
	}
	parts := map[string]Range{"http.request_line": {0, line[1] - 2}}
	group := func(n int) Range { return Range{line[2*n], line[2*n+1] - line[2*n]} }
	if line[2] >= 0 {
		parts["http.method"], parts["http.uri"], parts["http.uri.raw"] = group(1), group(2), group(2)
	} else {
		parts["http.stat_code"], parts["http.stat_msg"] = group(3), group(4)
	}
	end := len(head)
	if gap := bytes.Index(head, []byte("\r\n\r\n")); gap >= 0 {
		end = gap + 2
		for _, name := range []string{"http.request_body", "http.response_body", "file.data"} {
			parts[name] = Range{gap + 4, len(data) - gap - 4}
		}
	}
	for _, name := range []string{"http.header", "http.header.raw", "http.header_names"} {
		parts[name] = Range{line[1] - 2, max(0, end-line[1]+2)}
	}
	offset := line[1]
	for _, header := range bytes.Split(head[min(offset, end):end], []byte("\r\n")) {
		if colon := bytes.IndexByte(header, ':'); colon >= 0 {
			name := httpBuffers[strings.ToLower(string(header[:colon]))]
			if _, exists := parts[name]; name != "" && !exists {
				parts[name] = Range{offset + colon + 1, len(header) - colon - 1}
			}
		}
		offset += len(header) + 2
	}
	return parts
}
