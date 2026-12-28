package packetanalysis

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"mime"
	"net/http/httputil"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// HTTPMessage 说明分段是一条 HTTP 报文。分段内容的前 Head 字节是起始行和头部，其余为正文，正文已去除分块并解压。
type HTTPMessage struct {
	Head int `json:"head"`
	// Body 为 none、complete、partial 或 missing，依次表示没有正文、完整、只抓到一部分、完全没有抓到。
	Body string `json:"body"`
	// Declared 是头部声明的正文长度，Captured 是实际抓到的长度，两者都按传输时的字节计算。
	Declared int64  `json:"declared,omitempty"`
	Captured int64  `json:"captured,omitempty"`
	Type     string `json:"type,omitempty"`
	Charset  string `json:"charset,omitempty"`
	Encoding string `json:"encoding,omitempty"`
	// Packed 表示正文没能解压，仍是压缩数据。Limited 表示解压后过长，只保留开头。
	Packed  bool `json:"packed,omitempty"`
	Limited bool `json:"limited,omitempty"`
	// Request 是响应对应的请求，无法确定时为空。
	Request string `json:"request,omitempty"`
	// intact 是正文中第一处漏抓之前的长度，之后的压缩数据无法接着解。
	intact int
}

const (
	maxHTTPLine    = 16 << 10
	maxHTTPHead    = 64 << 10
	maxHTTPDecoded = 2 * maxFollowBytes
)

var (
	httpRequestLine  = regexp.MustCompile(`^([A-Za-z][A-Za-z-]{1,19}) ([^\r\n]+) HTTP/\d\.\d\r?\n`)
	httpResponseLine = regexp.MustCompile(`^HTTP/\d\.\d (\d{3})(?: [^\r\n]*)?\r?\n`)
	httpChunk        = regexp.MustCompile(`^[0-9A-Fa-f]{1,16}[ \t]*(?:[;\r\n]|$)`)
	// 解析器在漏抓的位置插入的说明，不是通信内容。
	followGap = regexp.MustCompile(`^\[(\d+) bytes missing in capture file\]\x00?$`)
)

type httpPoint struct {
	at     int
	number int
}
type httpGap struct {
	at   int
	size int64
}

// httpSide 是一个方向上按顺序拼好的内容。
type httpSide struct {
	server bool
	data   []byte
	points []httpPoint
	gaps   []httpGap
	pos    int
	// budget 是整条会话还能解压出的字节数。
	budget *int
	// broken 表示出现过漏抓，请求与响应的先后对应不再可靠。
	broken bool
}

type httpRequest struct {
	number       int
	method, line string
}

// httpMessages 把数据流拆成逐条的请求和响应。解析器只还原完整的报文，抓取不完整的响应会连头部一起缺失，因此从数据流自行拆分。
func httpMessages(follow BrowseFollow) (BrowseFollow, bool) {
	budget := maxHTTPDecoded
	sides := [2]*httpSide{{budget: &budget}, {budget: &budget, server: true}}
	for _, segment := range follow.Segments {
		side := sides[0]
		if segment.Server {
			side = sides[1]
		}
		if gap := followGap.FindSubmatch(segment.Bytes); gap != nil {
			size, _ := strconv.ParseInt(string(gap[1]), 10, 64)
			side.gaps = append(side.gaps, httpGap{len(side.data), size})
			continue
		}
		if len(segment.Bytes) == 0 {
			continue
		}
		side.points = append(side.points, httpPoint{len(side.data), segment.Number})
		side.data = append(side.data, segment.Bytes...)
	}
	// 从连接中间开始抓取时，解析器可能把两端认反。
	if sides[0].starts(httpResponseLine) && !sides[0].starts(httpRequestLine) || sides[1].starts(httpRequestLine) && !sides[1].starts(httpResponseLine) {
		sides[0], sides[1] = sides[1], sides[0]
		sides[0].server, sides[1].server = false, true
		follow.Client, follow.Server = follow.Server, follow.Client
	}
	var requests []httpRequest
	out := sides[0].split(&requests)
	sides[1].broken = sides[0].broken
	out = append(out, sides[1].split(&requests)...)
	if !slices.ContainsFunc(out, func(item BrowseSegment) bool { return item.HTTP != nil }) {
		return follow, false
	}
	slices.SortStableFunc(out, func(a, b BrowseSegment) int { return cmp.Compare(a.Number, b.Number) })
	follow.Segments = out
	return follow, true
}

func (s *httpSide) starts(line *regexp.Regexp) bool {
	return slices.ContainsFunc(s.points, func(point httpPoint) bool { return line.Match(s.window(point.at)) })
}

func (s *httpSide) window(at int) []byte { return s.data[at:min(len(s.data), at+maxHTTPLine)] }

func (s *httpSide) number(at int) int {
	index, found := slices.BinarySearchFunc(s.points, at, func(point httpPoint, at int) int { return cmp.Compare(point.at, at) })
	if !found {
		index--
	}
	return s.points[max(0, index)].number
}

// resume 返回 from 之后第一个以报文开头起始的分段位置。
func (s *httpSide) resume(from int) int {
	for _, point := range s.points {
		if point.at >= from && s.begins(point.at) {
			return point.at
		}
	}
	return len(s.data)
}

func (s *httpSide) begins(at int) bool {
	window := s.window(at)
	return httpRequestLine.Match(window) || httpResponseLine.Match(window)
}

// gapAfter 返回 from 起第一处漏抓的位置，没有时为内容结尾。
func (s *httpSide) gapAfter(from int) int {
	for _, gap := range s.gaps {
		if gap.at >= from {
			return gap.at
		}
	}
	return len(s.data)
}

func (s *httpSide) split(requests *[]httpRequest) []BrowseSegment {
	var out []BrowseSegment
	for s.pos < len(s.data) {
		start := s.pos
		window := s.window(start)
		request, response := httpRequestLine.FindSubmatch(window), httpResponseLine.FindSubmatch(window)
		if request == nil && response == nil {
			// 抓取从报文中间开始，或前一条报文不完整。原样保留到下一条报文为止。
			s.pos, s.broken = s.resume(start+1), true
			out = append(out, BrowseSegment{Number: s.number(start), Server: s.server, Bytes: s.data[start:s.pos]})
			continue
		}
		size, complete := httpHead(s.data[start:min(s.gapAfter(start+1), start+maxHTTPHead)])
		head := s.data[start : start+size]
		s.pos += size
		header := httpHeader(head)
		message := HTTPMessage{Head: size, Body: "none", Encoding: strings.ToLower(header["content-encoding"])}
		message.Type, message.Charset = httpType(header["content-type"])
		number := s.number(start)
		none := false
		if request != nil {
			*requests = append(*requests, httpRequest{number, strings.ToUpper(string(request[1])), string(request[1]) + " " + string(request[2])})
		} else {
			status, _ := strconv.Atoi(string(response[1]))
			method := ""
			if status >= 200 || status == 101 {
				method, message.Request = s.answered(requests, number)
			}
			none = status < 200 || status == 204 || status == 304 || method == "HEAD" || method == "CONNECT" && status < 300
		}
		var body []byte
		if !complete {
			message.Body = "missing"
			s.broken = true
		} else if !none {
			body = s.body(header, response != nil, &message)
		}
		body = s.decode(body, &message)
		out = append(out, BrowseSegment{Number: number, Server: s.server, Bytes: slices.Concat(head, body), HTTP: &message})
	}
	return out
}

// answered 找出响应对应的请求。出现过漏抓时顺序不再可靠，只有唯一候选时才采用。
func (s *httpSide) answered(requests *[]httpRequest, number int) (method, line string) {
	count := 0
	for count < len(*requests) && (*requests)[count].number <= number {
		count++
	}
	if count == 0 {
		return "", ""
	}
	first := (*requests)[0]
	if s.broken && count > 1 {
		*requests = (*requests)[count:]
		return "", ""
	}
	*requests = (*requests)[1:]
	return first.method, first.line
}

func (s *httpSide) body(header map[string]string, response bool, message *HTTPMessage) []byte {
	if transfer := strings.ToLower(header["transfer-encoding"]); strings.Contains(transfer, "chunked") {
		return s.chunked(message)
	}
	declared, err := strconv.ParseInt(strings.TrimSpace(strings.Split(header["content-length"], ",")[0]), 10, 64)
	if err == nil && declared >= 0 {
		message.Declared = declared
		// HEAD 的响应声明长度但不带正文。没有抓到请求时，由紧接着的下一条响应判断。
		if declared == 0 || response && s.pos < len(s.data) && httpResponseLine.Match(s.window(s.pos)) {
			return nil
		}
		return s.take(declared, message)
	}
	if !response {
		return nil
	}
	// 没有声明长度的响应以连接关闭为结束。
	end := s.resume(s.pos)
	if end == s.pos {
		return nil
	}
	body := s.data[s.pos:end]
	message.intact = min(len(body), s.gapAfter(s.pos)-s.pos)
	s.pos = end
	return captured(body, message.intact == len(body), message)
}

// take 按声明的长度取正文，漏抓的字节计入长度但没有内容。
func (s *httpSide) take(remaining int64, message *HTTPMessage) []byte {
	start, whole := s.pos, true
	message.intact = s.gapAfter(start) - start
	for _, gap := range s.gaps {
		if gap.at < s.pos || remaining <= int64(gap.at-s.pos) {
			continue
		}
		remaining -= int64(gap.at-s.pos) + gap.size
		s.pos, whole = gap.at, false
		if remaining < 0 {
			// 漏抓的部分越过了这条报文的结尾，从下一条能识别的报文继续。
			s.broken, remaining = true, 0
			break
		}
	}
	count := min(remaining, int64(len(s.data)-s.pos))
	s.pos += int(count)
	if count < remaining {
		whole, s.broken = false, true
	}
	return captured(s.data[start:s.pos], whole, message)
}

func captured(body []byte, whole bool, message *HTTPMessage) []byte {
	message.Captured = int64(len(body))
	switch {
	case whole:
		message.Body = "complete"
	case len(body) == 0:
		message.Body = "missing"
	default:
		message.Body = "partial"
	}
	return body
}

func (s *httpSide) chunked(message *HTTPMessage) []byte {
	region := s.data[s.pos:s.gapAfter(s.pos)]
	source := bytes.NewReader(region)
	buffered := bufio.NewReader(source)
	body, err := io.ReadAll(httputil.NewChunkedReader(buffered))
	if err == nil {
		// 结尾分块之后是可选的附加头部和一个空行。
		for {
			line, lineErr := buffered.ReadSlice('\n')
			if lineErr != nil || len(bytes.TrimRight(line, "\r\n")) == 0 {
				break
			}
		}
	} else {
		s.broken = true
		if len(body) == 0 && len(region) > 0 && !httpChunk.Match(region[:min(len(region), 64)]) {
			// 声明了分块但内容不是分块格式，常见于伪装成 HTTP 的隧道。后续内容另成一段，不当作正文。
			return nil
		}
	}
	message.intact = len(body)
	s.pos += len(region) - source.Len() - buffered.Buffered()
	return captured(body, err == nil, message)
}

// decode 解开正文的压缩，抓取不完整时保留已经解出的部分。
func (s *httpSide) decode(body []byte, message *HTTPMessage) []byte {
	if len(body) == 0 || message.Encoding == "" {
		return body
	}
	names := strings.Split(message.Encoding, ",")
	out := body[:min(len(body), message.intact)]
	for _, name := range slices.Backward(names) {
		plain, limited, ok := decompress(strings.TrimSpace(name), out, *s.budget)
		if !ok {
			message.Packed = true
			return body
		}
		out, message.Limited = plain, message.Limited || limited
	}
	*s.budget -= len(out)
	return out
}

func decompress(name string, data []byte, limit int) (out []byte, limited, ok bool) {
	var reader io.Reader
	var err error
	switch name {
	case "", "identity":
		return data, false, true
	case "gzip", "x-gzip":
		reader, err = gzip.NewReader(bytes.NewReader(data))
	case "deflate":
		// 规范要求带 zlib 头，部分服务端直接发送原始压缩数据。
		if reader, err = zlib.NewReader(bytes.NewReader(data)); err != nil {
			reader, err = flate.NewReader(bytes.NewReader(data)), nil
		}
	case "br":
		reader = brotli.NewReader(bytes.NewReader(data))
	case "zstd":
		var decoder *zstd.Decoder
		decoder, err = zstd.NewReader(bytes.NewReader(data), zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true), zstd.WithDecoderMaxWindow(8<<20))
		if err == nil {
			defer decoder.Close()
			reader = decoder
		}
	default:
		return nil, false, false
	}
	if err != nil {
		return nil, false, false
	}
	var buffer bytes.Buffer
	_, err = io.Copy(&buffer, io.LimitReader(reader, int64(limit)+1))
	if buffer.Len() > limit {
		return buffer.Bytes()[:limit], true, true
	}
	if err != nil && buffer.Len() == 0 {
		return nil, false, false
	}
	return buffer.Bytes(), false, true
}

// httpHead 返回头部长度，包含结尾的空行。没有找到空行时返回全部内容。
func httpHead(data []byte) (size int, complete bool) {
	for at := 0; at < len(data); {
		end := bytes.IndexByte(data[at:], '\n')
		if end < 0 {
			break
		}
		line := bytes.TrimSuffix(data[at:at+end], []byte("\r"))
		at += end + 1
		if len(line) == 0 {
			return at, true
		}
	}
	return len(data), false
}

// httpHeader 宽松地读取头部，攻击流量的头部经常不合规范。同名头部用逗号连接。
func httpHeader(head []byte) map[string]string {
	out := map[string]string{}
	lines := strings.Split(string(head), "\n")
	for _, line := range lines[1:] {
		name, value, found := strings.Cut(strings.TrimRight(line, "\r"), ":")
		if !found {
			continue
		}
		name, value = strings.ToLower(strings.TrimSpace(name)), strings.TrimSpace(value)
		if previous, exists := out[name]; exists {
			value = previous + ", " + value
		}
		out[name] = value
	}
	return out
}

func httpType(value string) (kind, charset string) {
	kind, params, err := mime.ParseMediaType(value)
	if err != nil {
		kind, _, _ = strings.Cut(value, ";")
		kind = strings.ToLower(strings.TrimSpace(kind))
	}
	return kind, strings.ToLower(params["charset"])
}
