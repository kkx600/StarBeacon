package packetanalysis

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	browseTimeout     = 90 * time.Second
	maxBrowseFilter   = 2048
	maxBrowseRequest  = 8000
	maxBrowseReply    = 96 << 20
	maxBrowseString   = 1 << 20
	maxBrowseFields   = 20_000
	maxFollowBytes    = 4 << 20
	maxFollowPackets  = 4000
	MaxBrowsePageSize = 500
)

var (
	ErrBrowseClosed = errors.New("数据包解析会话已结束")
	ErrBrowseFrame  = errors.New("所选数据包不存在")
	ErrBrowseStream = errors.New("所选数据流不存在")
)

// FilterError 带有解析器对过滤表达式的说明。
type FilterError struct{ Detail string }

func (e *FilterError) Error() string { return "过滤表达式有误：" + e.Detail }

type BrowseRow struct {
	Number      int    `json:"number"`
	Time        string `json:"time"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Protocol    string `json:"protocol"`
	Length      int    `json:"length"`
	Info        string `json:"info"`
	// Problem 表示解析器标出的重传、乱序、复位等异常。
	Problem bool `json:"problem,omitempty"`
}

type BrowsePage struct {
	Items   []BrowseRow `json:"items"`
	Total   int         `json:"total"`
	Matched int         `json:"matched"`
	Bytes   int64       `json:"bytes"`
	// StartedAt 是首包时间，各行的 Time 为相对首包的秒数。
	StartedAt *time.Time `json:"started_at,omitempty"`
	// TLSKeys 是载入时用于解密的会话密钥条数。
	TLSKeys int           `json:"tls_keys"`
	Origin  *BrowseOrigin `json:"origin,omitempty"`
}

// BrowseField 是协议树的一个节点。Offset 和 Length 指向 Source 序号对应的字节，Filter 可直接用作过滤表达式。
type BrowseField struct {
	Label     string        `json:"label"`
	Name      string        `json:"name,omitempty"`
	Filter    string        `json:"filter,omitempty"`
	Offset    int           `json:"offset,omitempty"`
	Length    int           `json:"length,omitempty"`
	Source    int           `json:"source,omitempty"`
	Frame     int           `json:"frame,omitempty"`
	Severity  string        `json:"severity,omitempty"`
	Generated bool          `json:"generated,omitempty"`
	Children  []BrowseField `json:"children,omitempty"`
}

// BrowseSource 是一份可查看的字节：第一份为原始帧，其余为解析器重组、解压或解密的内容。
type BrowseSource struct {
	Name      string `json:"name"`
	Bytes     []byte `json:"bytes"`
	Truncated bool   `json:"truncated,omitempty"`
}

type BrowseStream struct {
	Protocol  string `json:"protocol"`
	Filter    string `json:"filter"`
	SubStream *int   `json:"sub_stream,omitempty"`
}

type BrowseFrame struct {
	Number        int            `json:"number"`
	Fields        []BrowseField  `json:"fields"`
	FieldsLimited bool           `json:"fields_limited,omitempty"`
	Sources       []BrowseSource `json:"sources"`
	Streams       []BrowseStream `json:"streams"`
}

type BrowseEndpoint struct {
	Address string `json:"address"`
	Port    string `json:"port"`
	Bytes   int64  `json:"bytes"`
}

type BrowseSegment struct {
	Number int    `json:"number"`
	Server bool   `json:"server"`
	Bytes  []byte `json:"bytes"`
	// Time 为相对首包的秒数，只在会话还原中提供。
	Time string `json:"time,omitempty"`
	// HTTP 只在会话还原中提供，此时一个分段是一条完整的报文。
	HTTP *HTTPMessage `json:"http,omitempty"`
}

type BrowseFollow struct {
	Client    BrowseEndpoint  `json:"client"`
	Server    BrowseEndpoint  `json:"server"`
	Segments  []BrowseSegment `json:"segments"`
	Truncated bool            `json:"truncated,omitempty"`
}

// BrowseSession 对应一个已载入原包的解析进程。解析器一次只处理一个请求，请求在此排队。
type BrowseSession struct {
	turn   chan struct{}
	stop   context.CancelFunc
	input  io.Writer
	output *replyReader
	exited chan struct{}
	last   int
	total  int
	start  *time.Time
	keys   int
	origin *BrowseOrigin
}

// Browse 启动解析进程并载入整份原包。返回后可反复查询，直到 Close。
// ports 指定解析器设置名称对应的端口，用于非标准端口上的已知协议。
func (r *Runner) Browse(ctx context.Context, input string, keys *os.File, ports map[string]uint16) (*BrowseSession, error) {
	if !r.CanBrowse() {
		return nil, ErrIsolation
	}
	select {
	case <-r.ready:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	run, stop := context.WithCancel(context.WithoutCancel(ctx))
	cmd, rules, err := r.command(run, input, keys, "browse")
	if err != nil {
		stop()
		return nil, err
	}
	defer rules.Close()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		stop()
		return nil, ErrNativeFailed
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		stop()
		return nil, ErrNativeFailed
	}
	if err := cmd.Start(); err != nil {
		stop()
		return nil, ErrIsolation
	}
	s := newBrowseSession(stdin, stdout, stop)
	go func() {
		<-run.Done()
		_ = cmd.Wait()
		close(s.exited)
	}()
	if err := s.load(ctx, keys != nil, ports); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func newBrowseSession(input io.Writer, output io.Reader, stop context.CancelFunc) *BrowseSession {
	return &BrowseSession{turn: make(chan struct{}, 1), stop: stop, input: input, output: &replyReader{source: bufio.NewReaderSize(output, 64<<10)}, exited: make(chan struct{})}
}

func (s *BrowseSession) load(ctx context.Context, keys bool, ports map[string]uint16) error {
	// 隔离环境没有网络，反查主机名只会等到超时。
	if err := s.call(ctx, "setconf", map[string]any{"name": "nameres.network_name", "value": "FALSE"}, nil); err != nil {
		return err
	}
	if keys {
		if err := s.call(ctx, "setconf", map[string]any{"name": "tls.keylog_file", "value": EvidenceKeyPath}, nil); err != nil {
			return err
		}
	}
	for name, port := range ports {
		// 解析器没有这项设置时按默认方式识别，不影响查看。
		err := s.call(ctx, "setconf", map[string]any{"name": name, "value": strconv.Itoa(int(port))}, nil)
		if fault := (*browseFault)(nil); err != nil && !errors.As(err, &fault) {
			return err
		}
	}
	var loaded struct {
		Err int `json:"err"`
	}
	if err := s.call(ctx, "load", map[string]any{"file": EvidencePath}, &loaded); err != nil {
		return err
	}
	if loaded.Err != 0 {
		return ErrCapture
	}
	var status struct {
		Frames int `json:"frames"`
	}
	if err := s.call(ctx, "status", nil, &status); err != nil {
		return err
	}
	s.total = status.Frames
	var first []struct {
		Columns []string `json:"c"`
	}
	if err := s.call(ctx, "frames", map[string]any{"column0": "frame.time_epoch:0", "limit": 1}, &first); err != nil {
		return err
	}
	if len(first) == 1 && len(first[0].Columns) == 1 {
		if at, err := captureTime(first[0].Columns[0]); err == nil {
			s.start = &at
		}
	}
	return nil
}

func (s *BrowseSession) Close() {
	s.stop()
	<-s.exited
}

type browseFault struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *browseFault) Error() string { return e.Message }

// call 发送一行请求并读取一行回复。超时或回复无法对应时会话不再可用。
func (s *BrowseSession) call(ctx context.Context, method string, params map[string]any, result any) error {
	select {
	case s.turn <- struct{}{}:
		defer func() { <-s.turn }()
	case <-ctx.Done():
		return ctx.Err()
	}
	return s.exchange(method, params, result)
}

func (s *BrowseSession) exchange(method string, params map[string]any, result any) error {
	if s.last < 0 {
		return ErrBrowseClosed
	}
	id := s.last + 1
	var line bytes.Buffer
	encoder := json.NewEncoder(&line)
	encoder.SetEscapeHTML(false)
	request := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
	if params != nil {
		request["params"] = params
	}
	if err := encoder.Encode(request); err != nil || line.Len() > maxBrowseRequest {
		return ErrDisplayFilter
	}
	s.last = -1
	timer := time.AfterFunc(browseTimeout, s.stop)
	defer timer.Stop()
	if _, err := s.input.Write(line.Bytes()); err != nil {
		s.stop()
		return ErrBrowseClosed
	}
	reply := struct {
		ID     int          `json:"id"`
		Result any          `json:"result"`
		Error  *browseFault `json:"error"`
	}{Result: result}
	s.output.left = maxBrowseReply
	raw, err := s.output.line()
	if err == nil {
		err = json.Unmarshal(raw, &reply)
	}
	if err != nil || reply.ID != id {
		s.stop()
		if errors.Is(err, ErrOutputLimit) {
			return err
		}
		return ErrBrowseClosed
	}
	s.last = id
	if reply.Error != nil {
		return reply.Error
	}
	return nil
}

func (s *BrowseSession) checkFilter(ctx context.Context, filter string) (string, error) {
	filter = strings.TrimSpace(filter)
	if filter == "" {
		return "", nil
	}
	if _, err := NativeArguments(filter); err != nil || len(filter) > maxBrowseFilter {
		return "", ErrDisplayFilter
	}
	err := s.call(ctx, "check", map[string]any{"filter": filter}, nil)
	if fault := (*browseFault)(nil); errors.As(err, &fault) {
		return "", &FilterError{strings.TrimPrefix(fault.Message, "Filter invalid - ")}
	}
	return filter, err
}

func (s *BrowseSession) measure(ctx context.Context, filter string) (matched int, size int64, err error) {
	var out struct {
		Frames int   `json:"frames"`
		Bytes  int64 `json:"bytes"`
	}
	params := map[string]any{"interval": 1 << 30}
	if filter != "" {
		params["filter"] = filter
	}
	err = s.call(ctx, "intervals", params, &out)
	return out.Frames, out.Bytes, err
}

func (s *BrowseSession) rows(ctx context.Context, filter string, skip, limit int) ([]BrowseRow, error) {
	params := map[string]any{"limit": limit}
	// 解析器只接受正整数，从头读取时不带 skip。
	if skip > 0 {
		params["skip"] = skip
	}
	if filter != "" {
		params["filter"] = filter
	}
	var frames []struct {
		Columns    []string `json:"c"`
		Number     int      `json:"num"`
		Background string   `json:"bg"`
	}
	if err := s.call(ctx, "frames", params, &frames); err != nil {
		return nil, err
	}
	out := make([]BrowseRow, 0, len(frames))
	for _, frame := range frames {
		if len(frame.Columns) != 7 {
			return nil, ErrNativeFailed
		}
		length, err := strconv.Atoi(frame.Columns[5])
		if err != nil {
			return nil, ErrNativeFailed
		}
		// 解析环境只配置了一条着色规则，有底色即为异常。
		out = append(out, BrowseRow{frame.Number, frame.Columns[1], frame.Columns[2], frame.Columns[3], frame.Columns[4], length, strings.TrimSpace(frame.Columns[6]), frame.Background != ""})
	}
	return out, nil
}

// Page 按过滤表达式返回一页数据包，顺序与捕获顺序一致。
func (s *BrowseSession) Page(ctx context.Context, filter string, skip, limit int) (BrowsePage, error) {
	page := BrowsePage{Items: []BrowseRow{}, Total: s.total, StartedAt: s.start, TLSKeys: s.keys, Origin: s.origin}
	if skip < 0 || limit < 1 || limit > MaxBrowsePageSize {
		return page, ErrDisplayFilter
	}
	filter, err := s.checkFilter(ctx, filter)
	if err != nil {
		return page, err
	}
	if page.Matched, page.Bytes, err = s.measure(ctx, filter); err != nil {
		return page, err
	}
	if skip < page.Matched {
		page.Items, err = s.rows(ctx, filter, skip, limit)
	}
	return page, err
}

type nativeField struct {
	Label     string        `json:"l"`
	Name      string        `json:"fn"`
	Filter    string        `json:"f"`
	Range     []int         `json:"h"`
	Source    int           `json:"ds"`
	Frame     int           `json:"fnum"`
	Severity  string        `json:"s"`
	Generated bool          `json:"g"`
	Children  []nativeField `json:"n"`
}

func browseFields(nodes []nativeField, left *int) []BrowseField {
	var out []BrowseField
	for _, node := range nodes {
		if *left <= 0 {
			break
		}
		*left--
		field := BrowseField{Label: node.Label, Name: node.Name, Filter: node.Filter, Source: node.Source, Frame: node.Frame, Severity: node.Severity, Generated: node.Generated}
		if len(node.Range) == 2 {
			field.Offset, field.Length = node.Range[0], node.Range[1]
		}
		field.Children = browseFields(node.Children, left)
		out = append(out, field)
	}
	return out
}

// Frame 返回一个数据包的完整协议树和全部字节来源。
func (s *BrowseSession) Frame(ctx context.Context, number int) (BrowseFrame, error) {
	var out BrowseFrame
	if number < 1 || number > s.total {
		return out, ErrBrowseFrame
	}
	var frame struct {
		Tree  []nativeField `json:"tree"`
		Bytes []byte        `json:"bytes"`
		More  []struct {
			Name  string `json:"name"`
			Bytes []byte `json:"bytes"`
		} `json:"ds"`
		Streams []BrowseStream `json:"followers"`
	}
	if err := s.call(ctx, "frame", map[string]any{"frame": number, "proto": true, "bytes": true}, &frame); err != nil {
		return out, err
	}
	left := maxBrowseFields
	out = BrowseFrame{Number: number, Fields: browseFields(frame.Tree, &left), Streams: frame.Streams, Sources: []BrowseSource{{Name: "Frame", Bytes: frame.Bytes}}}
	out.FieldsLimited = left <= 0
	for _, source := range frame.More {
		out.Sources = append(out.Sources, BrowseSource{Name: source.Name, Bytes: source.Bytes})
	}
	for i := range out.Sources {
		out.Sources[i].Truncated = len(out.Sources[i].Bytes) >= maxBrowseString/4*3
	}
	if out.Streams == nil {
		out.Streams = []BrowseStream{}
	}
	return out, nil
}

// Follow 按顺序拼出一条数据流的双向内容。内容较多时只取开头部分。
func (s *BrowseSession) Follow(ctx context.Context, stream BrowseStream) (BrowseFollow, error) {
	out := BrowseFollow{Segments: []BrowseSegment{}}
	filter, err := s.checkFilter(ctx, stream.Filter)
	if err != nil {
		return out, err
	}
	matched, size, err := s.measure(ctx, filter)
	if err != nil {
		return out, err
	}
	if filter == "" || matched == 0 {
		return out, ErrBrowseStream
	}
	if size > maxFollowBytes || matched > maxFollowPackets {
		rows, err := s.rows(ctx, filter, 0, maxFollowPackets)
		if err != nil {
			return out, err
		}
		through, total := 0, 0
		for _, row := range rows {
			if total += row.Length; through > 0 && total > maxFollowBytes {
				break
			}
			through = row.Number
		}
		filter = fmt.Sprintf("(%s) && frame.number <= %d", filter, through)
		out.Truncated = true
	}
	params := map[string]any{"follow": stream.Protocol, "filter": filter}
	if stream.SubStream != nil {
		params["sub_stream"] = *stream.SubStream
	}
	var reply struct {
		ServerHost  string `json:"shost"`
		ServerPort  string `json:"sport"`
		ServerBytes int64  `json:"sbytes"`
		ClientHost  string `json:"chost"`
		ClientPort  string `json:"cport"`
		ClientBytes int64  `json:"cbytes"`
		Payloads    []struct {
			Number int    `json:"n"`
			Data   []byte `json:"d"`
			Server int    `json:"s"`
		} `json:"payloads"`
	}
	err = s.call(ctx, "follow", params, &reply)
	if fault := (*browseFault)(nil); errors.As(err, &fault) {
		return out, ErrBrowseStream
	}
	if err != nil {
		return out, err
	}
	out.Client = BrowseEndpoint{reply.ClientHost, reply.ClientPort, reply.ClientBytes}
	out.Server = BrowseEndpoint{reply.ServerHost, reply.ServerPort, reply.ServerBytes}
	kept := 0
	for _, payload := range reply.Payloads {
		// 重组或解压后的内容可能远大于捕获字节，同样只保留开头。
		if kept += len(payload.Data); kept > maxFollowBytes {
			out.Truncated = true
			break
		}
		out.Segments = append(out.Segments, BrowseSegment{Number: payload.Number, Server: payload.Server == 1, Bytes: payload.Data})
	}
	return out, nil
}

// replyReader 每次读取一行回复，并截短过长的字符串。重组后的文件可达数十兆字节，完整内容应从会话导出中获取。
type replyReader struct {
	source *bufio.Reader
	left   int
}

func (r *replyReader) line() ([]byte, error) {
	var out []byte
	inside, escaped, keep, size := false, false, true, 0
	for {
		chunk, err := r.source.ReadSlice('\n')
		if r.left -= len(chunk); r.left < 0 {
			return nil, ErrOutputLimit
		}
		for _, c := range chunk {
			switch {
			case !inside:
				inside, size, keep = c == '"', 0, true
			case escaped:
				escaped = false
			case c == '"':
				inside, keep = false, true
			default:
				size++
				escaped, keep = c == '\\', size <= maxBrowseString
			}
			if keep {
				out = append(out, c)
			}
		}
		if err == nil {
			return out, nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
	}
}
