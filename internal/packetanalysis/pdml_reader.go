package packetanalysis

import (
	"bufio"
	"bytes"
	"io"
	"strconv"
	"unicode/utf8"
)

type pdmlToken uint8

const (
	pdmlEnd pdmlToken = iota
	pdmlOpen
	pdmlClose
	pdmlInstruction
	pdmlComment
)

// 只保留展示和取证需要的属性，其余属性照常检查语法后丢弃。
const (
	attributeName = iota
	attributeShow
	attributeShowName
	attributePosition
	attributeSize
	attributeValue
	attributeIgnored
	attributeKinds
)

// pdmlReader 读取解析器输出的固定子集：声明、注释、标签和双引号属性，其余语法一律拒绝。
// 每个报文的协议树约 32 KB，通用 XML 解码器会成为离线解析的瓶颈。
// 属性在读取时截短：重组数据的十六进制可达数十 MiB，展示只需要开头部分。
type pdmlReader struct {
	source     *bufio.Reader
	total      *io.LimitedReader
	packet     int64
	names      map[string]string
	element    string
	attributes [attributeKinds][]byte
	selfClosed bool
	exceeded   bool
	scratch    []byte
}

func newPDMLReader(source io.Reader, maxBytes int64) *pdmlReader {
	total := &io.LimitedReader{R: source, N: maxBytes + 1}
	return &pdmlReader{source: bufio.NewReaderSize(total, 256<<10), total: total, packet: MaxPacketPDMLBytes, names: map[string]string{}}
}

func (r *pdmlReader) fail() error {
	if r.total.N <= 0 {
		r.exceeded = true
	}
	return ErrPDMLFormat
}

// keep 计入当前报文驻留内存的字节，超出单包上限即停止。
func (r *pdmlReader) keep(n int) error {
	if r.packet -= int64(n); r.packet <= 0 {
		r.exceeded = true
		return ErrOutputLimit
	}
	return nil
}

func isPDMLSpace(c byte) bool { return c == ' ' || c == '\n' || c == '\t' || c == '\r' }

func (r *pdmlReader) skipSpace() (byte, error) {
	for {
		c, err := r.source.ReadByte()
		if err != nil || !isPDMLSpace(c) {
			return c, err
		}
	}
}

// name 从 first 开始读取标签或属性名，返回名称及其后的第一个字节。名称复用同一份字符串。
func (r *pdmlReader) name(first byte) (string, byte, error) {
	r.scratch = r.scratch[:0]
	for c := first; ; {
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_'
		if !letter && (len(r.scratch) == 0 || !(c >= '0' && c <= '9' || c == '.' || c == '-')) {
			if len(r.scratch) == 0 {
				return "", c, r.fail()
			}
			return r.intern(r.scratch), c, nil
		}
		if len(r.scratch) == 64 {
			return "", c, ErrPDMLFormat
		}
		r.scratch = append(r.scratch, c)
		var err error
		if c, err = r.source.ReadByte(); err != nil {
			return "", c, r.fail()
		}
	}
}

func (r *pdmlReader) intern(value []byte) string {
	if known, ok := r.names[string(value)]; ok {
		return known
	}
	text := string(value)
	if len(r.names) < 16384 {
		r.names[text] = text
	}
	return text
}

func (r *pdmlReader) next() (pdmlToken, error) {
	if r.selfClosed {
		r.selfClosed = false
		return pdmlClose, nil
	}
	c, err := r.skipSpace()
	if err != nil {
		if r.total.N <= 0 {
			return pdmlEnd, r.fail()
		}
		return pdmlEnd, nil
	}
	if c != '<' {
		return pdmlEnd, r.fail()
	}
	if c, err = r.source.ReadByte(); err != nil {
		return pdmlEnd, r.fail()
	}
	switch c {
	case '?':
		return pdmlInstruction, r.instruction()
	case '!':
		return pdmlComment, r.comment()
	case '/':
		if c, err = r.source.ReadByte(); err != nil {
			return pdmlEnd, r.fail()
		}
		if r.element, c, err = r.name(c); err != nil {
			return pdmlEnd, err
		}
		if isPDMLSpace(c) {
			if c, err = r.skipSpace(); err != nil {
				return pdmlEnd, r.fail()
			}
		}
		if c != '>' {
			return pdmlEnd, r.fail()
		}
		return pdmlClose, nil
	}
	if r.element, c, err = r.name(c); err != nil {
		return pdmlEnd, err
	}
	return pdmlOpen, r.readAttributes(c)
}

func (r *pdmlReader) instruction() error {
	c, err := r.source.ReadByte()
	if err != nil {
		return r.fail()
	}
	if r.element, c, err = r.name(c); err != nil {
		return err
	}
	body := []byte{c}
	for !bytes.HasSuffix(body, []byte("?>")) {
		if c, err = r.source.ReadByte(); err != nil || len(body) == 256 {
			return r.fail()
		}
		body = append(body, c)
	}
	if r.element != "xml" {
		return nil
	}
	for _, field := range bytes.Fields(body[:len(body)-2]) {
		if text := string(field); text != `version="1.0"` && text != `encoding="utf-8"` {
			return r.fail()
		}
	}
	return nil
}

func (r *pdmlReader) comment() error {
	for range 2 {
		if c, err := r.source.ReadByte(); err != nil || c != '-' {
			return r.fail()
		}
	}
	// 注释内容不允许出现连续的两个短横线。
	for dashes := 0; ; {
		c, err := r.source.ReadByte()
		if err != nil || dashes == 2 && c != '>' {
			return r.fail()
		}
		if dashes == 2 {
			return nil
		}
		if dashes++; c != '-' {
			dashes = 0
		}
	}
}

func (r *pdmlReader) readAttributes(c byte) error {
	for i := range r.attributes {
		r.attributes[i] = r.attributes[i][:0]
	}
	for {
		spaced := isPDMLSpace(c)
		var err error
		if spaced {
			if c, err = r.skipSpace(); err != nil {
				return r.fail()
			}
		}
		switch c {
		case '>':
			return nil
		case '/':
			if c, err = r.source.ReadByte(); err != nil || c != '>' {
				return r.fail()
			}
			r.selfClosed = true
			return nil
		}
		if !spaced {
			return r.fail()
		}
		name, next, err := r.name(c)
		if err != nil {
			return err
		}
		if isPDMLSpace(next) {
			if next, err = r.skipSpace(); err != nil {
				return r.fail()
			}
		}
		if next != '=' {
			return r.fail()
		}
		if next, err = r.skipSpace(); err != nil || next != '"' {
			return r.fail()
		}
		kind := attributeIgnored
		switch name {
		case "name":
			kind = attributeName
		case "show":
			kind = attributeShow
		case "showname":
			kind = attributeShowName
		case "pos":
			kind = attributePosition
		case "size":
			kind = attributeSize
		case "value":
			kind = attributeValue
		}
		if r.attributes[kind], err = r.value(r.attributes[kind][:0]); err != nil {
			return err
		}
		if err = r.keep(len(name) + len(r.attributes[kind])); err != nil {
			return err
		}
		if c, err = r.source.ReadByte(); err != nil {
			return r.fail()
		}
	}
}

// value 读取到右引号。超过上限的部分丢弃，保留长度比上限多一字节，供调用方判断内容不完整。
func (r *pdmlReader) value(target []byte) ([]byte, error) {
	truncated := false
	for {
		part, err := r.source.ReadSlice('"')
		if err != nil && err != bufio.ErrBufferFull {
			return target, r.fail()
		}
		ended := err == nil
		if ended {
			part = part[:len(part)-1]
		}
		if room := maxRawAttribute + 1 - len(target); len(part) > room {
			part, truncated = part[:room], true
		}
		target = append(target, part...)
		if ended {
			break
		}
	}
	if truncated {
		// 不保留从转义序列或多字节字符中间截断的尾部，长度用空格补足。
		if start := bytes.LastIndexByte(target[max(0, len(target)-16):], '&'); start >= 0 {
			start += max(0, len(target)-16)
			if bytes.IndexByte(target[start:], ';') < 0 {
				target = target[:start]
			}
		}
		for len(target) > 0 {
			if last, size := utf8.DecodeLastRune(target); last != utf8.RuneError || size != 1 {
				break
			}
			target = target[:len(target)-1]
		}
	}
	target, err := unescapePDML(target)
	if err != nil {
		return target, r.fail()
	}
	for truncated && len(target) <= maxRawAttribute {
		target = append(target, ' ')
	}
	return target, nil
}

// pdmlSpecial 标出需要逐个处理的字节：控制字符、尖括号、转义开头，以及可能编码非字符的 0xEF。
var pdmlSpecial = func() (table [256]bool) {
	for c := range 0x20 {
		table[c] = c != '\t' && c != '\n'
	}
	table['<'], table['&'], table[0xef] = true, true, true
	return table
}()

// unescapePDML 原地还原转义，并拒绝 XML 不允许的字符。
func unescapePDML(data []byte) ([]byte, error) {
	if !utf8.Valid(data) {
		return data, ErrPDMLFormat
	}
	plain := true
	for i, c := range data {
		if !pdmlSpecial[c] {
			continue
		}
		if c != '&' && c != '\r' && (c != 0xef || !validPDMLRune(data[i:])) {
			return data, ErrPDMLFormat
		}
		plain = plain && c == 0xef
	}
	if plain {
		return data, nil
	}
	out := data[:0]
	for i := 0; i < len(data); {
		switch c := data[i]; c {
		case '\r':
			// 与 XML 规范一致，回车和回车换行都视为换行。
			out = append(out, '\n')
			if i++; i < len(data) && data[i] == '\n' {
				i++
			}
		case '&':
			end := bytes.IndexByte(data[i:min(len(data), i+16)], ';')
			if end < 0 {
				return data, ErrPDMLFormat
			}
			value, ok := pdmlEntity(data[i+1 : i+end])
			if !ok {
				return data, ErrPDMLFormat
			}
			out = utf8.AppendRune(out, value)
			i += end + 1
		default:
			out = append(out, c)
			i++
		}
	}
	return out, nil
}

func validPDMLRune(data []byte) bool {
	value, _ := utf8.DecodeRune(data)
	return value != 0xfffe && value != 0xffff
}

func pdmlEntity(name []byte) (rune, bool) {
	switch string(name) {
	case "amp":
		return '&', true
	case "lt":
		return '<', true
	case "gt":
		return '>', true
	case "quot":
		return '"', true
	case "apos":
		return '\'', true
	}
	digits, found := bytes.CutPrefix(name, []byte("#"))
	if !found {
		return 0, false
	}
	base := 10
	if hexadecimal, ok := bytes.CutPrefix(digits, []byte("x")); ok {
		digits, base = hexadecimal, 16
	}
	value, err := strconv.ParseUint(string(digits), base, 32)
	if err != nil || value > utf8.MaxRune {
		return 0, false
	}
	char := rune(value)
	allowed := char == '\t' || char == '\n' || char == '\r' || char >= 0x20 && char <= 0xd7ff || char >= 0xe000 && char <= 0xfffd || char >= 0x10000
	return char, allowed
}

// skip 略过超出预算的字段及其全部下级，标签仍须成对。
func (r *pdmlReader) skip() error {
	open := []bool{r.element == "proto"}
	for len(open) > 0 {
		token, err := r.next()
		if err != nil {
			return err
		}
		if token != pdmlOpen && token != pdmlClose || r.element != "proto" && r.element != "field" {
			return r.fail()
		}
		if token == pdmlOpen {
			open = append(open, r.element == "proto")
			continue
		}
		if open[len(open)-1] != (r.element == "proto") {
			return r.fail()
		}
		open = open[:len(open)-1]
	}
	return nil
}
