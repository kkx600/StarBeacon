package packetarchive

import (
	"bytes"
	"encoding/binary"
	"slices"
)

type streamPrefix struct {
	kind        string
	probe       [8]byte
	probed      int
	header      [6]byte
	headerBytes int
	read        int64
	left        int
	application int64
	chain       int
	content     byte
	synced      bool
	banner      bool
	unknown     bool
}

func (p *streamPrefix) consume(raw []byte) {
	if p.unknown || p.settled() {
		return
	}
	if p.kind == "" {
		n := copy(p.probe[p.probed:], raw)
		p.probed += n
		if p.probed != len(p.probe) {
			return
		}
		raw = raw[n:]
		switch {
		case bytes.HasPrefix(p.probe[:], []byte("SSH-")):
			p.kind = "ssh"
			p.ssh(p.probe[:])
		case p.probe[0] == 22 && p.probe[1] == 3 && p.probe[2] <= 3 && (p.probe[5] == 1 || p.probe[5] == 2):
			p.kind = "tls"
			p.tls(p.probe[:])
		default:
			// 只有识别出的明文传输才使用明文字节上限。
			for _, prefix := range []string{"HTTP/1.", "GET ", "POST ", "HEAD ", "PUT ", "PATCH ", "DELETE ", "OPTIONS "} {
				if bytes.HasPrefix(p.probe[:], []byte(prefix)) {
					p.kind = "http"
					return
				}
			}
			p.kind = "tcp"
			return
		}
	}
	switch p.kind {
	case "ssh":
		p.ssh(raw)
	case "tls":
		p.tls(raw)
	}
}

// settled 说明已经找到裁剪起点。此后只需要按序号计算位置，不再读取内容。
func (p *streamPrefix) settled() bool { return p.application > 0 || p.synced || p.kind == "http" }

// tls 找到首条加密数据记录。TLS 1.3 的证书等握手内容也在其中，由保留的前缀覆盖；
// 更早版本在此之前已经以明文类型 22 完成握手。
func (p *streamPrefix) tls(raw []byte) {
	for len(raw) > 0 && !p.unknown {
		if p.left == 0 {
			n := copy(p.header[p.headerBytes:5], raw)
			p.headerBytes += n
			p.read += int64(n)
			raw = raw[n:]
			if p.headerBytes < 5 {
				return
			}
			p.headerBytes = 0
			p.content = p.header[0]
			p.left = int(binary.BigEndian.Uint16(p.header[3:5]))
			if p.content < 20 || p.content > 24 || p.header[1] != 3 || p.header[2] > 3 || p.left == 0 || p.left > (1<<14)+2048 {
				p.unknown = true
				return
			}
			if p.content == 23 {
				p.application = p.read - 5
				return
			}
		}
		n := min(len(raw), p.left)
		p.left -= n
		p.read += int64(n)
		raw = raw[n:]
	}
}

func (p *streamPrefix) ssh(raw []byte) {
	if !p.banner {
		end := bytes.IndexByte(raw, '\n')
		if end < 0 {
			p.read += int64(len(raw))
			p.unknown = p.read >= 255
			return
		}
		p.read += int64(end + 1)
		if p.read > 255 {
			p.unknown = true
			return
		}
		p.banner = true
		raw = raw[end+1:]
	}
	for len(raw) > 0 && !p.unknown && p.application == 0 {
		if p.left == 0 {
			n := copy(p.header[p.headerBytes:], raw)
			p.headerBytes += n
			p.read += int64(n)
			raw = raw[n:]
			if p.headerBytes < len(p.header) {
				return
			}
			p.headerBytes = 0
			length := binary.BigEndian.Uint32(p.header[:4])
			padding := uint32(p.header[4])
			if length < 6 || length > 256<<10 || padding < 4 || padding > length-2 {
				p.unknown = true
				return
			}
			p.content = p.header[5]
			p.left = int(length - 2)
		}
		n := min(p.left, len(raw))
		p.left -= n
		p.read += int64(n)
		raw = raw[n:]
		if p.left == 0 && p.content == 21 {
			p.application = p.read
		}
	}
}

// heldSegment 是确认裁剪起点之前提前到达的载荷。
type heldSegment struct {
	seq uint32
	raw []byte
}

const (
	maxHeldSegments = 32       // 单个方向
	maxHeldBytes    = 16 << 20 // 一次封段的全部会话
	maxSequenceJump = 1 << 30  // TCP 窗口的最大值，更远的序号不属于这条连接
)

type directionPrefix struct {
	streamPrefix
	next          uint32
	bytes         int64
	datagramBytes int64
	held          []heldSegment
	started       bool
	seenSYN       bool
	gap           bool // 缺少内容，不能再按顺序识别协议
	whole         bool // 位置不可信，整个方向完整保留
	quicLong      bool
}

// observeTCP 返回载荷在该方向字节流中的位置，-1 表示没有载荷或无法定位。
// 位置只由序号决定，乱序、重传和丢包不影响结果。budget 为空时只计算位置，否则同时识别协议。
func (p *directionPrefix) observeTCP(tcp tcpSegment, payload []byte, budget *int, observe func([]byte)) int64 {
	seq := tcp.seq
	if tcp.syn {
		seq++
		p.seenSYN = true
		if !p.started {
			p.started, p.next = true, seq
		}
	}
	if len(payload) == 0 {
		return -1
	}
	if !p.started {
		p.started, p.next = true, seq
	}
	delta := int64(int32(seq - p.next))
	if delta > maxSequenceJump || delta < -maxSequenceJump {
		return -1
	}
	offset := p.bytes + delta
	if delta > 0 {
		if budget != nil && !p.gap && !p.settled() {
			if p.hold(seq, payload, budget) {
				return offset
			}
			p.gap = true
			if p.kind != "ssh" {
				p.kind = "tcp"
			}
			p.release(budget)
		}
		p.chain, p.left, p.headerBytes = 0, 0, 0
		p.advance(delta)
		p.accept(payload, budget, observe)
		return offset
	}
	if fresh := payload[min(-delta, int64(len(payload))):]; len(fresh) != 0 {
		p.accept(fresh, budget, observe)
		for budget != nil && len(p.held) != 0 {
			i := slices.IndexFunc(p.held, func(s heldSegment) bool { return int32(s.seq-p.next) <= 0 })
			if i < 0 {
				break
			}
			segment := p.held[i]
			p.held = slices.Delete(p.held, i, i+1)
			*budget += len(segment.raw)
			if skip := int(p.next - segment.seq); skip < len(segment.raw) {
				p.accept(segment.raw[skip:], budget, observe)
			}
		}
		if p.settled() && budget != nil {
			p.release(budget)
		}
	}
	return offset
}

func (p *directionPrefix) advance(size int64) {
	p.next += uint32(size)
	p.bytes += size
}

func (p *directionPrefix) accept(raw []byte, budget *int, observe func([]byte)) {
	if budget != nil && !p.gap {
		p.consume(raw)
		if observe != nil {
			observe(raw)
		}
	}
	if budget != nil && p.kind == "tcp" && !p.synced {
		p.synchronize(raw)
	}
	p.advance(int64(len(raw)))
}

const (
	tlsMaxRecord = 1<<14 + 256
	tlsMinRecord = 17 // 认证标签加一个字节，更短的记录不含数据
	tlsChain     = 4
)

var tlsDataHeader = []byte{23, 3, 3}

// synchronize 在看不到握手的字节流中寻找加密数据：切片开始前建立的连接、STARTTLS 和代理隧道。
// 记录头首尾相接，连续 4 个都符合才确认，随机内容几乎不可能满足。中断后从头寻找。
func (p *directionPrefix) synchronize(raw []byte) {
	position := p.bytes
	skip := func(size int) {
		raw = raw[size:]
		position += int64(size)
	}
	for len(raw) > 0 {
		if p.chain == 0 {
			at := bytes.Index(raw, tlsDataHeader)
			if at < 0 || len(raw)-at < 5 {
				return
			}
			length := int(binary.BigEndian.Uint16(raw[at+3:]))
			if length < tlsMinRecord || length > tlsMaxRecord {
				skip(at + 1)
				continue
			}
			p.application, p.chain, p.left = 0, 1, length
			p.read = position + int64(at)
			skip(at + 5)
			continue
		}
		if p.left > 0 {
			n := min(p.left, len(raw))
			p.left -= n
			skip(n)
			continue
		}
		n := copy(p.header[p.headerBytes:5], raw)
		p.headerBytes += n
		skip(n)
		if p.headerBytes < 5 {
			return
		}
		p.headerBytes = 0
		length := int(binary.BigEndian.Uint16(p.header[3:5]))
		if p.header[0] < 20 || p.header[0] > 23 || p.header[1] != 3 || p.header[2] != 3 || length == 0 || length > tlsMaxRecord {
			p.chain = 0
			continue
		}
		p.left = length
		if p.chain++; p.chain == tlsChain {
			// 首个记录之前的内容可能含明文协商，位置在保留范围内。
			p.kind, p.synced, p.application = "tls", true, p.read
			return
		}
	}
}

// hold 暂存握手阶段提前到达的报文，等缺少的部分到达后按顺序识别。已确定不裁剪的协议不需要暂存。
func (p *directionPrefix) hold(seq uint32, payload []byte, budget *int) bool {
	if p.kind == "tcp" || p.unknown || len(p.held) == maxHeldSegments || len(payload) > *budget {
		return false
	}
	*budget -= len(payload)
	p.held = append(p.held, heldSegment{seq, bytes.Clone(payload)})
	return true
}

func (p *directionPrefix) release(budget *int) {
	for _, segment := range p.held {
		*budget += len(segment.raw)
	}
	p.held = nil
}

func quicLong(raw []byte) bool {
	if len(raw) < 8 || raw[0]&0xc0 != 0xc0 {
		return false
	}
	version := binary.BigEndian.Uint32(raw[1:5])
	if version != 1 && version != 0x6b3343cf {
		return false
	}
	packetType := raw[0] & 0x30
	if version == 1 && packetType == 0x30 || version != 1 && packetType == 0 {
		return false
	}
	dcid := int(raw[5])
	return dcid <= 20 && 6+dcid < len(raw) && raw[6+dcid] <= 20 && 7+dcid+int(raw[6+dcid]) < len(raw)
}

func (p *directionPrefix) udp(raw []byte) int64 {
	if quicLong(raw) {
		p.quicLong = true
	}
	if !p.quicLong || len(raw) < 21 || raw[0]&0xc0 != 0x40 {
		return -1
	}
	offset := p.bytes
	p.bytes += int64(len(raw))
	return offset
}
