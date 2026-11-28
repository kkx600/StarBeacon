package packetarchive

import (
	"encoding/binary"
	"time"
)

// 只根据已观测到的协议证据裁剪。无法辨认的记录和转入加密的会话完整保留。
type plainRetentionFlow struct {
	kind    string
	records [2]plaintextRecords
	ftp     *ftpProbe
}

func (p *plainRetentionFlow) protocol() string {
	a, b := p.records[0], p.records[1]
	if a.rejected || b.rejected {
		return ""
	}
	switch p.kind {
	case "smb":
		if a.calls || b.calls {
			return p.kind
		}
	case "nfs":
		if a.calls && b.replies || b.calls && a.replies {
			return p.kind
		}
	}
	return ""
}

func (f *retentionFlowState) plainKnown() bool {
	return !f.directions[0].gap && !f.directions[1].gap &&
		(f.ftpData || f.plain.protocol() == f.Protocol)
}

// 端口只用来选择有界解析器，必须收到对应的应用协议报文才会确定类型。
func (p *plainRetentionFlow) tcp(key flowKey, dir int, stamp time.Time, raw []byte) {
	a, b := key.A.Port(), key.B.Port()
	switch {
	case a == 445 || b == 445 || a == 139 || b == 139:
		p.kind = "smb"
		p.records[dir].smb(raw, a == 139 || b == 139)
	case a == 2049 || b == 2049:
		p.kind = "nfs"
		p.records[dir].rpc(raw, dir == 0 && b == 2049 || dir == 1 && a == 2049)
	case a == 21 || b == 21:
		if (a == 21) == (b == 21) {
			return
		}
		if p.ftp == nil {
			p.ftp = &ftpProbe{serverDir: 0}
			if b == 21 {
				p.ftp.serverDir = 1
			}
		}
		p.ftp.consume(key, dir, stamp, raw)
	}
}

func (p *plainRetentionFlow) udp(key flowKey, dir int, raw []byte) {
	a, b := key.A.Port(), key.B.Port()
	if (a == 2049) == (b == 2049) {
		return
	}
	p.kind = "nfs"
	p.records[dir].rpcHeader(raw, dir == 0 && b == 2049 || dir == 1 && a == 2049)
}

// header 在跨 TCP 报文时最多缓存固定头部，载荷用长度计数跨过。
type plaintextRecords struct {
	header   [36]byte
	used     int
	left     uint32
	moreRPC  bool
	calls    bool
	replies  bool
	rejected bool
}

func (p *plaintextRecords) headerPart(raw []byte, need int) ([]byte, bool) {
	n := copy(p.header[p.used:need], raw)
	p.used += n
	return raw[n:], p.used == need
}

func (p *plaintextRecords) skip(raw []byte) []byte {
	n := min(p.left, uint32(len(raw)))
	p.left -= n
	return raw[n:]
}

func (p *plaintextRecords) smb(raw []byte, netbios bool) {
	for len(raw) != 0 && !p.rejected {
		if p.left != 0 {
			raw = p.skip(raw)
			continue
		}
		var ready bool
		if p.used < 4 {
			raw, ready = p.headerPart(raw, 4)
			if !ready {
				return
			}
		}
		head := binary.BigEndian.Uint32(p.header[:4])
		size := head & 0xffffff
		if netbios && (head>>24 == 0x81 && size == 68 || head>>24 == 0x82 && size == 0 || head>>24 == 0x85 && size == 0) {
			p.left, p.used = size, 0
			continue
		}
		if head>>24 != 0 || size < 4 {
			p.rejected = true
			return
		}
		raw, ready = p.headerPart(raw, 8)
		if !ready {
			return
		}
		signature := binary.BigEndian.Uint32(p.header[4:8])
		// 只接受 SMB1/SMB2 明文，以及 SMB3 的明文压缩封装。加密转换头使用 0xfd。
		var minimum uint32
		switch signature {
		case 0xff534d42:
			minimum = 32
		case 0xfe534d42:
			minimum = 64
		case 0xfc534d42:
			minimum = 16
		}
		if minimum == 0 || size < minimum {
			p.rejected = true
			return
		}
		p.calls, p.left, p.used = true, size-4, 0
	}
}

func (p *plaintextRecords) rpcHeader(raw []byte, call bool) {
	if p.rejected || len(raw) < 12 {
		p.rejected = true
		return
	}
	kind := binary.BigEndian.Uint32(raw[4:8])
	if !call {
		p.rejected = kind != 1 || binary.BigEndian.Uint32(raw[8:12]) > 1
		p.replies = !p.rejected
		return
	}
	if kind != 0 || len(raw) < 32 || binary.BigEndian.Uint32(raw[8:12]) != 2 || binary.BigEndian.Uint32(raw[12:16]) != 100003 {
		p.rejected = true
		return
	}
	version := binary.BigEndian.Uint32(raw[16:20])
	credential := binary.BigEndian.Uint32(raw[24:28])
	credentialSize := binary.BigEndian.Uint32(raw[28:32])
	p.rejected = version < 2 || version > 4 || credential > 1 || credentialSize > 400 || credential == 0 && credentialSize != 0
	p.calls = !p.rejected
}

func (p *plaintextRecords) rpc(raw []byte, call bool) {
	for len(raw) != 0 && !p.rejected {
		if p.left != 0 {
			raw = p.skip(raw)
			continue
		}
		var ready bool
		if p.used < 4 {
			raw, ready = p.headerPart(raw, 4)
			if !ready {
				return
			}
		}
		marker := binary.BigEndian.Uint32(p.header[:4])
		size := marker & 0x7fffffff
		if p.moreRPC {
			p.left, p.used, p.moreRPC = size, 0, marker>>31 == 0
			continue
		}
		need := 12
		if call {
			need = 32
		}
		if size < uint32(need) {
			// 第一片不足以确认 RPC 内容。保留完整会话，不从后续片猜测。
			p.rejected = true
			return
		}
		raw, ready = p.headerPart(raw, 4+need)
		if !ready {
			return
		}
		p.rpcHeader(p.header[4:4+need], call)
		p.left, p.used, p.moreRPC = size-uint32(need), 0, marker>>31 == 0
	}
}
