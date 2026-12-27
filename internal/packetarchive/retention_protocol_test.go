package packetarchive

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func tlsRecord(kind byte, body []byte) []byte {
	return append([]byte{kind, 3, 3, byte(len(body) >> 8), byte(len(body))}, body...)
}

func TestStreamRetentionConfirmsOnlyObservableHandshakeBoundary(t *testing.T) {
	hello := tlsRecord(22, []byte{1, 0, 0, 6, 3, 3})
	change := tlsRecord(20, []byte{1})
	finished := tlsRecord(22, []byte{1, 2, 3, 4})
	app := tlsRecord(23, bytes.Repeat([]byte{0x8f}, 32))
	full := bytes.Join([][]byte{hello, change, finished, app}, nil)
	var tls12 streamPrefix
	for _, value := range full {
		tls12.consume([]byte{value})
	}
	if tls12.kind != "tls" || tls12.unknown || tls12.application != int64(len(hello)+len(change)+len(finished)) {
		t.Fatalf("分片的 TLS 握手边界错误 %+v", tls12)
	}
	var tls13 streamPrefix
	tls13.consume(bytes.Join([][]byte{hello, change, app, app}, nil))
	if tls13.kind != "tls" || tls13.application != int64(len(hello)+len(change)) || tls13.unknown {
		t.Fatalf("TLS 1.3 应从首条加密记录开始计算保留范围 %+v", tls13)
	}
	var malformed streamPrefix
	malformed.consume(append(bytes.Clone(hello), 23, 1, 2, 1, 1))
	if !malformed.unknown || malformed.application != 0 {
		t.Fatal("畸形记录未保守留存")
	}

	banner := []byte("SSH-2.0-retention-test\r\n")
	message := []byte{0, 0, 0, 8, 6, 21, 0, 0, 0, 0, 0, 0}
	var ssh streamPrefix
	ssh.consume(banner[:8])
	ssh.consume(banner[8:])
	ssh.consume(message[:5])
	ssh.consume(append(bytes.Clone(message[5:]), app...))
	if ssh.kind != "ssh" || ssh.unknown || ssh.application != int64(len(banner)+len(message)) {
		t.Fatalf("SSH NEWKEYS 边界不准确 %+v", ssh)
	}
	var invalidSSH streamPrefix
	invalidSSH.consume(append(bytes.Clone(banner), 0, 0, 0, 8, 12, 21))
	if !invalidSSH.unknown {
		t.Fatal("畸形 SSH 记录未保守留存")
	}
}

func TestRetentionDirectionalCapsAndUnknownTraffic(t *testing.T) {
	encrypted, window := 16, 0
	policy := RetentionPolicy{EncryptedBytes: &encrypted, DedupMillis: &window, PlainBytes: 64}
	var dir directionPrefix
	budget := maxHeldBytes
	if dir.observeTCP(tcpSegment{syn: true}, nil, &budget, nil) != -1 || dir.observeTCP(tcpSegment{seq: 1}, []byte("HTTP/1.1 200 OK\r\n"), &budget, nil) != 0 {
		t.Fatal("TCP 控制帧或首个正文偏移不正确")
	}
	if got := dir.observeTCP(tcpSegment{seq: 1}, []byte("HTTP/1.1 200 OK\r\n"), &budget, nil); got != 0 || dir.bytes != 17 {
		t.Fatal("重传被重复计入正文长度", got, dir.bytes)
	}
	flow := retentionFlowState{RetentionSession: RetentionSession{Protocol: "http"}, directions: [2]directionPrefix{dir}}
	if !retainSmart(retentionMark{offset: 63}, &flow, policy) || retainSmart(retentionMark{offset: 64}, &flow, policy) {
		t.Fatal("明文方向预算没有生效")
	}
	// 协议确定后，中间缺少的报文不影响按序号计算的位置，迟到的报文也回到原处。
	if got := dir.observeTCP(tcpSegment{seq: 120}, []byte("later"), &budget, nil); got != 119 || dir.gap {
		t.Fatal("缺少中间报文时位置计算错误", got, dir.gap)
	}
	if got := dir.observeTCP(tcpSegment{seq: 18}, []byte("late"), &budget, nil); got != 17 {
		t.Fatal("迟到报文的位置错误", got)
	}
	flow.directions[0] = dir
	if !retainSmart(retentionMark{offset: 17}, &flow, policy) || retainSmart(retentionMark{offset: 119}, &flow, policy) {
		t.Fatal("乱序后没有按实际位置裁剪")
	}
	if got := dir.observeTCP(tcpSegment{seq: 1 << 31}, []byte("forged"), &budget, nil); got != -1 {
		t.Fatal("超出窗口的序号被当作正常位置", got)
	}
	if got := dir.observeTCP(tcpSegment{seq: 125}, []byte("next"), &budget, nil); got != 124 {
		t.Fatal("伪造报文改变了后续位置", got)
	}

	long := []byte{0xc0, 0, 0, 0, 1, 1, 0x55, 1, 0x56, 0x57}
	short := make([]byte, 23)
	short[0] = 0x40
	var quic directionPrefix
	if quic.udp(short) != -1 || quic.udp(long) != -1 || quic.udp(short) != 0 || quic.udp(short) != 23 {
		t.Fatal("QUIC 的首包和握手保留范围不正确")
	}
	binary.BigEndian.PutUint32(long[1:5], 0x6b3343cf)
	if quicLong(long) {
		t.Fatal("QUIC v2 Retry 不能证明进入相同连接的握手")
	}
	long[0] = 0xd0
	if !quicLong(long) || quicLong(long[:7]) {
		t.Fatal("QUIC v2 长包头结构判定错误")
	}
	flow = retentionFlowState{RetentionSession: RetentionSession{Protocol: "quic"}, directions: [2]directionPrefix{quic}}
	if !retainSmart(retentionMark{offset: 0}, &flow, policy) || retainSmart(retentionMark{offset: 23}, &flow, policy) {
		t.Fatal("QUIC 只裁剪可识别的握手后短包")
	}
	if !retainSmart(retentionMark{offset: 23, direction: 1}, &flow, policy) {
		t.Fatal("没有观测到握手的方向应保留")
	}
}
