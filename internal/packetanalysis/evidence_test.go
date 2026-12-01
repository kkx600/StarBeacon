package packetanalysis

import (
	"bytes"
	"compress/gzip"
	"errors"
	"testing"
	"time"
)

func TestDerivedBytesAreBoundedAndLeaveSourceIntact(t *testing.T) {
	raw := []byte("before:abcdef")
	body, record, err := Derive(raw, DerivationRequest{
		Kind: "redact", Input: ByteRange{Offset: 7, Length: 6}, Masks: []ByteRange{{Offset: 1, Length: 3}},
	})
	if err != nil || string(body) != "a***ef" || string(raw) != "before:abcdef" ||
		record.InputSHA256 != digest(raw[7:]) || record.OutputSHA256 != digest(body) {
		t.Fatalf("脱敏摘要或原始字节错误：%+v %v", record, err)
	}
	var compressed bytes.Buffer
	write := func(payload []byte) {
		compressed.Reset()
		w := gzip.NewWriter(&compressed)
		if _, err := w.Write(payload); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}
	decode := func(input []byte) ([]byte, error) {
		body, _, err := Derive(input, DerivationRequest{Kind: "gzip", Input: ByteRange{Length: len(input)}})
		return body, err
	}
	write([]byte("离线样本文本"))
	if decoded, err := decode(compressed.Bytes()); err != nil || string(decoded) != "离线样本文本" {
		t.Fatalf("有效选区无法解压：%v", err)
	}
	if _, err := decode(append(bytes.Clone(compressed.Bytes()), 'x')); !errors.Is(err, ErrDerivation) {
		t.Fatalf("附带非 gzip 字节的选区被接受：%v", err)
	}
	write(make([]byte, 32*1024))
	if _, err := decode(compressed.Bytes()); !errors.Is(err, ErrOutputLimit) {
		t.Fatalf("超比例输出未被拦截：%v", err)
	}
}

func TestNetworkObservationsPreserveEncapsulationAndUncertainClocks(t *testing.T) {
	protocol := func(name string, fields ...ProtocolNode) ProtocolNode {
		return ProtocolNode{Name: name, isProtocol: true, Subfields: fields}
	}
	f := func(name, show string) ProtocolNode { return ProtocolNode{Name: name, Display: show} }
	nodes := []ProtocolNode{
		protocol("ip", f("ip.src", "192.0.2.1"), f("ip.dst", "192.0.2.2")), protocol("gre"),
		protocol("ipv6", f("ipv6.src", "2001:db8::1"), f("ipv6.dst", "2001:db8::2")),
		protocol("tcp", f("tcp.srcport", "3010"), f("tcp.dstport", "443")),
	}
	flows := networkFlows(nodes)
	if len(flows) != 2 || flows[0].Layer != "outer" || flows[0].Transport != "" ||
		flows[1].Layer != "inner" || flows[1].Tunnel != "gre" || flows[1].TargetPort != 443 {
		t.Fatalf("隧道内层与外层被合并：%+v", flows)
	}
	stamp := time.Unix(1700000000, 1234)
	next := stamp.Add(time.Nanosecond)
	a := ResultPacket{Frame: Frame{SHA256: "digest", CapturedAt: &stamp}, Flows: flows}
	b := ResultPacket{Frame: Frame{SHA256: "digest", CapturedAt: &next}, Flows: flows}
	if compare := CompareObservations(a, b, false); compare.FrameIdentity != "same_captured_bytes" ||
		compare.FlowMatch != "observed_tuple_equal" || compare.TemporalOrder != "indeterminate" || compare.ClockErrorNS != nil {
		t.Fatalf("跨点时钟结论超出证据：%+v", compare)
	}
	if compare := CompareObservations(a, b, true); compare.TemporalOrder != "first_before_second" {
		t.Fatalf("同一观测点的纳秒顺序丢失：%+v", compare)
	}
}
