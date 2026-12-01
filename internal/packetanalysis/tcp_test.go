package packetanalysis

import (
	"strconv"
	"testing"
	"time"
)

func TestNativeTCPQualificationRejectsMixedObservationPoints(t *testing.T) {
	stamp := time.Unix(1700000000, 0)
	flow := ProtocolFlow{Layer: "observed", Source: "192.0.2.1", Target: "192.0.2.2", Transport: "tcp", SourcePort: 12345, TargetPort: 443}
	reply := flow
	reply.Source, reply.Target = flow.Target, flow.Source
	reply.SourcePort, reply.TargetPort = flow.TargetPort, flow.SourcePort
	type tcp struct {
		reverse bool
		seq     int
		ack     int
		flags   string
	}
	observations := []tcp{
		{false, 100, 0, "0x0002"}, {true, 500, 101, "0x0012"}, {false, 101, 501, "0x0010"},
		{false, 101, 501, "0x0011"}, {true, 501, 102, "0x0011"}, {false, 102, 502, "0x0010"},
	}
	for _, mixed := range []bool{false, true} {
		proof := newTCPProof("tcp.stream == 0", true)
		for index, item := range observations {
			frame := Frame{CapturedAt: &stamp, Captured: 54, OriginalBytes: 54, LinkType: 1}
			if mixed && index == 3 {
				frame.Interface = 1
			}
			observed := flow
			if item.reverse {
				observed = reply
			}
			stack := []ProtocolNode{{Name: "tcp", isProtocol: true, Subfields: []ProtocolNode{
				{Name: "tcp.stream", Display: "0"}, {Name: "tcp.seq_raw", Display: strconv.Itoa(item.seq)},
				{Name: "tcp.ack_raw", Display: strconv.Itoa(item.ack)}, {Name: "tcp.flags", Display: item.flags}, {Name: "tcp.len", Display: "0"},
			}}}
			if err := proof.observe(frame, stack, []ProtocolFlow{observed}); err != nil {
				t.Fatal(err)
			}
		}
		report := proof.proof.Finish()
		if (report.State == "full_session") == mixed {
			t.Fatalf("观测点隔离与完整会话资格不一致：mixed=%v report=%+v", mixed, report)
		}
	}
}

func TestProtocolEvidenceDistinguishesTruncationAndReassembly(t *testing.T) {
	frame := Frame{Captured: 50, OriginalBytes: 50}
	stack := []ProtocolNode{
		{Name: "frame", isProtocol: true},
		{Name: "eth", isProtocol: true, Range: &EngineRange{Status: "original_frame"}, Subfields: []ProtocolNode{{Name: "eth.src"}}},
		{Name: "http", isProtocol: true, Subfields: []ProtocolNode{{Name: "http.request.method"}}},
	}
	result := qualifyProtocols(frame, stack, []uint32{1})
	if len(result) != 2 || result[0].State != "observed" || result[1].State != "reassembly_context" {
		t.Fatalf("原帧首部与重组协议的证据混淆：%+v", result)
	}
	frame.OriginalBytes++
	if result := qualifyProtocols(frame, stack, nil); result[1].State != "partial" {
		t.Fatalf("截断报文被当成完整协议结果：%+v", result)
	}
}
