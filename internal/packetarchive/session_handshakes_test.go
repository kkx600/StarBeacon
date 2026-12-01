package packetarchive

import (
	"testing"

	"github.com/gopacket/gopacket/layers"
)

func TestSessionQualifiesObservedFastOpenAndSimultaneousHandshakes(t *testing.T) {
	type observation struct {
		direction int
		tcp       layers.TCP
	}
	ack := func(direction int, seq, confirmed uint32) observation {
		return observation{direction, layers.TCP{Seq: seq, Ack: confirmed, ACK: true}}
	}
	syn := func(direction int, seq, confirmed uint32) observation {
		return observation{direction, layers.TCP{Seq: seq, Ack: confirmed, SYN: true, ACK: confirmed != 0}}
	}
	first := syn(0, 100, 0)
	first.tcp.Options = []layers.TCPOption{{OptionType: 34, OptionData: []byte{1, 2, 3, 4}}}
	first.tcp.Payload = []byte("hi")
	for _, scenario := range []struct {
		mode       string
		frames     []observation
		clientNext uint32
	}{
		{"tcp_fast_open", []observation{first, syn(1, 900, 103), ack(0, 103, 901)}, 103},
		{"simultaneous_open", []observation{syn(0, 100, 0), syn(1, 900, 0), syn(0, 100, 901), syn(1, 900, 101), ack(0, 101, 901), ack(1, 901, 101)}, 101},
	} {
		t.Run(scenario.mode, func(t *testing.T) {
			proof := sessionProof{report: SessionReport{Request: SessionRequest{Transport: "tcp"}, Packets: uint64(len(scenario.frames) + 3)}}
			clientClose := ack(0, scenario.clientNext, 901)
			clientClose.tcp.FIN = true
			serverClose := ack(1, 901, scenario.clientNext+1)
			serverClose.tcp.FIN = true
			for _, frame := range append(scenario.frames, clientClose, serverClose, ack(0, scenario.clientNext+1, 902)) {
				if err := proof.observe(&frame.tcp, frame.direction); err != nil {
					t.Fatal(err)
				}
			}
			proof.finish()
			report := proof.report
			if report.Handshake != "verified" || report.HandshakeMode != scenario.mode || report.Termination != "fin_verified" ||
				report.Completeness != "full_session" || len(report.Reasons) != 0 {
				t.Fatalf("实际观测的发起、数据与闭合未正确资格化：%+v", report)
			}
		})
	}
}
