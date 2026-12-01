package packetarchive

import (
	"time"

	"github.com/gopacket/gopacket/layers"
)

type TCPQualification struct {
	State         string                    `json:"state"`
	Handshake     string                    `json:"handshake"`
	Path          string                    `json:"path,omitempty"`
	Coverage      string                    `json:"payload_coverage"`
	Termination   string                    `json:"termination"`
	ResetEvidence string                    `json:"reset_evidence,omitempty"`
	Directions    [2]SessionDirectionTiming `json:"direction_timing"`
	Reasons       []string                  `json:"reasons"`
}

// ObservedTCPProof 仅资格化已授权、已冻结的单个观测点的定序数据包。
type ObservedTCPProof struct {
	proof sessionProof
}

func NewObservedTCPProof() *ObservedTCPProof {
	return &ObservedTCPProof{proof: sessionProof{report: SessionReport{
		Request: SessionRequest{Transport: "tcp"}, Completeness: "incomplete",
		Handshake: "unknown", PayloadCoverage: "unknown", Termination: "not_observed",
	}}}
}

func (p *ObservedTCPProof) Exclude(reason string) {
	p.proof.reason(reason)
}

func (p *ObservedTCPProof) Observe(tcp *layers.TCP, direction int, stamp time.Time) error {
	if direction != 0 && direction != 1 {
		return ErrIntegrity
	}
	p.proof.report.Packets++
	p.proof.report.DirectionTiming[direction].observe(stamp)
	return p.proof.observe(tcp, direction)
}

func (p *ObservedTCPProof) Finish() TCPQualification {
	p.proof.finish()
	r := p.proof.report
	if r.Reasons == nil {
		r.Reasons = []string{}
	}
	return TCPQualification{State: r.Completeness, Handshake: r.Handshake, Path: r.HandshakeMode, Coverage: r.PayloadCoverage,
		Termination: r.Termination, ResetEvidence: r.ResetEvidence, Directions: r.DirectionTiming, Reasons: r.Reasons}
}
