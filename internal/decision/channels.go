package decision

import (
	"context"
	"slices"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/triage"
)

const (
	NotifyResponse  = "notify"
	BlockConnection = "block_connection"
)

func UsesResponseChannel(action string) bool {
	return action == NotifyResponse || action == BlockConnection
}

type GatewayPolicyRef struct {
	ID       string `json:"id"`
	Revision int64  `json:"revision"`
}

func (g GatewayPolicyRef) Valid() bool {
	return contract.ValidID(g.ID) && g.Revision > 0 && g.Revision <= 9007199254740991
}

type ResponseChannelRecord struct {
	Action   string `json:"action"`
	RecordID string `json:"record_id"`
}

func (r ResponseChannelRecord) Valid() bool {
	return UsesResponseChannel(r.Action) && contract.ValidID(r.RecordID)
}

// 通道与目标由已发布的策略和冻结告警给定。模型只提供可核对的建议。
func VerifyChannelEvidence(ctx context.Context, e Evaluation, policy Record, job triage.Job, evidence triage.Evidence, now time.Time) error {
	if !UsesResponseChannel(policy.Definition.CandidateAction) || ManualPlanReason(policy, job) != "" {
		return ErrSource
	}
	want := NotifyResponse
	if policy.Definition.CandidateAction == BlockConnection {
		want = "block_source"
	}
	if job.Answer.Recommendation != want || !slices.Contains(job.Answer.References, "rule.id") {
		return ErrSource
	}
	return verifyResponseEvidence(ctx, e, policy, job, evidence, now)
}
