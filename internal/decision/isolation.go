package decision

import (
	"context"
	"slices"
	"time"

	"github.com/kkx600/StarBeacon/internal/inventory"
	responseapi "github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/triage"
)

const IsolateHost = "isolate_host"

// IsolationBinding 固定评估或处置方案选中的资产修订与已登记设备。
type IsolationBinding struct {
	responseapi.AssetRef
	inventory.EDRBinding
}

func (v IsolationBinding) Valid() bool {
	return v.AssetRef.Valid() && v.EDRBinding.Valid() && !v.Protected
}

func (v IsolationBinding) Matches(r ResponseRequest) bool {
	return r.Asset != nil && *r.Asset == v.AssetRef && r.SensorID == v.SensorID && r.RegistrationID == v.RegistrationID &&
		r.ConnectorID == v.ConnectorID && r.ConfigSHA256 == v.ConfigSHA256
}

// IsolationEvidence 保留策略、模型结论与原材料门槛。终端身份只能来自平台核对后的绑定。
func IsolationEvidence(ctx context.Context, e Evaluation, policy Record, job triage.Job, evidence triage.Evidence, target responseapi.HostTarget, now time.Time) string {
	if e.Result.CandidateAction != IsolateHost || e.Isolation == nil || e.Isolation.AssetRef != target.AssetRef || e.Isolation.HostID != target.HostID {
		return "isolation_binding_unavailable"
	}
	if err := verifyResponseEvidence(ctx, e, policy, job, evidence, now); err != nil {
		return "evidence_changed"
	}
	if code := ManualPlanReason(policy, job); code != "" {
		return code
	}
	if job.Answer.Recommendation != IsolateHost {
		return "conclusion_not_eligible"
	}
	if !slices.Contains(job.Answer.References, "rule.id") {
		return "references_incomplete"
	}
	if evidence.Endpoint != nil {
		if slices.Contains(job.Answer.References, "device.endpoint") {
			return ""
		}
	} else {
		for _, fact := range evidence.Facts {
			if (fact.ID == "source.ip" || fact.ID == "destination.ip") && slices.Contains(target.Addresses, fact.Value) && slices.Contains(job.Answer.References, fact.ID) {
				return ""
			}
		}
	}
	return "references_incomplete"
}
