package decision

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/inventory"
	"github.com/kkx600/StarBeacon/internal/response"
)

func TestIsolationEvidenceRequiresCurrentHighImpactBindingAndReferences(t *testing.T) {
	e, policy, job, request, now := responseMaterial(t)
	policy.Definition.CandidateAction = IsolateHost
	policy.DefinitionSHA256 = Digest(policy.Definition)
	result, err := Evaluate(context.Background(), policy, job, now)
	if err != nil {
		t.Fatal(err)
	}
	ref := response.AssetRef{AssetID: "asset_owned", AssetRevision: 4}
	binding := IsolationBinding{AssetRef: ref, EDRBinding: inventory.EDRBinding{SensorID: request.SensorID,
		RegistrationID: request.RegistrationID, ConnectorID: request.ConnectorID, DeviceID: "device_owned",
		ConfigSHA256: request.ConfigSHA256, HostID: "terminal_owned"}}
	target := response.HostTarget{AssetRef: ref, HostID: binding.HostID, Addresses: []string{"192.0.2.10"}}
	e.Policy, e.Result, e.Isolation = policy, result, &binding
	e, err = e.Seal()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		recommendation string
		references     []string
		want           string
	}{
		{"investigate", []string{"source.ip", "rule.id"}, "conclusion_not_eligible"},
		{IsolateHost, []string{"source.ip"}, "references_incomplete"},
		{IsolateHost, []string{"source.ip", "rule.id"}, ""},
	} {
		job.Answer.Recommendation, job.Answer.References = tc.recommendation, tc.references
		if code := IsolationEvidence(context.Background(), e, policy, job, job.Evidence, target, now); code != tc.want {
			t.Fatal("材料没有按动作建议与实际引用核对", code, tc.want)
		}
	}
	wrongTarget := target
	wrongTarget.HostID = "terminal_other"
	if code := IsolationEvidence(context.Background(), e, policy, job, job.Evidence, wrongTarget, now); code != "isolation_binding_unavailable" {
		t.Fatal("设备授权接受了非原终端", code)
	}
	if code := IsolationEvidence(context.Background(), e, policy, job, job.Evidence, target, now.Add(3*time.Hour)); code != "evidence_changed" {
		t.Fatal("超过证据窗口仍可隔离", code)
	}
	copyPlan := SummarizePlan(Conditional, IsolateHost, job.Evidence.SHA256, *job.Answer)
	copyPlan.Isolation = &binding
	if !copyPlan.valid() {
		t.Fatal("当前高影响隔离方案无效")
	}
	copyPlan.Impact = "small"
	if copyPlan.valid() {
		t.Fatal("隔离被降为低影响动作")
	}
	copyPlan.Impact, copyPlan.Action = "high", "block_source"
	if copyPlan.valid() {
		t.Fatal("IP 封禁携带了终端授权")
	}
	invalid := e
	invalid.Result.TargetIP = "192.0.2.10"
	if _, err := invalid.Seal(); err == nil {
		t.Fatal("隔离评估携带了替代 IP")
	}
	blocked := binding
	blocked.Protected = true
	invalid = e
	invalid.Isolation = &blocked
	if _, err := invalid.Seal(); err == nil {
		t.Fatal("受保护终端通过了评估归档校验")
	}
	request.Asset = &ref
	request.EvaluationSHA256 = e.SHA256
	record := ResponseRecord{SchemaVersion: ResponseSchema, TenantID: e.TenantID, ID: "decision_response_owned",
		CreatedBy: e.CreatedBy, CreatedAt: now, ExpiresAt: now.Add(time.Hour), EvaluationID: e.ID, EvaluationSHA256: e.SHA256,
		PolicyID: policy.ID, PolicyRevision: policy.Revision, DefinitionSHA256: policy.DefinitionSHA256, TriageID: job.ID,
		EvidenceSHA256: job.Evidence.SHA256, Request: request, TaskID: "task_owned", Isolation: &binding}
	if _, err := record.Seal(); err != nil {
		t.Fatal("合法原资产授权无法存档", err)
	}
	for _, mutate := range []func(*ResponseRecord){
		func(v *ResponseRecord) { v.TargetIP = "192.0.2.10" },
		func(v *ResponseRecord) { v.Isolation = nil },
		func(v *ResponseRecord) { v.Request.ConfigSHA256 = strings.Repeat("b", 64) },
		func(v *ResponseRecord) {
			v.Request.Asset = &response.AssetRef{AssetID: "other_asset", AssetRevision: 1}
		},
	} {
		altered := record
		mutate(&altered)
		if _, err := altered.Seal(); err == nil {
			t.Fatal("授权档案混合 IP 和终端或更换了原绑定")
		}
	}
}
