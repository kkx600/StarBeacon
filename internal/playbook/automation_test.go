package playbook

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/decision"
)

func automationGraph(t *testing.T) Definition {
	t.Helper()
	const graph = `{
		"name":"受控自动编排",
		"automation":{"level":"approval","cooldown_seconds":60,"max_hourly_runs":2,
			"rule_ids":["10001"],"rule_families":["告警规则族"],"asset_groups":["group_core"],"network_domains":["应用区"],
			"verdicts":["confirmed"],"minimum_confidence":0.8},
		"steps":[
			{"kind":"trigger","name":"告警","description":"","minimum_severity":"medium","flow":{"id":"trigger","next":"triage","timeout_seconds":60,"max_attempts":1}},
			{"kind":"triage","name":"模型研判","description":"","model":{"id":"model_one","revision":1,"minimum_confidence":0.8},
			 "flow":{"id":"triage","next":"test","verdict_routes":[{"verdict":"false_positive","next":"end"}],"timeout_seconds":120,"max_attempts":3}},
			{"kind":"condition","name":"检查","description":"","flow":{"id":"test","next":"guard","otherwise":"record","condition":"confirmed","timeout_seconds":60,"max_attempts":1}},
			{"kind":"protection","name":"保护","description":"","flow":{"id":"guard","next":"review","on_failure":"record","timeout_seconds":60,"max_attempts":1}},
			{"kind":"approval","name":"确认","description":"","flow":{"id":"review","next":"action","on_timeout":"record","approval_count":2,
			 "approver_ids":["user_one","user_two"],"timeout_seconds":180,"max_attempts":1}},
			{"kind":"plugin","name":"响应","description":"","plugin":{"policy":{"id":"policy_one","revision":1},"sensor_id":"sensor_one",
			 "registration_id":"registration_one","connector_id":"device_one","config_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","ttl_seconds":60},
			 "flow":{"id":"action","next":"verify","scope":{"sources":["192.0.2.0/24"],"destinations":["198.51.100.0/24"]},"timeout_seconds":120,"max_attempts":2}},
			{"kind":"verify","name":"回读","description":"","flow":{"id":"verify","next":"undo","timeout_seconds":120,"max_attempts":1}},
			{"kind":"compensate","name":"补偿","description":"","flow":{"id":"undo","next":"record","compensation":"release","timeout_seconds":60,"max_attempts":1}},
			{"kind":"record","name":"记录","description":"","flow":{"id":"record","next":"end","timeout_seconds":60,"max_attempts":1}},
			{"kind":"end","name":"结束","description":"","flow":{"id":"end","timeout_seconds":60,"max_attempts":1}}
		]}`
	var d Definition
	if err := json.Unmarshal([]byte(graph), &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestAutomaticPlaybookGraphRequiresReachableBoundedPaths(t *testing.T) {
	d := automationGraph(t)
	if !d.ValidDraft() || len(d.Issues()) != 0 {
		t.Fatal("有效图未通过", d.Issues())
	}
	p, ok := d.Parent("action")
	if !ok || p.Flow.ID != "review" || p.Timeout() != 3*time.Minute || p.Flow.Approvals() != 2 {
		t.Fatal("确认顺序和时限未绑定", p)
	}
	if d.Steps[1].Flow.TriageNext("false_positive") != "end" || d.Steps[1].Flow.TriageNext("confirmed") != "test" {
		t.Fatal("研判出口错误")
	}
	for _, tc := range []struct {
		name string
		edit func(*Definition)
	}{
		{"启动预算不合法", func(d *Definition) { d.Automation.MaxHourlyRuns = 0 }},
		{"重复规则", func(d *Definition) { d.Automation.RuleIDs = []string{"10001", "10001"} }},
		{"级别未知", func(d *Definition) { d.Automation.Level = decision.Level("invalid") }},
		{"超过图上限", func(d *Definition) { d.Steps = append(d.Steps, make([]Step, MaxGraphSteps)...) }},
		{"回路", func(d *Definition) { d.Steps[8].Flow.Next = "test" }},
		{"重复步骤标识", func(d *Definition) { d.Steps[2].Flow.ID = "triage" }},
		{"缺少出口", func(d *Definition) { d.Steps[2].Flow.Otherwise = "" }},
		{"出口不存在", func(d *Definition) { d.Steps[3].Flow.Next = "missing" }},
		{"不可达步骤", func(d *Definition) { d.Steps[0].Flow.Next = "test" }},
		{"结束还有出口", func(d *Definition) { d.Steps[9].Flow.Next = "record" }},
		{"重复研判出口", func(d *Definition) {
			f := d.Steps[1].Flow
			f.VerdictRoutes = append(f.VerdictRoutes, f.VerdictRoutes[0])
		}},
		{"补偿方式无效", func(d *Definition) { d.Steps[7].Flow.Compensation = "" }},
		{"动作外添加范围", func(d *Definition) { d.Steps[3].Flow.Scope = d.Steps[5].Flow.Scope }},
		{"不接受无限网段", func(d *Definition) { d.Steps[5].Flow.Scope.Sources = []string{"0.0.0.0/0"} }},
		{"不接受未对齐网段", func(d *Definition) { d.Steps[5].Flow.Scope.Sources = []string{"192.0.2.4/24"} }},
		{"无界重试", func(d *Definition) { d.Steps[5].Flow.MaxAttempts = MaxAttempts + 1 }},
		{"确认人重复", func(d *Definition) { d.Steps[4].Flow.ApproverIDs[1] = decision.ApproverLevel{"user_one"} }},
		{"仅有插件步骤可绑定插件", func(d *Definition) { d.Steps[4].Plugin = d.Steps[5].Plugin }},
		{"不接受自定义脚本", func(d *Definition) { d.Steps[8].Kind = "script" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := automationGraph(t)
			tc.edit(&d)
			if d.ValidDraft() || len(d.Issues()) != 1 || d.Issues()[0].Code != "invalid_graph" {
				t.Fatal("无效编排图通过校验", d.Issues())
			}
		})
	}
}

func TestAutomaticPlaybookBlocksActionPathsBypassingProtectionOrTriage(t *testing.T) {
	for _, tc := range []struct {
		code string
		edit func(*Definition)
	}{
		{"action_guards", func(d *Definition) { d.Steps[2].Flow.Otherwise = "action" }},
		{"action_before_triage", func(d *Definition) { d.Steps[0].Flow.OnTimeout = "guard" }},
		{"action_before_triage", func(d *Definition) { d.Steps[1].Flow.OnFailure = "guard" }},
		{"model_binding", func(d *Definition) { d.Steps[1].Model = nil }},
		{"plugin_binding", func(d *Definition) { d.Steps[5].Plugin = nil }},
		{"gateway_binding", func(d *Definition) { d.Steps[5].Kind, d.Steps[5].Plugin = "gateway", nil }},
		{"unbound_guard", func(d *Definition) { d.Steps[3].Flow.Next, d.Steps[2].Flow.Otherwise = "record", "review" }},
	} {
		t.Run(tc.code, func(t *testing.T) {
			d := automationGraph(t)
			tc.edit(&d)
			if !d.ValidDraft() || !slices.ContainsFunc(d.Issues(), func(i Issue) bool { return i.Code == tc.code }) {
				t.Fatal("危险的编排动作未被拦截", d.Issues())
			}
		})
	}
}

func TestAutomaticPlaybookScopesAndReviewState(t *testing.T) {
	d := automationGraph(t)
	scope := d.Steps[5].Flow.Scope
	good := Alert{SourceIP: "192.0.2.50", DestinationIP: "198.51.100.2"}
	if !scope.Contains(good) || scope.Contains(Alert{}) || scope.Contains(Alert{SourceIP: "203.0.113.1", DestinationIP: good.DestinationIP}) {
		t.Fatal("通信用两个不同网段核对")
	}
	if !scope.ContainsHost(Alert{}, []string{good.DestinationIP}, true) || scope.ContainsHost(Alert{}, []string{good.DestinationIP}, false) ||
		scope.ContainsHost(good, []string{good.DestinationIP, "203.0.113.2"}, false) || scope.ContainsHost(good, nil, false) {
		t.Fatal("EDR 稳定身份和所有注册地址必须在范围内")
	}
	now := time.Now()
	digest := strings.Repeat("a", 64)
	x := Execution{State: "awaiting_confirmation", StepID: "review", Attempt: 1, Approval: &AutomaticApproval{
		StepID: "review", SHA256: digest, Required: 2, Deadline: now.Add(time.Minute),
		Decisions: []ApprovalDecision{{ActorID: "user_one", Revision: 1, At: now}},
	}}
	r := Run{Automation: &x, Definition: d}
	r.RefreshState()
	if !x.Valid(d) || !x.Active() || r.State != "awaiting_confirmation" || r.StepKey != "" {
		t.Fatal("已持久的审批不能进入手工步骤路径")
	}
	if step, ok := r.Current(); !ok || step.Kind != "approval" {
		t.Fatal("未恢复正确的审批步骤")
	}
	x.Approval.Decisions = append(x.Approval.Decisions, ApprovalDecision{ActorID: "user_two"})
	if x.Valid(d) {
		t.Fatal("已凑齐审批仍在等下一人")
	}
	x.State = "cancelled"
	r.RefreshState()
	if _, ok := r.Current(); x.Active() || !x.Valid(d) || ok {
		t.Fatal("取消后仍调度步骤")
	}
	for _, v := range []ApprovalInput{{SHA256: digest, Decision: "approve"}, {SHA256: digest, Decision: "reject", Reason: "范围待核对"}} {
		if !v.Valid() {
			t.Fatal("有效审批被拒绝")
		}
	}
	for _, v := range []ApprovalInput{{SHA256: digest, Decision: "reject"}, {SHA256: digest, Decision: "grant"}, {SHA256: "bad", Decision: "approve"}} {
		if v.Valid() {
			t.Fatal("无效审批通过")
		}
	}
}
