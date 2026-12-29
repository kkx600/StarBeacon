package playbook

import (
	"math"
	"net/netip"
	"slices"
	"time"

	"github.com/kkx600/StarBeacon/internal/assessment"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/decision"
)

const (
	MaxGraphSteps = 32
	MaxAttempts   = 4
	MaxRunResults = MaxGraphSteps * MaxAttempts
)

type Automation struct {
	Level             decision.Level `json:"level"`
	RuleIDs           []string       `json:"rule_ids,omitempty"`
	RuleFamilies      []string       `json:"rule_families,omitempty"`
	AssetGroups       []string       `json:"asset_groups,omitempty"`
	NetworkDomains    []string       `json:"network_domains,omitempty"`
	Verdicts          []string       `json:"verdicts,omitempty"`
	MinimumConfidence float64        `json:"minimum_confidence,omitempty"`
	CooldownSeconds   int            `json:"cooldown_seconds"`
	MaxHourlyRuns     int            `json:"max_hourly_runs"`
}

type VerdictRoute struct {
	Verdict string `json:"verdict"`
	Next    string `json:"next"`
}

// Scope 固定发布修订可触达的两端网络。设备原有注册范围仍需另外核对。
type Scope struct {
	Sources      []string `json:"sources"`
	Destinations []string `json:"destinations"`
}

type Flow struct {
	ID             string             `json:"id"`
	Next           string             `json:"next,omitempty"`
	Otherwise      string             `json:"otherwise,omitempty"`
	OnTimeout      string             `json:"on_timeout,omitempty"`
	OnFailure      string             `json:"on_failure,omitempty"`
	VerdictRoutes  []VerdictRoute     `json:"verdict_routes,omitempty"`
	Condition      string             `json:"condition,omitempty"`
	ApprovalCount  int                `json:"approval_count,omitempty"`
	ApproverIDs    decision.Approvers `json:"approver_ids,omitempty"`
	ChannelIDs     []string           `json:"channel_ids,omitempty"`
	TimeoutSeconds int                `json:"timeout_seconds"`
	MaxAttempts    int                `json:"max_attempts"`
	Scope          *Scope             `json:"scope,omitempty"`
	Compensation   string             `json:"compensation,omitempty"`
}

func (f Flow) edges() []string {
	var paths []string
	for _, id := range []string{f.Next, f.Otherwise, f.OnTimeout, f.OnFailure} {
		if id != "" {
			paths = append(paths, id)
		}
	}
	for _, route := range f.VerdictRoutes {
		paths = append(paths, route.Next)
	}
	return paths
}

func (s Step) Timeout() time.Duration { return time.Duration(s.Flow.TimeoutSeconds) * time.Second }

func (f Flow) Approvals() int { return max(1, f.ApprovalCount) }

func (f Flow) TriageNext(verdict string) string {
	for _, route := range f.VerdictRoutes {
		if route.Verdict == verdict {
			return route.Next
		}
	}
	return f.Next
}

func validKeys(values []string, limit int, valid func(string) bool) bool {
	return len(values) <= limit && len(slices.Compact(sorted(values))) == len(values) && allValid(values, valid)
}

func sorted(values []string) []string {
	copy := slices.Clone(values)
	slices.Sort(copy)
	return copy
}

func allValid(values []string, valid func(string) bool) bool {
	return !slices.ContainsFunc(values, func(value string) bool { return !valid(value) })
}

func validVerdict(value string) bool {
	return slices.Contains([]string{"confirmed", "suspicious", "false_positive", "undetermined"}, value)
}

func (a Automation) valid() bool {
	return a.Level.Valid() && a.CooldownSeconds >= 30 && a.CooldownSeconds <= 86400 && a.MaxHourlyRuns >= 1 && a.MaxHourlyRuns <= 60 &&
		!math.IsNaN(a.MinimumConfidence) && a.MinimumConfidence >= 0 && a.MinimumConfidence <= 1 &&
		validKeys(a.RuleIDs, 32, contract.ValidID) && validKeys(a.RuleFamilies, 16, func(s string) bool { return clean(s, 128, true) }) &&
		validKeys(a.AssetGroups, 16, contract.ValidID) && validKeys(a.NetworkDomains, 16, func(s string) bool { return clean(s, 128, true) }) &&
		validKeys(a.Verdicts, 4, validVerdict)
}

func validPrefix(raw string) bool {
	prefix, err := netip.ParsePrefix(raw)
	return err == nil && prefix == prefix.Masked() && prefix.Bits() > 0 && !prefix.Addr().Is4In6() && prefix.String() == raw
}

func (s Scope) valid() bool {
	return len(s.Sources) > 0 && len(s.Destinations) > 0 && validKeys(s.Sources, 8, validPrefix) && validKeys(s.Destinations, 8, validPrefix)
}

func (s Scope) Contains(a Alert) bool {
	source, destination, err := a.Endpoints()
	return err == nil && containsPrefix(s.Sources, source) && containsPrefix(s.Destinations, destination)
}

func (s Scope) ContainsHost(a Alert, addresses []string, endpoint bool) bool {
	if !endpoint && !s.Contains(a) || endpoint && a.SourceIP != "" && !containsPrefix(s.Sources, a.SourceIP) ||
		endpoint && a.DestinationIP != "" && !containsPrefix(s.Destinations, a.DestinationIP) {
		return false
	}
	return len(addresses) > 0 && allValid(addresses, func(ip string) bool { return containsPrefix(s.Destinations, ip) })
}

func containsPrefix(prefixes []string, raw string) bool {
	addr, err := netip.ParseAddr(raw)
	return err == nil && slices.ContainsFunc(prefixes, func(s string) bool {
		prefix, err := netip.ParsePrefix(s)
		return err == nil && prefix.Contains(addr)
	})
}

func (s Step) validFlow() bool {
	f := s.Flow
	if f == nil || !contract.ValidID(f.ID) || !clean(s.Name, 128, true) || !clean(s.Description, 240, false) ||
		f.TimeoutSeconds < 1 || f.TimeoutSeconds > 3600 || f.MaxAttempts < 1 || f.MaxAttempts > MaxAttempts ||
		s.MinimumSeverity != "" && (s.Kind != "trigger" || severityLevel(s.MinimumSeverity) == 0) ||
		s.Model != nil && s.Kind != "triage" || s.Plugin != nil && s.Kind != "plugin" || s.Gateway != nil && s.Kind != "gateway" ||
		f.Scope != nil && (!s.IsAction() || !f.Scope.valid()) || f.Otherwise != "" && s.Kind != "condition" ||
		f.Condition != "" && s.Kind != "condition" || len(f.VerdictRoutes) != 0 && s.Kind != "triage" ||
		(f.ApprovalCount != 0 || len(f.ApproverIDs) != 0) && s.Kind != "approval" && !s.IsAction() ||
		f.ApprovalCount < 0 || f.ApprovalCount > decision.MaxApprovals ||
		!f.ApproverIDs.Valid(f.Approvals()) ||
		f.Compensation != "" && s.Kind != "compensate" || !validKeys(f.ChannelIDs, 8, contract.ValidID) || len(f.ChannelIDs) > 0 && s.Kind != "notify" {
		return false
	}
	if s.Kind == "end" {
		return len(f.edges()) == 0
	}
	if !contract.ValidID(f.Next) {
		return false
	}
	switch s.Kind {
	case "condition":
		return contract.ValidID(f.Otherwise) && slices.Contains([]string{"confirmed", "high_severity", "confidence_met"}, f.Condition)
	case "triage":
		seen := make(map[string]bool)
		for _, route := range f.VerdictRoutes {
			if !validVerdict(route.Verdict) || !contract.ValidID(route.Next) || seen[route.Verdict] {
				return false
			}
			seen[route.Verdict] = true
		}
		return true
	case "compensate":
		return f.Compensation == "expiry" || f.Compensation == "release"
	case "trigger", "protection", "approval", "plugin", "gateway", "verify", "notify", "record":
		return true
	default:
		return false
	}
}

func (d Definition) validGraph() bool {
	if !clean(d.Name, 128, true) || !d.Automation.valid() || len(d.Steps) < 2 || len(d.Steps) > MaxGraphSteps || d.Steps[0].Kind != "trigger" {
		return false
	}
	nodes := make(map[string]Step, len(d.Steps))
	for i, step := range d.Steps {
		if !step.validFlow() || i > 0 && step.Kind == "trigger" || nodes[step.Flow.ID].Flow != nil {
			return false
		}
		nodes[step.Flow.ID] = step
	}
	visited := make(map[string]uint8, len(nodes))
	var visit func(string) bool
	visit = func(id string) bool {
		step, exists := nodes[id]
		if !exists || visited[id] == 1 {
			return false
		}
		if visited[id] == 2 {
			return true
		}
		visited[id] = 1
		if !allValid(step.Flow.edges(), visit) {
			return false
		}
		visited[id] = 2
		return true
	}
	return visit(d.Steps[0].Flow.ID) && len(visited) == len(nodes)
}

func (d Definition) Step(id string) (Step, bool) {
	for _, s := range d.Steps {
		if s.Flow != nil && s.Flow.ID == id {
			return s, true
		}
	}
	return Step{}, false
}

// Parent 返回唯一直连的正常出口。异常出口不能绕过设备保护链。
func (d Definition) Parent(id string) (Step, bool) {
	var parent Step
	for _, s := range d.Steps {
		for _, target := range s.Flow.edges() {
			if target == id {
				if parent.Flow != nil || s.Flow.Next != id {
					return Step{}, false
				}
				parent = s
			}
		}
	}
	return parent, parent.Flow != nil
}

func (d Definition) ActionAfterProtection(protection Step) (Step, bool) {
	action, ok := d.Step(protection.Flow.Next)
	if ok && action.Kind == "approval" {
		action, ok = d.Step(action.Flow.Next)
	}
	return action, ok && action.IsAction()
}

func (d Definition) guardedGraphAction(s Step) bool {
	prev, ok := d.Parent(s.Flow.ID)
	if ok && prev.Kind == "approval" {
		prev, ok = d.Parent(prev.Flow.ID)
	}
	verify, exists := d.Step(s.Flow.Next)
	if !ok || prev.Kind != "protection" || !exists || verify.Kind != "verify" {
		return false
	}
	v, singleVerify := d.Parent(verify.Flow.ID)
	end, exists := d.Step(verify.Flow.Next)
	if !singleVerify || v.Flow.ID != s.Flow.ID || !exists || end.Kind != "compensate" {
		return false
	}
	c, singleCompensation := d.Parent(end.Flow.ID)
	return singleCompensation && c.Flow.ID == verify.Flow.ID
}

func (d Definition) automaticIssues() []Issue {
	issues := []Issue{}
	if !d.validGraph() {
		return append(issues, Issue{Code: "invalid_graph"})
	}
	withoutTriage := d.reachableWithoutTriage()
	triage := false
	for i, step := range d.Steps {
		code := ""
		switch step.Kind {
		case "triage":
			if triage || step.Model == nil || !step.Model.valid() {
				code = "model_binding"
			}
			triage = true
		case "plugin":
			if step.Plugin == nil || !step.Plugin.valid() || step.Flow.Scope == nil {
				code = "plugin_binding"
			}
		case "gateway":
			if step.Gateway == nil || !step.Gateway.valid() || step.Flow.Scope == nil {
				code = "gateway_binding"
			}
		case "protection":
			if _, ok := d.ActionAfterProtection(step); !ok {
				code = "unbound_guard"
			}
		case "verify", "compensate":
			parent, ok := d.Parent(step.Flow.ID)
			if !ok || step.Kind == "verify" && !parent.IsAction() || step.Kind == "compensate" && parent.Kind != "verify" {
				code = "unbound_guard"
			}
		}
		if code == "" && step.IsAction() && !d.guardedGraphAction(step) {
			code = "action_guards"
		}
		if code == "" && step.IsAction() && withoutTriage[step.Flow.ID] {
			code = "action_before_triage"
		}
		if code != "" {
			issues = append(issues, Issue{Step: i, Code: code})
		}
	}
	if !triage && (len(d.Automation.Verdicts) > 0 || d.Automation.MinimumConfidence > 0 || slices.ContainsFunc(d.Steps, Step.IsAction)) {
		issues = append(issues, Issue{Code: "triage_required"})
	}
	return issues
}

// 研判失败或超时的出口可以通知人工，但不得在未取得研判时调用设备。
func (d Definition) reachableWithoutTriage() map[string]bool {
	reachable := make(map[string]bool, len(d.Steps))
	var walk func(string)
	walk = func(id string) {
		if id == "" || reachable[id] {
			return
		}
		reachable[id] = true
		step, _ := d.Step(id)
		if step.Kind == "triage" {
			walk(step.Flow.OnFailure)
			walk(step.Flow.OnTimeout)
			return
		}
		for _, next := range step.Flow.edges() {
			walk(next)
		}
	}
	walk(d.Steps[0].Flow.ID)
	return reachable
}

type ApprovalDecision struct {
	ActorID  string    `json:"actor_id"`
	Revision int64     `json:"revision"`
	At       time.Time `json:"at"`
}

type AutomaticApproval struct {
	SHA256   string `json:"sha256"`
	StepID   string `json:"step_id"`
	ActionID string `json:"action_id,omitempty"`
	Required int    `json:"required"`
	// ApproverIDs 是发起确认时确定的各级审批人。
	ApproverIDs decision.Approvers `json:"approver_ids,omitempty"`
	Deadline    time.Time          `json:"deadline"`
	Decisions   []ApprovalDecision `json:"decisions"`
}

type ApprovalInput struct {
	SHA256   string `json:"sha256"`
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

func (a ApprovalInput) Valid() bool {
	return assessment.ValidDigest(a.SHA256) && (a.Decision == "approve" || a.Decision == "reject") && clean(a.Reason, 240, a.Decision == "reject")
}

type Effect struct {
	StepID     string     `json:"step_id"`
	Kind       string     `json:"kind"`
	TaskID     string     `json:"task_id,omitempty"`
	Reference  string     `json:"reference,omitempty"`
	LeaseUntil *time.Time `json:"lease_until,omitempty"`
	Method     string     `json:"method"`
	State      string     `json:"state"`
	UndoTaskID string     `json:"undo_task_id,omitempty"`
	UndoUntil  *time.Time `json:"undo_until,omitempty"`
}

type Execution struct {
	State       string             `json:"state"`
	StepID      string             `json:"step_id,omitempty"`
	Code        string             `json:"code,omitempty"`
	Deadline    *time.Time         `json:"deadline,omitempty"`
	Attempt     int                `json:"attempt,omitempty"`
	Approval    *AutomaticApproval `json:"approval,omitempty"`
	Effects     []Effect           `json:"effects,omitempty"`
	FinalState  string             `json:"final_state,omitempty"`
	ResumeAt    string             `json:"resume_at,omitempty"`
	MergedCount int                `json:"merged_count,omitempty"`
	CancelledAt *time.Time         `json:"cancelled_at,omitempty"`
}

func (x Execution) Active() bool {
	return slices.Contains([]string{"queued", "running", "awaiting_confirmation", "compensating"}, x.State)
}

func (x Execution) Valid(d Definition) bool {
	if d.Automation == nil || x.Attempt < 0 || x.Attempt > MaxAttempts || x.MergedCount < 0 || len(x.Effects) > MaxGraphSteps ||
		(!x.Active() && !slices.Contains([]string{"completed", "failed", "cancelled", "unknown", "skipped"}, x.State)) {
		return false
	}
	if x.Active() && x.State != "compensating" {
		if _, exists := d.Step(x.StepID); !exists {
			return false
		}
	}
	for _, effect := range x.Effects {
		step, exists := d.Step(effect.StepID)
		if !exists || !step.IsAction() || step.Kind != effect.Kind ||
			!slices.Contains([]string{"pending", "verified", "undone", "unknown", "not_applied"}, effect.State) ||
			(effect.Method != "release" && effect.Method != "expiry") ||
			!contract.ValidID(effect.Reference) || effect.Kind == "plugin" && effect.TaskID != effect.Reference ||
			effect.TaskID != "" && !contract.ValidID(effect.TaskID) || effect.UndoTaskID != "" && (!contract.ValidID(effect.UndoTaskID) || effect.UndoUntil == nil) {
			return false
		}
	}
	return x.State != "awaiting_confirmation" || x.Approval != nil && x.Approval.StepID == x.StepID &&
		assessment.ValidDigest(x.Approval.SHA256) && x.Approval.Required >= 1 && x.Approval.Required <= decision.MaxApprovals &&
		len(x.Approval.Decisions) < x.Approval.Required
}
