package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/rulepolicy"
)

type activeRulePolicy struct {
	ThresholdSHA256 string                   `json:"threshold_sha256"`
	NextExpiry      *time.Time               `json:"next_expiry,omitempty"`
	AppliedAt       time.Time                `json:"applied_at"`
	Active          int                      `json:"active"`
	Declarations    *rulepolicy.Declarations `json:"declarations,omitempty"`
}

func (s *CaptureSupervisor) ruleThreshold(rules string, at time.Time) ([]byte, *activeRulePolicy, error) {
	_, policy, err := rulepolicy.Split(rules)
	if err != nil {
		return nil, nil, err
	}
	data, due, err := rulepolicy.Render(policy, s.thresholdBase, at)
	if err != nil || len(data) > 1024*1024 {
		return nil, nil, rulepolicy.ErrPolicy
	}
	declarations, inspectErr := rulepolicy.InspectDeclarations(rules, data)
	if len(policy.Entries) == 0 && (inspectErr != nil || declarations == (rulepolicy.Declarations{})) {
		return data, nil, nil
	}
	result := &activeRulePolicy{ThresholdSHA256: control.Digest(data), NextExpiry: due}
	if inspectErr == nil {
		result.Declarations = &declarations
	}
	for _, entry := range policy.Entries {
		if entry.ExpiresAt.After(at) {
			result.Active++
		}
	}
	return data, result, nil
}

// replaceRuleThreshold 复用规则事务持有的互斥锁。先核对运行配置路径，再写入本管理器的辅助文件。
func (s *CaptureSupervisor) replaceRuleThreshold(ctx context.Context, rules string) (*activeRulePolicy, error) {
	path := filepath.Join(s.root, "threshold.config")
	raw, err := socketCommand(ctx, s.Engine.Config.SuricataSocket, "conf-get", map[string]any{"variable": "threshold-file"})
	var configured string
	if err != nil || json.Unmarshal(raw, &configured) != nil || configured != path {
		return nil, errors.New("运行引擎的告警例外文件未绑定托管位置")
	}
	data, policy, err := s.ruleThreshold(rules, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	sha := control.Digest(data)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active == nil {
		return nil, errors.New("托管检测引擎未运行")
	}
	before, err := ruleFileDigest(path, 1024*1024)
	if err != nil || before != s.active.aux["threshold.config"] {
		return nil, errors.New("托管告警例外文件在事务期间发生变化")
	}
	if before != sha {
		if err := durableFile(path, data); err != nil {
			return nil, err
		}
	}
	exact, err := ruleFileDigest(path, 1024*1024)
	if err != nil || exact != sha {
		return nil, errors.New("告警例外文件回读与目标不同")
	}
	s.active.aux["threshold.config"] = sha
	return policy, nil
}

func (s *CaptureSupervisor) confirmRulePolicy(rulesSHA string, policy *activeRulePolicy) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active == nil {
		return
	}
	s.active.rulesSHA = rulesSHA
	if policy != nil {
		value := *policy
		value.AppliedAt = time.Now().UTC()
		policy = &value
	}
	s.state.RulePolicy = policy
}

func (s *CaptureSupervisor) refreshExpiredRulePolicy(ctx context.Context) {
	s.mu.RLock()
	policy := s.state.RulePolicy
	s.mu.RUnlock()
	if policy == nil || policy.NextExpiry == nil || policy.NextExpiry.After(time.Now()) || !s.Engine.ruleApplyMu.TryLock() {
		return
	}
	defer s.Engine.ruleApplyMu.Unlock()
	call, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := s.expireRulePolicy(call); err != nil {
		s.failure("rule_policy_expiry_pending")
		return
	}
	s.mu.Lock()
	if s.state.ErrorCode == "rule_policy_expiry_pending" && s.state.Revision == s.state.AppliedRevision {
		s.state.Status, s.state.ErrorCode, s.state.ObservedAt = "running", "", time.Now().UTC()
	}
	s.mu.Unlock()
}

func (s *CaptureSupervisor) expireRulePolicy(ctx context.Context) error {
	if _, err := os.Lstat(s.Engine.ruleJournalPath()); !errors.Is(err, os.ErrNotExist) {
		return errors.New("规则事务尚待恢复")
	}
	if err := s.Engine.ensureManagedPath(ctx); err != nil {
		return err
	}
	raw, err := readRegularBounded(s.Engine.Config.SuricataRulesPath, control.MaxRuleText, true)
	if err != nil {
		return err
	}
	sha := control.Digest(raw)
	s.mu.RLock()
	bound := s.active != nil && s.active.rulesSHA == sha
	s.mu.RUnlock()
	if !bound {
		return errors.New("已运行的规则修订无法对应告警例外到期计划")
	}
	policy, err := s.replaceRuleThreshold(ctx, string(raw))
	if err != nil {
		return err
	}
	if _, err := s.Engine.reloadAndRead(ctx, ruleCount(string(raw))); err != nil {
		return err
	}
	if err := s.Check(ctx); err != nil {
		return err
	}
	s.confirmRulePolicy(sha, policy)
	return nil
}
