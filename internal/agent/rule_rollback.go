package agent

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/rulepolicy"
)

var (
	errRuleLoadFailed        = errors.New("检测引擎规则装载不完整")
	errRuleReconcileRequired = errors.New("中断的规则发布需要签名核实")
	errPreviousExpired       = errors.New("上一份规则包包含已到期的例外")
	errPreviousUnavailable   = errors.New("缺少与本机上一份规则包匹配的回退授权")
)

// 质量回退使用独立的新命令，不能因为离线检查耗时而越过原包例外有效期。
func qualityRestoreValid(c control.Command, p control.RulePackage, now time.Time) error {
	if p.Authorization.QualitySourceTaskID == "" {
		return nil
	}
	_, policy, err := rulepolicy.Split(p.Text)
	if err != nil || policy.Scoped() {
		return errPreviousUnavailable
	}
	return checkRollbackTime(policy.ValidUntil(), c.ExpiresAt, now)
}

func explicitLoadFailure(err error) bool {
	var rejection *socketRejection
	return errors.Is(err, errRuleLoadFailed) || errors.As(err, &rejection) && rejection.Command == "ruleset-reload-rules"
}

// 检查本机冻结的完整正文。平台的跨域最早到期时间不能替代该机的实际有效期。
func previousRuleExpiry(v ruleTransaction, grant *control.RuleAuthorization) (*time.Time, error) {
	_, policy, err := rulepolicy.Split(string(v.Previous))
	if err != nil || policy.Scoped() {
		return nil, errPreviousUnavailable
	}
	until := policy.ValidUntil()
	if v.Managed {
		if grant == nil || grant.Rollback == nil || grant.Rollback.SHA256 != control.Digest(v.Previous) ||
			grant.Rollback.RuleCount != control.RuleCount(string(v.Previous)) {
			return nil, errPreviousUnavailable
		}
		signed := grant.Rollback.ValidUntil
		if (signed == nil) != (until == nil) || signed != nil && !signed.Equal(*until) {
			return nil, errPreviousUnavailable
		}
	}
	return until, nil
}

func checkRollbackTime(until *time.Time, deadline, now time.Time) error {
	if until != nil && !now.Before(*until) {
		return errPreviousExpired
	}
	if !deadline.IsZero() && !now.Before(deadline) {
		return errPreviousUnavailable
	}
	return nil
}

func (e *Engine) failedRuleLoad(c control.Command, pkg control.RulePackage, v ruleTransaction, cause error) (json.RawMessage, string, error) {
	if v.Managed && !explicitLoadFailure(cause) {
		return nil, "result_unknown", cause
	}
	// 仅在明确失败后消费本次命令中的回退授权。客户端断线不打断已有的本地事务。
	ctx, stop := context.WithTimeout(context.Background(), 30*time.Second)
	defer stop()
	var grant *control.RuleAuthorization
	var deadline time.Time
	if v.Managed {
		grant, deadline = pkg.Authorization, c.ExpiresAt
	}
	stats, err := e.restoreRules(ctx, v, v.TargetSHA256, grant, deadline)
	if err != nil && !errors.Is(err, errPreviousExpired) && !errors.Is(err, errPreviousUnavailable) {
		return nil, "result_unknown", err
	}
	if removeErr := removeDurable(e.ruleJournalPath()); removeErr != nil {
		return nil, "result_unknown", removeErr
	}
	if errors.Is(err, errPreviousExpired) {
		return nil, "rule_rollback_expired", err
	}
	if err != nil {
		return nil, "rule_rollback_unavailable", err
	}
	if !v.Managed {
		return nil, "rule_reload_failed_rolled_back", cause
	}
	b := grant.Rollback
	raw, _ := json.Marshal(map[string]any{
		"rollback_id": b.ID, "deployment": b.Deployment, "target_sha256": pkg.SHA256,
		"package_id": b.PackageID, "revision": b.Revision, "sha256": b.SHA256, "active_sha256": b.SHA256,
		"config_sha256": grant.ConfigSHA256, "profile_sha256": b.ProfileSHA256, "syntax": "passed",
		"engine_ruleset": stats, "applied_at": time.Now().UTC(),
	})
	return raw, "rule_rollback_confirmed", cause
}
