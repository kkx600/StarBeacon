package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/rulepolicy"
	"github.com/kkx600/StarBeacon/internal/rulesync"
)

func TestRollbackSignatureAndDeploymentWatermark(t *testing.T) {
	m, private := taskFixture(t, terminalRunner{})
	now := time.Now().UTC()
	c := control.Command{ID: "task_new", Kind: "rules.apply", TenantID: m.WAL.TenantID, SensorID: m.WAL.SensorID, RegistrationID: m.WAL.RegistrationID, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	digest := control.Digest([]byte("验证回执"))
	grant := &control.RuleAuthorization{ValidationTaskID: "validate", PositiveReplayTaskID: "positive", NegativeReplayTaskID: "negative",
		ExpectedRulesSHA256: control.Digest([]byte(recoveryPrevious)), ConfigSHA256: digest, ProfileSHA256: digest,
		ValidationReceiptSHA256: digest, PositiveReceiptSHA256: digest, NegativeReceiptSHA256: digest, Deployment: 5}
	p := control.RulePackage{PackageID: "pkg", Revision: 2, EngineVersion: "8.0.7", Text: recoveryTarget, SHA256: control.Digest([]byte(recoveryTarget)), Authorization: grant}
	b := &control.RuleRollback{ID: "rollback_one", SourceTaskID: "task_prior", PackageID: "pkg", Revision: 1, Deployment: 6, RuleCount: 1, SHA256: grant.ExpectedRulesSHA256, ProfileSHA256: digest}
	grant.Rollback = b
	b.Sign(c, p, private)
	accept := func() error {
		c.Payload, _ = control.RulePayload(p)
		raw, signature, err := control.Encode(c, private)
		if err != nil {
			return err
		}
		return m.Accept(raw, signature)
	}
	c.ID = "task_copied"
	if accept() == nil {
		t.Fatal("跨任务移用旧回退授权")
	}
	c.ID = "task_new"
	b.Revision = 3
	if accept() == nil {
		t.Fatal("接受了被替换的回退修订")
	}
	b.Revision = 1
	if err := accept(); err != nil {
		t.Fatal(err)
	}
	if err := accept(); err != nil {
		t.Fatal("相同命令重复投递没有回读原任务", err)
	}
	if len(m.queue) != 1 {
		t.Fatal("重复执行装载")
	}
	<-m.queue
	var err error
	m, err = NewTaskManager(m.WAL, m.PublicKey, terminalRunner{})
	if err != nil {
		t.Fatal(err)
	}
	c.ID = "task_stale"
	grant.Deployment = 3
	b.Deployment = 4
	b.Sign(c, p, private)
	if err := accept(); err != nil {
		t.Fatal(err)
	}
	task, err := m.Task(c.ID)
	if err != nil || task.Receipt.Code != "stale_rule_deployment" || len(m.queue) != 0 {
		t.Fatal("重启后重新执行较低部署序号", err, task.Receipt.Code)
	}
}

func TestRollbackExpiryAndUncertainResults(t *testing.T) {
	now := time.Now().UTC()
	expires := now.Add(-time.Minute)
	text, err := rulepolicy.Encode(recoveryPrevious, rulepolicy.Policy{Author: "admin", RegisteredAt: now.Add(-time.Hour), Entries: []rulepolicy.Entry{
		{SID: 1000001, Kind: "suppress", Track: "by_src", Ranges: []string{"192.0.2.3/32"}, Reason: "测试原包期限", ExpiresAt: expires},
	}})
	if err != nil {
		t.Fatal(err)
	}
	e, v := recoveryFixture(t)
	v.Previous = []byte(text)
	v.Managed = true
	b := &control.RuleRollback{RuleCount: 1, SHA256: control.Digest(v.Previous), ValidUntil: &expires}
	p := control.RulePackage{SHA256: v.TargetSHA256, Authorization: &control.RuleAuthorization{Rollback: b, Deployment: 1}}
	c := control.Command{ID: v.TaskID, ExpiresAt: now.Add(time.Minute)}
	restore := control.RulePackage{Text: text, Authorization: &control.RuleAuthorization{QualitySourceTaskID: "prior", Deployment: 3}}
	if qualityRestoreValid(c, restore, expires.Add(-time.Nanosecond)) != nil || !errors.Is(qualityRestoreValid(c, restore, expires), errPreviousExpired) {
		t.Fatal("质量回退未按原文核对到期时点")
	}
	until, err := previousRuleExpiry(v, p.Authorization)
	if err != nil || until == nil || !until.Equal(expires) || checkRollbackTime(until, c.ExpiresAt, expires.Add(-time.Nanosecond)) != nil ||
		!errors.Is(checkRollbackTime(until, c.ExpiresAt, expires), errPreviousExpired) || b.Effective(expires) {
		t.Fatal("例外在到期瞬间仍能回退", err)
	}
	saveRecoveryFixture(t, e, v)
	for _, cause := range []error{context.DeadlineExceeded, &socketRejection{Command: "ruleset-stats"}, errors.New("装载回读格式有误")} {
		if _, code, err := e.failedRuleLoad(c, p, v, cause); code != "result_unknown" || err == nil {
			t.Fatal("未知结果触发自动处置", code)
		}
		if _, err := os.Stat(e.ruleJournalPath()); err != nil {
			t.Fatal("丢失待核实事务", err)
		}
	}
	if _, code, err := e.failedRuleLoad(c, p, v, &socketRejection{Command: "ruleset-reload-rules"}); code != "rule_rollback_expired" || !errors.Is(err, errPreviousExpired) {
		t.Fatal("已到期的例外重新装载", code, err)
	}
	if _, err := os.Stat(e.ruleJournalPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("到期例外阻塞下次管理员发布", err)
	}
	saveRecoveryFixture(t, e, v)
	p.Authorization.Rollback = nil
	if _, code, err := e.failedRuleLoad(c, p, v, errRuleLoadFailed); code != "rule_rollback_unavailable" || err == nil {
		t.Fatal("没有已验证原包仍回退", code, err)
	}
	if raw, err := os.ReadFile(v.Path); err != nil || string(raw) != recoveryTarget {
		t.Fatal("未经授权恢复历史文件", err)
	}
}

// 从已经装载的候选包开始，经普通签名任务执行入口重新检查、重载并读取原包。
func TestRuleQualityNativeRestore(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	e, v := nativeRuleControl(t, ctx, nativeRuleControlOptions{managedThreshold: true})
	config, profile, err := offlineConfig(e.Config.SuricataConfig, t.TempDir(), recoveryPrevious)
	if err != nil {
		t.Fatal(err)
	}
	proof := control.Digest([]byte("已验证的原包"))
	p := control.RulePackage{PackageID: "pkg_original", Revision: 1, EngineVersion: "8.0.7", Text: recoveryPrevious, SHA256: control.Digest(v.Previous),
		Authorization: &control.RuleAuthorization{Deployment: 5, QualitySourceTaskID: "task_previous", ExpectedRulesSHA256: v.TargetSHA256, ConfigSHA256: config,
			ProfileSHA256: control.Digest([]byte(profile)), ValidationTaskID: "validate", PositiveReplayTaskID: "positive", NegativeReplayTaskID: "negative",
			ValidationReceiptSHA256: proof, PositiveReceiptSHA256: proof, NegativeReceiptSHA256: proof}}
	payload, err := control.RulePayload(p)
	if err != nil {
		t.Fatal(err)
	}
	c := control.Command{ID: "task_quality_restore", Kind: "rules.apply", Payload: payload, ExpiresAt: time.Now().UTC().Add(time.Minute)}
	raw, code, err := e.Execute(ctx, c)
	if err != nil || code != "" || !rulesync.Applied(raw, p.SHA256) {
		t.Fatal("有效原包未完成回退和独立回读", code, err)
	}
	file, err := os.ReadFile(v.Path)
	if err != nil || string(file) != recoveryPrevious {
		t.Fatal("回退未保留已验证原文", err)
	}
	c.ID = "task_quality_retry"
	if _, code, err = e.Execute(ctx, c); err == nil || code != "active_rules_changed" {
		t.Fatal("已恢复的原包被再次装载", code, err)
	}
}

// 明确失败由夹具给出，历史原包的装载检查、重载、进程回读均使用真实引擎。
func TestNativeRuleRollbackVerifiesOriginalArtifact(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	e, v := nativeRuleControl(t, ctx, nativeRuleControlOptions{managedThreshold: true})
	v.Managed = true
	expires := time.Now().Add(time.Hour).UTC()
	text, err := rulepolicy.Encode(recoveryPrevious, rulepolicy.Policy{Author: "admin", RegisteredAt: expires.Add(-2 * time.Hour), Entries: []rulepolicy.Entry{
		{SID: 1000001, Kind: "suppress", Track: "by_src", Ranges: []string{"192.0.2.12/32"}, Reason: "原始例外", ExpiresAt: expires},
	}})
	if err != nil {
		t.Fatal(err)
	}
	v.Previous = []byte(text)
	config, profile, err := offlineConfig(e.Config.SuricataConfig, t.TempDir(), text)
	if err != nil {
		t.Fatal(err)
	}
	b := &control.RuleRollback{ID: "restore_1", PackageID: "prior", Revision: 7, Deployment: 8, RuleCount: 1, SHA256: control.Digest(v.Previous), ProfileSHA256: control.Digest([]byte(profile)), ValidUntil: &expires}
	p := control.RulePackage{SHA256: v.TargetSHA256, Authorization: &control.RuleAuthorization{Deployment: 7, Rollback: b, ConfigSHA256: config}}
	saveRecoveryFixture(t, e, v)
	if err := e.Recover(ctx); !errors.Is(err, errRuleReconcileRequired) {
		t.Fatal("启动时自动回退了未知结果", err)
	}
	raw, code, err := e.failedRuleLoad(control.Command{ID: v.TaskID, ExpiresAt: expires}, p, v, errRuleLoadFailed)
	if !errors.Is(err, errRuleLoadFailed) || code != "rule_rollback_confirmed" || !rulesync.Applied(raw, b.SHA256) {
		t.Fatal("原包未完成装载检查和规则回读", code, err, string(raw))
	}
	var result struct {
		RollbackID string `json:"rollback_id"`
		Deployment int64  `json:"deployment"`
	}
	if json.Unmarshal(raw, &result) != nil || result.RollbackID != b.ID || result.Deployment != 8 {
		t.Fatal("回执未绑定回退命令")
	}
	file, err := os.ReadFile(v.Path)
	if err != nil || string(file) != text || e.Capture.Snapshot().RulePolicy == nil || e.Capture.Snapshot().RulePolicy.Active != 1 {
		t.Fatal("没有原样恢复旧规则与本域未到期例外", err)
	}
	if _, err := os.Stat(e.ruleJournalPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("回读后未清理事务", err)
	}
}
