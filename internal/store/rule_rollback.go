package store

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/enginehealth"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/rulepolicy"
	"github.com/kkx600/StarBeacon/internal/rulerelease"
	"github.com/kkx600/StarBeacon/internal/rulesync"
	"github.com/kkx600/StarBeacon/internal/secrets"
)

// 升级前已排队但从未投递的常规发布由调度器重新签发。已投递命令仍按原身份对账。
func ruleDeliveryReady(ctx context.Context, tx pgx.Tx, tenant, sensor, registration, task string) (bool, error) {
	var allowed bool
	err := tx.QueryRow(ctx, `SELECT p.enabled AND s.active AND s.registration_id=p.registration_id
		AND COALESCE(s.health->'task_capabilities' ? $5,false)
 AND (r.quality IS NULL OR COALESCE(s.health->'task_capabilities' ? $6,false))
		AND (convert_from(t.command,'UTF8')::jsonb #> '{payload,authorization,deployment}') IS NOT NULL
		FROM rule_sync_runs r JOIN rule_sync_plans p ON p.tenant_id=r.tenant_id AND p.id=r.plan_id
		JOIN sensors s ON s.tenant_id=p.tenant_id AND s.id=p.sensor_id
		JOIN sensor_tasks t ON t.tenant_id=r.tenant_id AND t.id=$4
		WHERE r.tenant_id=$1 AND p.sensor_id=$2 AND p.registration_id=$3 AND p.release_id IS NOT NULL
		AND r.tasks ? $4 AND r.tasks->>3=$4`, tenant, sensor, registration, task, control.RuleRollbackCapability, control.RuleQualityCapability).Scan(&allowed)
	if errors.Is(err, pgx.ErrNoRows) {
		return true, nil
	}
	return allowed, err
}

// 到期换包可能先于旧任务回执到达。设备空闲后按同一注册代次的回执核对，
// 自动生成的后继发布不能解除待处理状态，管理员重新发布后才恢复。
func ruleReleaseNeedsDecision(ctx context.Context, tx pgx.Tx, tenant string, plan rulesync.Plan) (bool, error) {
	var hold bool
	err := tx.QueryRow(ctx, `SELECT r.previous_release_id IS NOT NULL AND (EXISTS (
		SELECT 1 FROM sensor_tasks t WHERE t.tenant_id=r.tenant_id AND t.sensor_id=$3 AND t.registration_id=$4
		AND t.kind='rules.apply' AND t.state='failed' AND t.receipt->>'code'='rule_rollback_expired'
		AND NOT EXISTS (SELECT 1 FROM rule_releases m WHERE m.tenant_id=r.tenant_id
		 AND m.previous_release_id IS NULL AND m.created_at>t.created_at AND m.created_at<=r.created_at))
 OR EXISTS (SELECT 1 FROM rule_sync_runs q JOIN rule_sync_plans p ON p.tenant_id=q.tenant_id AND p.id=q.plan_id
 WHERE q.tenant_id=r.tenant_id AND p.sensor_id=$3 AND p.registration_id=$4 AND q.quality IS NOT NULL
 AND q.code='rule_rollback_expired' AND NOT EXISTS (SELECT 1 FROM rule_releases m WHERE m.tenant_id=r.tenant_id
 AND m.previous_release_id IS NULL AND m.created_at>q.created_at AND m.created_at<=r.created_at)))
 FROM rule_releases r WHERE r.tenant_id=$1 AND r.id=$2`, tenant, plan.ReleaseID, plan.Spec.SensorID, plan.Spec.RegistrationID).Scan(&hold)
	return hold, err
}

// 保留旧运行及已经产生的回执。升级后的新运行重新验证样本、设备、配置与批准者。
func restartRuleRelease(ctx context.Context, tx pgx.Tx, tenant string, plan rulesync.Plan, run *rulesync.Run) error {
	if err := finishRuleSync(ctx, tx, tenant, plan, run, "paused", "upgrade_required"); err != nil {
		return err
	}
	if !plan.Spec.Enabled {
		return nil
	}
	_, err := tx.Exec(ctx, `UPDATE rule_sync_plans SET revision=revision+1,enabled=true,next_at=clock_timestamp()
		WHERE tenant_id=$1 AND id=$2 AND release_id IS NOT NULL`, tenant, plan.ID)
	return err
}

func finishFailedRelease(ctx context.Context, tx pgx.Tx, tenant string, plan rulesync.Plan, run *rulesync.Run, state string, raw []byte, verified bool) error {
	code := "task_" + state
	var receipt control.Receipt
	if state == "failed" && json.Unmarshal(raw, &receipt) == nil && receipt.CommandID == run.Tasks[3] {
		switch receipt.Code {
		case "rule_rollback_confirmed":
			code = "rule_rollback_unverified"
			if verified {
				code = receipt.Code
			}
		case "rule_rollback_expired", "rule_rollback_unavailable", "rule_rollback_failed":
			code = receipt.Code
		}
	}
	if err := finishRuleSync(ctx, tx, tenant, plan, run, "blocked", code); err != nil {
		return err
	}
	actor := model.Principal{ID: plan.CreatedBy, TenantID: tenant}
	if err := insertOperationAuditReason(ctx, tx, actor, "rules.release.failure", run.Tasks[3], run.ID, code); err != nil {
		return err
	}
	return queueDeviceNotice(ctx, tx, tenant, run.Tasks[3], state, time.Now().UTC())
}

// 只核对该注册代次最后一次成功装载。不能沿发布链挑选其他设备的包或更早的修订。
func authorizeRuleRollback(ctx context.Context, tx pgx.Tx, vault *secrets.Vault, c *control.Command, signer ed25519.PrivateKey) error {
	var pkg control.RulePackage
	if err := json.Unmarshal(c.Payload, &pkg); err != nil {
		return err
	}
	err := tx.QueryRow(ctx, `UPDATE sensors SET rule_deployment=rule_deployment+2
		WHERE tenant_id=$1 AND id=$2 AND registration_id=$3 AND active
		AND health->'task_capabilities' ? $4 RETURNING rule_deployment-1`,
		c.TenantID, c.SensorID, c.RegistrationID, control.RuleRollbackCapability).Scan(&pkg.Authorization.Deployment)
	if err != nil {
		return err
	}
	rollback, err := previousRulePackage(ctx, tx, vault, *c, pkg, signer.Public().(ed25519.PublicKey))
	if err != nil {
		return err
	}
	if rollback != nil {
		rollback.Sign(*c, pkg, signer)
		pkg.Authorization.Rollback = rollback
	}
	c.Payload, err = control.RulePayload(pkg)
	if err != nil {
		return rulerelease.ErrQualification
	}
	return nil
}

func previousRulePackage(ctx context.Context, tx pgx.Tx, vault *secrets.Vault, c control.Command, pkg control.RulePackage, pub ed25519.PublicKey) (*control.RuleRollback, error) {
	var raw, signature, proof, resolved []byte
	var id, digest, domain string
	err := tx.QueryRow(ctx, `SELECT t.id,t.command,t.signature,t.command_sha256,t.receipt,t.rule_resolution->'result',
	 COALESCE((SELECT p.release_domain FROM rule_sync_runs rr JOIN rule_sync_plans p
	 ON p.tenant_id=rr.tenant_id AND p.id=rr.plan_id
	 WHERE rr.tenant_id=t.tenant_id AND ((rr.tasks ? t.id AND rr.tasks->>3=t.id) OR rr.quality->>'rollback_task_id'=t.id)
	 AND p.sensor_id=t.sensor_id AND p.registration_id=t.registration_id LIMIT 1),'')
	 FROM sensor_tasks t WHERE t.tenant_id=$1 AND t.sensor_id=$2 AND t.registration_id=$3
	 AND t.kind='rules.apply' AND t.retain_until>now() AND (t.state='succeeded' OR
	  (t.state='unknown' AND t.rule_resolution IS NOT NULL AND t.rule_version->>'sha256'=convert_from(t.command,'UTF8')::jsonb #>> '{payload,sha256}'))
	 ORDER BY t.created_at DESC,t.id DESC LIMIT 1 FOR SHARE`, c.TenantID, c.SensorID, c.RegistrationID).
		Scan(&id, &raw, &signature, &digest, &proof, &resolved, &domain)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if domain != "" {
		var current string
		if err := tx.QueryRow(ctx, `SELECT `+uniqueRuleNetworkDomain+` FROM sensors s
			WHERE s.tenant_id=$1 AND s.id=$2 AND s.registration_id=$3`, c.TenantID, c.SensorID, c.RegistrationID).Scan(&current); err != nil {
			return nil, err
		}
		if current != domain {
			return nil, nil
		}
	}
	var prior control.Command
	var receipt control.Receipt
	if control.Digest(raw) != digest || json.Unmarshal(raw, &prior) != nil ||
		json.Unmarshal(proof, &receipt) != nil || receipt.CommandID != id || receipt.CommandSHA256 != digest ||
		receipt.FinishedAt == nil {
		return nil, nil
	}
	verified, err := control.Decode(raw, signature, pub, c.TenantID, c.SensorID, c.RegistrationID, prior.IssuedAt)
	var old control.RulePackage
	if err != nil || verified.Kind != "rules.apply" || verified.ID != id || json.Unmarshal(verified.Payload, &old) != nil ||
		old.SHA256 != pkg.Authorization.ExpectedRulesSHA256 || old.SHA256 == pkg.SHA256 ||
		old.Authorization.ConfigSHA256 != pkg.Authorization.ConfigSHA256 {
		return nil, nil
	}
	version := ruleVersionFromReceipt(raw, receipt)
	if receipt.State == "unknown" {
		var result control.RuleReconcileResult
		if json.Unmarshal(resolved, &result) != nil || result.ActiveSHA256 != old.SHA256 {
			return nil, nil
		}
		version = reconciledRuleVersion(raw, result, *receipt.FinishedAt)
	}
	if version == nil {
		return nil, nil
	}
	// 升级前的已验证回执首次用作依据时补齐版本投影，原始回执保持不变。
	if _, err := tx.Exec(ctx, `UPDATE sensor_tasks SET rule_version=$3 WHERE tenant_id=$1 AND id=$2 AND rule_version IS NULL`, c.TenantID, id, version); err != nil {
		return nil, err
	}
	text, err := ruleText(ctx, tx, vault, c.TenantID, c.SensorID, c.RegistrationID, old)
	if errors.Is(err, ErrRuleText) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	_, policy, err := rulepolicy.Split(text)
	if err != nil || policy.Scoped() {
		return nil, nil
	}
	return &control.RuleRollback{
		ID: RandomID("rollback_"), Deployment: pkg.Authorization.Deployment + 1, SourceTaskID: id,
		PackageID: old.PackageID, Revision: old.Revision, SHA256: old.SHA256, RuleCount: old.Count(),
		ValidUntil: policy.ValidUntil(), ProfileSHA256: old.Authorization.ProfileSHA256,
	}, nil
}

type RuleVersion struct {
	PackageID string    `json:"package_id"`
	Revision  int64     `json:"revision"`
	SHA256    string    `json:"sha256"`
	AppliedAt time.Time `json:"applied_at"`
}

// 核实命令另有签名和独立回读。只把能从原任务定位到不可变修订的摘要显示为已核实版本。
func reconciledRuleVersion(raw []byte, r control.RuleReconcileResult, at time.Time) *RuleVersion {
	var c control.Command
	var pkg control.RulePackage
	if control.Digest(raw) != r.UnknownCommandSHA256 || json.Unmarshal(raw, &c) != nil || c.ID != r.UnknownTaskID ||
		c.Kind != "rules.apply" || json.Unmarshal(c.Payload, &pkg) != nil || pkg.Authorization.Validate() != nil {
		return nil
	}
	a := pkg.Authorization
	p := control.RuleReconcile{UnknownTaskID: c.ID, UnknownCommandSHA256: r.UnknownCommandSHA256, ExpectedSHA256: r.ActiveSHA256,
		TargetSHA256: pkg.SHA256, PreviousSHA256: a.ExpectedRulesSHA256, ConfigSHA256: a.ConfigSHA256, ProfileSHA256: a.ReconcileProfile(r.ActiveSHA256)}
	if r.Validate(p) != nil {
		return nil
	}
	version := RuleVersion{PackageID: pkg.PackageID, Revision: pkg.Revision, SHA256: r.ActiveSHA256, AppliedAt: at}
	expected := pkg.Count()
	if r.ActiveSHA256 != pkg.SHA256 {
		if a.Rollback == nil || a.Rollback.SHA256 != r.ActiveSHA256 {
			return nil
		}
		version.PackageID, version.Revision, expected = a.Rollback.PackageID, a.Rollback.Revision, a.Rollback.RuleCount
	}
	var stats []struct {
		Loaded int `json:"rules_loaded"`
	}
	if json.Unmarshal(r.Stats, &stats) != nil || stats[0].Loaded != expected {
		return nil
	}
	return &version
}

// 任务的失败事实与旧包是否恢复分别记账。旧设备没有独立回读的失败码不能确认为回退。
func ruleVersionFromReceipt(command []byte, r control.Receipt) *RuleVersion {
	var c control.Command
	var pkg control.RulePackage
	if json.Unmarshal(command, &c) != nil || c.ID != r.CommandID || c.Kind != "rules.apply" ||
		control.Digest(command) != r.CommandSHA256 || json.Unmarshal(c.Payload, &pkg) != nil || pkg.Authorization.Validate() != nil {
		return nil
	}
	var v struct {
		RuleVersion
		RollbackID    string `json:"rollback_id"`
		Deployment    int64  `json:"deployment"`
		TargetSHA256  string `json:"target_sha256"`
		ConfigSHA256  string `json:"config_sha256"`
		ProfileSHA256 string `json:"profile_sha256"`
		Stats         []struct {
			Loaded int `json:"rules_loaded"`
		} `json:"engine_ruleset"`
	}
	if json.Unmarshal(r.Result, &v) != nil || !rulesync.Applied(r.Result, v.SHA256) || r.FinishedAt == nil ||
		v.AppliedAt.Before(r.StartedAt) || v.AppliedAt.After(*r.FinishedAt) {
		return nil
	}
	if r.State == "succeeded" && r.Code == "" && v.PackageID == pkg.PackageID && v.Revision == pkg.Revision &&
		v.ConfigSHA256 == pkg.Authorization.ConfigSHA256 && v.ProfileSHA256 == pkg.Authorization.ProfileSHA256 &&
		v.SHA256 == pkg.SHA256 && v.Stats[0].Loaded == pkg.Count() {
		return &v.RuleVersion
	}
	a := pkg.Authorization
	b := a.Rollback
	if r.State != "failed" || r.Code != "rule_rollback_confirmed" || b == nil ||
		v.RollbackID != b.ID || v.Deployment != b.Deployment || v.TargetSHA256 != pkg.SHA256 ||
		v.SHA256 != b.SHA256 || v.PackageID != b.PackageID || v.Revision != b.Revision ||
		v.ConfigSHA256 != a.ConfigSHA256 || v.ProfileSHA256 != b.ProfileSHA256 || v.Stats[0].Loaded != b.RuleCount ||
		!b.Effective(v.AppliedAt) || !v.AppliedAt.Before(c.ExpiresAt) {
		return nil
	}
	return &v.RuleVersion
}

func (d *RuleReleaseDeployment) readVersion(raw, health []byte, latest bool, now time.Time) {
	var version RuleVersion
	if len(raw) == 0 || json.Unmarshal(raw, &version) != nil {
		return
	}
	d.LastVerified = &version
	var h model.HostHealth
	d.Current = latest && json.Unmarshal(health, &h) == nil && h.RegisteredRulesSHA256 == version.SHA256 &&
		enginehealth.Gate(h.EngineHealth, version.SHA256, now, version.AppliedAt) == ""
}
