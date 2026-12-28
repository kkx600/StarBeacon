package store

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/rulepolicy"
	"github.com/kkx600/StarBeacon/internal/rulesync"
	"github.com/kkx600/StarBeacon/internal/secrets"
)

// 逐台重验原始签名和已核实的装载记录。没有符合条件的精确修订时不能另找更早的包。
func qualityArtifact(ctx context.Context, tx pgx.Tx, tenant string, spec rulesync.Spec, task string, pub ed25519.PublicKey) (control.RulePackage, error) {
	var raw, sig []byte
	var c control.Command
	var v RuleVersion
	var pkg control.RulePackage
	err := tx.QueryRow(ctx, `SELECT command,signature,rule_version FROM sensor_tasks WHERE tenant_id=$1 AND sensor_id=$2
 AND registration_id=$3 AND id=$4 AND kind='rules.apply' AND retain_until>now() AND rule_version IS NOT NULL
 AND (state='succeeded' OR (state='unknown' AND rule_resolution IS NOT NULL))`,
		tenant, spec.SensorID, spec.RegistrationID, task).Scan(&raw, &sig, &v)
	if err != nil {
		return pkg, err
	}
	if json.Unmarshal(raw, &c) != nil {
		return pkg, pgx.ErrNoRows
	}
	verified, err := control.Decode(raw, sig, pub, tenant, spec.SensorID, spec.RegistrationID, c.IssuedAt)
	if err != nil || verified.ID != task || verified.Kind != "rules.apply" || json.Unmarshal(verified.Payload, &pkg) != nil ||
		pkg.SHA256 != v.SHA256 || pkg.PackageID != v.PackageID || pkg.Revision != v.Revision {
		return pkg, pgx.ErrNoRows
	}
	return pkg, nil
}

func issueQualityRollback(ctx context.Context, tx pgx.Tx, vault *secrets.Vault, u model.Principal, p rulesync.Plan, r *rulesync.Run, v RuleVersion, signer ed25519.PrivateKey) error {
	hold := func(code string) error { return stopRuleQuality(ctx, tx, u, p, r, code) }
	if err := sensorManager(ctx, tx, u); errors.Is(err, pgx.ErrNoRows) {
		return hold("owner_unavailable")
	} else if err != nil {
		return err
	}
	now := time.Now().UTC()
	// 旧包的装载时间随正文长度变化，取得旧包后再收紧为实际需要的期限。
	deadline := now.Add(25 * time.Minute)
	if p.ReleaseID == "" {
		var end time.Time
		err := tx.QueryRow(ctx, `SELECT b.deadline FROM rule_rollout_targets t JOIN rule_rollouts b ON b.tenant_id=t.tenant_id AND b.id=t.rollout_id
  WHERE t.tenant_id=$1 AND t.plan_id=$2 AND t.execution_revision=$3 AND NOT t.released AND b.state IN ('running','observing') AND b.deadline>now()`, u.TenantID, p.ID, r.PlanRevision).Scan(&end)
		if errors.Is(err, pgx.ErrNoRows) {
			return hold("plan_disabled")
		}
		if err != nil {
			return err
		}
		if end.Before(deadline) {
			deadline = end
		}
	}
	var health []byte
	var deployment int64
	var domain string
	err := tx.QueryRow(ctx, `SELECT s.health,s.rule_deployment,`+uniqueRuleNetworkDomain+` FROM sensors s
 WHERE s.tenant_id=$1 AND s.id=$2 AND s.registration_id=$3 AND s.active AND s.last_seen>now()-interval '20 seconds'
 AND (SELECT a.id FROM sensor_tasks a WHERE a.tenant_id=s.tenant_id AND a.sensor_id=s.id AND a.registration_id=s.registration_id
 AND a.kind='rules.apply' AND a.state NOT IN ('cancelled','expired') ORDER BY a.created_at DESC,a.id DESC LIMIT 1)=$4`,
		u.TenantID, p.Spec.SensorID, p.Spec.RegistrationID, r.Tasks[3]).Scan(&health, &deployment, &domain)
	if errors.Is(err, pgx.ErrNoRows) {
		return hold("rules_digest_changed")
	}
	if err != nil {
		return err
	}
	if !qualityHealth(health, v, signer, now) {
		if r.Quality.Decision == rulesync.QualityEngine {
			return waitRuleQuality(ctx, tx, u.TenantID, p.ID, r, "quality_waiting_engine")
		}
		return hold("rules_digest_changed")
	}
	pub := signer.Public().(ed25519.PublicKey)
	current, err := qualityArtifact(ctx, tx, u.TenantID, p.Spec, r.Tasks[3], pub)
	if errors.Is(err, pgx.ErrNoRows) {
		return hold("rule_rollback_unavailable")
	}
	if err != nil {
		return err
	}
	b := current.Authorization.Rollback
	if b == nil || b.Deployment != deployment || b.SHA256 != r.ExpectedSHA256 || current.SHA256 != v.SHA256 {
		return hold("rule_rollback_unavailable")
	}
	if !b.Effective(now) {
		return hold("rule_rollback_expired")
	}
	if b.ValidUntil != nil && b.ValidUntil.Before(deadline) {
		deadline = *b.ValidUntil
	}
	old, err := qualityArtifact(ctx, tx, u.TenantID, p.Spec, b.SourceTaskID, pub)
	if errors.Is(err, pgx.ErrNoRows) {
		return hold("rule_rollback_unavailable")
	}
	if err != nil {
		return err
	}
	if window := now.Add(2*time.Minute + 4*control.RuleLoadTime(old.Bytes)); window.Before(deadline) {
		deadline = window
	}
	text, err := ruleText(ctx, tx, vault, u.TenantID, p.Spec.SensorID, p.Spec.RegistrationID, old)
	if errors.Is(err, ErrRuleText) {
		return hold("rule_rollback_unavailable")
	}
	if err != nil {
		return err
	}
	_, policy, err := rulepolicy.Split(text)
	if err != nil || policy.Scoped() || old.SHA256 != b.SHA256 || old.PackageID != b.PackageID || old.Revision != b.Revision ||
		old.Authorization.ConfigSHA256 != current.Authorization.ConfigSHA256 || old.Authorization.ProfileSHA256 != b.ProfileSHA256 ||
		old.Count() != b.RuleCount {
		return hold("rule_rollback_unavailable")
	}
	if until := policy.ValidUntil(); until != nil && (!now.Before(*until) || deadline.After(*until)) {
		return hold("rule_rollback_expired")
	}
	var changed bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM rule_sync_runs r JOIN rule_sync_plans p ON p.tenant_id=r.tenant_id AND p.id=r.plan_id
 WHERE r.tenant_id=$1 AND (r.tasks->>3 IN ($2,$3) OR r.quality->>'rollback_task_id'=$2) AND p.release_domain<>'' AND p.release_domain<>$4)`,
		u.TenantID, b.SourceTaskID, r.Tasks[3], domain).Scan(&changed); err != nil {
		return err
	}
	if changed {
		return hold("rule_domain_changed")
	}
	// 复用经核实的原包正文和发布证据，但重新绑定期望摘要、任务和更高序号。禁止级联回退。
	a := old.Authorization
	a.ExpectedRulesSHA256, a.Rollback, a.QualitySourceTaskID = v.SHA256, nil, b.SourceTaskID
	nested, err := tx.Begin(ctx)
	if err != nil {
		return err
	}
	defer nested.Rollback(ctx)
	if err := nested.QueryRow(ctx, `UPDATE sensors SET rule_deployment=rule_deployment+1 WHERE tenant_id=$1 AND id=$2 AND registration_id=$3 RETURNING rule_deployment`,
		u.TenantID, p.Spec.SensorID, p.Spec.RegistrationID).Scan(&a.Deployment); err != nil {
		return err
	}
	payload, err := control.RulePayload(old)
	if err != nil {
		return err
	}
	task, err := createAuthorizedTaskTx(ctx, nested, u, p.Spec.SensorID, "rules.apply", "quality_"+r.ID, payload, signer, true, false, ruleTaskOptions{vault: vault, restoreBefore: deadline})
	if errors.Is(err, ErrConflict) || errors.Is(err, pgx.ErrNoRows) {
		if err := nested.Rollback(ctx); err != nil {
			return err
		}
		return hold("rule_rollback_unavailable")
	}
	if err != nil {
		return err
	}
	if err := nested.Commit(ctx); err != nil {
		return err
	}
	r.Quality.RollbackTaskID = task
	if err := insertOperationAuditReason(ctx, tx, u, "rules.release.rollback", task, r.ID, r.Quality.Decision); err != nil {
		return err
	}
	if err := queueDeviceNotice(ctx, tx, u.TenantID, r.ID, "failed", now); err != nil {
		return err
	}
	return waitRuleQuality(ctx, tx, u.TenantID, p.ID, r, "quality_reverting")
}
