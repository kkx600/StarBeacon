package store

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/detectionquality"
	"github.com/kkx600/StarBeacon/internal/enginehealth"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/qualityevent"
	"github.com/kkx600/StarBeacon/internal/rulesync"
	"github.com/kkx600/StarBeacon/internal/secrets"
	"github.com/kkx600/StarBeacon/internal/transport"
)

// 只有调度器可提供已核实的历史制品。外部任务一律使用常规三份证据核验。
type ruleTaskOptions struct {
	vault         *secrets.Vault
	release       string
	observe       bool
	restoreBefore time.Time
}

func approvedQuality(ctx context.Context, tx pgx.Tx, tenant string, p rulesync.Plan) (*rulesync.QualityPolicy, error) {
	var policy *rulesync.QualityPolicy
	var err error
	if p.ReleaseID != "" {
		err = tx.QueryRow(ctx, `SELECT quality FROM rule_releases WHERE tenant_id=$1 AND id=$2`, tenant, p.ReleaseID).Scan(&policy)
	} else {
		err = tx.QueryRow(ctx, `SELECT b.spec->'quality' FROM rule_rollout_targets t JOIN rule_rollouts b
    ON b.tenant_id=t.tenant_id AND b.id=t.rollout_id
    WHERE t.tenant_id=$1 AND t.plan_id=$2 AND t.execution_revision=$3 AND NOT t.released`, tenant, p.ID, p.Revision).Scan(&policy)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
	}
	return policy, err
}

func freezeRuleQuality(ctx context.Context, tx pgx.Tx, tenant string, run *rulesync.Run, policy rulesync.QualityPolicy, h model.HostHealth) (string, error) {
	if !slices.Contains(h.TaskCapabilities, control.RuleQualityCapability) || !slices.Contains(h.TaskCapabilities, control.RuleRollbackCapability) {
		return "capability_unavailable", nil
	}
	now := time.Now().UTC()
	report, err := qualityevent.Observation(h, now)
	if err != nil || enginehealth.Gate(h.EngineHealth, run.ExpectedSHA256, now, time.Time{}) != "" {
		return rulesync.QualityInsufficient, nil
	}
	run.Quality = rulesync.StartQuality(policy, report, now)
	if run.Quality == nil {
		return rulesync.QualityInsufficient, nil
	}
	settings, err := sensorHealthSettings(ctx, tx, tenant)
	if err != nil {
		return "", err
	}
	run.Quality.MemoryLimit, run.Quality.CPULimit = settings.Memory, settings.CPU
	if !rulesync.QualityBaselineClear(policy, ruleQualityAnomalies(run.Quality, h, report)) {
		run.Quality = nil
		return rulesync.QualityInsufficient, nil
	}
	return "", nil
}

// 返回丢包之外的异常。前两类可以在发布前批准回退，其余只停止发布。
func ruleQualityAnomalies(q *rulesync.QualityObservation, h model.HostHealth, r *detectionquality.Report) (out []string) {
	if h.MemoryPercent != nil && *h.MemoryPercent >= float64(q.MemoryLimit) || h.CPUPercent != nil && *h.CPUPercent >= float64(q.CPULimit) {
		out = append(out, rulesync.TriggerResources)
	}
	if r != nil && (r.Alerting.State == "limited" || r.Inspection.State == "limited") {
		out = append(out, rulesync.TriggerInspection)
	}
	if len(h.Errors) > 0 {
		out = append(out, "reported")
	}
	if r != nil && slices.ContainsFunc(r.Capture.Reasons, func(key string) bool { return key != "capture.kernel_drops" }) {
		out = append(out, "capture")
	}
	return out
}

// 在心跳事务中消费可比区间。只锁当前设备正在观察的运行，签发和通知由调度器统一完成。
func recordRuleQuality(ctx context.Context, tx pgx.Tx, id transport.SensorIdentity, h model.HostHealth, report *detectionquality.Report) error {
	var run string
	var q rulesync.QualityObservation
	var version RuleVersion
	err := tx.QueryRow(ctx, `SELECT r.id,r.quality,t.rule_version FROM rule_sync_runs r JOIN sensor_tasks t
 ON t.tenant_id=r.tenant_id AND t.id=r.tasks->>3 AND t.sensor_id=$2 AND t.registration_id=$3
 WHERE r.tenant_id=$1 AND r.spec->>'sensor_id'=$2 AND r.spec->>'registration_id'=$3
 AND r.finished_at IS NULL AND r.quality IS NOT NULL AND NOT (r.quality ? 'decision')
 AND t.state='succeeded' AND t.rule_version IS NOT NULL ORDER BY t.created_at DESC LIMIT 1 FOR UPDATE OF r`,
		id.TenantID, id.SensorID, id.RegistrationID).Scan(&run, &q, &version)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	gate := enginehealth.Gate(h.EngineHealth, version.SHA256, now, version.AppliedAt)
	if gate == "waiting_for_engine" && q.Last == nil && now.Sub(version.AppliedAt) <= detectionquality.MaxSampleGap {
		return nil
	}
	switch {
	case h.RegisteredRulesSHA256 != version.SHA256:
		q.Decision = rulesync.QualityWarning
	case gate != "":
		q.Engine(now)
	default:
		q.Observe(report, version.AppliedAt, now, ruleQualityAnomalies(&q, h, report))
	}
	_, err = tx.Exec(ctx, `UPDATE rule_sync_runs SET quality=$3,code='quality_observing' WHERE tenant_id=$1 AND id=$2`, id.TenantID, run, q)
	return err
}

// 投递前最后一次核对批准者、当前修订和截止时间。已经投递的任务仍按原身份收回执。
func qualityDeliveryReady(ctx context.Context, tx pgx.Tx, id transport.SensorIdentity, task string) (bool, error) {
	var ready bool
	err := tx.QueryRow(ctx, `SELECT COALESCE(EXISTS(SELECT 1 FROM users u JOIN tenants n ON n.id=u.tenant_id WHERE u.tenant_id=r.tenant_id AND u.id=r.created_by AND u.active AND n.active AND u.role='admin') AND p.enabled AND p.revision=r.plan_revision AND r.finished_at IS NULL
 AND s.active AND s.registration_id=p.registration_id AND s.health->'task_capabilities' ? $5
 AND s.health->'task_capabilities' ? $6 AND s.last_seen>now()-interval '20 seconds'
 AND (p.release_id IS NOT NULL OR (b.state IN ('running','observing') AND b.deadline>now() AND NOT t.released))
 AND CASE WHEN r.tasks->>3=$4 THEN (r.quality#>>'{baseline,at}')::timestamptz>=now()-interval '20 seconds'
 AND s.health->>'registered_rules_sha256'=r.expected_sha256
 ELSE r.quality->>'decision'=ANY($7) AND
 s.health->>'registered_rules_sha256'=(SELECT a.rule_version->>'sha256' FROM sensor_tasks a
 WHERE a.tenant_id=r.tenant_id AND a.id=r.tasks->>3) END,false)
 FROM rule_sync_runs r JOIN rule_sync_plans p ON p.tenant_id=r.tenant_id AND p.id=r.plan_id
 JOIN sensors s ON s.tenant_id=p.tenant_id AND s.id=p.sensor_id
 LEFT JOIN rule_rollout_targets t ON t.tenant_id=p.tenant_id AND t.plan_id=p.id AND t.execution_revision=r.plan_revision
 LEFT JOIN rule_rollouts b ON b.tenant_id=t.tenant_id AND b.id=t.rollout_id
 WHERE r.tenant_id=$1 AND p.sensor_id=$2 AND p.registration_id=$3 AND r.quality IS NOT NULL
 AND ((r.tasks ? $4 AND r.tasks->>3=$4) OR r.quality->>'rollback_task_id'=$4)`,
		id.TenantID, id.SensorID, id.RegistrationID, task, control.RuleQualityCapability, control.RuleRollbackCapability, rulesync.RollbackDecisions).Scan(&ready)
	if errors.Is(err, pgx.ErrNoRows) {
		return true, nil
	}
	return ready, err
}

func stopRuleQuality(ctx context.Context, tx pgx.Tx, u model.Principal, plan rulesync.Plan, run *rulesync.Run, code string) error {
	if err := finishRuleSync(ctx, tx, u.TenantID, plan, run, "blocked", code); err != nil {
		return err
	}
	if err := insertOperationAuditReason(ctx, tx, u, "rules.release.quality", plan.Spec.SensorID, run.ID, code); err != nil {
		return err
	}
	return queueDeviceNotice(ctx, tx, u.TenantID, run.ID, "failed", time.Now().UTC())
}

func advanceRuleQuality(ctx context.Context, tx pgx.Tx, vault *secrets.Vault, u model.Principal, p rulesync.Plan, r *rulesync.Run, pkg control.RulePackage, verified bool, signer ed25519.PrivateKey) error {
	if p.Revision != r.PlanRevision || !p.Spec.Enabled {
		return finishRuleSync(ctx, tx, u.TenantID, p, r, "paused", "plan_disabled")
	}
	if !verified {
		return stopRuleQuality(ctx, tx, u, p, r, "apply_receipt_unverified")
	}
	var v RuleVersion
	if err := tx.QueryRow(ctx, `SELECT rule_version FROM sensor_tasks WHERE tenant_id=$1 AND id=$2`, u.TenantID, r.Tasks[3]).Scan(&v); err != nil {
		return err
	}
	q, now := r.Quality, time.Now().UTC()
	switch q.Decision {
	case "":
		last := v.AppliedAt
		if q.Last != nil {
			last = q.Last.At
		}
		if now.Sub(last) > detectionquality.MaxSampleGap || last.After(now.Add(5*time.Second)) {
			return stopRuleQuality(ctx, tx, u, p, r, rulesync.QualityInsufficient)
		}
		return waitRuleQuality(ctx, tx, u.TenantID, p.ID, r, "quality_observing")
	case rulesync.QualityPassed:
		return finishRuleSync(ctx, tx, u.TenantID, p, r, "succeeded", rulesync.QualityPassed)
	case rulesync.QualityLoss, rulesync.QualityResources, rulesync.QualityInspection, rulesync.QualityAlerts, rulesync.QualityEngine:
		stale := q.Last == nil || now.Sub(q.Last.At) > detectionquality.MaxSampleGap
		if q.Decision == rulesync.QualityEngine {
			// 引擎重启后统计重新开始。规则只能装入正在运行的引擎，恢复之前等待，超时由管理员处理。
			stale = q.DecidedAt == nil || now.Sub(*q.DecidedAt) > engineRecoveryWait
		}
		if stale || v.SHA256 != pkg.SHA256 {
			return stopRuleQuality(ctx, tx, u, p, r, cmp.Or(engineStopCode(q.Decision), rulesync.QualityInsufficient))
		}
		return issueQualityRollback(ctx, tx, vault, u, p, r, v, signer)
	default:
		return stopRuleQuality(ctx, tx, u, p, r, q.Decision)
	}
}

const engineRecoveryWait = 5 * time.Minute

func engineStopCode(decision string) string {
	if decision == rulesync.QualityEngine {
		return "engine_health_failed"
	}
	return ""
}

func waitRuleQuality(ctx context.Context, tx pgx.Tx, tenant, plan string, r *rulesync.Run, code string) error {
	if _, err := tx.Exec(ctx, `UPDATE rule_sync_runs SET code=$3,quality=$4 WHERE tenant_id=$1 AND id=$2`, tenant, r.ID, code, r.Quality); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE rule_sync_plans SET next_at=clock_timestamp()+interval '5 seconds' WHERE tenant_id=$1 AND id=$2`, tenant, plan)
	return err
}

func checkQualityRollback(ctx context.Context, tx pgx.Tx, u model.Principal, p rulesync.Plan, r *rulesync.Run) error {
	id := r.Quality.RollbackTaskID
	if _, err := tx.Exec(ctx, `UPDATE sensor_tasks SET state=CASE WHEN expires_at<=now() THEN 'expired' ELSE 'cancelled' END,updated_at=now()
 WHERE tenant_id=$1 AND id=$2 AND state='queued' AND delivery_count=0 AND (expires_at<=now() OR NOT $3)`, u.TenantID, id, p.Spec.Enabled && p.Revision == r.PlanRevision); err != nil {
		return err
	}
	var state, receiptCode string
	var confirmed bool
	err := tx.QueryRow(ctx, `SELECT state,COALESCE(receipt->>'code',''),COALESCE(rule_version->>'sha256'=$5,false) FROM sensor_tasks
 WHERE tenant_id=$1 AND id=$2 AND sensor_id=$3 AND registration_id=$4 FOR UPDATE`, u.TenantID, id, p.Spec.SensorID, p.Spec.RegistrationID, r.ExpectedSHA256).Scan(&state, &receiptCode, &confirmed)
	if errors.Is(err, pgx.ErrNoRows) {
		return stopRuleQuality(ctx, tx, u, p, r, "task_record_unavailable")
	}
	if err != nil {
		return err
	}
	code := "quality_rollback_unverified"
	switch state {
	case "queued", "delivered", "running":
		return waitRuleQuality(ctx, tx, u.TenantID, p.ID, r, "quality_reverting")
	case "succeeded":
		if confirmed {
			code = "quality_rollback_confirmed"
		}
	case "failed", "expired", "cancelled":
		// 即使没有收到设备回执，也不能让已在排队期间到期的原包继续参与定时换包。
		var expired bool
		err := tx.QueryRow(ctx, `SELECT COALESCE((convert_from(command,'UTF8')::jsonb #>> '{payload,authorization,rollback,valid_until}')::timestamptz<=now(),false)
 FROM sensor_tasks WHERE tenant_id=$1 AND id=$2 AND sensor_id=$3 AND registration_id=$4`, u.TenantID, r.Tasks[3], p.Spec.SensorID, p.Spec.RegistrationID).Scan(&expired)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if expired || receiptCode == "rule_rollback_expired" {
			code = "rule_rollback_expired"
		}
	}
	return stopRuleQuality(ctx, tx, u, p, r, code)
}

func qualityHealth(raw []byte, version RuleVersion, signer ed25519.PrivateKey, now time.Time) bool {
	var h model.HostHealth
	return json.Unmarshal(raw, &h) == nil && h.CommandSignerSHA256 == control.Digest(signer.Public().(ed25519.PublicKey)) &&
		slices.Contains(h.TaskCapabilities, control.RuleQualityCapability) && h.RegisteredRulesSHA256 == version.SHA256 &&
		enginehealth.Gate(h.EngineHealth, version.SHA256, now, version.AppliedAt) == ""
}
