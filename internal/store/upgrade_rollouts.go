package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/rollout"
)

const upgradeRolloutColumns = `r.id,r.spec,r.created_by,COALESCE((SELECT username FROM users WHERE id=r.created_by),r.created_by),r.state,r.code,r.current_batch,r.created_at,r.deadline,r.observation_started_at,r.finished_at,r.expires_at,r.stop_reason,r.stopped_by`

func scanUpgradeRollout(row pgx.CollectableRow) (out rollout.Upgrade, err error) {
	err = row.Scan(&out.ID, &out.Spec, &out.CreatedBy, &out.CreatorName, &out.State, &out.Code, &out.CurrentBatch, &out.CreatedAt, &out.Deadline, &out.ObservationStartedAt, &out.FinishedAt, &out.ExpiresAt, &out.StopReason, &out.StoppedBy)
	return out, err
}

func upgradeRollout(ctx context.Context, tx pgx.Tx, tenant, id, lock string) (rollout.Upgrade, error) {
	rows, err := tx.Query(ctx, `SELECT `+upgradeRolloutColumns+` FROM upgrade_rollouts r WHERE tenant_id=$1 AND id=$2 AND (expires_at>now() OR finished_at IS NULL)`+lock, tenant, id)
	if err != nil {
		return rollout.Upgrade{}, err
	}
	out, err := pgx.CollectExactlyOneRow(rows, scanUpgradeRollout)
	if err != nil {
		return out, err
	}
	rows, err = tx.Query(ctx, `SELECT t.ordinal,t.batch,t.sensor_id,COALESCE(s.name,t.sensor_id),t.registration_id,t.state,t.code,t.message,t.from_version,t.to_version,t.started_at,t.upgraded_at,t.finished_at
		FROM upgrade_rollout_targets t LEFT JOIN sensors s ON s.tenant_id=t.tenant_id AND s.id=t.sensor_id WHERE t.tenant_id=$1 AND t.rollout_id=$2 ORDER BY t.ordinal`, tenant, id)
	if err != nil {
		return out, err
	}
	out.Targets, err = pgx.CollectRows(rows, pgx.RowToStructByPos[rollout.UpgradeTarget])
	return out, err
}

type UpgradeRolloutPage struct {
	Items      []rollout.Upgrade `json:"items"`
	NextCursor string            `json:"next_cursor"`
}

// UpgradeRollouts 按创建时间倒序列出升级任务，不含逐台明细。
func (p *Postgres) UpgradeRollouts(ctx context.Context, u model.Principal, cursor string, limit int) (UpgradeRolloutPage, error) {
	out := UpgradeRolloutPage{Items: []rollout.Upgrade{}}
	if !contract.ValidListLimit(limit) || cursor != "" && !contract.ValidID(cursor) {
		return out, rollout.ErrInput
	}
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := sensorManager(ctx, tx, u); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+upgradeRolloutColumns+` FROM upgrade_rollouts r WHERE tenant_id=$1 AND (expires_at>now() OR finished_at IS NULL)
			AND ($2='' OR (r.created_at,r.id)<(SELECT c.created_at,c.id FROM upgrade_rollouts c WHERE c.tenant_id=$1 AND c.id=$2)) ORDER BY r.created_at DESC,r.id DESC LIMIT $3`, u.TenantID, cursor, limit+1)
		if err != nil {
			return err
		}
		if out.Items, err = pgx.AppendRows(out.Items, rows, scanUpgradeRollout); err == nil && len(out.Items) > limit {
			out.Items = out.Items[:limit]
			out.NextCursor = out.Items[limit-1].ID
		}
		return err
	})
	return out, err
}

func (p *Postgres) UpgradeRollout(ctx context.Context, u model.Principal, id string) (out rollout.Upgrade, err error) {
	if !contract.ValidID(id) {
		return out, rollout.ErrInput
	}
	err = p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := sensorManager(ctx, tx, u); err != nil {
			return err
		}
		out, err = upgradeRollout(ctx, tx, u.TenantID, id, "")
		return err
	})
	return out, err
}

// UpgradeRefusal 说明某台采集器为什么不能加入升级。
type UpgradeRefusal struct{ Sensor, Reason string }

func (r UpgradeRefusal) Error() string { return r.Sensor + "：" + r.Reason }

// CreateUpgradeRollout 固定目标与版本。base 是增量包要求的当前版本，全量包和检测引擎为空。相同编号和内容重复提交返回原任务。
func (p *Postgres) CreateUpgradeRollout(ctx context.Context, u model.Principal, c rollout.UpgradeCreate, base, request string) (out rollout.Upgrade, err error) {
	if c.Validate() != nil {
		return out, rollout.ErrInput
	}
	raw, err := json.Marshal(c.Spec)
	if err != nil {
		return out, err
	}
	err = p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := sensorManager(ctx, tx, u); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, u.TenantID+"/upgrade-rollouts"); err != nil {
			return err
		}
		var owner, digest string
		err := tx.QueryRow(ctx, `SELECT created_by,request_sha256 FROM upgrade_rollouts WHERE tenant_id=$1 AND id=$2`, u.TenantID, c.ID).Scan(&owner, &digest)
		if err == nil {
			if owner != u.ID || digest != Hash(string(raw)) {
				return ErrConflict
			}
			out, err = upgradeRollout(ctx, tx, u.TenantID, c.ID, "")
			return err
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var active, recent int
		if err := tx.QueryRow(ctx, `SELECT count(*) FILTER(WHERE finished_at IS NULL),count(*) FILTER(WHERE created_at>now()-interval '24 hours') FROM upgrade_rollouts WHERE tenant_id=$1`, u.TenantID).Scan(&active, &recent); err != nil {
			return err
		}
		if active >= 10 || recent >= 200 {
			return rollout.ErrQuota
		}
		if _, err := tx.Exec(ctx, `INSERT INTO upgrade_rollouts(tenant_id,id,spec,request_sha256,created_by,source_ip,deadline,expires_at) VALUES($1,$2,$3,$4,$5,$6,now()+make_interval(secs=>$7),
			clock_timestamp()+make_interval(days=>COALESCE((SELECT days FROM retention_policies WHERE tenant_id=$1 AND category='operations'),180)))`,
			u.TenantID, c.ID, raw, Hash(string(raw)), u.ID, model.RequestMetadataFrom(ctx).SourceIP, c.Spec.TimeoutSeconds); err != nil {
			return err
		}
		for i, sensor := range c.Spec.Sensors {
			if err := reserveUpgradeTarget(ctx, tx, u.TenantID, c, i, sensor, base); err != nil {
				return err
			}
		}
		if out, err = upgradeRollout(ctx, tx, u.TenantID, c.ID, ""); err != nil {
			return err
		}
		return insertOperationAudit(ctx, tx, u, "sensor.upgrade.rollout.create", c.ID, request)
	})
	return out, err
}

func reserveUpgradeTarget(ctx context.Context, tx pgx.Tx, tenant string, c rollout.UpgradeCreate, index int, sensor, base string) error {
	var name, registration string
	var active, reserved bool
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT name,registration_id,active,COALESCE(health,'{}'),EXISTS(SELECT 1 FROM upgrade_rollout_targets t WHERE t.tenant_id=s.tenant_id AND t.sensor_id=s.id AND NOT t.released)
		FROM sensors s WHERE tenant_id=$1 AND id=$2 FOR SHARE`, tenant, sensor).Scan(&name, &registration, &active, &raw, &reserved)
	if err != nil {
		return err
	}
	var health model.HostHealth
	if err := json.Unmarshal(raw, &health); err != nil {
		return err
	}
	version := health.Version
	if c.Spec.Product == rollout.ProductEngine {
		version = rollout.EngineVersion(health)
	}
	switch {
	case !active:
		return UpgradeRefusal{name, "采集器已停用"}
	case reserved:
		return UpgradeRefusal{name, "正在另一项升级中"}
	case c.Spec.Product == rollout.ProductCollector && version == c.Spec.Version:
		return UpgradeRefusal{name, "已经是目标版本"}
	case base != "" && version != base:
		return UpgradeRefusal{name, "增量包只能用于 " + base}
	}
	_, err = tx.Exec(ctx, `INSERT INTO upgrade_rollout_targets(tenant_id,rollout_id,ordinal,batch,sensor_id,registration_id,from_version,to_version) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
		tenant, c.ID, index, c.Spec.Batch(index, len(c.Spec.Sensors)), sensor, registration, version, c.Spec.Version)
	return err
}

// StopUpgradeRollout 不再开始新的目标。正在升级的采集器继续到得出结果。
func (p *Postgres) StopUpgradeRollout(ctx context.Context, u model.Principal, id string, input rollout.Stop, request string) (out rollout.Upgrade, err error) {
	if !contract.ValidID(id) || input.Validate() != nil {
		return out, rollout.ErrInput
	}
	err = p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := sensorManager(ctx, tx, u); err != nil {
			return err
		}
		out, err = upgradeRollout(ctx, tx, u.TenantID, id, " FOR UPDATE OF r")
		if err != nil {
			return err
		}
		if out.StoppedBy != "" && out.StoppedBy == u.ID && out.StopReason == input.Reason {
			return nil
		}
		if rollout.Terminal(out.State) || out.State == "stopping" {
			return ErrConflict
		}
		if _, err := tx.Exec(ctx, `UPDATE upgrade_rollouts SET state='stopping',code='operator_stopped',observation_started_at=NULL,next_at=now(),stopped_by=$3,stop_reason=$4 WHERE tenant_id=$1 AND id=$2`, u.TenantID, id, u.ID, input.Reason); err != nil {
			return err
		}
		if err := insertOperationAuditReason(ctx, tx, u, "sensor.upgrade.rollout.stop", id, request, input.Reason); err != nil {
			return err
		}
		out, err = upgradeRollout(ctx, tx, u.TenantID, id, "")
		return err
	})
	return out, err
}

// SweepUpgradeRollouts 推进批次与观察。逐台执行由持有管理通道的进程负责，这里只根据结果决定下一步。
func (p *Postgres) SweepUpgradeRollouts(ctx context.Context, tenant string) error {
	var ids []string
	err := p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id FROM upgrade_rollouts WHERE tenant_id=$1 AND finished_at IS NULL AND next_at<=now() ORDER BY next_at,id LIMIT 10`, tenant)
		if err == nil {
			ids, err = pgx.CollectRows(rows, pgx.RowTo[string])
		}
		return err
	})
	for _, id := range ids {
		if step := p.advanceUpgradeRollout(ctx, tenant, id); !errors.Is(step, pgx.ErrNoRows) {
			err = errors.Join(err, step)
		}
	}
	return err
}

func (p *Postgres) advanceUpgradeRollout(ctx context.Context, tenant, id string) error {
	return p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		r, err := upgradeRollout(ctx, tx, tenant, id, " AND finished_at IS NULL AND next_at<=now() FOR UPDATE OF r SKIP LOCKED")
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE upgrade_rollouts SET next_at=clock_timestamp()+interval '3 seconds' WHERE tenant_id=$1 AND id=$2`, tenant, id); err != nil {
			return err
		}
		if r.State != "stopping" {
			code := ""
			if err := sensorManager(ctx, tx, model.Principal{ID: r.CreatedBy, TenantID: tenant, Role: "admin"}); errors.Is(err, pgx.ErrNoRows) {
				code = "owner_unavailable"
			} else if err != nil {
				return err
			} else if !time.Now().Before(r.Deadline) {
				code = "deadline_exceeded"
			}
			if code != "" {
				if err := haltUpgrade(ctx, tx, tenant, &r, code); err != nil {
					return err
				}
			}
		}
		steady, err := observeUpgradeTargets(ctx, tx, tenant, &r)
		if err != nil {
			return err
		}
		return concludeUpgradeBatch(ctx, tx, tenant, r, steady)
	})
}

func haltUpgrade(ctx context.Context, tx pgx.Tx, tenant string, r *rollout.Upgrade, code string) error {
	if r.State == "stopping" {
		return nil
	}
	r.State, r.Code, r.ObservationStartedAt = "stopping", code, nil
	_, err := tx.Exec(ctx, `UPDATE upgrade_rollouts SET state='stopping',code=$3,observation_started_at=NULL WHERE tenant_id=$1 AND id=$2`, tenant, r.ID, code)
	return err
}

// observeUpgradeTargets 核对已升级目标的运行情况和未完成目标的时限。全部正常且都有新心跳时返回真。
func observeUpgradeTargets(ctx context.Context, tx pgx.Tx, tenant string, r *rollout.Upgrade) (steady bool, err error) {
	settings, err := sensorHealthSettings(ctx, tx, tenant)
	if err != nil {
		return false, err
	}
	limits, now := rollout.Limits{Memory: settings.Memory, CPU: settings.CPU}, time.Now()
	steady = true
	finish := func(t *rollout.UpgradeTarget, state, code, message string) error {
		t.State, t.Code, t.Message = state, code, message
		_, err := tx.Exec(ctx, `UPDATE upgrade_rollout_targets SET state=$4,code=$5,message=$6,step_at=clock_timestamp(),request_id=CASE WHEN $4='reverting' THEN '' ELSE request_id END,lease=NULL,lease_until=NULL,
			finished_at=CASE WHEN $4='reverting' THEN NULL ELSE clock_timestamp() END WHERE tenant_id=$1 AND rollout_id=$2 AND ordinal=$3`, tenant, r.ID, t.Ordinal, state, code, message)
		return err
	}
	for i := range r.Targets {
		t := &r.Targets[i]
		if !slices.Contains([]string{"active", "sending", "running", "observing", "reverting"}, t.State) && !(t.State == "succeeded" && r.State != "stopping") {
			if t.State != "queued" && t.State != "succeeded" && t.State != "stopped" {
				if err := haltUpgrade(ctx, tx, tenant, r, "target_failed"); err != nil {
					return false, err
				}
			}
			continue
		}
		var active, leased bool
		var registration, anomaly string
		var raw []byte
		var seen, step, since *time.Time
		var base *rollout.Baseline
		if err := tx.QueryRow(ctx, `SELECT s.active,s.registration_id,COALESCE(s.health,'{}'),s.last_seen,t.step_at,t.baseline,t.anomaly,t.anomaly_since,COALESCE(t.lease_until>now(),false)
			FROM upgrade_rollout_targets t JOIN sensors s ON s.tenant_id=t.tenant_id AND s.id=t.sensor_id WHERE t.tenant_id=$1 AND t.rollout_id=$2 AND t.ordinal=$3 FOR UPDATE OF t`,
			tenant, r.ID, t.Ordinal).Scan(&active, &registration, &raw, &seen, &step, &base, &anomaly, &since, &leased); err != nil {
			return false, err
		}
		if t.State != "observing" && t.State != "succeeded" {
			steady = false
			limit := rollout.StepTimeout
			if t.State == "active" {
				limit = rollout.ConnectTimeout
			}
			if leased || step == nil || now.Sub(*step) < limit {
				continue
			}
			state, code, message := "failed", "upgrade_timeout", "15 分钟内没有得到结果，请到采集器主机上查看状态"
			if t.State == "active" {
				code, message = "console_disconnected", "采集器没有建立管理通道，没有开始升级"
			} else if t.State == "reverting" {
				state = "revert_failed"
			}
			if err := finish(t, state, code, message); err != nil {
				return false, err
			}
			if err := haltUpgrade(ctx, tx, tenant, r, "target_failed"); err != nil {
				return false, err
			}
			continue
		}
		var health model.HostHealth
		if err := json.Unmarshal(raw, &health); err != nil {
			return false, err
		}
		if base == nil {
			base = &rollout.Baseline{}
		}
		if seen == nil {
			seen = &time.Time{}
		}
		code, waiting := rollout.Anomaly(r.Spec, *t, *base, limits, health, *seen, now)
		if !active || registration != t.RegistrationID {
			code, waiting = "sensor_identity_changed", false
		}
		steady = steady && code == "" && !waiting
		if code != anomaly {
			if _, err := tx.Exec(ctx, `UPDATE upgrade_rollout_targets SET anomaly=$4,anomaly_since=CASE WHEN $4='' THEN NULL ELSE clock_timestamp() END WHERE tenant_id=$1 AND rollout_id=$2 AND ordinal=$3`, tenant, r.ID, t.Ordinal, code); err != nil {
				return false, err
			}
			continue
		}
		if code == "" || since == nil || now.Sub(*since) < rollout.AnomalySeconds*time.Second {
			continue
		}
		state := "failed"
		if r.Spec.AutoRollback && code != "sensor_identity_changed" {
			state = "reverting"
		}
		if err := finish(t, state, code, ""); err != nil {
			return false, err
		}
		if err := haltUpgrade(ctx, tx, tenant, r, "target_anomaly"); err != nil {
			return false, err
		}
	}
	return steady, nil
}

func concludeUpgradeBatch(ctx context.Context, tx pgx.Tx, tenant string, r rollout.Upgrade, steady bool) error {
	exec := func(sql string, arguments ...any) error {
		_, err := tx.Exec(ctx, sql, append([]any{tenant, r.ID}, arguments...)...)
		return err
	}
	conclude := func(state string) error {
		if err := exec(`UPDATE upgrade_rollout_targets SET released=true,lease=NULL,lease_until=NULL,finished_at=COALESCE(finished_at,clock_timestamp()),
			code=CASE WHEN state='observing' THEN 'observation_incomplete' ELSE code END,
			state=CASE state WHEN 'queued' THEN 'stopped' WHEN 'active' THEN 'stopped' WHEN 'observing' THEN 'succeeded' ELSE state END WHERE tenant_id=$1 AND rollout_id=$2`); err != nil {
			return err
		}
		if err := exec(`UPDATE upgrade_rollouts SET state=$3,finished_at=clock_timestamp(),observation_started_at=NULL WHERE tenant_id=$1 AND id=$2`, state); err != nil || state != "blocked" {
			return err
		}
		return queueDeviceNotice(ctx, tx, tenant, r.ID, "failed", time.Now().UTC())
	}
	if r.State == "stopping" {
		if slices.ContainsFunc(r.Targets, func(t rollout.UpgradeTarget) bool {
			return slices.Contains([]string{"sending", "running", "reverting"}, t.State)
		}) {
			return nil
		}
		if r.Code == "operator_stopped" {
			return conclude("stopped")
		}
		return conclude("blocked")
	}
	if slices.ContainsFunc(r.Targets, func(t rollout.UpgradeTarget) bool { return t.Batch == r.CurrentBatch && t.State == "queued" }) {
		if err := exec(`UPDATE upgrade_rollout_targets SET state='active',step_at=clock_timestamp() WHERE tenant_id=$1 AND rollout_id=$2 AND batch=$3 AND state='queued'`, r.CurrentBatch); err != nil {
			return err
		}
		return exec(`UPDATE upgrade_rollouts SET state='running',code='',observation_started_at=NULL WHERE tenant_id=$1 AND id=$2`)
	}
	if !steady {
		// 等待执行结果、新的心跳，或异常恢复后重新计时。
		return exec(`UPDATE upgrade_rollouts SET state='running',observation_started_at=NULL WHERE tenant_id=$1 AND id=$2`)
	}
	if r.ObservationStartedAt == nil {
		return exec(`UPDATE upgrade_rollouts SET state='observing',code='',observation_started_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2`)
	}
	if time.Since(*r.ObservationStartedAt) < time.Duration(r.Spec.ObservationSeconds)*time.Second {
		return nil
	}
	if err := exec(`UPDATE upgrade_rollout_targets SET state='succeeded',finished_at=clock_timestamp() WHERE tenant_id=$1 AND rollout_id=$2 AND state='observing'`); err != nil {
		return err
	}
	if r.CurrentBatch == r.Spec.Batch(len(r.Spec.Sensors)-1, len(r.Spec.Sensors)) {
		return conclude("succeeded")
	}
	return exec(`UPDATE upgrade_rollouts SET current_batch=current_batch+1,state='running',observation_started_at=NULL,next_at=now() WHERE tenant_id=$1 AND id=$2`)
}
