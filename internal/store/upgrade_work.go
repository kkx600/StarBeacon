package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/rollout"
)

// UpgradeWork 是需要经管理通道执行或查询的一台采集器。
type UpgradeWork struct {
	Tenant    string
	RolloutID string
	Spec      rollout.UpgradeSpec
	Target    rollout.UpgradeTarget
	RequestID string
	StepAt    time.Time
	// Username 与 SourceIP 是创建升级的管理员，采集器的审计中记录同一身份。
	Username, SourceIP string
	lease              string
}

// UpgradeWork 列出当前可以执行的目标。connected 判断本进程是否持有该采集器的管理通道。
func (p *Postgres) UpgradeWork(ctx context.Context, tenant string) (out []UpgradeWork, err error) {
	err = p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT t.rollout_id,r.spec,t.ordinal,t.batch,t.sensor_id,t.registration_id,t.state,t.code,t.from_version,t.to_version,t.request_id,COALESCE(t.step_at,now()),u.username,r.source_ip
			FROM upgrade_rollout_targets t JOIN upgrade_rollouts r ON r.tenant_id=t.tenant_id AND r.id=t.rollout_id JOIN users u ON u.id=r.created_by
			WHERE t.tenant_id=$1 AND NOT t.released AND (t.lease_until IS NULL OR t.lease_until<now()) AND (t.state IN ('sending','running','reverting') OR t.state='active' AND r.state<>'stopping')
			ORDER BY t.rollout_id,t.ordinal LIMIT 200`, tenant)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (w UpgradeWork, err error) {
			w.Tenant = tenant
			t := &w.Target
			err = row.Scan(&w.RolloutID, &w.Spec, &t.Ordinal, &t.Batch, &t.SensorID, &t.RegistrationID, &t.State, &t.Code, &t.FromVersion, &t.ToVersion, &w.RequestID, &w.StepAt, &w.Username, &w.SourceIP)
			return w, err
		})
		return err
	})
	return out, err
}

// ClaimUpgrade 取得一台采集器的执行权。首次执行时记录升级前的运行情况，并写入请求编号，进程中断后据此核对结果。
func (p *Postgres) ClaimUpgrade(ctx context.Context, w *UpgradeWork, ttl time.Duration) (claimed bool, err error) {
	lease := RandomID("lease_")
	err = p.TenantTx(ctx, w.Tenant, func(tx pgx.Tx) error {
		var raw []byte
		err := tx.QueryRow(ctx, `UPDATE upgrade_rollout_targets t SET lease=$5,lease_until=now()+$6::interval FROM sensors s
			WHERE t.tenant_id=$1 AND t.rollout_id=$2 AND t.ordinal=$3 AND t.state=$4 AND NOT t.released AND (t.lease_until IS NULL OR t.lease_until<now()) AND s.tenant_id=t.tenant_id AND s.id=t.sensor_id
			AND ($4<>'active' OR EXISTS(SELECT 1 FROM upgrade_rollouts r WHERE r.tenant_id=t.tenant_id AND r.id=t.rollout_id AND r.state<>'stopping'))
			RETURNING COALESCE(s.health,'{}')`, w.Tenant, w.RolloutID, w.Target.Ordinal, w.Target.State, lease, ttl).Scan(&raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		claimed, w.lease = true, lease
		if w.Target.State != "active" {
			return nil
		}
		var health model.HostHealth
		if err := json.Unmarshal(raw, &health); err != nil {
			return err
		}
		settings, err := sensorHealthSettings(ctx, tx, w.Tenant)
		if err != nil {
			return err
		}
		w.Target.State = "sending"
		_, err = tx.Exec(ctx, `UPDATE upgrade_rollout_targets SET state='sending',step_at=clock_timestamp(),started_at=clock_timestamp(),baseline=$4 WHERE tenant_id=$1 AND rollout_id=$2 AND ordinal=$3`,
			w.Tenant, w.RolloutID, w.Target.Ordinal, rollout.Measure(health, rollout.Limits{Memory: settings.Memory, CPU: settings.CPU}))
		return err
	})
	return claimed && err == nil, err
}

// RenewUpgrade 在传送升级包期间延长执行权。
func (p *Postgres) RenewUpgrade(ctx context.Context, w UpgradeWork, ttl time.Duration) error {
	return p.updateUpgrade(ctx, w, `lease_until=now()+$5::interval`, ttl)
}

// SubmitUpgrade 在提交给采集器之前保存请求编号。
func (p *Postgres) SubmitUpgrade(ctx context.Context, w UpgradeWork, request string) error {
	return p.updateUpgrade(ctx, w, `request_id=$5,step_at=clock_timestamp()`, request)
}

// SaveUpgrade 保存这一步的结果并交还执行权。
func (p *Postgres) SaveUpgrade(ctx context.Context, w UpgradeWork, state, code, message string) error {
	return p.updateUpgrade(ctx, w, `state=$5,code=$6,message=$7,from_version=$8,to_version=$9,lease=NULL,lease_until=NULL,
		step_at=CASE WHEN state=$5 THEN step_at ELSE clock_timestamp() END,upgraded_at=CASE WHEN $5='observing' THEN clock_timestamp() ELSE upgraded_at END,
		finished_at=CASE WHEN $5 IN ('failed','reverted','revert_failed') THEN clock_timestamp() ELSE finished_at END`,
		state, code, message, w.Target.FromVersion, w.Target.ToVersion)
}

func (p *Postgres) updateUpgrade(ctx context.Context, w UpgradeWork, assignments string, arguments ...any) error {
	return p.TenantTx(ctx, w.Tenant, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE upgrade_rollout_targets SET `+assignments+` WHERE tenant_id=$1 AND rollout_id=$2 AND ordinal=$3 AND lease=$4 AND NOT released`,
			append([]any{w.Tenant, w.RolloutID, w.Target.Ordinal, w.lease}, arguments...)...)
		if err == nil && tag.RowsAffected() == 0 {
			err = ErrConflict
		}
		return err
	})
}
