package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/notify"
	"github.com/kkx600/StarBeacon/internal/secrets"
)

// 随业务事务登记通知，投递进程独立读取订阅和凭据。
func queueResponseNotice(ctx context.Context, tx pgx.Tx, tenant string, event notify.ResponseEvent) error {
	return queueResponseNoticeForChannels(ctx, tx, tenant, event, nil)
}

func queueResponseNoticeForChannels(ctx context.Context, tx pgx.Tx, tenant string, event notify.ResponseEvent, channels []string) error {
	if !event.Valid() {
		return notify.ErrBatch
	}
	_, err := tx.Exec(ctx, `INSERT INTO response_notification_outbox(tenant_id,kind,object_id,step,level,occurred_at,confirm_until,channel_ids,expires_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,now()+make_interval(days=>COALESCE(
			(SELECT days FROM retention_policies WHERE tenant_id=$1 AND category='notifications'),180)))
		ON CONFLICT(tenant_id,kind,object_id,step,level) DO NOTHING`,
		tenant, event.Kind, event.ObjectID, event.Step, event.Level, event.OccurredAt, event.ConfirmUntil, append([]string{}, channels...))
	return err
}

func queueDeviceNotice(ctx context.Context, tx pgx.Tx, tenant, task, state string, now time.Time) error {
	switch state {
	case "failed":
		return queueResponseNotice(ctx, tx, tenant, notify.ResponseEvent{Kind: notify.ResponseDeviceFailed, ObjectID: task, OccurredAt: now})
	case "unknown":
		return queueResponseNotice(ctx, tx, tenant, notify.ResponseEvent{Kind: notify.ResponseDeviceUnknown, ObjectID: task, OccurredAt: now})
	default:
		return nil
	}
}

func (p *Postgres) EnqueueResponseNotices(ctx context.Context, tenant string, vault *secrets.Vault) error {
	return p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT kind,object_id,step,level,occurred_at,confirm_until,channel_ids FROM response_notification_outbox
			WHERE tenant_id=$1 AND NOT processed AND expires_at>now()
			ORDER BY occurred_at,kind,object_id,step,level LIMIT 4 FOR UPDATE SKIP LOCKED`, tenant)
		if err != nil {
			return err
		}
		type destination struct {
			notify.ResponseEvent
			channels []string
		}
		events, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (destination, error) {
			var event destination
			err := row.Scan(&event.Kind, &event.ObjectID, &event.Step, &event.Level, &event.OccurredAt, &event.ConfirmUntil, &event.channels)
			return event, err
		})
		if err != nil {
			return err
		}
		for _, event := range events {
			if !event.Valid() {
				return notify.ErrBatch
			}
			message := notify.Message{TenantID: tenant, BatchID: event.ObjectID, Response: &event.ResponseEvent}
			if err := enqueueSelectedMessageTx(ctx, tx, message, vault, "", event.channels); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE response_notification_outbox SET processed=true
				WHERE tenant_id=$1 AND kind=$2 AND object_id=$3 AND step=$4 AND level=$5`, tenant, event.Kind, event.ObjectID, event.Step, event.Level); err != nil {
				return err
			}
		}
		return nil
	})
}
