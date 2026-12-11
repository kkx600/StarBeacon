package store

import (
	"context"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/transport"
)

// 调用方已锁定来源并核对认证注册与插件绑定。重投不会改变清单；矛盾声明保留为缺口。
func saveAlertDelivery(ctx context.Context, tx pgx.Tx, identity transport.SensorIdentity, entry sourceBatchEntry, received time.Time) error {
	if len(entry.samples) > 0 {
		if _, err := tx.Exec(ctx, `UPDATE ingest_sources SET last_alert_delivery_at=greatest(last_alert_delivery_at,$3) WHERE tenant_id=$1 AND id=$2`, identity.TenantID, entry.id, received); err != nil {
			return err
		}
	}
	for _, v := range entry.periods {
		ids := make([]string, 0, len(v.Period.IDs))
		for _, id := range v.Period.IDs {
			ids = append(ids, contract.DeviceAlertID(identity.TenantID, identity.RegistrationID, v.PluginID, v.DeviceID, id))
		}
		slices.Sort(ids)
		_, err := tx.Exec(ctx, `WITH conflicting_receipts AS (
		 UPDATE alert_source_periods SET conflicted=true WHERE tenant_id=$1 AND source_id=$2 AND starts_at<$4 AND ends_at>$3 AND receipt_id<>$6 RETURNING 1
		) INSERT INTO alert_source_periods(tenant_id,source_id,starts_at,ends_at,event_ids,receipt_id,received_at,expires_at,conflicted)
		VALUES($1,$2,$3,$4,$5,$6,$7,$7::timestamptz+make_interval(days=>coalesce((SELECT days FROM retention_policies WHERE tenant_id=$1 AND category='alerts'),180)),EXISTS(SELECT 1 FROM conflicting_receipts))
		ON CONFLICT(tenant_id,source_id,starts_at,ends_at) DO NOTHING`, identity.TenantID, entry.id, v.Period.Start, v.Period.End, ids, v.ID(identity.TenantID, identity.RegistrationID), received)
		if err != nil {
			return err
		}
	}
	// 清单确认后仍可能收到补发告警。按批核对已登记的时段，后续窗口也能看到原清单已失效。
	if len(entry.deviceIDs) > 0 {
		times := make([]time.Time, len(entry.deviceIDs))
		for i, sample := range entry.samples {
			times[i] = *sample.SourceTime
		}
		_, err := tx.Exec(ctx, `UPDATE alert_source_periods p SET conflicted=true
		  FROM unnest($3::timestamptz[],$4::text[]) AS e(at,id)
		  WHERE p.tenant_id=$1 AND p.source_id=$2 AND NOT p.conflicted
		   AND p.starts_at<=e.at AND p.ends_at>e.at AND NOT(e.id=ANY(p.event_ids))`,
			identity.TenantID, entry.id, times, entry.deviceIDs)
		return err
	}
	return nil
}

type sourceDeclaration struct {
	analytics.Window
	ids      []string
	conflict bool
	receipt  string
	verified bool
}

type expectedAlertSource struct {
	analytics.SourceProgress
	sensor, registration, plugin, device string
	spans                                []analytics.Window
	periods                              []sourceDeclaration
}

func (p *Postgres) expectedAlertSources(ctx context.Context, tenant string, w analytics.Window) ([]*expectedAlertSource, error) {
	var out []*expectedAlertSource
	err := p.tenantTx(ctx, tenant, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		out, err = expectedAlertSourcesTx(ctx, tx, tenant, w)
		return err
	})
	return out, err
}

func expectedAlertSourcesTx(ctx context.Context, tx pgx.Tx, tenant string, w analytics.Window) ([]*expectedAlertSource, error) {
	var out []*expectedAlertSource
	rows, err := tx.Query(ctx, `SELECT s.id,s.name,s.sensor_id,s.registration_id,split_part(s.source_key,'/',1),split_part(s.source_key,'/',2),s.last_alert_delivery_at,
	 (SELECT max(h.ends_at) FROM alert_source_periods h WHERE h.tenant_id=s.tenant_id AND h.source_id=s.id
	  AND h.verified_at IS NOT NULL AND NOT h.conflicted AND h.ends_at<=$2 AND h.expires_at>now()),
	 greatest(m.started_at,$2),least(coalesce(m.ended_at,$3),$3)
	 FROM ingest_sources s JOIN alert_source_memberships m ON m.tenant_id=s.tenant_id AND m.source_id=s.id
	 WHERE s.tenant_id=$1 AND m.started_at<$3 AND (m.ended_at IS NULL OR m.ended_at>$2) AND m.ended_at IS DISTINCT FROM m.started_at
	 ORDER BY s.id,m.started_at`, tenant, w.Start, w.End)
	if err != nil {
		return nil, err
	}
	members := map[string]*expectedAlertSource{}
	var ids []string
	for rows.Next() {
		var next expectedAlertSource
		var span analytics.Window
		if err := rows.Scan(&next.ID, &next.Name, &next.sensor, &next.registration, &next.plugin, &next.device, &next.LastDelivery, &next.ConfirmedThrough, &span.Start, &span.End); err != nil {
			rows.Close()
			return nil, err
		}
		s := members[next.ID]
		if s == nil {
			s = &next
			members[s.ID] = s
			out = append(out, s)
			ids = append(ids, s.ID)
		}
		s.spans = append(s.spans, span)
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(ids) == 0 {
		return out, err
	}
	// 同一读快照包含窗口内声明和上一个周期的实际进度，迟到补送可以单独补齐空档。
	rows, err = tx.Query(ctx, `SELECT s.id,p.starts_at,p.ends_at,p.event_ids,p.conflicted,p.receipt_id,p.verified_at IS NOT NULL FROM ingest_sources s
	 CROSS JOIN LATERAL (
	  SELECT starts_at,ends_at,event_ids,conflicted,receipt_id,verified_at FROM alert_source_periods
	   WHERE tenant_id=$1 AND source_id=s.id AND expires_at>now() AND starts_at<$3 AND ends_at>$2
	  UNION ALL (SELECT starts_at,ends_at,event_ids,conflicted,receipt_id,verified_at FROM alert_source_periods
	   WHERE tenant_id=$1 AND source_id=s.id AND expires_at>now() AND ends_at<=$2 ORDER BY ends_at DESC LIMIT 1)
	 ) p WHERE s.tenant_id=$1 AND s.id=ANY($4) ORDER BY s.id,p.starts_at,p.ends_at`, tenant, w.Start, w.End, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var d sourceDeclaration
		if err := rows.Scan(&id, &d.Start, &d.End, &d.ids, &d.conflict, &d.receipt, &d.verified); err != nil {
			return nil, err
		}
		members[id].periods = append(members[id].periods, d)
	}
	return out, rows.Err()
}
