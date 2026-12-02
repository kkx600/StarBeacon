package store

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/notify"
	"github.com/kkx600/StarBeacon/internal/secrets"
)

func alertResponseState(ctx context.Context, tx pgx.Tx, tenant, event string) (handled bool, closed *time.Time, err error) {
	err = tx.QueryRow(ctx, `SELECT COALESCE(a.record->'spec'->>'status' IN('investigating','closed'),false)
	 OR COALESCE(a.record->>'owner_id','')<>'' OR COALESCE(a.record->'spec'->>'verdict','unreviewed')<>'unreviewed'
	 OR COALESCE(i.state IN('investigating','closed'),false) OR COALESCE(i.record->'spec'->>'owner_id','')<>'',
	 GREATEST(CASE WHEN a.record->'spec'->>'status'='closed' THEN (a.record->>'updated_at')::timestamptz END,
	 CASE WHEN i.state='closed' THEN (i.record->>'updated_at')::timestamptz END)
	 FROM (SELECT $2::text AS id) e
	 LEFT JOIN alert_assessments a ON a.tenant_id=$1 AND a.event_id=e.id AND a.expires_at>now()
	 LEFT JOIN incident_alert_links l ON l.tenant_id=$1 AND l.event_id=e.id
	 LEFT JOIN incidents i ON i.tenant_id=$1 AND i.id=l.incident_id AND (i.state<>'closed' OR i.expires_at>now())`, tenant, event).Scan(&handled, &closed)
	return
}

func trackAlertEpisodes(ctx context.Context, tx pgx.Tx, tenant string, target notificationTarget, config notify.Config, items []notify.Summary) ([]notify.Summary, error) {
	ordinary := make([]notify.Summary, 0, len(items))
	if len(items) == 0 {
		return ordinary, nil
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, tenant+"/notification-episodes"); err != nil {
		return nil, err
	}
	for _, alert := range items {
		phase, err := updateAlertEpisode(ctx, tx, tenant, target, config, alert)
		if err != nil {
			return nil, err
		}
		if phase == nil {
			ordinary = append(ordinary, alert)
			continue
		}
		if err := enqueueAlertPhase(ctx, tx, tenant, target, config, alert, *phase); err != nil {
			return nil, err
		}
	}
	return ordinary, nil
}

func updateAlertEpisode(ctx context.Context, tx pgx.Tx, tenant string, target notificationTarget, config notify.Config, alert notify.Summary) (*notify.AlertPhase, error) {
	if alert.Correlation == "" {
		return nil, nil
	}
	var id, anchor, priorPhase string
	var occurrence time.Time
	var severity int
	var due *time.Time
	err := tx.QueryRow(ctx, `SELECT id,event_id,first_phase,occurrence_at,severity,due_at FROM notification_alert_episodes
	 WHERE tenant_id=$1 AND channel_id=$2 AND correlation=$3 AND expires_at>now() FOR UPDATE`,
		tenant, target.id, alert.Correlation).Scan(&id, &anchor, &priorPhase, &occurrence, &severity, &due)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if anchor == alert.ID {
		if priorPhase != "" {
			return &notify.AlertPhase{EpisodeID: id, Kind: priorPhase}, nil
		}
		return nil, nil
	}
	phase := ""
	rank := notify.SeverityRank(alert.Severity)
	newEpisode := id == ""
	if !newEpisode {
		handled, closed, err := alertResponseState(ctx, tx, tenant, anchor)
		if err != nil {
			return nil, err
		}
		if closed != nil && alert.Timestamp.After(*closed) && alert.Timestamp.After(occurrence) {
			newEpisode = true
			if config.NotifyRecurrence {
				phase = "recurrence"
			}
		} else if !handled && config.EscalationSeconds > 0 && rank > severity && alert.Timestamp.After(occurrence) {
			phase = "escalation_severity"
		} else {
			return nil, nil
		}
	}
	if newEpisode {
		id = "episode_" + Hash(tenant + "/" + target.id + "/" + alert.Correlation + "/" + alert.ID)[:56]
		due = nil
		if config.EscalationSeconds > 0 {
			next := time.Now().UTC().Add(time.Duration(config.EscalationSeconds) * time.Second)
			due = &next
		}
	}
	encoded, err := json.Marshal(alert)
	if err != nil {
		return nil, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO notification_alert_episodes(tenant_id,channel_id,correlation,id,channel_revision,summary,event_id,occurrence_at,severity,first_phase,due_at,expires_at)
	 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,now()+make_interval(days=>COALESCE((SELECT days FROM retention_policies WHERE tenant_id=$1 AND category='notifications'),180)))
	 ON CONFLICT(tenant_id,channel_id,correlation) DO UPDATE SET id=EXCLUDED.id,channel_revision=EXCLUDED.channel_revision,summary=EXCLUDED.summary,
	 event_id=EXCLUDED.event_id,occurrence_at=EXCLUDED.occurrence_at,severity=EXCLUDED.severity,first_phase=EXCLUDED.first_phase,due_at=EXCLUDED.due_at,
	 expires_at=CASE WHEN notification_alert_episodes.id<>EXCLUDED.id THEN EXCLUDED.expires_at ELSE notification_alert_episodes.expires_at END`,
		tenant, target.id, alert.Correlation, id, target.revision, encoded, alert.ID, alert.Timestamp, rank, phase, due)
	if err != nil || phase == "" {
		return nil, err
	}
	return &notify.AlertPhase{EpisodeID: id, Kind: phase}, nil
}

func enqueueAlertPhase(ctx context.Context, tx pgx.Tx, tenant string, target notificationTarget, config notify.Config, item notify.Summary, phase notify.AlertPhase) error {
	upstream := phase.EpisodeID + ":" + phase.Kind
	if phase.Kind == "escalation_severity" {
		upstream += ":" + strconv.Itoa(notify.SeverityRank(item.Severity))
	}
	return enqueueChannelMessage(ctx, tx, target, config, upstream, notify.Message{
		TenantID: tenant, BatchID: phase.EpisodeID, Alerts: []notify.Summary{item}, AlertPhase: &phase,
	})
}

// EnqueueAlertEscalations 核对实际研判和认领状态后，最多提交一批超时升级。
func (p *Postgres) EnqueueAlertEscalations(ctx context.Context, tenant string, vault *secrets.Vault) error {
	return p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `WITH expired AS (SELECT channel_id,correlation FROM notification_alert_episodes
		 WHERE tenant_id=$1 AND expires_at<=now() ORDER BY expires_at LIMIT 30 FOR UPDATE SKIP LOCKED)
		 DELETE FROM notification_alert_episodes e USING expired x WHERE e.tenant_id=$1 AND e.channel_id=x.channel_id AND e.correlation=x.correlation`, tenant); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT e.id,e.correlation,e.channel_id,e.channel_revision,e.summary,c.revision,c.enabled,c.muted_until
		 FROM notification_alert_episodes e JOIN notification_channels c ON c.tenant_id=e.tenant_id AND c.id=e.channel_id
		 WHERE e.tenant_id=$1 AND e.due_at<=now() AND e.expires_at>now() ORDER BY e.due_at,e.channel_id,e.correlation LIMIT 20 FOR UPDATE OF e SKIP LOCKED`, tenant)
		if err != nil {
			return err
		}
		type dueEpisode struct {
			id, correlation string
			revision        int64
			target          notificationTarget
			summary         notify.Summary
		}
		due, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (dueEpisode, error) {
			var e dueEpisode
			err := row.Scan(&e.id, &e.correlation, &e.target.id, &e.revision, &e.summary, &e.target.revision, &e.target.enabled, &e.target.muted)
			return e, err
		})
		if err != nil {
			return err
		}
		for _, e := range due {
			if _, err := tx.Exec(ctx, `UPDATE notification_alert_episodes SET due_at=NULL WHERE tenant_id=$1 AND channel_id=$2 AND correlation=$3`, tenant, e.target.id, e.correlation); err != nil {
				return err
			}
			if !e.target.enabled || e.revision != e.target.revision {
				continue
			}
			handled, _, err := alertResponseState(ctx, tx, tenant, e.summary.ID)
			if err != nil {
				return err
			}
			if handled {
				continue
			}
			config, err := notificationConfig(ctx, tx, vault, tenant, e.target.id, e.target.revision)
			if err != nil {
				return err
			}
			if err := enqueueAlertPhase(ctx, tx, tenant, e.target, config, e.summary, notify.AlertPhase{EpisodeID: e.id, Kind: "escalation_timeout"}); err != nil {
				return err
			}
		}
		return nil
	})
}
