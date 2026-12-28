package store

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/notify"
	"github.com/kkx600/StarBeacon/internal/secrets"
)

func configureRawArchive(ctx context.Context, tx pgx.Tx, tenant, channel string, revision int64, at time.Time) error {
	_, err := tx.Exec(ctx, `INSERT INTO raw_archive_cursors(tenant_id,channel_id,revision,starts_at) VALUES($1,$2,$3,$4)
	 ON CONFLICT(tenant_id,channel_id) DO UPDATE SET revision=EXCLUDED.revision,starts_at=EXCLUDED.starts_at,
	 state='pending',code='',lease=NULL,lease_until=NULL,next_at=now()`, tenant, channel, revision, at)
	return err
}

// EventFeatures 列出一批事件入库后需要执行的登记步骤。
type EventFeatures struct {
	RawArchive, Intelligence, Triage, Playbooks, Watchlists, GatewayBlocks bool
}

// EventFeatures 一次读取租户启用的功能。未启用的功能不再各开一个事务核对，启用后的完整条件仍由各步骤判断。
func (p *Postgres) EventFeatures(ctx context.Context, tenant string) (EventFeatures, error) {
	var f EventFeatures
	err := p.tenantRow(ctx, tenant, `SELECT
		EXISTS(SELECT 1 FROM notification_channels WHERE tenant_id=$1 AND enabled AND streams ? 'raw_archive'),
		EXISTS(SELECT 1 FROM intelligence_sources WHERE tenant_id=$1 AND state='active'),
		EXISTS(SELECT 1 FROM decision_policies h JOIN decision_policy_revisions v ON v.tenant_id=h.tenant_id AND v.policy_id=h.id AND v.revision=h.revision
			WHERE h.tenant_id=$1 AND h.active AND v.definition->>'mode'='automatic' AND v.definition->'continuous'->'trigger' IS NOT NULL),
		EXISTS(SELECT 1 FROM playbooks h JOIN playbook_revisions v ON (v.tenant_id,v.playbook_id,v.revision)=(h.tenant_id,h.id,h.published_revision)
			WHERE h.tenant_id=$1 AND v.definition ? 'automation'),
		EXISTS(SELECT 1 FROM watchlists WHERE tenant_id=$1 AND kind='observe' AND active),
		EXISTS(SELECT 1 FROM gateway_block_settings WHERE tenant_id=$1 AND enabled)`,
		[]any{tenant}, &f.RawArchive, &f.Intelligence, &f.Triage, &f.Playbooks, &f.Watchlists, &f.GatewayBlocks)
	return f, err
}

type RawArchiveStatus struct {
	ChannelID   string     `json:"channel_id"`
	ChannelName string     `json:"channel_name"`
	State       string     `json:"state"`
	Code        string     `json:"code,omitempty"`
	Enabled     bool       `json:"enabled"`
	LastWritten *time.Time `json:"last_written_at"`
	StartsAt    time.Time  `json:"starts_at"`
	Sequence    string     `json:"last_sequence"`
	GapPossible bool       `json:"gap_possible"`
}

func (p *Postgres) RawArchives(ctx context.Context, actor model.Principal) ([]RawArchiveStatus, error) {
	items := []RawArchiveStatus{}
	err := p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, actor, true, model.ErrUnauthenticated); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT a.channel_id,c.name,a.state,a.code,c.enabled,a.last_written_at,a.starts_at,a.last_sequence,a.gap_possible
		 FROM raw_archive_cursors a JOIN notification_channels c ON c.tenant_id=a.tenant_id AND c.id=a.channel_id
		 WHERE a.tenant_id=$1 AND c.streams ? 'raw_archive' AND c.revision=a.revision ORDER BY a.channel_id LIMIT 50`, actor.TenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var row RawArchiveStatus
			var sequence int64
			if err := rows.Scan(&row.ChannelID, &row.ChannelName, &row.State, &row.Code, &row.Enabled, &row.LastWritten, &row.StartsAt, &sequence, &row.GapPossible); err != nil {
				return err
			}
			row.Sequence = strconv.FormatInt(sequence, 10)
			items = append(items, row)
		}
		return rows.Err()
	})
	return items, err
}

type RawArchiveLease struct {
	TenantID, Channel, Token string
	Revision                 int64
	Next, Written            int64
	StartsAt                 time.Time
	Config                   notify.Config
}

func (p *Postgres) LeaseRawArchive(ctx context.Context, tenant string, vault *secrets.Vault) (RawArchiveLease, error) {
	out := RawArchiveLease{TenantID: tenant, Token: Token()}
	err := p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `WITH picked AS (
		 SELECT a.channel_id FROM raw_archive_cursors a JOIN notification_channels c ON c.tenant_id=a.tenant_id AND c.id=a.channel_id
		 WHERE a.tenant_id=$1 AND c.enabled AND c.streams ? 'raw_archive' AND c.revision=a.revision
		 AND (c.muted_until IS NULL OR c.muted_until<=now()) AND a.next_at<=now() AND (a.lease_until IS NULL OR a.lease_until<=now())
		 ORDER BY a.next_at,a.channel_id LIMIT 1 FOR UPDATE OF a SKIP LOCKED
		 ) UPDATE raw_archive_cursors a SET lease=$2,lease_until=now()+interval '30 seconds' FROM picked r
		 WHERE a.tenant_id=$1 AND a.channel_id=r.channel_id RETURNING a.channel_id,a.revision,a.next_sequence,a.last_sequence,a.starts_at`,
			tenant, out.Token).Scan(&out.Channel, &out.Revision, &out.Next, &out.Written, &out.StartsAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		out.Config, err = notificationConfig(ctx, tx, vault, tenant, out.Channel, out.Revision)
		return err
	})
	return out, err
}

func (p *Postgres) RawArchiveActive(ctx context.Context, lease RawArchiveLease) (bool, error) {
	var active bool
	err := p.TenantTx(ctx, lease.TenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM raw_archive_cursors a JOIN notification_channels c
		 ON c.tenant_id=a.tenant_id AND c.id=a.channel_id AND c.revision=a.revision
		 WHERE a.tenant_id=$1 AND a.channel_id=$2 AND a.revision=$3 AND a.lease=$4 AND a.lease_until>now()
		 AND c.enabled AND c.streams ? 'raw_archive' AND (c.muted_until IS NULL OR c.muted_until<=now()))`,
			lease.TenantID, lease.Channel, lease.Revision, lease.Token).Scan(&active)
	})
	return active, err
}

type RawArchiveProgress struct {
	Next, Written int64
	State, Code   string
	GapPossible   bool
	// GapUntil 是缓冲中最早一条的时间，此前没有发送的内容改从检索库补发。
	GapUntil time.Time
	// Events 与 Frames 是本次写出的数量，按 ReceivedAt 所在的小时对账。
	Events, Frames int64
	ReceivedAt     time.Time
}

func (p *Postgres) FinishRawArchive(ctx context.Context, lease RawArchiveLease, result RawArchiveProgress) error {
	return p.TenantTx(ctx, lease.TenantID, func(tx pgx.Tx) error {
		var received *time.Time
		if !result.ReceivedAt.IsZero() {
			received = &result.ReceivedAt
		}
		if result.GapPossible {
			if _, err := tx.Exec(ctx, `INSERT INTO raw_archive_resends(tenant_id,id,channel_id,reason,window_start,window_end,created_by)
				SELECT $1,$3,$2,'gap',g.since,$4,'system' FROM (SELECT coalesce(last_received_at,starts_at) AS since FROM raw_archive_cursors WHERE tenant_id=$1 AND channel_id=$2 AND lease=$5) g WHERE g.since<$4`,
				lease.TenantID, lease.Channel, RandomID("resend_"), result.GapUntil, lease.Token); err != nil {
				return err
			}
		}
		if result.Events > 0 {
			if _, err := tx.Exec(ctx, `INSERT INTO raw_archive_hours AS h(tenant_id,channel_id,hour,events,frames) VALUES($1,$2,$3,$4,$5)
				ON CONFLICT(tenant_id,channel_id,hour) DO UPDATE SET events=h.events+excluded.events,frames=h.frames+excluded.frames,checkpoint_at=NULL`,
				lease.TenantID, lease.Channel, result.ReceivedAt.UTC().Truncate(time.Hour), result.Events, result.Frames); err != nil {
				return err
			}
		}
		tag, err := tx.Exec(ctx, `UPDATE raw_archive_cursors SET next_sequence=$5,last_sequence=$6,state=$7,code=$8,gap_possible=gap_possible OR $9,
		 last_received_at=coalesce($10,last_received_at),
		 last_written_at=CASE WHEN last_sequence<$6 THEN now() ELSE last_written_at END,lease=NULL,lease_until=NULL,
		 next_at=now()+CASE $7 WHEN 'transport_written' THEN interval '0 seconds' WHEN 'idle' THEN interval '2 seconds' ELSE interval '10 seconds' END
		 WHERE tenant_id=$1 AND channel_id=$2 AND revision=$3 AND lease=$4 AND lease_until>now()`,
			lease.TenantID, lease.Channel, lease.Revision, lease.Token, result.Next, result.Written, result.State, result.Code, result.GapPossible, received)
		if err == nil && tag.RowsAffected() != 1 {
			return ErrConflict
		}
		return err
	})
}
