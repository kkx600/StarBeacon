package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/datasource"
	"github.com/kkx600/StarBeacon/internal/detectionquality"
	"github.com/kkx600/StarBeacon/internal/enginehealth"
	"github.com/kkx600/StarBeacon/internal/model"
	responseapi "github.com/kkx600/StarBeacon/internal/response"
)

const dataSourceColumns = `id,kind,source_key,sensor_id,registration_id,network_domain,name,owner_id,state,revision,events_per_second,bytes_per_second,verified_at,updated_at`

func sourceTargets(s *datasource.Source) []any {
	return []any{&s.ID, &s.Kind, &s.SourceKey, &s.SensorID, &s.RegistrationID, &s.NetworkDomain, &s.Name, &s.OwnerID,
		&s.State, &s.Revision, &s.EventsPerSecond, &s.BytesPerSecond, &s.VerifiedAt, &s.UpdatedAt}
}

type DataSourcePage struct {
	Items      []DataSourceOverview `json:"items"`
	NextCursor string               `json:"next_cursor"`
	Day        string               `json:"day"`
}

type DataSourceOverview struct {
	datasource.Source
	Quality   *datasource.Quality `json:"quality"`
	Clock     string              `json:"clock"`
	Mirror    *MirrorGap          `json:"mirror"`
	SourceGap *SourceGap          `json:"source_gap"`
}

type MirrorGap struct {
	State       string     `json:"state"`
	StartedAt   *time.Time `json:"interval_started_at"`
	SampledAt   *time.Time `json:"sampled_at"`
	PacketsLost *string    `json:"kernel_drops"`
}

type SourceGap struct {
	State         string    `json:"state"`
	UpstreamLoss  string    `json:"upstream_loss"`
	Dropped       string    `json:"dropped"`
	Rejected      string    `json:"rejected"`
	FramingErrors string    `json:"framing_errors"`
	ObservedAt    time.Time `json:"observed_at"`
}

func (p *Postgres) DataSources(ctx context.Context, u model.Principal, cursor string, limit int, day time.Time) (DataSourcePage, error) {
	out := DataSourcePage{Items: []DataSourceOverview{}, Day: day.UTC().Format(time.DateOnly)}
	if (cursor != "" && !contract.ValidID(cursor)) || limit < 1 || limit > 100 || day.Year() < 2000 {
		return out, datasource.ErrInput
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, u, true, responseapi.ErrPermission); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT s.id,s.kind,s.source_key,s.sensor_id,s.registration_id,s.network_domain,s.name,s.owner_id,s.state,s.revision,
			s.events_per_second,s.bytes_per_second,s.verified_at,s.updated_at,q.metrics,p.health,c.observation
			FROM ingest_sources s
			LEFT JOIN ingest_source_quality q ON q.tenant_id=s.tenant_id AND q.source_id=s.id AND q.arrival_day=$4::date AND q.expires_at>now()
			LEFT JOIN sensors p ON p.tenant_id=s.tenant_id AND p.id=s.sensor_id AND p.registration_id=s.registration_id AND p.active
			LEFT JOIN sensor_quality_cursors c ON c.tenant_id=s.tenant_id AND c.sensor_id=s.sensor_id AND c.registration_id=s.registration_id AND p.id IS NOT NULL
			WHERE s.tenant_id=$1 AND s.id>$2 ORDER BY s.id LIMIT $3`, u.TenantID, cursor, limit+1, out.Day)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			item := DataSourceOverview{Clock: "unknown"}
			var quality, health, mirror []byte
			if err := rows.Scan(append(sourceTargets(&item.Source), &quality, &health, &mirror)...); err != nil {
				return err
			}
			if len(quality) != 0 {
				if err := json.Unmarshal(quality, &item.Quality); err != nil {
					return err
				}
				item.Clock = item.Quality.Clock()
			}
			item.Mirror, item.SourceGap = sourceGaps(item.Source, health, mirror, time.Now())
			out.Items = append(out.Items, item)
		}
		return rows.Err()
	})
	if len(out.Items) > limit {
		out.Items = out.Items[:limit]
		out.NextCursor = out.Items[limit-1].ID
	}
	return out, err
}

func sourceGaps(s datasource.Source, health, mirror []byte, now time.Time) (*MirrorGap, *SourceGap) {
	switch s.Kind {
	case datasource.EVE:
		var r detectionquality.Report
		if len(mirror) == 0 || json.Unmarshal(mirror, &r) != nil || r.Validate() != nil {
			return nil, nil
		}
		gap := &MirrorGap{State: r.Capture.State, SampledAt: r.SampledAt, StartedAt: r.IntervalStartedAt}
		if r.SampledAt == nil || now.Sub(*r.SampledAt) > 90*time.Second {
			gap.State = "stale"
		}
		for _, c := range r.Counters {
			if c.Key == "capture.kernel_drops" {
				gap.PacketsLost = c.Delta
			}
		}
		return gap, nil
	case datasource.Syslog:
		var host model.HostHealth
		if json.Unmarshal(health, &host) != nil {
			return nil, nil
		}
		for _, h := range host.SyslogSources {
			if h.SourceID == s.SourceKey && h.NetworkDomain == s.NetworkDomain && h.Valid() {
				state := h.State
				if !freshSyslogTime(now, &h.ObservedAt) {
					state = "stale"
				}
				return nil, &SourceGap{state, h.UpstreamLoss, h.Dropped, h.Rejected, h.FramingErrors, h.ObservedAt}
			}
		}
	}
	return nil, nil
}

func (p *Postgres) CreateDataSource(ctx context.Context, u model.Principal, spec datasource.Spec, requestID string) (out datasource.Source, err error) {
	if !spec.Valid() {
		return out, datasource.ErrInput
	}
	err = p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, u, true, responseapi.ErrPermission); err != nil {
			return err
		}
		if err := dataSourceOwner(ctx, tx, u.TenantID, spec.OwnerID); err != nil {
			return err
		}
		var active bool
		if err := tx.QueryRow(ctx, `SELECT active FROM sensors WHERE tenant_id=$1 AND id=$2 AND registration_id=$3 FOR SHARE`, u.TenantID, spec.SensorID, spec.RegistrationID).Scan(&active); err != nil {
			return err
		}
		if !active {
			return datasource.ErrProof
		}
		err := tx.QueryRow(ctx, `INSERT INTO ingest_sources(tenant_id,id,kind,source_key,sensor_id,registration_id,network_domain,name,owner_id,state,revision,events_per_second,bytes_per_second)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'draft',1,$10,$11) RETURNING `+dataSourceColumns, u.TenantID, RandomID("src_"), spec.Kind,
			spec.SourceKey, spec.SensorID, spec.RegistrationID, spec.NetworkDomain, spec.Name, spec.OwnerID, spec.EventsPerSecond, spec.BytesPerSecond).Scan(sourceTargets(&out)...)
		if err != nil {
			return err
		}
		return insertOperationAudit(ctx, tx, u, "data_source.create", out.ID, requestID)
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		err = ErrConflict
	}
	return out, err
}

func dataSourceOwner(ctx context.Context, tx pgx.Tx, tenant, id string) error {
	var valid bool
	// configurationActor 已取得同租户账号锁，责任人状态在写入期间稳定。
	if err := tx.QueryRow(ctx, `SELECT active FROM users WHERE tenant_id=$1 AND id=$2`, tenant, id).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return ErrConflict
	}
	return nil
}

func (p *Postgres) ChangeDataSource(ctx context.Context, u model.Principal, id string, change datasource.Change, requestID string) (out datasource.Source, err error) {
	if !contract.ValidID(id) || !change.Valid() {
		return out, datasource.ErrInput
	}
	err = p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, u, true, responseapi.ErrPermission); err != nil {
			return err
		}
		var binding string
		if err := tx.QueryRow(ctx, `SELECT `+dataSourceColumns+`,binding_sha256 FROM ingest_sources WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, u.TenantID, id).Scan(append(sourceTargets(&out), &binding)...); err != nil {
			return err
		}
		if out.Revision != change.ExpectedRevision {
			return ErrConflict
		}
		switch change.Action {
		case "verify", "activate":
			if change.Action == "activate" && (out.State == datasource.Active || out.VerifiedAt == nil) {
				return ErrConflict
			}
			var err error
			binding, err = dataSourceProof(ctx, tx, u.TenantID, out)
			if err != nil {
				return err
			}
			now := time.Now().UTC()
			out.VerifiedAt = &now
			if change.Action == "activate" {
				out.State = datasource.Active
			}
		case "pause":
			if out.State != datasource.Active {
				return ErrConflict
			}
			out.State = datasource.Paused
		case "transfer":
			if err := dataSourceOwner(ctx, tx, u.TenantID, change.OwnerID); err != nil {
				return err
			}
			out.OwnerID = change.OwnerID
		case "quota":
			out.Quota = *change.Quota
		}
		err := tx.QueryRow(ctx, `UPDATE ingest_sources SET revision=revision+1,state=$3,owner_id=$4,events_per_second=$5,bytes_per_second=$6,verified_at=$7,
			binding_sha256=$8,updated_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2 RETURNING revision,updated_at`,
			u.TenantID, id, out.State, out.OwnerID, out.EventsPerSecond, out.BytesPerSecond, out.VerifiedAt, binding).Scan(&out.Revision, &out.UpdatedAt)
		if err != nil {
			return err
		}
		if out.Kind != datasource.Syslog {
			switch change.Action {
			case "activate":
				_, err = tx.Exec(ctx, `INSERT INTO alert_source_memberships(tenant_id,source_id,started_at) VALUES($1,$2,$3)`, u.TenantID, id, out.UpdatedAt)
			case "pause":
				_, err = tx.Exec(ctx, `UPDATE alert_source_memberships SET ended_at=$3 WHERE tenant_id=$1 AND source_id=$2 AND ended_at IS NULL`, u.TenantID, id, out.UpdatedAt)
			}
			if err != nil {
				return err
			}
		}
		return insertOperationAudit(ctx, tx, u, "data_source."+change.Action, id, requestID)
	})
	return out, err
}

func dataSourceProof(ctx context.Context, tx pgx.Tx, tenant string, s datasource.Source) (string, error) {
	var health []byte
	var seen *time.Time
	if err := tx.QueryRow(ctx, `SELECT health,last_seen FROM sensors WHERE tenant_id=$1 AND id=$2 AND registration_id=$3 AND active FOR SHARE`,
		tenant, s.SensorID, s.RegistrationID).Scan(&health, &seen); err != nil {
		return "", err
	}
	var host model.HostHealth
	now := time.Now()
	if json.Unmarshal(health, &host) != nil || !freshSyslogTime(now, seen) || !freshSyslogTime(now, &host.ObservedAt) {
		return "", datasource.ErrProof
	}
	switch s.Kind {
	case datasource.EVE:
		if h := host.EngineHealth; h != nil && freshSyslogTime(now, &h.ObservedAt) && enginehealth.Gate(h, h.RulesSHA256, now, time.Time{}) == "" {
			return h.ConfigSHA256, nil
		}
	case datasource.Syslog:
		for _, h := range host.SyslogSources {
			if h.SourceID == s.SourceKey && h.NetworkDomain == s.NetworkDomain && h.State == "listening" && h.Valid() && freshSyslogTime(now, &h.ObservedAt) {
				return h.ConfigSHA256, nil
			}
		}
	case datasource.Device:
		plugin, device, _ := strings.Cut(s.SourceKey, "/")
		for _, binding := range host.PluginBindings {
			if binding.PluginID != plugin || binding.DeviceID != device || binding.Validate() != nil {
				continue
			}
			if err := registeredDeviceSource(ctx, tx, tenant, s, binding.BindingSHA256); err != nil {
				return "", err
			}
			return binding.BindingSHA256, nil
		}
	}
	return "", datasource.ErrProof
}

func registeredDeviceSource(ctx context.Context, tx pgx.Tx, tenant string, s datasource.Source, digest string) error {
	plugin, device, _ := strings.Cut(s.SourceKey, "/")
	var found bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM response_plugin_assignments WHERE tenant_id=$1 AND sensor_id=$2 AND registration_id=$3 AND plugin_id=$4
		AND current_artifact->'release'->'grant'->'binding'->>'device_id'=$5
		AND current_artifact->'release'->'grant'->'binding'->>'binding_sha256'=$6)`, tenant, s.SensorID, s.RegistrationID, plugin, device, digest).Scan(&found); err != nil {
		return err
	}
	if !found {
		return datasource.ErrProof
	}
	return nil
}
