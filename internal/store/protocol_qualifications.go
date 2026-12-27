package store

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/application"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/protocolcap"
)

type ProtocolQualificationPage struct {
	Items         []protocolcap.Qualification `json:"items"`
	Revisions     []protocolcap.Revision      `json:"revisions"`
	Selected      *protocolcap.Revision       `json:"selected,omitempty"`
	CurrentConfig bool                        `json:"current_config"`
	Supplement    []ProtocolSupplement        `json:"supplement"`
}

type ProtocolSupplement struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	State      string    `json:"state"`
	Transport  string    `json:"transport"`
	ObservedAt time.Time `json:"observed_at"`
	Persisted  string    `json:"persisted"`
}

func (p *Postgres) ProtocolQualifications(ctx context.Context, actor model.Principal, sensor string, selected *protocolcap.Revision) (ProtocolQualificationPage, error) {
	out := ProtocolQualificationPage{Items: []protocolcap.Qualification{}, Revisions: []protocolcap.Revision{}, Supplement: []ProtocolSupplement{}}
	if !contract.ValidID(sensor) || selected != nil && !selected.Valid() {
		return out, protocolcap.ErrQualification
	}
	err := p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, actor, false, model.ErrUnauthenticated); err != nil {
			return err
		}
		var registration string
		var raw []byte
		if err := tx.QueryRow(ctx, `SELECT registration_id,health FROM sensors WHERE tenant_id=$1 AND id=$2`,
			actor.TenantID, sensor).Scan(&registration, &raw); err != nil {
			return err
		}
		var health model.HostHealth
		if err := json.Unmarshal(raw, &health); err != nil {
			return err
		}
		if err := loadProtocolSupplements(ctx, tx, actor.TenantID, sensor, registration, health, &out); err != nil {
			return err
		}
		report := health.ProtocolCapabilities
		matchesCurrent := func(r protocolcap.Revision) bool {
			return report != nil && report.State == "observed" && report.EngineSHA256 == r.EngineSHA256 && report.ConfigSHA256 == r.ConfigSHA256
		}
		engine, config := "", ""
		if report != nil && report.State == "observed" {
			engine, config = report.EngineSHA256, report.ConfigSHA256
		}
		rows, err := tx.Query(ctx, `SELECT engine_sha256,config_sha256,profile_sha256 FROM protocol_qualifications
		 WHERE tenant_id=$1 AND sensor_id=$2 AND registration_id=$3 AND expires_at>now()
		 GROUP BY engine_sha256,config_sha256,profile_sha256
		 ORDER BY (engine_sha256=$4 AND config_sha256=$5) DESC,max(recorded_at) DESC,engine_sha256,config_sha256,profile_sha256 LIMIT 20`,
			actor.TenantID, sensor, registration, engine, config)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var rev protocolcap.Revision
			if err := rows.Scan(&rev.EngineSHA256, &rev.ConfigSHA256, &rev.ProfileSHA256); err != nil {
				return err
			}
			out.Revisions = append(out.Revisions, rev)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if selected == nil && len(out.Revisions) != 0 && matchesCurrent(out.Revisions[0]) {
			selected = &out.Revisions[0]
		}
		if selected == nil {
			return nil
		}
		out.Selected, out.CurrentConfig = selected, matchesCurrent(*selected)
		values, err := tx.Query(ctx, `SELECT DISTINCT ON(protocol,scenario) evidence,recorded_at FROM protocol_qualifications
		 WHERE tenant_id=$1 AND sensor_id=$2 AND registration_id=$3 AND expires_at>now()
		 AND engine_sha256=$4 AND config_sha256=$5 AND profile_sha256=$6
		 ORDER BY protocol,scenario,recorded_at DESC,task_id DESC LIMIT 250`, actor.TenantID, sensor, registration,
			selected.EngineSHA256, selected.ConfigSHA256, selected.ProfileSHA256)
		if err != nil {
			return err
		}
		defer values.Close()
		for values.Next() {
			var data []byte
			var recorded time.Time
			var item protocolcap.Qualification
			if err := values.Scan(&data, &recorded); err != nil {
				return err
			}
			if err := json.Unmarshal(data, &item); err != nil {
				return err
			}
			item.RecordedAt = recorded
			out.Items = append(out.Items, item)
		}
		return values.Err()
	})
	return out, err
}

func loadProtocolSupplements(ctx context.Context, tx pgx.Tx, tenant, sensor, registration string, health model.HostHealth, page *ProtocolQualificationPage) error {
	if len(health.SyslogSources) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT id,name,source_key,network_domain FROM ingest_sources
	 WHERE tenant_id=$1 AND sensor_id=$2 AND registration_id=$3 AND kind='syslog' AND state='active'
	 AND verified_at IS NOT NULL ORDER BY id LIMIT 16`, tenant, sensor, registration)
	if err != nil {
		return err
	}
	defer rows.Close()
	now := time.Now()
	for rows.Next() {
		var source ProtocolSupplement
		var key, domain string
		if err := rows.Scan(&source.ID, &source.Name, &key, &domain); err != nil {
			return err
		}
		for _, item := range health.SyslogSources {
			if item.SourceID != key || item.NetworkDomain != domain || !item.Valid() {
				continue
			}
			source.State, source.Transport, source.ObservedAt, source.Persisted = item.State, item.Transport, item.ObservedAt, item.Persisted
			if !freshSyslogTime(now, &item.ObservedAt) {
				source.State = "stale"
			}
			page.Supplement = append(page.Supplement, source)
			break
		}
	}
	return rows.Err()
}

func (p *Postgres) SaveProtocolQualification(ctx context.Context, actor model.Principal, sensor string, check protocolcap.Check, signer ed25519.PublicKey, request string) (out protocolcap.Qualification, err error) {
	if !contract.ValidID(sensor) || check.Validate() != nil || len(signer) != ed25519.PublicKeySize {
		return out, protocolcap.ErrQualification
	}
	err = p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, actor, true, model.ErrUnauthenticated); err != nil {
			return err
		}
		var registration string
		var expires time.Time
		var raw, signature, receipt []byte
		if err := tx.QueryRow(ctx, `SELECT s.registration_id,t.command,t.signature,t.receipt,t.retain_until
		 FROM sensors s JOIN sensor_tasks t ON t.tenant_id=s.tenant_id AND t.sensor_id=s.id AND t.registration_id=s.registration_id
		 WHERE s.tenant_id=$1 AND s.id=$2 AND t.tenant_id=$1 AND t.id=$3 AND t.kind='rules.replay' AND t.state='succeeded'
		 AND t.delivery_count>0 AND t.retain_until>now() FOR SHARE OF s,t`,
			actor.TenantID, sensor, check.TaskID).Scan(&registration, &raw, &signature, &receipt, &expires); err != nil {
			return err
		}
		item, err := readProtocolQualification(actor.TenantID, sensor, registration, check, raw, signature, receipt, signer)
		if err != nil {
			return err
		}
		out = item
		payload, err := json.Marshal(item)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `INSERT INTO protocol_qualifications(tenant_id,sensor_id,registration_id,task_id,
		 protocol,scenario,engine_sha256,config_sha256,profile_sha256,evidence,created_by,expires_at)
		 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) ON CONFLICT DO NOTHING RETURNING recorded_at`,
			actor.TenantID, sensor, registration, check.TaskID, check.Protocol, check.Scenario, item.EngineSHA256,
			item.ConfigSHA256, item.ProfileSHA256, payload, actor.ID, expires).Scan(&out.RecordedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			var previous []byte
			if err := tx.QueryRow(ctx, `SELECT evidence,recorded_at FROM protocol_qualifications
			 WHERE tenant_id=$1 AND sensor_id=$2 AND registration_id=$3 AND task_id=$4 AND protocol=$5 AND scenario=$6`,
				actor.TenantID, sensor, registration, check.TaskID, check.Protocol, check.Scenario).
				Scan(&previous, &out.RecordedAt); err != nil {
				return err
			}
			var saved protocolcap.Qualification
			if json.Unmarshal(previous, &saved) != nil || saved.Check != check || saved.ReceiptSHA256 != item.ReceiptSHA256 {
				return ErrConflict
			}
			recorded := out.RecordedAt
			out = saved
			out.RecordedAt = recorded
			return nil
		}
		if err != nil {
			return err
		}
		return insertOperationAudit(ctx, tx, actor, "protocol.qualification.record", check.TaskID, request)
	})
	return out, err
}

func readProtocolQualification(tenant, sensor, registration string, check protocolcap.Check, raw, signature, receipt []byte, signer ed25519.PublicKey) (protocolcap.Qualification, error) {
	out := protocolcap.Qualification{Check: check}
	var timeAnchor control.Command
	if json.Unmarshal(raw, &timeAnchor) != nil {
		return out, protocolcap.ErrQualification
	}
	command, err := control.Decode(raw, signature, signer, tenant, sensor, registration, timeAnchor.IssuedAt)
	if err != nil || command.ID != check.TaskID || command.Kind != "rules.replay" {
		return out, protocolcap.ErrQualification
	}
	var replay control.Replay
	var stored control.Receipt
	var result struct {
		EngineVersion string `json:"engine_version"`
		protocolcap.Revision
		Replay       string                         `json:"replay"`
		SampleID     string                         `json:"sample_id"`
		SampleSHA256 string                         `json:"sample_sha256"`
		SampleBytes  int64                          `json:"sample_bytes"`
		Packets      string                         `json:"packets_processed"`
		RulesSHA256  string                         `json:"rules_sha256"`
		RuleMode     string                         `json:"rule_mode"`
		Observations protocolcap.ReplayObservations `json:"protocol_observations"`
	}
	if json.Unmarshal(command.Payload, &replay) != nil || json.Unmarshal(receipt, &stored) != nil ||
		stored.CommandID != command.ID || stored.CommandSHA256 != control.Digest(raw) ||
		stored.State != "succeeded" || stored.Code != "" || stored.FinishedAt == nil ||
		stored.StartedAt.Before(command.IssuedAt.Add(-time.Minute)) || stored.FinishedAt.Before(stored.StartedAt) ||
		stored.FinishedAt.After(command.ExpiresAt.Add(time.Minute)) ||
		json.Unmarshal(stored.Result, &result) != nil || !result.Revision.Valid() || !contract.EngineSupported(result.EngineVersion) ||
		result.Replay != "completed" || result.Observations == nil || len(result.Observations) > 64 ||
		result.SampleID != replay.SampleID || result.SampleSHA256 != replay.SampleSHA256 || result.SampleBytes != replay.SampleSize ||
		result.RuleMode != replay.RuleMode || !application.ValidSHA256(result.RulesSHA256) ||
		replay.Package != nil && result.RulesSHA256 != replay.Package.SHA256 {
		return out, protocolcap.ErrQualification
	}
	if packets, err := strconv.ParseUint(result.Packets, 10, 64); err != nil || packets == 0 {
		return out, protocolcap.ErrQualification
	}
	out.Observation = result.Observations[check.Protocol]
	if !out.Observation.Valid() {
		return out, protocolcap.ErrQualification
	}
	out.EngineSHA256, out.ConfigSHA256, out.ProfileSHA256 = result.EngineSHA256, result.ConfigSHA256, result.ProfileSHA256
	out.Version, out.SampleSHA256, out.RulesSHA256 = result.EngineVersion, result.SampleSHA256, result.RulesSHA256
	out.State = check.Result(out.Observation)
	out.ReceiptSHA256, err = control.JSONDigest(receipt)
	return out, err
}
