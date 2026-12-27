package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/kkx600/StarBeacon/internal/assistant"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/packetanalysis"
	"github.com/kkx600/StarBeacon/internal/replay"
)

const packetAnalysisColumns = `j.id,j.state,j.code,j.source,j.hits,j.artifact_sha256,j.artifact_bytes,j.artifact_version,
  j.created_at,j.expires_at,j.result_until,j.hold_until,j.direction_timing,j.session_qualification,j.result_limit,
  COALESCE(j.input->>'include_dependencies'='true',false)`

func scanPacketAnalysis(row pgx.Row, tail ...any) (v packetanalysis.Job, err error) {
	var source []byte
	var timing, session, limit []byte
	var a packetanalysis.Artifact
	var hold *time.Time
	fields := []any{&v.ID, &v.State, &v.Code, &source, &v.Hits, &a.SHA256, &a.Bytes, &a.Version, &v.CreatedAt, &v.ExpiresAt, &v.ResultUntil, &hold, &timing, &session, &limit, &v.IncludeDependencies}
	err = row.Scan(append(fields, tail...)...)
	if err != nil {
		return v, err
	}
	v.Profile = packetanalysis.Profile
	if hold != nil {
		v.HoldUntil = *hold
	}
	if v.State == "completed" {
		v.Artifact = &a
	}
	err = errors.Join(json.Unmarshal(source, &v.Source), json.Unmarshal(timing, &v.Timing), json.Unmarshal(session, &v.Session), json.Unmarshal(limit, &v.Limit))
	return v, err
}

func packetAnalysisActor(ctx context.Context, tx pgx.Tx, u model.Principal) error {
	if u.Role != "admin" || u.CredentialRevision < 1 {
		return pgx.ErrNoRows
	}
	return incidentActor(ctx, tx, u)
}

func packetAnalysisSource(ctx context.Context, tx pgx.Tx, tenant, archive, sample string) (s packetanalysis.Source, row PacketArchive, uploaded replay.Sample, err error) {
	if archive != "" {
		row, err = scanPacketArchive(tx.QueryRow(ctx, `SELECT `+packetArchiveColumns+` FROM packet_archives
			WHERE tenant_id=$1 AND id=$2 AND state='ready' AND expires_at>clock_timestamp() FOR SHARE`, tenant, archive))
		if err != nil {
			return s, row, uploaded, err
		}
		capture := row.Manifest.Capture
		object := row.ReadObject()
		s = packetanalysis.Source{
			ID: archive, Kind: "archive", Format: "pcapng", Version: object.Version,
			ManifestSHA256: row.ManifestSHA256, RawSHA256: object.Encoding.RawSHA256,
			RawBytes: object.Encoding.RawBytes, PacketCount: capture.Packets, AvailableUntil: row.ExpiresAt,
			CaptureStart: &capture.StartedAt, CaptureEnd: &capture.EndedAt,
		}
		if capture.Retention != nil {
			s.Retention = "selective_retention"
		}
	} else {
		uploaded, err = scanSample(tx.QueryRow(ctx, `SELECT id,name,size,sha256,format,created_at,expires_at,origin FROM replay_samples
			WHERE tenant_id=$1 AND id=$2 AND state='ready' AND expires_at>clock_timestamp() FOR SHARE`, tenant, sample))
		if err != nil {
			return s, row, uploaded, err
		}
		s = packetanalysis.Source{ID: sample, Kind: "sample", Format: uploaded.Format, Version: uploaded.SHA256,
			RawSHA256: uploaded.SHA256, RawBytes: uploaded.Size, AvailableUntil: uploaded.ExpiresAt}
	}
	if s.RawBytes < 24 || s.RawBytes > packetanalysis.MaxInputBytes || s.PacketCount > packetanalysis.MaxInputPackets {
		return s, row, uploaded, packetanalysis.ErrJobLimit
	}
	return s, row, uploaded, nil
}

func checkPacketAnalysisSource(ctx context.Context, tx pgx.Tx, tenant string, expected packetanalysis.Source) (row PacketArchive, sample replay.Sample, err error) {
	var archive, upload string
	switch expected.Kind {
	case "archive":
		archive = expected.ID
	case "sample":
		upload = expected.ID
	default:
		return row, sample, packetanalysis.ErrJobInput
	}
	source, row, sample, err := packetAnalysisSource(ctx, tx, tenant, archive, upload)
	if err == nil && (source.Version != expected.Version || source.ManifestSHA256 != expected.ManifestSHA256 ||
		source.RawSHA256 != expected.RawSHA256 || source.RawBytes != expected.RawBytes) {
		err = pgx.ErrNoRows
	}
	return row, sample, err
}

func (p *Postgres) CreatePacketAnalysis(ctx context.Context, u model.Principal, input packetanalysis.Input, key, request string, queue *river.Client[pgx.Tx]) (out packetanalysis.Job, err error) {
	if !contract.ValidID(key) || queue == nil || queue.Schema() != assistant.QueueSchema {
		return out, packetanalysis.ErrJobInput
	}
	if err := input.Validate(); err != nil {
		return out, err
	}
	id, hash := packetanalysis.JobID(u.TenantID, u.ID, key), input.Fingerprint()
	err = p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := packetAnalysisActor(ctx, tx, u); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, u.TenantID+"/packet-analysis"); err != nil {
			return err
		}
		var prior string
		err := tx.QueryRow(ctx, `SELECT request_hash FROM packet_analysis_jobs WHERE tenant_id=$1 AND id=$2 AND actor_id=$3`, u.TenantID, id, u.ID).Scan(&prior)
		switch {
		case err == nil:
			if prior != hash {
				return ErrConflict
			}
			out, err = ownedPacketAnalysis(ctx, tx, u, id, false)
			return err
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		var active, daily int
		if err := tx.QueryRow(ctx, `SELECT count(*) FILTER(WHERE j.state IN ('queued','running')
			 AND r.state IN ('available','pending','retryable','running','scheduled')),
			 count(*) FILTER(WHERE j.created_at>now()-interval '1 day')
			 FROM packet_analysis_jobs j LEFT JOIN starbeacon_jobs.river_job r ON r.id=j.river_job_id WHERE j.tenant_id=$1`, u.TenantID).Scan(&active, &daily); err != nil {
			return err
		}
		if active >= 2 || daily >= 32 {
			return packetanalysis.ErrJobLimit
		}
		source, _, _, err := packetAnalysisSource(ctx, tx, u.TenantID, input.ArchiveID, input.SampleID)
		if err != nil {
			return err
		}
		task, err := queue.InsertTx(ctx, tx, packetanalysis.Args{TenantID: u.TenantID, ID: id}, &river.InsertOpts{Queue: packetanalysis.Queue, MaxAttempts: 2})
		if err != nil {
			return err
		}
		data, _ := json.Marshal(input)
		frozen, _ := json.Marshal(source)
		if _, err := tx.Exec(ctx, `INSERT INTO packet_analysis_jobs(tenant_id,id,actor_id,actor_revision,request_hash,input,source,state,
		    river_job_id,expires_at,result_until)
		  VALUES($1,$2,$3,$4,$5,$6,$7,'queued',$8,LEAST($9,now()+interval '180 days'),now()+interval '180 days')`,
			u.TenantID, id, u.ID, u.CredentialRevision, hash, data, frozen, task.Job.ID, source.AvailableUntil); err != nil {
			return err
		}
		out, err = ownedPacketAnalysis(ctx, tx, u, id, false)
		if err != nil {
			return err
		}
		return insertOperationAudit(ctx, tx, u, "pcap.analysis.create", id, request)
	})
	return out, err
}

func ownedPacketAnalysis(ctx context.Context, tx pgx.Tx, u model.Principal, id string, locked bool) (packetanalysis.Job, error) {
	if !contract.ValidID(id) {
		return packetanalysis.Job{}, pgx.ErrNoRows
	}
	query := `SELECT ` + packetAnalysisColumns + ` FROM packet_analysis_jobs j
	  WHERE j.tenant_id=$1 AND j.id=$2 AND j.actor_id=$3 AND j.actor_revision=$4 AND GREATEST(j.result_until,j.hold_until)>now()`
	if locked {
		query += " FOR UPDATE"
	}
	out, err := scanPacketAnalysis(tx.QueryRow(ctx, query, u.TenantID, id, u.ID, u.CredentialRevision))
	if err == nil && !locked && (out.State == "queued" || out.State == "running") {
		var alive bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM packet_analysis_jobs j JOIN starbeacon_jobs.river_job r ON r.id=j.river_job_id
		  WHERE j.tenant_id=$1 AND j.id=$2 AND r.state IN ('available','pending','retryable','running','scheduled'))`, u.TenantID, id).Scan(&alive)
		if err == nil && !alive {
			out.State, out.Code = "failed", "worker_interrupted"
		}
	}
	return out, err
}

func (p *Postgres) PacketAnalysis(ctx context.Context, u model.Principal, id string) (out packetanalysis.Job, err error) {
	err = p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if e := packetAnalysisActor(ctx, tx, u); e != nil {
			return e
		}
		out, err = ownedPacketAnalysis(ctx, tx, u, id, false)
		return err
	})
	return out, err
}

func (p *Postgres) CancelPacketAnalysis(ctx context.Context, u model.Principal, id, request string, queue *river.Client[pgx.Tx]) (out packetanalysis.Job, err error) {
	if queue == nil || queue.Schema() != assistant.QueueSchema {
		return out, packetanalysis.ErrJobInput
	}
	err = p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := packetAnalysisActor(ctx, tx, u); err != nil {
			return err
		}
		out, err = ownedPacketAnalysis(ctx, tx, u, id, true)
		if err != nil || out.State == "cancelled" {
			return err
		}
		if out.State != "queued" && out.State != "running" {
			return ErrConflict
		}
		var riverID int64
		if err := tx.QueryRow(ctx, `UPDATE packet_analysis_jobs SET state='cancelled' WHERE tenant_id=$1 AND id=$2 RETURNING river_job_id`, u.TenantID, id).Scan(&riverID); err != nil {
			return err
		}
		if _, err := queue.JobCancelTx(ctx, tx, riverID); err != nil && !errors.Is(err, rivertype.ErrNotFound) {
			return err
		}
		out.State = "cancelled"
		return insertOperationAudit(ctx, tx, u, "pcap.analysis.cancel", id, request)
	})
	return out, err
}
