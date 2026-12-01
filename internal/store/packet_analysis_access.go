package store

import (
	"context"
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/packetanalysis"
	"github.com/kkx600/StarBeacon/internal/replay"
)

func (p *Postgres) PacketAnalyses(ctx context.Context, u model.Principal, after string, limit int) (jobs []packetanalysis.Job, next string, err error) {
	if limit < 1 || limit > 100 || (after != "" && !contract.ValidID(after)) {
		return nil, "", packetanalysis.ErrJobInput
	}
	jobs = []packetanalysis.Job{}
	err = p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := packetAnalysisActor(ctx, tx, u); err != nil {
			return err
		}
		var cursorTime time.Time
		if after != "" {
			if err := tx.QueryRow(ctx, `SELECT created_at FROM packet_analysis_jobs
			 WHERE tenant_id=$1 AND actor_id=$2 AND actor_revision=$3 AND id=$4`, u.TenantID, u.ID, u.CredentialRevision, after).Scan(&cursorTime); err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, `SELECT `+packetAnalysisColumns+`,
		  COALESCE(r.state IN ('available','pending','retryable','running','scheduled'),false)
		  FROM packet_analysis_jobs j LEFT JOIN starbeacon_jobs.river_job r ON r.id=j.river_job_id
		  WHERE j.tenant_id=$1 AND j.actor_id=$2 AND j.actor_revision=$3 AND GREATEST(j.result_until,j.hold_until)>now()
		  AND ($4::timestamptz IS NULL OR (j.created_at,j.id)<($4,$5)) ORDER BY j.created_at DESC,j.id DESC LIMIT $6`,
			u.TenantID, u.ID, u.CredentialRevision, nullableTime(cursorTime), after, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var alive bool
			v, err := scanPacketAnalysis(rows, &alive)
			if err != nil {
				return err
			}
			if !alive && (v.State == "queued" || v.State == "running") {
				v.State, v.Code = "failed", "worker_interrupted"
			}
			jobs = append(jobs, v)
		}
		return rows.Err()
	})
	if err == nil && len(jobs) > limit {
		jobs = jobs[:limit]
		next = jobs[len(jobs)-1].ID
	}
	return jobs, next, err
}

func usePacketAnalysis(ctx context.Context, tx pgx.Tx, u model.Principal, id string, locked bool) (packetanalysis.Job, error) {
	if err := packetAnalysisActor(ctx, tx, u); err != nil {
		return packetanalysis.Job{}, err
	}
	job, err := ownedPacketAnalysis(ctx, tx, u, id, locked)
	if err != nil {
		return job, err
	}
	if job.State != "completed" || job.Artifact == nil {
		return job, ErrConflict
	}
	if !job.ExpiresAt.After(time.Now()) {
		return job, pgx.ErrNoRows
	}
	_, _, err = checkPacketAnalysisSource(ctx, tx, u.TenantID, job.Source)
	return job, err
}

func (p *Postgres) PacketAnalysisFrames(ctx context.Context, u model.Principal, id string, after uint32, limit int) (out packetanalysis.Page, err error) {
	if after > packetanalysis.MaxInputPackets || limit < 1 || limit > 100 {
		return out, packetanalysis.ErrJobInput
	}
	out.Items = []packetanalysis.ResultPacket{}
	err = p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		job, err := usePacketAnalysis(ctx, tx, u, id, false)
		if err != nil {
			return err
		}
		out.Hits = job.Hits
		rows, err := tx.Query(ctx, `SELECT result-'layers' FROM packet_analysis_frames WHERE tenant_id=$1 AND job_id=$2 AND ordinal>$3
		  ORDER BY ordinal LIMIT $4`, u.TenantID, id, after, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var encoded []byte
			var frame packetanalysis.ResultPacket
			if err := rows.Scan(&encoded); err != nil {
				return err
			}
			if err := json.Unmarshal(encoded, &frame); err != nil {
				return err
			}
			out.Items = append(out.Items, frame)
		}
		return rows.Err()
	})
	if err == nil && len(out.Items) > limit {
		out.Items = out.Items[:limit]
		out.Next = out.Items[len(out.Items)-1].Ordinal
	}
	return out, err
}

func (p *Postgres) PacketAnalysisFrame(ctx context.Context, u model.Principal, id string, ordinal uint32, request string) (out packetanalysis.ResultPacket, err error) {
	if ordinal < 1 || ordinal > packetanalysis.MaxInputPackets {
		return out, packetanalysis.ErrJobInput
	}
	err = p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if _, err := usePacketAnalysis(ctx, tx, u, id, false); err != nil {
			return err
		}
		out, err = readPacketAnalysisFrame(ctx, tx, u.TenantID, id, ordinal)
		if err != nil {
			return err
		}
		return insertOperationAudit(ctx, tx, u, "pcap.analysis.packet.view", id, request)
	})
	return out, err
}

func readPacketAnalysisFrame(ctx context.Context, tx pgx.Tx, tenant, id string, ordinal uint32) (out packetanalysis.ResultPacket, err error) {
	var payload []byte
	if err := tx.QueryRow(ctx, `SELECT result FROM packet_analysis_frames WHERE tenant_id=$1 AND job_id=$2 AND ordinal=$3`,
		tenant, id, ordinal).Scan(&payload); err != nil {
		return out, err
	}
	err = json.Unmarshal(payload, &out)
	return out, err
}

func (p *Postgres) ReadPacketAnalysisFrameSource(ctx context.Context, u model.Principal, id string, ordinal uint32, read func(packetanalysis.Frame, PacketArchive, replay.Sample) error) error {
	return p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		job, err := usePacketAnalysis(ctx, tx, u, id, false)
		if err != nil {
			return err
		}
		frame, err := readPacketAnalysisFrame(ctx, tx, u.TenantID, id, ordinal)
		if err != nil {
			return err
		}
		archive, source, err := checkPacketAnalysisSource(ctx, tx, u.TenantID, job.Source)
		if err != nil {
			return err
		}
		return read(frame.Frame, archive, source)
	})
}

func (p *Postgres) RecordPacketAnalysisDerivation(ctx context.Context, u model.Principal, id string, ordinal uint32, value packetanalysis.DerivationRecord, request string) (string, error) {
	body, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	record := "derive_" + Hash(string(body))[:48]
	err = p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if _, err := usePacketAnalysis(ctx, tx, u, id, true); err != nil {
			return err
		}
		frame, err := readPacketAnalysisFrame(ctx, tx, u.TenantID, id, ordinal)
		if err != nil {
			return err
		}
		if frame.SHA256 != value.PacketSHA256 {
			return pgx.ErrNoRows
		}
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM packet_analysis_derivations WHERE tenant_id=$1 AND job_id=$2`, u.TenantID, id).Scan(&count); err != nil {
			return err
		}
		if count >= 256 {
			return packetanalysis.ErrJobLimit
		}
		if _, err := tx.Exec(ctx, `INSERT INTO packet_analysis_derivations(tenant_id,job_id,ordinal,id,record) VALUES($1,$2,$3,$4,$5)
		  ON CONFLICT DO NOTHING`, u.TenantID, id, ordinal, record, body); err != nil {
			return err
		}
		return insertOperationAuditReason(ctx, tx, u, "pcap.analysis.packet.derive", id, request, record)
	})
	return record, err
}

type PacketAnalysisObservation struct {
	JobID   string `json:"job_id"`
	Ordinal uint32 `json:"ordinal"`
}

func (p *Postgres) ComparePacketAnalysis(ctx context.Context, u model.Principal, inputs [2]PacketAnalysisObservation, request string) (out packetanalysis.Comparison, err error) {
	err = p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		var jobs [2]packetanalysis.Job
		var frames [2]packetanalysis.ResultPacket
		for i, item := range inputs {
			job, err := usePacketAnalysis(ctx, tx, u, item.JobID, false)
			if err != nil {
				return err
			}
			frame, err := readPacketAnalysisFrame(ctx, tx, u.TenantID, item.JobID, item.Ordinal)
			if err != nil {
				return err
			}
			jobs[i], frames[i] = job, frame
			if err := insertOperationAudit(ctx, tx, u, "pcap.analysis.observation.compare", item.JobID, request); err != nil {
				return err
			}
		}
		a, b := jobs[0].Source, jobs[1].Source
		out = packetanalysis.CompareObservations(frames[0], frames[1], a.Kind == b.Kind && a.ID == b.ID && a.Version == b.Version)
		return nil
	})
	return out, err
}

type PacketAnalysisDownloadGrant struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (p *Postgres) AuthorizePacketAnalysisDownload(ctx context.Context, u model.Principal, id, request string) (out PacketAnalysisDownloadGrant, err error) {
	token := Token()
	err = p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		job, err := usePacketAnalysis(ctx, tx, u, id, true)
		if err != nil {
			return err
		}
		var open int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM packet_analysis_downloads WHERE tenant_id=$1 AND job_id=$2 AND expires_at>now()`, u.TenantID, id).Scan(&open); err != nil {
			return err
		}
		if open >= 8 {
			return packetanalysis.ErrJobLimit
		}
		if err := tx.QueryRow(ctx, `INSERT INTO packet_analysis_downloads(tenant_id,job_id,secret_hash,artifact_sha256,expires_at)
		  VALUES($1,$2,$3,$4,LEAST($5,now()+interval '3 minutes')) RETURNING expires_at`,
			u.TenantID, id, Hash(token), job.Artifact.SHA256, job.ExpiresAt).Scan(&out.ExpiresAt); err != nil {
			return err
		}
		return insertOperationAudit(ctx, tx, u, "pcap.analysis.download.authorize", id, request)
	})
	if err == nil {
		out.Token = token
	}
	return out, err
}

func (p *Postgres) ConsumePacketAnalysisDownload(ctx context.Context, u model.Principal, id, token, request string) (out packetanalysis.Artifact, err error) {
	if len(token) < 24 || len(token) > 64 || !contract.ValidID(token) {
		return out, pgx.ErrNoRows
	}
	err = p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		job, err := usePacketAnalysis(ctx, tx, u, id, true)
		if err != nil {
			return err
		}
		var used string
		if err := tx.QueryRow(ctx, `DELETE FROM packet_analysis_downloads WHERE tenant_id=$1 AND job_id=$2 AND secret_hash=$3
		  AND artifact_sha256=$4 AND expires_at>clock_timestamp() RETURNING secret_hash`, u.TenantID, id, Hash(token), job.Artifact.SHA256).Scan(&used); err != nil {
			return err
		}
		out = *job.Artifact
		return insertOperationAudit(ctx, tx, u, "pcap.analysis.download.request", id, request)
	})
	return out, err
}

func (p *Postgres) RecheckPacketAnalysisDownload(ctx context.Context, u model.Principal, id string, expected packetanalysis.Artifact, request string) error {
	return p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		job, err := usePacketAnalysis(ctx, tx, u, id, false)
		if err != nil {
			return err
		}
		if *job.Artifact != expected {
			return pgx.ErrNoRows
		}
		return insertOperationAudit(ctx, tx, u, "pcap.analysis.download.verified", id, request)
	})
}

func (p *Postgres) HoldPacketAnalysis(ctx context.Context, u model.Principal, id, reason, request string, days int) (out packetanalysis.Job, err error) {
	reason = strings.TrimSpace(reason)
	if days < 0 || days > 365 || !utf8.ValidString(reason) || len(reason) < 1 || len(reason) > 512 || strings.ContainsAny(reason, "\x00\r\n") {
		return out, packetanalysis.ErrJobInput
	}
	err = p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := packetAnalysisActor(ctx, tx, u); err != nil {
			return err
		}
		out, err = ownedPacketAnalysis(ctx, tx, u, id, true)
		if err != nil {
			return err
		}
		if out.State != "completed" || out.Artifact == nil {
			return ErrConflict
		}
		var hold *time.Time
		if err := tx.QueryRow(ctx, `UPDATE packet_analysis_jobs SET hold_until=CASE WHEN $3=0 THEN NULL ELSE
		  GREATEST(hold_until,GREATEST(result_until,now())+make_interval(days=>$3)) END WHERE tenant_id=$1 AND id=$2 RETURNING hold_until`,
			u.TenantID, id, days).Scan(&hold); err != nil {
			return err
		}
		out.HoldUntil = time.Time{}
		action := "pcap.analysis.hold.release"
		if hold != nil {
			out.HoldUntil = *hold
			action = "pcap.analysis.hold.set"
		}
		return insertOperationAuditReason(ctx, tx, u, action, id, request, reason)
	})
	return out, err
}
