package store

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/packetanalysis"
	"github.com/kkx600/StarBeacon/internal/packetarchive"
	"github.com/kkx600/StarBeacon/internal/replay"
)

type PacketAnalysisLease struct {
	ID      string
	Actor   model.Principal
	Input   packetanalysis.Input
	Source  packetanalysis.Source
	RiverID int64
	Attempt int
}

func (p *Postgres) StartPacketAnalysis(ctx context.Context, args packetanalysis.Args, riverID int64, attempt int) (lease PacketAnalysisLease, err error) {
	if !contract.ValidID(args.ID) || !contract.ValidID(args.TenantID) || riverID < 1 || attempt < 1 {
		return lease, packetanalysis.ErrJobInput
	}
	err = p.TenantTx(ctx, args.TenantID, func(tx pgx.Tx) error {
		var request, source []byte
		lease = PacketAnalysisLease{ID: args.ID, Actor: model.Principal{TenantID: args.TenantID, Role: "admin"}, RiverID: riverID, Attempt: attempt}
		err := tx.QueryRow(ctx, `UPDATE packet_analysis_jobs SET state='running',attempt=$4
		  WHERE tenant_id=$1 AND id=$2 AND river_job_id=$3 AND attempt<$4 AND state IN ('queued','running') AND expires_at>now()
		  RETURNING actor_id,actor_revision,input,source`, args.TenantID, args.ID, riverID, attempt).
			Scan(&lease.Actor.ID, &lease.Actor.CredentialRevision, &request, &source)
		if err != nil {
			return err
		}
		return errors.Join(json.Unmarshal(request, &lease.Input), json.Unmarshal(source, &lease.Source))
	})
	return lease, err
}

func checkPacketAnalysisLease(ctx context.Context, tx pgx.Tx, l PacketAnalysisLease) error {
	if err := packetAnalysisActor(ctx, tx, l.Actor); err != nil {
		return err
	}
	var id string
	return tx.QueryRow(ctx, `SELECT id FROM packet_analysis_jobs
	  WHERE tenant_id=$1 AND id=$2 AND river_job_id=$3 AND attempt=$4 AND state='running' AND expires_at>clock_timestamp()`,
		l.Actor.TenantID, l.ID, l.RiverID, l.Attempt).Scan(&id)
}

func (p *Postgres) CheckPacketAnalysisLease(ctx context.Context, l PacketAnalysisLease) error {
	return p.TenantTx(ctx, l.Actor.TenantID, func(tx pgx.Tx) error {
		return checkPacketAnalysisLease(ctx, tx, l)
	})
}

func (p *Postgres) WithPacketAnalysisSource(ctx context.Context, l PacketAnalysisLease, read func(PacketArchive, replay.Sample) error) error {
	return p.TenantTx(ctx, l.Actor.TenantID, func(tx pgx.Tx) error {
		if err := checkPacketAnalysisLease(ctx, tx, l); err != nil {
			return err
		}
		archive, sample, err := checkPacketAnalysisSource(ctx, tx, l.Actor.TenantID, l.Source)
		if err != nil {
			return err
		}
		if err := read(archive, sample); err != nil {
			return err
		}
		return checkPacketAnalysisLease(ctx, tx, l)
	})
}

// PreparePacketAnalysisArtifact 先登记可确定的制品键。中断发生在上传与提交之间时，清理任务仍能核对该对象。
func (p *Postgres) PreparePacketAnalysisArtifact(ctx context.Context, l PacketAnalysisLease, a packetanalysis.Artifact) error {
	return p.TenantTx(ctx, l.Actor.TenantID, func(tx pgx.Tx) error {
		if err := checkPacketAnalysisLease(ctx, tx, l); err != nil {
			return err
		}
		var id string
		return tx.QueryRow(ctx, `UPDATE packet_analysis_jobs SET artifact_sha256=$5,artifact_bytes=$6
		  WHERE tenant_id=$1 AND id=$2 AND river_job_id=$3 AND attempt=$4 AND state='running'
		   AND (artifact_sha256='' OR (artifact_sha256=$5 AND artifact_bytes=$6))
		  RETURNING id`, l.Actor.TenantID, l.ID, l.RiverID, l.Attempt, a.SHA256, a.Bytes).Scan(&id)
	})
}

func (p *Postgres) FinishPacketAnalysis(ctx context.Context, l PacketAnalysisLease, result *packetanalysis.Result) error {
	if result == nil {
		return packetanalysis.ErrJobInput
	}
	a, tally, rows := result.Artifact, result.Hits, result.Rows
	if rows == nil || tally < 0 || tally > packetanalysis.MaxPacketRows || !packetarchive.ValidObjectVersion(a.Version) {
		return packetanalysis.ErrJobInput
	}
	encoded, err := json.Marshal(result.Timing)
	if err != nil {
		return err
	}
	session, err := json.Marshal(result.Session)
	if err != nil {
		return err
	}
	limit, err := json.Marshal(result.Limit)
	if err != nil {
		return err
	}
	return p.TenantTx(ctx, l.Actor.TenantID, func(tx pgx.Tx) error {
		if err := checkPacketAnalysisLease(ctx, tx, l); err != nil {
			return err
		}
		if _, _, err := checkPacketAnalysisSource(ctx, tx, l.Actor.TenantID, l.Source); err != nil {
			return err
		}
		// 行锁串行化取消和结果发布。插入逐包结果与完成标记在同一事务内。
		var id string
		err := tx.QueryRow(ctx, `UPDATE packet_analysis_jobs SET state='completed',hits=$7,artifact_version=$8,direction_timing=$9,session_qualification=$10,result_limit=$11
		  WHERE tenant_id=$1 AND id=$2 AND river_job_id=$3 AND attempt=$4 AND state='running'
		    AND artifact_sha256=$5 AND artifact_bytes=$6 AND expires_at>clock_timestamp()
		  RETURNING id`, l.Actor.TenantID, l.ID, l.RiverID, l.Attempt, a.SHA256, a.Bytes, tally, a.Version, encoded, session, limit).Scan(&id)
		if err != nil {
			return err
		}
		if err := insertPacketAnalysisFrames(ctx, tx, l, rows, tally); err != nil {
			return err
		}
		return insertOperationAudit(ctx, tx, l.Actor, "pcap.analysis.complete", l.ID, l.ID)
	})
}

func insertPacketAnalysisFrames(ctx context.Context, tx pgx.Tx, l PacketAnalysisLease, rows io.Reader, tally int) error {
	decoder := json.NewDecoder(io.LimitReader(rows, packetanalysis.MaxRowBytes+1))
	// 摘要行只有数百字节，带协议树的行可达数十 KiB，因此同时按行数和字节数分批。
	const maxRows, maxBytes = 1000, 4 << 20
	batch, size := make([]json.RawMessage, 0, maxRows), 0
	write := func() error {
		data, err := json.Marshal(batch)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO packet_analysis_frames(tenant_id,job_id,ordinal,result)
		  SELECT $1,$2,(v->>'ordinal')::integer,v FROM jsonb_array_elements($3::jsonb) AS input(v)`,
			l.Actor.TenantID, l.ID, data)
		batch, size = batch[:0], 0
		return err
	}
	for range tally {
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return err
		}
		batch, size = append(batch, value), size+len(value)
		if len(batch) == maxRows || size >= maxBytes {
			if err := write(); err != nil {
				return err
			}
		}
	}
	if len(batch) != 0 {
		if err := write(); err != nil {
			return err
		}
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		return packetanalysis.ErrCapture
	}
	return nil
}

func (p *Postgres) FailPacketAnalysis(ctx context.Context, l PacketAnalysisLease, code string) error {
	return p.TenantTx(ctx, l.Actor.TenantID, func(tx pgx.Tx) error {
		changed, err := tx.Exec(ctx, `UPDATE packet_analysis_jobs SET state='failed',code=$5
		  WHERE tenant_id=$1 AND id=$2 AND river_job_id=$3 AND attempt=$4 AND state='running'`,
			l.Actor.TenantID, l.ID, l.RiverID, l.Attempt, code)
		if err != nil || changed.RowsAffected() == 0 {
			return err
		}
		return insertOperationAuditReason(ctx, tx, l.Actor, "pcap.analysis.fail", l.ID, l.ID, code)
	})
}

func (p *Postgres) SweepPacketAnalysis(ctx context.Context, objects packetarchive.ObjectStorage) error {
	tenants, err := p.packetTenants(ctx)
	if err != nil {
		return err
	}
	for _, tenant := range tenants {
		if err := p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `DELETE FROM packet_analysis_downloads WHERE tenant_id=$1 AND expires_at<=now()`, tenant)
			return err
		}); err != nil {
			return err
		}
		for range 12 {
			found, err := cleanupPacketAnalysis(ctx, p, tenant, objects)
			if err != nil {
				return err
			}
			if !found {
				break
			}
		}
	}
	return nil
}

func cleanupPacketAnalysis(ctx context.Context, p *Postgres, tenant string, objects packetarchive.ObjectStorage) (found bool, err error) {
	err = p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		var id string
		var artifact packetanalysis.Artifact
		var expired bool
		err := tx.QueryRow(ctx, `SELECT j.id,j.artifact_sha256,j.artifact_bytes,j.artifact_version,GREATEST(j.result_until,j.hold_until)<=now()
		  FROM packet_analysis_jobs j WHERE j.tenant_id=$1 AND (
		    GREATEST(j.result_until,j.hold_until)<=now() OR (j.artifact_sha256<>'' AND j.state<>'completed' AND
		      NOT EXISTS(SELECT 1 FROM starbeacon_jobs.river_job r WHERE r.id=j.river_job_id AND
		        r.state IN ('available','pending','retryable','running','scheduled'))))
		  ORDER BY j.result_until,j.id LIMIT 1 FOR UPDATE SKIP LOCKED`, tenant).
			Scan(&id, &artifact.SHA256, &artifact.Bytes, &artifact.Version, &expired)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		if artifact.SHA256 != "" {
			object := packetarchive.AnalysisObjectKey(tenant, id, artifact.SHA256)
			if artifact.Version == "" {
				version, _, err := objects.Locate(ctx, object, artifact.Bytes, artifact.SHA256)
				if err != nil {
					return err
				}
				artifact.Version = version
			}
			if artifact.Version != "" {
				if err := objects.Remove(ctx, object, artifact.Version); err != nil {
					return err
				}
			}
		}
		if expired {
			_, err := tx.Exec(ctx, `DELETE FROM packet_analysis_jobs WHERE tenant_id=$1 AND id=$2 AND GREATEST(result_until,hold_until)<=now()`, tenant, id)
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE packet_analysis_jobs SET artifact_sha256='',artifact_bytes=0,artifact_version=''
		  WHERE tenant_id=$1 AND id=$2 AND state<>'completed'`, tenant, id)
		return err
	})
	return found, err
}

const PacketAnalysisWorkerTimeout = 24 * time.Minute
