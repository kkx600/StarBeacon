package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/intelligence"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/riverqueue/river"
)

const intelJobProjection = `j.id,j.input,
 CASE WHEN j.state IN('queued','running') AND (r.id IS NULL OR r.state IN('discarded','cancelled')) THEN 'failed' ELSE j.state END,
 CASE WHEN j.state IN('queued','running') AND (r.id IS NULL OR r.state IN('discarded','cancelled')) THEN 'delivery_failed' ELSE j.code END,
 j.created_at,COALESCE(j.finished_at,r.finalized_at),j.scanned,j.hits,j.coverage`

func readIntelHistory(row intelScanner) (out intelligence.HistoryJob, err error) {
	var input, coverage []byte
	if err := row.Scan(&out.ID, &input, &out.State, &out.Code, &out.CreatedAt, &out.FinishedAt, &out.Scanned, &out.Hits, &coverage); err != nil {
		return out, err
	}
	err = errors.Join(json.Unmarshal(input, &out.HistoryInput), json.Unmarshal(coverage, &out.Coverage))
	return out, err
}

func (p *Postgres) IntelHistoryJobs(ctx context.Context, user model.Principal, q intelligence.Query) (intelligence.Page[intelligence.HistoryJob], error) {
	return intelPage(ctx, p, user, q, `FROM intelligence_history_jobs j LEFT JOIN starbeacon_jobs.river_job r ON r.id=j.river_job_id
	 WHERE j.tenant_id=$1 AND j.expires_at>now() AND ($2='' OR j.input->>'source_id'=$2)`, intelJobProjection, `j.created_at DESC,j.id`, readIntelHistory)
}

func (p *Postgres) CreateIntelHistory(ctx context.Context, user model.Principal, key string, input intelligence.HistoryInput, queue *river.Client[pgx.Tx]) (out intelligence.HistoryJob, err error) {
	if !contract.ValidID(key) || !input.Valid(time.Now()) || queue == nil {
		return out, intelligence.ErrInput
	}
	input.Start, input.End = input.Start.UTC(), input.End.UTC()
	tenant := user.TenantID
	id := intelligence.ID("hunt_", tenant, user.ID, key)
	fingerprint := intelligence.Hash(input)
	err = p.intelWrite(ctx, user, func(tx pgx.Tx) error {
		var prior string
		err := tx.QueryRow(ctx, `SELECT request_hash FROM intelligence_history_jobs WHERE tenant_id=$1 AND id=$2`, tenant, id).Scan(&prior)
		if err == nil {
			if prior != fingerprint {
				return ErrConflict
			}
			out, err = readIntelHistory(tx.QueryRow(ctx, `SELECT `+intelJobProjection+` FROM intelligence_history_jobs j
			 LEFT JOIN starbeacon_jobs.river_job r ON r.id=j.river_job_id WHERE j.tenant_id=$1 AND j.id=$2`, tenant, id))
			return err
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var daily, pending int
		if err := tx.QueryRow(ctx, `SELECT count(*) FILTER(WHERE j.created_at>now()-interval '1 day'),count(*) FILTER(WHERE j.state IN('queued','running') AND r.state IN('available','pending','retryable','running','scheduled'))
		 FROM intelligence_history_jobs j LEFT JOIN starbeacon_jobs.river_job r ON r.id=j.river_job_id WHERE j.tenant_id=$1`, tenant).Scan(&daily, &pending); err != nil {
			return err
		}
		if daily >= 32 || pending >= 4 {
			return intelligence.ErrLimit
		}
		var snapshot []byte
		if err := tx.QueryRow(ctx, `SELECT COALESCE(jsonb_object_agg(s.id,s.revision),'{}'::jsonb) FROM intelligence_sources s
		 WHERE s.tenant_id=$1 AND s.state='active' AND ($2='' OR s.id=$2) AND EXISTS(SELECT 1 FROM intelligence_memberships m WHERE m.tenant_id=$1 AND m.source_id=s.id AND m.retired IS NULL)`, tenant, input.SourceID).Scan(&snapshot); err != nil {
			return err
		}
		if string(snapshot) == "{}" {
			return intelligence.ErrInput
		}
		job, err := queue.InsertTx(ctx, tx, intelligence.Args{TenantID: tenant, ID: id}, &river.InsertOpts{Queue: intelligence.Queue, MaxAttempts: 3})
		if err != nil {
			return err
		}
		data, _ := json.Marshal(input)
		if _, err := tx.Exec(ctx, `INSERT INTO intelligence_history_jobs(tenant_id,id,actor_id,actor_revision,request_hash,input,snapshot,state,river_job_id,expires_at)
		 VALUES($1,$2,$3,$4,$5,$6,$7,'queued',$8,now()+make_interval(days=>COALESCE((SELECT days FROM retention_policies WHERE tenant_id=$1 AND category='operations'),180)))`,
			tenant, id, user.ID, user.CredentialRevision, fingerprint, data, snapshot, job.Job.ID); err != nil {
			return err
		}
		out, err = readIntelHistory(tx.QueryRow(ctx, `SELECT `+intelJobProjection+` FROM intelligence_history_jobs j
		 JOIN starbeacon_jobs.river_job r ON r.id=j.river_job_id WHERE j.tenant_id=$1 AND j.id=$2`, tenant, id))
		if err != nil {
			return err
		}
		return intelAudit(ctx, tx, user, "history.create", id)
	})
	return out, err
}

type IntelHistoryLease struct {
	ID       string
	Actor    model.Principal
	Input    intelligence.HistoryInput
	RiverID  int64
	Attempt  int
	Snapshot map[string]int64
}

func (p *Postgres) StartIntelHistory(ctx context.Context, args intelligence.Args, riverID int64, attempt int) (lease IntelHistoryLease, err error) {
	if !contract.ValidID(args.ID) || riverID <= 0 || attempt < 1 {
		return lease, intelligence.ErrInput
	}
	err = p.TenantTx(ctx, args.TenantID, func(tx pgx.Tx) error {
		var input, snapshot []byte
		var actor string
		var revision int64
		err := tx.QueryRow(ctx, `UPDATE intelligence_history_jobs SET state='running',attempt=$4
		 WHERE tenant_id=$1 AND id=$2 AND river_job_id=$3 AND attempt<$4 AND state IN('queued','running') AND expires_at>now()
		 RETURNING actor_id,actor_revision,input,snapshot`, args.TenantID, args.ID, riverID, attempt).Scan(&actor, &revision, &input, &snapshot)
		if err != nil {
			return err
		}
		lease = IntelHistoryLease{ID: args.ID, Attempt: attempt, RiverID: riverID, Actor: model.Principal{TenantID: args.TenantID, ID: actor, Role: "admin", CredentialRevision: revision}}
		return errors.Join(json.Unmarshal(input, &lease.Input), json.Unmarshal(snapshot, &lease.Snapshot))
	})
	return lease, err
}

func (p *Postgres) CheckIntelHistory(ctx context.Context, lease IntelHistoryLease) error {
	return p.TenantTx(ctx, lease.Actor.TenantID, func(tx pgx.Tx) error {
		var active bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM intelligence_history_jobs WHERE tenant_id=$1 AND id=$2 AND river_job_id=$3 AND attempt=$4 AND state='running' AND expires_at>now())`,
			lease.Actor.TenantID, lease.ID, lease.RiverID, lease.Attempt).Scan(&active); err != nil {
			return err
		}
		if !active {
			return ErrConflict
		}
		return intelHistoryActor(ctx, tx, lease.Actor)
	})
}

func intelHistoryActor(ctx context.Context, tx pgx.Tx, actor model.Principal) error {
	if err := incidentActor(ctx, tx, actor); errors.Is(err, pgx.ErrNoRows) {
		return model.ErrUnauthenticated
	} else {
		return err
	}
}

func (p *Postgres) IntelHistoryMatcher(ctx context.Context, lease IntelHistoryLease) (matcher intelligence.Matcher, days int, err error) {
	snapshot, _ := json.Marshal(lease.Snapshot)
	category := lease.Input.Dataset
	if category == "context" {
		category = "network"
	}
	err = p.TenantTx(ctx, lease.Actor.TenantID, func(tx pgx.Tx) error {
		if err := intelHistoryActor(ctx, tx, lease.Actor); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT COALESCE((SELECT days FROM retention_policies WHERE tenant_id=$1 AND category=$2),180)`, lease.Actor.TenantID, category).Scan(&days); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+intelVersionColumns+` FROM jsonb_each_text($2::jsonb) f(id,revision)
		 JOIN intelligence_memberships m ON m.tenant_id=$1 AND m.source_id=f.id AND m.admitted<=f.revision::bigint AND (m.retired IS NULL OR m.retired>f.revision::bigint)
		 JOIN intelligence_versions v ON v.tenant_id=$1 AND v.source_id=m.source_id AND v.upstream_id=m.upstream_id AND v.version=m.version
		 ORDER BY v.source_id,v.upstream_id,v.version LIMIT $3`, lease.Actor.TenantID, snapshot, intelligence.MaxCurrent+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		found := []intelligence.Indicator{}
		for rows.Next() {
			item, err := readIntelIndicator(rows)
			if err != nil {
				return err
			}
			found = append(found, item)
		}
		if len(found) > intelligence.MaxCurrent {
			return intelligence.ErrLimit
		}
		matcher = intelligence.NewMatcher(found)
		return rows.Err()
	})
	return matcher, days, err
}

func (p *Postgres) FinishIntelHistory(ctx context.Context, lease IntelHistoryLease, scanned int, hit []intelligence.HitCandidate, coverage map[string]int, code string, success bool) error {
	return p.TenantTx(ctx, lease.Actor.TenantID, func(tx pgx.Tx) error {
		var job string
		err := tx.QueryRow(ctx, `SELECT id FROM intelligence_history_jobs WHERE tenant_id=$1 AND id=$2 AND river_job_id=$3 AND attempt=$4 AND state='running' FOR UPDATE`,
			lease.Actor.TenantID, lease.ID, lease.RiverID, lease.Attempt).Scan(&job)
		if err != nil {
			return err
		}
		if err := intelHistoryActor(ctx, tx, lease.Actor); errors.Is(err, model.ErrUnauthenticated) {
			code, success = "permissions_changed", false
		} else if err != nil {
			return err
		}
		state := "succeeded"
		if !success {
			state, scanned, hit, coverage = "failed", 0, nil, map[string]int{}
		} else if err := insertIntelHits(ctx, tx, lease.Actor.TenantID, lease.ID, hit); err != nil {
			return err
		}
		if coverage == nil {
			coverage = map[string]int{}
		}
		report, _ := json.Marshal(coverage)
		if _, err := tx.Exec(ctx, `UPDATE intelligence_history_jobs SET state=$3,code=$4,scanned=$5,hits=$6,coverage=$7,finished_at=now()
		 WHERE tenant_id=$1 AND id=$2`, lease.Actor.TenantID, job, state, code, scanned, len(hit), report); err != nil {
			return err
		}
		return intelAudit(ctx, tx, lease.Actor, "history."+state, lease.ID)
	})
}
