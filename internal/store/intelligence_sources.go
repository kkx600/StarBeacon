package store

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/intelligence"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/outbound"
	"github.com/kkx600/StarBeacon/internal/secrets"
)

const intelSourceColumns = `id,revision,state,spec,credential,cursor,updated_at`
const intelSyncColumns = `id,source_id,revision,mode,state,code,evidence_sha256,supported,skipped,withdrawn,created_at`

type intelSource struct {
	intelligence.Source
	credential string
	cursor     string
}

type intelScanner interface{ Scan(...any) error }

func readIntelSource(row intelScanner) (intelSource, error) {
	var out intelSource
	var spec []byte
	if err := row.Scan(&out.ID, &out.Revision, &out.State, &spec, &out.credential, &out.cursor, &out.UpdatedAt); err != nil {
		return out, err
	}
	out.HasCredential = out.credential != ""
	err := json.Unmarshal(spec, &out.SourceSpec)
	return out, err
}

func (p *Postgres) intelWrite(ctx context.Context, user model.Principal, fn func(pgx.Tx) error) error {
	if user.Role != "admin" {
		return model.ErrUnauthenticated
	}
	return p.TenantTx(ctx, user.TenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout='3s'; SET LOCAL statement_timeout='8s'`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, user.TenantID+"/intelligence"); err != nil {
			return err
		}
		if err := incidentActor(ctx, tx, user); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return model.ErrUnauthenticated
			}
			return err
		}
		return fn(tx)
	})
}

func (p *Postgres) CreateIntelSource(ctx context.Context, user model.Principal, key string, input intelligence.NewSource, policy outbound.Policy, vault *secrets.Vault) (out intelligence.Source, err error) {
	if !contract.ValidID(key) {
		return out, intelligence.ErrInput
	}
	if err := input.SourceSpec.Validate(policy, input.Secret); err != nil {
		return out, err
	}
	tenant := user.TenantID
	id := intelligence.ID("feed_", tenant, user.ID, key)
	err = p.intelWrite(ctx, user, func(tx pgx.Tx) error {
		existing, err := readIntelSource(tx.QueryRow(ctx, `SELECT `+intelSourceColumns+` FROM intelligence_sources WHERE tenant_id=$1 AND id=$2`, tenant, id))
		if err == nil {
			if existing.SourceSpec != input.SourceSpec || existing.HasCredential != (input.Secret != "") {
				return ErrConflict
			}
			if existing.HasCredential {
				secret, err := vault.Open(tenant, "intelligence", id, 1, existing.credential)
				if err != nil || subtle.ConstantTimeCompare(secret, []byte(input.Secret)) != 1 {
					return ErrConflict
				}
			}
			out = existing.Source
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM intelligence_sources WHERE tenant_id=$1`, tenant).Scan(&count); err != nil {
			return err
		}
		if count >= intelligence.MaxSources {
			return intelligence.ErrLimit
		}
		sealed := ""
		if input.Secret != "" {
			sealed, err = vault.Seal(tenant, "intelligence", id, 1, []byte(input.Secret))
			if err != nil {
				return err
			}
		}
		spec, _ := json.Marshal(input.SourceSpec)
		created, err := readIntelSource(tx.QueryRow(ctx, `INSERT INTO intelligence_sources(tenant_id,id,revision,state,spec,credential)
		 VALUES($1,$2,1,'active',$3,$4) RETURNING `+intelSourceColumns, tenant, id, spec, sealed))
		if err != nil {
			return err
		}
		out = created.Source
		return intelAudit(ctx, tx, user, "source.create", id)
	})
	return out, err
}

func (p *Postgres) ChangeIntelSource(ctx context.Context, user model.Principal, id string, change intelligence.StateChange) (out intelligence.Source, err error) {
	if !contract.ValidID(id) || change.ExpectedRevision < 1 || (change.State != intelligence.Active && change.State != intelligence.Paused && change.State != intelligence.Withdrawn) {
		return out, intelligence.ErrInput
	}
	err = p.intelWrite(ctx, user, func(tx pgx.Tx) error {
		current, err := readIntelSource(tx.QueryRow(ctx, `SELECT `+intelSourceColumns+` FROM intelligence_sources WHERE tenant_id=$1 AND id=$2`, user.TenantID, id))
		if err != nil {
			return err
		}
		if current.State == change.State && (current.Revision == change.ExpectedRevision || current.Revision-1 == change.ExpectedRevision) {
			out = current.Source
			return nil
		}
		if current.State == intelligence.Withdrawn || current.Revision != change.ExpectedRevision {
			return ErrConflict
		}
		next, err := readIntelSource(tx.QueryRow(ctx, `UPDATE intelligence_sources SET state=$3,revision=revision+1,updated_at=now(),
		 active_since=CASE WHEN $3='active' THEN clock_timestamp() ELSE active_since END,
		 credential=CASE WHEN $3='withdrawn' THEN '' ELSE credential END WHERE tenant_id=$1 AND id=$2 RETURNING `+intelSourceColumns,
			user.TenantID, id, change.State))
		if err != nil {
			return err
		}
		out = next.Source
		return intelAudit(ctx, tx, user, "source."+change.State, id)
	})
	return out, err
}

func intelAudit(ctx context.Context, tx pgx.Tx, user model.Principal, action, target string) error {
	return insertOperationAudit(ctx, tx, user, "intelligence."+action, target, model.RequestMetadataFrom(ctx).RequestID)
}

func (p *Postgres) IntelSources(ctx context.Context, user model.Principal, q intelligence.Query) (intelligence.Page[intelligence.Source], error) {
	return intelPage(ctx, p, user, q, `FROM intelligence_sources WHERE tenant_id=$1 AND ($2='' OR id=$2)`,
		intelSourceColumns, "updated_at DESC,id", func(row intelScanner) (intelligence.Source, error) {
			source, err := readIntelSource(row)
			return source.Source, err
		})
}

func (p *Postgres) IntelSource(ctx context.Context, user model.Principal, id string) (out intelligence.Source, err error) {
	if user.Role != "admin" || !contract.ValidID(id) {
		return out, intelligence.ErrInput
	}
	err = p.TenantTx(ctx, user.TenantID, func(tx pgx.Tx) error {
		source, err := readIntelSource(tx.QueryRow(ctx, `SELECT `+intelSourceColumns+` FROM intelligence_sources WHERE tenant_id=$1 AND id=$2`, user.TenantID, id))
		out = source.Source
		return err
	})
	return out, err
}

func readIntelSync(row intelScanner) (out intelligence.Sync, err error) {
	err = row.Scan(&out.ID, &out.SourceID, &out.Revision, &out.Mode, &out.State, &out.Code, &out.EvidenceSHA256, &out.Supported, &out.Skipped, &out.Withdrawn, &out.CreatedAt)
	return out, err
}

func (p *Postgres) IntelSyncs(ctx context.Context, user model.Principal, q intelligence.Query) (intelligence.Page[intelligence.Sync], error) {
	return intelPage(ctx, p, user, q, `FROM intelligence_syncs WHERE tenant_id=$1 AND expires_at>now() AND ($2='' OR source_id=$2)`,
		intelSyncColumns, "created_at DESC,id", readIntelSync)
}

func intelPage[T any](ctx context.Context, p *Postgres, user model.Principal, q intelligence.Query, scope, columns, order string, read func(intelScanner) (T, error)) (out intelligence.Page[T], err error) {
	out.Items = []T{}
	if user.Role != "admin" || !q.Valid() {
		return out, intelligence.ErrInput
	}
	args := []any{user.TenantID, q.SourceID}
	if q.JobID != "" {
		args = append(args, q.JobID)
	}
	err = p.tenantTx(ctx, user.TenantID, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT count(*) `+scope, args...).Scan(&out.Total); err != nil {
			return err
		}
		// 两种占位形态均为代码内固定的查询；分页参数不参与 SQL 拼接。
		paging := " LIMIT $3 OFFSET $4"
		if q.JobID != "" {
			paging = " LIMIT $4 OFFSET $5"
		}
		rows, err := tx.Query(ctx, `SELECT `+columns+` `+scope+` ORDER BY `+order+paging, append(args, q.Limit, q.Offset)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			item, err := read(rows)
			if err != nil {
				return err
			}
			out.Items = append(out.Items, item)
		}
		return rows.Err()
	})
	return out, err
}

type IntelSyncTarget struct {
	Source  intelligence.Source
	Cursor  string
	Secret  string
	Receipt *intelligence.Sync
}

func (p *Postgres) IntelSyncTarget(ctx context.Context, user model.Principal, id, key string, input intelligence.Import, vault *secrets.Vault) (out IntelSyncTarget, err error) {
	if !contract.ValidID(id) || !contract.ValidID(key) || input.Validate() != nil {
		return out, intelligence.ErrInput
	}
	var source intelSource
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	err = p.intelWrite(ctx, user, func(tx pgx.Tx) error {
		var e error
		source, out.Receipt, e = checkIntelSync(ctx, tx, user, id, key, input)
		return e
	})
	if err != nil || out.Receipt != nil {
		return out, err
	}
	out.Source, out.Cursor = source.Source, source.cursor
	if source.HasCredential && len(input.Document) == 0 {
		plain, err := vault.Open(user.TenantID, "intelligence", source.ID, 1, source.credential)
		if err != nil {
			return out, err
		}
		out.Secret = string(plain)
	}
	return out, nil
}

func syncID(user model.Principal, id, key string) string {
	return intelligence.ID("sync_", user.TenantID, user.ID, id, key)
}

func checkIntelSync(ctx context.Context, tx pgx.Tx, user model.Principal, id, key string, input intelligence.Import) (out intelSource, receipt *intelligence.Sync, err error) {
	var storedHash string
	err = tx.QueryRow(ctx, `SELECT request_hash FROM intelligence_syncs WHERE tenant_id=$1 AND id=$2`, user.TenantID, syncID(user, id, key)).Scan(&storedHash)
	if err == nil {
		if storedHash != input.Fingerprint() {
			return out, nil, ErrConflict
		}
		value, err := readIntelSync(tx.QueryRow(ctx, `SELECT `+intelSyncColumns+` FROM intelligence_syncs WHERE tenant_id=$1 AND id=$2`, user.TenantID, syncID(user, id, key)))
		return out, &value, err
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return out, nil, err
	}
	out, err = readIntelSource(tx.QueryRow(ctx, `SELECT `+intelSourceColumns+` FROM intelligence_sources WHERE tenant_id=$1 AND id=$2`, user.TenantID, id))
	if err != nil {
		return out, nil, err
	}
	if out.State != intelligence.Active || out.Revision != input.ExpectedRevision {
		return out, nil, ErrConflict
	}
	if len(input.Document) == 0 && (out.Endpoint == "" || out.Method == "search" && input.Mode == "full") {
		return out, nil, intelligence.ErrInput
	}
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM intelligence_syncs WHERE tenant_id=$1 AND created_at>now()-interval '1 hour'`, user.TenantID).Scan(&count); err != nil {
		return out, nil, err
	}
	if count >= 24 {
		return out, nil, intelligence.ErrLimit
	}
	return out, nil, nil
}
