package store

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/governance"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/packetarchive"
)

type AuditArchiveInput struct {
	Category string    `json:"category"`
	Start    time.Time `json:"start"`
	End      time.Time `json:"end"`
	After    string    `json:"after,omitempty"`
}

type AuditArchive struct {
	ID           string    `json:"id"`
	Category     string    `json:"category"`
	First        string    `json:"first_id"`
	Last         string    `json:"last_id"`
	Count        int       `json:"record_count"`
	Digest       string    `json:"sha256"`
	Bytes        int64     `json:"bytes"`
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	Held         bool      `json:"held"`
	HoldRevision int64     `json:"hold_revision"`
	More         bool      `json:"more,omitempty"`
	version      string
	signature    []byte
	public       []byte
}

type archiveEntry struct {
	id      int64
	expires time.Time
	body    json.RawMessage
}

type signedAuditArchive struct {
	Algorithm string `json:"algorithm"`
	Payload   []byte `json:"payload_base64"`
	Signature []byte `json:"signature_base64"`
	PublicKey []byte `json:"public_key_base64"`
}

const auditArchiveColumns = `a.id,a.category,a.first_id::text,a.last_id::text,a.record_count,a.digest,a.bytes,a.created_at,a.expires_at,
 COALESCE(h.held,false),COALESCE(h.revision,0),a.object_version,a.signature,a.public_key`
const auditArchiveTable = ` FROM governance_audit_archives a LEFT JOIN governance_audit_holds h ON h.tenant_id=a.tenant_id AND h.archive_id=a.id `

func readAuditArchive(row pgx.Row) (AuditArchive, error) {
	var a AuditArchive
	err := row.Scan(&a.ID, &a.Category, &a.First, &a.Last, &a.Count, &a.Digest, &a.Bytes, &a.CreatedAt, &a.ExpiresAt,
		&a.Held, &a.HoldRevision, &a.version, &a.signature, &a.public)
	return a, err
}

func auditArchiveByID(ctx context.Context, tx pgx.Tx, tenant, id string) (AuditArchive, error) {
	return readAuditArchive(tx.QueryRow(ctx, `SELECT `+auditArchiveColumns+auditArchiveTable+`WHERE a.tenant_id=$1 AND a.id=$2`, tenant, id))
}

func readArchiveEntries(ctx context.Context, tx pgx.Tx, tenant string, input AuditArchiveInput, after int64) ([]archiveEntry, error) {
	const suffix = ` WHERE tenant_id=$1 AND created_at>=$2 AND created_at<$3 AND id>$4 AND expires_at>now() ORDER BY id LIMIT 251`
	query := `SELECT id,expires_at,jsonb_build_object('id',id::text,'user_id',user_id,'action',action,'object_id',object_id,
	 'request_id',request_id,'source_ip',source_ip,'user_agent',user_agent,'reason',reason,'created_at',created_at) FROM operation_audits`
	if input.Category == "logins" {
		query = `SELECT id,expires_at,jsonb_build_object('id',id::text,'username',username,'phase',phase,'success',success,'mfa_verified',mfa_verified,
		 'request_id',request_id,'source_ip',source_ip,'user_agent',user_agent,'created_at',created_at) FROM login_audits`
	}
	rows, err := tx.Query(ctx, query+suffix, tenant, input.Start, input.End, after)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (archiveEntry, error) {
		var entry archiveEntry
		err := r.Scan(&entry.id, &entry.expires, &entry.body)
		return entry, err
	})
}

func (p *Postgres) CreateAuditArchive(ctx context.Context, actor model.Principal, input AuditArchiveInput, storage *packetarchive.AuditObjects, signer ed25519.PrivateKey) (AuditArchive, error) {
	var result AuditArchive
	var after int64
	if input.After != "" {
		id, err := strconv.ParseInt(input.After, 10, 64)
		if err != nil || id < 1 || strconv.FormatInt(id, 10) != input.After {
			return result, governance.ErrInput
		}
		after = id
	}
	if input.Category != "operations" && input.Category != "logins" || input.Start.IsZero() || !input.End.After(input.Start) ||
		input.End.Sub(input.Start) > 31*24*time.Hour || input.End.After(time.Now()) || storage == nil || len(signer) != ed25519.PrivateKeySize {
		return result, governance.ErrInput
	}
	err := p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, actor, true, governance.ErrDenied); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, actor.TenantID+"/audit-archive"); err != nil {
			return err
		}
		entries, err := readArchiveEntries(ctx, tx, actor.TenantID, input, after)
		if err != nil {
			return err
		}
		if len(entries) == 0 {
			return governance.ErrMissing
		}
		more := len(entries) > 250
		if more {
			entries = entries[:250]
		}
		rows := make([]json.RawMessage, len(entries))
		var expires time.Time
		for i, entry := range entries {
			rows[i] = entry.body
			if entry.expires.After(expires) {
				expires = entry.expires
			}
		}
		first, last := entries[0].id, entries[len(entries)-1].id
		payload, err := json.Marshal(struct {
			Schema   string            `json:"schema"`
			Tenant   string            `json:"tenant_id"`
			Category string            `json:"category"`
			Retain   time.Time         `json:"retained_until"`
			Records  []json.RawMessage `json:"records"`
		}{Schema: "audit.archive.v1", Tenant: actor.TenantID, Category: input.Category, Retain: expires, Records: rows})
		if err != nil {
			return err
		}
		id := "audit_" + packetarchive.Digest(payload)[:58]
		result, err = auditArchiveByID(ctx, tx, actor.TenantID, id)
		if err == nil {
			result.More = more
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		signature := ed25519.Sign(signer, payload)
		public := signer.Public().(ed25519.PublicKey)
		data, err := json.Marshal(signedAuditArchive{Algorithm: "Ed25519", Payload: payload, Signature: signature, PublicKey: public})
		if err != nil {
			return err
		}
		digest := packetarchive.Digest(data)
		object := packetarchive.AuditObjectKey(actor.TenantID, id, digest)
		version, err := storage.PutArchive(ctx, object, bytes.NewReader(data), int64(len(data)), digest, expires)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO governance_audit_archives(tenant_id,id,category,first_id,last_id,record_count,digest,
		 signature,public_key,object_version,bytes,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
			actor.TenantID, id, input.Category, first, last, len(rows), digest, signature, []byte(public), version, len(data), expires); err != nil {
			return err
		}
		result, err = auditArchiveByID(ctx, tx, actor.TenantID, id)
		if err != nil {
			return err
		}
		result.More = more
		return insertOperationAudit(ctx, tx, actor, "governance.audit.archive", id, model.RequestMetadataFrom(ctx).RequestID)
	})
	return result, err
}

func (p *Postgres) GovernanceAuditArchives(ctx context.Context, actor model.Principal, before string, limit int) ([]AuditArchive, string, error) {
	out := []AuditArchive{}
	next := ""
	if limit < 1 || limit > 100 || before != "" && !contract.ValidID(before) || !actor.HasAccess(model.AuditReadAccess) {
		return out, next, governance.ErrInput
	}
	err := p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, actor, false, governance.ErrDenied); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+auditArchiveColumns+auditArchiveTable+`
		 WHERE a.tenant_id=$1 AND (a.expires_at>now() OR h.held) AND ($2='' OR a.id<$2)
		 ORDER BY a.id DESC LIMIT $3`, actor.TenantID, before, limit+1)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (AuditArchive, error) { return readAuditArchive(row) })
		if len(out) > limit {
			out = out[:limit]
			next = out[len(out)-1].ID
		}
		return err
	})
	return out, next, err
}

func (p *Postgres) ReadGovernanceArchive(ctx context.Context, actor model.Principal, id string, storage *packetarchive.AuditObjects) ([]byte, error) {
	if !contract.ValidID(id) || !actor.HasAccess(model.AuditReadAccess) || storage == nil {
		return nil, governance.ErrInput
	}
	var result []byte
	err := p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, actor, false, governance.ErrDenied); err != nil {
			return err
		}
		entry, err := auditArchiveByID(ctx, tx, actor.TenantID, id)
		if err != nil {
			return err
		}
		if !entry.Held && !entry.ExpiresAt.After(time.Now()) {
			return governance.ErrMissing
		}
		if entry.Bytes <= 0 || entry.Bytes > 8*1024*1024 {
			return packetarchive.ErrIntegrity
		}
		object := packetarchive.AuditObjectKey(actor.TenantID, entry.ID, entry.Digest)
		source, err := storage.Range(ctx, object, entry.version, 0, entry.Bytes)
		if err != nil {
			return err
		}
		defer source.Close()
		data, err := io.ReadAll(io.LimitReader(source, entry.Bytes+1))
		if err != nil {
			return err
		}
		var signed signedAuditArchive
		if int64(len(data)) != entry.Bytes || packetarchive.Digest(data) != entry.Digest ||
			json.Unmarshal(data, &signed) != nil || signed.Algorithm != "Ed25519" ||
			!bytes.Equal(signed.Signature, entry.signature) || !bytes.Equal(signed.PublicKey, entry.public) ||
			len(signed.PublicKey) != ed25519.PublicKeySize || !ed25519.Verify(ed25519.PublicKey(signed.PublicKey), signed.Payload, signed.Signature) {
			return packetarchive.ErrIntegrity
		}
		if err := insertOperationAudit(ctx, tx, actor, "governance.audit.download", id, model.RequestMetadataFrom(ctx).RequestID); err != nil {
			return err
		}
		result = data
		return nil
	})
	return result, err
}

func (p *Postgres) ChangeAuditHold(ctx context.Context, actor model.Principal, id string, expected int64, held bool, storage *packetarchive.AuditObjects) error {
	if !contract.ValidID(id) || expected < 0 || storage == nil {
		return governance.ErrInput
	}
	return p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, actor, true, governance.ErrDenied); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, actor.TenantID+"/audit-archive"); err != nil {
			return err
		}
		entry, err := auditArchiveByID(ctx, tx, actor.TenantID, id)
		if err != nil {
			return err
		}
		if entry.HoldRevision != expected || entry.Held == held || held && !entry.ExpiresAt.After(time.Now()) {
			return ErrConflict
		}
		object := packetarchive.AuditObjectKey(actor.TenantID, id, entry.Digest)
		if err := storage.SetArchiveHold(ctx, object, entry.version, held); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO governance_audit_holds(tenant_id,archive_id,held) VALUES($1,$2,$3)
		 ON CONFLICT(tenant_id,archive_id) DO UPDATE SET held=EXCLUDED.held,revision=governance_audit_holds.revision+1`, actor.TenantID, id, held); err != nil {
			return err
		}
		action := "governance.audit.release"
		if held {
			action = "governance.audit.hold"
		}
		return insertOperationAudit(ctx, tx, actor, action, id, model.RequestMetadataFrom(ctx).RequestID)
	})
}

func (p *Postgres) CleanAuditArchives(ctx context.Context, tenant string, storage *packetarchive.AuditObjects) error {
	return p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, tenant+"/audit-archive"); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+auditArchiveColumns+auditArchiveTable+`
		 WHERE a.tenant_id=$1 AND a.expires_at<=now() AND NOT COALESCE(h.held,false) ORDER BY a.expires_at,a.id LIMIT 16`, tenant)
		if err != nil {
			return err
		}
		items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (AuditArchive, error) { return readAuditArchive(row) })
		if err != nil {
			return err
		}
		u := model.Principal{TenantID: tenant, ID: "audit_maintenance"}
		for _, entry := range items {
			object := packetarchive.AuditObjectKey(tenant, entry.ID, entry.Digest)
			if err := storage.Remove(ctx, object, entry.version); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `DELETE FROM governance_audit_archives WHERE tenant_id=$1 AND id=$2`, tenant, entry.ID); err != nil {
				return err
			}
			if err := insertOperationAudit(ctx, tx, u, "governance.audit.expire", entry.ID, ""); err != nil {
				return err
			}
		}
		return nil
	})
}

func (p *Postgres) RecordAccessAudit(ctx context.Context, actor model.Principal, action, object, result string) error {
	return p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, actor, false, governance.ErrDenied); err != nil {
			return err
		}
		return insertOperationAuditReason(ctx, tx, actor, action, object, model.RequestMetadataFrom(ctx).RequestID, result)
	})
}
