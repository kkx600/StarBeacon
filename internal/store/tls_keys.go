package store

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/secrets"
)

const (
	tlsKeySecret  = "tls_keys"
	tlsKeyPart    = 60 << 10
	maxTLSBatches = 50
)

var ErrTLSKeyLimit = errors.New("已保存的会话密钥达到 50 批，请先删除不再使用的批次")

type TLSKeyBatch struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Keys      int       `json:"keys"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (p *Postgres) TLSKeyBatches(ctx context.Context, u model.Principal) ([]TLSKeyBatch, error) {
	out := []TLSKeyBatch{}
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT b.id,b.name,b.key_count,COALESCE(u.username,b.created_by),b.created_at,b.expires_at
			FROM tls_key_batches b LEFT JOIN users u ON u.tenant_id=b.tenant_id AND u.id=b.created_by
			WHERE b.tenant_id=$1 AND b.expires_at>now() ORDER BY b.created_at DESC,b.id`, u.TenantID)
		if err != nil {
			return err
		}
		out, err = pgx.AppendRows(out, rows, func(row pgx.CollectableRow) (b TLSKeyBatch, err error) {
			return b, row.Scan(&b.ID, &b.Name, &b.Keys, &b.CreatedBy, &b.CreatedAt, &b.ExpiresAt)
		})
		return err
	})
	return out, err
}

// SaveTLSKeys 加密保存一批会话密钥。内容完全相同时返回 ErrConflict。
func (p *Postgres) SaveTLSKeys(ctx context.Context, u model.Principal, vault *secrets.Vault, name string, keys []byte, count, days int, request string) (TLSKeyBatch, error) {
	batch := TLSKeyBatch{ID: RandomID("tlskeys_"), Name: name, Keys: count, CreatedBy: u.Username}
	var sealed []string
	for part := range slices.Chunk(keys, tlsKeyPart) {
		value, err := vault.Seal(u.TenantID, tlsKeySecret, batch.ID, int64(len(sealed)+1), part)
		if err != nil {
			return batch, err
		}
		sealed = append(sealed, value)
	}
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := packetAnalysisActor(ctx, tx, u); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, u.TenantID+"/tls-keys"); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM tls_key_batches WHERE tenant_id=$1 AND expires_at<=now()`, u.TenantID); err != nil {
			return err
		}
		var saved int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM tls_key_batches WHERE tenant_id=$1`, u.TenantID).Scan(&saved); err != nil {
			return err
		}
		if saved >= maxTLSBatches {
			return ErrTLSKeyLimit
		}
		err := tx.QueryRow(ctx, `INSERT INTO tls_key_batches(tenant_id,id,name,key_count,sha256,sealed,created_by,expires_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,now()+make_interval(days=>$8)) ON CONFLICT(tenant_id,sha256) DO NOTHING RETURNING created_at,expires_at`,
			u.TenantID, batch.ID, name, count, control.Digest(keys), sealed, u.ID, days).Scan(&batch.CreatedAt, &batch.ExpiresAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		return insertOperationAudit(ctx, tx, u, "pcap.tls_keys.import", batch.ID, request)
	})
	return batch, err
}

func (p *Postgres) DeleteTLSKeys(ctx context.Context, u model.Principal, id, request string) error {
	if !contract.ValidID(id) {
		return pgx.ErrNoRows
	}
	return p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := packetAnalysisActor(ctx, tx, u); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM tls_key_batches WHERE tenant_id=$1 AND id=$2`, u.TenantID, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return pgx.ErrNoRows
		}
		return insertOperationAudit(ctx, tx, u, "pcap.tls_keys.delete", id, request)
	})
}

// tlsKeyVersion 标识当前可用的全部密钥批次，增删后变化。
func tlsKeyVersion(ctx context.Context, tx pgx.Tx, tenant string) (version string, count int, err error) {
	err = tx.QueryRow(ctx, `SELECT COALESCE(string_agg(id,',' ORDER BY id),''),COALESCE(sum(key_count),0) FROM tls_key_batches WHERE tenant_id=$1 AND expires_at>now()`, tenant).Scan(&version, &count)
	if version != "" {
		version = control.Digest([]byte(version))
	}
	return version, count, err
}

// TLSKeys 返回租户全部有效的会话密钥，供隔离的解析进程使用，较新的批次在前。
func (p *Postgres) TLSKeys(ctx context.Context, tenant string, vault *secrets.Vault) ([]byte, error) {
	var out []byte
	err := p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id,sealed FROM tls_key_batches WHERE tenant_id=$1 AND expires_at>now() ORDER BY created_at DESC,id`, tenant)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var sealed []string
			if err := rows.Scan(&id, &sealed); err != nil {
				return err
			}
			for i, value := range sealed {
				part, err := vault.Open(tenant, tlsKeySecret, id, int64(i+1), value)
				if err != nil {
					return err
				}
				out = append(out, part...)
			}
		}
		return rows.Err()
	})
	return out, err
}
