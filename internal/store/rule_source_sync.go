package store

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/rulegen"
	"github.com/kkx600/StarBeacon/internal/rulepolicy"
	"github.com/kkx600/StarBeacon/internal/rulesource"
)

type RuleSourceSyncLease struct {
	Source   string
	Channel  rulesource.Channel
	Root     []byte
	actor    model.Principal
	token    string
	revision int64
}

func (p *Postgres) BeginRuleSourceSync(ctx context.Context, user model.Principal, source, mode string, scheduled bool) (lease RuleSourceSyncLease, err error) {
	if !contract.ValidID(source) || (mode != "online" && mode != "offline") || (scheduled && mode != "online") {
		return lease, rulesource.ErrInput
	}
	lease = RuleSourceSyncLease{actor: user, token: RandomID("lease_"), Source: source}
	err = p.ruleSourceTx(ctx, user, func(tx pgx.Tx) error {
		var channel []byte
		err := tx.QueryRow(ctx, `UPDATE rule_sources SET lease_token=$3,lease_until=clock_timestamp()+interval '1 minute'
			WHERE tenant_id=$1 AND id=$2 AND enabled AND channel->>'mode'=$4
			AND (lease_until IS NULL OR lease_until<=clock_timestamp())
			AND (NOT $5 OR (next_at<=clock_timestamp() AND owner_id=$6 AND owner_revision=$7))
			RETURNING revision,channel,root_metadata`,
			user.TenantID, source, lease.token, mode, scheduled, user.ID, user.CredentialRevision).
			Scan(&lease.revision, &channel, &lease.Root)
		if err != nil {
			return err
		}
		return json.Unmarshal(channel, &lease.Channel)
	})
	return lease, err
}

func (p *Postgres) ruleSourceLeaseTx(ctx context.Context, lease RuleSourceSyncLease, fn func(pgx.Tx) error) error {
	return p.ruleSourceTx(ctx, lease.actor, func(tx pgx.Tx) error {
		var id string
		err := tx.QueryRow(ctx, `SELECT id FROM rule_sources WHERE tenant_id=$1 AND id=$2 AND revision=$3 AND enabled
			AND lease_token=$4 AND lease_until>clock_timestamp() FOR UPDATE`,
			lease.actor.TenantID, lease.Source, lease.revision, lease.token).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		return fn(tx)
	})
}

type RuleSourceMetadata struct {
	db    *Postgres
	lease RuleSourceSyncLease
}

func (p *Postgres) RuleSourceMetadata(lease RuleSourceSyncLease) RuleSourceMetadata {
	return RuleSourceMetadata{db: p, lease: lease}
}

func validRuleSourceRole(role string) bool {
	return len(role) >= 1 && len(role) <= 256 && !strings.ContainsRune(role, 0)
}

func (s RuleSourceMetadata) Load(ctx context.Context, role string) (data []byte, err error) {
	if !validRuleSourceRole(role) {
		return nil, rulesource.ErrTrust
	}
	err = s.db.ruleSourceLeaseTx(ctx, s.lease, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT payload FROM rule_source_metadata WHERE tenant_id=$1 AND source_id=$2 AND role=$3`,
			s.lease.actor.TenantID, s.lease.Source, role).Scan(&data)
		if errors.Is(err, pgx.ErrNoRows) {
			return fs.ErrNotExist
		}
		return err
	})
	return data, err
}

func (s RuleSourceMetadata) Persist(ctx context.Context, role string, data []byte) error {
	if !validRuleSourceRole(role) || len(data) < 1 || len(data) > rulesource.MaxMetadataBytes {
		return rulesource.ErrTrust
	}
	return s.db.ruleSourceLeaseTx(ctx, s.lease, func(tx pgx.Tx) error {
		tenant, source := s.lease.actor.TenantID, s.lease.Source
		var count, used int
		if err := tx.QueryRow(ctx, `SELECT count(*),COALESCE(sum(octet_length(payload)),0)
			FROM rule_source_metadata WHERE tenant_id=$1 AND source_id=$2 AND role<>$3`, tenant, source, role).
			Scan(&count, &used); err != nil {
			return err
		}
		if count >= rulesource.MaxRoles || used+len(data) > rulesource.MaxArchiveBytes {
			return ErrRuleSourceQuota
		}
		_, err := tx.Exec(ctx, `INSERT INTO rule_source_metadata(tenant_id,source_id,role,payload) VALUES($1,$2,$3,$4)
			ON CONFLICT (tenant_id,source_id,role) DO UPDATE SET payload=EXCLUDED.payload`, tenant, source, role, data)
		return err
	})
}

var ErrRuleSourceRevision = errors.New("规则来源的 SID 修订回退或同修订内容不同")

func ruleSourceCandidate(text string) ([]rulegen.SourceRuleVersion, error) {
	if _, policy, err := rulepolicy.Split(text); err != nil || len(policy.Entries) != 0 {
		return nil, rulesource.ErrPayload
	}
	if err := ValidateRules(text); err != nil {
		return nil, rulesource.ErrPayload
	}
	versions, err := rulegen.SourceRuleVersions(text)
	if err != nil || len(versions) == 0 {
		return nil, rulesource.ErrPayload
	}
	return versions, nil
}

func (p *Postgres) CompleteRuleSourceSync(ctx context.Context, lease RuleSourceSyncLease, proof rulesource.Proof, raw, failure, request string) (out *rulesource.Snapshot, err error) {
	var versions []rulegen.SourceRuleVersion
	if failure == "" {
		versions, err = ruleSourceCandidate(raw)
		if err != nil {
			return nil, err
		}
		if proof.SHA256 == "" || !proof.ExpiresAt.After(time.Now()) {
			return nil, rulesource.ErrTrust
		}
	}
	err = p.ruleSourceLeaseTx(ctx, lease, func(tx pgx.Tx) error {
		tenant := lease.actor.TenantID
		state := "failed"
		if failure == "" {
			candidate, err := saveRuleSourceSnapshot(ctx, tx, lease, proof, raw, versions)
			if err != nil {
				return err
			}
			state, out = "verified", &candidate
		}
		if _, err := tx.Exec(ctx, `UPDATE rule_sources SET last_state=$3,last_code=$4,last_checked_at=clock_timestamp(),
			updated_at=clock_timestamp(),next_at=CASE WHEN $5>0 THEN clock_timestamp()+make_interval(mins=>$5) END,
			lease_token=NULL,lease_until=NULL WHERE tenant_id=$1 AND id=$2`,
			tenant, lease.Source, state, failure, lease.Channel.RefreshMinutes); err != nil {
			return err
		}
		return insertOperationAudit(ctx, tx, lease.actor, "rule.source."+state, lease.Source, request)
	})
	return out, err
}

func saveRuleSourceSnapshot(ctx context.Context, tx pgx.Tx, lease RuleSourceSyncLease, proof rulesource.Proof, rules string, versions []rulegen.SourceRuleVersion) (rulesource.Snapshot, error) {
	data, err := json.Marshal(proof)
	if err != nil {
		return rulesource.Snapshot{}, err
	}
	id := "rule_snap_" + Hash(string(data))[:32]
	tenant, source := lease.actor.TenantID, lease.Source
	columns := `id,source_id,proof,rules_sha256,created_at,''::text`
	item, err := readRuleSnapshot(tx.QueryRow(ctx, `SELECT `+columns+` FROM rule_source_snapshots WHERE tenant_id=$1 AND source_id=$2 AND id=$3`, tenant, source, id))
	if !errors.Is(err, pgx.ErrNoRows) {
		return item, err
	}
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM rule_source_snapshots WHERE tenant_id=$1 AND source_id=$2`, tenant, source).Scan(&count); err != nil {
		return item, err
	}
	if count >= 512 {
		return item, ErrRuleSourceQuota
	}
	if err := saveRuleSourceVersions(ctx, tx, tenant, source, versions); err != nil {
		return item, err
	}
	return readRuleSnapshot(tx.QueryRow(ctx, `INSERT INTO rule_source_snapshots(tenant_id,source_id,id,proof,rules_text,rules_sha256,verified_until)
		VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING `+columns, tenant, source, id, data, rules, Hash(rules), proof.ExpiresAt))
}

func saveRuleSourceVersions(ctx context.Context, tx pgx.Tx, tenant, source string, versions []rulegen.SourceRuleVersion) error {
	data, err := json.Marshal(versions)
	if err != nil {
		return err
	}
	const items = `jsonb_to_recordset($3::jsonb) AS n(sid bigint, revision bigint, sha256 text)`
	var conflict bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM `+items+` JOIN rule_source_versions old
		ON old.tenant_id=$1 AND old.source_id=$2 AND old.sid=n.sid
		WHERE old.revision>n.revision OR (old.revision=n.revision AND old.sha256<>n.sha256))`,
		tenant, source, data).Scan(&conflict); err != nil {
		return err
	}
	if conflict {
		return ErrRuleSourceRevision
	}
	_, err = tx.Exec(ctx, `INSERT INTO rule_source_versions(tenant_id,source_id,sid,revision,sha256)
		SELECT $1,$2,n.sid,n.revision,n.sha256 FROM `+items+` ON CONFLICT DO NOTHING`, tenant, source, data)
	return err
}

func (p *Postgres) NextRuleSource(ctx context.Context, tenant string) (actor model.Principal, id string, err error) {
	actor = model.Principal{TenantID: tenant, Role: "admin"}
	err = p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT s.id,s.owner_id,s.owner_revision FROM rule_sources s
			JOIN users u ON u.tenant_id=$1 AND u.id=s.owner_id AND u.active AND u.role='admin' AND u.revision=s.owner_revision
			WHERE s.tenant_id=$1 AND s.enabled AND s.next_at<=clock_timestamp() AND (s.lease_until IS NULL OR s.lease_until<=clock_timestamp())
			ORDER BY s.next_at,s.id LIMIT 1`, tenant).Scan(&id, &actor.ID, &actor.CredentialRevision)
	})
	return actor, id, err
}
