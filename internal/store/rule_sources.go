package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/outbound"
	"github.com/kkx600/StarBeacon/internal/rulegen"
	"github.com/kkx600/StarBeacon/internal/rulesource"
)

var ErrRuleSourceQuota = errors.New("规则来源或来源快照超过租户配额")

const ruleSourceColumns = `id,revision,channel,root_sha256,enabled,last_state,last_code,last_checked_at,next_at`

func readRuleSource(row pgx.Row) (rulesource.Source, error) {
	var result rulesource.Source
	var channel []byte
	if err := row.Scan(&result.ID, &result.Revision, &channel, &result.RootSHA256, &result.Enabled,
		&result.LastState, &result.LastCode, &result.LastCheckedAt, &result.NextAt); err != nil {
		return result, err
	}
	return result, json.Unmarshal(channel, &result.Channel)
}

func (p *Postgres) ruleSourceTx(ctx context.Context, user model.Principal, fn func(pgx.Tx) error) error {
	if user.Role != "admin" || user.CredentialRevision < 1 {
		return model.ErrUnauthenticated
	}
	return p.TenantTx(ctx, user.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, user, true, model.ErrUnauthenticated); err != nil {
			return err
		}
		return fn(tx)
	})
}

func (p *Postgres) CreateRuleSource(ctx context.Context, user model.Principal, key string, channel rulesource.Channel, root []byte, policy outbound.Policy, request string) (out rulesource.Source, err error) {
	if !contract.ValidID(key) || len(key) < 8 {
		return out, rulesource.ErrInput
	}
	channel, err = channel.Validate(policy)
	if err != nil {
		return out, err
	}
	if err := rulesource.ValidateRoot(root); err != nil {
		return out, err
	}
	id := "rule_src_" + Hash(user.TenantID + "\x00" + user.ID + "\x00" + key)[:32]
	rootHash := Hash(string(root))
	spec, err := json.Marshal(channel)
	if err != nil {
		return out, err
	}
	err = p.ruleSourceTx(ctx, user, func(tx pgx.Tx) error {
		tenant := user.TenantID
		if _, e := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, tenant+"/rule-sources"); e != nil {
			return e
		}
		current, e := readRuleSource(tx.QueryRow(ctx, `SELECT `+ruleSourceColumns+` FROM rule_sources WHERE tenant_id=$1 AND id=$2`, tenant, id))
		if e == nil {
			if current.RootSHA256 != rootHash || current.Channel != channel {
				return ErrConflict
			}
			out = current
			return nil
		}
		if !errors.Is(e, pgx.ErrNoRows) {
			return e
		}
		var count int
		if e := tx.QueryRow(ctx, `SELECT count(*) FROM rule_sources WHERE tenant_id=$1`, tenant).Scan(&count); e != nil {
			return e
		}
		if count >= 32 {
			return ErrRuleSourceQuota
		}
		out, e = readRuleSource(tx.QueryRow(ctx, `
			INSERT INTO rule_sources(tenant_id,id,revision,channel,root_metadata,root_sha256,enabled,owner_id,owner_revision)
			VALUES($1,$2,1,$3,$4,$5,false,$6,$7)
			RETURNING `+ruleSourceColumns,
			tenant, id, spec, root, rootHash, user.ID, user.CredentialRevision))
		if e != nil {
			return e
		}
		return insertOperationAudit(ctx, tx, user, "rule.source.create", id, request)
	})
	return out, err
}

func (p *Postgres) RuleSources(ctx context.Context, user model.Principal) ([]rulesource.Source, error) {
	items := []rulesource.Source{}
	err := p.ruleSourceTx(ctx, user, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+ruleSourceColumns+` FROM rule_sources WHERE tenant_id=$1 ORDER BY updated_at DESC,id`, user.TenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			item, err := readRuleSource(rows)
			if err != nil {
				return err
			}
			items = append(items, item)
		}
		return rows.Err()
	})
	return items, err
}

func (p *Postgres) SetRuleSourceEnabled(ctx context.Context, user model.Principal, id string, revision int64, enabled bool, request string) (out rulesource.Source, err error) {
	if !contract.ValidID(id) || revision < 1 {
		return out, rulesource.ErrInput
	}
	err = p.ruleSourceTx(ctx, user, func(tx pgx.Tx) error {
		var current int64
		if err := tx.QueryRow(ctx, `SELECT revision FROM rule_sources WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, user.TenantID, id).Scan(&current); err != nil {
			return err
		}
		if current != revision || current >= (1<<53)-1 {
			return ErrConflict
		}
		out, err = readRuleSource(tx.QueryRow(ctx, `UPDATE rule_sources SET revision=revision+1,enabled=$3,
			owner_id=$4,owner_revision=$5,next_at=CASE WHEN $3 AND (channel->>'refresh_minutes')::integer>0 THEN clock_timestamp() END,
			lease_token=NULL,lease_until=NULL,updated_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2 RETURNING `+ruleSourceColumns,
			user.TenantID, id, enabled, user.ID, user.CredentialRevision))
		if err != nil {
			return err
		}
		return insertOperationAudit(ctx, tx, user, "rule.source.state", id, request)
	})
	return out, err
}

func readRuleSnapshot(row pgx.Row) (rulesource.Snapshot, error) {
	var snapshot rulesource.Snapshot
	var proof []byte
	if err := row.Scan(&snapshot.ID, &snapshot.SourceID, &proof, &snapshot.RulesSHA256, &snapshot.CreatedAt, &snapshot.RulesText); err != nil {
		return snapshot, err
	}
	return snapshot, json.Unmarshal(proof, &snapshot.Proof)
}

func (p *Postgres) RuleSourceSnapshots(ctx context.Context, user model.Principal, source string) ([]rulesource.Snapshot, error) {
	items := []rulesource.Snapshot{}
	err := p.ruleSourceTx(ctx, user, func(tx pgx.Tx) error {
		var id string
		if err := tx.QueryRow(ctx, `SELECT id FROM rule_sources WHERE tenant_id=$1 AND id=$2`, user.TenantID, source).Scan(&id); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id,source_id,proof,rules_sha256,created_at,''::text
			FROM rule_source_snapshots WHERE tenant_id=$1 AND source_id=$2 ORDER BY created_at DESC,id DESC LIMIT 100`, user.TenantID, source)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			v, err := readRuleSnapshot(rows)
			if err != nil {
				return err
			}
			items = append(items, v)
		}
		return rows.Err()
	})
	return items, err
}

func (p *Postgres) RuleSourceSnapshot(ctx context.Context, user model.Principal, source, id string) (out rulesource.Snapshot, err error) {
	err = p.ruleSourceTx(ctx, user, func(tx pgx.Tx) error {
		out, err = readRuleSnapshot(tx.QueryRow(ctx, `SELECT id,source_id,proof,rules_sha256,created_at,rules_text
			FROM rule_source_snapshots WHERE tenant_id=$1 AND source_id=$2 AND id=$3`, user.TenantID, source, id))
		return err
	})
	return out, err
}

func (p *Postgres) AdoptRuleSourceSnapshot(ctx context.Context, user model.Principal, source, snapshot, packageID, name string, expected int64, request string) (out RulePackage, err error) {
	name = strings.TrimSpace(name)
	if !contract.ValidID(source) || !contract.ValidID(snapshot) || !contract.ValidID(packageID) || expected < 0 ||
		name == "" || len(name) > 160 || !utf8.ValidString(name) || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return out, rulesource.ErrInput
	}
	out = RulePackage{ID: packageID, Name: name, EngineVersion: rulegen.EngineVersion, SourceID: &source, SnapshotID: &snapshot}
	err = p.ruleSourceTx(ctx, user, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT v.rules_text,v.rules_sha256 FROM rule_sources s
			JOIN rule_source_snapshots v ON v.tenant_id=$1 AND v.source_id=s.id
			WHERE s.tenant_id=$1 AND s.id=$2 AND s.enabled AND s.last_state='verified' AND v.id=$3 AND v.verified_until>clock_timestamp()
			AND v.id=(SELECT t.id FROM rule_source_snapshots t WHERE t.tenant_id=$1 AND t.source_id=$2 ORDER BY t.created_at DESC,t.id DESC LIMIT 1)
			FOR SHARE OF s`, user.TenantID, source, snapshot).Scan(&out.Text, &out.SHA256)
		if err != nil {
			return err
		}
		if Hash(out.Text) != out.SHA256 {
			return rulesource.ErrTrust
		}
		sids, err := rulegen.RuleSIDs(out.Text)
		if err != nil {
			return rulesource.ErrPayload
		}
		if err := saveRulePackageRevision(ctx, tx, p.RuleVault, user, &out, sids, expected, false); err != nil {
			return err
		}
		return insertOperationAudit(ctx, tx, user, "rule.source.adopt", packageID, request)
	})
	return out, err
}
