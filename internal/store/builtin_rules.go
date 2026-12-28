package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/rulegen"
	"github.com/kkx600/StarBeacon/internal/rulepack"
	"github.com/kkx600/StarBeacon/internal/secrets"
)

const builtinPackageID = "builtin_rules"

var (
	ErrBuiltinRules  = errors.New("平台内置规则不提供原文，也不能直接编辑。误报可以通过规则例外处理")
	ErrBuiltinOlder  = errors.New("已安装更新的内置规则，不能换成较早的版本")
	errRulesUnsealed = errors.New("内置规则需要平台凭据密钥才能使用")
)

// BuiltinRules 是当前安装的内置规则，不含任何规则内容。
type BuiltinRules struct {
	PackageID   string    `json:"package_id"`
	Revision    int64     `json:"revision"`
	Name        string    `json:"name"`
	Version     string    `json:"version"`
	Rules       int       `json:"rules"`
	ReleasedAt  time.Time `json:"released_at"`
	InstalledAt time.Time `json:"installed_at"`
	Notice      string    `json:"notice"`
	digest      string
}

// sealRuleText 加密保存规则原文。同一摘要的内容相同，只保存一份。
func sealRuleText(ctx context.Context, tx pgx.Tx, vault *secrets.Vault, tenant, sha, text string) error {
	if vault == nil {
		return errRulesUnsealed
	}
	body, err := rulepack.Compress(text)
	if err != nil {
		return err
	}
	sealed, err := vault.SealBytes(tenant, "rules", sha, 1, body)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO sealed_rule_texts(tenant_id,sha256,ciphertext) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, tenant, sha, sealed)
	return err
}

// openRuleText 返回规则原文。text 是表中的明文，内置规则此处为空，改从密文解开。
func openRuleText(ctx context.Context, tx pgx.Tx, vault *secrets.Vault, tenant, sha, text string) (plain string, builtin bool, err error) {
	if text != "" {
		return text, false, nil
	}
	if vault == nil {
		return "", true, errRulesUnsealed
	}
	var sealed []byte
	if err := tx.QueryRow(ctx, `SELECT ciphertext FROM sealed_rule_texts WHERE tenant_id=$1 AND sha256=$2`, tenant, sha).Scan(&sealed); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			err = ErrRuleText
		}
		return "", true, err
	}
	body, err := vault.OpenBytes(tenant, "rules", sha, 1, sealed)
	if err != nil {
		return "", true, err
	}
	plain, err = rulepack.Expand(body)
	if err != nil || control.Digest([]byte(plain)) != sha {
		return "", true, ErrRuleText
	}
	return plain, true, nil
}

// 发布制品按网络域生成，过期后不再被引用的密文在下次发布时清理。
func pruneSealedRules(ctx context.Context, tx pgx.Tx, tenant string) error {
	_, err := tx.Exec(ctx, `DELETE FROM sealed_rule_texts s WHERE s.tenant_id=$1 AND s.created_at<now()-interval '1 day'
		AND NOT EXISTS(SELECT 1 FROM rule_packages p WHERE p.tenant_id=$1 AND p.sha256=s.sha256)
		AND NOT EXISTS(SELECT 1 FROM rule_release_artifacts a WHERE a.tenant_id=$1 AND a.sha256=s.sha256)`, tenant)
	return err
}

const builtinColumns = `SELECT v.package_id,v.revision,p.name,v.version,COALESCE(p.rule_count,0),v.released_at,v.installed_at,v.notice,v.sha256
	FROM builtin_rule_versions v JOIN rule_packages p ON p.tenant_id=v.tenant_id AND p.id=v.package_id AND p.revision=v.revision
	WHERE v.tenant_id=$1 ORDER BY v.installed_at DESC,v.revision DESC LIMIT 1`

func readBuiltinRules(ctx context.Context, tx pgx.Tx, tenant string) (*BuiltinRules, error) {
	var v BuiltinRules
	err := tx.QueryRow(ctx, builtinColumns, tenant).Scan(&v.PackageID, &v.Revision, &v.Name, &v.Version, &v.Rules, &v.ReleasedAt, &v.InstalledAt, &v.Notice, &v.digest)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &v, err
}

// BuiltinRules 返回当前安装的内置规则，没有安装时为空。
func (p *Postgres) BuiltinRules(ctx context.Context, tenant string) (out *BuiltinRules, err error) {
	err = p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		out, err = readBuiltinRules(ctx, tx, tenant)
		return err
	})
	return out, err
}

// InstallBuiltinRules 把内置规则保存为新的规则包修订，已有的规则例外继续有效。已是该版本时不做改动。
func (p *Postgres) InstallBuiltinRules(ctx context.Context, user model.Principal, header rulepack.Header, text, request string) (out *BuiltinRules, err error) {
	if err := ValidateRules(text); err != nil {
		return nil, err
	}
	sids, err := rulegen.RuleSIDs(text)
	if err != nil {
		return nil, err
	}
	err = p.TenantTx(ctx, user.TenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, user.TenantID+"/builtin-rules"); err != nil {
			return err
		}
		current, err := readBuiltinRules(ctx, tx, user.TenantID)
		if err != nil {
			return err
		}
		id := builtinPackageID
		if current != nil {
			if current.Version == header.Version && current.digest == header.SHA256 {
				out = current
				return nil
			}
			if header.ReleasedAt.Before(current.ReleasedAt) {
				return ErrBuiltinOlder
			}
			id = current.PackageID
		}
		var latest int64
		if err := tx.QueryRow(ctx, `SELECT COALESCE(max(revision),0) FROM rule_packages WHERE tenant_id=$1 AND id=$2`, user.TenantID, id).Scan(&latest); err != nil {
			return err
		}
		v := RulePackage{ID: id, Name: header.Name, Text: text, EngineVersion: contract.MinimumEngineVersion, SHA256: control.Digest([]byte(text)), Builtin: true}
		if err := saveRulePackageRevision(ctx, tx, p.RuleVault, user, &v, sids, latest, false); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO builtin_rule_versions(tenant_id,package_id,revision,version,released_at,sha256,notice) VALUES($1,$2,$3,$4,$5,$6,$7)`,
			user.TenantID, id, v.Revision, header.Version, header.ReleasedAt, header.SHA256, header.Notice); err != nil {
			return err
		}
		if err := insertOperationAudit(ctx, tx, user, "rule.builtin.install", id, request); err != nil {
			return err
		}
		out, err = readBuiltinRules(ctx, tx, user.TenantID)
		return err
	})
	return out, err
}

// BuiltinRulesActor 返回随平台自动安装内置规则时记入审计的管理员，还没有管理员时为空。
func (p *Postgres) BuiltinRulesActor(ctx context.Context, tenant string) (*model.Principal, error) {
	user := model.Principal{TenantID: tenant, Role: "admin"}
	err := p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id FROM users WHERE tenant_id=$1 AND role='admin' AND active ORDER BY created_at,id LIMIT 1`, tenant).Scan(&user.ID)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &user, err
}
