package store

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/rulepolicy"
	"github.com/kkx600/StarBeacon/internal/rulerelease"
	"github.com/kkx600/StarBeacon/internal/secrets"
)

var errRuleReleaseDomain = errors.New("采集器的发布网络域已变化")
var errRuleReleaseSuperseded = errors.New("采集器已有其他规则修订")

// RulePackageForSensor 为单台验证、重放及发布返回相同的规则制品。
func (p *Postgres) RulePackageForSensor(ctx context.Context, tenant, packageID string, revision int64, sensor, registration string) (out control.RulePackage, err error) {
	err = p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		out, err = readRuleTaskPackage(ctx, tx, p.RuleVault, tenant, packageID, revision, sensor, registration, "", false)
		return err
	})
	return out, err
}

func readRuleTaskPackage(ctx context.Context, tx pgx.Tx, vault *secrets.Vault, tenant, id string, revision int64, sensor, registration, release string, publishing bool) (out control.RulePackage, err error) {
	out.PackageID, out.Revision = id, revision
	if release != "" {
		var domain, previous, oldHash string
		err := tx.QueryRow(ctx, `SELECT a.rules_text,a.sha256,p.engine_version,a.network_domain,COALESCE(r.previous_release_id,''),
		 COALESCE((SELECT old.sha256 FROM rule_sync_plans t JOIN rule_release_artifacts old
		 ON old.tenant_id=t.tenant_id AND old.release_id=t.release_id AND old.network_domain=t.release_domain
		 WHERE t.tenant_id=r.tenant_id AND t.release_id=r.previous_release_id AND t.sensor_id=$3 AND t.registration_id=$4),'')
		 FROM rule_releases r JOIN rule_sync_plans s ON s.tenant_id=r.tenant_id AND s.release_id=r.id
		 JOIN rule_release_artifacts a ON a.tenant_id=r.tenant_id AND a.release_id=r.id AND a.network_domain=s.release_domain
		 JOIN rule_packages p ON p.tenant_id=r.tenant_id AND p.id=r.package_id AND p.revision=r.package_revision
		 WHERE r.tenant_id=$1 AND r.id=$2 AND s.sensor_id=$3 AND s.registration_id=$4 AND r.package_id=$5 AND r.package_revision=$6`,
			tenant, release, sensor, registration, id, revision).Scan(&out.Text, &out.SHA256, &out.EngineVersion, &domain, &previous, &oldHash)
		if err == nil {
			out.Text, out.Private, err = openRuleText(ctx, tx, vault, tenant, out.SHA256, out.Text)
		}
		if err != nil || !publishing {
			return out, err
		}
		var currentDomain, currentRules string
		err = tx.QueryRow(ctx, `SELECT `+uniqueRuleNetworkDomain+`,COALESCE(s.health->>'registered_rules_sha256','')
		 FROM sensors s WHERE s.tenant_id=$1 AND s.id=$2 AND s.registration_id=$3`, tenant, sensor, registration).Scan(&currentDomain, &currentRules)
		if err != nil {
			return out, err
		}
		if domain != "" && currentDomain != domain {
			return out, errRuleReleaseDomain
		}
		if previous != "" && oldHash != currentRules && currentRules != out.SHA256 {
			var applied bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM rule_sync_plans p JOIN rule_sync_runs r
			 ON r.tenant_id=p.tenant_id AND r.plan_id=p.id AND r.plan_revision=p.revision
			 WHERE p.tenant_id=$1 AND p.release_id=$2 AND p.sensor_id=$3 AND p.registration_id=$4 AND r.state='succeeded')`,
				tenant, previous, sensor, registration).Scan(&applied); err != nil {
				return out, err
			}
			if applied {
				return out, errRuleReleaseSuperseded
			}
		}
		return out, nil
	}
	err = tx.QueryRow(ctx, `SELECT rules_text,sha256,engine_version FROM rule_packages WHERE tenant_id=$1 AND id=$2 AND revision=$3`,
		tenant, id, revision).Scan(&out.Text, &out.SHA256, &out.EngineVersion)
	if err == nil {
		out.Text, out.Private, err = openRuleText(ctx, tx, vault, tenant, out.SHA256, out.Text)
	}
	if err != nil {
		return out, err
	}
	base, policy, err := rulepolicy.Split(out.Text)
	if err != nil || !policy.Scoped() {
		return out, err
	}
	var domain string
	err = tx.QueryRow(ctx, `SELECT `+uniqueRuleNetworkDomain+` FROM sensors s WHERE s.tenant_id=$1 AND s.id=$2 AND s.registration_id=$3`,
		tenant, sensor, registration).Scan(&domain)
	if err != nil {
		return out, err
	}
	out.Text, _, err = policy.Target(base, domain, time.Time{})
	out.SHA256 = control.Digest([]byte(out.Text))
	return out, err
}

// 与目标探针锁及任务审计处于同一事务，不能通过绕过 HTTP 检查取得发布资格。
func qualifyRuleTask(ctx context.Context, tx pgx.Tx, vault *secrets.Vault, tenant, sensor, registration, release string, payload json.RawMessage, signer ed25519.PrivateKey) (json.RawMessage, error) {
	var p control.RulePackage
	d := json.NewDecoder(bytes.NewReader(payload))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF || p.Authorization == nil || p.Authorization.QualitySourceTaskID != "" {
		return nil, rulerelease.ErrQualification
	}
	var expected string
	if err := tx.QueryRow(ctx, `SELECT COALESCE(health->>'registered_rules_sha256','') FROM sensors WHERE tenant_id=$1 AND id=$2 AND registration_id=$3 AND active AND last_seen>now()-interval '90 seconds'`, tenant, sensor, registration).Scan(&expected); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, rulerelease.ErrQualification
		}
		return nil, err
	}
	if expected == "" || expected != p.Authorization.ExpectedRulesSHA256 {
		return nil, rulerelease.ErrQualification
	}
	rules, err := readRuleTaskPackage(ctx, tx, vault, tenant, p.PackageID, p.Revision, sensor, registration, release, true)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, rulerelease.ErrQualification
		}
		return nil, err
	}
	if !p.Detached() && rules.Text != p.Text || rules.SHA256 != p.SHA256 || rules.EngineVersion != p.EngineVersion {
		return nil, rulerelease.ErrQualification
	}
	ids := [3]string{p.Authorization.ValidationTaskID, p.Authorization.PositiveReplayTaskID, p.Authorization.NegativeReplayTaskID}
	var facts [3]rulerelease.Evidence
	for i, id := range ids {
		var raw, signature, receipt []byte
		var commandHash string
		if err := tx.QueryRow(ctx, `SELECT command,signature,command_sha256,receipt FROM sensor_tasks WHERE tenant_id=$1 AND id=$2 AND sensor_id=$3 AND registration_id=$4 AND state='succeeded' AND retain_until>now() FOR SHARE`, tenant, id, sensor, registration).Scan(&raw, &signature, &commandHash, &receipt); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, rulerelease.ErrQualification
			}
			return nil, err
		}
		var preliminary control.Command
		if commandHash != control.Digest(raw) || json.Unmarshal(raw, &preliminary) != nil || len(signer) != ed25519.PrivateKeySize {
			return nil, rulerelease.ErrQualification
		}
		// 历史命令可以超过投递期限，但签名与原始投递身份仍须有效；业务资格另核对回执时间。
		command, err := control.Decode(raw, signature, signer.Public().(ed25519.PublicKey), tenant, sensor, registration, preliminary.IssuedAt.Add(time.Nanosecond))
		if err != nil || command.ID != id || json.Unmarshal(receipt, &facts[i].Receipt) != nil || facts[i].Receipt.CommandSHA256 != commandHash {
			return nil, rulerelease.ErrQualification
		}
		facts[i].Command = command
	}
	grant, err := rulerelease.Qualify(p, facts, p.Authorization.ExpectedRulesSHA256, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	p.Authorization = grant
	return control.RulePayload(p)
}
