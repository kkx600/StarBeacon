package store

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/secrets"
	"github.com/kkx600/StarBeacon/internal/transport"
)

var ErrRuleText = errors.New("规则正文已不可用，请重新选择规则修订")
var ErrRuleTransfer = errors.New("采集器版本不支持大规则包，请先升级采集器")

// ruleText 从不可变修订或发布制品取得任务固定的正文。按网络域生成的正文重新计算后仍须与摘要一致。
func ruleText(ctx context.Context, tx pgx.Tx, vault *secrets.Vault, tenant, sensor, registration string, p control.RulePackage) (string, error) {
	if !p.Detached() {
		return p.Text, nil
	}
	var text string
	err := tx.QueryRow(ctx, `SELECT rules_text FROM (
		SELECT rules_text,0 AS place FROM rule_packages WHERE tenant_id=$1 AND id=$2 AND revision=$3 AND sha256=$4
		UNION ALL SELECT rules_text,1 FROM (SELECT rules_text FROM rule_release_artifacts WHERE tenant_id=$1 AND sha256=$4 LIMIT 1) a
	) t ORDER BY place LIMIT 1`, tenant, p.PackageID, p.Revision, p.SHA256).Scan(&text)
	if err == nil {
		text, _, err = openRuleText(ctx, tx, vault, tenant, p.SHA256, text)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		var current control.RulePackage
		if current, err = readRuleTaskPackage(ctx, tx, vault, tenant, p.PackageID, p.Revision, sensor, registration, "", false); err == nil {
			text = current.Text
		}
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrRuleText
	}
	if err != nil {
		return "", err
	}
	if int64(len(text)) != p.Bytes || control.Digest([]byte(text)) != p.SHA256 {
		return "", ErrRuleText
	}
	return text, nil
}

// RuleTextForTask 只向正在执行该任务的采集器返回已签名摘要对应的正文。
func (p *Postgres) RuleTextForTask(ctx context.Context, id transport.SensorIdentity, task, sha string) (text string, err error) {
	err = p.TenantTx(ctx, id.TenantID, func(tx pgx.Tx) error {
		var raw []byte
		if err := tx.QueryRow(ctx, `SELECT command FROM sensor_tasks WHERE tenant_id=$1 AND id=$2 AND sensor_id=$3 AND registration_id=$4
			AND kind IN('rules.validate','rules.replay','rules.apply') AND state IN('delivered','running') AND expires_at>now()`,
			id.TenantID, task, id.SensorID, id.RegistrationID).Scan(&raw); err != nil {
			return err
		}
		var c control.Command
		if err := json.Unmarshal(raw, &c); err != nil {
			return err
		}
		rules := control.TaskRules(c.Kind, c.Payload)
		if rules == nil || !rules.Detached() || rules.SHA256 != sha {
			return pgx.ErrNoRows
		}
		text, err = ruleText(ctx, tx, p.RuleVault, id.TenantID, id.SensorID, id.RegistrationID, *rules)
		return err
	})
	return text, err
}

func requireRuleTransfer(ctx context.Context, tx pgx.Tx, tenant, sensor, kind string, payload []byte) error {
	rules := control.TaskRules(kind, payload)
	if rules == nil || !rules.Detached() {
		return nil
	}
	var supported bool
	if err := tx.QueryRow(ctx, `SELECT COALESCE(health->'task_capabilities' ? $3,false) FROM sensors WHERE tenant_id=$1 AND id=$2`, tenant, sensor, control.RuleTransferCapability).Scan(&supported); err != nil {
		return err
	}
	if !supported {
		return ErrRuleTransfer
	}
	return nil
}
