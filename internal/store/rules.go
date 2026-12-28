package store

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/rulegen"
	"github.com/kkx600/StarBeacon/internal/rulepolicy"
	"github.com/kkx600/StarBeacon/internal/secrets"
)

type RulePackage struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Revision      int64     `json:"revision"`
	EngineVersion string    `json:"engine_version"`
	Text          string    `json:"text"`
	SHA256        string    `json:"sha256"`
	CreatedAt     time.Time `json:"created_at"`
	GenerationID  *string   `json:"generation_id,omitempty"`
	GenerationSID *uint32   `json:"generation_sid,omitempty"`
	SourceID      *string   `json:"source_id,omitempty"`
	SnapshotID    *string   `json:"source_snapshot_id,omitempty"`
	Rules         int       `json:"rules,omitempty"`
	// Builtin 表示平台内置规则，此时 Text 始终为空。
	Builtin bool `json:"builtin,omitempty"`
}

var ErrRuleSIDConflict = errors.New("保留区 SID 已占用或生成候选不允许保存")

func ValidateRules(text string) error {
	if len(text) == 0 || len(text) > control.MaxRuleText || !utf8.ValidString(text) || strings.ContainsRune(text, 0) {
		return errors.New("规则文本必须是有效 UTF-8，最大 64 MiB")
	}
	if _, _, err := rulepolicy.Split(text); err != nil {
		return err
	}
	count := 0
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, "alert ") && !strings.HasPrefix(line, "alert\t") {
			return errors.New("旁路规则包只接受单行 alert 规则，其他动作需独立授权")
		}
		if forbiddenRuleOption(line) {
			return errors.New("规则包含需要独立能力授权的关键词")
		}
		count++
	}
	if count == 0 {
		return errors.New("规则包没有检测规则")
	}
	return nil
}

// forbiddenRuleOption 查找需要独立授权的关键词。规则包可达数十 MiB，只在分隔符处向前取一个单词，不用正则逐字回溯。
func forbiddenRuleOption(line string) bool {
	for at := range len(line) {
		if line[at] != ':' && line[at] != ';' {
			continue
		}
		end := at
		for end > 0 && strings.IndexByte(" \t\f\r", line[end-1]) >= 0 {
			end--
		}
		start := end
		for start > 0 && (line[start-1] == '_' || line[start-1] >= '0' && line[start-1] <= '9' || line[start-1]|0x20 >= 'a' && line[start-1]|0x20 <= 'z') {
			start--
		}
		if end-start > len("filestore") {
			continue
		}
		switch strings.ToLower(line[start:end]) {
		case "lua", "luajit", "dataset", "bypass", "filestore":
			return true
		}
	}
	return false
}

func (p *Postgres) SaveRulePackage(ctx context.Context, u model.Principal, id, name, text string, expected int64, requestID string) (RulePackage, error) {
	v := RulePackage{ID: id, Name: name, Text: text, EngineVersion: contract.MinimumEngineVersion, SHA256: control.Digest([]byte(text))}
	sids, err := rulegen.RuleSIDs(text)
	if err != nil {
		return v, err
	}
	e := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := saveRulePackageRevision(ctx, tx, p.RuleVault, u, &v, sids, expected, false); err != nil {
			return err
		}
		return insertOperationAudit(ctx, tx, u, "rule.package.save", id, requestID)
	})
	return v, e
}

func saveRulePackageRevision(ctx context.Context, tx pgx.Tx, vault *secrets.Vault, u model.Principal, v *RulePackage, sids []uint32, expected int64, updateExceptions bool) error {
	id := v.ID
	if _, e := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, u.TenantID+"/rules/"+id); e != nil {
		return e
	}
	var latest int64
	if e := tx.QueryRow(ctx, `SELECT COALESCE(max(revision),0) FROM rule_packages WHERE tenant_id=$1 AND id=$2`, u.TenantID, id).Scan(&latest); e != nil {
		return e
	}
	if latest != expected {
		return ErrConflict
	}
	var oldText string
	if latest > 0 {
		var oldSource, oldSnapshot *string
		var oldHash string
		if err := tx.QueryRow(ctx, `SELECT generation_id,generation_sid,source_id,source_snapshot_id,rules_text,sha256 FROM rule_packages WHERE tenant_id=$1 AND id=$2 AND revision=$3`,
			u.TenantID, id, latest).Scan(&v.GenerationID, &v.GenerationSID, &oldSource, &oldSnapshot, &oldText, &oldHash); err != nil {
			return err
		}
		// 内置规则与用户规则不能互相覆盖。
		if v.Builtin != (oldText == "") {
			return ErrBuiltinRules
		}
		var err error
		if oldText, _, err = openRuleText(ctx, tx, vault, u.TenantID, oldHash, oldText); err != nil {
			return err
		}
		if v.SourceID == nil {
			v.SourceID, v.SnapshotID = oldSource, oldSnapshot
		} else if (oldSource != nil && *oldSource != *v.SourceID) || v.GenerationID != nil {
			return ErrConflict
		}
	}
	if !updateExceptions {
		frozen, err := preserveRuleExceptions(v.Text, oldText)
		if err != nil {
			return err
		}
		v.Text, v.SHA256 = frozen, control.Digest([]byte(frozen))
		if _, err := control.RulePayload(control.RulePackage{PackageID: id, Revision: latest + 1, EngineVersion: v.EngineVersion, Text: frozen, SHA256: v.SHA256}); err != nil {
			return rulepolicy.ErrPolicy
		}
	}
	seen := map[uint32]bool{}
	for _, sid := range sids {
		if seen[sid] {
			return rulegen.ErrOutput
		}
		seen[sid] = true
		if sid < rulegen.MinSID || sid > rulegen.MaxSID {
			continue
		}
		if _, err := tx.Exec(ctx, `INSERT INTO rule_sid_registry(tenant_id,sid,package_id) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, u.TenantID, sid, id); err != nil {
			return err
		}
		var owner string
		var generation *string
		if err := tx.QueryRow(ctx, `SELECT package_id,generation_id FROM rule_sid_registry WHERE tenant_id=$1 AND sid=$2`, u.TenantID, sid).Scan(&owner, &generation); err != nil {
			return err
		}
		if owner != id {
			return ErrRuleSIDConflict
		}
		if latest == 0 && generation != nil {
			if v.SourceID != nil {
				return ErrRuleSIDConflict
			}
			var valid bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM rule_generation_jobs g,LATERAL jsonb_array_elements(g.candidates) c WHERE g.tenant_id=$1 AND g.id=$2 AND g.created_by=$3 AND g.state='succeeded' AND g.expires_at>now() AND c->>'sid'=$4 AND c->>'sha256'=$5 AND c->>'package_id'=$6)`, u.TenantID, *generation, u.ID, strconv.FormatUint(uint64(sid), 10), v.SHA256, id).Scan(&valid); err != nil {
				return err
			}
			if !valid {
				return ErrRuleSIDConflict
			}
			v.GenerationID, v.GenerationSID = generation, &sid
		}
	}
	v.Revision = latest + 1
	stored := v.Text
	if v.Builtin {
		if err := sealRuleText(ctx, tx, vault, u.TenantID, v.SHA256, v.Text); err != nil {
			return err
		}
		stored = ""
	}
	if e := tx.QueryRow(ctx, `INSERT INTO rule_packages(tenant_id,id,name,revision,engine_version,rules_text,sha256,created_by,generation_id,generation_sid,source_id,source_snapshot_id,rule_count)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING created_at`, u.TenantID, id, v.Name, v.Revision, v.EngineVersion,
		stored, v.SHA256, u.ID, v.GenerationID, v.GenerationSID, v.SourceID, v.SnapshotID, control.RuleCount(v.Text)).Scan(&v.CreatedAt); e != nil {
		return e
	}
	return nil
}

// 常规编辑和上游更新只能沿用当前例外；授权身份及范围只由专门的例外事务写入。
func preserveRuleExceptions(current, previous string) (string, error) {
	base, proposed, err := rulepolicy.Split(current)
	if err != nil {
		return "", err
	}
	_, wanted, err := rulepolicy.Split(previous)
	if err != nil {
		return "", err
	}
	if len(wanted.Entries) == 0 {
		if len(proposed.Entries) != 0 {
			return "", rulepolicy.ErrPolicy
		}
		return current, nil
	}
	frozen, err := rulepolicy.Encode(base, wanted)
	if err != nil || len(proposed.Entries) != 0 && frozen != current || ValidateRules(frozen) != nil {
		return "", rulepolicy.ErrPolicy
	}
	return frozen, nil
}

func (p *Postgres) RulePackages(ctx context.Context, tenant string) ([]RulePackage, error) {
	out := []RulePackage{}
	e := p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		rows, e := tx.Query(ctx, `SELECT DISTINCT ON(id) id,name,revision,engine_version,sha256,created_at,generation_id,generation_sid,source_id,source_snapshot_id,COALESCE(rule_count,0),octet_length(rules_text)=0 FROM rule_packages WHERE tenant_id=$1 ORDER BY id,revision DESC LIMIT 200`, tenant)
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			var v RulePackage
			if e = rows.Scan(&v.ID, &v.Name, &v.Revision, &v.EngineVersion, &v.SHA256, &v.CreatedAt, &v.GenerationID, &v.GenerationSID, &v.SourceID, &v.SnapshotID, &v.Rules, &v.Builtin); e != nil {
				return e
			}
			out = append(out, v)
		}
		return rows.Err()
	})
	return out, e
}

// RulePackage 返回一个修订。内置规则只有名称和数量，Text 为空。
func (p *Postgres) RulePackage(ctx context.Context, tenant, id string, revision int64) (RulePackage, error) {
	var v RulePackage
	e := p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id,name,revision,engine_version,rules_text,sha256,created_at,generation_id,generation_sid,source_id,source_snapshot_id,COALESCE(rule_count,0),octet_length(rules_text)=0 FROM rule_packages WHERE tenant_id=$1 AND id=$2 AND revision=$3`, tenant, id, revision).Scan(&v.ID, &v.Name, &v.Revision, &v.EngineVersion, &v.Text, &v.SHA256, &v.CreatedAt, &v.GenerationID, &v.GenerationSID, &v.SourceID, &v.SnapshotID, &v.Rules, &v.Builtin)
	})
	return v, e
}

// RulePackageText 返回包括内置规则在内的原文，只供平台内部解析，不得直接返回给页面。
func (p *Postgres) RulePackageText(ctx context.Context, tenant, id string, revision int64) (text string, err error) {
	err = p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		var sha string
		if err := tx.QueryRow(ctx, `SELECT rules_text,sha256 FROM rule_packages WHERE tenant_id=$1 AND id=$2 AND revision=$3`, tenant, id, revision).Scan(&text, &sha); err != nil {
			return err
		}
		text, _, err = openRuleText(ctx, tx, p.RuleVault, tenant, sha, text)
		return err
	})
	return text, err
}
