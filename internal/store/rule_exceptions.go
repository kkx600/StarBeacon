package store

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/inventory"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/rulegen"
	"github.com/kkx600/StarBeacon/internal/rulepolicy"
)

type RuleExceptionDraft struct {
	Revision   int64                 `json:"revision"`
	Policy     rulepolicy.Policy     `json:"policy"`
	Compiled   string                `json:"compiled"`
	NextExpiry *time.Time            `json:"next_expiry,omitempty"`
	Domains    []RuleExceptionDomain `json:"domains,omitempty"`
}

type RuleExceptionDomain struct {
	NetworkDomain string `json:"network_domain"`
	RangeCount    int    `json:"range_count"`
	Compiled      string `json:"compiled"`
}

func ruleExceptionDraft(text string, revision int64, now time.Time) (RuleExceptionDraft, error) {
	_, policy, err := rulepolicy.Split(text)
	if err != nil {
		return RuleExceptionDraft{}, err
	}
	if policy.Entries == nil {
		policy.Entries = []rulepolicy.Entry{}
	}
	compiled, deadline, err := rulepolicy.Render(policy, nil, now)
	out := RuleExceptionDraft{Revision: revision, Policy: policy, Compiled: string(compiled), NextExpiry: deadline}
	domains := map[string]int{}
	for _, entry := range policy.Entries {
		if entry.Scope == nil || !entry.ExpiresAt.After(now) {
			continue
		}
		if out.NextExpiry == nil || entry.ExpiresAt.Before(*out.NextExpiry) {
			due := entry.ExpiresAt
			out.NextExpiry = &due
		}
		for domain, ranges := range entry.Scope.Networks {
			domains[domain] += len(ranges)
		}
	}
	for domain, count := range domains {
		target, err := policy.DomainPreview(domain, now)
		if err != nil {
			return out, err
		}
		out.Domains = append(out.Domains, RuleExceptionDomain{NetworkDomain: domain, RangeCount: count, Compiled: string(target)})
	}
	sort.Slice(out.Domains, func(i, j int) bool { return out.Domains[i].NetworkDomain < out.Domains[j].NetworkDomain })
	return out, err
}

func (p *Postgres) RuleExceptions(ctx context.Context, user model.Principal, id string) (out RuleExceptionDraft, err error) {
	err = p.TenantTx(ctx, user.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, user, true, model.ErrUnauthenticated); err != nil {
			return err
		}
		var text, sha string
		var revision int64
		if err := tx.QueryRow(ctx, `SELECT rules_text,sha256,revision FROM rule_packages WHERE tenant_id=$1 AND id=$2 ORDER BY revision DESC LIMIT 1`, user.TenantID, id).Scan(&text, &sha, &revision); err != nil {
			return err
		}
		if text, _, err = openRuleText(ctx, tx, p.RuleVault, user.TenantID, sha, text); err != nil {
			return err
		}
		out, err = ruleExceptionDraft(text, revision, time.Now().UTC())
		return err
	})
	return out, err
}

func (p *Postgres) SaveRuleExceptions(ctx context.Context, user model.Principal, id string, revision int64, entries []rulepolicy.Entry, request string) (out RuleExceptionDraft, err error) {
	err = p.TenantTx(ctx, user.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, user, true, model.ErrUnauthenticated); err != nil {
			return err
		}
		if revision < 1 || entries == nil || len(entries) > rulepolicy.MaxEntries {
			return rulepolicy.ErrPolicy
		}
		v := RulePackage{ID: id}
		if err := tx.QueryRow(ctx, `SELECT name, rules_text, sha256, engine_version FROM rule_packages
		 WHERE tenant_id=$1 AND id=$2 AND revision=$3`, user.TenantID, id, revision).Scan(&v.Name, &v.Text, &v.SHA256, &v.EngineVersion); err != nil {
			return err
		}
		var err error
		if v.Text, v.Builtin, err = openRuleText(ctx, tx, p.RuleVault, user.TenantID, v.SHA256, v.Text); err != nil {
			return err
		}
		base, _, err := rulepolicy.Split(v.Text)
		if err != nil {
			return err
		}
		v.Text = base
		now := time.Now().UTC()
		if len(entries) > 0 {
			frozen, err := freezeRuleExceptionEntries(ctx, tx, user.TenantID, entries)
			if err != nil {
				return err
			}
			v.Text, err = rulepolicy.Encode(base, rulepolicy.Policy{Author: user.ID, RegisteredAt: now, Entries: frozen})
			if err != nil {
				return err
			}
		}
		if err := ValidateRules(v.Text); err != nil {
			return rulepolicy.ErrPolicy
		}
		v.SHA256 = control.Digest([]byte(v.Text))
		if _, err := control.RulePayload(control.RulePackage{PackageID: id, Revision: revision + 1, EngineVersion: v.EngineVersion, Text: v.Text, SHA256: v.SHA256}); err != nil {
			return rulepolicy.ErrPolicy
		}
		sids, err := rulegen.RuleSIDs(base)
		if err != nil {
			return err
		}
		if err := saveRulePackageRevision(ctx, tx, p.RuleVault, user, &v, sids, revision, true); err != nil {
			return err
		}
		out, err = ruleExceptionDraft(v.Text, v.Revision, now)
		if err != nil {
			return err
		}
		return insertOperationAudit(ctx, tx, user, "rule.exception.save", id, request)
	})
	return out, err
}

func freezeRuleExceptionEntries(ctx context.Context, tx pgx.Tx, tenant string, entries []rulepolicy.Entry) ([]rulepolicy.Entry, error) {
	result := make([]rulepolicy.Entry, len(entries))
	for i, entry := range entries {
		if entry.Scope != nil {
			scope := *entry.Scope
			if !scope.Valid() || len(scope.Networks) != 0 || entry.Kind != "suppress" {
				return nil, rulepolicy.ErrPolicy
			}
			var err error
			scope.Networks, err = ruleExceptionNetworks(ctx, tx, tenant, scope, entry.Ranges)
			if err != nil {
				return nil, err
			}
			entry.Scope, entry.Ranges = &scope, nil
		}
		result[i] = entry
	}
	return result, nil
}

// 复用资产目录的成员条件。冻结值只来自当前租户，地址按观测网络域分别保存。
func ruleExceptionNetworks(ctx context.Context, tx pgx.Tx, tenant string, scope rulepolicy.Scope, ranges []string) (map[string][]string, error) {
	if len(ranges) != 0 {
		if scope.Kind != "network_domain" {
			return nil, rulepolicy.ErrPolicy
		}
		return map[string][]string{scope.ID: ranges}, nil
	}
	var groupID string
	var rule inventory.GroupRule
	switch scope.Kind {
	case "network_domain":
		rule.NetworkDomain = scope.ID
	case "organization", "asset_group":
		kind := "organizations"
		if scope.Kind == "asset_group" {
			kind = "groups"
		}
		var raw []byte
		err := tx.QueryRow(ctx, `SELECT data FROM inventory_objects WHERE tenant_id=$1 AND kind=$2 AND id=$3 AND active FOR SHARE`, tenant, kind, scope.ID).Scan(&raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, rulepolicy.ErrPolicy
		}
		if err != nil {
			return nil, err
		}
		if kind == "organizations" {
			rule.OrganizationID = scope.ID
		} else {
			var group inventory.Group
			if err := json.Unmarshal(raw, &group); err != nil {
				return nil, err
			}
			if group.Rule == nil {
				groupID = scope.ID
			} else {
				rule = *group.Rule
				if err := rule.Normalize(); err != nil {
					return nil, err
				}
			}
		}
	}
	args := append(membershipArgs(tenant, nil, "", groupID, rule), rulepolicy.MaxScopeRanges+1)
	rows, err := tx.Query(ctx, `SELECT DISTINCT a.data->>'network_domain' AS domain,p.ip FROM(SELECT data`+matchMembership+`) a
	 CROSS JOIN LATERAL jsonb_array_elements(a.data->'interfaces') i
	 CROSS JOIN LATERAL jsonb_array_elements_text(i->'ips') p(ip) ORDER BY domain,p.ip LIMIT $11`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	networks := map[string][]string{}
	for count := 1; rows.Next(); count++ {
		var domain, address string
		if err := rows.Scan(&domain, &address); err != nil {
			return nil, err
		}
		ip, err := netip.ParseAddr(address)
		if err != nil || count > rulepolicy.MaxScopeRanges || len(networks[domain]) >= rulepolicy.MaxRanges {
			return nil, rulepolicy.ErrPolicy
		}
		ip = ip.Unmap()
		networks[domain] = append(networks[domain], netip.PrefixFrom(ip, ip.BitLen()).String())
	}
	return networks, rows.Err()
}
