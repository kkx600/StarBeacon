package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/governance"
	"github.com/kkx600/StarBeacon/internal/model"
)

type FederationLink struct {
	UserID   string `json:"user_id"`
	Issuer   string `json:"issuer"`
	Subject  string `json:"subject"`
	Enabled  bool   `json:"enabled"`
	Revision int64  `json:"revision"`
}

type FederationGroup struct {
	Group    string `json:"group"`
	RoleID   string `json:"role_id"`
	Priority int    `json:"priority"`
	Enabled  bool   `json:"enabled"`
	Revision int64  `json:"revision"`
}

type FederationDirectory struct {
	Links  []FederationLink  `json:"links"`
	Groups []FederationGroup `json:"groups"`
}

func (p *Postgres) FederationDirectory(ctx context.Context, actor model.Principal) (FederationDirectory, error) {
	var out FederationDirectory
	err := p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, actor, true, governance.ErrDenied); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT user_id,issuer,subject,enabled,revision FROM governance_identity_links WHERE tenant_id=$1 ORDER BY user_id LIMIT 500`, actor.TenantID)
		if err != nil {
			return err
		}
		out.Links, err = pgx.CollectRows(rows, pgx.RowToStructByPos[FederationLink])
		if err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT group_path,role_id,priority,enabled,revision FROM governance_group_mappings WHERE tenant_id=$1 ORDER BY priority,group_path LIMIT 100`, actor.TenantID)
		if err != nil {
			return err
		}
		out.Groups, err = pgx.CollectRows(rows, pgx.RowToStructByPos[FederationGroup])
		return err
	})
	return out, err
}

func (p *Postgres) SaveFederationLink(ctx context.Context, actor model.Principal, input governance.FederationLink) error {
	if !contract.ValidID(input.UserID) || input.UserID == actor.ID || !governance.ValidText(input.Issuer, 512) ||
		!governance.ValidText(input.Subject, 255) || input.ExpectedRevision < 0 {
		return governance.ErrInput
	}
	return p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := governanceLock(ctx, tx, actor.TenantID); err != nil {
			return err
		}
		if err := configurationActor(ctx, tx, actor, true, governance.ErrDenied); err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE tenant_id=$1 AND id=$2)`, actor.TenantID, input.UserID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return governance.ErrMissing
		}
		var count int64
		var err error
		if input.ExpectedRevision == 0 {
			tag, err := tx.Exec(ctx, `INSERT INTO governance_identity_links(tenant_id,user_id,issuer,subject,enabled)
			 VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`, actor.TenantID, input.UserID, input.Issuer, input.Subject, input.Enabled)
			count = tag.RowsAffected()
			if err != nil {
				return err
			}
		} else {
			tag, update := tx.Exec(ctx, `UPDATE governance_identity_links SET issuer=$3,subject=$4,enabled=$5,revision=revision+1
			 WHERE tenant_id=$1 AND user_id=$2 AND revision=$6`, actor.TenantID, input.UserID, input.Issuer, input.Subject, input.Enabled, input.ExpectedRevision)
			count, err = tag.RowsAffected(), userWriteError(update)
		}
		if err != nil {
			return err
		}
		if count != 1 {
			return ErrConflict
		}
		viewer, _ := governance.Builtin(governance.Viewer)
		if err := setGovernanceRole(ctx, tx, input.UserID, viewer, true, nil, true); err != nil {
			return err
		}
		return insertOperationAudit(ctx, tx, actor, "governance.oidc.link", input.UserID, model.RequestMetadataFrom(ctx).RequestID)
	})
}

func (p *Postgres) SaveFederationGroup(ctx context.Context, actor model.Principal, input governance.GroupMapping) error {
	if !governance.ValidText(input.Group, 256) || !strings.HasPrefix(input.Group, "/") || !contract.ValidID(input.RoleID) ||
		input.Priority < 1 || input.Priority > 1000 || input.ExpectedRevision < 0 {
		return governance.ErrInput
	}
	return p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := governanceLock(ctx, tx, actor.TenantID); err != nil {
			return err
		}
		if err := configurationActor(ctx, tx, actor, true, governance.ErrDenied); err != nil {
			return err
		}
		role, err := tenantRole(ctx, tx, actor.TenantID, input.RoleID)
		if err != nil {
			return err
		}
		if input.Enabled && !role.Enabled {
			return governance.ErrInput
		}
		var count int64
		if input.ExpectedRevision == 0 {
			tag, err := tx.Exec(ctx, `INSERT INTO governance_group_mappings(tenant_id,group_path,role_id,priority,enabled)
			 SELECT $1,$2,$3,$4,$5 WHERE (SELECT count(*) FROM governance_group_mappings WHERE tenant_id=$1)<100
			 ON CONFLICT DO NOTHING`, actor.TenantID, input.Group, input.RoleID, input.Priority, input.Enabled)
			if err != nil {
				return err
			}
			count = tag.RowsAffected()
		} else {
			tag, err := tx.Exec(ctx, `UPDATE governance_group_mappings SET role_id=$3,priority=$4,enabled=$5,revision=revision+1
			 WHERE tenant_id=$1 AND group_path=$2 AND revision=$6`,
				actor.TenantID, input.Group, input.RoleID, input.Priority, input.Enabled, input.ExpectedRevision)
			if err != nil {
				return err
			}
			count = tag.RowsAffected()
		}
		if count != 1 {
			return ErrConflict
		}
		if err := expireFederatedTx(ctx, tx, actor.TenantID, true); err != nil {
			return err
		}
		return insertOperationAuditReason(ctx, tx, actor, "governance.oidc.group", input.RoleID, model.RequestMetadataFrom(ctx).RequestID, input.Group)
	})
}

func expireFederatedTx(ctx context.Context, tx pgx.Tx, tenant string, all bool) error {
	rows, err := tx.Query(ctx, `SELECT id FROM users WHERE tenant_id=$1 AND federated AND federated_until IS NOT NULL
	 AND ($2 OR federated_until<=now()) ORDER BY id`, tenant, all)
	if err != nil {
		return err
	}
	users, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	role, _ := governance.Builtin(governance.Viewer)
	for _, id := range users {
		if err := setGovernanceRole(ctx, tx, id, role, true, nil, true); err != nil {
			return err
		}
	}
	return nil
}

func (p *Postgres) ExpireFederated(ctx context.Context, tenant string) error {
	return p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		if err := governanceLock(ctx, tx, tenant); err != nil {
			return err
		}
		return expireFederatedTx(ctx, tx, tenant, false)
	})
}

func federatedLoginAudit(ctx context.Context, tx pgx.Tx, tenant, username, phase string, success, mfa bool) error {
	meta := model.RequestMetadataFrom(ctx)
	_, err := tx.Exec(ctx, `INSERT INTO login_audits(tenant_id,username,success,source_ip,user_agent,request_id,phase,mfa_verified,expires_at)
	 VALUES($1,$2,$3,$4,$5,$6,$7,$8,now()+make_interval(days=>COALESCE((SELECT days FROM retention_policies WHERE tenant_id=$1 AND category='logins'),180)))`,
		tenant, username, success, meta.SourceIP, meta.UserAgent, meta.RequestID, phase, mfa)
	return err
}

func (p *Postgres) AuditFederatedFailure(ctx context.Context, tenant string) error {
	return p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		return federatedLoginAudit(ctx, tx, tenant, "统一身份", "oidc_verification", false, false)
	})
}

// FederatedLogin 只接收上层已核对过签名、认证强度与绑定的 OIDC 声明。
func (p *Postgres) FederatedLogin(ctx context.Context, tenant, issuer, subject string, groups []string) (string, time.Time, error) {
	if !contract.ValidID(tenant) || !governance.ValidText(issuer, 512) || !governance.ValidText(subject, 255) || len(groups) > 128 {
		return "", time.Time{}, governance.ErrInput
	}
	token := Token()
	until := time.Now().UTC().Add(30 * time.Minute)
	allowed := false
	err := p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		if err := governanceLock(ctx, tx, tenant); err != nil {
			return err
		}
		var id, username string
		err := tx.QueryRow(ctx, `SELECT u.id,u.username FROM governance_identity_links i
		 JOIN users u ON u.tenant_id=i.tenant_id AND u.id=i.user_id JOIN tenants t ON t.id=i.tenant_id
		 WHERE i.tenant_id=$1 AND i.issuer=$2 AND i.subject=$3 AND i.enabled AND u.federated AND u.active AND t.active`,
			tenant, issuer, subject).Scan(&id, &username)
		if errors.Is(err, pgx.ErrNoRows) {
			return federatedLoginAudit(ctx, tx, tenant, "统一身份", "oidc_binding", false, true)
		}
		if err != nil {
			return err
		}
		var roleID string
		err = tx.QueryRow(ctx, `SELECT role_id FROM governance_group_mappings m
		 WHERE m.tenant_id=$1 AND m.enabled AND m.group_path=ANY($2::text[])
		 AND (m.role_id IN('admin','security_operator','auditor','viewer') OR EXISTS(
		 SELECT 1 FROM governance_roles r WHERE r.tenant_id=$1 AND r.id=m.role_id AND r.enabled))
		 ORDER BY m.priority,m.group_path LIMIT 1`, tenant, groups).Scan(&roleID)
		if errors.Is(err, pgx.ErrNoRows) {
			viewer, _ := governance.Builtin(governance.Viewer)
			if err := setGovernanceRole(ctx, tx, id, viewer, true, nil, true); err != nil {
				return err
			}
			return federatedLoginAudit(ctx, tx, tenant, username, "oidc_group", false, true)
		}
		if err != nil {
			return err
		}
		role, err := tenantRole(ctx, tx, tenant, roleID)
		if err != nil {
			return err
		}
		if err := setGovernanceRole(ctx, tx, id, role, true, &until, false); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO sessions(token_hash,user_id,csrf_token,expires_at) VALUES($1,$2,$3,$4)`, Hash(token), id, Token(), until); err != nil {
			return err
		}
		if err := federatedLoginAudit(ctx, tx, tenant, username, "oidc_verification", true, true); err != nil {
			return err
		}
		allowed = true
		return nil
	})
	if err != nil {
		return "", time.Time{}, err
	}
	if !allowed {
		return "", time.Time{}, governance.ErrDenied
	}
	return token, until, nil
}
