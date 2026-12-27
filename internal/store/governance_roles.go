package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/governance"
	"github.com/kkx600/StarBeacon/internal/model"
)

const governanceRoleColumns = "id,name,revision,enabled,permissions,asset_group_id"

func governanceRole(row pgx.Row) (governance.Role, error) {
	var role governance.Role
	err := row.Scan(&role.ID, &role.Name, &role.Revision, &role.Enabled, &role.Permissions, &role.AssetGroup)
	return role, err
}

func tenantRole(ctx context.Context, tx pgx.Tx, tenant, id string) (governance.Role, error) {
	if role, ok := governance.Builtin(id); ok {
		return role, nil
	}
	return governanceRole(tx.QueryRow(ctx, `SELECT `+governanceRoleColumns+` FROM governance_roles WHERE tenant_id=$1 AND id=$2`, tenant, id))
}

func (p *Postgres) resolveAccess(ctx context.Context, principal *model.Principal) error {
	if principal.GovernanceRole == "" {
		return nil
	}
	if role, ok := governance.Builtin(principal.GovernanceRole); ok {
		principal.Access = &role.AccessProfile
		return nil
	}
	return p.TenantTx(ctx, principal.TenantID, func(tx pgx.Tx) error {
		role, err := tenantRole(ctx, tx, principal.TenantID, principal.GovernanceRole)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && !role.Enabled {
			principal.Access = &model.AccessProfile{Permissions: []string{}}
			return nil
		}
		if err == nil {
			principal.Access = &role.AccessProfile
		}
		return err
	})
}

func governanceLock(ctx context.Context, tx pgx.Tx, tenant string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, tenant+"/users")
	return err
}

func setGovernanceRole(ctx context.Context, tx pgx.Tx, id string, role governance.Role, federated bool, until *time.Time, refresh bool) error {
	var updated bool
	err := tx.QueryRow(ctx, `SELECT public.project_governance_user($1,$2,$3,$4,$5,$6,$7,$8)`,
		id, role.ID, role.ID == governance.Administrator && role.Enabled,
		role.Grants(model.DecisionAccess), role.Grants(model.IncidentAccess), federated, until, refresh).Scan(&updated)
	if err == nil && !updated {
		return governance.ErrDenied
	}
	return userWriteError(err)
}

type GovernanceMember struct {
	ID        string `json:"id"`
	Username  string `json:"username"`
	RoleID    string `json:"role_id"`
	Active    bool   `json:"active"`
	Federated bool   `json:"federated"`
	Revision  int64  `json:"revision"`
}

type GovernanceRoles struct {
	Roles   []governance.Role  `json:"roles"`
	Members []GovernanceMember `json:"members"`
}

func (p *Postgres) GovernanceRoles(ctx context.Context, actor model.Principal) (GovernanceRoles, error) {
	result := GovernanceRoles{Roles: governance.Builtins(), Members: []GovernanceMember{}}
	err := p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, actor, true, governance.ErrDenied); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+governanceRoleColumns+` FROM governance_roles WHERE tenant_id=$1 ORDER BY name,id LIMIT 100`, actor.TenantID)
		if err != nil {
			return err
		}
		roles, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (governance.Role, error) {
			return governanceRole(row)
		})
		if err != nil {
			return err
		}
		result.Roles = append(result.Roles, roles...)
		rows, err = tx.Query(ctx, `SELECT id,username,COALESCE(NULLIF(governance_role,''),role),active,federated,revision FROM users WHERE tenant_id=$1 ORDER BY username,id LIMIT 500`, actor.TenantID)
		if err != nil {
			return err
		}
		result.Members, err = pgx.CollectRows(rows, pgx.RowToStructByPos[GovernanceMember])
		return err
	})
	return result, err
}

func (p *Postgres) SaveGovernanceRole(ctx context.Context, actor model.Principal, input governance.RoleChange) (governance.Role, error) {
	var out governance.Role
	if err := input.Validate(); err != nil {
		return out, err
	}
	err := p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := governanceLock(ctx, tx, actor.TenantID); err != nil {
			return err
		}
		if err := configurationActor(ctx, tx, actor, true, governance.ErrDenied); err != nil {
			return err
		}
		if input.AssetGroup != "" {
			var active bool
			if err := tx.QueryRow(ctx, `SELECT active AND NOT(data ? 'rule') FROM inventory_objects WHERE tenant_id=$1 AND kind='groups' AND id=$2`,
				actor.TenantID, input.AssetGroup).Scan(&active); err != nil {
				return err
			}
			if !active {
				return governance.Invalid("所选资产组已停用，或不是静态资产组")
			}
		}
		var err error
		if input.ExpectedRevision == 0 {
			out, err = governanceRole(tx.QueryRow(ctx, `INSERT INTO governance_roles(tenant_id,id,name,enabled,permissions,asset_group_id)
			 SELECT $1,$2,$3,$4,$5,$6 WHERE (SELECT count(*) FROM governance_roles WHERE tenant_id=$1)<100
			 ON CONFLICT(tenant_id,id) DO NOTHING RETURNING `+governanceRoleColumns,
				actor.TenantID, input.ID, input.Name, input.Enabled, input.Permissions, input.AssetGroup))
		} else {
			out, err = governanceRole(tx.QueryRow(ctx, `UPDATE governance_roles SET name=$3,enabled=$4,permissions=$5,asset_group_id=$6,revision=revision+1
			 WHERE tenant_id=$1 AND id=$2 AND revision=$7 RETURNING `+governanceRoleColumns,
				actor.TenantID, input.ID, input.Name, input.Enabled, input.Permissions, input.AssetGroup, input.ExpectedRevision))
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		type member struct {
			id        string
			federated bool
			until     *time.Time
		}
		rows, err := tx.Query(ctx, `SELECT id,federated,federated_until FROM users WHERE tenant_id=$1 AND governance_role=$2`, actor.TenantID, input.ID)
		if err != nil {
			return err
		}
		members, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (member, error) {
			var m member
			err := row.Scan(&m.id, &m.federated, &m.until)
			return m, err
		})
		if err != nil {
			return err
		}
		now := time.Now()
		for _, m := range members {
			role := out
			if m.federated && (m.until == nil || !m.until.After(now) || !out.Enabled) {
				m.until, role.Enabled = nil, false
			}
			if err := setGovernanceRole(ctx, tx, m.id, role, m.federated, m.until, true); err != nil {
				return err
			}
		}
		return insertOperationAudit(ctx, tx, actor, "governance.role.save", out.ID, model.RequestMetadataFrom(ctx).RequestID)
	})
	return out, err
}

func (p *Postgres) AssignGovernanceRole(ctx context.Context, actor model.Principal, input governance.Assignment) error {
	if !contract.ValidID(input.UserID) || !contract.ValidID(input.RoleID) || input.ExpectedRevision < 1 {
		return governance.ErrInput
	}
	if input.UserID == actor.ID && input.RoleID != governance.Administrator {
		return governance.ErrDenied
	}
	return p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := governanceLock(ctx, tx, actor.TenantID); err != nil {
			return err
		}
		if err := configurationActor(ctx, tx, actor, true, governance.ErrDenied); err != nil {
			return err
		}
		var current int64
		var federated bool
		if err := tx.QueryRow(ctx, `SELECT revision,federated FROM users WHERE tenant_id=$1 AND id=$2`, actor.TenantID, input.UserID).Scan(&current, &federated); err != nil {
			return err
		}
		if current != input.ExpectedRevision || federated {
			return ErrConflict
		}
		role, err := tenantRole(ctx, tx, actor.TenantID, input.RoleID)
		if err != nil {
			return err
		}
		if !role.Enabled {
			return governance.ErrInput
		}
		if err := setGovernanceRole(ctx, tx, input.UserID, role, false, nil, false); err != nil {
			return err
		}
		return insertOperationAuditReason(ctx, tx, actor, "governance.role.assign", input.UserID, model.RequestMetadataFrom(ctx).RequestID, input.RoleID)
	})
}
