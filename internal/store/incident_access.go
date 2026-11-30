package store

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/model"
)

// 使用受限函数在本事务内核对并锁定权限快照，运行角色无需用户表写权限。
func lockIncidentUser(ctx context.Context, tx pgx.Tx, tenant, id, role string, revision int64) error {
	var actor string
	return tx.QueryRow(ctx, `SELECT access.id FROM public.lock_incident_user($1,$2,$3) AS access(id)
		WHERE current_setting('starbeacon.tenant_id',true)=$4 AND access.id IS NOT NULL`, id, role, revision, tenant).Scan(&actor)
}

func incidentActor(ctx context.Context, tx pgx.Tx, user model.Principal) error {
	return lockIncidentUser(ctx, tx, user.TenantID, user.ID, user.Role, user.CredentialRevision)
}
