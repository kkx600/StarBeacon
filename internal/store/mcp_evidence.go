package store

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/mcpaccess"
	"github.com/kkx600/StarBeacon/internal/model"
)

// MCPEvidenceOwner 仅供显式证据读取与下载授权使用，设备与其他管理接口继续采用服务身份权限。
func (p *Postgres) MCPEvidenceOwner(ctx context.Context, identity mcpaccess.Identity, scope string) (result model.Principal, err error) {
	if scope != "evidence:read" && scope != "evidence:download" {
		return result, mcpaccess.ErrDenied
	}
	err = p.TenantTx(ctx, identity.Principal.TenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT u.id,u.tenant_id,u.role,u.revision FROM mcp_bindings b
		 JOIN users u ON u.tenant_id=b.tenant_id AND u.id=b.owner_id AND u.active AND u.role='admin'
		 JOIN tenants t ON t.id=u.tenant_id AND t.active
		 WHERE b.tenant_id=$1 AND b.id=$2 AND b.owner_id=$3 AND b.revision=$4 AND b.enabled
		 AND b.expires_at>now() AND $5=ANY(b.scopes)`, identity.Principal.TenantID, identity.Binding.ID, identity.Principal.ID,
			identity.Binding.Revision, scope).Scan(&result.ID, &result.TenantID, &result.Role, &result.CredentialRevision)
	})
	return result, err
}
