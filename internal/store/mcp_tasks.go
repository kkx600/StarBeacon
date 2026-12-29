package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/mcpaccess"
)

// MCPTask 把服务身份提交的任务对应到平台作业。Object 为空表示提交还没有完成。
type MCPTask struct {
	ID, Kind, Object string
}

// ReserveMCPTask 占用一次当天的任务次数。相同请求键返回原任务，输入不同则拒绝。
func (p *Postgres) ReserveMCPTask(ctx context.Context, i mcpaccess.Identity, kind, key, input string) (MCPTask, error) {
	var out MCPTask
	err := p.TenantTx(ctx, i.Principal.TenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, i.Principal.TenantID+"/mcp-tasks/"+i.Binding.ID); err != nil {
			return err
		}
		var prior string
		err := tx.QueryRow(ctx, `SELECT id,kind,object_id,input_hash FROM mcp_tasks WHERE tenant_id=$1 AND binding_id=$2 AND key_hash=$3 AND expires_at>now()`,
			i.Principal.TenantID, i.Binding.ID, Hash(key)).Scan(&out.ID, &out.Kind, &out.Object, &prior)
		if err == nil {
			if prior != input || out.Kind != kind {
				return ErrConflict
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var used int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM mcp_tasks WHERE tenant_id=$1 AND binding_id=$2 AND created_at>=date_trunc('day',now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'`,
			i.Principal.TenantID, i.Binding.ID).Scan(&used); err != nil {
			return err
		}
		if used >= i.Binding.DailyTasks {
			return mcpaccess.Problem("今天的任务次数已经用完，UTC 零点后恢复，或请管理员调整服务身份的每日次数")
		}
		out = MCPTask{ID: RandomID("mcptask_"), Kind: kind}
		_, err = tx.Exec(ctx, `INSERT INTO mcp_tasks(tenant_id,id,binding_id,kind,key_hash,input_hash,owner_id,expires_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,now()+make_interval(days=>COALESCE((SELECT days FROM retention_policies WHERE tenant_id=$1 AND category='models'),180)))`,
			i.Principal.TenantID, out.ID, i.Binding.ID, kind, Hash(key), input, i.Owner.ID)
		return err
	})
	return out, err
}

// SettleMCPTask 登记平台作业编号。object 为空表示没有提交成功，退回占用的次数。
func (p *Postgres) SettleMCPTask(ctx context.Context, tenant, id, object string) error {
	return p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		if object == "" {
			_, err := tx.Exec(ctx, `DELETE FROM mcp_tasks WHERE tenant_id=$1 AND id=$2 AND object_id=''`, tenant, id)
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE mcp_tasks SET object_id=$3 WHERE tenant_id=$1 AND id=$2`, tenant, id, object)
		return err
	})
}

// MCPTask 只返回当前服务身份提交的任务。
func (p *Postgres) MCPTask(ctx context.Context, i mcpaccess.Identity, id string) (MCPTask, error) {
	out := MCPTask{ID: id}
	err := p.TenantTx(ctx, i.Principal.TenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT kind,object_id FROM mcp_tasks WHERE tenant_id=$1 AND binding_id=$2 AND id=$3 AND owner_id=$4 AND object_id<>'' AND expires_at>now()`,
			i.Principal.TenantID, i.Binding.ID, id, i.Owner.ID).Scan(&out.Kind, &out.Object)
	})
	return out, err
}
