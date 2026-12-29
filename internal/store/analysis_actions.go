package store

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/assistant"
	"github.com/kkx600/StarBeacon/internal/model"
)

func executedActions(ctx context.Context, tx pgx.Tx, tenant string, jobs []*assistant.Job) error {
	byID := map[string]*assistant.Job{}
	var ids []string
	for _, job := range jobs {
		if job.Answer != nil && len(job.Answer.Actions) > 0 {
			byID[job.ID] = job
			ids = append(ids, job.ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT job_id,ordinal,kind,object_id,created_at FROM analysis_actions WHERE tenant_id=$1 AND job_id=ANY($2) ORDER BY job_id,ordinal`, tenant, ids)
	if err != nil {
		return err
	}
	var id string
	var item assistant.ActionResult
	_, err = pgx.ForEachRow(rows, []any{&id, &item.Ordinal, &item.Kind, &item.Object, &item.At}, func() error {
		byID[id].Executed = append(byID[id].Executed, item)
		return nil
	})
	return err
}

// RecordAnalysisAction 登记一条已经执行的操作建议。重复提交返回首次的结果。
func (p *Postgres) RecordAnalysisAction(ctx context.Context, u model.Principal, job string, ordinal int, kind, object string) (assistant.ActionResult, error) {
	out := assistant.ActionResult{Ordinal: ordinal}
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		added, err := tx.Exec(ctx, `INSERT INTO analysis_actions(tenant_id,job_id,ordinal,kind,object_id,actor_id) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`,
			u.TenantID, job, ordinal, kind, object, u.ID)
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT kind,object_id,created_at FROM analysis_actions WHERE tenant_id=$1 AND job_id=$2 AND ordinal=$3`,
			u.TenantID, job, ordinal).Scan(&out.Kind, &out.Object, &out.At); err != nil || added.RowsAffected() == 0 {
			return err
		}
		return insertOperationAudit(ctx, tx, u, "analysis.action.execute", object, model.RequestMetadataFrom(ctx).RequestID)
	})
	return out, err
}
