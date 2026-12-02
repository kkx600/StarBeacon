package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
)

type OperationalStep struct {
	Kind      string    `json:"kind"`
	Reference string    `json:"reference"`
	RequestID string    `json:"request_id,omitempty"`
	State     string    `json:"state"`
	At        time.Time `json:"at"`
}

type OperationalTrace struct {
	Reference string            `json:"reference"`
	Steps     []OperationalStep `json:"steps"`
	Truncated bool              `json:"truncated"`
}

// OperationalTrace 沿用已持久化的请求和业务编号串联各自的事实时间与状态。
func (p *Postgres) OperationalTrace(ctx context.Context, actor model.Principal, reference string) (OperationalTrace, error) {
	out := OperationalTrace{Reference: reference, Steps: []OperationalStep{}}
	if !contract.ValidID(reference) {
		return out, ErrPipelineQuery
	}
	err := p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, actor, true, model.ErrUnauthenticated); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `WITH audit AS MATERIALIZED (
		  SELECT action,object_id,request_id,created_at,id FROM operation_audits
		  WHERE tenant_id=$1 AND expires_at>now() AND (request_id=$2 OR object_id=$2) ORDER BY created_at DESC,id DESC LIMIT 101
		 ), refs AS (SELECT $2::text AS id UNION SELECT object_id FROM audit),
		 pipeline AS MATERIALIZED (SELECT event_id,batch_id,ingress_at,written_at,searchable_at,first_failure_at FROM alert_pipeline_samples WHERE tenant_id=$1 AND event_id IN(SELECT id FROM refs) AND expires_at>now()),
		 batches AS MATERIALIZED (
		  SELECT id FROM notification_batches WHERE tenant_id=$1 AND expires_at>now()
		    AND (id IN(SELECT id FROM refs) OR upstream_batch_id IN(SELECT id FROM refs UNION SELECT batch_id FROM pipeline)
		         OR message->'alerts' @> jsonb_build_array(jsonb_build_object('id',$2::text)))
		  ORDER BY created_at DESC,id DESC LIMIT 101
		 ), steps(kind,ref,request,state,at) AS (
		  SELECT 'audit',object_id,request_id,action,created_at FROM audit
		  UNION ALL SELECT 'analysis',id,'',state,COALESCE(finished_at,started_at,created_at) FROM analysis_jobs WHERE tenant_id=$1 AND id IN(SELECT id FROM refs) AND expires_at>now()
		  UNION ALL SELECT 'triage',id,'',state,COALESCE(finished_at,started_at,created_at) FROM alert_triage_jobs WHERE tenant_id=$1 AND (id IN(SELECT id FROM refs) OR event_id=$2) AND expires_at>now()
		  UNION ALL SELECT 'rules',id,'',state,COALESCE(finished_at,started_at,created_at) FROM rule_generation_jobs WHERE tenant_id=$1 AND id IN(SELECT id FROM refs) AND expires_at>now()
		  UNION ALL SELECT 'plugin',id,'',state,COALESCE(finished_at,created_at) FROM response_plugin_generations WHERE tenant_id=$1 AND id IN(SELECT id FROM refs) AND expires_at>now()
		  UNION ALL SELECT 'connector',id,'',state,updated_at FROM sensor_tasks WHERE tenant_id=$1 AND id IN(SELECT id FROM refs) AND retain_until>now()
		  UNION ALL SELECT 'notification',id,'',state,updated_at FROM notification_deliveries WHERE tenant_id=$1 AND (id=$2 OR batch_id IN(SELECT id FROM batches)) AND expires_at>now()
		  UNION ALL SELECT stage,event_id,'','',stamp FROM pipeline CROSS JOIN LATERAL (VALUES
		    ('ingress',ingress_at),('index',written_at),('search',searchable_at),('first_failure',first_failure_at)) p(stage,stamp) WHERE stamp IS NOT NULL
		 ) SELECT kind,ref,request,state,at FROM steps ORDER BY at DESC,kind,ref,request,state LIMIT 101`, actor.TenantID, reference)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var step OperationalStep
			if err := rows.Scan(&step.Kind, &step.Reference, &step.RequestID, &step.State, &step.At); err != nil {
				return err
			}
			out.Steps = append(out.Steps, step)
		}
		return rows.Err()
	})
	if out.Truncated = len(out.Steps) > 100; out.Truncated {
		out.Steps = out.Steps[:100]
	}
	return out, err
}
