package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/model"
)

type WorkHealth struct {
	Waiting   int64      `json:"waiting"`
	Running   int64      `json:"running"`
	Succeeded int64      `json:"succeeded"`
	Failed    int64      `json:"failed"`
	Uncertain int64      `json:"uncertain"`
	Oldest    *time.Time `json:"oldest_waiting_at"`
}

type BusinessHealth struct {
	ObservedAt     time.Time  `json:"observed_at"`
	WindowStart    time.Time  `json:"window_start"`
	EnabledModels  int64      `json:"enabled_models"`
	Models         WorkHealth `json:"models"`
	Notifications  WorkHealth `json:"notifications"`
	ConnectorReady int64      `json:"connector_ready"`
	ConnectorIssue int64      `json:"connector_issue"`
}

// BusinessHealth 汇总当前租户的业务回执，不探测设备、不发起模型请求。
func (p *Postgres) BusinessHealth(ctx context.Context, actor model.Principal) (BusinessHealth, error) {
	var out BusinessHealth
	err := p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, actor, true, model.ErrUnauthenticated); err != nil {
			return err
		}
		// 正在发送的投递半分钟内就会有结果，必然在最近更新的范围内。
		return tx.QueryRow(ctx, `WITH observed AS (SELECT now() AS ending,now()-interval '24 hours' AS starting),
		 model_work AS (
		  SELECT state,created_at,finished_at FROM analysis_jobs,observed WHERE tenant_id=$1 AND provider_id IS NOT NULL AND (created_at>=starting OR state IN('queued','running'))
		  UNION ALL SELECT state,created_at,finished_at FROM alert_triage_jobs,observed WHERE tenant_id=$1 AND (created_at>=starting OR state IN('queued','running'))
		  UNION ALL SELECT state,created_at,finished_at FROM rule_generation_jobs,observed WHERE tenant_id=$1 AND (created_at>=starting OR state IN('queued','running'))
		  UNION ALL SELECT state,created_at,finished_at FROM response_plugin_generations,observed WHERE tenant_id=$1 AND (created_at>=starting OR state IN('queued','running'))
		 ), model_counts AS (
		   SELECT count(*) FILTER(WHERE state='queued') waiting,count(*) FILTER(WHERE state='running') running,
		    count(*) FILTER(WHERE state='succeeded' AND finished_at>=starting) succeeded,
		    count(*) FILTER(WHERE state IN('failed','refused','incomplete') AND finished_at>=starting) failed,
		    count(*) FILTER(WHERE state='uncertain' AND finished_at>=starting) uncertain,
		    min(created_at) FILTER(WHERE state='queued') oldest FROM model_work,observed
		 ), notification_counts AS (
		   SELECT count(*) FILTER(WHERE state IN('queued','retry') AND expires_at>ending) waiting,
		    count(*) FILTER(WHERE state='running' AND expires_at>ending) running,
		    count(*) FILTER(WHERE state IN('accepted','transport_written') AND updated_at>=starting) succeeded,
		    count(*) FILTER(WHERE state='failed' AND updated_at>=starting) failed,
		    count(*) FILTER(WHERE state='uncertain' AND updated_at>=starting) uncertain,
		    min(created_at) FILTER(WHERE state IN('queued','retry') AND expires_at>ending) oldest
		    FROM notification_deliveries,observed WHERE tenant_id=$1 AND (updated_at>=starting OR state IN('queued','retry'))
		 ), connector_counts AS (
		   SELECT count(*) total,count(*) FILTER(WHERE s.active AND s.last_seen >=ending-interval '35 seconds'
		    AND c.body->>'status'='ready' AND c.body->>'observed_at' IS NOT NULL
		    AND CASE WHEN pg_input_is_valid(c.body->>'observed_at','timestamptz') THEN
		     (c.body->>'observed_at')::timestamptz BETWEEN ending-interval '35 seconds' AND ending+interval '30 seconds' ELSE false END) ready
		   FROM sensors s CROSS JOIN observed CROSS JOIN LATERAL jsonb_array_elements(
		    CASE WHEN jsonb_typeof(s.health->'response_connectors')='array' THEN s.health->'response_connectors' ELSE '[]'::jsonb END) c(body)
		   WHERE s.tenant_id=$1
		 ) SELECT ending,starting,(SELECT count(*) FROM model_providers WHERE tenant_id=$1 AND public->>'enabled'='true'),
		   m.waiting,m.running,m.succeeded,m.failed,m.uncertain,m.oldest,
		   n.waiting,n.running,n.succeeded,n.failed,n.uncertain,n.oldest,c.ready,c.total-c.ready
		 FROM observed,model_counts m,notification_counts n,connector_counts c`, actor.TenantID).Scan(
			&out.ObservedAt, &out.WindowStart, &out.EnabledModels,
			&out.Models.Waiting, &out.Models.Running, &out.Models.Succeeded, &out.Models.Failed, &out.Models.Uncertain, &out.Models.Oldest,
			&out.Notifications.Waiting, &out.Notifications.Running, &out.Notifications.Succeeded, &out.Notifications.Failed,
			&out.Notifications.Uncertain, &out.Notifications.Oldest, &out.ConnectorReady, &out.ConnectorIssue)
	})
	return out, err
}
