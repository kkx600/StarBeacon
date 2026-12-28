package store

import (
	"context"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/llm"
	"github.com/kkx600/StarBeacon/internal/model"
)

var modelTaskPurposes = []string{"triage", "chat", "report", "rule_generation", "playbook_draft", "plugin_generation"}

type ModelRoute struct {
	Purpose          string `json:"purpose"`
	ProviderID       string `json:"provider_id"`
	ProviderRevision int64  `json:"provider_revision"`
	Revision         int64  `json:"revision"`
}

type ModelRouteChange struct {
	Purpose          string `json:"purpose"`
	ProviderID       string `json:"provider_id"`
	ExpectedRevision int64  `json:"expected_revision"`
}

func (p *Postgres) ModelRoutes(ctx context.Context, tenant string) (out []ModelRoute, err error) {
	out = []ModelRoute{}
	err = p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT r.purpose,COALESCE(r.provider_id,''),COALESCE(m.revision,0),r.revision
		 FROM model_task_routes r LEFT JOIN model_providers m ON m.tenant_id=r.tenant_id AND m.id=r.provider_id
		 WHERE r.tenant_id=$1 ORDER BY r.purpose`, tenant)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (item ModelRoute, err error) {
			err = row.Scan(&item.Purpose, &item.ProviderID, &item.ProviderRevision, &item.Revision)
			return item, err
		})
		return err
	})
	return out, err
}

func (p *Postgres) SaveModelRoute(ctx context.Context, u model.Principal, change ModelRouteChange, request string) (out ModelRoute, err error) {
	if !slices.Contains(modelTaskPurposes, change.Purpose) || (change.ProviderID != "" && !contract.ValidID(change.ProviderID)) || change.ExpectedRevision < 0 {
		return out, llm.ErrConfig
	}
	err = p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := sensorManager(ctx, tx, u); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, u.TenantID+"/models"); err != nil {
			return err
		}
		var revision int64
		err := tx.QueryRow(ctx, `SELECT revision FROM model_task_routes WHERE tenant_id=$1 AND purpose=$2`, u.TenantID, change.Purpose).Scan(&revision)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if change.ExpectedRevision != revision {
			return ErrConflict
		}
		if change.ProviderID != "" {
			var kind string
			var enabled bool
			if err := tx.QueryRow(ctx, `SELECT revision,public->>'kind',COALESCE((public->>'enabled')::boolean,false)
			 FROM model_providers WHERE tenant_id=$1 AND id=$2`, u.TenantID, change.ProviderID).Scan(&out.ProviderRevision, &kind, &enabled); err != nil {
				return err
			}
			if !enabled || (change.Purpose != "triage" && (llm.Config{Kind: kind}).IsDecision()) {
				return llm.ErrConfig
			}
		}
		out.Purpose, out.ProviderID, out.Revision = change.Purpose, change.ProviderID, revision+1
		if _, err := tx.Exec(ctx, `INSERT INTO model_task_routes(tenant_id,purpose,provider_id,revision) VALUES($1,$2,NULLIF($3,''),$4)
		 ON CONFLICT(tenant_id,purpose) DO UPDATE SET provider_id=EXCLUDED.provider_id,revision=EXCLUDED.revision,updated_at=clock_timestamp()`,
			u.TenantID, out.Purpose, out.ProviderID, out.Revision); err != nil {
			return err
		}
		return insertOperationAudit(ctx, tx, u, "models.route.save", out.Purpose, request)
	})
	return out, err
}
