-- +goose Up
CREATE TABLE model_task_routes (
 tenant_id text NOT NULL REFERENCES tenants(id), purpose text NOT NULL,
 provider_id text, revision bigint NOT NULL CHECK(revision>0),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,purpose),
 FOREIGN KEY(tenant_id,provider_id) REFERENCES model_providers(tenant_id,id),
 CHECK(purpose IN ('triage','chat','report','rule_generation'))
);
ALTER TABLE model_task_routes ENABLE ROW LEVEL SECURITY;
ALTER TABLE model_task_routes FORCE ROW LEVEL SECURITY;
CREATE POLICY model_task_route_scope ON model_task_routes
 USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));

-- +goose Down
DROP TABLE model_task_routes;
