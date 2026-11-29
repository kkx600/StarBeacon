-- +goose Up
CREATE TABLE decision_response_approvals (
 tenant_id text NOT NULL REFERENCES tenants(id),
 evaluation_id text NOT NULL,
 actor_id text NOT NULL REFERENCES users(id),
 actor_revision bigint NOT NULL CHECK(actor_revision>0),
 step smallint NOT NULL CHECK(step BETWEEN 1 AND 3),
 input_hash text NOT NULL CHECK(input_hash ~ '^[a-f0-9]{64}$'),
 request jsonb NOT NULL CHECK(jsonb_typeof(request)='object' AND octet_length(request::text)<=8192),
 created_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,evaluation_id,actor_id),
 UNIQUE(tenant_id,evaluation_id,step),
 FOREIGN KEY(tenant_id,evaluation_id) REFERENCES decision_evaluations(tenant_id,id) ON DELETE CASCADE
);
ALTER TABLE decision_response_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE decision_response_approvals FORCE ROW LEVEL SECURITY;
CREATE POLICY decision_response_approval_scope ON decision_response_approvals
 USING(tenant_id=current_setting('starbeacon.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));

-- +goose Down
DROP TABLE decision_response_approvals;
