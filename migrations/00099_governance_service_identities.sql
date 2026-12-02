-- +goose Up
CREATE TABLE governance_services (
 tenant_id text NOT NULL REFERENCES tenants(id), id text NOT NULL, name text NOT NULL,
 kind text NOT NULL CHECK(kind IN('api','connector')),
 scopes jsonb NOT NULL CHECK(jsonb_typeof(scopes)='array' AND jsonb_array_length(scopes) BETWEEN 1 AND 2),
 connector jsonb, token_hash text NOT NULL CHECK(token_hash ~ '^[a-f0-9]{64}$'),
 revision bigint NOT NULL DEFAULT 1 CHECK(revision>0), expires_at timestamptz NOT NULL,
 revoked_at timestamptz, updated_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(tenant_id,id),
 CHECK((kind='connector')=(connector IS NOT NULL))
);
ALTER TABLE governance_services ENABLE ROW LEVEL SECURITY;
ALTER TABLE governance_services FORCE ROW LEVEL SECURITY;
CREATE POLICY governance_services_scope ON governance_services USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));

-- +goose Down
DROP TABLE governance_services;
