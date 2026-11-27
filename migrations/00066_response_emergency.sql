-- +goose Up
ALTER TABLE decision_automation_settings ADD COLUMN automatic_after timestamptz;
CREATE INDEX response_emergency_live_blocks ON sensor_tasks(tenant_id,expires_at)
 WHERE kind='response.block' AND delivery_count>0 AND state IN ('delivered','running','succeeded','unknown');

CREATE TABLE response_emergencies (
 tenant_id text NOT NULL REFERENCES tenants(id), id text NOT NULL, started_by text NOT NULL,
 key_hash text NOT NULL, revoke_active boolean NOT NULL,
 started_at timestamptz NOT NULL, resumed_at timestamptz, resumed_by text,
 expires_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,started_by,key_hash),
 CHECK((resumed_at IS NULL)=(resumed_by IS NULL))
);
CREATE UNIQUE INDEX response_emergency_active ON response_emergencies(tenant_id) WHERE resumed_at IS NULL;
CREATE INDEX response_emergency_latest ON response_emergencies(tenant_id,started_at DESC,id DESC);
CREATE INDEX response_emergency_expiry ON response_emergencies(tenant_id,expires_at,id) WHERE resumed_at IS NOT NULL;
ALTER TABLE response_emergencies ENABLE ROW LEVEL SECURITY;
ALTER TABLE response_emergencies FORCE ROW LEVEL SECURITY;
CREATE POLICY response_emergency_scope ON response_emergencies
 USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));

CREATE TABLE response_emergency_revocations (
 tenant_id text NOT NULL, emergency_id text NOT NULL, original_task_id text NOT NULL,
 sensor_id text NOT NULL, registration_id text NOT NULL, source_kind text NOT NULL,
 lease_until timestamptz NOT NULL, task_id text,
 state text NOT NULL DEFAULT 'queued' CHECK(state IN ('queued','issued','failed','unknown','revoked','expired')),
 code text NOT NULL DEFAULT '', verified_at timestamptz,
 PRIMARY KEY(tenant_id,emergency_id,original_task_id), UNIQUE(tenant_id,task_id),
 FOREIGN KEY(tenant_id,emergency_id) REFERENCES response_emergencies(tenant_id,id) ON DELETE CASCADE,
 CHECK((verified_at IS NOT NULL)=(state IN ('revoked','expired')))
);
CREATE INDEX response_emergency_dispatch ON response_emergency_revocations(tenant_id,sensor_id,registration_id,lease_until,original_task_id)
 WHERE state='queued';
ALTER TABLE response_emergency_revocations ENABLE ROW LEVEL SECURITY;
ALTER TABLE response_emergency_revocations FORCE ROW LEVEL SECURITY;
CREATE POLICY response_emergency_revocation_scope ON response_emergency_revocations
 USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));

-- +goose Down
DROP TABLE response_emergency_revocations;
DROP TABLE response_emergencies;
DROP INDEX response_emergency_live_blocks;
ALTER TABLE decision_automation_settings DROP COLUMN automatic_after;
