-- +goose Up
CREATE TABLE protocol_qualifications (
 tenant_id text NOT NULL REFERENCES tenants(id),
 sensor_id text NOT NULL, registration_id text NOT NULL, task_id text NOT NULL,
 protocol text NOT NULL CHECK(protocol ~ '^[a-z][a-z0-9-]{0,47}$'),
 scenario text NOT NULL CHECK(scenario IN ('normal','anomaly','nonstandard_port','version','encrypted')),
 engine_sha256 text NOT NULL CHECK(engine_sha256 ~ '^[a-f0-9]{64}$'),
 config_sha256 text NOT NULL CHECK(config_sha256 ~ '^[a-f0-9]{64}$'),
 profile_sha256 text NOT NULL CHECK(profile_sha256 ~ '^[a-f0-9]{64}$'),
 evidence jsonb NOT NULL CHECK(jsonb_typeof(evidence)='object' AND octet_length(evidence::text)<=4096),
 created_by text NOT NULL, recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(), expires_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,sensor_id,registration_id,task_id,protocol,scenario)
);
CREATE INDEX protocol_qualifications_revision ON protocol_qualifications(
 tenant_id,sensor_id,registration_id,engine_sha256,config_sha256,profile_sha256,protocol,scenario,recorded_at DESC,task_id DESC
);
CREATE INDEX protocol_qualifications_expiry ON protocol_qualifications(tenant_id,expires_at);
ALTER TABLE protocol_qualifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE protocol_qualifications FORCE ROW LEVEL SECURITY;
CREATE POLICY protocol_qualification_scope ON protocol_qualifications
 USING (tenant_id=current_setting('starbeacon.tenant_id',true))
 WITH CHECK (tenant_id=current_setting('starbeacon.tenant_id',true));

-- +goose Down
DROP TABLE protocol_qualifications;
