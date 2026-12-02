-- +goose Up
CREATE TABLE alert_pipeline_samples (
 tenant_id text NOT NULL REFERENCES tenants(id), event_id text NOT NULL, batch_id text NOT NULL,
 sensor_id text NOT NULL, registration_id text NOT NULL, index_name text NOT NULL,
 sample_minute timestamptz NOT NULL, sampled_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 source_event_at timestamptz NOT NULL, source_observed_at timestamptz NOT NULL, ingress_at timestamptz NOT NULL,
 source_flow jsonb CHECK(jsonb_typeof(source_flow)='object'),
 evidence jsonb CHECK(jsonb_typeof(evidence)='object' AND octet_length(evidence::text)<4096),
 written_at timestamptz, searchable_at timestamptz, first_failure_at timestamptz,
 rejected boolean NOT NULL DEFAULT false, next_probe_at timestamptz,
 expires_at timestamptz NOT NULL DEFAULT clock_timestamp()+interval '7 days',
 PRIMARY KEY(tenant_id,event_id), UNIQUE(tenant_id,sample_minute),
 CHECK(searchable_at IS NULL OR (written_at IS NOT NULL AND searchable_at>=written_at)),
 CHECK(evidence IS NULL OR source_flow IS NOT NULL),
 CHECK(NOT rejected OR (written_at IS NULL AND first_failure_at IS NOT NULL))
);
CREATE INDEX alert_pipeline_window ON alert_pipeline_samples(tenant_id,sampled_at DESC,sensor_id);
CREATE INDEX alert_pipeline_due ON alert_pipeline_samples(tenant_id,next_probe_at) WHERE next_probe_at IS NOT NULL AND searchable_at IS NULL;
CREATE INDEX alert_pipeline_expiry ON alert_pipeline_samples(tenant_id,expires_at);
CREATE INDEX replay_pipeline_window ON sensor_tasks(tenant_id,created_at DESC,sensor_id) WHERE kind='rules.replay';
ALTER TABLE alert_pipeline_samples ENABLE ROW LEVEL SECURITY;
ALTER TABLE alert_pipeline_samples FORCE ROW LEVEL SECURITY;
CREATE POLICY alert_pipeline_scope ON alert_pipeline_samples
 USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));

-- +goose Down
DROP INDEX replay_pipeline_window;
DROP TABLE alert_pipeline_samples;
