-- +goose Up
-- 探针主机与网卡的分钟样本，供趋势查询，保留 30 天。
CREATE TABLE sensor_metrics (
 tenant_id text NOT NULL, sensor_id text NOT NULL, registration_id text NOT NULL,
 minute timestamptz NOT NULL CHECK(date_trunc('minute',minute,'UTC')=minute),
 sample jsonb NOT NULL CHECK(jsonb_typeof(sample)='object' AND octet_length(sample::text)<16384),
 expires_at timestamptz NOT NULL DEFAULT clock_timestamp()+interval '30 days',
 PRIMARY KEY(tenant_id,sensor_id,registration_id,minute),
 FOREIGN KEY(tenant_id,sensor_id,registration_id) REFERENCES sensors(tenant_id,id,registration_id) ON DELETE CASCADE
);
CREATE INDEX sensor_metrics_expiry ON sensor_metrics(tenant_id,expires_at);
ALTER TABLE sensor_metrics ENABLE ROW LEVEL SECURITY;
ALTER TABLE sensor_metrics FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON sensor_metrics
 USING (tenant_id=current_setting('starbeacon.tenant_id',true))
 WITH CHECK (tenant_id=current_setting('starbeacon.tenant_id',true));
ALTER TABLE retention_maintenance DROP CONSTRAINT retention_maintenance_next_category_check;
ALTER TABLE retention_maintenance ADD CONSTRAINT retention_maintenance_next_category_check CHECK(next_category BETWEEN 0 AND 64);

-- +goose Down
UPDATE retention_maintenance SET next_category=0 WHERE next_category>63;
ALTER TABLE retention_maintenance DROP CONSTRAINT retention_maintenance_next_category_check;
ALTER TABLE retention_maintenance ADD CONSTRAINT retention_maintenance_next_category_check CHECK(next_category BETWEEN 0 AND 63);
DROP TABLE sensor_metrics;
