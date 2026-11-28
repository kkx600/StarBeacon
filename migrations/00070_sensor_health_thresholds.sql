-- +goose Up
CREATE TABLE sensor_health_thresholds (
 tenant_id text PRIMARY KEY REFERENCES tenants(id),
 revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 1000000),
 cpu integer NOT NULL CHECK(cpu BETWEEN 1 AND 100),
 memory integer NOT NULL CHECK(memory BETWEEN 1 AND 100),
 disk integer NOT NULL CHECK(disk BETWEEN 1 AND 100),
 drop_hundredths integer NOT NULL CHECK(drop_hundredths BETWEEN 1 AND 10000),
 heartbeat integer NOT NULL CHECK(heartbeat BETWEEN 30 AND 3600)
);
ALTER TABLE sensor_health_thresholds ENABLE ROW LEVEL SECURITY;
ALTER TABLE sensor_health_thresholds FORCE ROW LEVEL SECURITY;
CREATE POLICY sensor_health_scope ON sensor_health_thresholds
 USING(tenant_id=current_setting('starbeacon.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));

-- +goose Down
DROP TABLE sensor_health_thresholds;
