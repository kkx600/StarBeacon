-- +goose Up
CREATE TABLE rule_releases (
 tenant_id text NOT NULL REFERENCES tenants(id), id text NOT NULL,
 package_id text NOT NULL, package_revision bigint NOT NULL,
 request_key text NOT NULL, request_sha256 text NOT NULL,
 created_by text NOT NULL REFERENCES users(id),
 positive_sample_id text NOT NULL, negative_sample_id text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(), expires_at timestamptz NOT NULL,
 next_expiry timestamptz, previous_release_id text, superseded_at timestamptz,
 PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,request_key),
 FOREIGN KEY(tenant_id,package_id,package_revision) REFERENCES rule_packages(tenant_id,id,revision)
);
CREATE UNIQUE INDEX rule_release_current ON rule_releases(tenant_id) WHERE superseded_at IS NULL;
CREATE INDEX rule_release_expiry ON rule_releases(tenant_id,expires_at);
CREATE TABLE rule_release_artifacts (
 tenant_id text NOT NULL, release_id text NOT NULL, network_domain text NOT NULL,
 rules_text text NOT NULL CHECK(octet_length(rules_text)<=921600),
 sha256 text NOT NULL CHECK(sha256 ~ '^[a-f0-9]{64}$'),
 PRIMARY KEY(tenant_id,release_id,network_domain),
 FOREIGN KEY(tenant_id,release_id) REFERENCES rule_releases(tenant_id,id) ON DELETE CASCADE
);
ALTER TABLE rule_sync_plans DROP CONSTRAINT rule_sync_plans_tenant_id_sensor_id_key;
ALTER TABLE rule_sync_plans ADD COLUMN release_id text, ADD COLUMN release_domain text;
ALTER TABLE rule_sync_plans ADD FOREIGN KEY(tenant_id,release_id,release_domain)
 REFERENCES rule_release_artifacts(tenant_id,release_id,network_domain) ON DELETE CASCADE;
ALTER TABLE rule_sync_plans ADD CHECK((release_id IS NULL)=(release_domain IS NULL));
CREATE UNIQUE INDEX rule_sync_sensor ON rule_sync_plans(tenant_id,sensor_id) WHERE release_id IS NULL;
CREATE UNIQUE INDEX rule_release_sensor ON rule_sync_plans(tenant_id,release_id,sensor_id) WHERE release_id IS NOT NULL;
ALTER TABLE rule_releases ENABLE ROW LEVEL SECURITY;
ALTER TABLE rule_releases FORCE ROW LEVEL SECURITY;
CREATE POLICY rule_release_scope ON rule_releases
 USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));
CREATE POLICY rule_release_cleanup ON rule_releases AS RESTRICTIVE FOR DELETE
 USING(superseded_at IS NOT NULL AND expires_at<=now());
ALTER TABLE rule_release_artifacts ENABLE ROW LEVEL SECURITY;
ALTER TABLE rule_release_artifacts FORCE ROW LEVEL SECURITY;
CREATE POLICY rule_release_artifact_scope ON rule_release_artifacts
 USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));
ALTER TABLE retention_maintenance DROP CONSTRAINT retention_maintenance_next_category_check;
ALTER TABLE retention_maintenance ADD CONSTRAINT retention_maintenance_next_category_check CHECK(next_category BETWEEN 0 AND 62);

-- +goose Down
UPDATE retention_maintenance SET next_category=0 WHERE next_category>60;
ALTER TABLE retention_maintenance DROP CONSTRAINT retention_maintenance_next_category_check;
ALTER TABLE retention_maintenance ADD CONSTRAINT retention_maintenance_next_category_check CHECK(next_category BETWEEN 0 AND 60);
ALTER TABLE rule_sync_runs NO FORCE ROW LEVEL SECURITY;
ALTER TABLE rule_sync_plans NO FORCE ROW LEVEL SECURITY;
DELETE FROM rule_sync_runs r USING rule_sync_plans p
 WHERE r.tenant_id=p.tenant_id AND r.plan_id=p.id AND p.release_id IS NOT NULL;
DELETE FROM rule_sync_plans WHERE release_id IS NOT NULL;
ALTER TABLE rule_sync_runs FORCE ROW LEVEL SECURITY;
ALTER TABLE rule_sync_plans FORCE ROW LEVEL SECURITY;
DROP INDEX rule_release_sensor, rule_sync_sensor;
ALTER TABLE rule_sync_plans DROP COLUMN release_id, DROP COLUMN release_domain;
ALTER TABLE rule_sync_plans ADD UNIQUE(tenant_id,sensor_id);
DROP TABLE rule_release_artifacts, rule_releases;
