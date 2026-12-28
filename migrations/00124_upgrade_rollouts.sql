-- +goose Up
-- 采集器程序与检测引擎的分批升级。目标由持有管理通道的平台进程逐台执行，状态、批次和观察保存在这里。
CREATE TABLE upgrade_rollouts (
 tenant_id text NOT NULL REFERENCES tenants(id), id text NOT NULL,
 spec jsonb NOT NULL, request_sha256 text NOT NULL,
 created_by text NOT NULL REFERENCES users(id), source_ip text NOT NULL DEFAULT '',
 state text NOT NULL DEFAULT 'running' CHECK(state IN ('running','observing','stopping','succeeded','stopped','blocked')),
 code text NOT NULL DEFAULT '', current_batch integer NOT NULL DEFAULT 0 CHECK(current_batch>=0),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(), deadline timestamptz NOT NULL,
 next_at timestamptz NOT NULL DEFAULT now(), observation_started_at timestamptz, finished_at timestamptz,
 expires_at timestamptz NOT NULL CHECK(expires_at>created_at),
 stop_reason text NOT NULL DEFAULT '', stopped_by text NOT NULL DEFAULT '',
 PRIMARY KEY(tenant_id,id),
 CHECK((state IN ('succeeded','stopped','blocked'))=(finished_at IS NOT NULL))
);
CREATE TABLE upgrade_rollout_targets (
 tenant_id text NOT NULL, rollout_id text NOT NULL, ordinal integer NOT NULL CHECK(ordinal BETWEEN 0 AND 199),
 batch integer NOT NULL CHECK(batch>=0), sensor_id text NOT NULL, registration_id text NOT NULL,
 state text NOT NULL DEFAULT 'queued' CHECK(state IN ('queued','active','sending','running','observing','reverting','succeeded','failed','reverted','revert_failed','stopped')),
 code text NOT NULL DEFAULT '', message text NOT NULL DEFAULT '',
 from_version text NOT NULL DEFAULT '', to_version text NOT NULL DEFAULT '',
 -- request_id 是交给采集器的请求编号，用来在它的升级记录中找到结果。
 request_id text NOT NULL DEFAULT '', step_at timestamptz, baseline jsonb,
 anomaly text NOT NULL DEFAULT '', anomaly_since timestamptz,
 lease text, lease_until timestamptz,
 started_at timestamptz, upgraded_at timestamptz, finished_at timestamptz,
 released boolean NOT NULL DEFAULT false,
 PRIMARY KEY(tenant_id,rollout_id,ordinal),
 FOREIGN KEY(tenant_id,rollout_id) REFERENCES upgrade_rollouts(tenant_id,id) ON DELETE CASCADE,
 FOREIGN KEY(tenant_id,sensor_id) REFERENCES sensors(tenant_id,id)
);
-- 同一台采集器同时只能在一项升级中。
CREATE UNIQUE INDEX upgrade_rollout_reservation ON upgrade_rollout_targets(tenant_id,sensor_id) WHERE NOT released;
CREATE INDEX upgrade_rollout_due ON upgrade_rollouts(tenant_id,next_at,id) WHERE finished_at IS NULL;
CREATE INDEX upgrade_rollout_recent ON upgrade_rollouts(tenant_id,created_at DESC,id);
CREATE INDEX upgrade_rollout_expiry ON upgrade_rollouts(tenant_id,expires_at,id);
ALTER TABLE upgrade_rollouts ENABLE ROW LEVEL SECURITY;
ALTER TABLE upgrade_rollouts FORCE ROW LEVEL SECURITY;
CREATE POLICY upgrade_rollout_scope ON upgrade_rollouts
 USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));
CREATE POLICY upgrade_rollout_expiry ON upgrade_rollouts AS RESTRICTIVE FOR DELETE USING(expires_at<=now() AND finished_at IS NOT NULL);
ALTER TABLE upgrade_rollout_targets ENABLE ROW LEVEL SECURITY;
ALTER TABLE upgrade_rollout_targets FORCE ROW LEVEL SECURITY;
CREATE POLICY upgrade_rollout_target_scope ON upgrade_rollout_targets
 USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));
ALTER TABLE retention_maintenance DROP CONSTRAINT retention_maintenance_next_category_check;
ALTER TABLE retention_maintenance ADD CONSTRAINT retention_maintenance_next_category_check CHECK(next_category BETWEEN 0 AND 69);
-- 留存期限调整已有数据时一并重算升级记录。
ALTER FUNCTION public.retained_records() RENAME TO retained_records_v1;
-- +goose StatementBegin
CREATE FUNCTION public.retained_records() RETURNS TABLE(category text,relation text,expiry text,formula text,condition text)
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,public,pg_temp AS $$
 SELECT * FROM public.retained_records_v1()
 UNION ALL SELECT 'operations','upgrade_rollouts','expires_at','t.created_at+$1','true'
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.retained_records() FROM PUBLIC;

-- +goose Down
DROP FUNCTION public.retained_records();
ALTER FUNCTION public.retained_records_v1() RENAME TO retained_records;
UPDATE retention_maintenance SET next_category=0 WHERE next_category>68;
ALTER TABLE retention_maintenance DROP CONSTRAINT retention_maintenance_next_category_check;
ALTER TABLE retention_maintenance ADD CONSTRAINT retention_maintenance_next_category_check CHECK(next_category BETWEEN 0 AND 68);
DROP TABLE upgrade_rollout_targets,upgrade_rollouts;
