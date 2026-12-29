-- +goose Up
-- 引用的平台记录，助手的操作建议据此找到原告警。
ALTER TABLE analysis_attachments ADD COLUMN reference jsonb CHECK(reference IS NULL OR kind='platform' AND jsonb_typeof(reference)='object');
-- 用户确认后执行的操作建议，每条只能执行一次。
CREATE TABLE analysis_actions (
 tenant_id text NOT NULL, job_id text NOT NULL, ordinal smallint NOT NULL CHECK(ordinal BETWEEN 0 AND 2),
 kind text NOT NULL, object_id text NOT NULL, actor_id text NOT NULL REFERENCES users(id),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,job_id,ordinal),
 FOREIGN KEY(tenant_id,job_id) REFERENCES analysis_jobs(tenant_id,id) ON DELETE CASCADE
);
ALTER TABLE analysis_actions ENABLE ROW LEVEL SECURITY;
ALTER TABLE analysis_actions FORCE ROW LEVEL SECURITY;
CREATE POLICY analysis_action_scope ON analysis_actions
 USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));

-- MCP 服务身份提交收费任务时使用的模型和每天的次数，0 表示不允许。
ALTER TABLE mcp_bindings ADD COLUMN provider_id text NOT NULL DEFAULT '';
ALTER TABLE mcp_bindings ADD COLUMN daily_tasks integer NOT NULL DEFAULT 0 CHECK(daily_tasks BETWEEN 0 AND 500);
-- 服务身份提交的任务。身份只能查看和取消自己提交的任务；object_id 为空表示正在提交。
CREATE TABLE mcp_tasks (
 tenant_id text NOT NULL REFERENCES tenants(id), id text NOT NULL, binding_id text NOT NULL,
 kind text NOT NULL CHECK(kind IN ('triage','rule','report')),
 key_hash text NOT NULL, input_hash text NOT NULL, owner_id text NOT NULL REFERENCES users(id),
 object_id text NOT NULL DEFAULT '', created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 expires_at timestamptz NOT NULL CHECK(expires_at>created_at),
 PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,binding_id,key_hash)
);
CREATE INDEX mcp_task_budget ON mcp_tasks(tenant_id,binding_id,created_at);
CREATE INDEX mcp_task_expiry ON mcp_tasks(tenant_id,expires_at,id);
ALTER TABLE mcp_tasks ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_tasks FORCE ROW LEVEL SECURITY;
CREATE POLICY mcp_task_scope ON mcp_tasks
 USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));
ALTER TABLE retention_maintenance DROP CONSTRAINT retention_maintenance_next_category_check;
ALTER TABLE retention_maintenance ADD CONSTRAINT retention_maintenance_next_category_check CHECK(next_category BETWEEN 0 AND 71);
ALTER FUNCTION public.retained_records() RENAME TO retained_records_v3;
-- +goose StatementBegin
CREATE FUNCTION public.retained_records() RETURNS TABLE(category text,relation text,expiry text,formula text,condition text)
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,public,pg_temp AS $$
 SELECT * FROM public.retained_records_v3()
 UNION ALL SELECT 'models','mcp_tasks','expires_at','t.created_at+$1','true'
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.retained_records() FROM PUBLIC;

-- +goose Down
DROP FUNCTION public.retained_records();
ALTER FUNCTION public.retained_records_v3() RENAME TO retained_records;
UPDATE retention_maintenance SET next_category=0 WHERE next_category>70;
ALTER TABLE retention_maintenance DROP CONSTRAINT retention_maintenance_next_category_check;
ALTER TABLE retention_maintenance ADD CONSTRAINT retention_maintenance_next_category_check CHECK(next_category BETWEEN 0 AND 70);
DROP TABLE mcp_tasks;
ALTER TABLE mcp_bindings DROP COLUMN daily_tasks,DROP COLUMN provider_id;
DROP TABLE analysis_actions;
ALTER TABLE analysis_attachments DROP COLUMN reference;
