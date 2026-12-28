-- +goose Up
-- 对话附件只保存解析后的文本或重新编码的图片，不保留原始文件。未发送的附件一天后清理。
CREATE TABLE analysis_attachments (
 tenant_id text NOT NULL REFERENCES tenants(id),
 id text NOT NULL,
 created_by text NOT NULL,
 job_id text,
 kind text NOT NULL CHECK(kind IN ('image','text','platform')),
 name text NOT NULL CHECK(char_length(name) BETWEEN 1 AND 200),
 media_type text NOT NULL,
 size bigint NOT NULL CHECK(size>=0),
 tokens bigint NOT NULL CHECK(tokens>=0),
 truncated boolean NOT NULL DEFAULT false,
 body text NOT NULL DEFAULT '' CHECK(octet_length(body)<=2097152),
 content bytea CHECK(octet_length(content)<=16777216),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 expires_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,id),
 FOREIGN KEY(tenant_id,job_id) REFERENCES analysis_jobs(tenant_id,id) ON DELETE CASCADE,
 CHECK((kind='image')=(content IS NOT NULL))
);
CREATE INDEX analysis_attachment_job ON analysis_attachments(tenant_id,job_id) WHERE job_id IS NOT NULL;
CREATE INDEX analysis_attachment_pending ON analysis_attachments(tenant_id,created_by) WHERE job_id IS NULL;
CREATE INDEX analysis_attachment_expiry ON analysis_attachments(tenant_id,expires_at);
ALTER TABLE analysis_attachments ENABLE ROW LEVEL SECURITY;
ALTER TABLE analysis_attachments FORCE ROW LEVEL SECURITY;
CREATE POLICY analysis_attachment_scope ON analysis_attachments
 USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));
-- 运行中的作业写入已生成的文本，页面据此逐步显示。
ALTER TABLE analysis_jobs ADD COLUMN partial text NOT NULL DEFAULT '';
-- 移除的模型保留历史版本供追溯，到期后随历史清理。
ALTER TABLE model_providers ADD COLUMN removed_at timestamptz;
ALTER TABLE model_capability_checks DROP CONSTRAINT model_capability_checks_purpose_check;
ALTER TABLE model_capability_checks ADD CONSTRAINT model_capability_checks_purpose_check
 CHECK(purpose IN ('connection','structured','tool','stream','vision','search','domain'));
ALTER TABLE model_task_routes DROP CONSTRAINT model_task_routes_purpose_check;
ALTER TABLE model_task_routes ADD CONSTRAINT model_task_routes_purpose_check
 CHECK(purpose IN ('triage','chat','report','rule_generation','playbook_draft','plugin_generation'));
ALTER TABLE retention_maintenance DROP CONSTRAINT retention_maintenance_next_category_check;
ALTER TABLE retention_maintenance ADD CONSTRAINT retention_maintenance_next_category_check CHECK(next_category BETWEEN 0 AND 66);

-- +goose Down
UPDATE retention_maintenance SET next_category=0 WHERE next_category>65;
ALTER TABLE retention_maintenance DROP CONSTRAINT retention_maintenance_next_category_check;
ALTER TABLE retention_maintenance ADD CONSTRAINT retention_maintenance_next_category_check CHECK(next_category BETWEEN 0 AND 65);
DELETE FROM model_task_routes WHERE purpose IN ('playbook_draft','plugin_generation');
ALTER TABLE model_task_routes DROP CONSTRAINT model_task_routes_purpose_check;
ALTER TABLE model_task_routes ADD CONSTRAINT model_task_routes_purpose_check CHECK(purpose IN ('triage','chat','report','rule_generation'));
DELETE FROM model_capability_checks WHERE purpose IN ('vision','search');
ALTER TABLE model_capability_checks DROP CONSTRAINT model_capability_checks_purpose_check;
ALTER TABLE model_capability_checks ADD CONSTRAINT model_capability_checks_purpose_check
 CHECK(purpose IN ('connection','structured','tool','stream','domain'));
ALTER TABLE model_providers DROP COLUMN removed_at;
ALTER TABLE analysis_jobs DROP COLUMN partial;
DROP TABLE analysis_attachments;
