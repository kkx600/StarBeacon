-- +goose Up
-- 条件与发布修订一并冻结。正在观察的心跳只查当前租户和该注册代次。
ALTER TABLE rule_releases ADD COLUMN quality jsonb;
ALTER TABLE rule_sync_runs ADD COLUMN quality jsonb;
CREATE INDEX rule_quality_active ON rule_sync_runs(tenant_id,(spec->>'sensor_id'),(spec->>'registration_id'))
 WHERE finished_at IS NULL AND quality IS NOT NULL;
CREATE INDEX rule_quality_rollback ON rule_sync_runs(tenant_id,(quality->>'rollback_task_id'))
 WHERE quality IS NOT NULL;

CREATE POLICY rule_quality_task_protection ON sensor_tasks AS RESTRICTIVE FOR DELETE
 USING(NOT EXISTS(SELECT 1 FROM rule_sync_runs r WHERE r.tenant_id=sensor_tasks.tenant_id
 AND r.quality IS NOT NULL AND r.quality->>'rollback_task_id'=sensor_tasks.id AND (r.finished_at IS NULL OR r.expires_at>now())));

-- +goose Down
DROP POLICY rule_quality_task_protection ON sensor_tasks;
DROP INDEX rule_quality_rollback;
DROP INDEX rule_quality_active;
ALTER TABLE rule_sync_runs DROP COLUMN quality;
ALTER TABLE rule_releases DROP COLUMN quality;
