-- +goose Up
-- 一个常规发布占用相邻两个部署序号，后一序号只供该机的条件回退使用。
ALTER TABLE sensors ADD COLUMN rule_deployment bigint NOT NULL DEFAULT 0 CHECK(rule_deployment>=0);
ALTER TABLE sensor_tasks ADD COLUMN rule_version jsonb;
CREATE INDEX sensor_rule_history ON sensor_tasks(tenant_id,sensor_id,registration_id,created_at DESC,id DESC)
 WHERE kind='rules.apply';

-- +goose Down
DROP INDEX sensor_rule_history;
ALTER TABLE sensor_tasks DROP COLUMN rule_version;
ALTER TABLE sensors DROP COLUMN rule_deployment;
