-- +goose Up
-- 审计按时间翻页，查询较早的时段时不再从最新一条开始扫描。操作类型单独建索引，罕见操作也能直接定位。
DROP INDEX operation_audits_tenant_time;
CREATE INDEX operation_audits_tenant_time ON operation_audits(tenant_id,created_at DESC,id DESC);
CREATE INDEX operation_audits_action ON operation_audits(tenant_id,action,created_at DESC,id DESC);
CREATE INDEX login_audits_tenant_time ON login_audits(tenant_id,created_at DESC,id DESC);
-- 投递记录基本按时间写入，BRIN 索引只占几十 KB，也不影响状态更新的速度。
CREATE INDEX notification_updated ON notification_deliveries USING brin(updated_at) WITH (autosummarize=on);

-- +goose Down
DROP INDEX notification_updated;
DROP INDEX login_audits_tenant_time;
DROP INDEX operation_audits_action;
DROP INDEX operation_audits_tenant_time;
CREATE INDEX operation_audits_tenant_time ON operation_audits(tenant_id,created_at DESC);
