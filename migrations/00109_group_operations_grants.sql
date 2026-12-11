-- +goose Up
-- 子公司一次授权或撤销期末逾期任务和采集异常汇总。接收方只能读取有效委托。
CREATE TABLE group_operations_grants (
 tenant_id text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE, recipient_id text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
 grant_id text NOT NULL, revision bigint NOT NULL CHECK(revision>0),
 effective_from timestamptz NOT NULL DEFAULT clock_timestamp() CHECK(isfinite(effective_from)),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)), revoked_at timestamptz,
 PRIMARY KEY(tenant_id,recipient_id), UNIQUE(tenant_id,grant_id), CHECK(tenant_id<>recipient_id)
);
CREATE INDEX group_operations_recipient ON group_operations_grants(recipient_id,tenant_id) WHERE revoked_at IS NULL;
ALTER TABLE group_operations_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE group_operations_grants FORCE ROW LEVEL SECURITY;
CREATE POLICY group_operations_issuer ON group_operations_grants
 USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));
CREATE POLICY group_operations_recipient_read ON group_operations_grants FOR SELECT USING(
 recipient_id=current_setting('starbeacon.tenant_id',true) AND revoked_at IS NULL AND expires_at>statement_timestamp()
 AND EXISTS(SELECT 1 FROM tenants s WHERE s.id=group_operations_grants.tenant_id AND s.active)
 AND EXISTS(SELECT 1 FROM tenants r WHERE r.id=group_operations_grants.recipient_id AND r.active));
-- +goose StatementBegin
DO $$ BEGIN
 IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname='starbeacon_app') THEN
  GRANT SELECT,INSERT,UPDATE ON group_operations_grants TO starbeacon_app;
 END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE group_operations_grants;
