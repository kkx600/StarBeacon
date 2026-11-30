-- +goose Up
ALTER TABLE gateway_block_requests ADD COLUMN executor jsonb;
ALTER TABLE gateway_block_requests ADD CONSTRAINT gateway_block_executor_shape CHECK(executor IS NULL OR (
 jsonb_typeof(executor)='object'
 AND COALESCE(executor->>'sensor_id','') ~ '^[a-z0-9][a-z0-9_-]{0,63}$'
 AND executor->>'sensor_id'<>sensor_id
 AND COALESCE(executor->>'registration_id','') ~ '^[a-z0-9][a-z0-9_-]{0,63}$'
 AND COALESCE(executor->>'config_sha256','') ~ '^[a-f0-9]{64}$'
));

DROP INDEX gateway_block_pending,gateway_block_active,gateway_block_follow_up_pending;
DROP INDEX gateway_block_rule_policies;
CREATE INDEX gateway_block_rule_policies ON gateway_block_policies(tenant_id,id)
 WHERE definition->>'trigger' IN ('rule','managed_rule') AND definition->>'enabled'='true';
CREATE INDEX gateway_block_pending ON gateway_block_requests(tenant_id,
 (COALESCE(executor->>'sensor_id',sensor_id)),(COALESCE(executor->>'registration_id',registration_id)),created_at,id)
 WHERE state='pending';
CREATE INDEX gateway_block_active ON gateway_block_requests(tenant_id,
 (COALESCE(executor->>'sensor_id',sensor_id)),(COALESCE(executor->>'registration_id',registration_id)),flow_key,lease_until)
 WHERE state='authorized';
CREATE INDEX gateway_block_follow_up_pending ON gateway_block_requests(tenant_id,
 (COALESCE(executor->>'sensor_id',sensor_id)),(COALESCE(executor->>'registration_id',registration_id)),follow_up_until,id)
 WHERE follow_up_state='pending';

-- +goose Down
-- +goose StatementBegin
DO $$
DECLARE scope text;
BEGIN
 FOR scope IN SELECT id FROM tenants LOOP
  PERFORM set_config('starbeacon.tenant_id',scope,true);
  IF EXISTS(SELECT 1 FROM gateway_block_policies WHERE tenant_id=scope AND definition ? 'executor')
   OR EXISTS(SELECT 1 FROM gateway_block_requests WHERE tenant_id=scope AND executor IS NOT NULL) THEN
   RAISE EXCEPTION '仍有受管网关策略或执行记录，不能隐式丢弃执行端绑定';
  END IF;
 END LOOP;
 PERFORM set_config('starbeacon.tenant_id','',true);
END $$;
-- +goose StatementEnd
DROP INDEX gateway_block_pending,gateway_block_active,gateway_block_follow_up_pending;
DROP INDEX gateway_block_rule_policies;
ALTER TABLE gateway_block_requests DROP COLUMN executor;
CREATE INDEX gateway_block_rule_policies ON gateway_block_policies(tenant_id,id)
 WHERE definition->>'trigger'='rule' AND definition->>'enabled'='true';
CREATE INDEX gateway_block_pending ON gateway_block_requests(tenant_id,sensor_id,registration_id,created_at,id) WHERE state='pending';
CREATE INDEX gateway_block_active ON gateway_block_requests(tenant_id,sensor_id,registration_id,flow_key,lease_until) WHERE state='authorized';
CREATE INDEX gateway_block_follow_up_pending ON gateway_block_requests(tenant_id,sensor_id,registration_id,follow_up_until,id) WHERE follow_up_state='pending';
