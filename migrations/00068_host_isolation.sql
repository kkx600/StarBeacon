-- +goose Up
CREATE UNIQUE INDEX inventory_active_edr_host ON inventory_objects
 (tenant_id, (data->'edr'->>'device_id'), (data->'edr'->>'host_id'))
 WHERE kind='assets' AND active AND data ? 'edr';
CREATE INDEX inventory_active_asset_addresses ON inventory_objects USING gin(data jsonb_path_ops)
 WHERE kind='assets' AND active;
CREATE INDEX sensor_tasks_isolation_lease ON sensor_tasks(tenant_id,expires_at) WHERE kind='response.isolate';

-- +goose Down
-- +goose StatementBegin
DO $$
DECLARE scope text;
BEGIN
 FOR scope IN SELECT id FROM tenants LOOP
  PERFORM set_config('starbeacon.tenant_id',scope,true);
  IF EXISTS(SELECT 1 FROM inventory_objects WHERE tenant_id=scope AND kind='assets' AND data ? 'edr')
   OR EXISTS(SELECT 1 FROM sensor_tasks WHERE tenant_id=scope AND kind IN ('response.isolate','response.isolation.read','response.release')) THEN
   RAISE EXCEPTION '仍有 EDR 绑定或隔离任务，不能隐式回退';
  END IF;
 END LOOP;
 PERFORM set_config('starbeacon.tenant_id','',true);
END $$;
-- +goose StatementEnd
DROP INDEX inventory_active_asset_addresses,inventory_active_edr_host,sensor_tasks_isolation_lease;
