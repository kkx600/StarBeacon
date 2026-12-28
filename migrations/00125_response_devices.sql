-- +goose Up
-- 平台集中保存的联动设备。凭据加密保存在 secrets，接口只返回凭据名称。
CREATE TABLE response_devices (
 tenant_id text NOT NULL REFERENCES tenants(id), id text NOT NULL,
 revision bigint NOT NULL CHECK(revision>0), name text NOT NULL,
 spec jsonb NOT NULL CHECK(jsonb_typeof(spec)='object'), secrets text NOT NULL, secret_names jsonb NOT NULL DEFAULT '[]',
 -- active_sensor 是当前执行采集器，任务只签发给它。unready_since 不为空时表示它不能执行。
 active_sensor text NOT NULL, active_since timestamptz NOT NULL DEFAULT clock_timestamp(),
 switch_reason text NOT NULL DEFAULT '', unready_since timestamptz,
 updated_by text NOT NULL REFERENCES users(id), updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 removed_at timestamptz,
 PRIMARY KEY(tenant_id,id),
 FOREIGN KEY(tenant_id,active_sensor) REFERENCES sensors(tenant_id,id)
);
CREATE UNIQUE INDEX response_device_identity ON response_devices(tenant_id,(spec->>'device_id')) WHERE removed_at IS NULL;
-- 可以执行的采集器，position 为 0 的是首选。
CREATE TABLE response_device_executors (
 tenant_id text NOT NULL, device_id text NOT NULL, sensor_id text NOT NULL,
 position integer NOT NULL CHECK(position BETWEEN 0 AND 3),
 -- 最近一次同步的时间和没有成功的原因。
 synced_at timestamptz, sync_error text NOT NULL DEFAULT '',
 PRIMARY KEY(tenant_id,device_id,sensor_id), UNIQUE(tenant_id,device_id,position),
 FOREIGN KEY(tenant_id,device_id) REFERENCES response_devices(tenant_id,id) ON DELETE CASCADE,
 FOREIGN KEY(tenant_id,sensor_id) REFERENCES sensors(tenant_id,id)
);
CREATE INDEX response_device_executor_sensor ON response_device_executors(tenant_id,sensor_id);
ALTER TABLE response_devices ENABLE ROW LEVEL SECURITY;
ALTER TABLE response_devices FORCE ROW LEVEL SECURITY;
CREATE POLICY response_device_scope ON response_devices
 USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));
ALTER TABLE response_device_executors ENABLE ROW LEVEL SECURITY;
ALTER TABLE response_device_executors FORCE ROW LEVEL SECURITY;
CREATE POLICY response_device_executor_scope ON response_device_executors
 USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));
ALTER TABLE response_notification_outbox DROP CONSTRAINT response_notification_outbox_kind_check;
ALTER TABLE response_notification_outbox ADD CONSTRAINT response_notification_outbox_kind_check CHECK(kind IN ('decision_pending','decision_notification','playbook_pending','playbook_unknown','playbook_notification','device_failed','device_unknown','emergency_started','emergency_resumed','calibration_degraded','executor_switched'));

-- +goose Down
DELETE FROM response_notification_outbox WHERE kind='executor_switched';
ALTER TABLE response_notification_outbox DROP CONSTRAINT response_notification_outbox_kind_check;
ALTER TABLE response_notification_outbox ADD CONSTRAINT response_notification_outbox_kind_check CHECK(kind IN ('decision_pending','decision_notification','playbook_pending','playbook_unknown','playbook_notification','device_failed','device_unknown','emergency_started','emergency_resumed','calibration_degraded'));
DROP TABLE response_device_executors,response_devices;
