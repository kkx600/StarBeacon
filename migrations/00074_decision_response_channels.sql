-- +goose Up
ALTER TABLE decision_responses DROP CONSTRAINT decision_responses_tenant_id_task_id_key;
CREATE UNIQUE INDEX decision_response_task_once ON decision_responses(tenant_id,task_id) WHERE task_id<>'';
DROP INDEX decision_continuous_event_once;
CREATE UNIQUE INDEX decision_continuous_event_once ON decision_continuous_runs(tenant_id,event_id,raw_sha256,sensor_id,connector_id)
 WHERE state='queued' AND task_id<>'';
ALTER TABLE response_notification_outbox DROP CONSTRAINT response_notification_outbox_kind_check;
ALTER TABLE response_notification_outbox ADD CONSTRAINT response_notification_outbox_kind_check
 CHECK(kind IN ('decision_pending','decision_notification','playbook_pending','playbook_unknown','device_failed','device_unknown','emergency_started','emergency_resumed'));
CREATE TABLE decision_gateway_origins (
 tenant_id text NOT NULL REFERENCES tenants(id),
 request_id text NOT NULL,
 policy_id text NOT NULL,
 policy_revision bigint NOT NULL,
 definition_sha256 text NOT NULL CHECK(definition_sha256 ~ '^[a-f0-9]{64}$'),
 actor_id text NOT NULL REFERENCES users(id),
 actor_revision bigint NOT NULL,
 automatic boolean NOT NULL,
 PRIMARY KEY(tenant_id,request_id),
 FOREIGN KEY(tenant_id,request_id) REFERENCES gateway_block_requests(tenant_id,id) ON DELETE CASCADE
);
ALTER TABLE decision_gateway_origins ENABLE ROW LEVEL SECURITY;
ALTER TABLE decision_gateway_origins FORCE ROW LEVEL SECURITY;
CREATE POLICY decision_gateway_origin_scope ON decision_gateway_origins
 USING(tenant_id=current_setting('starbeacon.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));
-- +goose Down
DROP TABLE decision_gateway_origins;
DROP INDEX decision_continuous_event_once;
CREATE UNIQUE INDEX decision_continuous_event_once ON decision_continuous_runs(tenant_id,event_id,raw_sha256,sensor_id,connector_id)
 WHERE state='queued';
DELETE FROM response_notification_outbox WHERE kind='decision_notification';
ALTER TABLE response_notification_outbox DROP CONSTRAINT response_notification_outbox_kind_check;
ALTER TABLE response_notification_outbox ADD CONSTRAINT response_notification_outbox_kind_check
 CHECK(kind IN ('decision_pending','playbook_pending','playbook_unknown','device_failed','device_unknown','emergency_started','emergency_resumed'));
DELETE FROM decision_responses WHERE task_id='';
DROP INDEX decision_response_task_once;
ALTER TABLE decision_responses ADD UNIQUE(tenant_id,task_id);
