-- +goose Up
-- 由人工结论计算的模型实际准确率。suspended_at 不为空时，使用该模型修订的自动处置改为人工确认，由管理员恢复。
CREATE TABLE triage_calibrations (
 tenant_id text NOT NULL REFERENCES tenants(id),
 provider_id text NOT NULL,
 provider_revision bigint NOT NULL CHECK(provider_revision>0),
 report jsonb NOT NULL CHECK(jsonb_typeof(report)='object'),
 computed_at timestamptz NOT NULL,
 suspension_id text,
 suspended_at timestamptz,
 resumed_at timestamptz,
 resumed_by text,
 PRIMARY KEY(tenant_id,provider_id,provider_revision),
 CHECK((suspension_id IS NULL)=(suspended_at IS NULL))
);
ALTER TABLE triage_calibrations ENABLE ROW LEVEL SECURITY;
ALTER TABLE triage_calibrations FORCE ROW LEVEL SECURITY;
CREATE POLICY triage_calibration_scope ON triage_calibrations
 USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));
-- 研判完成时固定换算结果，后续评估、确认和复核使用同一数值。
ALTER TABLE alert_triage_jobs ADD COLUMN calibration jsonb;
CREATE INDEX alert_triage_calibration_samples ON alert_triage_jobs(tenant_id,provider_id,provider_revision,event_id,created_at DESC)
 WHERE state='succeeded' AND answer->>'verdict'='confirmed';
ALTER TABLE response_notification_outbox DROP CONSTRAINT response_notification_outbox_kind_check;
ALTER TABLE response_notification_outbox ADD CONSTRAINT response_notification_outbox_kind_check CHECK(kind IN ('decision_pending','decision_notification','playbook_pending','playbook_unknown','playbook_notification','device_failed','device_unknown','emergency_started','emergency_resumed','calibration_degraded'));

-- +goose Down
DELETE FROM response_notification_outbox WHERE kind='calibration_degraded';
ALTER TABLE response_notification_outbox DROP CONSTRAINT response_notification_outbox_kind_check;
ALTER TABLE response_notification_outbox ADD CONSTRAINT response_notification_outbox_kind_check CHECK(kind IN ('decision_pending','decision_notification','playbook_pending','playbook_unknown','playbook_notification','device_failed','device_unknown','emergency_started','emergency_resumed'));
DROP INDEX alert_triage_calibration_samples;
ALTER TABLE alert_triage_jobs DROP COLUMN calibration;
DROP TABLE triage_calibrations;
