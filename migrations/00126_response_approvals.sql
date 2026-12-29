-- +goose Up
-- 人工下发的封禁和隔离可以要求审批。manual_approvers 按级别列出审批人，空数组表示不需要审批。
ALTER TABLE decision_automation_settings ADD COLUMN manual_approvers jsonb NOT NULL DEFAULT '[]'
 CHECK(jsonb_typeof(manual_approvers)='array' AND jsonb_array_length(manual_approvers)<=3);
CREATE TABLE response_requests (
 tenant_id text NOT NULL REFERENCES tenants(id), id text NOT NULL,
 sensor_id text NOT NULL, kind text NOT NULL CHECK(kind IN ('response.block','response.isolate')),
 intent jsonb NOT NULL CHECK(jsonb_typeof(intent)='object'),
 key_hash text NOT NULL, input_hash text NOT NULL,
 -- 提交时的审批级别，之后修改设置不影响已经提交的申请。approvals 是已经确认的人。
 approver_ids jsonb NOT NULL CHECK(jsonb_typeof(approver_ids)='array' AND jsonb_array_length(approver_ids) BETWEEN 1 AND 3),
 approvals jsonb NOT NULL DEFAULT '[]' CHECK(jsonb_typeof(approvals)='array' AND jsonb_array_length(approvals)<=3),
 created_by text NOT NULL REFERENCES users(id), created_revision bigint NOT NULL CHECK(created_revision>0),
 state text NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','issued','rejected','withdrawn')),
 note text NOT NULL DEFAULT '', task_id text NOT NULL DEFAULT '',
 created_at timestamptz NOT NULL, confirm_until timestamptz NOT NULL CHECK(confirm_until>created_at),
 closed_at timestamptz, expires_at timestamptz NOT NULL CHECK(expires_at>created_at),
 PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,created_by,key_hash),
 CHECK((state='pending')=(closed_at IS NULL)), CHECK((state='issued')=(task_id<>'')),
 FOREIGN KEY(tenant_id,sensor_id) REFERENCES sensors(tenant_id,id)
);
CREATE INDEX response_request_recent ON response_requests(tenant_id,created_at DESC,id DESC);
CREATE INDEX response_request_expiry ON response_requests(tenant_id,expires_at,id);
ALTER TABLE response_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE response_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY response_request_scope ON response_requests
 USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));
CREATE POLICY response_request_expiry_delete ON response_requests AS RESTRICTIVE FOR DELETE USING(expires_at<=now());

-- 多级审批逐级通知，level 为等待确认的级别，第一级为 0。
ALTER TABLE response_notification_outbox ADD COLUMN level smallint NOT NULL DEFAULT 0 CHECK(level BETWEEN 0 AND 3);
ALTER TABLE response_notification_outbox DROP CONSTRAINT response_notification_outbox_pkey;
ALTER TABLE response_notification_outbox ADD PRIMARY KEY(tenant_id,kind,object_id,step,level);
ALTER TABLE response_notification_outbox DROP CONSTRAINT response_notification_outbox_kind_check;
ALTER TABLE response_notification_outbox ADD CONSTRAINT response_notification_outbox_kind_check CHECK(kind IN ('decision_pending','decision_notification','playbook_pending','playbook_unknown','playbook_notification','device_failed','device_unknown','emergency_started','emergency_resumed','calibration_degraded','executor_switched','request_pending'));
ALTER TABLE response_notification_outbox DROP CONSTRAINT response_notification_outbox_check;
ALTER TABLE response_notification_outbox ADD CONSTRAINT response_notification_outbox_deadline_check CHECK((kind IN ('decision_pending','request_pending'))=(confirm_until IS NOT NULL));

ALTER TABLE retention_maintenance DROP CONSTRAINT retention_maintenance_next_category_check;
ALTER TABLE retention_maintenance ADD CONSTRAINT retention_maintenance_next_category_check CHECK(next_category BETWEEN 0 AND 70);
ALTER FUNCTION public.retained_records() RENAME TO retained_records_v2;
-- +goose StatementBegin
CREATE FUNCTION public.retained_records() RETURNS TABLE(category text,relation text,expiry text,formula text,condition text)
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,public,pg_temp AS $$
 SELECT * FROM public.retained_records_v2()
 UNION ALL SELECT 'operations','response_requests','expires_at','t.created_at+$1','true'
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.retained_records() FROM PUBLIC;

-- +goose Down
DROP FUNCTION public.retained_records();
ALTER FUNCTION public.retained_records_v2() RENAME TO retained_records;
UPDATE retention_maintenance SET next_category=0 WHERE next_category>69;
ALTER TABLE retention_maintenance DROP CONSTRAINT retention_maintenance_next_category_check;
ALTER TABLE retention_maintenance ADD CONSTRAINT retention_maintenance_next_category_check CHECK(next_category BETWEEN 0 AND 69);
DELETE FROM response_notification_outbox WHERE kind='request_pending' OR level>0;
ALTER TABLE response_notification_outbox DROP CONSTRAINT response_notification_outbox_deadline_check;
ALTER TABLE response_notification_outbox ADD CONSTRAINT response_notification_outbox_check CHECK((kind='decision_pending')=(confirm_until IS NOT NULL));
ALTER TABLE response_notification_outbox DROP CONSTRAINT response_notification_outbox_kind_check;
ALTER TABLE response_notification_outbox ADD CONSTRAINT response_notification_outbox_kind_check CHECK(kind IN ('decision_pending','decision_notification','playbook_pending','playbook_unknown','playbook_notification','device_failed','device_unknown','emergency_started','emergency_resumed','calibration_degraded','executor_switched'));
ALTER TABLE response_notification_outbox DROP CONSTRAINT response_notification_outbox_pkey;
ALTER TABLE response_notification_outbox ADD PRIMARY KEY(tenant_id,kind,object_id,step);
ALTER TABLE response_notification_outbox DROP COLUMN level;
DROP TABLE response_requests;
ALTER TABLE decision_automation_settings DROP COLUMN manual_approvers;
