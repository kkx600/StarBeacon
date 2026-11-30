-- +goose Up
ALTER TABLE alert_assessments ADD COLUMN alert_at timestamptz;
ALTER TABLE alert_assessments ADD COLUMN received_at timestamptz;
CREATE INDEX alert_assessment_workflow_window ON alert_assessments(tenant_id,alert_at,event_id);
CREATE INDEX alert_assessment_batch_receipt ON alert_assessment_changes(tenant_id,created_by,idempotency_key_hash);
CREATE INDEX incident_alert_case ON incident_alert_links(tenant_id,incident_id,event_id);
CREATE INDEX incident_timeline_triage ON alert_triage_jobs(tenant_id,event_id,raw_sha256);
CREATE INDEX incident_timeline_playbooks ON playbook_runs(tenant_id,(alert->>'event_id'),(alert->>'raw_sha256'));
CREATE INDEX incident_timeline_decisions ON decision_evaluations(tenant_id,(record->'result'->>'event_id'),(record->'result'->>'raw_sha256'));
CREATE VIEW alert_workflow_projection WITH (security_invoker=true) AS
 SELECT tenant_id,event_id,raw_sha256,revision,alert_at,received_at,expires_at,
  record->'spec'->>'status' AS status,record->'spec'->>'verdict' AS verdict,
  COALESCE(record->>'owner_id','') AS owner_id
 FROM alert_assessments;

CREATE TABLE incident_workflow_settings (
 tenant_id text PRIMARY KEY REFERENCES tenants(id),
 revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991),
 definition jsonb NOT NULL CHECK(jsonb_typeof(definition)='object')
);
ALTER TABLE incident_workflow_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE incident_workflow_settings FORCE ROW LEVEL SECURITY;
CREATE POLICY incident_workflow_settings_scope ON incident_workflow_settings
 USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));
ALTER TABLE incident_changes DROP CONSTRAINT incident_changes_operation_check;
ALTER TABLE incident_changes ADD CONSTRAINT incident_changes_operation_check CHECK(operation IN('create','change','auto_create'));

CREATE TABLE incident_postmortems (
 tenant_id text NOT NULL, incident_id text NOT NULL, revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 1000),
 state text NOT NULL CHECK(state IN('draft','pending','approved','rejected')),
 actor_id text NOT NULL, lesson_id text NOT NULL, created_at timestamptz NOT NULL,
 request_hash text NOT NULL, key_hash text NOT NULL, record jsonb NOT NULL CHECK(jsonb_typeof(record)='object'),
 PRIMARY KEY(tenant_id,incident_id,revision),
 UNIQUE(tenant_id,incident_id,actor_id,key_hash),
 FOREIGN KEY(tenant_id,incident_id) REFERENCES incidents(tenant_id,id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX incident_published_lessons ON incident_postmortems(tenant_id,lesson_id) WHERE state='approved';
ALTER TABLE incident_postmortems ENABLE ROW LEVEL SECURITY;
ALTER TABLE incident_postmortems FORCE ROW LEVEL SECURITY;
CREATE POLICY incident_postmortems_scope ON incident_postmortems
 USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));

-- +goose Down
DROP TABLE incident_postmortems;
UPDATE incident_changes SET operation='create' WHERE operation='auto_create';
ALTER TABLE incident_changes DROP CONSTRAINT incident_changes_operation_check;
ALTER TABLE incident_changes ADD CONSTRAINT incident_changes_operation_check CHECK(operation IN('create','change'));
DROP TABLE incident_workflow_settings;
DROP VIEW alert_workflow_projection;
DROP INDEX incident_timeline_decisions,incident_timeline_playbooks,incident_timeline_triage,incident_alert_case;
DROP INDEX alert_assessment_batch_receipt;
DROP INDEX alert_assessment_workflow_window;
ALTER TABLE alert_assessments DROP COLUMN received_at, DROP COLUMN alert_at;
