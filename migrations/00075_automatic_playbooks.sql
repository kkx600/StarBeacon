-- +goose Up
ALTER TABLE playbooks ADD COLUMN publisher_id text REFERENCES users(id), ADD COLUMN publisher_revision bigint,
 ADD COLUMN published_at timestamptz;
ALTER TABLE playbook_runs ADD COLUMN automation jsonb, ADD COLUMN due_at timestamptz,
 ADD COLUMN material jsonb, ADD COLUMN target_key text, ADD COLUMN actor_revision bigint;
ALTER TABLE playbook_runs DROP CONSTRAINT playbook_runs_results_check;
ALTER TABLE playbook_runs ADD CONSTRAINT playbook_runs_results_check CHECK(
 jsonb_typeof(results)='array' AND jsonb_array_length(results) BETWEEN 1 AND CASE WHEN automation IS NULL THEN 16 ELSE 128 END);
ALTER TABLE playbook_runs ADD CONSTRAINT playbook_runs_automation_shape CHECK (
 (automation IS NULL AND material IS NULL AND target_key IS NULL AND due_at IS NULL AND actor_revision IS NULL)
 OR (automation IS NOT NULL AND jsonb_typeof(automation)='object' AND material IS NOT NULL AND jsonb_typeof(material)='object'
  AND target_key IS NOT NULL AND target_key ~ '^[a-f0-9]{64}$' AND actor_revision IS NOT NULL AND actor_revision>0));
CREATE INDEX playbook_run_due ON playbook_runs(tenant_id,due_at,id) WHERE due_at IS NOT NULL;
CREATE INDEX playbook_run_target ON playbook_runs(tenant_id,playbook_id,revision,target_key,created_at DESC,id DESC) WHERE automation IS NOT NULL;
CREATE TABLE playbook_run_events (
 tenant_id text NOT NULL REFERENCES tenants(id), playbook_id text NOT NULL, revision bigint NOT NULL,
 event_id text NOT NULL CHECK(event_id ~ '^[a-f0-9]{64}$'), raw_sha256 text NOT NULL CHECK(raw_sha256 ~ '^[a-f0-9]{64}$'),
 run_id text NOT NULL, recorded_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,playbook_id,revision,event_id),
 FOREIGN KEY(tenant_id,run_id) REFERENCES playbook_runs(tenant_id,id) ON DELETE CASCADE
);
CREATE INDEX playbook_run_event_run ON playbook_run_events(tenant_id,run_id);
ALTER TABLE playbook_run_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE playbook_run_events FORCE ROW LEVEL SECURITY;
CREATE POLICY playbook_run_event_scope ON playbook_run_events
 USING(tenant_id=current_setting('starbeacon.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));
ALTER TABLE sensor_tasks ADD COLUMN playbook_run_id text;
ALTER TABLE sensor_tasks ADD COLUMN playbook_policy_id text;
ALTER TABLE alert_triage_jobs ADD COLUMN playbook_run_id text;
ALTER TABLE response_notification_outbox DROP CONSTRAINT response_notification_outbox_kind_check;
ALTER TABLE response_notification_outbox ADD CONSTRAINT response_notification_outbox_kind_check
 CHECK(kind IN ('decision_pending','decision_notification','playbook_pending','playbook_unknown','playbook_notification','device_failed','device_unknown','emergency_started','emergency_resumed'));
ALTER TABLE response_notification_outbox DROP CONSTRAINT response_notification_outbox_check2;
ALTER TABLE response_notification_outbox ADD CONSTRAINT response_notification_outbox_playbook_step_check
 CHECK((kind IN ('playbook_pending','playbook_unknown','playbook_notification'))=(step>0));
ALTER TABLE response_notification_outbox ADD COLUMN channel_ids text[] NOT NULL DEFAULT '{}' CHECK(cardinality(channel_ids)<=8);

-- +goose Down
-- +goose StatementBegin
DO $$
DECLARE scope text;
BEGIN
 FOR scope IN SELECT id FROM tenants LOOP
  PERFORM set_config('starbeacon.tenant_id',scope,true);
  IF EXISTS(SELECT 1 FROM playbook_revisions WHERE tenant_id=scope AND definition ? 'automation')
   OR EXISTS(SELECT 1 FROM playbook_runs WHERE tenant_id=scope AND automation IS NOT NULL)
   OR EXISTS(SELECT 1 FROM response_notification_outbox WHERE tenant_id=scope AND kind='playbook_notification') THEN
   RAISE EXCEPTION '仍有自动编排修订、运行或通知，不能隐式丢弃';
  END IF;
 END LOOP;
 PERFORM set_config('starbeacon.tenant_id','',true);
END $$;
-- +goose StatementEnd
ALTER TABLE alert_triage_jobs DROP COLUMN playbook_run_id;
ALTER TABLE sensor_tasks DROP COLUMN playbook_run_id, DROP COLUMN playbook_policy_id;
ALTER TABLE response_notification_outbox DROP COLUMN channel_ids;
ALTER TABLE response_notification_outbox DROP CONSTRAINT response_notification_outbox_playbook_step_check;
ALTER TABLE response_notification_outbox ADD CONSTRAINT response_notification_outbox_check2
 CHECK((kind IN ('playbook_pending','playbook_unknown'))=(step>0));
ALTER TABLE response_notification_outbox DROP CONSTRAINT response_notification_outbox_kind_check;
ALTER TABLE response_notification_outbox ADD CONSTRAINT response_notification_outbox_kind_check
 CHECK(kind IN ('decision_pending','decision_notification','playbook_pending','playbook_unknown','device_failed','device_unknown','emergency_started','emergency_resumed'));
DROP TABLE playbook_run_events;
DROP INDEX playbook_run_due;
DROP INDEX playbook_run_target;
ALTER TABLE playbook_runs DROP CONSTRAINT playbook_runs_automation_shape, DROP CONSTRAINT playbook_runs_results_check;
ALTER TABLE playbook_runs DROP COLUMN automation, DROP COLUMN due_at, DROP COLUMN material, DROP COLUMN target_key, DROP COLUMN actor_revision;
ALTER TABLE playbook_runs ADD CONSTRAINT playbook_runs_results_check CHECK(jsonb_typeof(results)='array' AND jsonb_array_length(results) BETWEEN 1 AND 16);
ALTER TABLE playbooks DROP COLUMN publisher_id, DROP COLUMN publisher_revision, DROP COLUMN published_at;
