-- +goose Up
ALTER TABLE notification_channels ADD COLUMN escalation_seconds integer NOT NULL DEFAULT 0 CHECK(escalation_seconds=0 OR escalation_seconds BETWEEN 60 AND 86400),
 ADD COLUMN notify_recurrence boolean NOT NULL DEFAULT false;
CREATE TABLE notification_alert_episodes (
 tenant_id text NOT NULL, channel_id text NOT NULL, correlation text NOT NULL, id text NOT NULL,
 channel_revision bigint NOT NULL, summary jsonb NOT NULL CHECK(jsonb_typeof(summary)='object'),
 event_id text NOT NULL, occurrence_at timestamptz NOT NULL, severity smallint NOT NULL CHECK(severity BETWEEN 0 AND 4),
 first_phase text NOT NULL DEFAULT '' CHECK(first_phase IN('','recurrence','escalation_severity')),
 due_at timestamptz, expires_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,channel_id,correlation),
 FOREIGN KEY(tenant_id,channel_id) REFERENCES notification_channels(tenant_id,id)
);
CREATE INDEX notification_episode_due ON notification_alert_episodes(tenant_id,due_at,channel_id,correlation) WHERE due_at IS NOT NULL;
CREATE INDEX notification_episode_expiry ON notification_alert_episodes(tenant_id,expires_at);
CREATE INDEX notification_triage_trace ON alert_triage_jobs(tenant_id,event_id,created_at DESC);
ALTER TABLE notification_alert_episodes ENABLE ROW LEVEL SECURITY;
ALTER TABLE notification_alert_episodes FORCE ROW LEVEL SECURITY;
CREATE POLICY notification_episode_scope ON notification_alert_episodes
 USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));
CREATE POLICY notification_episode_expired ON notification_alert_episodes AS RESTRICTIVE FOR DELETE USING(expires_at<=now());

-- +goose Down
DROP INDEX notification_triage_trace;
DROP TABLE notification_alert_episodes;
ALTER TABLE notification_channels DROP COLUMN notify_recurrence,DROP COLUMN escalation_seconds;
