-- +goose Up
-- 原文转发的逐小时对账与补发。小时按平台接收事件的时间划分，对账记录保留 90 天。
ALTER TABLE raw_archive_cursors ADD COLUMN last_received_at timestamptz;
CREATE TABLE raw_archive_hours (
 tenant_id text NOT NULL, channel_id text NOT NULL, hour timestamptz NOT NULL,
 events bigint NOT NULL DEFAULT 0 CHECK(events>=0), frames bigint NOT NULL DEFAULT 0 CHECK(frames>=0),
 resent_events bigint NOT NULL DEFAULT 0 CHECK(resent_events>=0),
 checkpoint_at timestamptz, expires_at timestamptz NOT NULL DEFAULT now()+interval '90 days',
 PRIMARY KEY(tenant_id,channel_id,hour),
 FOREIGN KEY(tenant_id,channel_id) REFERENCES notification_channels(tenant_id,id)
);
CREATE INDEX raw_archive_hour_expiry ON raw_archive_hours(tenant_id,expires_at);
CREATE INDEX raw_archive_checkpoint ON raw_archive_hours(tenant_id,hour) WHERE checkpoint_at IS NULL;
CREATE TABLE raw_archive_resends (
 tenant_id text NOT NULL, id text NOT NULL, channel_id text NOT NULL,
 reason text NOT NULL CHECK(reason IN ('gap','manual')),
 window_start timestamptz NOT NULL, window_end timestamptz NOT NULL CHECK(window_end>window_start),
 state text NOT NULL DEFAULT 'queued' CHECK(state IN ('queued','running','completed','cancelled')),
 code text NOT NULL DEFAULT '', events bigint NOT NULL DEFAULT 0, frames bigint NOT NULL DEFAULT 0,
 position jsonb NOT NULL DEFAULT '[]', created_by text NOT NULL, created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 finished_at timestamptz, next_at timestamptz NOT NULL DEFAULT now(), lease text, lease_until timestamptz,
 expires_at timestamptz NOT NULL DEFAULT now()+interval '90 days',
 PRIMARY KEY(tenant_id,id),
 FOREIGN KEY(tenant_id,channel_id) REFERENCES notification_channels(tenant_id,id)
);
CREATE INDEX raw_archive_resend_due ON raw_archive_resends(tenant_id,next_at) WHERE state IN ('queued','running');
CREATE INDEX raw_archive_resend_expiry ON raw_archive_resends(tenant_id,expires_at);
ALTER TABLE raw_archive_hours ENABLE ROW LEVEL SECURITY;
ALTER TABLE raw_archive_hours FORCE ROW LEVEL SECURITY;
CREATE POLICY raw_archive_hour_scope ON raw_archive_hours
 USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));
ALTER TABLE raw_archive_resends ENABLE ROW LEVEL SECURITY;
ALTER TABLE raw_archive_resends FORCE ROW LEVEL SECURITY;
CREATE POLICY raw_archive_resend_scope ON raw_archive_resends
 USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));
ALTER TABLE retention_maintenance DROP CONSTRAINT retention_maintenance_next_category_check;
ALTER TABLE retention_maintenance ADD CONSTRAINT retention_maintenance_next_category_check CHECK(next_category BETWEEN 0 AND 68);

-- +goose Down
UPDATE retention_maintenance SET next_category=0 WHERE next_category>66;
ALTER TABLE retention_maintenance DROP CONSTRAINT retention_maintenance_next_category_check;
ALTER TABLE retention_maintenance ADD CONSTRAINT retention_maintenance_next_category_check CHECK(next_category BETWEEN 0 AND 66);
DROP TABLE raw_archive_resends,raw_archive_hours;
ALTER TABLE raw_archive_cursors DROP COLUMN last_received_at;
