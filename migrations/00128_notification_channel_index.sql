-- +goose Up
-- 限速的渠道会积压大量投递。投递记录渠道后，领取时先选可以发送的渠道，不再逐条关联全部积压。
ALTER TABLE notification_deliveries NO FORCE ROW LEVEL SECURITY;
ALTER TABLE notification_batches NO FORCE ROW LEVEL SECURITY;
ALTER TABLE notification_deliveries ADD COLUMN channel_id text;
UPDATE notification_deliveries d SET channel_id=b.channel_id FROM notification_batches b WHERE b.tenant_id=d.tenant_id AND b.id=d.batch_id;
ALTER TABLE notification_deliveries ALTER COLUMN channel_id SET NOT NULL;
ALTER TABLE notification_deliveries FORCE ROW LEVEL SECURITY;
ALTER TABLE notification_batches FORCE ROW LEVEL SECURITY;
DROP INDEX notification_pending;
CREATE INDEX notification_pending ON notification_deliveries(tenant_id,channel_id,urgent DESC,next_attempt_at,id) WHERE state IN ('queued','retry');

-- +goose Down
DROP INDEX notification_pending;
ALTER TABLE notification_deliveries DROP COLUMN channel_id;
CREATE INDEX notification_pending ON notification_deliveries(tenant_id,urgent DESC,next_attempt_at,id) WHERE state IN ('queued','retry');
