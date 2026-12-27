-- +goose Up
-- 高危以上告警、处置与测试消息优先投递，不排在低级别告警之后。
ALTER TABLE notification_deliveries ADD COLUMN urgent boolean NOT NULL DEFAULT false;
ALTER TABLE notification_deliveries NO FORCE ROW LEVEL SECURITY;
ALTER TABLE notification_batches NO FORCE ROW LEVEL SECURITY;
UPDATE notification_deliveries d SET urgent=true FROM notification_batches b
 WHERE b.tenant_id=d.tenant_id AND b.id=d.batch_id AND d.state IN('queued','retry')
 AND (b.message->'alerts' @> '[{"severity":"high"}]' OR b.message->'alerts' @> '[{"severity":"critical"}]'
  OR b.message ?| ARRAY['response','gateway','decision_timeout'] OR (b.message->>'test')::boolean);
ALTER TABLE notification_batches FORCE ROW LEVEL SECURITY;
ALTER TABLE notification_deliveries FORCE ROW LEVEL SECURITY;
DROP INDEX notification_pending;
CREATE INDEX notification_pending ON notification_deliveries(tenant_id,urgent DESC,next_attempt_at,id) WHERE state IN('queued','retry');

-- +goose Down
DROP INDEX notification_pending;
CREATE INDEX notification_pending ON notification_deliveries(tenant_id,next_attempt_at,id) WHERE state IN('queued','retry');
ALTER TABLE notification_deliveries DROP COLUMN urgent;
