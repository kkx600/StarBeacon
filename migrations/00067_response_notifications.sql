-- +goose Up
ALTER TABLE notification_channels DROP CONSTRAINT notification_streams_valid;
ALTER TABLE notification_channels ADD CONSTRAINT notification_streams_valid CHECK(
 jsonb_typeof(streams)='array' AND jsonb_array_length(streams) BETWEEN 1 AND 5
 AND streams <@ '["alerts","operations","logins","quality","response"]'::jsonb
 AND jsonb_array_length(streams)=((streams ? 'alerts')::integer+(streams ? 'operations')::integer+(streams ? 'logins')::integer+(streams ? 'quality')::integer+(streams ? 'response')::integer)
 AND (kind IN('syslog_tls','syslog_tcp') OR streams <@ '["alerts","quality","response"]'::jsonb)
);
-- 既有质量订阅已收取处置提醒。保留原订阅，新增独立的路由选择，连接密文与修订号保持原值。
-- +goose StatementBegin
DO $$
DECLARE scope text;
BEGIN
 FOR scope IN SELECT id FROM tenants LOOP
  PERFORM set_config('starbeacon.tenant_id',scope,true);
  UPDATE notification_channels SET streams=streams||'["response"]'::jsonb
   WHERE tenant_id=scope AND streams ? 'quality';
 END LOOP;
 PERFORM set_config('starbeacon.tenant_id','',true);
END $$;
-- +goose StatementEnd

CREATE TABLE response_notification_outbox (
 tenant_id text NOT NULL REFERENCES tenants(id),
 kind text NOT NULL CHECK(kind IN ('decision_pending','playbook_pending','playbook_unknown','device_failed','device_unknown','emergency_started','emergency_resumed')),
 object_id text NOT NULL CHECK(object_id ~ '^[a-z0-9][a-z0-9_-]{0,63}$'),
 step smallint NOT NULL CHECK(step BETWEEN 0 AND 32),
 occurred_at timestamptz NOT NULL, confirm_until timestamptz,
 processed boolean NOT NULL DEFAULT false, expires_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,kind,object_id,step),
 CHECK((kind='decision_pending')=(confirm_until IS NOT NULL)),
 CHECK(confirm_until IS NULL OR confirm_until>occurred_at),
 CHECK((kind IN ('playbook_pending','playbook_unknown'))=(step>0))
);
CREATE INDEX response_notification_ready ON response_notification_outbox(tenant_id,occurred_at,kind,object_id,step)
 WHERE NOT processed;
CREATE INDEX response_notification_expiry ON response_notification_outbox(tenant_id,expires_at);
ALTER TABLE response_notification_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE response_notification_outbox FORCE ROW LEVEL SECURITY;
CREATE POLICY response_notification_scope ON response_notification_outbox
 USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));
CREATE POLICY response_notification_expiry_delete ON response_notification_outbox AS RESTRICTIVE FOR DELETE USING(expires_at<=now());
ALTER TABLE retention_maintenance DROP CONSTRAINT retention_maintenance_next_category_check;
ALTER TABLE retention_maintenance ADD CONSTRAINT retention_maintenance_next_category_check CHECK(next_category BETWEEN 0 AND 53);

-- +goose Down
-- +goose StatementBegin
DO $$
DECLARE scope text;
BEGIN
 FOR scope IN SELECT id FROM tenants LOOP
  PERFORM set_config('starbeacon.tenant_id',scope,true);
  IF EXISTS(SELECT 1 FROM notification_channels WHERE tenant_id=scope AND streams ? 'response')
   OR EXISTS(SELECT 1 FROM response_notification_outbox WHERE tenant_id=scope AND NOT processed)
   OR EXISTS(SELECT 1 FROM notification_batches WHERE tenant_id=scope AND message ? 'response') THEN
   RAISE EXCEPTION '处置订阅、待投递事件或投递记录仍存在，不能隐式丢弃';
  END IF;
  UPDATE retention_maintenance SET next_category=0 WHERE tenant_id=scope AND next_category>51;
 END LOOP;
 PERFORM set_config('starbeacon.tenant_id','',true);
END $$;
-- +goose StatementEnd
DROP TABLE response_notification_outbox;
ALTER TABLE retention_maintenance DROP CONSTRAINT retention_maintenance_next_category_check;
ALTER TABLE retention_maintenance ADD CONSTRAINT retention_maintenance_next_category_check CHECK(next_category BETWEEN 0 AND 51);
ALTER TABLE notification_channels DROP CONSTRAINT notification_streams_valid;
ALTER TABLE notification_channels ADD CONSTRAINT notification_streams_valid CHECK(
 jsonb_typeof(streams)='array' AND jsonb_array_length(streams) BETWEEN 1 AND 4
 AND streams <@ '["alerts","operations","logins","quality"]'::jsonb
 AND jsonb_array_length(streams)=((streams ? 'alerts')::integer+(streams ? 'operations')::integer+(streams ? 'logins')::integer+(streams ? 'quality')::integer)
 AND (kind IN('syslog_tls','syslog_tcp') OR streams <@ '["alerts","quality"]'::jsonb)
);
