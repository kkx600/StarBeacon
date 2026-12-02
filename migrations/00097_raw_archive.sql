-- +goose Up
ALTER TABLE notification_channels DROP CONSTRAINT notification_streams_valid;
ALTER TABLE notification_channels ADD CONSTRAINT notification_streams_valid CHECK(
 jsonb_typeof(streams)='array' AND jsonb_array_length(streams) BETWEEN 1 AND 7
 AND streams <@ '["alerts","operations","logins","quality","response","reports","raw_archive"]'::jsonb
 AND jsonb_array_length(streams)=((streams ? 'alerts')::integer+(streams ? 'operations')::integer+(streams ? 'logins')::integer+
  (streams ? 'quality')::integer+(streams ? 'response')::integer+(streams ? 'reports')::integer+(streams ? 'raw_archive')::integer)
 AND (kind IN('syslog_tls','syslog_tcp') OR streams <@ '["alerts","quality","response","reports"]'::jsonb)
);
CREATE TABLE raw_archive_cursors (
 tenant_id text NOT NULL, channel_id text NOT NULL, revision bigint NOT NULL,
 starts_at timestamptz NOT NULL, next_sequence bigint NOT NULL DEFAULT 1 CHECK(next_sequence>0),
 last_sequence bigint NOT NULL DEFAULT 0 CHECK(last_sequence>=0), last_written_at timestamptz,
 state text NOT NULL DEFAULT 'pending' CHECK(state IN('pending','idle','transport_written','retry','uncertain','failed')),
 code text NOT NULL DEFAULT '', gap_possible boolean NOT NULL DEFAULT false,
 next_at timestamptz NOT NULL DEFAULT now(), lease text, lease_until timestamptz,
 PRIMARY KEY(tenant_id,channel_id), FOREIGN KEY(tenant_id,channel_id) REFERENCES notification_channels(tenant_id,id)
);
CREATE INDEX raw_archive_due ON raw_archive_cursors(tenant_id,next_at,channel_id);
ALTER TABLE raw_archive_cursors ENABLE ROW LEVEL SECURITY;
ALTER TABLE raw_archive_cursors FORCE ROW LEVEL SECURITY;
CREATE POLICY raw_archive_scope ON raw_archive_cursors
 USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
 IF EXISTS(SELECT 1 FROM notification_channels WHERE streams ? 'raw_archive') THEN
  RAISE EXCEPTION '请先停用并取消原始日志归档订阅，再回退迁移';
 END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE notification_channels DROP CONSTRAINT notification_streams_valid;
ALTER TABLE notification_channels ADD CONSTRAINT notification_streams_valid CHECK(
 jsonb_typeof(streams)='array' AND jsonb_array_length(streams) BETWEEN 1 AND 6
 AND streams <@ '["alerts","operations","logins","quality","response","reports"]'::jsonb
 AND jsonb_array_length(streams)=((streams ? 'alerts')::integer+(streams ? 'operations')::integer+(streams ? 'logins')::integer+
  (streams ? 'quality')::integer+(streams ? 'response')::integer+(streams ? 'reports')::integer)
 AND (kind IN('syslog_tls','syslog_tcp') OR streams <@ '["alerts","quality","response","reports"]'::jsonb)
);
DROP TABLE raw_archive_cursors;
