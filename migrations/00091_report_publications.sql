-- +goose Up
ALTER TABLE analysis_jobs DROP CONSTRAINT analysis_jobs_kind_check;
ALTER TABLE analysis_jobs ADD CONSTRAINT analysis_jobs_kind_check CHECK(kind IN ('chat','daily','weekly','monthly','topic'));

CREATE TABLE report_publications (
 tenant_id text NOT NULL REFERENCES tenants(id), report_id text NOT NULL,
 state text NOT NULL CHECK(state IN ('draft','pending','approved','published')),
 revision bigint NOT NULL CHECK(revision>0), updated_by text NOT NULL, updated_at timestamptz NOT NULL DEFAULT now(), published_at timestamptz,
 PRIMARY KEY(tenant_id,report_id),
 FOREIGN KEY(tenant_id,report_id) REFERENCES analysis_jobs(tenant_id,id) ON DELETE CASCADE,
 CHECK((state='published')=(published_at IS NOT NULL))
);
ALTER TABLE report_publications ENABLE ROW LEVEL SECURITY;
ALTER TABLE report_publications FORCE ROW LEVEL SECURITY;
CREATE POLICY report_publication_scope ON report_publications
 USING(tenant_id=current_setting('starbeacon.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));

ALTER TABLE notification_channels DROP CONSTRAINT notification_streams_valid;
ALTER TABLE notification_channels ADD CONSTRAINT notification_streams_valid CHECK(
 jsonb_typeof(streams)='array' AND jsonb_array_length(streams) BETWEEN 1 AND 6
 AND streams <@ '["alerts","operations","logins","quality","response","reports"]'::jsonb
 AND jsonb_array_length(streams)=((streams ? 'alerts')::integer+(streams ? 'operations')::integer+(streams ? 'logins')::integer+(streams ? 'quality')::integer+(streams ? 'response')::integer+(streams ? 'reports')::integer)
 AND (kind IN('syslog_tls','syslog_tcp') OR streams <@ '["alerts","quality","response","reports"]'::jsonb)
);

-- +goose Down
ALTER TABLE notification_channels DROP CONSTRAINT notification_streams_valid;
ALTER TABLE notification_channels ADD CONSTRAINT notification_streams_valid CHECK(
 jsonb_typeof(streams)='array' AND jsonb_array_length(streams) BETWEEN 1 AND 5
 AND streams <@ '["alerts","operations","logins","quality","response"]'::jsonb
 AND jsonb_array_length(streams)=((streams ? 'alerts')::integer+(streams ? 'operations')::integer+(streams ? 'logins')::integer+(streams ? 'quality')::integer+(streams ? 'response')::integer)
 AND (kind IN('syslog_tls','syslog_tcp') OR streams <@ '["alerts","quality","response"]'::jsonb)
);
ALTER TABLE analysis_jobs DROP CONSTRAINT analysis_jobs_kind_check;
ALTER TABLE analysis_jobs ADD CONSTRAINT analysis_jobs_kind_check CHECK(kind IN ('chat','daily','weekly','monthly'));
DROP TABLE report_publications;
