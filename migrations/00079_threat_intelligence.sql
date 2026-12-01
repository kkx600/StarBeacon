-- +goose Up
CREATE TABLE intelligence_sources (
 tenant_id text NOT NULL REFERENCES tenants(id), id text NOT NULL,
 revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991),
 state text NOT NULL CHECK(state IN('active','paused','withdrawn')),
 spec jsonb NOT NULL CHECK(jsonb_typeof(spec)='object'), credential text NOT NULL,
 cursor text NOT NULL DEFAULT '', updated_at timestamptz NOT NULL DEFAULT now(), active_since timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(tenant_id,id)
);
CREATE TABLE intelligence_versions (
 tenant_id text NOT NULL, source_id text NOT NULL, upstream_id text NOT NULL, version text NOT NULL,
 kind text NOT NULL, value text NOT NULL, direction text NOT NULL CHECK(direction IN('','src','dst')),
 state text NOT NULL CHECK(state IN('active','unsupported','withdrawn')),
 valid_from timestamptz NOT NULL, valid_until timestamptz, evidence_ref text NOT NULL, fingerprint text NOT NULL,
 network inet,
 PRIMARY KEY(tenant_id,source_id,upstream_id,version),
 FOREIGN KEY(tenant_id,source_id) REFERENCES intelligence_sources(tenant_id,id),
 CHECK(valid_until IS NULL OR valid_until>valid_from),
 CHECK((network IS NOT NULL)=(kind='cidr'))
);
CREATE INDEX intelligence_value_match ON intelligence_versions(tenant_id,kind,value) WHERE state='active' AND kind<>'cidr';
CREATE INDEX intelligence_network_match ON intelligence_versions USING gist(network inet_ops) WHERE state='active' AND kind='cidr';
CREATE TABLE intelligence_memberships (
 tenant_id text NOT NULL, source_id text NOT NULL, upstream_id text NOT NULL, version text NOT NULL,
 admitted bigint NOT NULL CHECK(admitted>=2), admitted_at timestamptz NOT NULL DEFAULT clock_timestamp(), retired bigint CHECK(retired>admitted),
 PRIMARY KEY(tenant_id,source_id,upstream_id,admitted),
 FOREIGN KEY(tenant_id,source_id,upstream_id,version) REFERENCES intelligence_versions(tenant_id,source_id,upstream_id,version)
);
CREATE UNIQUE INDEX intelligence_current_version ON intelligence_memberships(tenant_id,source_id,upstream_id) INCLUDE(version) WHERE retired IS NULL;
CREATE TABLE intelligence_syncs (
 tenant_id text NOT NULL, id text NOT NULL, source_id text NOT NULL, revision bigint NOT NULL,
 request_hash text NOT NULL, mode text NOT NULL CHECK(mode IN('incremental','full')),
 state text NOT NULL CHECK(state IN('succeeded','failed')), code text NOT NULL, evidence_sha256 text NOT NULL DEFAULT '',
 supported integer NOT NULL CHECK(supported>=0), skipped integer NOT NULL CHECK(skipped>=0), withdrawn integer NOT NULL CHECK(withdrawn>=0),
 created_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL DEFAULT now()+interval '180 days',
 PRIMARY KEY(tenant_id,id), FOREIGN KEY(tenant_id,source_id) REFERENCES intelligence_sources(tenant_id,id)
);
CREATE INDEX intelligence_sync_time ON intelligence_syncs(tenant_id,created_at DESC,id);
CREATE INDEX intelligence_sync_expiry ON intelligence_syncs(tenant_id,expires_at);
CREATE TABLE intelligence_history_jobs (
 tenant_id text NOT NULL REFERENCES tenants(id), id text NOT NULL, actor_id text NOT NULL, actor_revision bigint NOT NULL,
 request_hash text NOT NULL, input jsonb NOT NULL, snapshot jsonb NOT NULL,
 state text NOT NULL CHECK(state IN('queued','running','succeeded','failed')), code text NOT NULL DEFAULT '',
 river_job_id bigint NOT NULL DEFAULT 0, attempt integer NOT NULL DEFAULT 0,
 scanned integer NOT NULL DEFAULT 0, hits integer NOT NULL DEFAULT 0, coverage jsonb NOT NULL DEFAULT '{}'::jsonb,
 created_at timestamptz NOT NULL DEFAULT now(), finished_at timestamptz, expires_at timestamptz NOT NULL DEFAULT now()+interval '180 days',
 PRIMARY KEY(tenant_id,id)
);
CREATE INDEX intelligence_history_time ON intelligence_history_jobs(tenant_id,created_at DESC,id);
CREATE INDEX intelligence_history_expiry ON intelligence_history_jobs(tenant_id,expires_at);
CREATE TABLE intelligence_hits (
 tenant_id text NOT NULL, origin_id text NOT NULL, id text NOT NULL,
 source_id text NOT NULL, upstream_id text NOT NULL, version text NOT NULL,
 event_id text NOT NULL, raw_sha256 text NOT NULL CHECK(raw_sha256 ~ '^[a-f0-9]{64}$'),
 observed_at timestamptz NOT NULL, record jsonb NOT NULL CHECK(jsonb_typeof(record)='object'),
 expires_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,origin_id,id),
 FOREIGN KEY(tenant_id,source_id,upstream_id,version) REFERENCES intelligence_versions(tenant_id,source_id,upstream_id,version)
);
CREATE INDEX intelligence_hit_time ON intelligence_hits(tenant_id,origin_id,observed_at DESC,id);
CREATE INDEX intelligence_hit_expiry ON intelligence_hits(tenant_id,expires_at);
CREATE TABLE intelligence_gaps (
 tenant_id text NOT NULL REFERENCES tenants(id), day date NOT NULL, latest_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL, PRIMARY KEY(tenant_id,day)
);
CREATE INDEX intelligence_gap_expiry ON intelligence_gaps(tenant_id,expires_at);

-- +goose StatementBegin
DO $$
DECLARE name text;
BEGIN
 FOR name IN SELECT unnest(ARRAY['intelligence_sources','intelligence_versions','intelligence_memberships','intelligence_syncs','intelligence_history_jobs','intelligence_hits','intelligence_gaps']) LOOP
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY',name);
  EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY',name);
  EXECUTE format('CREATE POLICY intelligence_scope ON %I USING(tenant_id=current_setting(''starbeacon.tenant_id'',true)) WITH CHECK(tenant_id=current_setting(''starbeacon.tenant_id'',true))',name);
 END LOOP;
END $$;
-- +goose StatementEnd

ALTER TABLE retention_maintenance DROP CONSTRAINT retention_maintenance_next_category_check;
ALTER TABLE retention_maintenance ADD CONSTRAINT retention_maintenance_next_category_check CHECK(next_category BETWEEN 0 AND 57);

-- +goose Down
-- +goose StatementBegin
DO $$
DECLARE scope text;
BEGIN
 FOR scope IN SELECT id FROM tenants LOOP
  PERFORM set_config('starbeacon.tenant_id',scope,true);
  UPDATE retention_maintenance SET next_category=0 WHERE tenant_id=scope AND next_category>53;
 END LOOP;
 PERFORM set_config('starbeacon.tenant_id','',true);
END $$;
-- +goose StatementEnd
ALTER TABLE retention_maintenance DROP CONSTRAINT retention_maintenance_next_category_check;
ALTER TABLE retention_maintenance ADD CONSTRAINT retention_maintenance_next_category_check CHECK(next_category BETWEEN 0 AND 53);
DROP TABLE intelligence_gaps,intelligence_hits,intelligence_history_jobs,intelligence_syncs,intelligence_memberships,intelligence_versions,intelligence_sources;
