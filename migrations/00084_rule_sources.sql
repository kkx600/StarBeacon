-- +goose Up
CREATE TABLE rule_sources (
 tenant_id text NOT NULL REFERENCES tenants(id), id text NOT NULL,
 revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991),
 channel jsonb NOT NULL CHECK(jsonb_typeof(channel)='object'),
 root_metadata bytea NOT NULL CHECK(octet_length(root_metadata) BETWEEN 1 AND 65536),
 root_sha256 text NOT NULL CHECK(root_sha256 ~ '^[a-f0-9]{64}$'),
 enabled boolean NOT NULL, owner_id text NOT NULL, owner_revision bigint NOT NULL CHECK(owner_revision>0),
 last_state text NOT NULL DEFAULT 'idle' CHECK(last_state IN('idle','verified','failed')),
 last_code text NOT NULL DEFAULT '', last_checked_at timestamptz,
 next_at timestamptz, lease_token text, lease_until timestamptz,
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,id),
 CHECK((lease_token IS NULL)=(lease_until IS NULL))
);
CREATE INDEX rule_source_due ON rule_sources(tenant_id,next_at,id) WHERE enabled AND next_at IS NOT NULL;

CREATE TABLE rule_source_metadata (
 tenant_id text NOT NULL, source_id text NOT NULL,
 role text NOT NULL CHECK(octet_length(role) BETWEEN 1 AND 256),
 payload bytea NOT NULL CHECK(octet_length(payload) BETWEEN 1 AND 524288),
 PRIMARY KEY(tenant_id,source_id,role),
 FOREIGN KEY(tenant_id,source_id) REFERENCES rule_sources(tenant_id,id)
);

CREATE TABLE rule_source_snapshots (
 tenant_id text NOT NULL, source_id text NOT NULL, id text NOT NULL,
 proof jsonb NOT NULL CHECK(jsonb_typeof(proof)='object'),
 rules_text text NOT NULL CHECK(octet_length(rules_text) BETWEEN 1 AND 921600),
 rules_sha256 text NOT NULL CHECK(rules_sha256 ~ '^[a-f0-9]{64}$'),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 verified_until timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,source_id,id),
 FOREIGN KEY(tenant_id,source_id) REFERENCES rule_sources(tenant_id,id)
);
CREATE INDEX rule_source_snapshots_latest ON rule_source_snapshots(tenant_id,source_id,created_at DESC,id DESC);

CREATE TABLE rule_source_versions (
 tenant_id text NOT NULL, source_id text NOT NULL,
 sid bigint NOT NULL CHECK(sid BETWEEN 1 AND 4294967295), revision bigint NOT NULL CHECK(revision BETWEEN 0 AND 4294967295),
 sha256 text NOT NULL CHECK(sha256 ~ '^[a-f0-9]{64}$'),
 PRIMARY KEY(tenant_id,source_id,sid,revision),
 FOREIGN KEY(tenant_id,source_id) REFERENCES rule_sources(tenant_id,id)
);

ALTER TABLE rule_packages ADD COLUMN source_id text, ADD COLUMN source_snapshot_id text;
ALTER TABLE rule_packages ADD CONSTRAINT rule_package_source_snapshot
 FOREIGN KEY(tenant_id,source_id,source_snapshot_id) REFERENCES rule_source_snapshots(tenant_id,source_id,id),
 ADD CONSTRAINT rule_package_source_pair CHECK((source_id IS NULL)=(source_snapshot_id IS NULL));

-- +goose StatementBegin
DO $$
DECLARE name text;
BEGIN
 FOR name IN SELECT unnest(ARRAY['rule_sources','rule_source_metadata','rule_source_snapshots','rule_source_versions']) LOOP
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY',name);
  EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY',name);
  EXECUTE format('CREATE POLICY rule_source_scope ON %I USING (tenant_id=current_setting(''starbeacon.tenant_id'',true)) WITH CHECK (tenant_id=current_setting(''starbeacon.tenant_id'',true))',name);
 END LOOP;
END $$;
-- +goose StatementEnd

-- +goose Down
ALTER TABLE rule_packages DROP COLUMN source_id,DROP COLUMN source_snapshot_id;
DROP TABLE rule_source_versions,rule_source_snapshots,rule_source_metadata,rule_sources;
