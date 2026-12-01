-- +goose Up
CREATE TABLE ingest_sources (
 tenant_id text NOT NULL REFERENCES tenants(id), id text NOT NULL,
 kind text NOT NULL CHECK(kind IN('eve','syslog','device')), source_key text NOT NULL,
 sensor_id text NOT NULL, registration_id text NOT NULL, network_domain text NOT NULL,
 name text NOT NULL, owner_id text NOT NULL REFERENCES users(id),
 state text NOT NULL CHECK(state IN('draft','active','paused')),
 revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991),
 events_per_second bigint NOT NULL CHECK(events_per_second BETWEEN 1 AND 1000000),
 bytes_per_second bigint NOT NULL CHECK(bytes_per_second BETWEEN 256 AND 1073741824),
 verified_at timestamptz, binding_sha256 text NOT NULL DEFAULT '', updated_at timestamptz NOT NULL DEFAULT now(),
 token_at timestamptz, event_tokens double precision NOT NULL DEFAULT 0, byte_tokens double precision NOT NULL DEFAULT 0,
 PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,sensor_id,registration_id,kind,source_key),
 FOREIGN KEY(tenant_id,sensor_id,registration_id) REFERENCES sensors(tenant_id,id,registration_id),
 CHECK(state='draft' OR verified_at IS NOT NULL),
 CHECK(binding_sha256='' OR binding_sha256 ~ '^[a-f0-9]{64}$')
);

CREATE TABLE ingest_source_receipts (
 tenant_id text NOT NULL REFERENCES tenants(id), batch_id text NOT NULL,
 sensor_id text NOT NULL, registration_id text NOT NULL, source_ids text[] NOT NULL,
 delivered_at timestamptz, expires_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,batch_id),
 CHECK(batch_id ~ '^[a-f0-9]{64}$'), CHECK(cardinality(source_ids) BETWEEN 1 AND 500)
);
CREATE INDEX ingest_receipt_expiry ON ingest_source_receipts(tenant_id,expires_at);

CREATE TABLE ingest_source_quality (
 tenant_id text NOT NULL, source_id text NOT NULL, arrival_day date NOT NULL,
 metrics jsonb NOT NULL CHECK(jsonb_typeof(metrics)='object'), expires_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,source_id,arrival_day),
 FOREIGN KEY(tenant_id,source_id) REFERENCES ingest_sources(tenant_id,id)
);
CREATE INDEX ingest_quality_expiry ON ingest_source_quality(tenant_id,expires_at);
CREATE TABLE ingest_source_positions (
 tenant_id text NOT NULL, source_id text NOT NULL, stream_id text NOT NULL, epoch text NOT NULL,
 high_sequence text NOT NULL, recent_mask text NOT NULL, expires_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,source_id,stream_id,epoch),
 FOREIGN KEY(tenant_id,source_id) REFERENCES ingest_sources(tenant_id,id)
);
CREATE INDEX ingest_position_expiry ON ingest_source_positions(tenant_id,expires_at);

-- +goose StatementBegin
DO $$ DECLARE name text; BEGIN
 FOREACH name IN ARRAY ARRAY['ingest_sources','ingest_source_receipts','ingest_source_quality','ingest_source_positions'] LOOP
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY',name);
  EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY',name);
  EXECUTE format('CREATE POLICY tenant_scope ON %I USING (tenant_id=current_setting(''starbeacon.tenant_id'',true)) WITH CHECK (tenant_id=current_setting(''starbeacon.tenant_id'',true))',name);
 END LOOP;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE ingest_source_positions, ingest_source_quality, ingest_source_receipts, ingest_sources;
