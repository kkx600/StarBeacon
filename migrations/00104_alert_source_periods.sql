-- +goose Up
ALTER TABLE ingest_sources ADD COLUMN last_alert_delivery_at timestamptz;
CREATE TABLE alert_source_memberships (
 tenant_id text NOT NULL, source_id text NOT NULL, started_at timestamptz NOT NULL, ended_at timestamptz,
 PRIMARY KEY(tenant_id,source_id,started_at), FOREIGN KEY(tenant_id,source_id) REFERENCES ingest_sources(tenant_id,id),
 CHECK(ended_at IS NULL OR ended_at>=started_at)
);
CREATE UNIQUE INDEX alert_source_open_membership ON alert_source_memberships(tenant_id,source_id) WHERE ended_at IS NULL;
-- 从可用的启停回执还原旧来源。旧库没有回执时保留可能参与的时段，等待来源确认。
-- +goose StatementBegin
DO $$ DECLARE scope text; BEGIN
FOR scope IN SELECT id FROM tenants LOOP
 PERFORM set_config('starbeacon.tenant_id',scope,true);
WITH changes AS (
 SELECT s.tenant_id,s.id,a.action,a.created_at,
 lead(a.created_at) OVER(PARTITION BY s.tenant_id,s.id ORDER BY a.created_at,a.id) AS next_at
 FROM ingest_sources s JOIN operation_audits a ON a.tenant_id=s.tenant_id AND a.object_id=s.id
 WHERE s.tenant_id=scope AND s.kind IN ('eve','device') AND a.action IN ('data_source.activate','data_source.pause')
)
INSERT INTO alert_source_memberships
 SELECT c.tenant_id,c.id,c.created_at,coalesce(c.next_at,CASE WHEN s.state<>'active' THEN s.updated_at END)
 FROM changes c JOIN ingest_sources s ON s.tenant_id=c.tenant_id AND s.id=c.id WHERE c.action='data_source.activate';
INSERT INTO alert_source_memberships
 SELECT s.tenant_id,s.id,coalesce((SELECT min(a.created_at) FROM operation_audits a WHERE a.tenant_id=scope AND a.object_id=s.id AND a.action='data_source.create'),'-infinity'::timestamptz),CASE WHEN s.state='paused' THEN s.updated_at END
 FROM ingest_sources s WHERE s.tenant_id=scope AND s.kind IN ('eve','device') AND s.state<>'draft'
 AND NOT EXISTS(SELECT 1 FROM alert_source_memberships m WHERE m.tenant_id=s.tenant_id AND m.source_id=s.id);

END LOOP;
PERFORM set_config('starbeacon.tenant_id','',true);
END $$;
-- +goose StatementEnd

CREATE TABLE alert_source_periods (
 tenant_id text NOT NULL,source_id text NOT NULL,starts_at timestamptz NOT NULL,ends_at timestamptz NOT NULL,
 event_ids text[] NOT NULL, receipt_id text NOT NULL, received_at timestamptz NOT NULL, verified_at timestamptz, expires_at timestamptz NOT NULL, conflicted boolean NOT NULL DEFAULT false,
 PRIMARY KEY(tenant_id,source_id,starts_at,ends_at), FOREIGN KEY(tenant_id,source_id) REFERENCES ingest_sources(tenant_id,id),
 CHECK(ends_at>starts_at AND cardinality(event_ids)<=200)
);
CREATE UNIQUE INDEX alert_source_receipt_identity ON alert_source_periods(tenant_id,receipt_id);
CREATE INDEX alert_source_period_expiry ON alert_source_periods(tenant_id,expires_at);
CREATE INDEX alert_source_periods_end ON alert_source_periods(tenant_id,source_id,ends_at DESC);
-- +goose StatementBegin
DO $$ DECLARE n text; BEGIN
 FOREACH n IN ARRAY ARRAY['alert_source_memberships','alert_source_periods'] LOOP
 EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY',n);
 EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY',n);
 EXECUTE format('CREATE POLICY tenant_scope ON %I USING (tenant_id=current_setting(''starbeacon.tenant_id'',true)) WITH CHECK (tenant_id=current_setting(''starbeacon.tenant_id'',true))',n);
 END LOOP;
END $$;
-- +goose StatementEnd

ALTER TABLE retention_maintenance DROP CONSTRAINT retention_maintenance_next_category_check;
ALTER TABLE retention_maintenance ADD CONSTRAINT retention_maintenance_next_category_check CHECK(next_category BETWEEN 0 AND 63);

-- +goose Down
-- +goose StatementBegin
DO $$ DECLARE scope text; BEGIN
 FOR scope IN SELECT id FROM tenants LOOP
  PERFORM set_config('starbeacon.tenant_id',scope,true);
  UPDATE retention_maintenance SET next_category=0 WHERE tenant_id=scope AND next_category=63;
 END LOOP;
 PERFORM set_config('starbeacon.tenant_id','',true);
END $$;
-- +goose StatementEnd
ALTER TABLE retention_maintenance DROP CONSTRAINT retention_maintenance_next_category_check;
ALTER TABLE retention_maintenance ADD CONSTRAINT retention_maintenance_next_category_check CHECK(next_category BETWEEN 0 AND 62);
DROP TABLE alert_source_periods,alert_source_memberships;
ALTER TABLE ingest_sources DROP COLUMN last_alert_delivery_at;
