-- +goose Up
ALTER TABLE report_publications ADD COLUMN tracked_family_id text, ADD COLUMN next_alert_check_at timestamptz,
 ADD COLUMN check_lease_until timestamptz, ADD COLUMN checked_impact_generation bigint NOT NULL DEFAULT 0;
CREATE UNIQUE INDEX report_revision_current_head ON report_publications(tenant_id,tracked_family_id) WHERE tracked_family_id IS NOT NULL;
CREATE INDEX report_revision_due ON report_publications(tenant_id,checked_impact_generation,next_alert_check_at) WHERE tracked_family_id IS NOT NULL;

-- 独立报告继续保留创建时的出处，原报告按自身留存期清理。
ALTER TABLE analysis_jobs ADD COLUMN source_family_id text, ADD COLUMN source_report_id text,
 ADD COLUMN source_report_revision bigint, ADD COLUMN revision_reason text,
 ADD CONSTRAINT analysis_correction_check CHECK (
  (source_family_id IS NULL AND source_report_id IS NULL AND source_report_revision IS NULL AND revision_reason IS NULL) OR
  (source_family_id IS NOT NULL AND source_report_id IS NOT NULL AND source_report_id<>id
   AND source_report_revision IS NOT NULL AND source_report_revision>0 AND source_report_revision<revision
   AND revision_reason IS NOT NULL AND revision_reason IN ('alerts','assets','alerts_assets') AND kind<>'chat' AND provider_id IS NULL));
CREATE INDEX analysis_report_family ON analysis_jobs(tenant_id,source_family_id,revision DESC) WHERE source_family_id IS NOT NULL;

-- 每个租户一行，与人工研判一起提交；一次巡检合并期间的全部补录。
CREATE TABLE report_impact_generations (tenant_id text PRIMARY KEY REFERENCES tenants(id), generation bigint NOT NULL CHECK(generation>0));
ALTER TABLE report_impact_generations ENABLE ROW LEVEL SECURITY;
ALTER TABLE report_impact_generations FORCE ROW LEVEL SECURITY;
CREATE POLICY report_impact_generation_scope ON report_impact_generations
 USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));

-- +goose StatementBegin
DO $$ DECLARE scope text; BEGIN
 IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='starbeacon_app') THEN
  GRANT SELECT,INSERT,UPDATE ON report_impact_generations TO starbeacon_app;
 END IF;
 FOR scope IN SELECT id FROM tenants LOOP
  PERFORM set_config('starbeacon.tenant_id',scope,true);
  INSERT INTO report_impact_generations SELECT scope,1 WHERE EXISTS
   (SELECT 1 FROM alert_assessment_changes WHERE tenant_id=scope AND record->>'basis'='human' AND expires_at>now());
  UPDATE report_publications r SET tracked_family_id=r.report_id,
   next_alert_check_at=CASE WHEN EXISTS (SELECT 1 FROM jsonb_array_elements(
    CASE WHEN jsonb_typeof(j.evidence->'segments')='array' THEN j.evidence->'segments' ELSE '[]'::jsonb END) s
    WHERE (s->'alert_progress'->>'state') IS DISTINCT FROM 'complete') THEN now() END
   FROM analysis_jobs j WHERE r.tenant_id=scope AND r.state='published' AND j.tenant_id=r.tenant_id AND j.id=r.report_id
   AND j.expires_at>now() AND jsonb_typeof(j.evidence->'segments')='array' AND j.evidence->'segments'<>'[]'::jsonb;
 END LOOP;
 PERFORM set_config('starbeacon.tenant_id','',true);
END $$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE report_impact_generations;
DROP INDEX analysis_report_family;
ALTER TABLE analysis_jobs DROP CONSTRAINT analysis_correction_check, DROP COLUMN source_family_id, DROP COLUMN source_report_id, DROP COLUMN source_report_revision, DROP COLUMN revision_reason;
ALTER TABLE report_publications DROP COLUMN tracked_family_id, DROP COLUMN next_alert_check_at, DROP COLUMN check_lease_until, DROP COLUMN checked_impact_generation;
