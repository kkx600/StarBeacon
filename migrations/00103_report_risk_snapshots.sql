-- +goose Up
CREATE TABLE report_risk_snapshots (
 tenant_id text NOT NULL, report_id text NOT NULL,
 audience text NOT NULL CHECK(audience IN ('admin','investigator','observer')),
 group_id text NOT NULL DEFAULT '', member_ids text[] NOT NULL,
 summary jsonb NOT NULL CHECK(jsonb_typeof(summary)='object'),
 receipts jsonb NOT NULL CHECK(jsonb_typeof(receipts)='array'),
 PRIMARY KEY(tenant_id,report_id,audience,group_id),
 FOREIGN KEY(tenant_id,report_id) REFERENCES analysis_jobs(tenant_id,id) ON DELETE CASCADE,
 CHECK(group_id='' OR audience='observer')
);
ALTER TABLE report_risk_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE report_risk_snapshots FORCE ROW LEVEL SECURITY;
CREATE POLICY report_risk_scope ON report_risk_snapshots
 USING(tenant_id=current_setting('starbeacon.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));

-- +goose Down
DROP TABLE report_risk_snapshots;
