-- +goose Up
CREATE TABLE governance_audit_archives (
 tenant_id text NOT NULL REFERENCES tenants(id), id text NOT NULL,
 category text NOT NULL CHECK(category IN('operations','logins')),
 first_id bigint NOT NULL CHECK(first_id>0), last_id bigint NOT NULL CHECK(last_id>=first_id),
 record_count integer NOT NULL CHECK(record_count BETWEEN 1 AND 250),
 digest text NOT NULL CHECK(digest ~ '^[a-f0-9]{64}$'),
 signature bytea NOT NULL CHECK(octet_length(signature)=64),
 public_key bytea NOT NULL CHECK(octet_length(public_key)=32),
 object_version text NOT NULL CHECK(length(object_version)>0), bytes bigint NOT NULL CHECK(bytes>0),
 created_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,id)
);
CREATE INDEX governance_audit_archive_expiry ON governance_audit_archives(tenant_id,expires_at,id);
CREATE TABLE governance_audit_holds (
 tenant_id text NOT NULL, archive_id text NOT NULL, held boolean NOT NULL,
 revision bigint NOT NULL DEFAULT 1 CHECK(revision>0), PRIMARY KEY(tenant_id,archive_id),
 FOREIGN KEY(tenant_id,archive_id) REFERENCES governance_audit_archives(tenant_id,id) ON DELETE CASCADE
);
ALTER TABLE governance_audit_archives ENABLE ROW LEVEL SECURITY;
ALTER TABLE governance_audit_archives FORCE ROW LEVEL SECURITY;
CREATE POLICY governance_audit_archives_scope ON governance_audit_archives USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));
CREATE POLICY governance_audit_archives_expiry ON governance_audit_archives AS RESTRICTIVE FOR DELETE USING(
 expires_at<=now() AND NOT EXISTS(SELECT 1 FROM governance_audit_holds h WHERE h.tenant_id=governance_audit_archives.tenant_id AND h.archive_id=governance_audit_archives.id AND h.held));
ALTER TABLE governance_audit_holds ENABLE ROW LEVEL SECURITY;
ALTER TABLE governance_audit_holds FORCE ROW LEVEL SECURITY;
CREATE POLICY governance_audit_holds_scope ON governance_audit_holds USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));

-- +goose Down
-- +goose StatementBegin
DO $$
DECLARE scope text;
BEGIN
 FOR scope IN SELECT id FROM tenants LOOP
  PERFORM set_config('starbeacon.tenant_id',scope,true);
  IF EXISTS(SELECT 1 FROM governance_audit_archives WHERE tenant_id=scope) THEN
   RAISE EXCEPTION '请先按审计留存流程迁出已有归档';
  END IF;
 END LOOP;
END $$;
-- +goose StatementEnd
DROP TABLE governance_audit_holds,governance_audit_archives;
