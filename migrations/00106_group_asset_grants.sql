-- +goose Up
CREATE TABLE group_asset_grants (
 tenant_id text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE, recipient_id text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
 grant_id text NOT NULL, revision bigint NOT NULL CHECK(revision>0),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)), revoked_at timestamptz,
 PRIMARY KEY(tenant_id,recipient_id), UNIQUE(tenant_id,grant_id), CHECK(tenant_id<>recipient_id)
);
CREATE INDEX group_asset_recipient ON group_asset_grants(recipient_id,tenant_id) WHERE revoked_at IS NULL;
ALTER TABLE group_asset_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE group_asset_grants FORCE ROW LEVEL SECURITY;
CREATE POLICY group_asset_issuer ON group_asset_grants
 USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));
CREATE POLICY group_asset_recipient_read ON group_asset_grants FOR SELECT USING(
 recipient_id=current_setting('starbeacon.tenant_id',true) AND revoked_at IS NULL AND expires_at>statement_timestamp()
 AND EXISTS(SELECT 1 FROM tenants s WHERE s.id=tenant_id AND s.active)
 AND EXISTS(SELECT 1 FROM tenants r WHERE r.id=recipient_id AND r.active));

-- 库存以子公司的登记主键计数。集团读取汇总行，资产明细继续由原租户隔离。
CREATE TABLE registered_asset_counts (
 tenant_id text PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE, assets bigint NOT NULL CHECK(assets>=0)
);
ALTER TABLE registered_asset_counts ENABLE ROW LEVEL SECURITY;
ALTER TABLE registered_asset_counts FORCE ROW LEVEL SECURITY;
CREATE POLICY registered_asset_owner ON registered_asset_counts
 USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));
CREATE POLICY registered_asset_recipient_read ON registered_asset_counts FOR SELECT USING(EXISTS(
 SELECT 1 FROM group_asset_grants g WHERE g.tenant_id=registered_asset_counts.tenant_id
 AND g.recipient_id=current_setting('starbeacon.tenant_id',true) AND g.revoked_at IS NULL AND g.expires_at>statement_timestamp()));

-- 更新名称、地址、启用状态和重复登记均不改变主键数量。
-- +goose StatementBegin
CREATE FUNCTION maintain_registered_asset_count() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='UPDATE' AND OLD.kind=NEW.kind AND OLD.tenant_id=NEW.tenant_id THEN RETURN NULL; END IF;
 IF TG_OP<>'INSERT' AND OLD.kind='assets' THEN
  UPDATE registered_asset_counts SET assets=assets-1 WHERE tenant_id=OLD.tenant_id;
 END IF;
 IF TG_OP<>'DELETE' AND NEW.kind='assets' THEN
  INSERT INTO registered_asset_counts(tenant_id,assets) VALUES(NEW.tenant_id,1)
   ON CONFLICT(tenant_id) DO UPDATE SET assets=registered_asset_counts.assets+1;
 END IF;
 RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE TRIGGER registered_asset_membership AFTER INSERT OR DELETE OR UPDATE OF tenant_id,kind ON inventory_objects
 FOR EACH ROW EXECUTE FUNCTION maintain_registered_asset_count();

-- 报告保存出件时每份授权的贡献。重新签发的授权不能恢复对旧快照的访问。
CREATE TABLE report_group_assets (
 tenant_id text NOT NULL, report_id text NOT NULL, source_id text NOT NULL, grant_id text NOT NULL,
 source_name text NOT NULL, assets bigint NOT NULL CHECK(assets>=0),
 PRIMARY KEY(tenant_id,report_id,source_id),
 FOREIGN KEY(tenant_id,report_id) REFERENCES analysis_jobs(tenant_id,id) ON DELETE CASCADE
);
ALTER TABLE report_group_assets ENABLE ROW LEVEL SECURITY;
ALTER TABLE report_group_assets FORCE ROW LEVEL SECURITY;
CREATE POLICY report_group_asset_scope ON report_group_assets USING(
 tenant_id=current_setting('starbeacon.tenant_id',true) AND EXISTS(
  SELECT 1 FROM group_asset_grants g WHERE g.tenant_id=report_group_assets.source_id
  AND g.recipient_id=report_group_assets.tenant_id AND g.grant_id=report_group_assets.grant_id
  AND g.revoked_at IS NULL AND g.expires_at>statement_timestamp()));

-- 安装触发器后才回填，以同一迁移事务覆盖已登记资产和随后提交的写入。
-- +goose StatementBegin
DO $$ DECLARE scope text; BEGIN
 FOR scope IN SELECT id FROM tenants LOOP
  PERFORM set_config('starbeacon.tenant_id',scope,true);
  INSERT INTO registered_asset_counts SELECT scope,count(*) FROM inventory_objects WHERE tenant_id=scope AND kind='assets';
 END LOOP;
 PERFORM set_config('starbeacon.tenant_id','',true);
 IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname='starbeacon_app') THEN
  GRANT SELECT,INSERT,UPDATE ON group_asset_grants,registered_asset_counts TO starbeacon_app;
  GRANT SELECT,INSERT ON report_group_assets TO starbeacon_app;
 END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE report_group_assets;
DROP TRIGGER registered_asset_membership ON inventory_objects;
DROP FUNCTION maintain_registered_asset_count();
DROP TABLE registered_asset_counts;
DROP TABLE group_asset_grants;
