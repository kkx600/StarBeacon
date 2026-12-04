-- +goose Up
ALTER TABLE intelligence_sources
 ADD COLUMN stored_versions bigint NOT NULL DEFAULT 0 CHECK(stored_versions>=0),
 ADD COLUMN current_members bigint NOT NULL DEFAULT 0 CHECK(current_members>=0);

-- 已部署的情报源沿用自己的库存。迁移按租户读取受行级隔离保护的版本和成员。
-- +goose StatementBegin
DO $$
DECLARE scope text;
BEGIN
 FOR scope IN SELECT id FROM tenants LOOP
  PERFORM set_config('starbeacon.tenant_id',scope,true);
  UPDATE intelligence_sources s SET
   stored_versions=(SELECT count(*) FROM intelligence_versions v WHERE v.tenant_id=scope AND v.source_id=s.id),
   current_members=(SELECT count(*) FROM intelligence_memberships m WHERE m.tenant_id=scope AND m.source_id=s.id AND m.retired IS NULL)
   WHERE s.tenant_id=scope;
 END LOOP;
 PERFORM set_config('starbeacon.tenant_id','',true);
END $$;
-- +goose StatementEnd

-- 版本不可变。只有实际插入或删除的版本影响库存，冲突重试不改变计数。
-- +goose StatementBegin
CREATE FUNCTION intelligence_count_versions() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  UPDATE intelligence_sources s SET stored_versions=s.stored_versions+d.n
   FROM (SELECT tenant_id,source_id,count(*) n FROM added GROUP BY tenant_id,source_id) d
   WHERE s.tenant_id=d.tenant_id AND s.id=d.source_id;
 ELSE
  UPDATE intelligence_sources s SET stored_versions=s.stored_versions-d.n
   FROM (SELECT tenant_id,source_id,count(*) n FROM removed GROUP BY tenant_id,source_id) d
   WHERE s.tenant_id=d.tenant_id AND s.id=d.source_id;
 END IF;
 RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE TRIGGER intelligence_versions_added AFTER INSERT ON intelligence_versions
 REFERENCING NEW TABLE AS added FOR EACH STATEMENT EXECUTE FUNCTION intelligence_count_versions();
CREATE TRIGGER intelligence_versions_removed AFTER DELETE ON intelligence_versions
 REFERENCING OLD TABLE AS removed FOR EACH STATEMENT EXECUTE FUNCTION intelligence_count_versions();

-- 成员替换、撤回或恢复时，当前库存只包含未退出的成员。
-- +goose StatementBegin
CREATE FUNCTION intelligence_count_members() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP IN ('UPDATE','DELETE') THEN
  UPDATE intelligence_sources s SET current_members=s.current_members-d.n
   FROM (SELECT tenant_id,source_id,count(*) n FROM removed WHERE retired IS NULL GROUP BY tenant_id,source_id) d
   WHERE s.tenant_id=d.tenant_id AND s.id=d.source_id;
 END IF;
 IF TG_OP IN ('INSERT','UPDATE') THEN
  UPDATE intelligence_sources s SET current_members=s.current_members+d.n
   FROM (SELECT tenant_id,source_id,count(*) n FROM added WHERE retired IS NULL GROUP BY tenant_id,source_id) d
   WHERE s.tenant_id=d.tenant_id AND s.id=d.source_id;
 END IF;
 RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE TRIGGER intelligence_members_added AFTER INSERT ON intelligence_memberships
 REFERENCING NEW TABLE AS added FOR EACH STATEMENT EXECUTE FUNCTION intelligence_count_members();
CREATE TRIGGER intelligence_members_changed AFTER UPDATE ON intelligence_memberships
 REFERENCING OLD TABLE AS removed NEW TABLE AS added FOR EACH STATEMENT EXECUTE FUNCTION intelligence_count_members();
CREATE TRIGGER intelligence_members_removed AFTER DELETE ON intelligence_memberships
 REFERENCING OLD TABLE AS removed FOR EACH STATEMENT EXECUTE FUNCTION intelligence_count_members();

-- +goose Down
DROP TRIGGER intelligence_members_removed ON intelligence_memberships;
DROP TRIGGER intelligence_members_changed ON intelligence_memberships;
DROP TRIGGER intelligence_members_added ON intelligence_memberships;
DROP FUNCTION intelligence_count_members();
DROP TRIGGER intelligence_versions_removed ON intelligence_versions;
DROP TRIGGER intelligence_versions_added ON intelligence_versions;
DROP FUNCTION intelligence_count_versions();
ALTER TABLE intelligence_sources DROP COLUMN stored_versions,DROP COLUMN current_members;
