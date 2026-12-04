-- +goose Up
-- 保留旧版解析、指纹和原文引用。新解释只对核对原文后登记的成员修订生效。
ALTER TABLE intelligence_versions
 ADD COLUMN reparsed_suffix text,
 ADD COLUMN reparsed_fingerprint text,
 ADD CONSTRAINT intelligence_reparsed_suffix_check CHECK (
  (reparsed_suffix IS NULL AND reparsed_fingerprint IS NULL) OR
  (state='unsupported' AND kind='' AND value='' AND reparsed_suffix IS NOT NULL
   AND length(reparsed_suffix) BETWEEN 1 AND 253 AND reparsed_fingerprint IS NOT NULL
   AND reparsed_fingerprint ~ '^[a-f0-9]{64}$'));
CREATE INDEX intelligence_reparsed_suffix_match ON intelligence_versions(tenant_id,reparsed_suffix)
 WHERE reparsed_suffix IS NOT NULL;
-- 全新安装由 runtime-role 授权，升级时为已存在的运行角色补上两列。
-- +goose StatementBegin
DO $$
BEGIN
 IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='starbeacon_app') THEN
  GRANT UPDATE(reparsed_suffix,reparsed_fingerprint) ON intelligence_versions TO starbeacon_app;
 END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
-- 旧程序仍能读取原始版本和已保存的命中。退出本次解释产生的当前成员，保留成员的历史区间。
-- +goose StatementBegin
DO $$
DECLARE scope text;
BEGIN
 FOR scope IN SELECT id FROM tenants LOOP
  PERFORM set_config('starbeacon.tenant_id',scope,true);
  UPDATE intelligence_sources s SET revision=revision+1 WHERE s.tenant_id=scope AND EXISTS (
    SELECT 1 FROM intelligence_versions v JOIN intelligence_memberships m
     USING(tenant_id,source_id,upstream_id,version)
    WHERE v.tenant_id=scope AND v.source_id=s.id AND v.reparsed_suffix IS NOT NULL AND m.retired IS NULL);
  UPDATE intelligence_memberships m SET retired=s.revision FROM intelligence_sources s,intelligence_versions v
   WHERE m.tenant_id=scope AND s.tenant_id=scope AND m.source_id=s.id AND m.retired IS NULL AND v.tenant_id=scope
    AND v.source_id=m.source_id AND v.upstream_id=m.upstream_id AND v.version=m.version AND v.reparsed_suffix IS NOT NULL;
 END LOOP;
 PERFORM set_config('starbeacon.tenant_id','',true);
END $$;
-- +goose StatementEnd
DROP INDEX intelligence_reparsed_suffix_match;
ALTER TABLE intelligence_versions DROP COLUMN reparsed_suffix,DROP COLUMN reparsed_fingerprint;
