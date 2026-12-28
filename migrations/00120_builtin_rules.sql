-- +goose Up
-- 平台内置规则的原文压缩后加密保存。规则包与发布制品中对应的 rules_text 留空，按摘要到这里取密文。
-- 退回旧版本时保留这两张表：旧版本把原文为空的规则包视为不可用，不会下发，再次升级后可继续使用。
CREATE TABLE IF NOT EXISTS sealed_rule_texts (
 tenant_id text NOT NULL REFERENCES tenants(id),
 sha256 text NOT NULL CHECK(sha256 ~ '^[a-f0-9]{64}$'),
 ciphertext bytea NOT NULL CHECK(octet_length(ciphertext) BETWEEN 1 AND 67108864),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,sha256)
);
ALTER TABLE sealed_rule_texts ENABLE ROW LEVEL SECURITY;
ALTER TABLE sealed_rule_texts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS sealed_rule_text_scope ON sealed_rule_texts;
CREATE POLICY sealed_rule_text_scope ON sealed_rule_texts
 USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));
CREATE TABLE IF NOT EXISTS builtin_rule_versions (
 tenant_id text NOT NULL,
 package_id text NOT NULL,
 revision bigint NOT NULL,
 version text NOT NULL,
 released_at timestamptz NOT NULL,
 sha256 text NOT NULL,
 notice text NOT NULL DEFAULT '',
 installed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,package_id,revision),
 FOREIGN KEY(tenant_id,package_id,revision) REFERENCES rule_packages(tenant_id,id,revision)
);
ALTER TABLE builtin_rule_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE builtin_rule_versions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS builtin_rule_version_scope ON builtin_rule_versions;
CREATE POLICY builtin_rule_version_scope ON builtin_rule_versions
 USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));

-- +goose Down
SELECT 1;
