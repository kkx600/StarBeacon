-- +goose Up
-- 导入的 TLS 会话密钥，内容由平台凭据密钥加密后分段保存，只用于逐包查看时解密。
CREATE TABLE tls_key_batches (
 tenant_id text NOT NULL REFERENCES tenants(id),
 id text NOT NULL,
 name text NOT NULL CHECK(char_length(name) BETWEEN 1 AND 80),
 key_count integer NOT NULL CHECK(key_count>0),
 sha256 text NOT NULL CHECK(sha256 ~ '^[a-f0-9]{64}$'),
 sealed text[] NOT NULL CHECK(cardinality(sealed) BETWEEN 1 AND 64),
 created_by text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 expires_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,id),
 UNIQUE(tenant_id,sha256)
);
CREATE INDEX tls_key_batches_expiry ON tls_key_batches(tenant_id,expires_at);
ALTER TABLE tls_key_batches ENABLE ROW LEVEL SECURITY;
ALTER TABLE tls_key_batches FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON tls_key_batches
 USING (tenant_id=current_setting('starbeacon.tenant_id',true))
 WITH CHECK (tenant_id=current_setting('starbeacon.tenant_id',true));
ALTER TABLE retention_maintenance DROP CONSTRAINT retention_maintenance_next_category_check;
ALTER TABLE retention_maintenance ADD CONSTRAINT retention_maintenance_next_category_check CHECK(next_category BETWEEN 0 AND 65);

-- +goose Down
UPDATE retention_maintenance SET next_category=0 WHERE next_category>64;
ALTER TABLE retention_maintenance DROP CONSTRAINT retention_maintenance_next_category_check;
ALTER TABLE retention_maintenance ADD CONSTRAINT retention_maintenance_next_category_check CHECK(next_category BETWEEN 0 AND 64);
DROP TABLE tls_key_batches;
